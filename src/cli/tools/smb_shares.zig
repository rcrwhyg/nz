//! 工具 198：通过 SMB/CIFS IPC$ 列举服务器共享（smb-shares）。
//!
//! 对照 `spec/netwox/smb/198.md`、`tools/000198.c` 与
//! `modules/smb/smbcli.c`：连接 TCP/139（由 `--dst-port` 可改为裸 SMB
//! 端口，如 445），完成 NetBIOS、SMBv1 协商、会话认证、IPC$ 树连接和
//! Transaction NetShareEnum，按原版块格式输出共享信息。测试注入假 SMB
//! 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const smb = nz_net.net.smb;

/// 工具 198 失败。
pub const SmbSharesError = smb_common.Error;

const ParseOutcome = union(enum) {
    help: bool,
    options: smb_common.Options,
};

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbShares(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options, failure);
            var transport = try smb_common.openClient(
                ctx.io,
                smb_common.buildSockInfo(options),
                failure,
            );
            defer transport.close();
            var session = smb_common.TcpSession{
                .ctx = ctx,
                .transport = &transport,
            };
            return execute(ctx, options, &session, failure);
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbSharesWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options, failure);
            return execute(ctx, options, session, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: smb_common.Options,
    session: anytype,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const config = smb_common.buildConfig(ctx, options, true);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    const shares = session.listShares(ctx.allocator) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB shares");
    };
    defer smb.freeShares(ctx.allocator, shares);

    for (shares) |share| {
        ctx.stdout.print(
            "share={s}\ncomment={s}\nsharetype={d}\n\n",
            .{ share.name, share.comment, share.share_type },
        ) catch {
            smb_common.setOperationFailure(failure, "SMB output");
            return SmbSharesError.Output;
        };
    }
    try smb_common.flushOutput(ctx, failure);
    session.end() catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB disconnect");
    };
    try smb_common.flushOutput(ctx, failure);
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbSharesError!ParseOutcome {
    const schema = tool_schemas.tool198Schema();
    const outcome = try smb_common.parseArguments(
        ctx,
        &schema,
        tool_arguments,
        failure,
    );
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = try smb_common.parseOptions(
                values,
                false,
                failure,
            ) };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(198).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        server IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMB port (advanced, default: 139)");
    try buf.writeAll("\n  -u|--user          username");
    try buf.writeAll("\n  -w|--password      password");
    try buf.writeAll(
        "\n  -v|--authversion   auth version " ++
            "(advanced, 0=Lanman, 1=NTLMv1, 2=NTLMv2, 3=best)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll("\n  -V|--verbose       display SMB trace (advanced)");
    try buf.writeAll("\n  -D|--debug         display SMB packets (advanced)");
    try buf.writeAll(
        "\n  -N|--netbiosname   server NetBIOS name (advanced)",
    );
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll(
        "\n  -E|--src-eth       virtual client source Ethernet (advanced)",
    );
    try buf.writeAll(
        "\n  -e|--dst-eth       virtual client destination Ethernet " ++
            "(advanced)",
    );
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");

const SeedShare = struct {
    name: []const u8,
    comment: []const u8,
    share_type: u16,
};

const FakeSmbSession = struct {
    seeds: []const SeedShare = &.{},
    config: ?smb.Config = null,
    ended: bool = false,

    fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    fn listShares(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
    ) smb.Error![]smb.Share {
        const shares = try allocator.alloc(smb.Share, self.seeds.len);
        var completed: usize = 0;
        errdefer {
            for (shares[0..completed]) |share| {
                allocator.free(share.name);
                allocator.free(share.comment);
            }
            allocator.free(shares);
        }
        for (self.seeds, 0..) |seed, index| {
            const name = allocator.dupe(u8, seed.name) catch
                return smb.Error.OutOfMemory;
            const comment = allocator.dupe(u8, seed.comment) catch {
                allocator.free(name);
                return smb.Error.OutOfMemory;
            };
            shares[index] = .{
                .name = name,
                .comment = comment,
                .share_type = seed.share_type,
            };
            completed += 1;
        }
        return shares;
    }

    fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t198_help_parses`
test "t198_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbSharesWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-shares") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--authversion") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") == null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t198_lists_shares_ipc`
test "t198_lists_shares_ipc" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const seeds = [_]SeedShare{
        .{
            .name = "IPC$",
            .comment = "Remote IPC",
            .share_type = 3,
        },
        .{
            .name = "PUBLIC",
            .comment = "Public files",
            .share_type = 0,
        },
    };
    var session = FakeSmbSession{ .seeds = &seeds };

    const output = try runSmbSharesWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-u", "alice",
            "-w", "secret",
            "-v", "1",
            "-T", "1234",
            "-N", "FILESERVER",
            "-V", "-D",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "share=IPC$\n" ++
            "comment=Remote IPC\n" ++
            "sharetype=3\n\n" ++
            "share=PUBLIC\n" ++
            "comment=Public files\n" ++
            "sharetype=0\n\n",
        t.stdoutText(),
    );
    const config = session.config.?;
    try std.testing.expect(
        config.server_ip.eql(try IpAddress.parse("192.0.2.10")),
    );
    try std.testing.expect(config.is_naked);
    try std.testing.expect(config.is_ipc);
    try std.testing.expectEqualStrings("FILESERVER", config.netbios_name);
    try std.testing.expectEqualStrings("", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.ntlmv1, config.auth_version);
    try std.testing.expectEqual(@as(u32, 1234), config.timeout_ms);
    try std.testing.expect(config.verbose);
    try std.testing.expect(config.debug);
    try std.testing.expect(config.trace != null);
    try std.testing.expect(session.ended);
}

// spec `t198_no_share_arg`
test "t198_no_share_arg" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const result = runSmbSharesWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "--share", "DATA" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbSharesError.Parse, result);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}

test "t198_defaults_preserve_c_semantics" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    _ = try runSmbSharesWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10" },
        &session,
        null,
    );
    const config = session.config.?;
    try std.testing.expect(!config.is_naked);
    try std.testing.expect(config.is_ipc);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expectEqual(
        smb_common.default_timeout_ms,
        config.timeout_ms,
    );
    try std.testing.expectEqual(@as(usize, 0), config.user.len);
    try std.testing.expectEqual(@as(usize, 0), config.password.len);
    try std.testing.expectEqual(@as(usize, 0), config.netbios_name.len);
    try std.testing.expect(config.trace == null);
    try std.testing.expect(session.ended);
}
