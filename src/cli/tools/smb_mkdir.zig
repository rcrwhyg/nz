//! 工具 199：在 SMB/CIFS 共享上创建目录（smb-mkdir）。
//!
//! 对照 `spec/netwox/smb/199.md`、`tools/000199.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，发送
//! `SMB_COM_CREATE_DIRECTORY` 创建 `--dirname`，成功后无屏幕输出。
//! 测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 199 失败。
pub const SmbMkdirError = smb_common.Error;

const Options = struct {
    common: smb_common.Options,
    dirname: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbMkdir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbMkdirError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            var transport = try smb_common.openClient(
                ctx.io,
                smb_common.buildSockInfo(options.common),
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
pub fn runSmbMkdirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbMkdirError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return execute(ctx, options, session, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    failure: ?*Fail,
) SmbMkdirError![]u8 {
    const config = smb_common.buildConfig(ctx, options.common, false);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    session.createDirectory(options.dirname) catch |session_error| {
        return smb_common.failSmb(
            session_error,
            failure,
            "SMB directory creation",
        );
    };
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
) SmbMkdirError!ParseOutcome {
    const schema = tool_schemas.tool199Schema();
    const outcome = try smb_common.parseArguments(
        ctx,
        &schema,
        tool_arguments,
        failure,
    );
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const common = try smb_common.parseOptions(
                values,
                true,
                failure,
            );
            return .{ .options = .{
                .common = common,
                .dirname = values.getString('f').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(199).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        server IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMB port (advanced, default: 139)");
    try buf.writeAll("\n  -s|--share         share name (required)");
    try buf.writeAll("\n  -f|--dirname       remote directory name (required)");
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

const FakeSmbSession = struct {
    config: ?smb.Config = null,
    created_dirname: ?[]const u8 = null,
    ended: bool = false,

    fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    fn createDirectory(
        self: *FakeSmbSession,
        dirname: []const u8,
    ) smb.Error!void {
        self.created_dirname = dirname;
    }

    fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t199_help_parses`
test "t199_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMkdirWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-mkdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dirname") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t199_creates_remote_dir`
test "t199_creates_remote_dir" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMkdirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "new/dir",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings("new/dir", session.created_dirname.?);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t199_requires_share_and_dirname" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbMkdirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "newdir" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMkdirError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_dirname = runSmbMkdirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMkdirError.Parse, missing_dirname);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
