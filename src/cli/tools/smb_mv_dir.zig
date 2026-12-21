//! 工具 201：重命名 SMB/CIFS 共享上的目录（smb-mv-dir）。
//!
//! 对照 `spec/netwox/smb/201.md`、`tools/000201.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，发送
//! `SMB_COM_RENAME` 把 `--olddirname` 改为 `--newdirname`，成功后无屏幕
//! 输出。测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 201 失败。
pub const SmbMvDirError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbMvDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbMvDirError![]u8 {
    const parsed = try smb_common.parseRenameOptions(
        ctx,
        &tool_schemas.tool201Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            return smb_common.runDirectoryRename(ctx, options, failure);
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbMvDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbMvDirError![]u8 {
    const parsed = try smb_common.parseRenameOptions(
        ctx,
        &tool_schemas.tool201Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runDirectoryRenameWithSession(
                ctx,
                options,
                session,
                failure,
            );
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(201).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        server IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMB port (advanced, default: 139)");
    try buf.writeAll("\n  -s|--share         share name (required)");
    try buf.writeAll("\n  -f|--olddirname    old remote directory name (required)");
    try buf.writeAll("\n  -F|--newdirname    new remote directory name (required)");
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
    old_path: ?[]const u8 = null,
    new_path: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn renameDirectory(
        self: *FakeSmbSession,
        old_path: []const u8,
        new_path: []const u8,
    ) smb.Error!void {
        self.old_path = old_path;
        self.new_path = new_path;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t201_help_parses`
test "t201_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMvDirWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-mv-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--olddirname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--newdirname") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t201_renames_remote_dir`
test "t201_renames_remote_dir" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMvDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "old/dir",
            "-F", "new/dir",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings("old/dir", session.old_path.?);
    try std.testing.expectEqualStrings("new/dir", session.new_path.?);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t201_requires_share_and_paths" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbMvDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "old", "-F", "new" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvDirError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_old = runSmbMvDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-F", "new" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvDirError.Parse, missing_old);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_new = runSmbMvDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "old" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvDirError.Parse, missing_new);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
