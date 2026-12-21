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
            return smb_common.formatDirectoryRenameHelp(
                ctx.allocator,
                201,
                include_advanced,
            );
        },
        .options => |options| {
            return smb_common.runRenameOperation(
                ctx,
                options,
                .directory,
                failure,
            );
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
            return smb_common.formatDirectoryRenameHelp(
                ctx.allocator,
                201,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runRenameOperationWithSession(
                ctx,
                options,
                .directory,
                session,
                failure,
            );
        },
    }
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
