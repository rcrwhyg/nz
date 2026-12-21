//! 工具 204：重命名 SMB/CIFS 共享上的文件（smb-mv）。
//!
//! 对照 `spec/netwox/smb/204.md`、`tools/000204.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，发送
//! `SMB_COM_RENAME` 把 `--oldfilename` 改为 `--newfilename`，成功后无屏幕
//! 输出。测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 204 失败。
pub const SmbMvError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbMv(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbMvError![]u8 {
    const parsed = try smb_common.parseRenameOptions(
        ctx,
        &tool_schemas.tool204Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatFileRenameHelp(
                ctx.allocator,
                204,
                include_advanced,
            );
        },
        .options => |options| {
            return smb_common.runRenameOperation(
                ctx,
                options,
                .file,
                failure,
            );
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbMvWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbMvError![]u8 {
    const parsed = try smb_common.parseRenameOptions(
        ctx,
        &tool_schemas.tool204Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatFileRenameHelp(
                ctx.allocator,
                204,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runRenameOperationWithSession(
                ctx,
                options,
                .file,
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

    pub fn renameFile(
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

// spec `t204_help_parses`
test "t204_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMvWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-mv") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--oldfilename") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--newfilename") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t204_renames_remote_file`
test "t204_renames_remote_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbMvWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "old.txt",
            "-F", "new.txt",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings("old.txt", session.old_path.?);
    try std.testing.expectEqualStrings("new.txt", session.new_path.?);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t204_requires_share_and_paths" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbMvWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "old", "-F", "new" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_old = runSmbMvWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-F", "new" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvError.Parse, missing_old);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_new = runSmbMvWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "old" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbMvError.Parse, missing_new);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
