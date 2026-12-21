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
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 199 失败。
pub const SmbMkdirError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbMkdir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbMkdirError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool199Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                199,
                include_advanced,
            );
        },
        .options => |options| {
            return smb_common.runPathOperation(
                ctx,
                options,
                .create_directory,
                failure,
            );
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
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool199Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                199,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runPathOperationWithSession(
                ctx,
                options,
                .create_directory,
                session,
                failure,
            );
        },
    }
}

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    config: ?smb.Config = null,
    created_dirname: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn createDirectory(
        self: *FakeSmbSession,
        dirname: []const u8,
    ) smb.Error!void {
        self.created_dirname = dirname;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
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
