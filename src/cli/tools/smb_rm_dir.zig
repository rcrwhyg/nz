//! 工具 209：递归删除 SMB/CIFS 共享上的目录（smb-rm-dir）。
//!
//! 对照 `spec/netwox/smb/209.md`、`tools/000209.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，递归列举
//! `--dirname`，先删除文件和子目录内容，再删除当前空目录；共享根路径
//! 仅清空内容。测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 209 失败。
pub const SmbRmDirError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbRmDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbRmDirError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool209Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                209,
                include_advanced,
            );
        },
        .options => |options| {
            return smb_common.runPathOperation(
                ctx,
                options,
                .delete_directory_recursive,
                failure,
            );
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbRmDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbRmDirError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool209Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                209,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runPathOperationWithSession(
                ctx,
                options,
                .delete_directory_recursive,
                session,
                failure,
            );
        },
    }
}

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    config: ?smb.Config = null,
    deleted_dirname: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn deleteDirectoryRecursive(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
        dirname: []const u8,
    ) smb.Error!void {
        _ = allocator;
        self.deleted_dirname = dirname;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t209_help_parses`
test "t209_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbRmDirWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-rm-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dirname") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t209_recursive_delete`
test "t209_recursive_delete" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbRmDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "remote/tree",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings(
        "remote/tree",
        session.deleted_dirname.?,
    );
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t209_requires_share_and_directory" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbRmDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "remote/tree" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbRmDirError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_directory = runSmbRmDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbRmDirError.Parse, missing_directory);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
