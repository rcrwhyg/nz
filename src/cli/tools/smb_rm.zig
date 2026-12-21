//! 工具 203：删除 SMB/CIFS 共享上的文件（smb-rm）。
//!
//! 对照 `spec/netwox/smb/203.md`、`tools/000203.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，发送
//! `SMB_COM_DELETE` 删除 `--filename`，成功后无屏幕输出。测试注入
//! 假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 203 失败。
pub const SmbRmError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbRm(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbRmError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool203Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatFileHelp(
                ctx.allocator,
                203,
                include_advanced,
            );
        },
        .options => |options| {
            return smb_common.runPathOperation(
                ctx,
                options,
                .delete_file,
                failure,
            );
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbRmWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbRmError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool203Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatFileHelp(
                ctx.allocator,
                203,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return smb_common.runPathOperationWithSession(
                ctx,
                options,
                .delete_file,
                session,
                failure,
            );
        },
    }
}

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    config: ?smb.Config = null,
    deleted_filename: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn deleteFile(
        self: *FakeSmbSession,
        filename: []const u8,
    ) smb.Error!void {
        self.deleted_filename = filename;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t203_help_parses`
test "t203_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbRmWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-rm") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--filename") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t203_deletes_remote_file`
test "t203_deletes_remote_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbRmWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "dir/todo.txt",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings(
        "dir/todo.txt",
        session.deleted_filename.?,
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

test "t203_requires_share_and_filename" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbRmWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "todo.txt" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbRmError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_filename = runSmbRmWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbRmError.Parse, missing_filename);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
