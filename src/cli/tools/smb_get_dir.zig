//! 工具 207：递归下载 SMB/CIFS 共享上的目录（smb-get-dir）。
//!
//! 对照 `spec/netwox/smb/207.md`、`tools/000207.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，递归列举
//! `--remotedirname` 并把目录树与文件下载到 `--localdirname`。
//! 测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 207 失败。
pub const SmbGetDirError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbGetDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbGetDirError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool207Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatGetDirectoryHelp(
                ctx.allocator,
                207,
                include_advanced,
            );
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
pub fn runSmbGetDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbGetDirError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool207Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatGetDirectoryHelp(
                ctx.allocator,
                207,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return execute(ctx, options, session, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: smb_common.TransferOptions,
    session: anytype,
    failure: ?*Fail,
) SmbGetDirError![]u8 {
    const config = smb_common.buildConfig(ctx, options.common, false);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    var session_ended = false;
    defer if (!session_ended) session.end() catch {};

    session.getDirectoryRecursive(
        std.heap.page_allocator,
        options.remote_path,
        options.local_path,
    ) catch |session_error| {
        return smb_common.failSmb(
            session_error,
            failure,
            "SMB directory download",
        );
    };

    session_ended = true;
    session.end() catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB disconnect");
    };
    try smb_common.flushOutput(ctx, failure);
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    config: ?smb.Config = null,
    remote_dirname: ?[]const u8 = null,
    local_dirname: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn getDirectoryRecursive(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
        remote_dirname: []const u8,
        local_dirname: []const u8,
    ) smb.Error!void {
        _ = allocator;
        self.remote_dirname = remote_dirname;
        self.local_dirname = local_dirname;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t207_help_parses`
test "t207_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbGetDirWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-get-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remotedirname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--localdirname") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t207_recursive_get`
test "t207_recursive_get" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbGetDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-F", "pub/tree",
            "-f", "./out/tree",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings(
        "pub/tree",
        session.remote_dirname.?,
    );
    try std.testing.expectEqualStrings(
        "./out/tree",
        session.local_dirname.?,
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

test "t207_requires_share_and_directories" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbGetDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-F", "remote", "-f", "local" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetDirError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_remote = runSmbGetDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "local" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetDirError.Parse, missing_remote);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_local = runSmbGetDirWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-F", "remote" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetDirError.Parse, missing_local);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
