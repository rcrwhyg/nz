//! 工具 206：上传文件到 SMB/CIFS 共享（smb-put）。
//!
//! 对照 `spec/netwox/smb/206.md`、`tools/000206.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，通过写模式
//! `OPEN_ANDX` 创建或截断 `--remotefilename`，按最多 1024 字节
//! `WRITE_ANDX` 循环上传 `--localfilename`，最后关闭远端文件。
//! 测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

const copy_buffer_len = 1024;

/// 工具 206 失败。
pub const SmbPutError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbPut(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbPutError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool206Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPutFileHelp(
                ctx.allocator,
                206,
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
pub fn runSmbPutWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbPutError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool206Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPutFileHelp(
                ctx.allocator,
                206,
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
) SmbPutError![]u8 {
    const config = smb_common.buildConfig(ctx, options.common, false);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    var session_ended = false;
    defer if (!session_ended) session.end() catch {};

    const local_file = openLocalFile(ctx, options.local_path, failure) catch
        return error.FileIo;
    defer local_file.close(ctx.io);

    var remote_file = session.openFileForWrite(
        options.remote_path,
        currentUnixSeconds(ctx.io),
    ) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB file open");
    };
    var remote_closed = false;
    defer if (!remote_closed) session.closeFile(remote_file) catch {};

    var buffer: [copy_buffer_len]u8 = undefined;
    while (true) {
        const read_len = local_file.readStreaming(
            ctx.io,
            &.{&buffer},
        ) catch |read_error| switch (read_error) {
            error.EndOfStream => break,
            else => {
                setLocalFileFailure(failure, .read, options.local_path);
                return error.FileIo;
            },
        };
        if (read_len == 0) break;

        session.writeFile(
            &remote_file,
            buffer[0..read_len],
        ) catch |session_error| {
            return smb_common.failSmb(session_error, failure, "SMB file write");
        };
    }

    remote_closed = true;
    session.closeFile(remote_file) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB file close");
    };
    session_ended = true;
    session.end() catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB disconnect");
    };
    try smb_common.flushOutput(ctx, failure);
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn openLocalFile(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) SmbPutError!std.Io.File {
    return std.Io.Dir.cwd().openFile(ctx.io, path, .{}) catch {
        setLocalFileFailure(failure, .open, path);
        return error.FileIo;
    };
}

fn setLocalFileFailure(
    failure: ?*Fail,
    operation: cli_mod.failure.IoOperation,
    path: []const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = operation,
                .subject = "local file",
                .path = path,
            },
        };
    }
}

fn currentUnixSeconds(io: std.Io) u32 {
    const nanoseconds = std.Io.Timestamp.now(io, .real).nanoseconds;
    const seconds = @divTrunc(nanoseconds, std.time.ns_per_s);
    if (seconds <= 0) return 0;
    if (seconds > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(seconds);
}

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    received: *std.ArrayList(u8),
    config: ?smb.Config = null,
    opened_path: ?[]const u8 = null,
    creation_time: ?u32 = null,
    write_calls: usize = 0,
    closed_file_id: ?u16 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn openFileForWrite(
        self: *FakeSmbSession,
        filename: []const u8,
        creation_time: u32,
    ) smb.Error!smb.RemoteFile {
        self.opened_path = filename;
        self.creation_time = creation_time;
        return .{ .file_id = 0x0066 };
    }

    pub fn writeFile(
        self: *FakeSmbSession,
        file: *smb.RemoteFile,
        data: []const u8,
    ) smb.Error!void {
        self.received.appendSlice(
            std.testing.allocator,
            data,
        ) catch return error.OutOfMemory;
        self.write_calls += 1;
        file.offset += data.len;
    }

    pub fn closeFile(
        self: *FakeSmbSession,
        file: smb.RemoteFile,
    ) smb.Error!void {
        self.closed_file_id = file.file_id;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

fn tempPath(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
) ![]u8 {
    return std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
}

// spec `t206_help_parses`
test "t206_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(std.testing.allocator);
    var session = FakeSmbSession{ .received = &received };

    const output = try runSmbPutWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-put") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remotefilename") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--localfilename") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t206_puts_file`
test "t206_puts_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try tempPath(
        t.ctx.allocator,
        &temp,
        "payload.bin",
    );

    var payload: [1100]u8 = undefined;
    for (&payload, 0..) |*byte, index| {
        byte.* = @truncate(index * 29 + 7);
    }
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = local_path,
        .data = &payload,
    });

    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(std.testing.allocator);
    var session = FakeSmbSession{ .received = &received };

    const output = try runSmbPutWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", local_path,
            "-F", "upload/data.bin",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    try std.testing.expectEqualStrings(&payload, received.items);
    try std.testing.expectEqualStrings(
        "upload/data.bin",
        session.opened_path.?,
    );
    try std.testing.expect(session.creation_time.? != 0);
    try std.testing.expectEqual(@as(usize, 2), session.write_calls);
    try std.testing.expectEqual(@as(?u16, 0x0066), session.closed_file_id);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t206_requires_share_and_paths" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(std.testing.allocator);
    var session = FakeSmbSession{ .received = &received };
    var failure: Fail = .none;

    const missing_share = runSmbPutWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "local", "-F", "remote" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbPutError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_local = runSmbPutWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-F", "remote" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbPutError.Parse, missing_local);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_remote = runSmbPutWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "local" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbPutError.Parse, missing_remote);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
