//! 工具 205：从 SMB/CIFS 共享下载文件（smb-get）。
//!
//! 对照 `spec/netwox/smb/205.md`、`tools/000205.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，通过
//! `OPEN_ANDX` 打开 `--remotefilename`，按 1024 字节 `READ_ANDX`
//! 循环写入 `--localfilename`，遇到零长度块后关闭远端文件。
//! 测试注入假 SMB 会话，不访问网络。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;

/// 工具 205 失败。
pub const SmbGetError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbGetError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool205Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatGetFileHelp(
                ctx.allocator,
                205,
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
pub fn runSmbGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbGetError![]u8 {
    const parsed = try smb_common.parseTransferOptions(
        ctx,
        &tool_schemas.tool205Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatGetFileHelp(
                ctx.allocator,
                205,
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
) SmbGetError![]u8 {
    const config = smb_common.buildConfig(ctx, options.common, false);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    var session_ended = false;
    defer if (!session_ended) session.end() catch {};

    const local_file = createLocalFile(ctx, options.local_path, failure) catch
        return error.FileIo;
    defer local_file.close(ctx.io);

    var remote_file = session.openFileForRead(options.remote_path) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB file open");
    };
    var remote_closed = false;
    defer if (!remote_closed) session.closeFile(remote_file) catch {};

    while (true) {
        const chunk = session.readFile(
            std.heap.page_allocator,
            &remote_file,
        ) catch |session_error| {
            return smb_common.failSmb(session_error, failure, "SMB file read");
        };
        defer std.heap.page_allocator.free(chunk);
        if (chunk.len == 0) break;

        local_file.writeStreamingAll(ctx.io, chunk) catch {
            setLocalFileFailure(failure, .write, options.local_path);
            return error.FileIo;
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

fn createLocalFile(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) SmbGetError!std.Io.File {
    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len != 0 and !std.mem.eql(u8, parent, ".")) {
            std.Io.Dir.cwd().createDirPath(ctx.io, parent) catch {
                setLocalFileFailure(failure, .open, path);
                return error.FileIo;
            };
        }
    }
    return std.Io.Dir.cwd().createFile(ctx.io, path, .{
        .truncate = true,
        .permissions = std.Io.File.Permissions.fromMode(0o600),
    }) catch {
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

const harness = @import("../test_harness.zig");

const FakeSmbSession = struct {
    chunks: []const []const u8 = &.{},
    config: ?smb.Config = null,
    opened_path: ?[]const u8 = null,
    read_calls: usize = 0,
    chunk_index: usize = 0,
    closed_file_id: ?u16 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn openFileForRead(
        self: *FakeSmbSession,
        filename: []const u8,
    ) smb.Error!smb.RemoteFile {
        self.opened_path = filename;
        return .{ .file_id = 0x0055 };
    }

    pub fn readFile(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
        file: *smb.RemoteFile,
    ) smb.Error![]u8 {
        self.read_calls += 1;
        if (self.chunk_index >= self.chunks.len) {
            return allocator.alloc(u8, 0) catch return error.OutOfMemory;
        }
        const chunk = allocator.dupe(
            u8,
            self.chunks[self.chunk_index],
        ) catch return error.OutOfMemory;
        self.chunk_index += 1;
        file.offset += @intCast(chunk.len);
        return chunk;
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

// spec `t205_help_parses`
test "t205_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbGetWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remotefilename") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--localfilename") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t205_gets_file`
test "t205_gets_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try tempPath(
        t.ctx.allocator,
        &temp,
        "nested/report.txt",
    );

    const chunks = [_][]const u8{ "hello ", "world" };
    var session = FakeSmbSession{ .chunks = &chunks };

    const output = try runSmbGetWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-F", "docs/report.txt",
            "-f", local_path,
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);

    const downloaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        local_path,
        std.testing.allocator,
        .limited(1024),
    );
    defer std.testing.allocator.free(downloaded);
    try std.testing.expectEqualStrings("hello world", downloaded);

    try std.testing.expectEqualStrings("docs/report.txt", session.opened_path.?);
    try std.testing.expectEqual(@as(usize, 3), session.read_calls);
    try std.testing.expectEqual(@as(usize, 2), session.chunk_index);
    try std.testing.expectEqual(@as(?u16, 0x0055), session.closed_file_id);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expect(session.ended);
}

test "t205_requires_share_and_paths" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbGetWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-F", "remote", "-f", "local" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_remote = runSmbGetWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "local" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetError.Parse, missing_remote);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_local = runSmbGetWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-F", "remote" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbGetError.Parse, missing_local);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
