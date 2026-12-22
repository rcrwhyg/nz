//! 工具 96：remadm 远程文件上传客户端（remadm-put）。
//!
//! 对照 `spec/netwox/remadm/096.md` 与 `000096.c`：读取本地 `-f` 文件，
//! 可选启用弱 XOR 加密并认证后，通过 PUT 分块上传到远端 `-F` 路径。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const file_io = @import("file_io.zig");
const client_common = @import("remadm_client_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const client_socket = nz_net.net.sock;
const remadm = nz_net.net.remadm;

/// 工具 96 失败。
pub const RemadmPutError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 或会话通道失败。
    Channel,
    /// 服务端认证、权限、超时或协议失败。
    Protocol,
    /// 本地源文件或标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    transport: client_common.TransportOptions,
    src_file: []const u8,
    remote_file: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端与随机源。
pub fn runRemadmPut(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmPutError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const contents = try readSourceFile(
                ctx,
                options.src_file,
                failure,
            );
            defer ctx.allocator.free(contents);
            var client = try client_common.openClient(
                ctx,
                options.transport,
                failure,
            );
            defer client.close();
            var random_source: remadm.RandomSource = .{ .io = ctx.io };
            try execute(
                ctx,
                options,
                contents,
                &client,
                &random_source,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 客户端与随机源运行（测试/回放）。
pub fn runRemadmPutWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmPutError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try client_common.ensureTransportSupported(
                options.transport,
                failure,
            );
            const contents = try readSourceFile(
                ctx,
                options.src_file,
                failure,
            );
            defer ctx.allocator.free(contents);
            try execute(
                ctx,
                options,
                contents,
                client,
                random_source,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn readSourceFile(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) RemadmPutError![]u8 {
    return file_io.readAllStreaming(
        ctx.allocator,
        ctx.io,
        path,
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "remadm source file");
            return error.Output;
        },
    };
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    contents: []const u8,
    client: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmPutError!void {
    var session = remadm.ClientSession(@TypeOf(client)).init(
        ctx.allocator,
        client,
        options.transport.timeout_sec,
        random_source,
    );
    defer session.deinit();
    if (options.transport.cypher) {
        session.cypher(options.transport.password) catch |session_error|
            return client_common.mapSessionError(session_error, failure);
    }
    session.auth(options.transport.password) catch |session_error|
        return client_common.mapSessionError(session_error, failure);
    session.put(
        options.remote_file,
        contents,
    ) catch |session_error|
        return client_common.mapSessionError(session_error, failure);
    session.quit() catch |session_error|
        return client_common.mapSessionError(session_error, failure);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmPutError!ParseOutcome {
    const schema = tool_schemas.tool96Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const transport = try client_common.parseTransportOptions(
                values,
                failure,
            );
            return .{ .options = .{
                .transport = transport,
                .src_file = values.getString('f').?,
                .remote_file = values.getString('F').?,
            } };
        },
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(96).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (required)");
    try buf.writeAll("\n  -f|--src-file      local source file (required)");
    try buf.writeAll("\n  -F|--dst-file      remote destination file (required)");
    try buf.writeAll("\n  -w|--password      remadm password (default: netwox)");
    try buf.writeAll("\n  -x|--cypher        enable weak XOR stream encryption (advanced)");
    try buf.writeAll("\n  -T|--timeout       timeout in seconds (advanced, default: 100)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

fn sequence32(start: u8) [32]u8 {
    var bytes: [32]u8 = undefined;
    for (&bytes, 0..) |*byte, index| {
        byte.* = start +% @as(u8, @intCast(index));
    }
    return bytes;
}

fn buildPutScript(allocator: std.mem.Allocator) ![]u8 {
    const server_random = sequence32(101);
    var script: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendBuf(allocator, &script, &server_random);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    return script.toOwnedSlice(allocator);
}

fn writeSourceFile(
    ctx: *RunCtx,
    temp: *std.testing.TmpDir,
    contents: []const u8,
) ![]u8 {
    const path = try std.fs.path.join(
        ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "source.bin" },
    );
    const file = try std.Io.Dir.cwd().createFile(
        ctx.io,
        path,
        .{ .truncate = true },
    );
    defer file.close(ctx.io);
    try file.writeStreamingAll(ctx.io, contents);
    return path;
}

// spec `t096_help_parses`
test "t096_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    const output = try runRemadmPutWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &random_source,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "remadm-put") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
}

// spec `t096_puts_file`
test "t096_puts_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try writeSourceFile(
        &t.ctx,
        &temp,
        "upload-data\n",
    );
    const response = try buildPutScript(t.ctx.allocator);
    const events = [_]FakeTcpEvent{.{ .data = response }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };
    const args = [_][]const u8{
        "--dst-ip",
        "192.0.2.1",
        "--dst-port",
        "1234",
        "--src-file",
        source_path,
        "--dst-file",
        "remote/uploaded.txt",
    };

    _ = try runRemadmPutWith(
        &t.ctx,
        &args,
        &fake,
        &random_source,
        null,
    );
    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);
    try std.testing.expect(std.mem.endsWith(
        u8,
        fake.sent.items[4],
        "remote/uploaded.txt",
    ));
    try std.testing.expect(std.mem.endsWith(
        u8,
        fake.sent.items[5],
        "upload-data\n",
    ));
}
