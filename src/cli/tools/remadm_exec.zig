//! 工具 94：remadm 远程命令执行客户端（remadm-exec）。
//!
//! 对照 `spec/netwox/remadm/094.md` 与 `000094.c`：连接工具 93 服务端，
//! 可选先启用弱 XOR 加密，再进行口令认证、执行命令、输出结果并发送 QUIT。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const remadm = nz_net.net.remadm;

/// 工具 94 失败。
pub const RemadmExecError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 或会话通道失败。
    Channel,
    /// 服务端认证、权限、超时或协议失败。
    Protocol,
    /// 结果文件或标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    command: []const u8,
    dst_file: ?[]const u8,
    password: []const u8,
    cypher: bool,
    timeout_sec: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端与随机源。
pub fn runRemadmExec(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmExecError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var client = client_socket.openTcpClient(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer client.close();
            var random_source: remadm.RandomSource = .{ .io = ctx.io };
            try execute(
                ctx,
                options,
                &client,
                &random_source,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 客户端与随机源运行（测试/回放）。
pub fn runRemadmExecWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmExecError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try execute(ctx, options, client, random_source, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) RemadmExecError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_client,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmExecError!void {
    var session = remadm.ClientSession(@TypeOf(client)).init(
        ctx.allocator,
        client,
        options.timeout_sec,
        random_source,
    );
    defer session.deinit();
    if (options.cypher) {
        session.cypher(options.password) catch |session_error|
            return mapSessionError(session_error, failure);
    }
    session.auth(options.password) catch |session_error|
        return mapSessionError(session_error, failure);
    const outcome = session.exec(options.command) catch |session_error|
        return mapSessionError(session_error, failure);
    defer ctx.allocator.free(outcome.output);
    try writeOutput(ctx, options, outcome.output, failure);
    session.quit() catch |session_error|
        return mapSessionError(session_error, failure);
}

fn writeOutput(
    ctx: *RunCtx,
    options: Options,
    output: []const u8,
    failure: ?*Fail,
) RemadmExecError!void {
    if (options.dst_file) |path| {
        const file = std.Io.Dir.cwd().createFile(
            ctx.io,
            path,
            .{ .truncate = true },
        ) catch {
            setOperationFailure(failure, "remadm output file");
            return error.Output;
        };
        defer file.close(ctx.io);
        file.writeStreamingAll(ctx.io, output) catch {
            setOperationFailure(failure, "remadm output file");
            return error.Output;
        };
        return;
    }
    ctx.stdout.writeAll(output) catch {
        setOperationFailure(failure, "remadm output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "remadm output");
        return error.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmExecError!ParseOutcome {
    const schema = tool_schemas.tool94Schema();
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
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return error.Parse;
            };
            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = try parseRequiredPortOption(
                    values,
                    'p',
                    "dst-port",
                    failure,
                ),
                .source_ip = try parseOptionalIp(
                    values,
                    'I',
                    "src-ip",
                    failure,
                ),
                .source_port = try parseOptionalPortOption(
                    values,
                    'P',
                    "src-port",
                    0,
                    failure,
                ),
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(
                    values,
                    'E',
                    "src-eth",
                    failure,
                ),
                .destination_ethernet = try parseOptionalEthernet(
                    values,
                    'e',
                    "dst-eth",
                    failure,
                ),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .command = values.getString('c').?,
                .dst_file = optionalNonEmpty(values.getString('F')),
                .password = values.getString('w') orelse "netwox",
                .cypher = values.getBool('x') orelse false,
                .timeout_sec = values.getU32('T') orelse 100,
            } };
        },
    }
}

fn parseRequiredPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) RemadmExecError!u16 {
    const raw = values.getU32(key).?;
    if (raw == 0 or raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 1-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) RemadmExecError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) RemadmExecError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) RemadmExecError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) RemadmExecError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "remadm TCP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "remadm TCP client socket");
            return error.Channel;
        },
    };
}

fn mapSessionError(
    session_error: remadm.Error,
    failure: ?*Fail,
) RemadmExecError {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "remadm protocol");
            return error.NotImplemented;
        },
        error.Channel => {
            setOperationFailure(failure, "remadm channel");
            return error.Channel;
        },
        error.Auth => {
            setOperationFailure(failure, "remadm authentication");
            return error.Protocol;
        },
        error.NotAllowed => {
            setOperationFailure(failure, "remadm permission");
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "remadm timeout");
            return error.Protocol;
        },
        error.Protocol => {
            setOperationFailure(failure, "remadm protocol");
            return error.Protocol;
        },
        error.ExecFailed => {
            setOperationFailure(failure, "remadm command");
            return error.Protocol;
        },
        error.FileFailed => {
            setOperationFailure(failure, "remadm file");
            return error.Protocol;
        },
    };
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(94).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (required)");
    try buf.writeAll("\n  -c|--command       command to execute (required)");
    try buf.writeAll("\n  -F|--dst-file      local file receiving command output");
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

fn buildNoCypherServerScript(
    allocator: std.mem.Allocator,
    output: []const u8,
    exit_code: u32,
) ![]u8 {
    const server_random = sequence32(101);
    var script: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendBuf(allocator, &script, &server_random);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendBuf(allocator, &script, output);
    try remadm.appendBuf(allocator, &script, &.{});
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, exit_code);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    try remadm.appendUint32(allocator, &script, remadm.err_ok);
    return script.toOwnedSlice(allocator);
}

const exec_base_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--dst-port",
    "1234",
    "--command",
    "echo hi",
};

// spec `t094_help_parses`
test "t094_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    const output = try runRemadmExecWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &random_source,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "remadm-exec") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--command") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--cypher") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t094_password_default_netwox`
test "t094_password_default_netwox" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &exec_base_arguments, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqualStrings("netwox", options.password);
            try std.testing.expectEqual(@as(u32, 100), options.timeout_sec);
            try std.testing.expect(!options.cypher);
        },
    }
}

// spec `t094_executes_command`
test "t094_executes_command" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const response = try buildNoCypherServerScript(
        t.ctx.allocator,
        "hello from remote\n",
        7,
    );
    const events = [_]FakeTcpEvent{.{ .data = response }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    _ = try runRemadmExecWith(
        &t.ctx,
        &exec_base_arguments,
        &fake,
        &random_source,
        null,
    );
    try std.testing.expectEqualStrings("hello from remote\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expect(std.mem.endsWith(
        u8,
        fake.sent.items[4],
        "echo hi",
    ));
}

test "t094_writes_output_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const output_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "exec.out" },
    );
    const response = try buildNoCypherServerScript(
        t.ctx.allocator,
        "file output\n",
        0,
    );
    const events = [_]FakeTcpEvent{.{ .data = response }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };
    const args = exec_base_arguments ++ [_][]const u8{
        "--dst-file",
        output_path,
    };

    _ = try runRemadmExecWith(
        &t.ctx,
        &args,
        &fake,
        &random_source,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    const file = try std.Io.Dir.cwd().openFile(t.ctx.io, output_path, .{});
    defer file.close(t.ctx.io);
    var buffer: [32]u8 = undefined;
    const length = try file.readStreaming(t.ctx.io, &.{&buffer});
    try std.testing.expectEqualStrings("file output\n", buffer[0..length]);
}

test "t094_cypher_roundtrip" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const password = "netwox";
    const client_random_1 = sequence32(1);
    const client_random_2 = sequence32(33);
    const server_random_1 = sequence32(101);
    const server_random_2 = sequence32(133);
    const server_random_3 = sequence32(165);
    var plaintext: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(t.ctx.allocator, &plaintext, remadm.err_ok);
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &server_random_1);
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &server_random_2);
    try remadm.appendUint32(t.ctx.allocator, &plaintext, remadm.err_ok);

    const read_hash = remadm.computeAuthHash(
        &client_random_2,
        &server_random_2,
        password,
    );
    const read_key = try nz_net.dat.xor.deriveKey(
        t.ctx.allocator,
        &read_hash,
        nz_net.dat.xor.default_key_size,
    );
    var encrypted: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    try remadm.appendBuf(t.ctx.allocator, &encrypted, &server_random_3);
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    try remadm.appendBuf(t.ctx.allocator, &encrypted, "cipher-ok\n");
    try remadm.appendBuf(t.ctx.allocator, &encrypted, &.{});
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    try remadm.appendUint32(t.ctx.allocator, &encrypted, 7);
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    try remadm.appendUint32(t.ctx.allocator, &encrypted, remadm.err_ok);
    var response_cipher = try nz_net.dat.xor.Cipher.init(
        t.ctx.allocator,
        read_key,
    );
    response_cipher.apply(encrypted.items);

    const events = [_]FakeTcpEvent{
        .{ .data = plaintext.items },
        .{ .data = encrypted.items },
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };
    const args = exec_base_arguments ++ [_][]const u8{"--cypher"};

    _ = try runRemadmExecWith(
        &t.ctx,
        &args,
        &fake,
        &random_source,
        null,
    );
    try std.testing.expectEqualStrings("cipher-ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);

    const write_hash = remadm.computeAuthHash(
        &client_random_1,
        &server_random_1,
        password,
    );
    const write_key = try nz_net.dat.xor.deriveKey(
        t.ctx.allocator,
        &write_hash,
        nz_net.dat.xor.default_key_size,
    );
    var encrypted_request_stream: std.ArrayList(u8) = .empty;
    for (fake.sent.items[3..]) |part| {
        try encrypted_request_stream.appendSlice(t.ctx.allocator, part);
    }
    var request_cipher = try nz_net.dat.xor.Cipher.init(
        t.ctx.allocator,
        write_key,
    );
    request_cipher.apply(encrypted_request_stream.items);
    try std.testing.expect(std.mem.indexOf(
        u8,
        encrypted_request_stream.items,
        "echo hi",
    ) != null);
}
