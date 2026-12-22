//! 工具 93：TCP 远程管理服务端（remadm-server）。
//!
//! 对照 `spec/netwox/remadm/093.md`、`000093.c` 与 `modules/remadmtcp.c`：
//! 监听 TCP mulser，按客户端 IP 过滤，并在每个连接上提供口令认证、可选
//! 弱 XOR 加密，以及受权限开关约束的 EXEC/GET/PUT 操作。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;
const remadm = nz_net.net.remadm;

/// 工具 93 失败。
pub const RemadmServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或输出失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    password: []const u8,
    allowed_clients: ?IpAddressSet,
    rootdir: []const u8,
    timeout_sec: u32,
    allow_exec: bool,
    allow_get: bool,
    allow_put: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const SystemExecutor = struct {
    io: std.Io,

    pub fn run(
        self: *SystemExecutor,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) !remadm.ExecOutcome {
        const arguments = try splitCommandLine(allocator, command);
        defer {
            for (arguments) |argument| allocator.free(argument);
            allocator.free(arguments);
        }
        if (arguments.len == 0) return error.CommandFailed;
        const argv = allocator.alloc(
            []const u8,
            arguments.len,
        ) catch return error.OutOfMemory;
        defer allocator.free(argv);
        for (arguments, 0..) |argument, index| argv[index] = argument;
        const result = std.process.run(
            allocator,
            self.io,
            .{ .argv = argv },
        ) catch return error.CommandFailed;
        allocator.free(result.stderr);
        const exit_code: u32 = switch (result.term) {
            .exited => |code| code,
            .signal, .stopped => 128,
            .unknown => |code| code,
        };
        return .{
            .output = result.stdout,
            .exit_code = exit_code,
        };
    }
};

fn splitCommandLine(
    allocator: std.mem.Allocator,
    text: []const u8,
) ![][]u8 {
    var result: std.ArrayList([]u8) = .empty;
    errdefer {
        for (result.items) |item| allocator.free(item);
        result.deinit(allocator);
    }
    var cursor: usize = 0;
    while (cursor < text.len) {
        while (cursor < text.len and isCommandSpace(text[cursor])) {
            cursor += 1;
        }
        if (cursor >= text.len) break;
        var token: std.ArrayList(u8) = .empty;
        errdefer token.deinit(allocator);
        if (text[cursor] == '"') {
            cursor += 1;
            var closed = false;
            while (cursor < text.len) {
                const byte = text[cursor];
                cursor += 1;
                if (byte == '"') {
                    closed = true;
                    break;
                }
                if (byte == '\\') {
                    if (cursor >= text.len) return error.InvalidCommand;
                    const escaped = text[cursor];
                    cursor += 1;
                    switch (escaped) {
                        'a' => try token.append(allocator, 0x07),
                        'b' => try token.append(allocator, 0x08),
                        't' => try token.append(allocator, '\t'),
                        'n' => try token.append(allocator, '\n'),
                        'r' => try token.append(allocator, '\r'),
                        'x' => {
                            if (cursor + 2 > text.len) {
                                return error.InvalidCommand;
                            }
                            const high = hexDigit(
                                text[cursor],
                            ) orelse return error.InvalidCommand;
                            const low = hexDigit(
                                text[cursor + 1],
                            ) orelse return error.InvalidCommand;
                            cursor += 2;
                            try token.append(
                                allocator,
                                (high << 4) | low,
                            );
                        },
                        else => try token.append(allocator, escaped),
                    }
                } else {
                    try token.append(allocator, byte);
                }
            }
            if (!closed) return error.InvalidCommand;
        } else {
            while (cursor < text.len and !isCommandSpace(text[cursor])) {
                try token.append(allocator, text[cursor]);
                cursor += 1;
            }
        }
        const owned = try token.toOwnedSlice(allocator);
        result.append(allocator, owned) catch |append_error| {
            allocator.free(owned);
            return append_error;
        };
    }
    return try result.toOwnedSlice(allocator);
}

fn isCommandSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn hexDigit(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

/// 默认入口：真实 TCP mulser 监听。
pub fn runRemadmServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer listener.close();
            var executor = SystemExecutor{ .io = ctx.io };
            var random_source: remadm.RandomSource = .{ .io = ctx.io };
            try serve(
                ctx,
                options,
                &listener,
                &executor,
                &random_source,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 监听器、命令执行器与随机源运行（测试/回放）。
pub fn runRemadmServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    executor: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(
                ctx,
                options,
                listener,
                executor,
                random_source,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) RemadmServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_mulser,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    executor: anytype,
    random_source: *remadm.RandomSource,
    failure: ?*Fail,
) RemadmServerError!void {
    const config = remadm.Config{
        .password = options.password,
        .rootdir = options.rootdir,
        .timeout_sec = options.timeout_sec,
        .allow_exec = options.allow_exec,
        .allow_get = options.allow_get,
        .allow_put = options.allow_put,
    };
    while (true) {
        var client = listener.accept() catch |accept_error| switch (accept_error) {
            error.DataEnded => break,
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => {
                setNotImplemented(failure, "TCP accept");
                return error.NotImplemented;
            },
            else => {
                setOperationFailure(failure, "TCP accept");
                return error.Channel;
            },
        };
        defer client.close();
        if (options.allowed_clients) |*allowed| {
            const remote_ip = client.remoteIp() orelse {
                setOperationFailure(failure, "remadm remote address");
                return error.Channel;
            };
            if (!allowed.contains(remote_ip)) {
                try writeNotAllowed(ctx, failure);
                continue;
            }
        }
        // 单个客户端协议失败与原版一致：关闭该会话并继续接收下一连接。
        remadm.serve(
            ctx.allocator,
            ctx.io,
            &client,
            config,
            random_source,
            executor,
        ) catch |session_error| switch (session_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
    }
}

fn writeNotAllowed(ctx: *RunCtx, failure: ?*Fail) RemadmServerError!void {
    ctx.stdout.writeAll("Error 10003 : not allowed\n") catch {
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
) RemadmServerError!ParseOutcome {
    const schema = tool_schemas.tool93Schema();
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
            const source_port = try parseRequiredPortOption(
                values,
                'P',
                "src-port",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype_text, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype_text, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype_text);
                    return error.Parse;
                };
            const allowed_clients: ?IpAddressSet =
                if (values.isset('c')) blk: {
                    const text = values.getString('c').?;
                    const set = IpAddressSet.parse(
                        ctx.allocator,
                        text,
                    ) catch |set_error| switch (set_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            setInvalid(failure, "allowed-clients", text);
                            return error.Parse;
                        },
                    };
                    break :blk set;
                } else null;
            return .{ .options = .{
                .source_ip = try parseOptionalIp(
                    values,
                    'I',
                    "src-ip",
                    failure,
                ),
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(
                    values,
                    'E',
                    "src-eth",
                    failure,
                ),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .password = values.getString('w') orelse "netwox",
                .allowed_clients = allowed_clients,
                .rootdir = optionalNonEmpty(values.getString('r')) orelse ".",
                .timeout_sec = values.getU32('T') orelse 60,
                .allow_exec = values.getBool('X') orelse true,
                .allow_get = values.getBool('G') orelse true,
                .allow_put = values.getBool('U') orelse true,
            } };
        },
    }
}

fn parseRequiredPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) RemadmServerError!u16 {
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
) RemadmServerError!?IpAddress {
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
) RemadmServerError!?EthernetAddress {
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
) RemadmServerError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "remadm TCP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "remadm TCP server socket");
            return error.Channel;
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
    const meta = tool_schemas.textMetaForTool(93).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listening port (required)");
    try buf.writeAll("\n  -w|--password      session password (default: netwox)");
    try buf.writeAll("\n  -c|--allowed-clients  clients allowed to connect (advanced)");
    try buf.writeAll("\n  -r|--rootdir       file operation root (advanced, default: .)");
    try buf.writeAll("\n  -T|--timeout       timeout in seconds (advanced, default: 60)");
    try buf.writeAll("\n  -X|--allow-exec    allow remote commands (default: on)");
    try buf.writeAll("\n  -G|--allow-get     allow remote downloads (default: on)");
    try buf.writeAll("\n  -U|--allow-put     allow remote uploads (default: on)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset (advanced, default: ip4)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

const FakeExecutor = struct {
    allocator: std.mem.Allocator,
    output: []const u8 = "",
    exit_code: u32 = 0,
    commands: std.ArrayList([]u8) = .empty,

    fn deinit(self: *FakeExecutor) void {
        for (self.commands.items) |command| self.allocator.free(command);
        self.commands.deinit(self.allocator);
    }

    pub fn run(
        self: *FakeExecutor,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) !remadm.ExecOutcome {
        const copy = try self.allocator.dupe(u8, command);
        try self.commands.append(self.allocator, copy);
        return .{
            .output = try allocator.dupe(u8, self.output),
            .exit_code = self.exit_code,
        };
    }
};

const zero_uint_tlv = [_]u8{ 0, 0, 0, 2, 0, 0, 0, 1, 0 };

fn sequence32(start: u8) [32]u8 {
    var bytes: [32]u8 = undefined;
    for (&bytes, 0..) |*byte, index| {
        byte.* = start +% @as(u8, @intCast(index));
    }
    return bytes;
}

fn appendAuthPart(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    server_random: [32]u8,
    client_start: u8,
    password: []const u8,
) !void {
    const client_random = sequence32(client_start);
    const auth_hash = remadm.computeAuthHash(
        &client_random,
        &server_random,
        password,
    );
    try remadm.appendUint32(allocator, out, remadm.command_auth);
    try remadm.appendBuf(allocator, out, &client_random);
    try remadm.appendBuf(allocator, out, &auth_hash);
}

fn buildAuthQuitScript(
    allocator: std.mem.Allocator,
    server_random: [32]u8,
    client_start: u8,
    password: []const u8,
) ![]u8 {
    var script: std.ArrayList(u8) = .empty;
    try appendAuthPart(
        allocator,
        &script,
        server_random,
        client_start,
        password,
    );
    try remadm.appendUint32(allocator, &script, remadm.command_quit);
    return script.toOwnedSlice(allocator);
}

// spec `t093_help_parses`
test "t093_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    const output = try runRemadmServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &executor,
        &random_source,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "remadm-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
}

// spec `t093_allow_all_default_on`
test "t093_allow_all_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "1234" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(options.allow_exec);
            try std.testing.expect(options.allow_get);
            try std.testing.expect(options.allow_put);
        },
    }
    const disabled = try parseOptions(
        &t.ctx,
        &.{ "--src-port", "1234", "+X", "+G", "+U" },
        null,
    );
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(!options.allow_exec);
            try std.testing.expect(!options.allow_get);
            try std.testing.expect(!options.allow_put);
        },
    }
}

// spec `t093_password_default_netwox`
test "t093_password_default_netwox" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "1234" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqualStrings("netwox", options.password);
            try std.testing.expectEqualStrings(".", options.rootdir);
            try std.testing.expectEqual(@as(u32, 60), options.timeout_sec);
        },
    }
}

// spec `t093_serve_mulser`
test "t093_serve_mulser" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const server_random_1 = sequence32(1);
    const server_random_2 = sequence32(33);
    const script_1 = try buildAuthQuitScript(
        t.ctx.allocator,
        server_random_1,
        101,
        "netwox",
    );
    const script_2 = try buildAuthQuitScript(
        t.ctx.allocator,
        server_random_2,
        201,
        "netwox",
    );
    const events_1 = [_]FakeTcpEvent{.{ .data = script_1 }};
    const events_2 = [_]FakeTcpEvent{.{ .data = script_2 }};
    var client_1 = FakeTcpClient.init(t.ctx.allocator, &events_1);
    defer client_1.deinit();
    var client_2 = FakeTcpClient.init(t.ctx.allocator, &events_2);
    defer client_2.deinit();
    const connections = [_]*FakeTcpClient{ &client_1, &client_2 };
    var listener = FakeTcpServer.init(connections[0..]);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    _ = try runRemadmServerWith(
        &t.ctx,
        &.{ "--src-port", "1234" },
        &listener,
        &executor,
        &random_source,
        null,
    );
    try std.testing.expectEqual(@as(usize, 4), client_1.sent.items.len);
    try std.testing.expectEqualSlices(u8, &zero_uint_tlv, client_1.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 40), client_1.sent.items[1].len);
    try std.testing.expectEqualSlices(
        u8,
        &server_random_1,
        client_1.sent.items[1][8..],
    );
    try std.testing.expectEqualSlices(u8, &zero_uint_tlv, client_1.sent.items[2]);
    try std.testing.expectEqualSlices(u8, &zero_uint_tlv, client_1.sent.items[3]);
    try std.testing.expectEqual(@as(usize, 4), client_2.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &server_random_2,
        client_2.sent.items[1][8..],
    );
    try std.testing.expect(client_1.closed);
    try std.testing.expect(client_2.closed);
}

// spec `t093_allowed_clients_reject`
test "t093_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const denied_ip = try IpAddress.parse("192.0.2.10");
    const allowed_ip = try IpAddress.parse("192.0.2.11");
    const server_random = sequence32(1);
    const script = try buildAuthQuitScript(
        t.ctx.allocator,
        server_random,
        51,
        "netwox",
    );
    const allowed_events = [_]FakeTcpEvent{.{ .data = script }};
    var denied = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer denied.deinit();
    denied.peer_ip = denied_ip;
    var allowed = FakeTcpClient.init(
        t.ctx.allocator,
        &allowed_events,
    );
    defer allowed.deinit();
    allowed.peer_ip = allowed_ip;
    const connections = [_]*FakeTcpClient{ &denied, &allowed };
    var listener = FakeTcpServer.init(connections[0..]);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    _ = try runRemadmServerWith(
        &t.ctx,
        &.{ "--src-port", "1234", "--allowed-clients", "192.0.2.11" },
        &listener,
        &executor,
        &random_source,
        null,
    );
    try std.testing.expectEqualStrings(
        "Error 10003 : not allowed\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), denied.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), denied.timeout_requests.items.len);
    try std.testing.expectEqual(@as(usize, 4), allowed.sent.items.len);
}

test "t093_exec_get_put_roundtrip" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const rootdir = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    const remote_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ rootdir, "remote.txt" },
    );
    {
        const file = try std.Io.Dir.cwd().createFile(
            t.ctx.io,
            remote_path,
            .{ .truncate = true },
        );
        defer file.close(t.ctx.io);
        try file.writeStreamingAll(t.ctx.io, "file-content");
    }

    const server_random = sequence32(1);
    var script: std.ArrayList(u8) = .empty;
    try appendAuthPart(
        t.ctx.allocator,
        &script,
        server_random,
        151,
        "netwox",
    );
    try remadm.appendUint32(t.ctx.allocator, &script, remadm.command_exec);
    try remadm.appendBuf(t.ctx.allocator, &script, "\"fake cmd\" arg");
    try remadm.appendUint32(t.ctx.allocator, &script, remadm.command_get);
    try remadm.appendBuf(t.ctx.allocator, &script, "remote.txt");
    try remadm.appendUint32(t.ctx.allocator, &script, remadm.command_put);
    try remadm.appendBuf(t.ctx.allocator, &script, "uploaded.txt");
    try remadm.appendBuf(t.ctx.allocator, &script, "upload-data");
    try remadm.appendBuf(t.ctx.allocator, &script, &.{});
    try remadm.appendUint32(t.ctx.allocator, &script, remadm.err_ok);
    try remadm.appendUint32(t.ctx.allocator, &script, remadm.command_quit);
    const script_owned = try script.toOwnedSlice(t.ctx.allocator);
    const events = [_]FakeTcpEvent{.{ .data = script_owned }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var executor = FakeExecutor{
        .allocator = t.ctx.allocator,
        .output = "exec-out\n",
        .exit_code = 7,
    };
    defer executor.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };
    const args = [_][]const u8{
        "--src-port",
        "1234",
        "--rootdir",
        rootdir,
    };

    _ = try runRemadmServerWith(
        &t.ctx,
        &args,
        &listener,
        &executor,
        &random_source,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), executor.commands.items.len);
    try std.testing.expectEqualStrings(
        "\"fake cmd\" arg",
        executor.commands.items[0],
    );
    try std.testing.expectEqual(@as(usize, 17), client.sent.items.len);
    const uploaded_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ rootdir, "uploaded.txt" },
    );
    const uploaded = try std.Io.Dir.cwd().openFile(
        t.ctx.io,
        uploaded_path,
        .{},
    );
    defer uploaded.close(t.ctx.io);
    var uploaded_buffer: [32]u8 = undefined;
    const uploaded_len = try uploaded.readStreaming(
        t.ctx.io,
        &.{&uploaded_buffer},
    );
    try std.testing.expectEqualStrings(
        "upload-data",
        uploaded_buffer[0..uploaded_len],
    );
}

test "t093_cypher_handshake_and_encrypted_quit" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const server_random_1 = sequence32(1);
    const server_random_2 = sequence32(33);
    const server_random_3 = sequence32(65);
    const client_random_1 = sequence32(101);
    const client_random_2 = sequence32(151);
    const client_random_3 = sequence32(201);
    var plaintext: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(
        t.ctx.allocator,
        &plaintext,
        remadm.command_auth,
    );
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &client_random_1);
    const auth_hash = remadm.computeAuthHash(
        &client_random_1,
        &server_random_1,
        "netwox",
    );
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &auth_hash);
    try remadm.appendUint32(
        t.ctx.allocator,
        &plaintext,
        remadm.command_cypher,
    );
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &client_random_2);
    try remadm.appendBuf(t.ctx.allocator, &plaintext, &client_random_3);

    const read_hash = remadm.computeAuthHash(
        &client_random_2,
        &server_random_2,
        "netwox",
    );
    const read_key = try nz_net.dat.xor.deriveKey(
        t.ctx.allocator,
        &read_hash,
        nz_net.dat.xor.default_key_size,
    );
    var quit_plain: std.ArrayList(u8) = .empty;
    try remadm.appendUint32(
        t.ctx.allocator,
        &quit_plain,
        remadm.command_quit,
    );
    var client_write_cipher = try nz_net.dat.xor.Cipher.init(
        t.ctx.allocator,
        read_key,
    );
    client_write_cipher.apply(quit_plain.items);
    const events = [_]FakeTcpEvent{
        .{ .data = plaintext.items },
        .{ .data = quit_plain.items },
    };
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();
    var deterministic = remadm.DeterministicRandom{};
    var random_source = remadm.RandomSource{
        .deterministic = &deterministic,
    };

    _ = try runRemadmServerWith(
        &t.ctx,
        &.{ "--src-port", "1234" },
        &listener,
        &executor,
        &random_source,
        null,
    );
    try std.testing.expectEqual(@as(usize, 8), client.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &zero_uint_tlv,
        client.sent.items[6],
    );
    const write_hash = remadm.computeAuthHash(
        &client_random_3,
        &server_random_3,
        "netwox",
    );
    const write_key = try nz_net.dat.xor.deriveKey(
        t.ctx.allocator,
        &write_hash,
        nz_net.dat.xor.default_key_size,
    );
    const decrypted = try t.ctx.allocator.dupe(
        u8,
        client.sent.items[7],
    );
    var client_read_cipher = try nz_net.dat.xor.Cipher.init(
        t.ctx.allocator,
        write_key,
    );
    client_read_cipher.apply(decrypted);
    try std.testing.expectEqualSlices(
        u8,
        &zero_uint_tlv,
        decrypted,
    );
}
