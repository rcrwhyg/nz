//! 工具 195：IDENT 多客户服务端（ident-server）。
//!
//! 对照 `spec/netwox/ident/195.md`、`tools/000195.c` 与
//! `modules/ident/identserver.c`：监听 TCP/113（可由 `--src-port` 覆盖），
//! 按可选 `--allowed-clients` 过滤对端 IP；读取一行查询后把它原样拼上
//! `:USERID:UNIX:<username>\r\n`，或未给用户名时拼上
//! `:ERROR:HIDDEN-USER\r\n` 回写。测试注入假 TCP 服务端。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;

const default_ident_port: u16 = 113;
const default_timeout_ms: u32 = 60000;

/// 工具 195 失败。
pub const IdentServerError = error{
    /// 参数解析失败。
    Parse,
    /// 底层通道或平台不支持。
    Unsupported,
    /// TCP 监听或接受连接失败。
    Channel,
    /// 服务端输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    username: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 多客户监听。
pub fn runIdentServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const info = buildSockInfo(options);
            var server = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return IdentServerError.Parse;
                },
                error.NotImplemented => {
                    setUnsupported(failure, "TCP server");
                    return IdentServerError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "TCP mulser socket", null);
                    return IdentServerError.Channel;
                },
            };
            defer server.close();
            try serve(ctx, options, &server, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 TCP 服务端运行（测试/回放）。
pub fn runIdentServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    failure: ?*Fail,
) IdentServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try serve(ctx, options, server, failure);
            return ctx.allocator.dupe(u8, "");
        },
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
    server: anytype,
    failure: ?*Fail,
) IdentServerError!void {
    const AcceptResult = @TypeOf(server.accept());
    const Transport = switch (@typeInfo(AcceptResult)) {
        .error_union => |info| info.payload,
        else => AcceptResult,
    };
    var output_mutex: std.Io.Mutex = .init;
    var group: std.Io.Group = .init;
    var failure_code = std.atomic.Value(u8).init(0);

    const Worker = struct {
        fn run(
            worker_ctx: *RunCtx,
            worker_options: Options,
            transport: Transport,
            mutex: *std.Io.Mutex,
            shared_failure: *std.atomic.Value(u8),
        ) void {
            var arena = std.heap.ArenaAllocator.init(
                std.heap.page_allocator,
            );
            defer arena.deinit();
            var local_ctx = worker_ctx.*;
            local_ctx.allocator = arena.allocator();
            var client = transport;
            defer client.close();
            serveConnection(
                &local_ctx,
                worker_options,
                &client,
                mutex,
            ) catch |worker_error| {
                const code: u8 = switch (worker_error) {
                    error.OutOfMemory => 1,
                    error.Output => 3,
                    else => 2,
                };
                _ = shared_failure.cmpxchgStrong(
                    0,
                    code,
                    .acq_rel,
                    .acquire,
                );
            };
        }
    };

    while (true) {
        const client = server.accept() catch |accept_error| switch (accept_error) {
            error.DataEnded => break,
            error.NotAvailable => continue,
            error.OutOfMemory => {
                group.cancel(ctx.io);
                return error.OutOfMemory;
            },
            else => {
                group.cancel(ctx.io);
                setOperationFailure(failure, "TCP accept");
                return IdentServerError.Channel;
            },
        };
        group.concurrent(
            ctx.io,
            Worker.run,
            .{ ctx, options, client, &output_mutex, &failure_code },
        ) catch {
            Worker.run(
                ctx,
                options,
                client,
                &output_mutex,
                &failure_code,
            );
        };
    }
    group.await(ctx.io) catch {
        setOperationFailure(failure, "IDENT worker");
        return IdentServerError.Channel;
    };
    switch (failure_code.load(.acquire)) {
        0 => return,
        1 => return error.OutOfMemory,
        2 => {
            setOperationFailure(failure, "IDENT connection");
            return IdentServerError.Channel;
        },
        3 => {
            setOperationFailure(failure, "IDENT server output");
            return IdentServerError.Output;
        },
        else => {
            setOperationFailure(failure, "IDENT connection");
            return IdentServerError.Channel;
        },
    }
}

fn serveConnection(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    output_mutex: *std.Io.Mutex,
) IdentServerError!void {
    if (options.allowed_clients) |*allowed| {
        const remote_ip = client.remoteIp() orelse return;
        if (!allowed.contains(remote_ip)) {
            var scratch: std.ArrayList(u8) = .empty;
            defer scratch.deinit(ctx.allocator);
            remote_ip.writeText(
                ctx.allocator,
                &scratch,
            ) catch return error.OutOfMemory;
            output_mutex.lock(ctx.io) catch return error.Output;
            defer output_mutex.unlock(ctx.io);
            ctx.stdout.print(
                "IP address {s} is not allowed\n",
                .{scratch.items},
            ) catch {
                return IdentServerError.Output;
            };
            ctx.stdout.flush() catch {
                return IdentServerError.Output;
            };
            return;
        }
    }

    var line_reader = client_socket.TcpLineReader(@TypeOf(client)).init(
        ctx.allocator,
        client,
    );
    defer line_reader.deinit();
    const read_result = line_reader.readLine(
        ctx.io,
        options.timeout_ms,
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    const request_line = switch (read_result) {
        .line => |line| line,
        .ended, .timeout => return,
    };

    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(ctx.allocator);
    scratch.appendSlice(
        ctx.allocator,
        request_line,
    ) catch return error.OutOfMemory;
    if (options.username.len != 0) {
        scratch.appendSlice(
            ctx.allocator,
            ":USERID:UNIX:",
        ) catch return error.OutOfMemory;
        scratch.appendSlice(
            ctx.allocator,
            options.username,
        ) catch return error.OutOfMemory;
    } else {
        scratch.appendSlice(
            ctx.allocator,
            ":ERROR:HIDDEN-USER",
        ) catch return error.OutOfMemory;
    }
    scratch.appendSlice(
        ctx.allocator,
        "\r\n",
    ) catch return error.OutOfMemory;

    client.write(scratch.items) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentServerError!ParseOutcome {
    const schema = tool_schemas.tool195Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return IdentServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_ident_port,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily = if (std.mem.eql(
                u8,
                iptype_text,
                "ip4",
            ))
                .ip4
            else if (std.mem.eql(u8, iptype_text, "ip6"))
                .ip6
            else {
                setInvalid(failure, "iptype", iptype_text);
                return IdentServerError.Parse;
            };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(
                    ctx.allocator,
                    text,
                ) catch |set_error| switch (set_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setInvalid(failure, "allowed-clients", text);
                        return IdentServerError.Parse;
                    },
                };
                break :blk set;
            } else null;

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .username = values.getString('u') orelse "",
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) IdentServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return IdentServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return IdentServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return IdentServerError.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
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

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject, .platform = true } };
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(195).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listening port (advanced, default: 113)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll("\n  -u|--username      username to reply");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 60000)");
    try buf.writeAll("\n  -c|--allowed-clients  clients allowed to connect (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

// spec `t195_help_parses`
test "t195_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var server = FakeTcpServer.init(&.{});

    const output = try runIdentServerWith(
        &t.ctx,
        &.{"--help"},
        &server,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ident-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--username") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t195_replies_username`
test "t195_replies_username" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const peer = try IpAddress.parse("192.0.2.10");
    const events = [_]FakeTcpEvent{.{ .data = "80,40000\r\n" }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    client.peer_ip = peer;
    var connections = [_]*FakeTcpClient{&client};
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runIdentServerWith(
        &t.ctx,
        &.{ "-u", "alice" },
        &server,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), client.sent.items.len);
    try std.testing.expectEqualStrings(
        "80,40000:USERID:UNIX:alice\r\n",
        client.sent.items[0],
    );
    try std.testing.expect(client.closed);
}

test "t195_hidden_user_when_username_unset" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "80,40000\n" }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var connections = [_]*FakeTcpClient{&client};
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runIdentServerWith(&t.ctx, &.{}, &server, null);
    try std.testing.expectEqualStrings(
        "80,40000:ERROR:HIDDEN-USER\r\n",
        client.sent.items[0],
    );
}

// spec `t195_allowed_clients_reject`
test "t195_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const denied_ip = try IpAddress.parse("192.0.2.10");
    const allowed_ip = try IpAddress.parse("192.0.2.11");
    const denied_events = [_]FakeTcpEvent{.{ .data = "80,40000\r\n" }};
    const allowed_events = [_]FakeTcpEvent{.{ .data = "443,40001\r\n" }};
    var denied = FakeTcpClient.init(t.ctx.allocator, &denied_events);
    defer denied.deinit();
    denied.peer_ip = denied_ip;
    var allowed = FakeTcpClient.init(t.ctx.allocator, &allowed_events);
    defer allowed.deinit();
    allowed.peer_ip = allowed_ip;
    var connections = [_]*FakeTcpClient{ &denied, &allowed };
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runIdentServerWith(
        &t.ctx,
        &.{
            "-u", "alice",
            "-c", "192.0.2.11",
        },
        &server,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), denied.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), denied.timeout_requests.items.len);
    try std.testing.expectEqualStrings(
        "443,40001:USERID:UNIX:alice\r\n",
        allowed.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        t.stdoutText(),
    );
}

test "t195_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 113), options.source_port);
            try std.testing.expectEqual(@as(u32, 60000), options.timeout_ms);
            try std.testing.expectEqual(AddressFamily.ip4, options.address_family);
            try std.testing.expectEqualStrings("", options.username);
            try std.testing.expect(options.allowed_clients == null);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.SocketType.tcp_mulser, info.socket_type);
            try std.testing.expectEqual(client_socket.InitMode.real_easy, info.init_mode);
            try std.testing.expectEqual(@as(u16, 113), info.local_port);
        },
    }
}

test "t195_timeout_ends_session_without_reply" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.timeout};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var connections = [_]*FakeTcpClient{&client};
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runIdentServerWith(&t.ctx, &.{}, &server, null);
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
    try std.testing.expect(client.closed);
}

const ConcurrentIdentState = struct {
    io: std.Io,
    active: std.atomic.Value(usize) = .init(0),
    overlap: std.atomic.Value(bool) = .init(false),
    writes: std.atomic.Value(usize) = .init(0),
    closed: std.atomic.Value(usize) = .init(0),
};

const ConcurrentIdentClient = struct {
    state: *ConcurrentIdentState,
    read_done: bool = false,
    closed: bool = false,

    pub fn read(
        self: *ConcurrentIdentClient,
        buffer: []u8,
        timeout_ms: ?u32,
    ) error{OutOfMemory}!client_socket.TcpReadResult {
        _ = timeout_ms;
        if (self.read_done) return .ended;
        self.read_done = true;
        _ = self.state.active.fetchAdd(1, .acq_rel);
        var attempts: usize = 0;
        while (attempts < 50 and self.state.active.load(.acquire) < 2) : (attempts += 1) {
            self.state.io.sleep(.fromMilliseconds(1), .awake) catch break;
        }
        if (self.state.active.load(.acquire) >= 2) {
            self.state.overlap.store(true, .release);
        }
        _ = self.state.active.fetchSub(1, .acq_rel);
        const line = "80,40000\r\n";
        @memcpy(buffer[0..line.len], line);
        return .{ .data = buffer[0..line.len] };
    }

    pub fn write(
        self: *ConcurrentIdentClient,
        data: []const u8,
    ) error{OutOfMemory}!void {
        if (std.mem.indexOf(u8, data, ":USERID:UNIX:alice\r\n") == null) {
            return error.OutOfMemory;
        }
        _ = self.state.writes.fetchAdd(1, .acq_rel);
    }

    pub fn remoteIp(self: *const ConcurrentIdentClient) ?IpAddress {
        _ = self;
        return null;
    }

    pub fn close(self: *ConcurrentIdentClient) void {
        if (self.closed) return;
        self.closed = true;
        _ = self.state.closed.fetchAdd(1, .acq_rel);
    }
};

const ConcurrentIdentServer = struct {
    state: *ConcurrentIdentState,
    remaining: usize = 2,

    pub fn accept(self: *ConcurrentIdentServer) nz_net.err.Error!ConcurrentIdentClient {
        if (self.remaining == 0) return error.DataEnded;
        self.remaining -= 1;
        return .{ .state = self.state };
    }

    pub fn close(self: *ConcurrentIdentServer) void {
        _ = self;
    }
};

test "t195_serves_clients_concurrently" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var state = ConcurrentIdentState{ .io = t.ctx.io };
    var server = ConcurrentIdentServer{ .state = &state };
    _ = try runIdentServerWith(
        &t.ctx,
        &.{ "--username", "alice" },
        &server,
        null,
    );
    try std.testing.expect(state.overlap.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), state.writes.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), state.closed.load(.acquire));
}

test "t195_invalid_values_and_supported_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var server = FakeTcpServer.init(&.{});
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentServerError.Parse,
        runIdentServerWith(
            &t.ctx,
            &.{ "-P", "70000" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentServerError.Parse,
        runIdentServerWith(
            &t.ctx,
            &.{ "-t", "ipx" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentServerError.Parse,
        runIdentServerWith(
            &t.ctx,
            &.{ "-c", "not-an-ip" },
            &server,
            &failure,
        ),
    );
    const virtual = try parseOptions(&t.ctx, &.{ "-d", "eth0" }, &failure);
    switch (virtual) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(
                client_socket.InitMode.virt,
                buildSockInfo(options).init_mode,
            );
        },
    }
    const options = try parseOptions(&t.ctx, &.{ "-o", "00" }, &failure);
    switch (options) {
        .help => return error.TestUnexpectedResult,
        .options => |parsed_options| {
            try std.testing.expectEqualStrings(
                "00",
                buildSockInfo(parsed_options).ip4_options,
            );
        },
    }
}
