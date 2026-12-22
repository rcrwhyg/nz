//! 工具 183：TCP 中继（tcp-relay）。
//!
//! 对照 `spec/netwox/transport/183.md` 与 `modules/relay.c`：监听一个
//! 客户连接，检查允许列表，再连接单个后端并双向转发直至任一侧结束。

const std = @import("std");
const builtin = @import("builtin");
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

/// 工具 183 失败。
pub const TcpRelayError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟监听、IP 选项或底层通道尚未实现。
    NotImplemented,
    /// 监听、连接或转发通道失败。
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
    server_ip: IpAddress,
    server_port: u16,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const RealConnector = struct {
    fn connect(
        _: @This(),
        io: std.Io,
        server_ip: IpAddress,
        server_port: u16,
    ) nz_net.err.Error!client_socket.TcpClient {
        return client_socket.openTcpClient(io, .{
            .socket_type = .tcp_client,
            .init_mode = .real_easy,
            .remote_ip = server_ip,
            .remote_port = server_port,
        });
    }
};

/// 默认入口：真实 TCP 监听、单客户、单后端中继。
pub fn runTcpRelay(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpRelayError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var listener = client_socket.openTcpServer(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| return mapOpenError(open_error, failure);
            defer listener.close();
            try serveOne(ctx, options, &listener, RealConnector{}, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入监听器与后端连接器运行（测试/回放）。
pub fn runTcpRelayWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    connector: anytype,
    failure: ?*Fail,
) TcpRelayError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serveOne(ctx, options, listener, connector, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn serveOne(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    connector: anytype,
    failure: ?*Fail,
) TcpRelayError!void {
    var client = listener.accept() catch |accept_error| switch (accept_error) {
        error.DataEnded => return,
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP relay accept");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP relay accept");
            return error.Channel;
        },
    };
    defer client.close();

    if (options.allowed_clients) |*allowed| {
        const remote_ip = client.remoteIp() orelse {
            setOperationFailure(failure, "TCP relay remote address");
            return error.Channel;
        };
        if (!allowed.contains(remote_ip)) {
            try writeAddressMessage(
                ctx,
                "IP address {s} is not allowed\n",
                remote_ip,
                failure,
            );
            return;
        }
    }

    var backend = connector.connect(
        ctx.io,
        options.server_ip,
        options.server_port,
    ) catch |connect_error| switch (connect_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try writeAddressMessage(
                ctx,
                "Could not connect to {s}\n",
                options.server_ip,
                failure,
            );
            return;
        },
    };
    defer backend.close();

    try relayConnections(&client, &backend, failure);
}

fn relayConnections(
    client: anytype,
    backend: anytype,
    failure: ?*Fail,
) TcpRelayError!void {
    if (comptime canPollDirect(
        @TypeOf(client),
        @TypeOf(backend),
    )) {
        return relayPoll(client, backend, failure);
    }
    return relayRoundRobin(client, backend, failure);
}

fn canPollDirect(comptime Client: type, comptime Backend: type) bool {
    return builtin.target.os.tag != .windows and
        Client == *client_socket.TcpClient and
        Backend == *client_socket.TcpClient;
}

fn relayPoll(
    client: *client_socket.TcpClient,
    backend: *client_socket.TcpClient,
    failure: ?*Fail,
) TcpRelayError!void {
    var poll_fds = [2]std.posix.pollfd{
        .{
            .fd = client.stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        },
        .{
            .fd = backend.stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        },
    };
    var buffer: [16 * 1024]u8 = undefined;
    while (true) {
        poll_fds[0].revents = 0;
        poll_fds[1].revents = 0;
        const ready = std.posix.poll(&poll_fds, -1) catch {
            setOperationFailure(failure, "TCP relay poll");
            return error.Channel;
        };
        if (ready == 0) continue;
        if ((poll_fds[0].revents & std.posix.POLL.NVAL) != 0 or
            (poll_fds[1].revents & std.posix.POLL.NVAL) != 0)
        {
            setOperationFailure(failure, "TCP relay poll");
            return error.Channel;
        }
        if (poll_fds[0].revents != 0) {
            if (try forwardOnce(
                client,
                backend,
                &buffer,
                0,
                failure,
            )) return;
        }
        if (poll_fds[1].revents != 0) {
            if (try forwardOnce(
                backend,
                client,
                &buffer,
                0,
                failure,
            )) return;
        }
    }
}

fn relayRoundRobin(
    client: anytype,
    backend: anytype,
    failure: ?*Fail,
) TcpRelayError!void {
    var buffer: [16 * 1024]u8 = undefined;
    while (true) {
        if (try forwardOnce(
            client,
            backend,
            &buffer,
            0,
            failure,
        )) return;
        if (try forwardOnce(
            backend,
            client,
            &buffer,
            0,
            failure,
        )) return;
    }
}

fn forwardOnce(
    source: anytype,
    destination: anytype,
    buffer: *[16 * 1024]u8,
    timeout_ms: ?u32,
    failure: ?*Fail,
) TcpRelayError!bool {
    const result = source.read(buffer, timeout_ms) catch |read_error|
        return mapChannelError(read_error, "TCP relay read", failure);
    switch (result) {
        .ended => return true,
        .timeout => return false,
        .data => |bytes| {
            destination.write(bytes) catch |write_error|
                return mapChannelError(
                    write_error,
                    "TCP relay write",
                    failure,
                );
            return false;
        },
    }
}

fn mapChannelError(
    channel_error: anyerror,
    operation: []const u8,
    failure: ?*Fail,
) TcpRelayError {
    if (channel_error == error.OutOfMemory) return error.OutOfMemory;
    if (channel_error == error.NotImplemented) {
        setNotImplemented(failure, operation);
        return error.NotImplemented;
    }
    setOperationFailure(failure, operation);
    return error.Channel;
}

fn writeAddressMessage(
    ctx: *RunCtx,
    comptime template: []const u8,
    address: IpAddress,
    failure: ?*Fail,
) TcpRelayError!void {
    const text = address.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(text);
    var message = memfmt.Buf.init(ctx.allocator);
    defer message.deinit();
    message.print(template, .{text}) catch return error.OutOfMemory;
    ctx.stdout.writeAll(message.slice()) catch {
        setOperationFailure(failure, "TCP relay output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TCP relay output");
        return error.Output;
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TcpRelayError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP relay listener");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP relay IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_server,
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpRelayError!ParseOutcome {
    const schema = tool_schemas.tool183Schema();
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
            const source_port_raw = values.getU32('P').?;
            if (source_port_raw > std.math.maxInt(u16)) {
                setInvalid(failure, "src-port", "expected 0-65535");
                return error.Parse;
            }
            const server_port_raw = values.getU32('X').?;
            if (server_port_raw > std.math.maxInt(u16)) {
                setInvalid(failure, "server-port", "expected 0-65535");
                return error.Parse;
            }
            const server_text = values.getString('x').?;
            const server_ip = IpAddress.parse(server_text) catch {
                setInvalid(failure, "server-ip", server_text);
                return error.Parse;
            };
            const iptype = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype);
                    return error.Parse;
                };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(ctx.allocator, text) catch |set_error|
                    switch (set_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            setInvalid(failure, "allowed-clients", text);
                            return error.Parse;
                        },
                    };
                break :blk set;
            } else null;
            return .{ .options = .{
                .source_ip = try parseOptionalIp(values, failure),
                .source_port = @intCast(source_port_raw),
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(values, failure),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .server_ip = server_ip,
                .server_port = @intCast(server_port_raw),
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(183).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port        listen port (required)");
    try buf.writeAll("\n  -x|--server-ip       backend IP address (required)");
    try buf.writeAll("\n  -X|--server-port     backend port (required)");
    try buf.writeAll("\n  -c|--allowed-clients clients allowed to connect (advanced, default: all)");
    try buf.writeAll("\n  -I|--src-ip          source IP address (advanced)");
    try buf.writeAll("\n  -d|--device          virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth         source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts         IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts         IPv6 extensions (advanced)");
    try buf.writeAll("\n  -t|--iptype          ip4 or ip6 when src-ip unset (advanced, default: ip4)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    failure: ?*Fail,
) TcpRelayError!?IpAddress {
    if (!values.isset('I')) return null;
    const text = values.getString('I').?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, "src-ip", text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    failure: ?*Fail,
) TcpRelayError!?EthernetAddress {
    if (!values.isset('E')) return null;
    const text = values.getString('E').?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, "src-eth", text);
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
) TcpRelayError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP relay listener");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP relay listener");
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

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpConnection = client_socket.FakeTcpConnection;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

const relay_arguments = [_][]const u8{
    "--src-port",
    "8080",
    "--server-ip",
    "192.0.2.2",
    "--server-port",
    "9000",
};

const ConnectorCall = struct {
    server_ip: IpAddress,
    server_port: u16,
};

const FakeConnector = struct {
    allocator: std.mem.Allocator,
    backend: *FakeTcpClient,
    calls: std.ArrayList(ConnectorCall) = .empty,
    fail: bool = false,

    fn connect(
        self: *FakeConnector,
        _: std.Io,
        server_ip: IpAddress,
        server_port: u16,
    ) nz_net.err.Error!FakeTcpConnection {
        self.calls.append(self.allocator, .{
            .server_ip = server_ip,
            .server_port = server_port,
        }) catch return error.OutOfMemory;
        if (self.fail) return error.NotAvailable;
        return .{ .state = self.backend };
    }

    fn deinit(self: *FakeConnector) void {
        self.calls.deinit(self.allocator);
    }
};

fn setClientPeer(client: *FakeTcpClient, text: []const u8) !void {
    client.peer_ip = try IpAddress.parse(text);
}

fn joinSent(
    allocator: std.mem.Allocator,
    client: *FakeTcpClient,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (client.sent.items) |part| try out.appendSlice(allocator, part);
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

// spec `t183_help_parses`
test "t183_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var backend = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer backend.deinit();
    var connector = FakeConnector{
        .allocator = t.ctx.allocator,
        .backend = &backend,
    };
    defer connector.deinit();

    const output = try runTcpRelayWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &connector,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tcp-relay") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t183_forwards_tcp`
test "t183_forwards_tcp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_events = [_]FakeTcpEvent{
        .{ .data = "hello relay" },
        .ended,
    };
    const backend_events = [_]FakeTcpEvent{
        .{ .data = "backend reply" },
        .ended,
    };
    var client = FakeTcpClient.init(t.ctx.allocator, &client_events);
    defer client.deinit();
    var backend = FakeTcpClient.init(t.ctx.allocator, &backend_events);
    defer backend.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var connector = FakeConnector{
        .allocator = t.ctx.allocator,
        .backend = &backend,
    };
    defer connector.deinit();

    _ = try runTcpRelayWith(
        &t.ctx,
        &relay_arguments,
        &listener,
        &connector,
        null,
    );
    const sent_to_backend = try joinSent(t.ctx.allocator, &backend);
    defer t.ctx.allocator.free(sent_to_backend);
    const sent_to_client = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(sent_to_client);
    try std.testing.expectEqualStrings("hello relay", sent_to_backend);
    try std.testing.expectEqualStrings("backend reply", sent_to_client);
}

// spec `t183_allowed_clients_rejects`
test "t183_allowed_clients_rejects" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    try setClientPeer(&client, "192.0.2.10");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var backend = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer backend.deinit();
    var connector = FakeConnector{
        .allocator = t.ctx.allocator,
        .backend = &backend,
    };
    defer connector.deinit();
    const args = relay_arguments ++ [_][]const u8{
        "--allowed-clients",
        "192.0.2.11",
    };

    _ = try runTcpRelayWith(
        &t.ctx,
        &args,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), connector.calls.items.len);
}

// spec `t183_server_ip_single`
test "t183_server_ip_single" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.ended};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var backend = FakeTcpClient.init(t.ctx.allocator, &events);
    defer backend.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var connector = FakeConnector{
        .allocator = t.ctx.allocator,
        .backend = &backend,
    };
    defer connector.deinit();

    _ = try runTcpRelayWith(
        &t.ctx,
        &relay_arguments,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), connector.calls.items.len);
    const call = connector.calls.items[0];
    try std.testing.expect(call.server_ip.eql(try IpAddress.parse("192.0.2.2")));
    try std.testing.expectEqual(@as(u16, 9000), call.server_port);

    const list_args = [_][]const u8{
        "--src-port",
        "8080",
        "--server-ip",
        "192.0.2.2,192.0.2.3",
        "--server-port",
        "9000",
    };
    try std.testing.expectError(
        error.Parse,
        parseOptions(&t.ctx, &list_args, null),
    );
}

test "t183_connect_failure_prints_address" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.ended};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var backend = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer backend.deinit();
    var connector = FakeConnector{
        .allocator = t.ctx.allocator,
        .backend = &backend,
        .fail = true,
    };
    defer connector.deinit();

    _ = try runTcpRelayWith(
        &t.ctx,
        &relay_arguments,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqualStrings(
        "Could not connect to 192.0.2.2\n",
        t.stdoutText(),
    );
}
