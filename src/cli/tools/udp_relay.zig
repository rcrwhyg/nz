//! 工具 184：UDP 中继（udp-relay）。
//!
//! 对照 `spec/netwox/transport/184.md` 与 `modules/relay.c`：首个客户端
//! 数据报确定固定客户端并检查允许列表，其后在固定客户端与单后端间转发。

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

/// 工具 184 失败。
pub const UdpRelayError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟监听、IP 选项或底层通道尚未实现。
    NotImplemented,
    /// 监听、连接或转发通道失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

const ClientEndpoint = struct {
    ip: IpAddress,
    port: u16,
};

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
    ) nz_net.err.Error!client_socket.UdpClient {
        return client_socket.openUdpClient(io, .{
            .socket_type = .udp_client,
            .init_mode = .real_easy,
            .remote_ip = server_ip,
            .remote_port = server_port,
        });
    }
};

/// 默认入口：真实 UDP 监听、固定单客户端、单后端中继。
pub fn runUdpRelay(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UdpRelayError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var listener = client_socket.openUdpServer(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| return mapOpenError(open_error, failure);
            defer listener.close();
            try relayWithConnector(
                ctx,
                options,
                &listener,
                RealConnector{},
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 监听器与后端连接器运行（测试/回放）。
pub fn runUdpRelayWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    connector: anytype,
    failure: ?*Fail,
) UdpRelayError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try relayWithConnector(
                ctx,
                options,
                listener,
                connector,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn relayWithConnector(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    connector: anytype,
    failure: ?*Fail,
) UdpRelayError!void {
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

    try relayLoop(ctx, options, listener, &backend, failure);
}

fn relayLoop(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    backend: anytype,
    failure: ?*Fail,
) UdpRelayError!void {
    if (comptime canPollDirect(
        @TypeOf(listener),
        @TypeOf(backend),
    )) {
        return relayPoll(ctx, options, listener, backend, failure);
    }
    return relayRoundRobin(ctx, options, listener, backend, failure);
}

fn canPollDirect(comptime Listener: type, comptime Backend: type) bool {
    return builtin.target.os.tag != .windows and
        Listener == *client_socket.UdpServer and
        Backend == *client_socket.UdpClient;
}

fn relayPoll(
    ctx: *RunCtx,
    options: Options,
    listener: *client_socket.UdpServer,
    backend: *client_socket.UdpClient,
    failure: ?*Fail,
) UdpRelayError!void {
    var poll_fds = [2]std.posix.pollfd{
        .{
            .fd = listener.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        },
        .{
            .fd = backend.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        },
    };
    var client: ?ClientEndpoint = null;
    var buffer: [65535]u8 = undefined;
    while (true) {
        poll_fds[0].revents = 0;
        poll_fds[1].revents = 0;
        const ready = std.posix.poll(&poll_fds, -1) catch {
            setOperationFailure(failure, "UDP relay poll");
            return error.Channel;
        };
        if (ready == 0) continue;
        if ((poll_fds[0].revents & std.posix.POLL.NVAL) != 0 or
            (poll_fds[1].revents & std.posix.POLL.NVAL) != 0)
        {
            setOperationFailure(failure, "UDP relay poll");
            return error.Channel;
        }
        if (poll_fds[0].revents != 0) {
            if (!try processServerDatagram(
                ctx,
                options,
                listener,
                backend,
                &buffer,
                &client,
                failure,
            )) return;
        }
        if (poll_fds[1].revents != 0) {
            _ = try processBackendDatagram(
                options,
                listener,
                backend,
                &buffer,
                &client,
                failure,
            );
        }
    }
}

fn relayRoundRobin(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    backend: anytype,
    failure: ?*Fail,
) UdpRelayError!void {
    var client: ?ClientEndpoint = null;
    var buffer: [65535]u8 = undefined;
    while (!listener.ended()) {
        if (!try processServerDatagram(
            ctx,
            options,
            listener,
            backend,
            &buffer,
            &client,
            failure,
        )) return;
        while (try processBackendDatagram(
            options,
            listener,
            backend,
            &buffer,
            &client,
            failure,
        )) {}
    }
}

fn processServerDatagram(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    backend: anytype,
    buffer: *[65535]u8,
    client: *?ClientEndpoint,
    failure: ?*Fail,
) UdpRelayError!bool {
    const maybe_datagram = listener.receive(buffer, 0) catch |receive_error|
        return mapChannelError(
            receive_error,
            "UDP relay receive",
            failure,
        );
    const datagram = maybe_datagram orelse return true;

    if (client.*) |fixed| {
        if (!fixed.ip.eql(datagram.source) or
            fixed.port != datagram.source_port) return true;
    } else {
        if (options.allowed_clients) |*allowed| {
            if (!allowed.contains(datagram.source)) {
                try writeAddressMessage(
                    ctx,
                    "IP address {s} is not allowed\n",
                    datagram.source,
                    failure,
                );
                return false;
            }
        }
        client.* = .{
            .ip = datagram.source,
            .port = datagram.source_port,
        };
    }

    backend.send(datagram.data) catch |send_error|
        return mapChannelError(send_error, "UDP relay send", failure);
    return true;
}

fn processBackendDatagram(
    options: Options,
    listener: anytype,
    backend: anytype,
    buffer: *[65535]u8,
    client: *const ?ClientEndpoint,
    failure: ?*Fail,
) UdpRelayError!bool {
    const maybe_datagram = backend.receive(buffer, 0) catch |receive_error|
        return mapChannelError(
            receive_error,
            "UDP relay receive",
            failure,
        );
    const datagram = maybe_datagram orelse return false;
    if (!datagram.source.eql(options.server_ip) or
        datagram.source_port != options.server_port) return true;
    const fixed = client.* orelse {
        setOperationFailure(failure, "UDP relay client endpoint");
        return error.Channel;
    };
    listener.sendTo(
        fixed.ip,
        fixed.port,
        datagram.data,
    ) catch |send_error| return mapChannelError(
        send_error,
        "UDP relay send",
        failure,
    );
    return true;
}

fn mapChannelError(
    channel_error: anyerror,
    operation: []const u8,
    failure: ?*Fail,
) UdpRelayError {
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
) UdpRelayError!void {
    const text = address.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(text);
    var message = memfmt.Buf.init(ctx.allocator);
    defer message.deinit();
    message.print(template, .{text}) catch return error.OutOfMemory;
    ctx.stdout.writeAll(message.slice()) catch {
        setOperationFailure(failure, "UDP relay output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "UDP relay output");
        return error.Output;
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) UdpRelayError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP relay listener");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP relay IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_server,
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
) UdpRelayError!ParseOutcome {
    const schema = tool_schemas.tool184Schema();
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
    const meta = tool_schemas.textMetaForTool(184).?;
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
) UdpRelayError!?IpAddress {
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
) UdpRelayError!?EthernetAddress {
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
) UdpRelayError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "UDP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "UDP relay listener");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP relay listener");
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
const FakeUdpClient = client_socket.FakeUdpClient;
const FakeUdpServer = client_socket.FakeUdpServer;
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeResponse = client_socket.FakeResponse;

const relay_arguments = [_][]const u8{
    "--src-port",
    "5353",
    "--server-ip",
    "192.0.2.2",
    "--server-port",
    "53",
};

const FakeUdpBackend = struct {
    state: *FakeUdpClient,

    fn send(self: *FakeUdpBackend, payload: []const u8) nz_net.err.Error!void {
        return self.state.send(payload);
    }

    fn receive(
        self: *FakeUdpBackend,
        buffer: []u8,
        timeout_ms: u32,
    ) nz_net.err.Error!?client_socket.ReceivedDatagram {
        return self.state.receive(buffer, timeout_ms);
    }

    fn close(self: *FakeUdpBackend) void {
        self.state.close();
    }
};

const FakeConnector = struct {
    backend: *FakeUdpClient,
    fail: bool = false,
    last_server_ip: ?IpAddress = null,
    last_server_port: u16 = 0,

    fn connect(
        self: *FakeConnector,
        _: std.Io,
        server_ip: IpAddress,
        server_port: u16,
    ) nz_net.err.Error!FakeUdpBackend {
        self.last_server_ip = server_ip;
        self.last_server_port = server_port;
        if (self.fail) return error.NotAvailable;
        return .{ .state = self.backend };
    }
};

// spec `t184_help_parses`
test "t184_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer listener.deinit();
    var backend = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer backend.deinit();
    var connector = FakeConnector{ .backend = &backend };

    const output = try runUdpRelayWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &connector,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "udp-relay") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t184_udp_first_packet_allow`
test "t184_udp_first_packet_allow" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client = try IpAddress.parse("192.0.2.10");
    const backend_ip = try IpAddress.parse("192.0.2.2");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = client,
        .source_port = 40000,
        .payload = "query",
    }};
    var listener = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer listener.deinit();
    const responses = [_]FakeResponse{.{
        .source = backend_ip,
        .source_port = 53,
        .payload = "answer",
    }};
    var backend = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer backend.deinit();
    var connector = FakeConnector{ .backend = &backend };
    const args = relay_arguments ++ [_][]const u8{
        "--allowed-clients",
        "192.0.2.10",
    };

    _ = try runUdpRelayWith(
        &t.ctx,
        &args,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), backend.sent.items.len);
    try std.testing.expectEqualStrings("query", backend.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 1), listener.sent.items.len);
    const reply = listener.sent.items[0];
    try std.testing.expect(reply.destination.eql(client));
    try std.testing.expectEqual(@as(u16, 40000), reply.destination_port);
    try std.testing.expectEqualStrings("answer", reply.payload);
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expect(
        connector.last_server_ip.?.eql(backend_ip),
    );
    try std.testing.expectEqual(@as(u16, 53), connector.last_server_port);
}

test "t184_udp_first_packet_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const denied = try IpAddress.parse("192.0.2.11");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = denied,
        .source_port = 40001,
        .payload = "query",
    }};
    var listener = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer listener.deinit();
    var backend = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer backend.deinit();
    var connector = FakeConnector{ .backend = &backend };
    const args = relay_arguments ++ [_][]const u8{
        "--allowed-clients",
        "192.0.2.10",
    };

    _ = try runUdpRelayWith(
        &t.ctx,
        &args,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.11 is not allowed\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), backend.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), listener.sent.items.len);
}

test "t184_udp_fixed_client_filters_other_sources" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client = try IpAddress.parse("192.0.2.10");
    const other = try IpAddress.parse("192.0.2.11");
    const backend_ip = try IpAddress.parse("192.0.2.2");
    const incoming = [_]FakeIncomingDatagram{
        .{ .source = client, .source_port = 40000, .payload = "first" },
        .{ .source = other, .source_port = 40001, .payload = "ignored" },
    };
    var listener = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer listener.deinit();
    const responses = [_]FakeResponse{.{
        .source = backend_ip,
        .source_port = 53,
        .payload = "reply",
    }};
    var backend = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer backend.deinit();
    var connector = FakeConnector{ .backend = &backend };

    _ = try runUdpRelayWith(
        &t.ctx,
        &relay_arguments,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), backend.sent.items.len);
    try std.testing.expectEqualStrings("first", backend.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 1), listener.sent.items.len);
    try std.testing.expect(listener.sent.items[0].destination.eql(client));
}

test "t184_udp_filters_backend_source" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client = try IpAddress.parse("192.0.2.10");
    const backend_ip = try IpAddress.parse("192.0.2.2");
    const wrong_backend = try IpAddress.parse("192.0.2.99");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = client,
        .source_port = 40000,
        .payload = "query",
    }};
    var listener = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer listener.deinit();
    const responses = [_]FakeResponse{
        .{
            .source = wrong_backend,
            .source_port = 53,
            .payload = "wrong",
        },
        .{
            .source = backend_ip,
            .source_port = 53,
            .payload = "correct",
        },
    };
    var backend = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer backend.deinit();
    var connector = FakeConnector{ .backend = &backend };

    _ = try runUdpRelayWith(
        &t.ctx,
        &relay_arguments,
        &listener,
        &connector,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), listener.sent.items.len);
    try std.testing.expectEqualStrings(
        "correct",
        listener.sent.items[0].payload,
    );
}
