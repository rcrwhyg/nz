//! 工具 185：TCP 多客户端中继（tcp-mulrelay）。
//!
//! 对照 `spec/netwox/transport/185.md` 与 `modules/relay.c`：监听多个
//! TCP 客户，每个客户独立连接随机选出的后端并持续双向转发。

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

/// 工具 185 失败。
pub const TcpMulRelayError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟监听、IP 选项或底层通道尚未实现。
    NotImplemented,
    /// 监听、连接或轮询失败。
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
    server_ips: []const IpAddress,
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

const SystemRandom = struct {
    io: std.Io,

    fn nextU32(self: *SystemRandom) u32 {
        var bytes: [4]u8 = undefined;
        self.io.random(&bytes);
        return std.mem.readInt(u32, &bytes, .big);
    }
};

const RealSession = struct {
    client: client_socket.TcpClient,
    backend: client_socket.TcpClient,
    dead: bool = false,
};

/// 默认入口：真实 TCP 多客户监听与每连接独立中继。
pub fn runTcpMulRelay(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpMulRelayError![]u8 {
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
            var random = SystemRandom{ .io = ctx.io };
            try relayReal(
                ctx,
                options,
                &listener,
                RealConnector{},
                &random,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn relayReal(
    ctx: *RunCtx,
    options: Options,
    listener: *client_socket.TcpServer,
    connector: RealConnector,
    random: anytype,
    failure: ?*Fail,
) TcpMulRelayError!void {
    var sessions: std.ArrayList(RealSession) = .empty;
    defer {
        for (sessions.items) |*session| {
            session.client.close();
            session.backend.close();
        }
        sessions.deinit(ctx.allocator);
    }
    var poll_fds: std.ArrayList(std.posix.pollfd) = .empty;
    defer poll_fds.deinit(ctx.allocator);
    var buffer: [16 * 1024]u8 = undefined;

    while (true) {
        poll_fds.clearRetainingCapacity();
        poll_fds.append(ctx.allocator, .{
            .fd = listener.listener.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }) catch return error.OutOfMemory;
        for (sessions.items) |session| {
            poll_fds.append(ctx.allocator, .{
                .fd = session.client.stream.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }) catch return error.OutOfMemory;
            poll_fds.append(ctx.allocator, .{
                .fd = session.backend.stream.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }) catch return error.OutOfMemory;
        }
        const polled_sessions = sessions.items.len;
        const ready = std.posix.poll(poll_fds.items, -1) catch {
            setOperationFailure(failure, "TCP multi-relay poll");
            return error.Channel;
        };
        if (ready == 0) continue;
        for (poll_fds.items) |fd| {
            if ((fd.revents & std.posix.POLL.NVAL) != 0) {
                setOperationFailure(failure, "TCP multi-relay poll");
                return error.Channel;
            }
        }

        if (poll_fds.items[0].revents != 0) {
            var maybe_session = try acceptRealSession(
                ctx,
                options,
                listener,
                connector,
                random,
                failure,
            );
            if (maybe_session) |*session| {
                sessions.append(ctx.allocator, session.*) catch {
                    session.client.close();
                    session.backend.close();
                    return error.OutOfMemory;
                };
            }
        }

        for (0..polled_sessions) |index| {
            const session = &sessions.items[index];
            if (session.dead) continue;
            const client_poll = poll_fds.items[1 + index * 2].revents;
            const backend_poll = poll_fds.items[2 + index * 2].revents;
            if (client_poll != 0) {
                if (!try forwardStep(
                    &session.client,
                    &session.backend,
                    &buffer,
                    0,
                )) session.dead = true;
            }
            if (!session.dead and backend_poll != 0) {
                if (!try forwardStep(
                    &session.backend,
                    &session.client,
                    &buffer,
                    0,
                )) session.dead = true;
            }
        }
        removeDeadSessions(RealSession, &sessions);
    }
}

fn acceptRealSession(
    ctx: *RunCtx,
    options: Options,
    listener: *client_socket.TcpServer,
    connector: RealConnector,
    random: anytype,
    failure: ?*Fail,
) TcpMulRelayError!?RealSession {
    var client = listener.accept() catch |accept_error| switch (accept_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP multi-relay accept");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP multi-relay accept");
            return error.Channel;
        },
    };
    errdefer client.close();

    if (!try clientAllowed(
        ctx,
        options,
        client.remoteIp(),
        failure,
    )) {
        client.close();
        return null;
    }

    const backend_ip = selectBackend(options, random);
    var backend = connector.connect(
        ctx.io,
        backend_ip,
        options.server_port,
    ) catch |connect_error| switch (connect_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try writeAddressMessage(
                ctx,
                "Could not connect to {s}\n",
                backend_ip,
                failure,
            );
            client.close();
            return null;
        },
    };
    errdefer backend.close();

    return .{ .client = client, .backend = backend };
}

fn clientAllowed(
    ctx: *RunCtx,
    options: Options,
    maybe_remote_ip: ?IpAddress,
    failure: ?*Fail,
) TcpMulRelayError!bool {
    if (options.allowed_clients) |*allowed| {
        const remote_ip = maybe_remote_ip orelse {
            setOperationFailure(failure, "TCP multi-relay remote address");
            return error.Channel;
        };
        if (!allowed.contains(remote_ip)) {
            try writeAddressMessage(
                ctx,
                "IP address {s} is not allowed\n",
                remote_ip,
                failure,
            );
            return false;
        }
    }
    return true;
}

fn selectBackend(options: Options, random: anytype) IpAddress {
    if (options.server_ips.len == 1) return options.server_ips[0];
    const count: u32 = @intCast(options.server_ips.len);
    const index: usize = @intCast(random.nextU32() % count);
    return options.server_ips[index];
}

fn forwardStep(
    source: anytype,
    destination: anytype,
    buffer: *[16 * 1024]u8,
    timeout_ms: ?u32,
) error{OutOfMemory}!bool {
    const result = source.read(buffer, timeout_ms) catch |read_error|
        switch (read_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
    switch (result) {
        .ended => return false,
        .timeout => return true,
        .data => |bytes| {
            destination.write(bytes) catch |write_error| switch (write_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            return true;
        },
    }
}

fn removeDeadSessions(
    comptime Session: type,
    sessions: *std.ArrayList(Session),
) void {
    var write_index: usize = 0;
    for (sessions.items, 0..) |*session, read_index| {
        if (session.dead) {
            session.client.close();
            session.backend.close();
            continue;
        }
        if (write_index != read_index) {
            sessions.items[write_index] = session.*;
        }
        write_index += 1;
    }
    sessions.shrinkRetainingCapacity(write_index);
}

fn writeAddressMessage(
    ctx: *RunCtx,
    comptime template: []const u8,
    address: IpAddress,
    failure: ?*Fail,
) TcpMulRelayError!void {
    const text = address.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(text);
    var message = memfmt.Buf.init(ctx.allocator);
    defer message.deinit();
    message.print(template, .{text}) catch return error.OutOfMemory;
    ctx.stdout.writeAll(message.slice()) catch {
        setOperationFailure(failure, "TCP multi-relay output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TCP multi-relay output");
        return error.Output;
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TcpMulRelayError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP multi-relay listener");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP multi-relay IP options");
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpMulRelayError!ParseOutcome {
    const schema = tool_schemas.tool185Schema();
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
            var server_set = IpAddressSet.parse(
                ctx.allocator,
                server_text,
            ) catch |set_error| switch (set_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "server-ip", server_text);
                    return error.Parse;
                },
            };
            defer server_set.deinit(ctx.allocator);
            const server_ips = server_set.expandSortedUnique(
                ctx.allocator,
            ) catch |expand_error| switch (expand_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "server-ip", server_text);
                    return error.Parse;
                },
            };
            if (server_ips.len == 0) {
                setInvalid(failure, "server-ip", server_text);
                return error.Parse;
            }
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
                .server_ips = server_ips,
                .server_port = @intCast(server_port_raw),
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(185).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port        listen port (required)");
    try buf.writeAll("\n  -x|--server-ip       backend IP list (required)");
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
) TcpMulRelayError!?IpAddress {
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
) TcpMulRelayError!?EthernetAddress {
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
) TcpMulRelayError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP multi-relay listener");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP multi-relay listener");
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
    "192.0.2.2,192.0.2.3",
    "--server-port",
    "9000",
};

const ConnectorCall = struct {
    server_ip: IpAddress,
    server_port: u16,
};

const ReplayConnector = struct {
    allocator: std.mem.Allocator,
    backends: []const *FakeTcpClient,
    next_backend: usize = 0,
    calls: std.ArrayList(ConnectorCall) = .empty,

    fn connect(
        self: *ReplayConnector,
        _: std.Io,
        server_ip: IpAddress,
        server_port: u16,
    ) nz_net.err.Error!FakeTcpConnection {
        self.calls.append(self.allocator, .{
            .server_ip = server_ip,
            .server_port = server_port,
        }) catch return error.OutOfMemory;
        if (self.next_backend >= self.backends.len) {
            return error.NotAvailable;
        }
        const backend = self.backends[self.next_backend];
        self.next_backend += 1;
        return .{ .state = backend };
    }

    fn deinit(self: *ReplayConnector) void {
        self.calls.deinit(self.allocator);
    }
};

const ReplaySession = struct {
    client: FakeTcpConnection,
    backend: FakeTcpConnection,
    dead: bool = false,
};

const FixedSequenceRandom = struct {
    values: []const u32,
    index: usize = 0,
    last: u32 = 0,

    fn nextU32(self: *FixedSequenceRandom) u32 {
        if (self.index < self.values.len) {
            self.last = self.values[self.index];
            self.index += 1;
        }
        return self.last;
    }
};

fn runReplay(
    ctx: *RunCtx,
    options: Options,
    listener: *FakeTcpServer,
    connector: *ReplayConnector,
    random: anytype,
    failure: ?*Fail,
) TcpMulRelayError!void {
    var sessions: std.ArrayList(ReplaySession) = .empty;
    defer sessions.deinit(ctx.allocator);

    while (true) {
        var client = listener.accept() catch |accept_error| switch (accept_error) {
            error.DataEnded => break,
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setOperationFailure(failure, "TCP multi-relay accept");
                return error.Channel;
            },
        };
        const allowed = clientAllowed(
            ctx,
            options,
            client.remoteIp(),
            failure,
        ) catch |allowed_error| {
            client.close();
            return allowed_error;
        };
        if (!allowed) {
            client.close();
            continue;
        }
        const backend_ip = selectBackend(options, random);
        var backend = connector.connect(
            ctx.io,
            backend_ip,
            options.server_port,
        ) catch |connect_error| switch (connect_error) {
            error.OutOfMemory => {
                client.close();
                return error.OutOfMemory;
            },
            else => {
                writeAddressMessage(
                    ctx,
                    "Could not connect to {s}\n",
                    backend_ip,
                    failure,
                ) catch |message_error| {
                    client.close();
                    return message_error;
                };
                client.close();
                continue;
            },
        };
        sessions.append(ctx.allocator, .{
            .client = client,
            .backend = backend,
        }) catch {
            client.close();
            backend.close();
            return error.OutOfMemory;
        };
    }

    var buffer: [16 * 1024]u8 = undefined;
    while (sessions.items.len != 0) {
        for (sessions.items) |*session| {
            if (session.dead) continue;
            if (!try forwardStep(
                &session.client,
                &session.backend,
                &buffer,
                0,
            )) session.dead = true;
        }
        for (sessions.items) |*session| {
            if (session.dead) continue;
            if (!try forwardStep(
                &session.backend,
                &session.client,
                &buffer,
                0,
            )) session.dead = true;
        }
        removeDeadSessions(ReplaySession, &sessions);
    }
}

// spec `t185_help_parses`
test "t185_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runTcpMulRelay(&t.ctx, &.{"--help"}, null);
    defer t.ctx.allocator.free(output);
    try std.testing.expect(std.mem.indexOf(u8, output, "tcp-mulrelay") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--server-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t185_server_ip_list`
test "t185_server_ip_list" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &relay_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(usize, 2), options.server_ips.len);
    try std.testing.expect(options.server_ips[0].eql(
        try IpAddress.parse("192.0.2.2"),
    ));
    try std.testing.expect(options.server_ips[1].eql(
        try IpAddress.parse("192.0.2.3"),
    ));

    const empty_list = [_][]const u8{
        "--src-port",
        "8080",
        "--server-ip",
        "all",
        "--server-port",
        "9000",
    };
    try std.testing.expectError(
        error.Parse,
        parseOptions(&t.ctx, &empty_list, null),
    );
}

// spec `t185_random_backend`
test "t185_random_backend" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const ended = [_]FakeTcpEvent{.ended};
    var client1 = FakeTcpClient.init(t.ctx.allocator, &ended);
    defer client1.deinit();
    var client2 = FakeTcpClient.init(t.ctx.allocator, &ended);
    defer client2.deinit();
    var backend1 = FakeTcpClient.init(t.ctx.allocator, &ended);
    defer backend1.deinit();
    var backend2 = FakeTcpClient.init(t.ctx.allocator, &ended);
    defer backend2.deinit();
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(&connections);
    const backends = [_]*FakeTcpClient{ &backend1, &backend2 };
    var connector = ReplayConnector{
        .allocator = t.ctx.allocator,
        .backends = &backends,
    };
    defer connector.deinit();
    var random = FixedSequenceRandom{ .values = &.{ 1, 0 } };
    const parsed = try parseOptions(&t.ctx, &relay_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };

    try runReplay(
        &t.ctx,
        options,
        &listener,
        &connector,
        &random,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), connector.calls.items.len);
    try std.testing.expect(connector.calls.items[0].server_ip.eql(
        try IpAddress.parse("192.0.2.3"),
    ));
    try std.testing.expect(connector.calls.items[1].server_ip.eql(
        try IpAddress.parse("192.0.2.2"),
    ));
}

// spec `t185_concurrent_relays`
test "t185_concurrent_relays" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client1_events = [_]FakeTcpEvent{
        .{ .data = "client-one" },
        .ended,
    };
    const client2_events = [_]FakeTcpEvent{
        .{ .data = "client-two" },
        .ended,
    };
    const backend1_events = [_]FakeTcpEvent{
        .{ .data = "reply-one" },
        .ended,
    };
    const backend2_events = [_]FakeTcpEvent{
        .{ .data = "reply-two" },
        .ended,
    };
    var client1 = FakeTcpClient.init(t.ctx.allocator, &client1_events);
    defer client1.deinit();
    var client2 = FakeTcpClient.init(t.ctx.allocator, &client2_events);
    defer client2.deinit();
    var backend1 = FakeTcpClient.init(t.ctx.allocator, &backend1_events);
    defer backend1.deinit();
    var backend2 = FakeTcpClient.init(t.ctx.allocator, &backend2_events);
    defer backend2.deinit();
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(&connections);
    const backends = [_]*FakeTcpClient{ &backend1, &backend2 };
    var connector = ReplayConnector{
        .allocator = t.ctx.allocator,
        .backends = &backends,
    };
    defer connector.deinit();
    var random = FixedSequenceRandom{ .values = &.{ 0, 1 } };
    const parsed = try parseOptions(&t.ctx, &relay_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };

    try runReplay(
        &t.ctx,
        options,
        &listener,
        &connector,
        &random,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), backend1.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), backend2.sent.items.len);
    try std.testing.expectEqualStrings(
        "client-one",
        backend1.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "client-two",
        backend2.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "reply-one",
        client1.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "reply-two",
        client2.sent.items[0],
    );
}
