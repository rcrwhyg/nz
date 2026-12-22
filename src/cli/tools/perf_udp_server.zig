//! 工具 157：性能测量 UDP 服务端（perf-udp-server）。
//!
//! 对照 `spec/netwox/transport/157.md`、`tools/000157.c` 与
//! `modules/perf.c`：首个 UDP 数据报来源成为固定对端，其后复用
//! `net.perf.serve` 完成 HELLO/DATA/BYE/BYEACK 流程。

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
const AddressFamily = client_socket.AddressFamily;
const perf = nz_net.net.perf;

/// 工具 157 失败。
pub const PerfUdpServerError = perf.Error || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
};

const Options = struct {
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 将 UDP 服务端首个来源固定为唯一对端，并适配 perf 流式读写接口。
fn DatagramPeer(comptime Server: type) type {
    return struct {
        io: std.Io,
        server: Server,
        peer_ip: ?IpAddress = null,
        peer_port: u16 = 0,

        pub fn write(self: *@This(), bytes: []const u8) nz_net.err.Error!void {
            const peer_ip = self.peer_ip orelse
                return error.InvalidParameter;
            if (self.peer_port == 0) return error.InvalidParameter;
            return self.server.sendTo(peer_ip, self.peer_port, bytes);
        }

        pub fn read(
            self: *@This(),
            buffer: []u8,
            timeout_ms: ?u32,
        ) nz_net.err.Error!client_socket.TcpReadResult {
            const timeout = timeout_ms orelse std.math.maxInt(u32);
            const deadline = std.Io.Clock.Timestamp.fromNow(self.io, .{
                .clock = .awake,
                .raw = std.Io.Duration.fromMilliseconds(timeout),
            });
            while (true) {
                const remaining =
                    deadline.durationFromNow(self.io).raw.nanoseconds;
                const wait_ms: u32 = if (remaining <= 0)
                    0
                else
                    @intCast(@min(
                        @divCeil(remaining, @as(i96, std.time.ns_per_ms)),
                        @as(i96, std.math.maxInt(u32)),
                    ));
                const received = (try self.server.receive(
                    buffer,
                    wait_ms,
                )) orelse return .timeout;
                if (self.peer_ip) |peer_ip| {
                    if (peer_ip.eql(received.source) and
                        self.peer_port == received.source_port)
                    {
                        return .{ .data = received.data };
                    }
                } else {
                    if (received.source_port == 0) return .timeout;
                    self.peer_ip = received.source;
                    self.peer_port = received.source_port;
                    return .{ .data = received.data };
                }
                if (remaining <= 0) return .timeout;
            }
        }
    };
}

/// 默认入口：真实 UDP 性能服务端。
pub fn runPerfUdpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PerfUdpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var server = client_socket.openUdpServer(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer server.close();
            try serveOne(ctx, &server, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 服务端运行（测试/回放）。
pub fn runPerfUdpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    failure: ?*Fail,
) PerfUdpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serveOne(ctx, server, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn serveOne(
    ctx: *RunCtx,
    server: anytype,
    failure: ?*Fail,
) PerfUdpServerError!void {
    var peer = DatagramPeer(@TypeOf(server)){
        .io = ctx.io,
        .server = server,
    };
    perf.serve(ctx.allocator, ctx.io, &peer) catch |perf_error|
        return mapPerfError(perf_error, failure);
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) PerfUdpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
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
) PerfUdpServerError!ParseOutcome {
    const schema = tool_schemas.tool157Schema();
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
            return .{ .options = .{
                .source_ip = try parseOptionalIp(values, failure),
                .source_port = @intCast(source_port_raw),
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(values, failure),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(157).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listen port (required)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -t|--iptype        ip4 or ip6 when src-ip unset (advanced, default: ip4)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    failure: ?*Fail,
) PerfUdpServerError!?IpAddress {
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
) PerfUdpServerError!?EthernetAddress {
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
) PerfUdpServerError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "UDP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "UDP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP server socket");
            return error.Channel;
        },
    };
}

fn mapPerfError(
    perf_error: perf.Error,
    failure: ?*Fail,
) PerfUdpServerError {
    return switch (perf_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "perf protocol");
            return error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, "perf protocol");
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "perf timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "perf channel");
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
const FakeUdpServer = client_socket.FakeUdpServer;
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;

const server_arguments = [_][]const u8{
    "--src-port",
    "5001",
};

fn expectBye(frame: []const u8, num_data_sent: u32) !void {
    try std.testing.expectEqual(@as(usize, 12), frame.len);
    try std.testing.expectEqual(
        @as(u32, 12),
        std.mem.readInt(u32, frame[0..4], .big),
    );
    try std.testing.expectEqual(
        @as(u32, 3),
        std.mem.readInt(u32, frame[4..8], .big),
    );
    try std.testing.expectEqual(
        num_data_sent,
        std.mem.readInt(u32, frame[8..12], .big),
    );
}

// spec `t157_help_parses`
test "t157_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var server = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer server.deinit();

    const output = try runPerfUdpServerWith(
        &t.ctx,
        &.{"--help"},
        &server,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "perf-udp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--iptype") != null);
}

// spec `t157_udp_perf_handshake`
test "t157_udp_perf_handshake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client = try IpAddress.parse("192.0.2.10");
    const hello = try perf.encode(t.ctx.allocator, .{ .hello = .{
        .version = 1,
        .duration_ms = 1,
        .data_size = 24,
    } });
    defer t.ctx.allocator.free(hello);
    const bye_ack = try perf.encode(t.ctx.allocator, .bye_ack);
    defer t.ctx.allocator.free(bye_ack);
    const incoming = [_]FakeIncomingDatagram{
        .{ .source = client, .source_port = 40000, .payload = hello },
        .{ .source = client, .source_port = 40000, .payload = bye_ack },
    };
    var server = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer server.deinit();

    const output = try runPerfUdpServerWith(
        &t.ctx,
        &server_arguments,
        &server,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expect(server.sent.items.len >= 2);
    for (server.sent.items) |datagram| {
        try std.testing.expect(datagram.destination.eql(client));
        try std.testing.expectEqual(@as(u16, 40000), datagram.destination_port);
    }
    for (server.sent.items[0 .. server.sent.items.len - 1]) |datagram| {
        const frame = datagram.payload;
        try std.testing.expectEqual(@as(usize, 24), frame.len);
        try std.testing.expectEqual(
            @as(u32, 24),
            std.mem.readInt(u32, frame[0..4], .big),
        );
        try std.testing.expectEqual(
            @as(u32, 2),
            std.mem.readInt(u32, frame[4..8], .big),
        );
        try std.testing.expectEqual(
            @as(u32, 0),
            std.mem.readInt(u32, frame[16..20], .big),
        );
        try std.testing.expectEqual(
            @as(u32, 0),
            std.mem.readInt(u32, frame[20..24], .big),
        );
    }
    const bye = server.sent.items[server.sent.items.len - 1].payload;
    try expectBye(
        bye,
        @intCast(server.sent.items.len - 1),
    );
}

test "t157_udp_server_filters_other_peers" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client = try IpAddress.parse("192.0.2.10");
    const other = try IpAddress.parse("192.0.2.20");
    const hello = try perf.encode(t.ctx.allocator, .{ .hello = .{
        .version = 1,
        .duration_ms = 1,
        .data_size = 24,
    } });
    defer t.ctx.allocator.free(hello);
    const bye_ack = try perf.encode(t.ctx.allocator, .bye_ack);
    defer t.ctx.allocator.free(bye_ack);
    const incoming = [_]FakeIncomingDatagram{
        .{ .source = client, .source_port = 40000, .payload = hello },
        .{ .source = other, .source_port = 40001, .payload = bye_ack },
    };
    var server = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer server.deinit();

    try std.testing.expectError(
        error.Timeout,
        runPerfUdpServerWith(
            &t.ctx,
            &server_arguments,
            &server,
            null,
        ),
    );
    for (server.sent.items) |datagram| {
        try std.testing.expect(datagram.destination.eql(client));
        try std.testing.expectEqual(@as(u16, 40000), datagram.destination_port);
    }
}
