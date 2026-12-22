//! 工具 155：性能测量 TCP 服务端（perf-tcp-server）。
//!
//! 对照 `spec/netwox/transport/155.md`、`tools/000155.c` 与
//! `modules/perf.c`：监听单客户 TCP，收 HELLO 后按请求大小/时长发送
//! DATA，再发送 BYE 并等待 BYEACK。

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

/// 工具 155 失败。
pub const PerfTcpServerError = perf.Error || error{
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

/// 默认入口：真实 TCP 性能服务端。
pub fn runPerfTcpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PerfTcpServerError![]u8 {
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
            try serveOne(ctx, &listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 监听器运行（测试/回放）。
pub fn runPerfTcpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    failure: ?*Fail,
) PerfTcpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serveOne(ctx, listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) PerfTcpServerError!void {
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

fn serveOne(
    ctx: *RunCtx,
    listener: anytype,
    failure: ?*Fail,
) PerfTcpServerError!void {
    var client = listener.accept() catch |accept_error| switch (accept_error) {
        error.DataEnded => return,
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP server accept");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP accept");
            return error.Channel;
        },
    };
    defer client.close();
    perf.serve(ctx.allocator, ctx.io, &client) catch |perf_error|
        return mapPerfError(perf_error, failure);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PerfTcpServerError!ParseOutcome {
    const schema = tool_schemas.tool155Schema();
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
    const meta = tool_schemas.textMetaForTool(155).?;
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
) PerfTcpServerError!?IpAddress {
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
) PerfTcpServerError!?EthernetAddress {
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
) PerfTcpServerError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP server socket");
            return error.Channel;
        },
    };
}

fn mapPerfError(
    perf_error: perf.Error,
    failure: ?*Fail,
) PerfTcpServerError {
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
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

const server_arguments = [_][]const u8{
    "--src-port",
    "5001",
};

fn handshakeWire(allocator: std.mem.Allocator) ![]u8 {
    const hello = try perf.encode(allocator, .{ .hello = .{
        .version = 1,
        .duration_ms = 1,
        .data_size = 24,
    } });
    defer allocator.free(hello);
    const bye_ack = try perf.encode(allocator, .bye_ack);
    defer allocator.free(bye_ack);
    var wire: std.ArrayList(u8) = .empty;
    errdefer wire.deinit(allocator);
    try wire.appendSlice(allocator, hello);
    try wire.appendSlice(allocator, bye_ack);
    return wire.toOwnedSlice(allocator);
}

// spec `t155_help_parses`
test "t155_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});

    const output = try runPerfTcpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "perf-tcp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--iptype") != null);
}

// spec `t155_perf_handshake`
test "t155_perf_handshake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wire = try handshakeWire(t.ctx.allocator);
    const events = [_]FakeTcpEvent{.{ .data = wire }};
    var connection = FakeTcpClient.init(t.ctx.allocator, &events);
    defer connection.deinit();
    const connections = [_]*FakeTcpClient{&connection};
    var listener = FakeTcpServer.init(&connections);

    const output = try runPerfTcpServerWith(
        &t.ctx,
        &server_arguments,
        &listener,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expect(connection.sent.items.len >= 2);
    const bye = connection.sent.items[connection.sent.items.len - 1];
    try std.testing.expectEqual(@as(usize, 12), bye.len);
    try std.testing.expectEqual(@as(u32, 12), std.mem.readInt(u32, bye[0..4], .big));
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, bye[4..8], .big));
    try std.testing.expectEqual(
        @as(u32, @intCast(connection.sent.items.len - 1)),
        std.mem.readInt(u32, bye[8..12], .big),
    );
}

// spec `t155_sends_data_after_hello`
test "t155_sends_data_after_hello" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wire = try handshakeWire(t.ctx.allocator);
    const events = [_]FakeTcpEvent{.{ .data = wire }};
    var connection = FakeTcpClient.init(t.ctx.allocator, &events);
    defer connection.deinit();
    const connections = [_]*FakeTcpClient{&connection};
    var listener = FakeTcpServer.init(&connections);

    _ = try runPerfTcpServerWith(
        &t.ctx,
        &server_arguments,
        &listener,
        null,
    );
    try std.testing.expect(connection.sent.items.len >= 2);
    for (connection.sent.items[0 .. connection.sent.items.len - 1]) |frame| {
        try std.testing.expectEqual(@as(usize, 24), frame.len);
        try std.testing.expectEqual(@as(u32, 24), std.mem.readInt(u32, frame[0..4], .big));
        try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, frame[4..8], .big));
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frame[16..20], .big));
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frame[20..24], .big));
    }
}
