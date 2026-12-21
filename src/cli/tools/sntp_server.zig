//! 工具 181：使用本机时钟应答 SNTP 请求（sntp-server）。
//!
//! 对照 `spec/netwox/sntp/181.md` 与 `tools/000181.c`：监听 UDP 多客户
//! 端口（缺省 123），仅应答版本 1–4 且 mode=client 的 48 字节请求；响应
//! 使用 stratum=1、precision=-6、refid=`LOCL`，并把请求 Transmit Timestamp
//! 原样放入 Originate Timestamp。测试注入假 UDP 服务端和假时钟。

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
const Ntp = nz_net.pkt.ntp;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;

const default_ntp_port: u16 = 123;

/// 工具 181 失败。
pub const SntpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开、接收或发送失败。
    Channel,
    /// SNTP 响应编码失败。
    Encode,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const SystemClock = struct {
    io: std.Io,

    fn nowUnix(self: *const SystemClock) Ntp.UnixTime {
        const now = std.Io.Timestamp.now(self.io, .real);
        if (now.nanoseconds < 0) return .{ .seconds = 0, .nanoseconds = 0 };
        const seconds = @divFloor(now.nanoseconds, std.time.ns_per_s);
        const clamped: u32 = if (seconds > std.math.maxInt(u32))
            std.math.maxInt(u32)
        else
            @intCast(seconds);
        return .{
            .seconds = clamped,
            .nanoseconds = @intCast(@mod(now.nanoseconds, std.time.ns_per_s)),
        };
    }
};

/// 默认入口：真实 UDP 多客户服务端与本机时钟。
pub fn runSntpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SntpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var server = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return SntpServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP server");
                    return SntpServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP server socket", null);
                    return SntpServerError.Channel;
                },
            };
            defer server.close();
            const clock = SystemClock{ .io = ctx.io };
            try serve(ctx, &server, &clock, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 UDP 服务端与时钟运行（测试/回放）。
pub fn runSntpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    clock: anytype,
    failure: ?*Fail,
) SntpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, server, clock, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SntpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return SntpServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return SntpServerError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_mulser,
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
) SntpServerError!ParseOutcome {
    const schema = tool_schemas.tool181Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SntpServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_ntp_port,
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
                return SntpServerError.Parse;
            };

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
            } };
        },
    }
}

fn serve(
    ctx: *RunCtx,
    server: anytype,
    clock: anytype,
    failure: ?*Fail,
) SntpServerError!void {
    var buffer: [65536]u8 = undefined;
    while (true) {
        const received = server.receive(&buffer, 1000) catch |receive_error|
            switch (receive_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP receive");
                    return SntpServerError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP receive");
                    return SntpServerError.Channel;
                },
            };
        const datagram = received orelse {
            if (server.ended()) break;
            continue;
        };
        if (datagram.truncated) continue;

        {
            const request = Ntp.NtpHeader.decode(datagram.data) catch continue;
            if (request.mode != .client) continue;

            const response = try buildResponse(
                ctx.allocator,
                request,
                clock.nowUnix(),
            );
            defer ctx.allocator.free(response);
            server.sendTo(
                datagram.source,
                datagram.source_port,
                response,
            ) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP send");
                    return SntpServerError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP send");
                    return SntpServerError.Channel;
                },
            };
        }
    }
}

fn buildResponse(
    allocator: std.mem.Allocator,
    request: Ntp.NtpHeader,
    now_unix: Ntp.UnixTime,
) SntpServerError![]u8 {
    const now_ntp = Ntp.timestampFromUnix(now_unix) catch
        return SntpServerError.Encode;
    const response = Ntp.NtpHeader{
        .leap_indicator = .normal,
        .version = request.version,
        .mode = .server,
        .stratum = 1,
        .poll = request.poll,
        .precision = -6,
        .root_delay = 0,
        .root_dispersion = 0,
        .reference_id = .{ 'L', 'O', 'C', 'L' },
        .reference_timestamp = now_ntp,
        .originate_timestamp = request.transmit_timestamp,
        .receive_timestamp = now_ntp,
        .transmit_timestamp = now_ntp,
        .extensions = &.{},
    };
    return response.encode(allocator) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SntpServerError.Encode,
    };
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) SntpServerError!u16 {
    if (!values.isset(key)) return default_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SntpServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SntpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SntpServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SntpServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SntpServerError.Parse;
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

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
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
    const meta = tool_schemas.textMetaForTool(181).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      source/listen port (advanced, default: 123)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeUdpServer = client_socket.FakeUdpServer;

const FakeClock = struct {
    value: Ntp.UnixTime,

    fn nowUnix(self: *const FakeClock) Ntp.UnixTime {
        return self.value;
    }
};

fn buildRequest(
    allocator: std.mem.Allocator,
    version: u3,
    mode: Ntp.Mode,
    poll: i8,
    transmit: Ntp.NtpTimestamp,
) ![]u8 {
    const header = Ntp.NtpHeader{
        .version = version,
        .mode = mode,
        .poll = poll,
        .transmit_timestamp = transmit,
    };
    return header.encode(allocator);
}

// spec `t181_help_parses`
test "t181_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{ .value = .{ .seconds = 0, .nanoseconds = 0 } };

    const output = try runSntpServerWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &clock,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "sntp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--iptype") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t181_replies_time`
test "t181_replies_time" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const request_transmit = Ntp.NtpTimestamp{ .seconds = 0x11223344, .fraction = 0x55667788 };
    const request = try buildRequest(
        t.ctx.allocator,
        3,
        .client,
        7,
        request_transmit,
    );
    const client_ip = try IpAddress.parse("192.0.2.10");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = client_ip,
        .source_port = 40000,
        .payload = request,
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    const clock = FakeClock{ .value = .{
        .seconds = 1_700_000_000,
        .nanoseconds = 500_000_000,
    } };

    _ = try runSntpServerWith(&t.ctx, &.{}, &fake, &clock, null);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    const sent = fake.sent.items[0];
    try std.testing.expect(sent.destination.eql(client_ip));
    try std.testing.expectEqual(@as(u16, 40000), sent.destination_port);

    const response = try Ntp.NtpHeader.decode(sent.payload);
    try std.testing.expectEqual(@as(u3, 3), response.version);
    try std.testing.expectEqual(Ntp.Mode.server, response.mode);
    try std.testing.expectEqual(Ntp.LeapIndicator.normal, response.leap_indicator);
    try std.testing.expectEqual(@as(u8, 1), response.stratum);
    try std.testing.expectEqual(@as(i8, 7), response.poll);
    try std.testing.expectEqual(@as(i8, -6), response.precision);
    try std.testing.expectEqual(@as(i32, 0), response.root_delay);
    try std.testing.expectEqual(@as(u32, 0), response.root_dispersion);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 'L', 'O', 'C', 'L' }, &response.reference_id);
    try std.testing.expectEqual(request_transmit, response.originate_timestamp);
    try std.testing.expectEqual(response.reference_timestamp, response.receive_timestamp);
    try std.testing.expectEqual(response.reference_timestamp, response.transmit_timestamp);
    const converted = try Ntp.timestampToUnix(response.transmit_timestamp);
    try std.testing.expectEqual(@as(u32, 1_700_000_000), converted.seconds);
    try std.testing.expectEqual(@as(u32, 500_000_000), converted.nanoseconds);
    try std.testing.expectEqual(@as(u32, 1000), fake.timeout_requests.items[0]);
}

test "t181_ignores_malformed_and_nonclient_requests" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const server_mode = try buildRequest(
        t.ctx.allocator,
        3,
        .server,
        0,
        .zero,
    );
    const symmetric = try buildRequest(
        t.ctx.allocator,
        3,
        .symmetric_active,
        0,
        .zero,
    );
    const valid_transmit = Ntp.NtpTimestamp{ .seconds = 44, .fraction = 55 };
    const valid = try buildRequest(
        t.ctx.allocator,
        4,
        .client,
        3,
        valid_transmit,
    );
    const client_ip = try IpAddress.parse("192.0.2.20");
    const incoming = [_]FakeIncomingDatagram{
        .{ .source = client_ip, .source_port = 1, .payload = &.{ 0, 1, 2 } },
        .{ .source = client_ip, .source_port = 2, .payload = server_mode },
        .{ .source = client_ip, .source_port = 3, .payload = symmetric },
        .{ .source = client_ip, .source_port = 4, .payload = valid },
    };
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    const clock = FakeClock{ .value = .{ .seconds = 10, .nanoseconds = 0 } };

    _ = try runSntpServerWith(&t.ctx, &.{}, &fake, &clock, null);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    const sent = fake.sent.items[0];
    try std.testing.expectEqual(@as(u16, 4), sent.destination_port);
    const response = try Ntp.NtpHeader.decode(sent.payload);
    try std.testing.expectEqual(@as(u3, 4), response.version);
    try std.testing.expectEqual(Ntp.Mode.server, response.mode);
    try std.testing.expectEqual(valid_transmit, response.originate_timestamp);
}

test "t181_defaults_and_server_options" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 123), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip4, options.address_family);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.InitMode.real_easy, info.init_mode);
            try std.testing.expectEqual(client_socket.SocketType.udp_mulser, info.socket_type);
        },
    }

    const custom = try parseOptions(
        &t.ctx,
        &.{ "-P", "1514", "-t", "ip6", "-I", "2001:db8::1" },
        null,
    );
    switch (custom) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 1514), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip6, options.address_family);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.InitMode.real, info.init_mode);
        },
    }
}

test "t181_rejects_invalid_port_iptype_and_unsupported_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{ .value = .{ .seconds = 0, .nanoseconds = 0 } };
    var failure: Fail = .none;

    const bad_port = runSntpServerWith(
        &t.ctx,
        &.{ "-P", "70000" },
        &fake,
        &clock,
        &failure,
    );
    try std.testing.expectError(SntpServerError.Parse, bad_port);

    const bad_type = runSntpServerWith(
        &t.ctx,
        &.{ "-t", "ip5" },
        &fake,
        &clock,
        &failure,
    );
    try std.testing.expectError(SntpServerError.Parse, bad_type);

    const virtual = runSntpServerWith(
        &t.ctx,
        &.{ "-d", "eth0" },
        &fake,
        &clock,
        &failure,
    );
    try std.testing.expectError(SntpServerError.NotImplemented, virtual);

    const options = runSntpServerWith(
        &t.ctx,
        &.{ "-o", "00" },
        &fake,
        &clock,
        &failure,
    );
    try std.testing.expectError(SntpServerError.NotImplemented, options);
}
