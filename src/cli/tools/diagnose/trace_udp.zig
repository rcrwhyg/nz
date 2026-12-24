//! 工具 61：通过逐跳 UDP 探针列出路径上路由器（trace-udp）。
//!
//! 对照 `spec/netwox/diagnose/061.md` 与 `modules/tracert.c` 的 UDP 路径：
//! TTL/hop limit 从 `--min-ttl` 增至 `--max-ttl`，通用 Time Exceeded
//! 记为中间跳；目标端口回复 ICMPv4/v6 端口不可达且内嵌 UDP 端口匹配时
//! 判定到达目标。UDP 开口无回包按超时处理。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const trace_icmp = @import("trace_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 61 失败。
pub const TraceUdpError = trace_icmp.TraceIcmpError;

const Options = struct {
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    destination_port: u16,
    loop: trace_icmp.TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// UDP 探测的 Traceroute Probe 适配器。
pub const UdpProbe = struct {
    /// 探测目的 UDP 端口。
    destination_port: u16,
    /// 本轮随机源端口；由 `buildRequest` 更新。
    source_port: u16 = 0,

    /// 构造一次 UDP 探针并记录本轮源端口。
    pub fn buildRequest(
        self: *UdpProbe,
        allocator: std.mem.Allocator,
        config: trace_icmp.TraceConfig,
        ttl: u8,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) TraceUdpError![]u8 {
        _ = id;
        self.source_port = nextEphemeralPort(random);
        return buildUdpRequest(
            allocator,
            config.source,
            config.destination,
            ttl,
            self.source_port,
            self.destination_port,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮 UDP 探针的中间跳或目标端口不可达。
    pub fn matchesReply(
        self: *const UdpProbe,
        config: trace_icmp.TraceConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) ?trace_icmp.TraceMatch {
        _ = id;
        const ip_bytes = ping_icmp.extractIpBytes(
            frame,
            dlt,
            config.expected_destination_ethernet,
        ) orelse return null;
        if (trace_icmp.inspectTimeExceededIp(
            config.source,
            config.destination,
            ip_bytes,
        )) |match| return match;
        return inspectPortUnreachableIp(
            config.source,
            config.destination,
            self.source_port,
            self.destination_port,
            ip_bytes,
        );
    }
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runTraceUdp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = UdpProbe{ .destination_port = options.destination_port };
            try trace_icmp.runTraceRouted(
                UdpProbe,
                ctx,
                options.destination,
                options.spoofip,
                options.loop,
                &probe,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceUdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = UdpProbe{ .destination_port = options.destination_port };
            var random = spoof_common.FixedRandom{};
            try trace_icmp.runTraceLoopWithProbe(
                UdpProbe,
                ctx,
                options.loop,
                .{
                    .source = source,
                    .destination = options.destination,
                },
                &probe,
                sniff,
                spoof,
                &random,
                resolver,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceUdpError!ParseOutcome {
    const schema = tool_schemas.tool61Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceUdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TraceUdpError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                80,
                failure,
            );
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return TraceUdpError.Parse;
            };
            return .{ .options = .{
                .destination = destination,
                .spoofip = spoofip,
                .destination_port = destination_port,
                .loop = .{
                    .min_ttl = @truncate(values.getU32('T') orelse 1),
                    .max_ttl = @truncate(values.getU32('t') orelse 30),
                    .max_ms = values.getU32('m') orelse 1000,
                    .resolve = values.getBool('r') orelse false,
                },
            } };
        },
    }
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) TraceUdpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TraceUdpError.Parse;
    }
    return @intCast(raw);
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

/// 构造一次空载荷 UDP 请求（指定 TTL / hop limit）。
pub fn buildUdpRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    ttl: u8,
    source_port: u16,
    destination_port: u16,
    random: anytype,
    failure: ?*Fail,
) TraceUdpError![]u8 {
    const udp = UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = &.{},
    };
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return TraceUdpError.Encode;
                },
            };
            const datagram = udp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .udp,
            ) catch {
                setOperationFailure(failure, "packet encode");
                return TraceUdpError.Encode;
            };
            defer allocator.free(datagram);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = ttl,
                .protocol = .udp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, datagram) catch {
                setOperationFailure(failure, "packet encode");
                return TraceUdpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return TraceUdpError.Encode;
                },
                .v6 => |address| address,
            };
            const datagram = udp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                17,
            ) catch {
                setOperationFailure(failure, "packet encode");
                return TraceUdpError.Encode;
            };
            defer allocator.free(datagram);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 17,
                .hop_limit = ttl,
                .source = src,
                .destination = dst,
                .payload = datagram,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return TraceUdpError.Encode;
            };
        },
    };
}

fn inspectPortUnreachableIp(
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    ip_bytes: []const u8,
) ?trace_icmp.TraceMatch {
    const port_unreachable = decodePortUnreachableIp(source, ip_bytes) orelse return null;
    if (!port_unreachable.destination.eql(destination)) return null;
    if (port_unreachable.source_port != source_port or
        port_unreachable.destination_port != destination_port)
    {
        return null;
    }
    return .{
        .hop = destination,
        .destination_reached = true,
        .port_open = false,
    };
}

/// 解码后的 ICMP/ICMPv6 UDP 端口不可达内嵌信息。
pub const UdpPortUnreachable = struct {
    /// 内嵌原始 UDP 报文的目的 IP。
    destination: IpAddress,
    /// 内嵌原始 UDP 源端口。
    source_port: u16,
    /// 内嵌原始 UDP 目的端口。
    destination_port: u16,
};

/// 从 ICMP 端口不可达报文中解码内嵌 IP/UDP 地址与端口。
pub fn decodePortUnreachableIp(
    source: IpAddress,
    ip_bytes: []const u8,
) ?UdpPortUnreachable {
    if (ip_bytes.len == 0) return null;
    return switch (ip_bytes[0] >> 4) {
        4 => blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => break :blk null,
            };
            const outer = Ipv4Packet.decode(ip_bytes) catch break :blk null;
            if (!outer.packet.destination.eql(src)) break :blk null;
            if (!outer.packet.resolvedProtocol().eql(.icmp)) break :blk null;
            const icmp = Icmp4Packet.decode(outer.payload) catch break :blk null;
            if (icmp.kind != .destination_unreachable or icmp.code != 3) {
                break :blk null;
            }
            const bad_ip = switch (icmp.message) {
                .destination_unreachable => |message| message.bad_ip_packet,
                else => break :blk null,
            };
            const inner = Ipv4Packet.decode(bad_ip) catch break :blk null;
            if (!inner.packet.resolvedProtocol().eql(.udp)) break :blk null;
            if (!inner.packet.source.eql(src)) break :blk null;
            const ports = parseUdpPorts(inner.payload) orelse break :blk null;
            break :blk .{
                .destination = .{ .v4 = inner.packet.destination },
                .source_port = ports.source,
                .destination_port = ports.destination,
            };
        },
        6 => blk: {
            const src = switch (source) {
                .v4 => break :blk null,
                .v6 => |address| address,
            };
            const outer = Ipv6Packet.decode(ip_bytes) catch break :blk null;
            if (!outer.packet.destination.eql(src)) break :blk null;
            const icmp_upper = nz_net.pkt.locateIpv6UpperLayer(
                outer.packet.next_header,
                outer.payload,
            ) catch break :blk null;
            if (icmp_upper.next_protocol != 58) break :blk null;
            const icmp = Icmp6Packet.decode(
                outer.payload[icmp_upper.payload_offset..],
            ) catch break :blk null;
            if (icmp.kind != .destination_unreachable or icmp.code != 4) {
                break :blk null;
            }
            const bad_ip = switch (icmp.message) {
                .destination_unreachable => |message| message.bad_ip_packet,
                else => break :blk null,
            };
            const inner = Ipv6Packet.decode(bad_ip) catch break :blk null;
            if (!inner.packet.source.eql(src)) break :blk null;
            const udp_upper = nz_net.pkt.locateIpv6UpperLayer(
                inner.packet.next_header,
                inner.payload,
            ) catch break :blk null;
            if (udp_upper.next_protocol != 17) break :blk null;
            const ports = parseUdpPorts(
                inner.payload[udp_upper.payload_offset..],
            ) orelse break :blk null;
            break :blk .{
                .destination = .{ .v6 = inner.packet.destination },
                .source_port = ports.source,
                .destination_port = ports.destination,
            };
        },
        else => null,
    };
}

const UdpPorts = struct {
    source: u16,
    destination: u16,
};

fn parseUdpPorts(bytes: []const u8) ?UdpPorts {
    if (bytes.len < 8) return null;
    const length = std.mem.readInt(u16, bytes[4..6], .big);
    if (length < 8 or length > bytes.len) return null;
    return .{
        .source = std.mem.readInt(u16, bytes[0..2], .big),
        .destination = std.mem.readInt(u16, bytes[2..4], .big),
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(61).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -p|--dst-port        UDP destination port (default: 80)");
    try buf.writeAll("\n  -s|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -T|--min-ttl         min TTL (default: 1)");
    try buf.writeAll("\n  -t|--max-ttl         max TTL (default: 30)");
    try buf.writeAll("\n  -m|--max-ms          max millisecond wait per hop (default: 1000)");
    try buf.writeAll("\n  -r|--resolve         resolve hostname (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

const harness = @import("../../test_harness.zig");

const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_destination_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_destination_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

const EmptyResolver = struct {
    pub fn resolveHostname(self: *const EmptyResolver, address: IpAddress) ?[]const u8 {
        _ = self;
        _ = address;
        return null;
    }
};

fn buildTimeExceededV4(
    allocator: std.mem.Allocator,
    router: Ipv4Address,
    destination_port: u16,
) ![]u8 {
    var probe = UdpProbe{ .destination_port = destination_port };
    var random = spoof_common.FixedRandom{};
    const inner = try probe.buildRequest(
        allocator,
        .{
            .source = .{ .v4 = test_source_v4 },
            .destination = .{ .v4 = test_destination_v4 },
        },
        1,
        0,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .time_exceeded,
        .code = 0,
        .checksum = null,
        .message = .{ .time_exceeded = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = router,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildPortUnreachableV4(
    allocator: std.mem.Allocator,
    reporter: Ipv4Address,
    destination_port: u16,
) ![]u8 {
    var probe = UdpProbe{ .destination_port = destination_port };
    var random = spoof_common.FixedRandom{};
    const inner = try probe.buildRequest(
        allocator,
        .{
            .source = .{ .v4 = test_source_v4 },
            .destination = .{ .v4 = test_destination_v4 },
        },
        1,
        0,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .destination_unreachable,
        .code = 3,
        .checksum = null,
        .message = .{ .destination_unreachable = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = reporter,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildPortUnreachableV6(
    allocator: std.mem.Allocator,
    reporter: Ipv6Address,
    destination_port: u16,
) ![]u8 {
    var probe = UdpProbe{ .destination_port = destination_port };
    var random = spoof_common.FixedRandom{};
    const inner = try probe.buildRequest(
        allocator,
        .{
            .source = .{ .v6 = test_source_v6 },
            .destination = .{ .v6 = test_destination_v6 },
        },
        1,
        0,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp6Packet{
        .kind = .destination_unreachable,
        .code = 4,
        .checksum = null,
        .message = .{ .destination_unreachable = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        reporter,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 64,
        .source = reporter,
        .destination = test_source_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t061_help_parses`
test "t061_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceUdpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--max-ttl") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t061_udp_probes`：每 TTL 发送 UDP 探针，确认端口与 TTL
test "t061_udp_probes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router_one = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const router_two = Ipv4Address.fromBytes(.{ 192, 0, 2, 254 });
    const first = try buildTimeExceededV4(
        t.ctx.allocator,
        router_one,
        443,
    );
    defer t.ctx.allocator.free(first);
    const second = try buildTimeExceededV4(
        t.ctx.allocator,
        router_two,
        443,
    );
    defer t.ctx.allocator.free(second);
    var frames = [_][]const u8{ first, second };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--dst-port", "443",
            "--max-ttl",  "2",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first_ip = try Ipv4Packet.decode(spoof.sent.items[0]);
    const second_ip = try Ipv4Packet.decode(spoof.sent.items[1]);
    try std.testing.expectEqual(@as(u8, 1), first_ip.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 2), second_ip.packet.time_to_live);
    try std.testing.expectEqual(nz_net.pkt.Ipv4Protocol.udp, first_ip.packet.resolvedProtocol());
    const udp = try UdpDatagram.decode(
        t.ctx.allocator,
        first_ip.payload,
    );
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1024), udp.source_port);
    try std.testing.expectEqual(@as(u16, 443), udp.destination_port);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.254\n",
        t.stdoutText(),
    );
}

// spec `t061_max_ttl_stops`：无回复时仍按 max-ttl 停止发送
test "t061_max_ttl_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "3",
            "--max-ms",  "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

test "t061_port_unreachable_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededV4(t.ctx.allocator, router, 443);
    defer t.ctx.allocator.free(hop);
    const closed = try buildPortUnreachableV4(
        t.ctx.allocator,
        test_destination_v4,
        443,
    );
    defer t.ctx.allocator.free(closed);
    var frames = [_][]const u8{ hop, closed };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--dst-port", "443",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.20\n",
        t.stdoutText(),
    );
}

test "t061_ipv6_port_unreachable_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const closed = try buildPortUnreachableV6(
        t.ctx.allocator,
        test_destination_v6,
        443,
    );
    defer t.ctx.allocator.free(closed);
    var frames = [_][]const u8{closed};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpWith(
        &t.ctx,
        &.{
            "--dst-ip",   "2001:db8::20",
            "--dst-port", "443",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1 : 2001:db8::20\n", t.stdoutText());
    const sent = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 1), sent.packet.hop_limit);
    try std.testing.expectEqual(@as(u8, 17), sent.packet.next_header);
}
