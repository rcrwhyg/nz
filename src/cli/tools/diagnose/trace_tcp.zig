//! 工具 59：通过逐跳 TCP SYN 列出路径上路由器（trace-tcp）。
//!
//! 对照 `spec/netwox/diagnose/059.md` 与 `modules/tracert.c` 的 TCP 路径：
//! TTL/hop limit 从 `--min-ttl` 增至 `--max-ttl`，通用 Time Exceeded
//! 记为中间跳，目标端 SYN+ACK 或 RST+ACK 且端口/确认号匹配时停止。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const ping_tcp = @import("ping_tcp.zig");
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
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 59 失败。
pub const TraceTcpError = trace_icmp.TraceIcmpError;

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

/// TCP SYN 探测的 Traceroute Probe 适配器。
pub const TcpProbe = struct {
    /// 探测目的 TCP 端口。
    destination_port: u16,
    /// 本轮随机源端口；由 `buildRequest` 更新。
    source_port: u16 = 0,
    /// 命中 SYN+ACK 时是否回送 RST+ACK（EthIP 变体启用）。
    send_rst_on_syn_ack: bool = false,

    /// 构造一次 TCP SYN 探针并记录本轮源端口。
    pub fn buildRequest(
        self: *TcpProbe,
        allocator: std.mem.Allocator,
        config: trace_icmp.TraceConfig,
        ttl: u8,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) TraceTcpError![]u8 {
        self.source_port = nextEphemeralPort(random);
        return buildTcpRequest(
            allocator,
            config.source,
            config.destination,
            ttl,
            id,
            self.source_port,
            self.destination_port,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮 TCP SYN 的中间跳或目标应答。
    pub fn matchesReply(
        self: *const TcpProbe,
        config: trace_icmp.TraceConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) ?trace_icmp.TraceMatch {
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
        const tcp = decodeTcpReply(
            config.source,
            config.destination,
            ip_bytes,
        ) orelse return null;
        if (tcp.source_port != self.destination_port) return null;
        if (tcp.destination_port != self.source_port) return null;
        if (tcp.acknowledgement_number != id +% 1) return null;
        if (tcp.syn and tcp.ack) {
            return .{
                .hop = config.destination,
                .destination_reached = true,
                .port_open = true,
            };
        }
        if (tcp.rst and tcp.ack) {
            return .{
                .hop = config.destination,
                .destination_reached = true,
                .port_open = false,
            };
        }
        return null;
    }

    /// 匹配 SYN+ACK 后按 EthIP 语义回送 RST+ACK，避免目标保留半开连接。
    pub fn onMatched(
        self: *const TcpProbe,
        ctx: *RunCtx,
        config: trace_icmp.TraceConfig,
        dlt: Dlt,
        frame: []const u8,
        spoof: anytype,
        random: anytype,
        failure: ?*Fail,
    ) TraceTcpError!void {
        if (!self.send_rst_on_syn_ack) return;
        var ping_probe = ping_tcp.TcpProbe{
            .destination_port = self.destination_port,
            .source_port = self.source_port,
            .send_rst_on_syn_ack = true,
        };
        return ping_probe.onMatched(
            ctx,
            .{
                .source = config.source,
                .destination = config.destination,
                .link_frame = config.link_frame,
                .expected_destination_ethernet = config.expected_destination_ethernet,
            },
            dlt,
            frame,
            spoof,
            random,
            failure,
        );
    }
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runTraceTcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceTcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = TcpProbe{ .destination_port = options.destination_port };
            try trace_icmp.runTraceRouted(
                TcpProbe,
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
pub fn runTraceTcpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceTcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = TcpProbe{ .destination_port = options.destination_port };
            var random = spoof_common.FixedRandom{};
            try trace_icmp.runTraceLoopWithProbe(
                TcpProbe,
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
) TraceTcpError!ParseOutcome {
    const schema = tool_schemas.tool59Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceTcpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TraceTcpError.Parse;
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
                return TraceTcpError.Parse;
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
) TraceTcpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TraceTcpError.Parse;
    }
    return @intCast(raw);
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

/// 构造一次 TCP SYN 请求（指定 TTL / hop limit）。
pub fn buildTcpRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    ttl: u8,
    id: u32,
    source_port: u16,
    destination_port: u16,
    random: anytype,
    failure: ?*Fail,
) TraceTcpError![]u8 {
    const tcp = TcpHeader{
        .source_port = source_port,
        .destination_port = destination_port,
        .sequence_number = id,
        .acknowledgement_number = 0,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return TraceTcpError.Encode;
                },
            };
            const segment = tcp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .tcp,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return TraceTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = ttl,
                .protocol = .tcp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, segment) catch {
                setOperationFailure(failure, "packet encode");
                return TraceTcpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return TraceTcpError.Encode;
                },
                .v6 => |address| address,
            };
            const segment = tcp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                6,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return TraceTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 6,
                .hop_limit = ttl,
                .source = src,
                .destination = dst,
                .payload = segment,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return TraceTcpError.Encode;
            };
        },
    };
}

fn decodeTcpReply(
    source: IpAddress,
    destination: IpAddress,
    ip_bytes: []const u8,
) ?TcpHeader {
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => break :blk null,
            };
            const ip = Ipv4Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.resolvedProtocol().eql(.tcp)) break :blk null;
            if (!ip.packet.source.eql(dst)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            break :blk TcpHeader.decode(ip.payload) catch null;
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => break :blk null,
                .v6 => |address| address,
            };
            const ip = Ipv6Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.source.eql(dst)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const upper = nz_net.pkt.locateIpv6UpperLayer(
                ip.packet.next_header,
                ip.payload,
            ) catch break :blk null;
            if (upper.next_protocol != 6) break :blk null;
            break :blk TcpHeader.decode(ip.payload[upper.payload_offset..]) catch null;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(59).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -p|--dst-port        TCP destination port (default: 80)");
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

const CountingResolver = struct {
    calls: *usize,

    pub fn resolveHostname(self: *const CountingResolver, address: IpAddress) ?[]const u8 {
        _ = address;
        self.calls.* += 1;
        return "should-not-be-used";
    }
};

fn buildTimeExceededV4(
    allocator: std.mem.Allocator,
    router: Ipv4Address,
    source: Ipv4Address,
    destination: Ipv4Address,
) ![]u8 {
    var probe = TcpProbe{ .destination_port = 80 };
    var random = spoof_common.FixedRandom{};
    const inner = try probe.buildRequest(
        allocator,
        .{
            .source = .{ .v4 = source },
            .destination = .{ .v4 = destination },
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
        .message = .{ .time_exceeded = .{
            .bad_ip_packet = inner,
        } },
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
        .destination = source,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildTcpReplyV4(
    allocator: std.mem.Allocator,
    server: Ipv4Address,
    client: Ipv4Address,
    server_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
    syn: bool,
    rst: bool,
    ack: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = server_port,
        .destination_port = client_port,
        .sequence_number = 0,
        .acknowledgement_number = acknowledgement_number,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = syn,
        .rst = rst,
        .psh = false,
        .ack = ack,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const segment = try tcp.encodeWithIpv4Pseudo(
        allocator,
        server,
        client,
        .tcp,
        &.{},
    );
    defer allocator.free(segment);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = server,
        .destination = client,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, segment);
}

fn buildTcpReplyV6(
    allocator: std.mem.Allocator,
    server: Ipv6Address,
    client: Ipv6Address,
    server_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = server_port,
        .destination_port = client_port,
        .sequence_number = 0,
        .acknowledgement_number = acknowledgement_number,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = true,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const segment = try tcp.encodeWithIpv6Pseudo(
        allocator,
        server,
        client,
        6,
        &.{},
    );
    defer allocator.free(segment);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 64,
        .source = server,
        .destination = client,
        .payload = segment,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t059_help_parses`
test "t059_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceTcpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--min-ttl") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--resolve") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t059_syn_probes`：每 TTL 发送 TCP SYN，确认目的端口与 TTL
test "t059_syn_probes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router_one = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const router_two = Ipv4Address.fromBytes(.{ 192, 0, 2, 254 });
    const first = try buildTimeExceededV4(
        t.ctx.allocator,
        router_one,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(first);
    const second = try buildTimeExceededV4(
        t.ctx.allocator,
        router_two,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(second);
    var frames = [_][]const u8{ first, second };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpWith(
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
    try std.testing.expectEqual(nz_net.pkt.Ipv4Protocol.tcp, first_ip.packet.resolvedProtocol());
    const first_tcp = try TcpHeader.decode(first_ip.payload);
    try std.testing.expect(first_tcp.syn);
    try std.testing.expect(!first_tcp.ack);
    try std.testing.expectEqual(@as(u16, 443), first_tcp.destination_port);
    try std.testing.expectEqual(@as(u16, 1024), first_tcp.source_port);
    try std.testing.expectEqual(@as(u32, 0), first_tcp.sequence_number);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.254\n",
        t.stdoutText(),
    );
}

// spec `t059_resolve_default_off`：未给 --resolve 不调用解析器
test "t059_resolve_default_off" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededV4(
        t.ctx.allocator,
        router,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(hop);
    var frames = [_][]const u8{hop};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    var calls: usize = 0;
    const resolver = CountingResolver{ .calls = &calls };
    _ = try runTraceTcpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), calls);
    try std.testing.expectEqualStrings("1 : 192.0.2.1\n", t.stdoutText());
}

test "t059_synack_stops_at_destination" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededV4(
        t.ctx.allocator,
        router,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(hop);
    const reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_destination_v4,
        test_source_v4,
        443,
        1024,
        1,
        true,
        false,
        true,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{ hop, reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpWith(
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

test "t059_rst_ack_stops_at_destination" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_destination_v4,
        test_source_v4,
        443,
        1024,
        1,
        false,
        true,
        true,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpWith(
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
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1 : 192.0.2.20\n", t.stdoutText());
}

test "t059_ipv6_synack_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV6(
        t.ctx.allocator,
        test_destination_v6,
        test_source_v6,
        443,
        1024,
        1,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpWith(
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
}
