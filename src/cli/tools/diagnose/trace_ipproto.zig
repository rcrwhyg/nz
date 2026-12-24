//! 工具 63：按指定 IP 协议发送逐跳探针（trace-ipproto）。
//!
//! 对照 `spec/netwox/diagnose/063.md` 与 `modules/tracert.c` 的 PROTO 路径：
//! 每个 TTL 发送指定 IP 协议号和可选 mixed 载荷；通用 Time Exceeded 记为
//! 中间跳，ICMP/ICMPv6 协议错误且内嵌原始 IP 匹配时输出 Note 并停止。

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
const Ipv4Protocol = nz_net.pkt.Ipv4Protocol;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 63 失败。
pub const TraceIpprotoError = trace_icmp.TraceIcmpError;

const Options = struct {
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    protocol: u8,
    payload: []const u8,
    loop: trace_icmp.TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const NoInterrupt = struct {
    pub fn requested(_: *const NoInterrupt) bool {
        return false;
    }
};

/// 任意 IP 协议的 Traceroute Probe 适配器。
pub const IpprotoProbe = struct {
    /// IP 协议号。
    protocol: u8,
    /// IP 载荷字节。
    payload: []const u8,

    /// 构造一次指定协议号的 IP 探针。
    pub fn buildRequest(
        self: *IpprotoProbe,
        allocator: std.mem.Allocator,
        config: trace_icmp.TraceConfig,
        ttl: u8,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) TraceIpprotoError![]u8 {
        _ = id;
        return buildIpprotoRequest(
            allocator,
            config.source,
            config.destination,
            ttl,
            self.protocol,
            self.payload,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮探针的中间跳或协议错误。
    pub fn matchesReply(
        self: *const IpprotoProbe,
        config: trace_icmp.TraceConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) ?trace_icmp.TraceMatch {
        _ = self;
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
        return inspectProtocolErrorIp(
            config.source,
            config.destination,
            ip_bytes,
        );
    }
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runTraceIpproto(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceIpprotoError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = IpprotoProbe{
                .protocol = options.protocol,
                .payload = options.payload,
            };
            try trace_icmp.runTraceRouted(
                IpprotoProbe,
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
pub fn runTraceIpprotoWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceIpprotoError![]u8 {
    const interrupt = NoInterrupt{};
    return runTraceIpprotoWithInterrupt(
        ctx,
        tool_arguments,
        source,
        sniff,
        spoof,
        resolver,
        &interrupt,
        failure,
    );
}

/// 注入中断状态的测试入口。
pub fn runTraceIpprotoWithInterrupt(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    interrupt: anytype,
    failure: ?*Fail,
) TraceIpprotoError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = IpprotoProbe{
                .protocol = options.protocol,
                .payload = options.payload,
            };
            var random = spoof_common.FixedRandom{};
            try trace_icmp.runTraceLoopWithProbeInterruptible(
                IpprotoProbe,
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
                interrupt,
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
) TraceIpprotoError!ParseOutcome {
    const schema = tool_schemas.tool63Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceIpprotoError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TraceIpprotoError.Parse;
            };
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return TraceIpprotoError.Parse;
            };
            const data_text = values.getString('D') orelse "";
            const payload = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "ip4-data", data_text);
                    return TraceIpprotoError.Parse;
                },
            };
            return .{ .options = .{
                .destination = destination,
                .spoofip = spoofip,
                .protocol = @truncate(values.getU32('p') orelse 1),
                .payload = payload,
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

fn buildIpprotoRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    ttl: u8,
    protocol: u8,
    payload: []const u8,
    random: anytype,
    failure: ?*Fail,
) TraceIpprotoError![]u8 {
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return TraceIpprotoError.Encode;
                },
            };
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = ttl,
                .protocol = Ipv4Protocol.fromU8(protocol),
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, payload) catch {
                setOperationFailure(failure, "packet encode");
                return TraceIpprotoError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return TraceIpprotoError.Encode;
                },
                .v6 => |address| address,
            };
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = protocol,
                .hop_limit = ttl,
                .source = src,
                .destination = dst,
                .payload = payload,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return TraceIpprotoError.Encode;
            };
        },
    };
}

fn inspectProtocolErrorIp(
    source: IpAddress,
    destination: IpAddress,
    ip_bytes: []const u8,
) ?trace_icmp.TraceMatch {
    return switch (destination) {
        .v4 => |dst| inspectProtocolErrorV4(source, dst, ip_bytes),
        .v6 => |dst| inspectProtocolErrorV6(source, dst, ip_bytes),
    };
}

fn inspectProtocolErrorV4(
    source: IpAddress,
    destination: Ipv4Address,
    ip_bytes: []const u8,
) ?trace_icmp.TraceMatch {
    const src = switch (source) {
        .v4 => |address| address,
        .v6 => return null,
    };
    const outer = Ipv4Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    if (!outer.packet.resolvedProtocol().eql(.icmp)) return null;
    const icmp = Icmp4Packet.decode(outer.payload) catch return null;
    if (icmp.kind != .destination_unreachable) return null;
    const bad_ip = switch (icmp.message) {
        .destination_unreachable => |message| message.bad_ip_packet,
        else => return null,
    };
    const inner = Ipv4Packet.decode(bad_ip) catch return null;
    if (!inner.packet.source.eql(src)) return null;
    if (!inner.packet.destination.eql(destination)) return null;
    return .{
        .hop = .{ .v4 = outer.packet.source },
        .destination_reached = true,
        .error_note = true,
    };
}

fn inspectProtocolErrorV6(
    source: IpAddress,
    destination: Ipv6Address,
    ip_bytes: []const u8,
) ?trace_icmp.TraceMatch {
    const src = switch (source) {
        .v4 => return null,
        .v6 => |address| address,
    };
    const outer = Ipv6Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    const icmp_upper = nz_net.pkt.locateIpv6UpperLayer(
        outer.packet.next_header,
        outer.payload,
    ) catch return null;
    if (icmp_upper.next_protocol != 58) return null;
    const icmp = Icmp6Packet.decode(
        outer.payload[icmp_upper.payload_offset..],
    ) catch return null;
    const bad_ip = switch (icmp.message) {
        .destination_unreachable => |message| message.bad_ip_packet,
        .parameter_problem => |message| message.bad_ip_packet,
        else => return null,
    };
    const inner = Ipv6Packet.decode(bad_ip) catch return null;
    if (!inner.packet.source.eql(src)) return null;
    if (!inner.packet.destination.eql(destination)) return null;
    return .{
        .hop = .{ .v6 = outer.packet.source },
        .destination_reached = true,
        .error_note = true,
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(63).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -p|--protocol        IP protocol number (default: 1)");
    try buf.writeAll("\n  -D|--ip4-data        IP payload in mixed syntax");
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

const FakeInterrupt = struct {
    checks_before_stop: usize,
    checks: usize = 0,

    pub fn requested(self: *FakeInterrupt) bool {
        if (self.checks >= self.checks_before_stop) return true;
        self.checks += 1;
        return false;
    }
};

fn buildProtocolErrorV4(
    allocator: std.mem.Allocator,
    reporter: Ipv4Address,
    protocol: u8,
    payload: []const u8,
) ![]u8 {
    var probe = IpprotoProbe{ .protocol = protocol, .payload = payload };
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

fn buildProtocolErrorV6(
    allocator: std.mem.Allocator,
    reporter: Ipv6Address,
    protocol: u8,
    payload: []const u8,
) ![]u8 {
    var probe = IpprotoProbe{ .protocol = protocol, .payload = payload };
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
        .kind = .parameter_problem,
        .code = 0,
        .checksum = null,
        .message = .{ .parameter_problem = .{ .bad_ip_packet = inner } },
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

// spec `t063_help_parses`
test "t063_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceIpprotoWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-ipproto") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--protocol") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4-data") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t063_protocol_default_1`：未给 protocol 时 IP proto=1
test "t063_protocol_default_1" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "1",
            "--max-ms",  "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 1), sent.packet.resolvedProtocol().asU8());
}

// spec `t063_interruptible`：假中断能结束循环
test "t063_interruptible" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    var interrupt = FakeInterrupt{ .checks_before_stop = 1 };
    _ = try runTraceIpprotoWithInterrupt(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "30",
            "--max-ms",  "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        &interrupt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

test "t063_custom_protocol_payload" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--protocol", "253",
            "--ip4-data", "'hello'",
            "--max-ttl",  "1",
            "--max-ms",   "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    const sent = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 253), sent.packet.resolvedProtocol().asU8());
    try std.testing.expectEqualStrings("hello", sent.payload);
}

test "t063_icmp_error_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const error_frame = try buildProtocolErrorV4(
        t.ctx.allocator,
        router,
        253,
        "hello",
    );
    defer t.ctx.allocator.free(error_frame);
    var frames = [_][]const u8{error_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--protocol", "253",
            "--ip4-data", "'hello'",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings(
        "Note : 192.0.2.1 sent us an error : stop here\n1 : 192.0.2.1\n",
        t.stdoutText(),
    );
}

test "t063_ipv6_parameter_problem_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const error_frame = try buildProtocolErrorV6(
        t.ctx.allocator,
        router,
        253,
        "hello",
    );
    defer t.ctx.allocator.free(error_frame);
    var frames = [_][]const u8{error_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoWith(
        &t.ctx,
        &.{
            "--dst-ip",   "2001:db8::20",
            "--protocol", "253",
            "--ip4-data", "'hello'",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings(
        "Note : 2001:db8::1 sent us an error : stop here\n1 : 2001:db8::1\n",
        t.stdoutText(),
    );
}
