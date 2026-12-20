//! 工具 62：通过显式 Ethernet/IP 字段执行 UDP Traceroute（trace-udp-eth）。
//!
//! 对照 `spec/netwox/diagnose/062.md` 与 `modules/tracert.c` 的
//! `UDP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/dst-eth/src-ip，
//! 复用工具 61 的 `UdpProbe` 与工具 57 的 `runTraceLoopWithProbe`，发送
//! Ethernet 封装的逐 TTL UDP 探针，并只接受目的 MAC 匹配的 ICMP 回复。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_udp = @import("trace_udp.zig");
const spoof_common = @import("spoof_common.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 62 失败。
pub const TraceUdpEthError = trace_icmp.TraceIcmpError;

const Options = struct {
    destination: IpAddress,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    destination_port: u16,
    loop: trace_icmp.TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runTraceUdpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceUdpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const filter = try trace_icmp.ethCaptureFilter(
                ctx.allocator,
                options.source_ip,
            );
            defer ctx.allocator.free(filter);
            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                filter,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return TraceUdpEthError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return TraceUdpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return TraceUdpEthError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return TraceUdpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            var resolver = if (options.loop.resolve)
                try trace_icmp.HostsResolver.init(ctx.allocator, ctx.io)
            else
                trace_icmp.HostsResolver{};
            defer resolver.deinit(ctx.allocator);
            try runWithChannels(
                ctx,
                options,
                &sniff,
                &spoof,
                &random,
                &resolver,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceUdpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceUdpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runWithChannels(
                ctx,
                options,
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

fn runWithChannels(
    ctx: *RunCtx,
    options: Options,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceUdpEthError!void {
    var probe = trace_udp.UdpProbe{ .destination_port = options.destination_port };
    const link_frame = EthernetFrame{
        .destination = options.destination_ethernet,
        .source = options.source_ethernet,
        .ether_type = null,
    };
    try trace_icmp.runTraceLoopWithProbe(
        trace_udp.UdpProbe,
        ctx,
        options.loop,
        .{
            .source = options.source_ip,
            .destination = options.destination,
            .link_frame = link_frame,
            .expected_destination_ethernet = options.source_ethernet,
        },
        &probe,
        sniff,
        spoof,
        random,
        resolver,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceUdpEthError!ParseOutcome {
    const schema = tool_schemas.tool62Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceUdpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination = try parseIpOption(values, 'i', "dst-ip", failure);
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return TraceUdpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return TraceUdpEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return TraceUdpEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return TraceUdpEthError.Parse;
            }
            const source_ip = try parseIpOption(values, 'I', "src-ip", failure);
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                80,
                failure,
            );
            return .{ .options = .{
                .destination = destination,
                .device = device,
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .source_ip = source_ip,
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

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TraceUdpEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TraceUdpEthError.Parse;
    };
}

fn parseIpOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TraceUdpEthError!IpAddress {
    const text = values.getString(key) orelse "";
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TraceUdpEthError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) TraceUdpEthError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TraceUdpEthError.Parse;
    }
    return @intCast(raw);
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) TraceUdpEthError!void {
    if (dlt == .ether) return;
    if (failure) |f| {
        f.* = .{
            .mismatch = .{
                .left_label = label,
                .left_value = dlt.asText(),
                .right_label = "required dlt",
                .right_value = "ether",
            },
        };
    }
    return TraceUdpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(62).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IP (required at runtime)");
    try buf.writeAll("\n  -p|--dst-port        UDP destination port (default: 80)");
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

fn setMissing(failure: ?*Fail, message: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = message };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .unsupported = .{
                .subject = subject,
                .platform = true,
            },
        };
    }
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: []const u8,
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

const harness = @import("../test_harness.zig");

const test_source_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_destination_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_router_eth_one = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
const test_router_eth_two = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 14 });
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

fn buildTimeExceededFrameV4(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    router_eth: EthernetAddress,
    router_ip: Ipv4Address,
    destination_port: u16,
) ![]u8 {
    var probe = trace_udp.UdpProbe{ .destination_port = destination_port };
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
    const outer_ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = router_ip,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = router_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, outer_ip);
}

fn buildPortUnreachableFrameV4(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    reporter_eth: EthernetAddress,
    reporter_ip: Ipv4Address,
    destination_port: u16,
) ![]u8 {
    var probe = trace_udp.UdpProbe{ .destination_port = destination_port };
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
    const outer_ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = reporter_ip,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = reporter_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, outer_ip);
}

fn buildPortUnreachableFrameV6(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    reporter_eth: EthernetAddress,
    reporter_ip: Ipv6Address,
    destination_port: u16,
) ![]u8 {
    var probe = trace_udp.UdpProbe{ .destination_port = destination_port };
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
        reporter_ip,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    const outer_ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 64,
        .source = reporter_ip,
        .destination = test_source_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = reporter_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, outer_ip);
}

// spec `t062_help_parses`
test "t062_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceUdpEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-udp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t062_missing_device_fails`
test "t062_missing_device_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    try std.testing.expectError(
        TraceUdpEthError.Parse,
        runTraceUdpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "0:8:9:a:b:c",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            &resolver,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t062_udp_probes`：Ethernet 封装 UDP 按 TTL 1、2 发出
test "t062_udp_probes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router_one = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const router_two = Ipv4Address.fromBytes(.{ 192, 0, 2, 254 });
    const first = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth_one,
        router_one,
        443,
    );
    defer t.ctx.allocator.free(first);
    const second = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth_two,
        router_two,
        443,
    );
    defer t.ctx.allocator.free(second);
    var frames = [_][]const u8{ first, second };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--dst-port", "443",
            "--max-ttl",  "2",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first_frame = try EthernetFrame.decode(spoof.sent.items[0]);
    const second_frame = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(first_frame.frame.source.eql(test_source_eth));
    try std.testing.expect(first_frame.frame.destination.eql(test_destination_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, first_frame.frame.ether_type.?);
    const first_ip = try Ipv4Packet.decode(first_frame.payload);
    const second_ip = try Ipv4Packet.decode(second_frame.payload);
    try std.testing.expectEqual(@as(u8, 1), first_ip.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 2), second_ip.packet.time_to_live);
    try std.testing.expectEqual(nz_net.pkt.Ipv4Protocol.udp, first_ip.packet.resolvedProtocol());
    const udp = try nz_net.pkt.UdpDatagram.decode(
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

test "t062_port_unreachable_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth_one,
        router,
        443,
    );
    defer t.ctx.allocator.free(hop);
    const closed = try buildPortUnreachableFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_destination_eth,
        test_destination_v4,
        443,
    );
    defer t.ctx.allocator.free(closed);
    var frames = [_][]const u8{ hop, closed };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--dst-port", "443",
        },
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

test "t062_wrong_destination_mac_not_matched" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableFrameV4(
        t.ctx.allocator,
        test_destination_eth,
        test_router_eth_one,
        test_destination_v4,
        80,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--dst-eth", "0:8:9:a:b:c",
            "--src-ip",  "192.0.2.10",
            "--max-ttl", "1",
            "--max-ms",  "0",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t062_ipv6_port_unreachable_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const closed = try buildPortUnreachableFrameV6(
        t.ctx.allocator,
        test_source_eth,
        test_destination_eth,
        test_destination_v6,
        443,
    );
    defer t.ctx.allocator.free(closed);
    var frames = [_][]const u8{closed};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceUdpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "2001:db8::20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "2001:db8::10",
            "--dst-port", "443",
            "--max-ttl",  "1",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1 : 2001:db8::20\n", t.stdoutText());
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, sent.frame.ether_type.?);
    const request = try Ipv6Packet.decode(sent.payload);
    try std.testing.expectEqual(@as(u8, 1), request.packet.hop_limit);
    try std.testing.expectEqual(@as(u8, 17), request.packet.next_header);
}
