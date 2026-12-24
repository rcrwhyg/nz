//! 工具 70：通过显式 Ethernet/IP 字段执行 UDP 扫描（scan-udp-eth）。
//!
//! 对照 `spec/netwox/diagnose/070.md` 与 `modules/scan.c` 的
//! `UDP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip，逐目标解析
//! 目的 MAC，经 `Sniff + LinkSpoof` 发送 Ethernet 封装 UDP 探针；端口
//! 不可达记为 closed（非 useful 时输出），到期记为 timeout (perhaps open)。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const scan_icmp_eth = @import("scan_icmp_eth.zig");
const scan_tcp = @import("scan_tcp.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_udp = @import("trace_udp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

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
const ArpPacket = nz_net.pkt.ArpPacket;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 70 失败。
pub const ScanUdpEthError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
    ports: PortSet,
    device: []const u8,
    source_ethernet: EthernetAddress,
    source_ip: IpAddress,
    min_ms: u32,
    max_ms: u32,
    only_useful: bool,
    num_targets: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const ScanTarget = struct {
    in_use: bool,
    destination: IpAddress,
    destination_port: u16,
    source_port: u16,
    expire_at: std.Io.Clock.Timestamp,
};

/// 默认入口：显式 EthIP 字段 + sniff/link spoof 通道。
pub fn runScanUdpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanUdpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
                ctx.allocator,
                ctx.io,
            ) catch |query_error| switch (query_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "neighbor table");
                    return ScanUdpEthError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            var resolver = scan_icmp_eth.SystemNeighborResolver{ .snapshot = snapshot };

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
                    return ScanUdpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return ScanUdpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanUdpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return ScanUdpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runScanEth(
                ctx,
                options,
                &resolver,
                &sniff,
                &spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入邻居解析、嗅探与发送通道运行（测试/回放）。
pub fn runScanUdpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanUdpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runScanEth(
                ctx,
                options,
                resolver,
                sniff,
                spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runScanEth(
    ctx: *RunCtx,
    options: Options,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) ScanUdpEthError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = scan_icmp.effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = scan_tcp.TargetIterator.init(&options.addresses, &options.ports);
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..target_limit]) |*slot| {
            if (!slot.in_use) continue;
            if (!now.compare(.gte, slot.expire_at)) continue;
            slot.in_use = false;
            try scan_tcp.printTargetStatus(
                ctx,
                slot.destination,
                slot.destination_port,
                "timeout (perhaps open)",
                failure,
            );
        }

        if (!last_target_tried) {
            var needs_expiry: [scan_icmp.max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            fill_slots: {
                for (slots[0..target_limit], 0..) |*slot, index| {
                    if (slot.in_use) continue;
                    while (true) {
                        const pair = iterator.next() orelse {
                            last_target_tried = true;
                            break :fill_slots;
                        };
                        const destination_ethernet = resolver.resolve(pair.address) orelse {
                            try scan_icmp_eth.printNeighborWarning(
                                ctx,
                                pair.address,
                                failure,
                            );
                            continue;
                        };
                        if (options.min_ms > 0) {
                            try waitForSendSlot(ctx, &next_allowed, failure);
                        }
                        const source_port = nextEphemeralPort(random);
                        {
                            const request_ip = try trace_udp.buildUdpRequest(
                                ctx.allocator,
                                options.source_ip,
                                pair.address,
                                128,
                                source_port,
                                pair.port,
                                random,
                                failure,
                            );
                            defer ctx.allocator.free(request_ip);
                            const link_frame = EthernetFrame{
                                .destination = destination_ethernet,
                                .source = options.source_ethernet,
                                .ether_type = switch (pair.address) {
                                    .v4 => .ipv4,
                                    .v6 => .ipv6,
                                },
                            };
                            const request = link_frame.encodeWithPayload(
                                ctx.allocator,
                                request_ip,
                            ) catch {
                                setOperationFailure(failure, "packet encode");
                                return ScanUdpEthError.Encode;
                            };
                            defer ctx.allocator.free(request);
                            spoof.send(request) catch |send_error| switch (send_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                error.NotImplemented => {
                                    setUnsupported(failure, "link spoof is");
                                    return ScanUdpEthError.Unsupported;
                                },
                                else => {
                                    setOperationFailure(failure, "send scan request");
                                    return ScanUdpEthError.Channel;
                                },
                            };
                        }
                        slot.* = .{
                            .in_use = true,
                            .destination = pair.address,
                            .destination_port = pair.port,
                            .source_port = source_port,
                            .expire_at = undefined,
                        };
                        needs_expiry[index] = true;
                        filled_any = true;
                        if (options.min_ms > 0) {
                            next_allowed = std.Io.Clock.Timestamp.now(
                                ctx.io,
                                .awake,
                            ).addDuration(.{
                                .clock = .awake,
                                .raw = std.Io.Duration.fromMilliseconds(
                                    @intCast(options.min_ms),
                                ),
                            });
                        }
                        break;
                    }
                }
            }
            if (filled_any) {
                const expire_at = std.Io.Clock.Timestamp.now(
                    ctx.io,
                    .awake,
                ).addDuration(.{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(
                        @intCast(options.max_ms),
                    ),
                });
                for (slots[0..target_limit], needs_expiry[0..target_limit]) |*slot, need| {
                    if (need) slot.expire_at = expire_at;
                }
            }
        }

        var earliest: ?std.Io.Clock.Timestamp = null;
        for (slots[0..target_limit]) |slot| {
            if (!slot.in_use) continue;
            if (earliest) |current| {
                if (slot.expire_at.compare(.lt, current)) earliest = slot.expire_at;
            } else {
                earliest = slot.expire_at;
            }
        }
        const deadline = earliest orelse break;
        var timeout_ms = remainingMilliseconds(ctx.io, deadline);
        while (true) {
            const captured = sniff.read(capture, timeout_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setOperationFailure(failure, "read scan reply");
                        return ScanUdpEthError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..target_limit],
                options.source_ip,
                options.source_ethernet,
                dlt,
                frame,
                spoof,
                options.only_useful,
                failure,
            );
            timeout_ms = 0;
        }
    }
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    source_ip: IpAddress,
    source_ethernet: EthernetAddress,
    dlt: Dlt,
    frame: []const u8,
    spoof: anytype,
    only_useful: bool,
    failure: ?*Fail,
) ScanUdpEthError!void {
    if (try scan_icmp_eth.answerAliveControl(
        ctx,
        source_ip,
        source_ethernet,
        frame,
        spoof,
        failure,
    )) return;
    const ip_bytes = ping_icmp.extractIpBytes(
        frame,
        dlt,
        source_ethernet,
    ) orelse return;
    const port_unreachable = trace_udp.decodePortUnreachableIp(
        source_ip,
        ip_bytes,
    ) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(port_unreachable.destination)) continue;
        if (port_unreachable.source_port != slot.source_port) continue;
        if (port_unreachable.destination_port != slot.destination_port) continue;
        slot.in_use = false;
        if (!only_useful) {
            try scan_tcp.printTargetStatus(
                ctx,
                slot.destination,
                slot.destination_port,
                "closed",
                failure,
            );
        }
        return;
    }
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanUdpEthError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanUdpEthError.Channel;
    };
}

fn remainingMilliseconds(
    io: std.Io,
    deadline: std.Io.Clock.Timestamp,
) u32 {
    const now = std.Io.Clock.Timestamp.now(io, .awake);
    if (now.compare(.gte, deadline)) return 0;
    const duration = now.durationTo(deadline);
    const milliseconds = duration.raw.toMilliseconds();
    if (milliseconds <= 0) return 0;
    if (milliseconds >= std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(milliseconds);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanUdpEthError!ParseOutcome {
    const schema = tool_schemas.tool70Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanUdpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanUdpEthError.Parse;
            };
            var ip_check = addresses.iterator();
            if (ip_check.next() == null) {
                setInvalid(failure, "ips", ips_text);
                return ScanUdpEthError.Parse;
            }
            const ports_text = values.getString('p').?;
            const ports = PortSet.parse(ctx.allocator, ports_text) catch {
                setInvalid(failure, "ports", ports_text);
                return ScanUdpEthError.Parse;
            };
            var port_check = ports.iterator();
            if (port_check.next() == null) {
                setInvalid(failure, "ports", ports_text);
                return ScanUdpEthError.Parse;
            }
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return ScanUdpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return ScanUdpEthError.Parse;
            }
            const source_ethernet_text = values.getString('E').?;
            const source_ethernet = nz_net.net.ethernet.parseEthernetAddress(
                source_ethernet_text,
            ) catch {
                setInvalid(failure, "src-eth", source_ethernet_text);
                return ScanUdpEthError.Parse;
            };
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return ScanUdpEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return ScanUdpEthError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
                .ports = ports,
                .device = device,
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .min_ms = values.getU32('m') orelse 0,
                .max_ms = values.getU32('M') orelse 5000,
                .only_useful = values.getBool('u') orelse false,
                .num_targets = values.getU32('n') orelse 20,
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanUdpEthError!void {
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
    return ScanUdpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(70).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
    try buf.writeAll("\n  -p|--ports          list/range of ports (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IP (required at runtime)");
    try buf.writeAll("\n  -m|--min-ms          min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms          max wait for answers (default: 5000)");
    try buf.writeAll("\n  -u|--disp-useful     only display useful info");
    try buf.writeAll("\n  -n|--numtargets      simultaneous targets (default: 20, max: 200)");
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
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

const harness = @import("../../test_harness.zig");

const test_source_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_target_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_requester_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_target_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

const NeighborMapping = struct {
    address: IpAddress,
    ethernet: EthernetAddress,
};

const FakeNeighborResolver = struct {
    mappings: []const NeighborMapping = &.{},

    pub fn resolve(self: *const FakeNeighborResolver, address: IpAddress) ?EthernetAddress {
        for (self.mappings) |mapping| {
            if (mapping.address.eql(address)) return mapping.ethernet;
        }
        return null;
    }
};

fn buildPortUnreachableFrameV4(
    allocator: std.mem.Allocator,
    target_port: u16,
) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v4 = test_source_v4 },
        .{ .v4 = test_target_v4 },
        1,
        1024,
        target_port,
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
    const ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = test_target_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = test_source_eth,
        .source = test_target_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip);
}

fn buildPortUnreachableFrameV6(
    allocator: std.mem.Allocator,
    target_port: u16,
) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v6 = test_source_v6 },
        .{ .v6 = test_target_v6 },
        1,
        1024,
        target_port,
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
        test_target_v6,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = test_target_v6,
        .destination = test_source_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = test_source_eth,
        .source = test_target_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip);
}

fn buildArpRequestFrame(
    allocator: std.mem.Allocator,
    requester_ip: Ipv4Address,
) ![]u8 {
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = test_requester_eth,
        .sender_protocol = requester_ip,
        .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = test_source_v4,
    };
    const payload = try packet.encode(allocator);
    defer allocator.free(payload);
    return (EthernetFrame{
        .destination = EthernetAddress.fromBytes(.{
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        }),
        .source = test_requester_eth,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

// spec `t070_help_parses`
test "t070_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanUdpEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-udp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ports") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t070_missing_src_ip_fails`
test "t070_missing_src_ip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanUdpEthError.Parse,
        runScanUdpEthWith(
            &t.ctx,
            &.{
                "--ips",     "192.0.2.20",
                "--ports",   "53",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t070_timeout_perhaps_open`
test "t070_timeout_perhaps_open" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_v4 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "53",
            "--device",     "eth0",
            "--src-eth",    "0:2:3:4:5:6",
            "--src-ip",     "192.0.2.10",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : timeout (perhaps open)\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
    try std.testing.expect(sent.frame.destination.eql(test_target_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, sent.frame.ether_type.?);
    const ip = try Ipv4Packet.decode(sent.payload);
    try std.testing.expect(ip.packet.source.eql(test_source_v4));
    try std.testing.expect(ip.packet.destination.eql(test_target_v4));
    try std.testing.expectEqual(@as(u8, 128), ip.packet.time_to_live);
    try std.testing.expectEqual(nz_net.pkt.Ipv4Protocol.udp, ip.packet.resolvedProtocol());
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1024), udp.source_port);
    try std.testing.expectEqual(@as(u16, 53), udp.destination_port);
}

// spec `t070_closed_on_unreach`
test "t070_closed_on_unreach" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableFrameV4(t.ctx.allocator, 53);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_v4 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "53",
            "--device",     "eth0",
            "--src-eth",    "0:2:3:4:5:6",
            "--src-ip",     "192.0.2.10",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : closed\n",
        t.stdoutText(),
    );
}

test "t070_unknown_neighbor_warns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",     "192.0.2.20",
            "--ports",   "53",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--src-ip",  "192.0.2.10",
            "--max-ms",  "0",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "Warning : Eth address needed to reach 192.0.2.20 is unknown\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t070_useful_hides_closed_but_keeps_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableFrameV4(t.ctx.allocator, 53);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_v4 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--ports",       "53",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "192.0.2.10",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanUdpEthWith(
        &t2.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--ports",       "53",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "192.0.2.10",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        &resolver,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : timeout (perhaps open)\n",
        t2.stdoutText(),
    );
}

test "t070_arp_request_answered" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const arp_request = try buildArpRequestFrame(
        t.ctx.allocator,
        test_target_v4,
    );
    defer t.ctx.allocator.free(arp_request);
    var frames = [_][]const u8{arp_request};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_v4 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "53",
            "--device",     "eth0",
            "--src-eth",    "0:2:3:4:5:6",
            "--src-ip",     "192.0.2.10",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const arp_reply = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(arp_reply.frame.destination.eql(test_requester_eth));
    try std.testing.expect(arp_reply.frame.source.eql(test_source_eth));
    const arp = try ArpPacket.decode(arp_reply.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.reply, arp.operation);
    try std.testing.expect(arp.sender_protocol.eql(test_source_v4));
    try std.testing.expect(arp.target_protocol.eql(test_target_v4));
}

test "t070_ipv6_closed_on_unreach" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableFrameV6(t.ctx.allocator, 5353);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v6 = test_target_v6 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanUdpEthWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--ports",      "5353",
            "--device",     "eth0",
            "--src-eth",    "0:2:3:4:5:6",
            "--src-ip",     "2001:db8::10",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 - 5353 : closed\n",
        t.stdoutText(),
    );
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, sent.frame.ether_type.?);
    const ip = try Ipv6Packet.decode(sent.payload);
    try std.testing.expectEqual(@as(u8, 128), ip.packet.hop_limit);
    try std.testing.expectEqual(@as(u8, 17), ip.packet.next_header);
}
