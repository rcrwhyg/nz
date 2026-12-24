//! 工具 66：通过显式 Ethernet/IP 字段进行 ICMP 存活扫描（scan-icmp-eth）。
//!
//! 对照 `spec/netwox/diagnose/066.md` 与 `modules/scan.c` 的
//! `PING_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip，逐目标从
//! 邻居表解析目的 MAC，经 `Sniff + LinkSpoof` 发送 Ethernet 封装 Echo，
//! 并在扫描期间应答针对显式源 IP 的 ARP / ICMPv6 Neighbor Solicitation。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const trace_icmp = @import("trace_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const DecodedEthernetFrame = nz_net.pkt.stack_eth.DecodedEthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const ArpPacket = nz_net.pkt.ArpPacket;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 66 失败。
pub const ScanIcmpEthError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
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
    id: u32,
    expire_at: std.Io.Clock.Timestamp,
};

/// 基于系统配置快照的邻居 MAC 解析器。
pub const SystemNeighborResolver = struct {
    snapshot: *nz_net.net.system_inventory.SystemLocalConfiguration,

    /// 解析目标 IP 对应的下一跳 MAC；不可达时返回 null。
    pub fn resolve(
        self: *const SystemNeighborResolver,
        address: IpAddress,
    ) ?EthernetAddress {
        const reach = self.snapshot.reach(address) catch return null;
        if (reach.unresolved) return null;
        return reach.destination_ethernet;
    }
};

/// 默认入口：显式 EthIP 字段 + sniff/link spoof 通道。
pub fn runScanIcmpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanIcmpEthError![]u8 {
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
                    return ScanIcmpEthError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            var resolver = SystemNeighborResolver{ .snapshot = snapshot };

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
                    return ScanIcmpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return ScanIcmpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanIcmpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return ScanIcmpEthError.Channel;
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
pub fn runScanIcmpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanIcmpEthError![]u8 {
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
) ScanIcmpEthError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = scan_icmp.effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = options.addresses.iterator();
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..target_limit]) |*slot| {
            if (!slot.in_use) continue;
            if (!now.compare(.gte, slot.expire_at)) continue;
            slot.in_use = false;
            if (!options.only_useful) {
                try scan_icmp.printStatus(
                    ctx,
                    slot.destination,
                    "unreached",
                    failure,
                );
            }
        }

        if (!last_target_tried) {
            var needs_expiry: [scan_icmp.max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            fill_slots: {
                for (slots[0..target_limit], 0..) |*slot, index| {
                    if (slot.in_use) continue;
                    while (true) {
                        const destination = iterator.next() orelse {
                            last_target_tried = true;
                            break :fill_slots;
                        };
                        const destination_ethernet = resolver.resolve(destination) orelse {
                            try printNeighborWarning(ctx, destination, failure);
                            continue;
                        };
                        if (options.min_ms > 0) {
                            try waitForSendSlot(ctx, &next_allowed, failure);
                        }
                        const id = random.nextU32();
                        {
                            const request_ip = try scan_icmp.buildEchoRequest(
                                ctx.allocator,
                                options.source_ip,
                                destination,
                                id,
                                random,
                                failure,
                            );
                            defer ctx.allocator.free(request_ip);
                            const frame = EthernetFrame{
                                .destination = destination_ethernet,
                                .source = options.source_ethernet,
                                .ether_type = switch (destination) {
                                    .v4 => .ipv4,
                                    .v6 => .ipv6,
                                },
                            };
                            const request = frame.encodeWithPayload(
                                ctx.allocator,
                                request_ip,
                            ) catch {
                                setOperationFailure(failure, "packet encode");
                                return ScanIcmpEthError.Encode;
                            };
                            defer ctx.allocator.free(request);
                            spoof.send(request) catch |send_error| switch (send_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                error.NotImplemented => {
                                    setUnsupported(failure, "link spoof is");
                                    return ScanIcmpEthError.Unsupported;
                                },
                                else => {
                                    setOperationFailure(failure, "send scan request");
                                    return ScanIcmpEthError.Channel;
                                },
                            };
                        }
                        slot.* = .{
                            .in_use = true,
                            .destination = destination,
                            .id = id,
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
                        return ScanIcmpEthError.Channel;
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
    failure: ?*Fail,
) ScanIcmpEthError!void {
    if (try answerAliveControl(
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
    const reply = scan_icmp.decodeEchoReply(source_ip, ip_bytes) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.source)) continue;
        if (reply.id != @as(u16, @intCast(slot.id & 0xFF))) continue;
        if (reply.sequence_number != @as(u16, @truncate(slot.id >> 16))) continue;
        slot.in_use = false;
        try scan_icmp.printStatus(ctx, slot.destination, "reached", failure);
        return;
    }
}

/// 应答针对显式源 IP 的 ARP Request / ICMPv6 Neighbor Solicitation。
pub fn answerAliveControl(
    ctx: *RunCtx,
    source_ip: IpAddress,
    source_ethernet: EthernetAddress,
    frame: []const u8,
    spoof: anytype,
    failure: ?*Fail,
) ScanIcmpEthError!bool {
    const link = EthernetFrame.decode(frame) catch return false;
    const ether_type = link.frame.resolvedEtherType();
    if (ether_type.eql(.arp)) {
        return answerArpRequest(
            ctx,
            source_ip,
            source_ethernet,
            link,
            spoof,
            failure,
        );
    }
    if (ether_type.eql(.ipv6)) {
        return answerNeighborSolicitation(
            ctx,
            source_ip,
            source_ethernet,
            link,
            spoof,
            failure,
        );
    }
    return false;
}

fn answerArpRequest(
    ctx: *RunCtx,
    source_ip: IpAddress,
    source_ethernet: EthernetAddress,
    link: DecodedEthernetFrame,
    spoof: anytype,
    failure: ?*Fail,
) ScanIcmpEthError!bool {
    const local_ip = switch (source_ip) {
        .v4 => |address| address,
        .v6 => return false,
    };
    const request = ArpPacket.decode(link.payload) catch return false;
    if (request.operation != .request) return false;
    if (!request.target_protocol.eql(local_ip)) return false;
    const reply = ArpPacket{
        .operation = .reply,
        .sender_hardware = source_ethernet,
        .sender_protocol = local_ip,
        .target_hardware = request.sender_hardware,
        .target_protocol = request.sender_protocol,
    };
    const payload = reply.encode(ctx.allocator) catch {
        setOperationFailure(failure, "packet encode");
        return ScanIcmpEthError.Encode;
    };
    defer ctx.allocator.free(payload);
    const frame = (EthernetFrame{
        .destination = request.sender_hardware,
        .source = source_ethernet,
        .ether_type = .arp,
    }).encodeWithPayload(ctx.allocator, payload) catch {
        setOperationFailure(failure, "packet encode");
        return ScanIcmpEthError.Encode;
    };
    defer ctx.allocator.free(frame);
    try sendControlFrame(spoof, frame, failure);
    return true;
}

fn answerNeighborSolicitation(
    ctx: *RunCtx,
    source_ip: IpAddress,
    source_ethernet: EthernetAddress,
    link: DecodedEthernetFrame,
    spoof: anytype,
    failure: ?*Fail,
) ScanIcmpEthError!bool {
    const local_ip = switch (source_ip) {
        .v4 => return false,
        .v6 => |address| address,
    };
    const outer = Ipv6Packet.decode(link.payload) catch return false;
    if (outer.packet.hop_limit != 255) return false;
    const targets = solicitedNodeTargets(local_ip);
    if (!link.frame.destination.eql(targets.ethernet)) return false;
    if (!outer.packet.destination.eql(targets.address)) return false;
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        outer.packet.next_header,
        outer.payload,
    ) catch return false;
    if (upper.next_protocol != 58) return false;
    const icmp = Icmp6Packet.decode(
        outer.payload[upper.payload_offset..],
    ) catch return false;
    if (icmp.kind != .neighbor_solicitation or icmp.code != 0) return false;
    const solicitation = switch (icmp.message) {
        .neighbor_solicitation => |message| message,
        else => return false,
    };
    if (!solicitation.target.eql(local_ip)) return false;

    var options: [8]u8 = .{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(options[2..8], &source_ethernet.octets);
    const advertisement = Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .router = false,
            .solicited = true,
            .override = true,
            .reserved = 0,
            .target = local_ip,
            .options = &options,
        } },
    };
    const icmp_bytes = advertisement.encodeWithIpv6Pseudo(
        ctx.allocator,
        local_ip,
        outer.packet.source,
    ) catch {
        setOperationFailure(failure, "packet encode");
        return ScanIcmpEthError.Encode;
    };
    defer ctx.allocator.free(icmp_bytes);
    const reply_ip = (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = local_ip,
        .destination = outer.packet.source,
        .payload = icmp_bytes,
        .payload_length = null,
    });
    const ip_bytes = reply_ip.encode(ctx.allocator) catch {
        setOperationFailure(failure, "packet encode");
        return ScanIcmpEthError.Encode;
    };
    defer ctx.allocator.free(ip_bytes);
    const frame = (EthernetFrame{
        .destination = link.frame.source,
        .source = source_ethernet,
        .ether_type = .ipv6,
    }).encodeWithPayload(ctx.allocator, ip_bytes) catch {
        setOperationFailure(failure, "packet encode");
        return ScanIcmpEthError.Encode;
    };
    defer ctx.allocator.free(frame);
    try sendControlFrame(spoof, frame, failure);
    return true;
}

fn sendControlFrame(
    spoof: anytype,
    frame: []const u8,
    failure: ?*Fail,
) ScanIcmpEthError!void {
    spoof.send(frame) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setUnsupported(failure, "link spoof is");
            return ScanIcmpEthError.Unsupported;
        },
        else => {
            setOperationFailure(failure, "send control reply");
            return ScanIcmpEthError.Channel;
        },
    };
}

fn solicitedNodeTargets(address: Ipv6Address) struct {
    address: Ipv6Address,
    ethernet: EthernetAddress,
} {
    var octets: [16]u8 = @splat(0);
    octets[0] = 0xff;
    octets[1] = 0x02;
    octets[11] = 0x01;
    octets[12] = 0xff;
    octets[13] = address.octets[13];
    octets[14] = address.octets[14];
    octets[15] = address.octets[15];
    return .{
        .address = Ipv6Address.fromBytes(octets),
        .ethernet = EthernetAddress.fromBytes(.{
            0x33,               0x33,               0xff,
            address.octets[13], address.octets[14], address.octets[15],
        }),
    };
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanIcmpEthError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanIcmpEthError.Channel;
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

/// 输出未知目标 MAC 警告。
pub fn printNeighborWarning(
    ctx: *RunCtx,
    address: IpAddress,
    failure: ?*Fail,
) ScanIcmpEthError!void {
    const ip_text = address.textAlloc(ctx.allocator) catch return error.OutOfMemory;
    defer ctx.allocator.free(ip_text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print(
        "Warning : Eth address needed to reach {s} is unknown\n",
        .{ip_text},
    );
    try writeOutput(ctx, line.slice(), failure);
}

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) ScanIcmpEthError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return ScanIcmpEthError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return ScanIcmpEthError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanIcmpEthError!ParseOutcome {
    const schema = tool_schemas.tool66Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanIcmpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanIcmpEthError.Parse;
            };
            var check_iterator = addresses.iterator();
            if (check_iterator.next() == null) {
                setInvalid(failure, "ips", ips_text);
                return ScanIcmpEthError.Parse;
            }
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return ScanIcmpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return ScanIcmpEthError.Parse;
            }
            const source_ethernet_text = values.getString('E').?;
            const source_ethernet = nz_net.net.ethernet.parseEthernetAddress(
                source_ethernet_text,
            ) catch {
                setInvalid(failure, "src-eth", source_ethernet_text);
                return ScanIcmpEthError.Parse;
            };
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return ScanIcmpEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return ScanIcmpEthError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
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

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanIcmpEthError!void {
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
    return ScanIcmpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(66).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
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

fn buildEchoReplyFrameV4(
    allocator: std.mem.Allocator,
    target_ip: Ipv4Address,
    id: u16,
    sequence_number: u16,
) ![]u8 {
    const icmp = Icmp4Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = id,
            .sequence_number = sequence_number,
            .data = "abcdefghijkm",
        } },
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
        .source = target_ip,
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

fn buildEchoReplyFrameV6(
    allocator: std.mem.Allocator,
    target_ip: Ipv6Address,
    id: u16,
    sequence_number: u16,
) ![]u8 {
    const icmp = Icmp6Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = id,
            .sequence_number = sequence_number,
            .data = "abcdefghijkm",
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        target_ip,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = target_ip,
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
    target_ip: Ipv4Address,
) ![]u8 {
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = test_requester_eth,
        .sender_protocol = target_ip,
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

fn buildNeighborSolicitationFrame(
    allocator: std.mem.Allocator,
    requester_ip: Ipv6Address,
) ![]u8 {
    const targets = solicitedNodeTargets(test_source_v6);
    const icmp = Icmp6Packet{
        .kind = .neighbor_solicitation,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_solicitation = .{
            .target = test_source_v6,
            .options = &.{},
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        requester_ip,
        targets.address,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = requester_ip,
        .destination = targets.address,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = targets.ethernet,
        .source = test_requester_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip);
}

// spec `t066_help_parses`
test "t066_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanIcmpEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-icmp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t066_missing_src_eth_fails`
test "t066_missing_src_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanIcmpEthError.Parse,
        runScanIcmpEthWith(
            &t.ctx,
            &.{
                "--ips",    "192.0.2.20",
                "--device", "eth0",
                "--src-ip", "192.0.2.10",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t066_reached_line`：注入 EthIP Echo Reply 出现 reached
test "t066_reached_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildEchoReplyFrameV4(
        t.ctx.allocator,
        test_target_v4,
        0,
        0,
    );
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
    _ = try runScanIcmpEthWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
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
    try std.testing.expectEqualStrings("192.0.2.20 : reached\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
    try std.testing.expect(sent.frame.destination.eql(test_target_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, sent.frame.ether_type.?);
    const ip = try Ipv4Packet.decode(sent.payload);
    try std.testing.expect(ip.packet.source.eql(test_source_v4));
    try std.testing.expect(ip.packet.destination.eql(test_target_v4));
    try std.testing.expectEqual(@as(u8, 128), ip.packet.time_to_live);
}

test "t066_unknown_neighbor_warns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    _ = try runScanIcmpEthWith(
        &t.ctx,
        &.{
            "--ips",     "192.0.2.20",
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

test "t066_arp_request_answered" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const arp_request = try buildArpRequestFrame(
        t.ctx.allocator,
        test_target_v4,
    );
    defer t.ctx.allocator.free(arp_request);
    const reply = try buildEchoReplyFrameV4(
        t.ctx.allocator,
        test_target_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{ arp_request, reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_v4 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanIcmpEthWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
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
    try std.testing.expectEqualStrings("192.0.2.20 : reached\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const arp_reply = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(arp_reply.frame.destination.eql(test_requester_eth));
    try std.testing.expect(arp_reply.frame.source.eql(test_source_eth));
    const arp = try ArpPacket.decode(arp_reply.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.reply, arp.operation);
    try std.testing.expect(arp.sender_protocol.eql(test_source_v4));
    try std.testing.expect(arp.target_protocol.eql(test_target_v4));
}

test "t066_ipv6_reached_and_ns_answered" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const ns = try buildNeighborSolicitationFrame(
        t.ctx.allocator,
        test_target_v6,
    );
    defer t.ctx.allocator.free(ns);
    const reply = try buildEchoReplyFrameV6(
        t.ctx.allocator,
        test_target_v6,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{ ns, reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v6 = test_target_v6 },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanIcmpEthWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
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
    try std.testing.expectEqualStrings("2001:db8::20 : reached\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const na_frame = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(na_frame.frame.destination.eql(test_requester_eth));
    try std.testing.expect(na_frame.frame.source.eql(test_source_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, na_frame.frame.ether_type.?);
    const na_ip = try Ipv6Packet.decode(na_frame.payload);
    try std.testing.expectEqual(@as(u8, 255), na_ip.packet.hop_limit);
    const na = try Icmp6Packet.decode(na_ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp6Type.neighbor_advertisement, na.kind);
    try std.testing.expect(na.message.neighbor_advertisement.solicited);
    try std.testing.expect(na.message.neighbor_advertisement.override);
    try std.testing.expect(na.message.neighbor_advertisement.target.eql(test_source_v6));
}
