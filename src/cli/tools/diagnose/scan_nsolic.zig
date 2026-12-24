//! 工具 150：对 IPv6 列表发送 Neighbor Solicitation 扫描主机（scan-nsolic）。
//!
//! 对照 `spec/netwox/diagnose/150.md` 与 `modules/scan.c` 的
//! `ICMP6ND` 路径：按首个目标从本机路由取得出接口、源 IPv6 与源 MAC，
//! 最多使用 200 个并发槽位；命中 Neighbor Advertisement 后打印
//! `{ip} : {eth}`，超时默认打印 `{ip} : unreached`（`--disp-useful` 时隐藏）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 150 失败。
pub const ScanNsolicError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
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
    destination: Ipv6Address,
    expire_at: std.Io.Clock.Timestamp,
};

/// 本机路由选出的 IPv6 Ethernet 端点。
pub const LocalEndpoint = struct {
    /// 出接口真实名字（由调用方持有）。
    device_name: []const u8,
    /// 源 IPv6。
    source_ip: Ipv6Address,
    /// 源 Ethernet。
    source_ethernet: EthernetAddress,
};

/// solicited-node 目标地址与 Ethernet 多播地址。
pub const SolicitedNodeTargets = struct {
    /// `ff02::1:ffXX:XXXX`。
    address: Ipv6Address,
    /// `33:33:ff:XX:XX:XX`。
    ethernet: EthernetAddress,
};

/// 解码后的 Neighbor Advertisement 关键字段。
pub const NeighborAdvertisementInfo = struct {
    /// NA 目标 IPv6。
    target: Ipv6Address,
    /// target link-layer address 选项。
    target_link_layer: EthernetAddress,
};

/// 将本机路由可达性转换为 Ethernet 设备、源 IPv6 与源 MAC。
pub fn selectLocalEndpoint(
    devices: []const nz_net.net.Device,
    reach: nz_net.net.conf.Reachability,
    failure: ?*Fail,
) ScanNsolicError!LocalEndpoint {
    if (reach.unresolved) {
        setOperationFailure(failure, "route reach");
        return ScanNsolicError.Channel;
    }
    const device_number = reach.device_number orelse {
        setOperationFailure(failure, "route device");
        return ScanNsolicError.Channel;
    };
    var device_name: ?[]const u8 = null;
    for (devices) |device| {
        if (device.number == device_number and device.hardware_type == .ethernet) {
            device_name = device.real_name;
            break;
        }
    }
    const resolved_device = device_name orelse {
        setOperationFailure(failure, "route device");
        return ScanNsolicError.Channel;
    };
    const source_address = reach.source_ip orelse {
        setOperationFailure(failure, "route source");
        return ScanNsolicError.Channel;
    };
    const source_ip = switch (source_address) {
        .v6 => |address| address,
        .v4 => {
            setOperationFailure(failure, "route family");
            return ScanNsolicError.Channel;
        },
    };
    const source_ethernet = reach.source_ethernet orelse {
        setOperationFailure(failure, "route source-eth");
        return ScanNsolicError.Channel;
    };
    return .{
        .device_name = resolved_device,
        .source_ip = source_ip,
        .source_ethernet = source_ethernet,
    };
}

/// 由目标 IPv6 推导 solicited-node 多播 IP 与 Ethernet MAC。
pub fn solicitedNodeTargets(address: Ipv6Address) SolicitedNodeTargets {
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
            0x33,
            0x33,
            0xff,
            address.octets[13],
            address.octets[14],
            address.octets[15],
        }),
    };
}

/// 构造一次完整 Ethernet+IPv6+ICMPv6 Neighbor Solicitation。
pub fn buildNeighborSolicitation(
    allocator: std.mem.Allocator,
    source_ip: Ipv6Address,
    source_ethernet: EthernetAddress,
    target_ip: Ipv6Address,
    failure: ?*Fail,
) ScanNsolicError![]u8 {
    const multicast = solicitedNodeTargets(target_ip);
    var link_option: [8]u8 = .{ 1, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(link_option[2..8], &source_ethernet.octets);
    const icmp = Icmp6Packet{
        .kind = .neighbor_solicitation,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_solicitation = .{
            .reserved = 0,
            .target = target_ip,
            .options = &link_option,
        } },
    };
    const icmp_bytes = icmp.encodeWithIpv6Pseudo(
        allocator,
        source_ip,
        multicast.address,
    ) catch {
        setOperationFailure(failure, "packet encode");
        return ScanNsolicError.Encode;
    };
    defer allocator.free(icmp_bytes);
    const ip = (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = source_ip,
        .destination = multicast.address,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator) catch {
        setOperationFailure(failure, "packet encode");
        return ScanNsolicError.Encode;
    };
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = multicast.ethernet,
        .source = source_ethernet,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip) catch {
        setOperationFailure(failure, "packet encode");
        return ScanNsolicError.Encode;
    };
}

/// 解码 Ethernet 帧中的 Neighbor Advertisement 及 target link-layer 选项。
pub fn decodeNeighborAdvertisement(
    dlt: Dlt,
    frame: []const u8,
) ?NeighborAdvertisementInfo {
    if (dlt != .ether) return null;
    const link = EthernetFrame.decode(frame) catch return null;
    if (!link.frame.resolvedEtherType().eql(.ipv6)) return null;
    const ip = Ipv6Packet.decode(link.payload) catch return null;
    if (ip.packet.hop_limit != 255) return null;
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        ip.packet.next_header,
        ip.payload,
    ) catch return null;
    if (upper.next_protocol != 58) return null;
    const icmp = Icmp6Packet.decode(
        ip.payload[upper.payload_offset..],
    ) catch return null;
    if (icmp.kind != .neighbor_advertisement or icmp.code != 0) return null;
    const advertisement = switch (icmp.message) {
        .neighbor_advertisement => |message| message,
        else => return null,
    };
    const target_link_layer = findTargetLinkLayerAddress(
        advertisement.options,
    ) orelse return null;
    return .{
        .target = advertisement.target,
        .target_link_layer = target_link_layer,
    };
}

fn findTargetLinkLayerAddress(options: []const u8) ?EthernetAddress {
    var offset: usize = 0;
    while (offset + 2 <= options.len) {
        const option_type = options[offset];
        const length_units = options[offset + 1];
        if (length_units == 0) return null;
        const option_len = @as(usize, length_units) * 8;
        if (offset + option_len > options.len) return null;
        if (option_type == 2 and option_len == 8) {
            return EthernetAddress.fromBytes(options[offset + 2 ..][0..6].*);
        }
        offset += option_len;
    }
    return null;
}

/// 默认入口：按首个目标解析本机路由并打开 Ethernet 嗅探/发送通道。
pub fn runScanNsolic(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanNsolicError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var first_iterator = options.addresses.iterator();
            const first = first_iterator.next().?;
            const first_v6 = switch (first) {
                .v6 => |address| address,
                .v4 => {
                    setOperationFailure(failure, "ICMP6 ND method is not valid for IPv4");
                    return ScanNsolicError.Parse;
                },
            };

            const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
                ctx.allocator,
                ctx.io,
            ) catch |query_error| switch (query_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "route reach");
                    return ScanNsolicError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            const reach = snapshot.reach(.{ .v6 = first_v6 }) catch {
                setOperationFailure(failure, "route reach");
                return ScanNsolicError.Channel;
            };
            const endpoint = try selectLocalEndpoint(
                snapshot.devices,
                reach,
                failure,
            );

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                endpoint.device_name,
                "icmp6",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return ScanNsolicError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", endpoint.device_name);
                    return ScanNsolicError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, endpoint.device_name) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanNsolicError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", endpoint.device_name);
                        return ScanNsolicError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            try runScan(
                ctx,
                options,
                endpoint.source_ip,
                endpoint.source_ethernet,
                &sniff,
                &spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IPv6 端点、嗅探与发送通道运行（测试/回放）。
pub fn runScanNsolicWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source_ip: Ipv6Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanNsolicError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            try runScan(
                ctx,
                options,
                source_ip,
                source_ethernet,
                sniff,
                spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runScan(
    ctx: *RunCtx,
    options: Options,
    source_ip: Ipv6Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanNsolicError!void {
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
                    .{ .v6 = slot.destination },
                    "unreached",
                    failure,
                );
            }
        }

        if (!last_target_tried) {
            var needs_expiry: [scan_icmp.max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            for (slots[0..target_limit], 0..) |*slot, index| {
                if (slot.in_use) continue;
                const address = iterator.next() orelse {
                    last_target_tried = true;
                    break;
                };
                const destination = switch (address) {
                    .v6 => |value| value,
                    .v4 => {
                        setOperationFailure(failure, "ICMP6 ND method is not valid for IPv4");
                        return ScanNsolicError.Encode;
                    },
                };
                if (options.min_ms > 0) {
                    try waitForSendSlot(ctx, &next_allowed, failure);
                }
                {
                    const request = try buildNeighborSolicitation(
                        ctx.allocator,
                        source_ip,
                        source_ethernet,
                        destination,
                        failure,
                    );
                    defer ctx.allocator.free(request);
                    spoof.send(request) catch |send_error| switch (send_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.NotImplemented => {
                            setUnsupported(failure, "link spoof is");
                            return ScanNsolicError.Unsupported;
                        },
                        else => {
                            setOperationFailure(failure, "send scan request");
                            return ScanNsolicError.Channel;
                        },
                    };
                }
                slot.* = .{
                    .in_use = true,
                    .destination = destination,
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
                        return ScanNsolicError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..target_limit],
                dlt,
                frame,
                failure,
            );
            timeout_ms = 0;
        }
    }
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    dlt: Dlt,
    frame: []const u8,
    failure: ?*Fail,
) ScanNsolicError!void {
    const reply = decodeNeighborAdvertisement(dlt, frame) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.target)) continue;
        slot.in_use = false;
        try printReply(ctx, slot.destination, reply.target_link_layer, failure);
        return;
    }
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanNsolicError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanNsolicError.Channel;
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
) ScanNsolicError!ParseOutcome {
    const schema = tool_schemas.tool150Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanNsolicError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanNsolicError.Parse;
            };
            var ip_check = addresses.iterator();
            const first = ip_check.next() orelse {
                setInvalid(failure, "ips", ips_text);
                return ScanNsolicError.Parse;
            };
            switch (first) {
                .v6 => {},
                .v4 => {
                    setInvalid(failure, "ips", ips_text);
                    return ScanNsolicError.Parse;
                },
            }
            return .{ .options = .{
                .addresses = addresses,
                .min_ms = values.getU32('m') orelse 0,
                .max_ms = values.getU32('M') orelse 5000,
                .only_useful = values.getBool('u') orelse false,
                .num_targets = values.getU32('n') orelse 20,
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanNsolicError!void {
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
    return ScanNsolicError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(150).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPv6 addresses (required)");
    try buf.writeAll("\n  -m|--min-ms         min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms         max wait for answers (default: 5000)");
    try buf.writeAll("\n  -u|--disp-useful    only display useful info");
    try buf.writeAll("\n  -n|--numtargets     simultaneous targets (default: 20, max: 200)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

/// 输出 `{ip} : {eth}` 单行并刷新。
pub fn printReply(
    ctx: *RunCtx,
    destination: Ipv6Address,
    ethernet: EthernetAddress,
    failure: ?*Fail,
) ScanNsolicError!void {
    const ip_text = destination.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(ip_text);
    const ethernet_text = ethernet.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(ethernet_text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("{s} : {s}\n", .{ ip_text, ethernet_text });
    ctx.stdout.writeAll(line.slice()) catch {
        setOperationFailure(failure, "packet display");
        return ScanNsolicError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return ScanNsolicError.Output;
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
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

fn buildNeighborAdvertisementFrame(
    allocator: std.mem.Allocator,
    target: Ipv6Address,
    include_link_option: bool,
) ![]u8 {
    var link_option: [8]u8 = .{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(link_option[2..8], &test_target_eth.octets);
    const icmp = Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .solicited = true,
            .override = true,
            .target = target,
            .options = if (include_link_option) &link_option else &.{},
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        target,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = target,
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

// spec `t150_help_parses`
test "t150_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runScanNsolicWith(
        &t.ctx,
        &.{"--help"},
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-nsolic") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t150_na_prints_eth`
test "t150_na_prints_eth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(
        t.ctx.allocator,
        test_target_v6,
        true,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanNsolicWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : 00:08:09:0a:0b:0c\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0xff, 0, 0, 0x20 },
    )));
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, sent.frame.ether_type.?);
    const ip = try Ipv6Packet.decode(sent.payload);
    try std.testing.expectEqual(@as(u8, 255), ip.packet.hop_limit);
    try std.testing.expectEqual(@as(u8, 58), ip.packet.next_header);
    try std.testing.expect(ip.packet.source.eql(test_source_v6));
    try std.testing.expect(ip.packet.destination.eql(Ipv6Address.fromGroups(
        .{ 0xff02, 0, 0, 0, 0, 1, 0xff00, 0x0020 },
    )));
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp6Type.neighbor_solicitation, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    const solicitation = icmp.message.neighbor_solicitation;
    try std.testing.expect(solicitation.target.eql(test_target_v6));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 1, 1, 0, 2, 3, 4, 5, 6 },
        solicitation.options,
    );
}

test "t150_timeout_unreached" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanNsolicWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : unreached\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t150_missing_na_option_ignored" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(
        t.ctx.allocator,
        test_target_v6,
        false,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanNsolicWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : unreached\n",
        t.stdoutText(),
    );
}

test "t150_useful_hides_unreached_but_keeps_na" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanNsolicWith(
        &t.ctx,
        &.{
            "--ips",         "2001:db8::20",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    const reply = try buildNeighborAdvertisementFrame(
        t2.ctx.allocator,
        test_target_v6,
        true,
    );
    defer t2.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanNsolicWith(
        &t2.ctx,
        &.{
            "--ips",         "2001:db8::20",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        test_source_v6,
        test_source_eth,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : 00:08:09:0a:0b:0c\n",
        t2.stdoutText(),
    );
}

test "t150_ipv4_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        ScanNsolicError.Parse,
        runScanNsolicWith(
            &t.ctx,
            &.{ "--ips", "192.0.2.20" },
            test_source_v6,
            test_source_eth,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t150_select_local_endpoint" {
    const inventory = nz_net.net.FakeDeviceInventory.sample();
    const reach = nz_net.net.conf.Reachability{
        .device_number = 1,
        .source_ip = .{ .v6 = test_source_v6 },
        .source_ethernet = test_source_eth,
        .destination_ethernet = null,
        .unresolved = false,
    };
    const endpoint = try selectLocalEndpoint(inventory.devices, reach, null);
    try std.testing.expectEqualStrings("en0", endpoint.device_name);
    try std.testing.expect(endpoint.source_ip.eql(test_source_v6));
    try std.testing.expect(endpoint.source_ethernet.eql(test_source_eth));
}
