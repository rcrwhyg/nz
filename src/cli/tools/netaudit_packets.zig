//! 工具 73–86 的报文构造与匹配（纯逻辑，便于假通道回放）。
//!
//! 对照 `tools/000073.c`–`000086.c` 与 `modules/{alive,icmperr,icmp6nd}.c`。
//! 所有生产发送仍由 `net/sniff`、`net/spoof` 注入/打开；本文件不触碰网络。

const std = @import("std");
const nz_net = @import("nz_net");

const err = nz_net.err;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddressSet = nz_net.net.ethernet.EthernetAddressSet;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const ArpPacket = nz_net.pkt.ArpPacket;
const ExtensionHeader = nz_net.pkt.stack_ip6ext.ExtensionHeader;

/// 工具 73/74/75 的固定载荷。
pub const fragment_data =
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";
/// 工具 75 的固定载荷。
pub const cam_data =
    "Eabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";

/// 模拟主机的一条地址绑定。
pub const Binding = struct {
    ip: IpAddress,
    ethernet: EthernetAddress,
};

const MappingMode = enum {
    one_to_one,
    several_to_one,
    several_to_several,
};

/// 工具 73 的 IP→Ethernet 绑定表。
pub const BindingTable = struct {
    allocator: std.mem.Allocator,
    bindings: []Binding,
    mode: MappingMode,

    /// 解析 `--ips` / `--eths` 并按上游顺序/数量规则配对。
    pub fn parse(
        allocator: std.mem.Allocator,
        ips_text: []const u8,
        eths_text: []const u8,
    ) err.Error!BindingTable {
        var ip_set = IpAddressSet.parse(allocator, ips_text) catch |e| return e;
        defer ip_set.deinit(allocator);
        const ips = try ip_set.expandPreservingOrder(allocator);
        errdefer allocator.free(ips);
        if (ips.len == 0) return err.Error.InvalidParameter;

        var eth_set = EthernetAddressSet.parse(allocator, eths_text) catch |e|
            return e;
        defer eth_set.deinit(allocator);
        const eths = try eth_set.expandPreservingOrder(allocator);
        errdefer allocator.free(eths);
        if (eths.len == 0) return err.Error.InvalidParameter;

        // 对齐 t000073_init：一个 IP 配多个 Ethernet 属于参数错误。
        if (ips.len == 1 and eths.len > 1) return err.Error.InvalidParameter;
        if (ips.len > 1 and eths.len < ips.len) return err.Error.InvalidParameter;

        const bindings = try allocator.alloc(Binding, ips.len);
        errdefer allocator.free(bindings);
        for (ips, 0..) |ip, index| {
            bindings[index] = .{
                .ip = ip,
                .ethernet = if (eths.len == 1)
                    eths[0]
                else
                    eths[index],
            };
        }
        return .{
            .allocator = allocator,
            .bindings = bindings,
            .mode = if (ips.len == 1 and eths.len == 1)
                .one_to_one
            else if (eths.len == 1)
                .several_to_one
            else
                .several_to_several,
        };
    }

    /// 释放绑定表。
    pub fn deinit(self: *BindingTable) void {
        self.allocator.free(self.bindings);
        self.bindings = &.{};
    }

    /// 查找单播地址或 IPv6 solicited-node 组播对应的绑定。
    pub fn find(self: *const BindingTable, candidate: IpAddress) ?Binding {
        for (self.bindings) |binding| {
            if (binding.ip.eql(candidate)) return binding;
        }
        return switch (candidate) {
            .v4 => null,
            .v6 => |wanted| blk: {
                for (self.bindings) |binding| {
                    switch (binding.ip) {
                        .v4 => {},
                        .v6 => |fake| {
                            if (wanted.eql(solicitedNodeAddress(fake))) {
                                break :blk binding;
                            }
                        },
                    }
                }
                break :blk null;
            },
        };
    }
};

fn solicitedNodeAddress(address: Ipv6Address) Ipv6Address {
    var bytes: [16]u8 = @splat(0);
    bytes[0] = 0xff;
    bytes[1] = 0x02;
    bytes[11] = 0x01;
    bytes[12] = 0xff;
    bytes[13] = address.octets[13];
    bytes[14] = address.octets[14];
    bytes[15] = address.octets[15];
    return Ipv6Address.fromBytes(bytes);
}

fn solicitedNodeEthernet(address: Ipv6Address) EthernetAddress {
    return EthernetAddress.fromBytes(.{
        0x33,
        0x33,
        0xff,
        address.octets[13],
        address.octets[14],
        address.octets[15],
    });
}

/// 构造工具 73 对一帧输入的可能应答；不匹配或禁答返回 null。
pub fn presenceReply(
    allocator: std.mem.Allocator,
    table: *const BindingTable,
    input: []const u8,
    answer_arp: bool,
    answer_ping: bool,
) err.Error!?[]u8 {
    const decoded_link = EthernetFrame.decode(input) catch return null;
    const ether_type = decoded_link.frame.ether_type orelse return null;
    if (ether_type.eql(.arp)) {
        if (!answer_arp) return null;
        const request = ArpPacket.decode(decoded_link.payload) catch return null;
        if (request.operation != .request) return null;
        const binding = table.find(.{ .v4 = request.target_protocol }) orelse return null;
        const fake_v4 = switch (binding.ip) {
            .v4 => |address| address,
            .v6 => return null,
        };
        return try buildArpReply(
            allocator,
            binding.ethernet,
            fake_v4,
            request.sender_hardware,
            request.sender_protocol,
        );
    }
    if (ether_type.eql(.ipv4)) {
        if (!answer_ping) return null;
        const ip = Ipv4Packet.decode(decoded_link.payload) catch return null;
        if (!ip.packet.resolvedProtocol().eql(.icmp)) return null;
        const binding = table.find(.{ .v4 = ip.packet.destination }) orelse return null;
        if (!decoded_link.frame.destination.eql(binding.ethernet)) return null;
        const fake_v4 = switch (binding.ip) {
            .v4 => |address| address,
            .v6 => return null,
        };
        const icmp = Icmp4Packet.decode(ip.payload) catch return null;
        if (icmp.kind != .echo_request or icmp.code != 0) return null;
        return try buildIpv4EchoReply(
            allocator,
            binding.ethernet,
            decoded_link.frame.source,
            fake_v4,
            ip.packet.source,
            icmp,
        );
    }
    if (ether_type.eql(.ipv6)) {
        const ip = Ipv6Packet.decode(decoded_link.payload) catch return null;
        const scan = nz_net.pkt.locateIpv6UpperLayer(
            ip.packet.next_header,
            ip.payload,
        ) catch return null;
        if (scan.next_protocol != 58) return null;
        const binding = table.find(.{ .v6 = ip.packet.destination }) orelse return null;
        const fake_v6 = switch (binding.ip) {
            .v4 => return null,
            .v6 => |address| address,
        };
        const icmp_bytes = ip.payload[scan.payload_offset..];
        const icmp = Icmp6Packet.decode(icmp_bytes) catch return null;

        if (answer_arp and icmp.kind == .neighbor_solicitation and icmp.code == 0) {
            if (ip.packet.hop_limit != 255) return null;
            const needed_ip = solicitedNodeAddress(fake_v6);
            const needed_eth = solicitedNodeEthernet(fake_v6);
            if (!ip.packet.destination.eql(needed_ip)) return null;
            if (!decoded_link.frame.destination.eql(needed_eth)) return null;
            const target = switch (icmp.message) {
                .neighbor_solicitation => |message| message.target,
                else => return null,
            };
            if (!target.eql(fake_v6)) return null;
            return try buildNeighborAdvertisement(
                allocator,
                binding.ethernet,
                decoded_link.frame.source,
                fake_v6,
                ip.packet.source,
            );
        }

        if (!answer_ping) return null;
        if (!decoded_link.frame.destination.eql(binding.ethernet)) return null;
        if (!ip.packet.destination.eql(fake_v6)) return null;
        if (icmp.kind != .echo_request or icmp.code != 0) return null;
        const source_v6 = ip.packet.source;
        return try buildIpv6EchoReply(
            allocator,
            binding.ethernet,
            decoded_link.frame.source,
            fake_v6,
            source_v6,
            icmp,
        );
    }
    return null;
}

fn buildArpReply(
    allocator: std.mem.Allocator,
    fake_mac: EthernetAddress,
    fake_ip: Ipv4Address,
    requester_mac: EthernetAddress,
    requester_ip: Ipv4Address,
) err.Error![]u8 {
    const arp = ArpPacket{
        .operation = .reply,
        .sender_hardware = fake_mac,
        .sender_protocol = fake_ip,
        .target_hardware = requester_mac,
        .target_protocol = requester_ip,
    };
    const payload = try arp.encode(allocator);
    defer allocator.free(payload);
    return (EthernetFrame{
        .destination = requester_mac,
        .source = fake_mac,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

fn buildIpv4EchoReply(
    allocator: std.mem.Allocator,
    fake_mac: EthernetAddress,
    requester_mac: EthernetAddress,
    fake_ip: Ipv4Address,
    requester_ip: Ipv4Address,
    request: Icmp4Packet,
) err.Error![]u8 {
    var reply = request;
    reply.kind = .echo_reply;
    reply.code = 0;
    reply.checksum = null;
    const icmp_bytes = try reply.encode(allocator);
    defer allocator.free(icmp_bytes);
    const ip_bytes = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = fake_ip,
        .destination = requester_ip,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(ip_bytes);
    return (EthernetFrame{
        .destination = requester_mac,
        .source = fake_mac,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

fn buildIpv6EchoReply(
    allocator: std.mem.Allocator,
    fake_mac: EthernetAddress,
    requester_mac: EthernetAddress,
    fake_ip: Ipv6Address,
    requester_ip: Ipv6Address,
    request: Icmp6Packet,
) err.Error![]u8 {
    var reply = request;
    reply.kind = .echo_reply;
    reply.code = 0;
    reply.checksum = null;
    const icmp_bytes = try reply.encodeWithIpv6Pseudo(
        allocator,
        fake_ip,
        requester_ip,
    );
    defer allocator.free(icmp_bytes);
    const ip_bytes = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = fake_ip,
        .destination = requester_ip,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    return (EthernetFrame{
        .destination = requester_mac,
        .source = fake_mac,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
}

fn buildNeighborAdvertisement(
    allocator: std.mem.Allocator,
    fake_mac: EthernetAddress,
    requester_mac: EthernetAddress,
    fake_ip: Ipv6Address,
    requester_ip: Ipv6Address,
) err.Error![]u8 {
    var option: [8]u8 = undefined;
    option[0] = 2; // destination link-layer address
    option[1] = 1;
    @memcpy(option[2..8], &fake_mac.octets);
    const icmp = Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .solicited = true,
            .override = true,
            .target = fake_ip,
            .options = &option,
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        fake_ip,
        requester_ip,
    );
    defer allocator.free(icmp_bytes);
    const ip_bytes = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = fake_ip,
        .destination = requester_ip,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    return (EthernetFrame{
        .destination = requester_mac,
        .source = fake_mac,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
}

/// 一对随机分片。
pub const FragmentPair = struct {
    first: []u8,
    second: []u8,

    /// 释放两片。
    pub fn deinit(self: *FragmentPair, allocator: std.mem.Allocator) void {
        allocator.free(self.first);
        allocator.free(self.second);
        self.* = undefined;
    }
};

fn nextRange(random: anytype, low: u32, high: u32) u32 {
    if (low >= high) return low;
    const span: u64 = @as(u64, high) - @as(u64, low) + 1;
    return low + @as(u32, @intCast(@mod(
        @as(u64, random.nextU32()),
        span,
    )));
}

fn randomByte(random: anytype, low: u8, high: u8) u8 {
    return @intCast(nextRange(random, low, high));
}

fn nextTcpSequence(random: anytype) u32 {
    return @max(@as(u32, 1), random.nextU32());
}

/// 构造工具 74 的一片首片和一片中间分片。
pub fn buildFragmentPair(
    allocator: std.mem.Allocator,
    destination: IpAddress,
    protocol_arg: u32,
    random: anytype,
) err.Error!FragmentPair {
    if (protocol_arg > 255) return err.Error.InvalidParameter;
    return switch (destination) {
        .v4 => |dst| blk: {
            var proto: u8 = @intCast(protocol_arg);
            if (proto == 0) proto = randomByte(random, 0, 255);
            const first = try (Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = true,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .{ .other = proto },
                .header_checksum = null,
                .source = Ipv4Address.fromU32(nextRange(
                    random,
                    1,
                    0xFFFFFFFE,
                )),
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            }).encodeWithPayload(allocator, fragment_data);
            errdefer allocator.free(first);
            const second = try (Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = true,
                .fragment_offset = @intCast(nextRange(random, 10, 0x1FFF)),
                .time_to_live = 128,
                .protocol = .{ .other = proto },
                .header_checksum = null,
                .source = Ipv4Address.fromU32(nextRange(
                    random,
                    1,
                    0xFFFFFFFE,
                )),
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            }).encodeWithPayload(allocator, fragment_data);
            break :blk .{ .first = first, .second = second };
        },
        .v6 => |dst| blk: {
            var source = dst.octets;
            source[12] = randomByte(random, 1, 254);
            source[13] = randomByte(random, 1, 254);
            source[14] = randomByte(random, 1, 254);
            source[15] = randomByte(random, 1, 254);
            var next_proto: u8 = @intCast(protocol_arg);
            if (next_proto == 0) next_proto = randomByte(random, 0, 255);
            const fragment_id = nextRange(random, 1, 0x0FFFFFFF);
            const first_ext = try (ExtensionHeader{ .fragment = .{
                .next_header = next_proto,
                .fragment_offset = 0,
                .more_fragments = true,
                .identification = fragment_id,
            } }).encode(allocator);
            defer allocator.free(first_ext);
            const first_payload = try concat(
                allocator,
                &.{ first_ext, fragment_data },
            );
            defer allocator.free(first_payload);
            const first = try (Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 44,
                .hop_limit = 128,
                .source = Ipv6Address.fromBytes(source),
                .destination = dst,
                .payload = first_payload,
                .payload_length = null,
            }).encode(allocator);
            errdefer allocator.free(first);
            const second_ext = try (ExtensionHeader{ .fragment = .{
                .next_header = next_proto,
                .fragment_offset = @intCast(nextRange(random, 10, 0x1FFF)),
                .more_fragments = true,
                .identification = fragment_id,
            } }).encode(allocator);
            defer allocator.free(second_ext);
            const second_payload = try concat(
                allocator,
                &.{ second_ext, fragment_data },
            );
            defer allocator.free(second_payload);
            const second = try (Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 44,
                .hop_limit = 128,
                .source = Ipv6Address.fromBytes(source),
                .destination = dst,
                .payload = second_payload,
                .payload_length = null,
            }).encode(allocator);
            break :blk .{ .first = first, .second = second };
        },
    };
}

fn concat(
    allocator: std.mem.Allocator,
    chunks: []const []const u8,
) err.Error![]u8 {
    var total: usize = 0;
    for (chunks) |chunk| total = std.math.add(usize, total, chunk.len) catch
        return err.Error.InvalidParameter;
    const result = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    var offset: usize = 0;
    for (chunks) |chunk| {
        @memcpy(result[offset .. offset + chunk.len], chunk);
        offset += chunk.len;
    }
    return result;
}

/// 构造工具 75 的一帧 CAM 洪泛帧。
pub fn buildCamFrame(
    allocator: std.mem.Allocator,
    counter: u32,
) err.Error![]u8 {
    return (EthernetFrame{
        .destination = EthernetAddress.fromBytes(.{
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        }),
        .source = EthernetAddress.fromBytes(.{
            0x00,
            0x0b,
            @truncate(counter >> 24),
            @truncate(counter >> 16),
            @truncate(counter >> 8),
            @truncate(counter),
        }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, cam_data);
}

/// TCP 组包描述。
pub const TcpPacketSpec = struct {
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    acknowledgement_number: u32 = 0,
    syn: bool = false,
    ack: bool = false,
    rst: bool = false,
    fin: bool = false,
    window: u16 = 1500,
    ipv4_identification: ?u16 = null,
};

/// 按地址族构造完整 TCP 包（裸 IP，由 spoof 通道发送）。
pub fn buildTcpPacket(
    allocator: std.mem.Allocator,
    spec: TcpPacketSpec,
    random: anytype,
) err.Error![]u8 {
    const tcp = TcpHeader{
        .source_port = spec.source_port,
        .destination_port = spec.destination_port,
        .sequence_number = spec.sequence_number,
        .acknowledgement_number = spec.acknowledgement_number,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = spec.fin,
        .syn = spec.syn,
        .rst = spec.rst,
        .psh = false,
        .ack = spec.ack,
        .urg = false,
        .window = spec.window,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    return switch (spec.destination) {
        .v4 => |dst| blk: {
            const src = switch (spec.source) {
                .v4 => |value| value,
                .v6 => return err.Error.InvalidParameter,
            };
            const segment = try tcp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .tcp,
                &.{},
            );
            defer allocator.free(segment);
            const packet = try (Ipv4Packet{
                .type_of_service = 0,
                .identification = spec.ipv4_identification orelse
                    random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .tcp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            }).encodeWithPayload(allocator, segment);
            break :blk packet;
        },
        .v6 => |dst| blk: {
            const src = switch (spec.source) {
                .v4 => return err.Error.InvalidParameter,
                .v6 => |value| value,
            };
            const segment = try tcp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                6,
                &.{},
            );
            defer allocator.free(segment);
            break :blk try (Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 6,
                .hop_limit = 128,
                .source = src,
                .destination = dst,
                .payload = segment,
                .payload_length = null,
            }).encode(allocator);
        },
    };
}

/// 构造工具 76 的一帧随机源 SYN。
pub fn buildSynFloodPacket(
    allocator: std.mem.Allocator,
    destination: IpAddress,
    destination_port: u16,
    random: anytype,
) err.Error![]u8 {
    const source: IpAddress = switch (destination) {
        .v4 => .{ .v4 = Ipv4Address.fromU32(nextRange(
            random,
            1,
            0xFFFFFFFE,
        )) },
        .v6 => |dst| blk: {
            var bytes = dst.octets;
            bytes[12] = randomByte(random, 1, 254);
            bytes[13] = randomByte(random, 1, 254);
            bytes[14] = randomByte(random, 1, 254);
            bytes[15] = randomByte(random, 1, 254);
            break :blk .{ .v6 = Ipv6Address.fromBytes(bytes) };
        },
    };
    return buildTcpPacket(allocator, .{
        .source = source,
        .destination = destination,
        .source_port = @intCast(nextRange(random, 1024, 65535)),
        .destination_port = destination_port,
        .sequence_number = nextTcpSequence(random),
        .syn = true,
    }, random);
}

/// 构造注入 IP 包对应的 64+8 位内嵌切片（借用输入）。
pub fn embeddedIp64Bits(packet: []const u8) err.Error![]const u8 {
    if (packet.len == 0) return &.{};
    return switch (packet[0] >> 4) {
        4 => blk: {
            const decoded = try Ipv4Packet.decode(packet);
            _ = decoded;
            const ihl = packet[0] & 0x0f;
            break :blk packet[0..@min(packet.len, @as(usize, ihl) * 4 + 8)];
        },
        6 => blk: {
            const decoded = try Ipv6Packet.decode(packet);
            const scan = try nz_net.pkt.locateIpv6UpperLayer(
                decoded.packet.next_header,
                decoded.payload,
            );
            break :blk packet[0..@min(
                packet.len,
                nz_net.pkt.stack_ipv6.wire_len + scan.payload_offset + 8,
            )];
        },
        else => err.Error.InvalidParameter,
    };
}

/// ICMP 错误类型。
pub const IcmpErrorKind = enum {
    destination_unreachable,
    time_exceeded,
    parameter_problem,
    source_quench,
    redirect,
};

/// 构造 ICMP 错误所需的参数。
pub const IcmpErrorSpec = struct {
    kind: IcmpErrorKind,
    source: IpAddress,
    code: u8,
    pointer: u32 = 0,
    gateway: ?IpAddress = null,
};

fn errorIcmpType4(kind: IcmpErrorKind) ?nz_net.pkt.Icmp4Type {
    return switch (kind) {
        .destination_unreachable => .destination_unreachable,
        .time_exceeded => .time_exceeded,
        .parameter_problem => .parameter_problem,
        .source_quench => .source_quench,
        .redirect => .redirect,
    };
}

fn errorIcmpType6(kind: IcmpErrorKind) ?nz_net.pkt.Icmp6Type {
    return switch (kind) {
        .destination_unreachable => .destination_unreachable,
        .time_exceeded => .time_exceeded,
        .parameter_problem => .parameter_problem,
        .source_quench => null,
        .redirect => .redirect,
    };
}

/// 对一帧已触发 IP 包构造 ICMPv4/v6 错误报文（裸 IP）。
pub fn buildIcmpError(
    allocator: std.mem.Allocator,
    trigger: []const u8,
    spec: IcmpErrorSpec,
) err.Error![]u8 {
    if (trigger.len == 0) return err.Error.InvalidParameter;
    const embedded = try embeddedIp64Bits(trigger);
    return switch (trigger[0] >> 4) {
        4 => blk: {
            const incoming = try Ipv4Packet.decode(trigger);
            const source = switch (spec.source) {
                .v4 => |value| value,
                .v6 => return err.Error.InvalidParameter,
            };
            const kind = errorIcmpType4(spec.kind) orelse
                return err.Error.InvalidParameter;
            const message: nz_net.pkt.stack_icmp4.Icmp4Message = switch (spec.kind) {
                .destination_unreachable => .{ .destination_unreachable = .{
                    .bad_ip_packet = embedded,
                } },
                .time_exceeded => .{ .time_exceeded = .{
                    .bad_ip_packet = embedded,
                } },
                .source_quench => .{ .source_quench = .{
                    .bad_ip_packet = embedded,
                } },
                .parameter_problem => .{ .parameter_problem = .{
                    .pointer = @truncate(spec.pointer),
                    .bad_ip_packet = embedded,
                } },
                .redirect => blk2: {
                    const gateway = switch (spec.gateway orelse
                        return err.Error.InvalidParameter) {
                        .v4 => |value| value,
                        .v6 => return err.Error.InvalidParameter,
                    };
                    break :blk2 .{ .redirect = .{
                        .gateway = gateway,
                        .bad_ip_packet = embedded,
                    } };
                },
            };
            const icmp = Icmp4Packet{
                .kind = kind,
                .code = spec.code,
                .checksum = null,
                .message = message,
            };
            const icmp_bytes = try icmp.encode(allocator);
            defer allocator.free(icmp_bytes);
            break :blk try (Ipv4Packet{
                .type_of_service = 0,
                .identification = 0,
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 255,
                .protocol = .icmp,
                .header_checksum = null,
                .source = source,
                .destination = incoming.packet.source,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            }).encodeWithPayload(allocator, icmp_bytes);
        },
        6 => blk: {
            const incoming = try Ipv6Packet.decode(trigger);
            const source = switch (spec.source) {
                .v4 => return err.Error.InvalidParameter,
                .v6 => |value| value,
            };
            const destination = incoming.packet.source;
            const kind = errorIcmpType6(spec.kind) orelse
                return err.Error.InvalidParameter;
            const message: nz_net.pkt.stack_icmp6.Icmp6Message = switch (spec.kind) {
                .destination_unreachable => .{ .destination_unreachable = .{
                    .bad_ip_packet = embedded,
                } },
                .time_exceeded => .{ .time_exceeded = .{
                    .bad_ip_packet = embedded,
                } },
                .parameter_problem => .{ .parameter_problem = .{
                    .pointer = spec.pointer,
                    .bad_ip_packet = embedded,
                } },
                .source_quench => return err.Error.InvalidParameter,
                .redirect => blk2: {
                    const gateway = switch (spec.gateway orelse
                        return err.Error.InvalidParameter) {
                        .v4 => return err.Error.InvalidParameter,
                        .v6 => |value| value,
                    };
                    const target = incoming.packet.destination;
                    break :blk2 .{ .redirect = .{
                        .target = target,
                        .destination = gateway,
                    } };
                },
            };
            const icmp = Icmp6Packet{
                .kind = kind,
                .code = spec.code,
                .checksum = null,
                .message = message,
            };
            const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
                allocator,
                source,
                destination,
            );
            defer allocator.free(icmp_bytes);
            break :blk try (Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 58,
                .hop_limit = 255,
                .source = source,
                .destination = destination,
                .payload = icmp_bytes,
                .payload_length = null,
            }).encode(allocator);
        },
        else => err.Error.InvalidParameter,
    };
}

/// 判断嗅探到的报文是否已经是同类 ICMP 错误（避免无限回环）。
pub fn isSameIcmpError(packet: []const u8, kind: IcmpErrorKind) bool {
    if (packet.len == 0) return false;
    switch (packet[0] >> 4) {
        4 => {
            const decoded = Ipv4Packet.decode(packet) catch return false;
            if (!decoded.packet.resolvedProtocol().eql(.icmp)) return false;
            const icmp = Icmp4Packet.decode(decoded.payload) catch return false;
            const wanted = errorIcmpType4(kind) orelse return false;
            return icmp.kind == wanted;
        },
        6 => {
            const decoded = Ipv6Packet.decode(packet) catch return false;
            const scan = nz_net.pkt.locateIpv6UpperLayer(
                decoded.packet.next_header,
                decoded.payload,
            ) catch return false;
            if (scan.next_protocol != 58) return false;
            const icmp = Icmp6Packet.decode(
                decoded.payload[scan.payload_offset..],
            ) catch return false;
            const wanted = errorIcmpType6(kind) orelse return false;
            return icmp.kind == wanted;
        },
        else => return false,
    }
}

/// 构造 ICMPv4 timestamp request 报文。
pub fn buildTimestampRequest(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    destination: Ipv4Address,
    random: anytype,
) err.Error![]u8 {
    const icmp = Icmp4Packet.initDefault(.timestamp_request, random);
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = random.nextU16(),
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

/// 构造周期 ARP reply 帧。
pub fn buildPeriodicArpReply(
    allocator: std.mem.Allocator,
    source_ethernet: EthernetAddress,
    source_ip: Ipv4Address,
    destination_ethernet: EthernetAddress,
    destination_ip: Ipv4Address,
) err.Error![]u8 {
    const arp = ArpPacket{
        .operation = .reply,
        .sender_hardware = source_ethernet,
        .sender_protocol = source_ip,
        .target_hardware = destination_ethernet,
        .target_protocol = destination_ip,
    };
    const payload = try arp.encode(allocator);
    defer allocator.free(payload);
    return (EthernetFrame{
        .destination = destination_ethernet,
        .source = source_ethernet,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

const TestRandom = struct {
    value: u32 = 0x01020304,

    pub fn nextU16(self: *TestRandom) u16 {
        return @truncate(self.value);
    }

    pub fn nextU32(self: *TestRandom) u32 {
        return self.value;
    }
};

fn testTcpTrigger(
    allocator: std.mem.Allocator,
    v6: bool,
) ![]u8 {
    if (!v6) {
        const source = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 });
        const destination = Ipv4Address.fromBytes(.{ 10, 0, 0, 9 });
        const udp = try (nz_net.pkt.UdpDatagram{
            .source_port = 12345,
            .destination_port = 514,
            .length = null,
            .checksum = null,
            .payload = "trigger",
        }).encodeWithIpv4Pseudo(
            allocator,
            source,
            destination,
            .udp,
        );
        defer allocator.free(udp);
        return (Ipv4Packet{
            .type_of_service = 0,
            .identification = 7,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = .udp,
            .header_checksum = null,
            .source = source,
            .destination = destination,
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        }).encodeWithPayload(allocator, udp);
    }
    const source = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    });
    const destination = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
    });
    const udp = try (nz_net.pkt.UdpDatagram{
        .source_port = 12345,
        .destination_port = 514,
        .length = null,
        .checksum = null,
        .payload = "trigger",
    }).encodeWithIpv6Pseudo(allocator, source, destination, 17);
    defer allocator.free(udp);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = udp,
        .payload_length = null,
    }).encode(allocator);
}

test "netaudit_packets_fragment_pairs_ipv4_and_ipv6" {
    const allocator = std.testing.allocator;
    var random = TestRandom{};
    const v4 = IpAddress{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) };
    var pair4 = try buildFragmentPair(allocator, v4, 17, &random);
    defer pair4.deinit(allocator);
    const first4 = try Ipv4Packet.decode(pair4.first);
    const second4 = try Ipv4Packet.decode(pair4.second);
    try std.testing.expect(first4.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 0), first4.packet.fragment_offset);
    try std.testing.expectEqualStrings(fragment_data, first4.payload);
    try std.testing.expect(second4.packet.more_fragments);
    try std.testing.expect(second4.packet.fragment_offset >= 10);
    try std.testing.expectEqual(@as(u8, 17), first4.packet.protocol.?.asU8());

    const v6 = IpAddress{ .v6 = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10,
    }) };
    var pair6 = try buildFragmentPair(allocator, v6, 0, &random);
    defer pair6.deinit(allocator);
    const first6 = try Ipv6Packet.decode(pair6.first);
    const second6 = try Ipv6Packet.decode(pair6.second);
    try std.testing.expectEqual(@as(u8, 44), first6.packet.next_header);
    try std.testing.expectEqual(@as(u8, 44), second6.packet.next_header);
    try std.testing.expect(first6.payload.len >= 8);
    try std.testing.expectEqual(@as(u16, 0), (std.mem.readInt(
        u16,
        first6.payload[2..4],
        .big,
    ) >> 3));
    try std.testing.expect((std.mem.readInt(u16, first6.payload[2..4], .big) & 1) != 0);
    const second_offset = std.mem.readInt(
        u16,
        second6.payload[2..4],
        .big,
    ) >> 3;
    try std.testing.expect(second_offset >= 10);
}

test "netaudit_packets_icmp_errors_ipv4_and_ipv6" {
    const allocator = std.testing.allocator;
    const trigger4 = try testTcpTrigger(allocator, false);
    defer allocator.free(trigger4);
    const trigger6 = try testTcpTrigger(allocator, true);
    defer allocator.free(trigger6);

    const source4 = IpAddress{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) };
    const gateway4 = IpAddress{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 254 }) };
    const specs4 = [_]IcmpErrorSpec{
        .{ .kind = .destination_unreachable, .source = source4, .code = 3 },
        .{ .kind = .time_exceeded, .source = source4, .code = 1 },
        .{ .kind = .parameter_problem, .source = source4, .code = 2, .pointer = 20 },
        .{ .kind = .source_quench, .source = source4, .code = 0 },
        .{ .kind = .redirect, .source = source4, .code = 1, .gateway = gateway4 },
    };
    for (specs4) |spec| {
        const reply = try buildIcmpError(allocator, trigger4, spec);
        defer allocator.free(reply);
        const outer = try Ipv4Packet.decode(reply);
        try std.testing.expectEqual(@as(u8, 255), outer.packet.time_to_live);
        const icmp = try Icmp4Packet.decode(outer.payload);
        try std.testing.expectEqual(errorIcmpType4(spec.kind).?, icmp.kind);
        try std.testing.expectEqual(spec.code, icmp.code);
        switch (icmp.message) {
            .destination_unreachable => |message| try std.testing.expectEqual(
                @as(usize, 28),
                message.bad_ip_packet.len,
            ),
            .redirect => |message| try std.testing.expect(
                message.gateway.eql(gateway4.v4),
            ),
            .parameter_problem => |message| try std.testing.expectEqual(
                @as(u8, 20),
                message.pointer,
            ),
            else => {},
        }
    }

    const source6 = IpAddress{ .v6 = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    }) };
    const gateway6 = IpAddress{ .v6 = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
    }) };
    const specs6 = [_]IcmpErrorSpec{
        .{ .kind = .destination_unreachable, .source = source6, .code = 4 },
        .{ .kind = .time_exceeded, .source = source6, .code = 0 },
        .{ .kind = .parameter_problem, .source = source6, .code = 1, .pointer = 40 },
        .{ .kind = .redirect, .source = source6, .code = 0, .gateway = gateway6 },
    };
    for (specs6) |spec| {
        const reply = try buildIcmpError(allocator, trigger6, spec);
        defer allocator.free(reply);
        const outer = try Ipv6Packet.decode(reply);
        try std.testing.expectEqual(@as(u8, 255), outer.packet.hop_limit);
        try std.testing.expectEqual(@as(u8, 58), outer.packet.next_header);
        const icmp = try Icmp6Packet.decode(outer.payload);
        try std.testing.expectEqual(errorIcmpType6(spec.kind).?, icmp.kind);
        try std.testing.expectEqual(spec.code, icmp.code);
        switch (icmp.message) {
            .destination_unreachable => |message| try std.testing.expectEqual(
                @as(usize, 48),
                message.bad_ip_packet.len,
            ),
            .redirect => |message| {
                try std.testing.expectEqual(
                    @as(u128, 0x20010db8000000000000000000000009),
                    message.target.toU128(),
                );
                try std.testing.expect(message.destination.eql(gateway6.v6));
            },
            else => {},
        }
    }
}

test "netaudit_packets_timestamp_id_and_sequence_are_nonzero" {
    const allocator = std.testing.allocator;
    var random = TestRandom{};
    const request = try buildTimestampRequest(
        allocator,
        Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }),
        Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }),
        &random,
    );
    defer allocator.free(request);
    const ip = try Ipv4Packet.decode(request);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp4Type.timestamp_request, icmp.kind);
    try std.testing.expectEqual(@as(u16, 0x0305), icmp.message.timestamp.id);
    try std.testing.expectEqual(@as(u16, 0x0305), icmp.message.timestamp.sequence_number);
}
