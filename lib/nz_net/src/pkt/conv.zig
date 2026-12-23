//! 报文 DLT 转换（对照 `spec/netwib/pkt.md` conv）。
//!
//! 当前支持 Ethernet、raw/raw4/raw6、NULL、LOOP、PPP 与 Linux SLL，采用
//! `fillblank` 语义：能从 IP 版本或输入链路头推断的协议字段自动填入，
//! 无法获得的 Ethernet 地址位与 PPP address/control 一律填零。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");
const ip = @import("../net/ip.zig");
const packet_ethernet = @import("ethernet.zig");
const packet_arp = @import("arp.zig");
const packet_ipv4 = @import("ipv4.zig");
const packet_ipv6 = @import("ipv6.zig");

/// 当前 conv 支持的链路层类型。
pub const Dlt = enum {
    ether,
    raw,
    raw4,
    raw6,
    null,
    loop,
    ppp,
    linux_sll,
};

const af_inet: u32 = 2;
const af_inet6: u32 = if (builtin.target.os.tag == .macos) 30 else 10;
const linux_sll_hatype_ether: u16 = 1;
const linux_sll_pkttype_host: u16 = 0;
const linux_sll_pkttype_broadcast: u16 = 1;
const linux_sll_halen_ether: u16 = 6;
const ppp_header_len: usize = 4;
const ppp_proto_ipv4: u16 = 0x0021;
const ppp_proto_ipx: u16 = 0x002b;
const ppp_proto_ipv6: u16 = 0x0057;
const ether_type_arp: u16 = 0x0806;
const ether_type_rarp: u16 = 0x8035;
const ether_type_ipx: u16 = 0x8137;
const ip_family_header_len: usize = 4;
const linux_sll_header_len: usize = 16;

const DecodedLink = struct {
    protocol: packet_ethernet.EthernetType,
    payload: []const u8,
    source: ?ethernet.EthernetAddress = null,
    destination: ?ethernet.EthernetAddress = null,
};

/// 在两种 DLT 之间转换单包。
///
/// 相同 DLT 返回原包拷贝；其余组合按 IP 类型与链路信息执行
/// `fillblank` 转换。截断头、非法地址族和非 IPv4/IPv6 载荷返回
/// `InvalidParameter`。
pub fn convert(
    allocator: std.mem.Allocator,
    input_dlt: Dlt,
    output_dlt: Dlt,
    packet: []const u8,
) err.Error![]u8 {
    if (input_dlt == output_dlt) {
        return allocator.dupe(u8, packet) catch err.Error.OutOfMemory;
    }
    const link = try decodeLink(input_dlt, packet);
    return encodeLink(allocator, output_dlt, link);
}

fn decodeLink(input_dlt: Dlt, packet: []const u8) err.Error!DecodedLink {
    return switch (input_dlt) {
        .ether => decodeEthernet(packet),
        .raw => decodeRaw(packet, null),
        .raw4 => decodeRaw(packet, .ipv4),
        .raw6 => decodeRaw(packet, .ipv6),
        .null => decodeIpFamilyHeader(.null, packet),
        .loop => decodeIpFamilyHeader(.loop, packet),
        .ppp => decodePpp(packet),
        .linux_sll => decodeLinuxSll(packet),
    };
}

fn decodeEthernet(packet: []const u8) err.Error!DecodedLink {
    const decoded = try packet_ethernet.EthernetFrame.decode(packet);
    const ether_type = decoded.frame.resolvedEtherType();
    try requireConvertibleEtherType(ether_type);
    return .{
        .protocol = ether_type,
        .payload = decoded.payload,
        .source = decoded.frame.source,
        .destination = decoded.frame.destination,
    };
}

fn decodeRaw(
    packet: []const u8,
    expected: ?packet_ethernet.EthernetType,
) err.Error!DecodedLink {
    if (packet.len == 0) return err.Error.InvalidParameter;
    const ether_type: packet_ethernet.EthernetType = switch (packet[0] >> 4) {
        4 => blk: {
            _ = try packet_ipv4.Ipv4Packet.decode(packet);
            break :blk .ipv4;
        },
        6 => blk: {
            _ = try packet_ipv6.Ipv6Packet.decode(packet);
            break :blk .ipv6;
        },
        else => return err.Error.InvalidParameter,
    };
    if (expected) |wanted| {
        if (!ether_type.eql(wanted)) return err.Error.InvalidParameter;
    }
    return .{ .protocol = ether_type, .payload = packet };
}

fn decodePpp(packet: []const u8) err.Error!DecodedLink {
    if (packet.len < ppp_header_len) return err.Error.InvalidParameter;
    const protocol = std.mem.readInt(u16, packet[2..4], .big);
    const payload = packet[ppp_header_len..];
    return switch (protocol) {
        ppp_proto_ipv4 => blk: {
            _ = try packet_ipv4.Ipv4Packet.decode(payload);
            break :blk .{ .protocol = .ipv4, .payload = payload };
        },
        ppp_proto_ipv6 => blk: {
            _ = try packet_ipv6.Ipv6Packet.decode(payload);
            break :blk .{ .protocol = .ipv6, .payload = payload };
        },
        ppp_proto_ipx => .{
            .protocol = .{ .other = ether_type_ipx },
            .payload = payload,
        },
        else => err.Error.InvalidParameter,
    };
}

fn decodeIpFamilyHeader(input_dlt: Dlt, packet: []const u8) err.Error!DecodedLink {
    if (packet.len < ip_family_header_len) return err.Error.InvalidParameter;
    var word = std.mem.readInt(u32, packet[0..4], .big);
    if (input_dlt == .null and (word & 0xFFFF) == 0) {
        word = ((word >> 8) & 0xFFFF) | (word >> 24);
    }
    return .{
        .protocol = try protocolFromFamilyWord(word),
        .payload = packet[ip_family_header_len..],
    };
}

fn decodeLinuxSll(packet: []const u8) err.Error!DecodedLink {
    if (packet.len < linux_sll_header_len) return err.Error.InvalidParameter;
    const pkttype = std.mem.readInt(u16, packet[0..2], .big);
    const hatype = std.mem.readInt(u16, packet[2..4], .big);
    const halen = std.mem.readInt(u16, packet[4..6], .big);
    const protocol = packet_ethernet.EthernetType.fromU16(std.mem.readInt(u16, packet[14..16], .big));
    try requireConvertibleEtherType(protocol);

    var source: ?ethernet.EthernetAddress = null;
    var destination: ?ethernet.EthernetAddress = null;
    if (hatype == linux_sll_hatype_ether) {
        if (halen == linux_sll_halen_ether) {
            source = ethernet.EthernetAddress.fromBytes(packet[6..12].*);
        }
        if (pkttype == linux_sll_pkttype_broadcast) {
            destination = ethernet.EthernetAddress.fromBytes(.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF });
        }
    }
    return .{
        .protocol = protocol,
        .payload = packet[linux_sll_header_len..],
        .source = source,
        .destination = destination,
    };
}

fn requireConvertibleEtherType(
    ether_type: packet_ethernet.EthernetType,
) err.Error!void {
    switch (ether_type.asU16()) {
        0x0800, 0x86DD, ether_type_arp, ether_type_rarp, ether_type_ipx => {},
        else => return err.Error.InvalidParameter,
    }
}

fn protocolFromFamilyWord(word: u32) err.Error!packet_ethernet.EthernetType {
    return switch (word) {
        0x0800, af_inet => .ipv4,
        0x86DD, af_inet6 => .ipv6,
        ether_type_arp => .arp,
        ether_type_rarp, ether_type_ipx => .{ .other = @intCast(word) },
        else => err.Error.InvalidParameter,
    };
}

fn encodeLink(
    allocator: std.mem.Allocator,
    output_dlt: Dlt,
    link: DecodedLink,
) err.Error![]u8 {
    return switch (output_dlt) {
        .raw => allocator.dupe(u8, link.payload) catch err.Error.OutOfMemory,
        .raw4 => encodeTypedRaw(allocator, link, .ipv4),
        .raw6 => encodeTypedRaw(allocator, link, .ipv6),
        .ether => encodeEthernet(allocator, link),
        .null, .loop => encodeFamilyHeader(allocator, link),
        .ppp => encodePpp(allocator, link),
        .linux_sll => encodeLinuxSll(allocator, link),
    };
}

fn encodeTypedRaw(
    allocator: std.mem.Allocator,
    link: DecodedLink,
    expected: packet_ethernet.EthernetType,
) err.Error![]u8 {
    if (!link.protocol.eql(expected)) return err.Error.InvalidParameter;
    return allocator.dupe(u8, link.payload) catch err.Error.OutOfMemory;
}

fn encodeEthernet(
    allocator: std.mem.Allocator,
    link: DecodedLink,
) err.Error![]u8 {
    const addresses = inferLinkAddresses(link);
    const frame = packet_ethernet.EthernetFrame{
        .destination = addresses.destination,
        .source = addresses.source,
        .ether_type = link.protocol,
    };
    return frame.encodeWithPayload(allocator, link.payload);
}

fn encodeFamilyHeader(
    allocator: std.mem.Allocator,
    link: DecodedLink,
) err.Error![]u8 {
    const total_len = ip_family_header_len + link.payload.len;
    var bytes = allocator.alloc(u8, total_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    std.mem.writeInt(u32, bytes[0..4], link.protocol.asU16(), .big);
    @memcpy(bytes[ip_family_header_len..], link.payload);
    return bytes;
}

fn encodePpp(
    allocator: std.mem.Allocator,
    link: DecodedLink,
) err.Error![]u8 {
    const protocol: u16 = if (link.protocol.eql(.ipv4))
        ppp_proto_ipv4
    else if (link.protocol.eql(.ipv6))
        ppp_proto_ipv6
    else if (link.protocol.asU16() == ether_type_ipx)
        ppp_proto_ipx
    else
        return err.Error.InvalidParameter;
    const total_len = ppp_header_len + link.payload.len;
    var bytes = allocator.alloc(u8, total_len) catch
        return err.Error.OutOfMemory;
    bytes[0] = 0;
    bytes[1] = 0;
    std.mem.writeInt(u16, bytes[2..4], protocol, .big);
    @memcpy(bytes[ppp_header_len..], link.payload);
    return bytes;
}

fn encodeLinuxSll(
    allocator: std.mem.Allocator,
    link: DecodedLink,
) err.Error![]u8 {
    const total_len = linux_sll_header_len + link.payload.len;
    var bytes = allocator.alloc(u8, total_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);

    const broadcast = ethernet.EthernetAddress.fromBytes(.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF });
    const addresses = inferLinkAddresses(link);
    const pkttype: u16 = if (addresses.destination.eql(broadcast))
        linux_sll_pkttype_broadcast
    else
        linux_sll_pkttype_host;

    std.mem.writeInt(u16, bytes[0..2], pkttype, .big);
    std.mem.writeInt(u16, bytes[2..4], linux_sll_hatype_ether, .big);
    std.mem.writeInt(u16, bytes[4..6], linux_sll_halen_ether, .big);
    @memset(bytes[6..14], 0);
    @memcpy(bytes[6..12], &addresses.source.octets);
    std.mem.writeInt(u16, bytes[14..16], link.protocol.asU16(), .big);
    @memcpy(bytes[linux_sll_header_len..], link.payload);
    return bytes;
}

const LinkAddresses = struct {
    source: ethernet.EthernetAddress,
    destination: ethernet.EthernetAddress,
};

fn inferLinkAddresses(link: DecodedLink) LinkAddresses {
    const blank = ethernet.EthernetAddress.fromBytes(.{
        0,
        0,
        0,
        0,
        0,
        0,
    });
    const broadcast = ethernet.EthernetAddress.fromBytes(.{
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
    });
    var source = link.source orelse blank;
    var destination = link.destination orelse blank;
    if ((link.source == null or link.destination == null) and
        (link.protocol.asU16() == ether_type_arp or
            link.protocol.asU16() == ether_type_rarp))
    {
        const arp: ?packet_arp.ArpPacket =
            packet_arp.ArpPacket.decode(link.payload) catch null;
        if (arp) |decoded| {
            if (link.source == null) source = decoded.sender_hardware;
            if (link.destination == null) {
                destination = switch (decoded.operation) {
                    .request, .rarp_request => broadcast,
                    .reply, .rarp_reply => decoded.target_hardware,
                };
            }
        }
    }
    return .{
        .source = source,
        .destination = destination,
    };
}

test "conv_ether_to_raw_strips_l2" {
    const allocator = std.testing.allocator;
    const ip_packet = packet_ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try ip_packet.encodeWithPayload(allocator, "xy");
    defer allocator.free(ip_bytes);
    const frame = packet_ethernet.EthernetFrame{
        .destination = ethernet.EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
        .source = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .ether_type = .ipv4,
    };
    const encoded = try frame.encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(encoded);

    const raw = try convert(allocator, .ether, .raw, encoded);
    defer allocator.free(raw);
    try std.testing.expectEqualSlices(u8, ip_bytes, raw);
}

test "conv_raw_to_ether_fillblank" {
    const allocator = std.testing.allocator;
    const ip_packet = packet_ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const raw = try ip_packet.encodeWithPayload(allocator, "xy");
    defer allocator.free(raw);

    const ethernet_packet = try convert(allocator, .raw, .ether, raw);
    defer allocator.free(ethernet_packet);
    try std.testing.expectEqual(@as(usize, 14 + raw.len), ethernet_packet.len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, ethernet_packet[0..6]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, ethernet_packet[6..12]);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, ethernet_packet[12..14]);
    try std.testing.expectEqualSlices(u8, raw, ethernet_packet[14..]);
}

fn testIpv4Packet(allocator: std.mem.Allocator) err.Error![]u8 {
    const ip_packet = packet_ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return ip_packet.encodeWithPayload(allocator, "xy");
}

fn testIpv6Packet(allocator: std.mem.Allocator) err.Error![]u8 {
    const ip_packet = packet_ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = ip.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x10,
        }),
        .destination = ip.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x20,
        }),
        .payload = "xy",
    };
    return ip_packet.encode(allocator);
}

test "conv_ether_to_null_loop_linuxsll_vectors" {
    const allocator = std.testing.allocator;
    const raw = try testIpv4Packet(allocator);
    defer allocator.free(raw);
    const frame = packet_ethernet.EthernetFrame{
        .destination = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0x02, 0x03, 0x04, 0x05, 0x06 }),
        .source = ethernet.EthernetAddress.fromBytes(.{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }),
        .ether_type = .ipv4,
    };
    const ethernet_bytes = try frame.encodeWithPayload(allocator, raw);
    defer allocator.free(ethernet_bytes);

    for ([_]Dlt{ .null, .loop }) |output_dlt| {
        const converted = try convert(allocator, .ether, output_dlt, ethernet_bytes);
        defer allocator.free(converted);
        try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0x08, 0 }, converted[0..4]);
        try std.testing.expectEqualSlices(u8, raw, converted[4..]);
    }

    const linux_sll = try convert(allocator, .ether, .linux_sll, ethernet_bytes);
    defer allocator.free(linux_sll);
    const expected_sll_header = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x00, 0x06,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x00, 0x00, 0x08, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected_sll_header, linux_sll[0..16]);
    try std.testing.expectEqualSlices(u8, raw, linux_sll[16..]);

    const blank_sll = try convert(allocator, .raw, .linux_sll, raw);
    defer allocator.free(blank_sll);
    const expected_blank_header = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x00, 0x06,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x08, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected_blank_header, blank_sll[0..16]);
    try std.testing.expectEqualSlices(u8, raw, blank_sll[16..]);
}

test "conv_linuxsll_broadcast_to_ether_addresses" {
    const allocator = std.testing.allocator;
    const raw = try testIpv4Packet(allocator);
    defer allocator.free(raw);
    const sll_bytes = try allocator.alloc(u8, 16 + raw.len);
    defer allocator.free(sll_bytes);
    @memcpy(sll_bytes[16..], raw);
    const header = [_]u8{
        0x00, 0x01, 0x00, 0x01, 0x00, 0x06,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x00, 0x00, 0x08, 0x00,
    };
    @memcpy(sll_bytes[0..16], &header);

    const ethernet_bytes = try convert(allocator, .linux_sll, .ether, sll_bytes);
    defer allocator.free(ethernet_bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, ethernet_bytes[0..6]);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 }, ethernet_bytes[6..12]);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, ethernet_bytes[12..14]);
    try std.testing.expectEqualSlices(u8, raw, ethernet_bytes[14..]);

    const non_ether_sll = try allocator.dupe(u8, sll_bytes);
    defer allocator.free(non_ether_sll);
    std.mem.writeInt(u16, non_ether_sll[2..4], 2, .big);
    const blank_addresses = try convert(allocator, .linux_sll, .ether, non_ether_sll);
    defer allocator.free(blank_addresses);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, blank_addresses[0..6]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, blank_addresses[6..12]);
}

fn expectConvertedPayload(
    allocator: std.mem.Allocator,
    input_dlt: Dlt,
    output_dlt: Dlt,
    input: []const u8,
    expected: []const u8,
) !void {
    const converted = try convert(allocator, input_dlt, output_dlt, input);
    defer allocator.free(converted);
    try std.testing.expectEqualSlices(u8, expected, converted);
}

test "conv_null_loop_host_order_and_ip_family" {
    const allocator = std.testing.allocator;
    const raw4 = try testIpv4Packet(allocator);
    defer allocator.free(raw4);

    var little_af_inet: [4]u8 = @splat(0);
    std.mem.writeInt(u32, little_af_inet[0..4], af_inet, .little);
    var null_packet = std.ArrayList(u8).empty;
    defer null_packet.deinit(allocator);
    try null_packet.appendSlice(allocator, &little_af_inet);
    try null_packet.appendSlice(allocator, raw4);
    try expectConvertedPayload(allocator, .null, .raw, null_packet.items, raw4);

    var big_af_inet: [4]u8 = @splat(0);
    std.mem.writeInt(u32, big_af_inet[0..4], af_inet, .big);
    var loop_packet = std.ArrayList(u8).empty;
    defer loop_packet.deinit(allocator);
    try loop_packet.appendSlice(allocator, &big_af_inet);
    try loop_packet.appendSlice(allocator, raw4);
    try expectConvertedPayload(allocator, .loop, .raw, loop_packet.items, raw4);

    const raw6 = try testIpv6Packet(allocator);
    defer allocator.free(raw6);
    var null_ipv6 = std.ArrayList(u8).empty;
    defer null_ipv6.deinit(allocator);
    var little_af_inet6: [4]u8 = @splat(0);
    std.mem.writeInt(u32, little_af_inet6[0..4], af_inet6, .little);
    try null_ipv6.appendSlice(allocator, &little_af_inet6);
    try null_ipv6.appendSlice(allocator, raw6);
    try expectConvertedPayload(allocator, .null, .raw, null_ipv6.items, raw6);

    var loop_ipv6 = std.ArrayList(u8).empty;
    defer loop_ipv6.deinit(allocator);
    var big_af_inet6: [4]u8 = @splat(0);
    std.mem.writeInt(u32, big_af_inet6[0..4], af_inet6, .big);
    try loop_ipv6.appendSlice(allocator, &big_af_inet6);
    try loop_ipv6.appendSlice(allocator, raw6);
    try expectConvertedPayload(allocator, .loop, .raw, loop_ipv6.items, raw6);

    var canonical_ipv6 = std.ArrayList(u8).empty;
    defer canonical_ipv6.deinit(allocator);
    try canonical_ipv6.appendSlice(allocator, &.{ 0, 0, 0x86, 0xDD });
    try canonical_ipv6.appendSlice(allocator, raw6);
    try expectConvertedPayload(allocator, .null, .raw, canonical_ipv6.items, raw6);
}

test "conv_ppp_and_typed_raw_dlts" {
    const allocator = std.testing.allocator;
    const raw4 = try testIpv4Packet(allocator);
    defer allocator.free(raw4);
    const raw6 = try testIpv6Packet(allocator);
    defer allocator.free(raw6);

    try expectConvertedPayload(
        allocator,
        .raw4,
        .raw,
        raw4,
        raw4,
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .raw4, .raw6, raw4),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .raw6, .raw4, raw6),
    );

    const ppp4 = try convert(allocator, .raw4, .ppp, raw4);
    defer allocator.free(ppp4);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x00, 0x21 },
        ppp4[0..4],
    );
    try std.testing.expectEqualSlices(u8, raw4, ppp4[4..]);
    try expectConvertedPayload(allocator, .ppp, .raw4, ppp4, raw4);

    const ppp6 = try convert(allocator, .raw6, .ppp, raw6);
    defer allocator.free(ppp6);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x00, 0x57 },
        ppp6[0..4],
    );
    try expectConvertedPayload(allocator, .ppp, .raw6, ppp6, raw6);

    const ppp_to_ether = try convert(
        allocator,
        .ppp,
        .ether,
        ppp4,
    );
    defer allocator.free(ppp_to_ether);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00 },
        ppp_to_ether[0..14],
    );
    try std.testing.expectEqualSlices(u8, raw4, ppp_to_ether[14..]);

    const addressed_ppp = try allocator.dupe(u8, ppp4);
    defer allocator.free(addressed_ppp);
    addressed_ppp[0] = 0xFF;
    addressed_ppp[1] = 0x03;
    try expectConvertedPayload(
        allocator,
        .ppp,
        .raw,
        addressed_ppp,
        raw4,
    );

    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .ppp, .raw4, ppp6),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .ppp, .raw, &.{ 0, 0, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .ppp, .raw, &.{ 0, 0, 0x08, 0x00 }),
    );
}

test "conv_arp_rarp_ipx_payload_and_address_inference" {
    const allocator = std.testing.allocator;
    const broadcast = ethernet.EthernetAddress.fromBytes(.{
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    });
    const sender = ethernet.EthernetAddress.fromBytes(.{
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01,
    });
    const peer = ethernet.EthernetAddress.fromBytes(.{
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02,
    });
    const blank = ethernet.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });
    const ip_sender = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const ip_peer = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });

    const arp_payload = try (packet_arp.ArpPacket{
        .operation = .request,
        .sender_hardware = sender,
        .sender_protocol = ip_sender,
        .target_hardware = blank,
        .target_protocol = ip_peer,
    }).encode(allocator);
    defer allocator.free(arp_payload);
    const arp_frame = try (packet_ethernet.EthernetFrame{
        .destination = broadcast,
        .source = sender,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, arp_payload);
    defer allocator.free(arp_frame);

    const arp_null = try convert(allocator, .ether, .null, arp_frame);
    defer allocator.free(arp_null);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x08, 0x06 },
        arp_null[0..4],
    );
    const arp_ether = try convert(allocator, .null, .ether, arp_null);
    defer allocator.free(arp_ether);
    try std.testing.expectEqualSlices(
        u8,
        &broadcast.octets,
        arp_ether[0..6],
    );
    try std.testing.expectEqualSlices(
        u8,
        &sender.octets,
        arp_ether[6..12],
    );
    try std.testing.expectEqualSlices(
        u8,
        arp_payload,
        arp_ether[14..],
    );
    const arp_sll = try convert(allocator, .null, .linux_sll, arp_null);
    defer allocator.free(arp_sll);
    try std.testing.expectEqual(
        @as(u16, linux_sll_pkttype_broadcast),
        std.mem.readInt(u16, arp_sll[0..2], .big),
    );
    try std.testing.expectEqualSlices(
        u8,
        &sender.octets,
        arp_sll[6..12],
    );

    const arp_reply = try (packet_arp.ArpPacket{
        .operation = .reply,
        .sender_hardware = peer,
        .sender_protocol = ip_peer,
        .target_hardware = sender,
        .target_protocol = ip_sender,
    }).encode(allocator);
    defer allocator.free(arp_reply);
    var reply_null = std.ArrayList(u8).empty;
    defer reply_null.deinit(allocator);
    try reply_null.appendSlice(allocator, &.{ 0, 0, 0x08, 0x06 });
    try reply_null.appendSlice(allocator, arp_reply);
    const reply_ether = try convert(
        allocator,
        .null,
        .ether,
        reply_null.items,
    );
    defer allocator.free(reply_ether);
    try std.testing.expectEqualSlices(
        u8,
        &sender.octets,
        reply_ether[0..6],
    );
    try std.testing.expectEqualSlices(
        u8,
        &peer.octets,
        reply_ether[6..12],
    );

    const rarp_payload = try (packet_arp.ArpPacket{
        .operation = .rarp_request,
        .sender_hardware = sender,
        .sender_protocol = ip_sender,
        .target_hardware = blank,
        .target_protocol = ip_peer,
    }).encode(allocator);
    defer allocator.free(rarp_payload);
    var rarp_null = std.ArrayList(u8).empty;
    defer rarp_null.deinit(allocator);
    try rarp_null.appendSlice(allocator, &.{ 0, 0, 0x80, 0x35 });
    try rarp_null.appendSlice(allocator, rarp_payload);
    const rarp_ether = try convert(
        allocator,
        .null,
        .ether,
        rarp_null.items,
    );
    defer allocator.free(rarp_ether);
    try std.testing.expectEqualSlices(
        u8,
        &broadcast.octets,
        rarp_ether[0..6],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x80, 0x35 },
        rarp_ether[12..14],
    );

    const ipx_payload = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD };
    const ipx_frame = try (packet_ethernet.EthernetFrame{
        .destination = peer,
        .source = sender,
        .ether_type = .{ .other = ether_type_ipx },
    }).encodeWithPayload(allocator, &ipx_payload);
    defer allocator.free(ipx_frame);
    const ipx_ppp = try convert(allocator, .ether, .ppp, ipx_frame);
    defer allocator.free(ipx_ppp);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x00, 0x2B },
        ipx_ppp[0..4],
    );
    try std.testing.expectEqualSlices(
        u8,
        &ipx_payload,
        ipx_ppp[4..],
    );
    const ipx_null = try convert(allocator, .ppp, .null, ipx_ppp);
    defer allocator.free(ipx_null);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x81, 0x37 },
        ipx_null[0..4],
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .ppp, .raw4, ipx_ppp),
    );
}

test "conv_known_dlt_matrix_roundtrip" {
    const allocator = std.testing.allocator;
    const raw = try testIpv4Packet(allocator);
    defer allocator.free(raw);
    const dlts = [_]Dlt{ .ether, .raw, .null, .loop, .linux_sll };

    for (dlts) |source_dlt| {
        const source = if (source_dlt == .raw)
            try allocator.dupe(u8, raw)
        else
            try convert(allocator, .raw, source_dlt, raw);
        defer allocator.free(source);
        for (dlts) |destination_dlt| {
            const destination = try convert(allocator, source_dlt, destination_dlt, source);
            defer allocator.free(destination);
            const back = try convert(allocator, destination_dlt, .raw, destination);
            defer allocator.free(back);
            try std.testing.expectEqualSlices(u8, raw, back);
        }
    }
}

test "conv_new_dlt_rejects_malformed" {
    const allocator = std.testing.allocator;
    const short_sll: [15]u8 = @splat(0);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .null, .raw, &.{ 0, 0, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .loop, .raw, &.{ 0, 0, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .linux_sll, .raw, &short_sll),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .null, .raw, &[_]u8{ 0, 0, 0, 99 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .loop, .raw, &[_]u8{ 0, 0, 0, 99 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .linux_sll, .raw, &[_]u8{
            0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        convert(allocator, .raw, .ether, &.{ 0x50, 0, 0, 0 }),
    );
}
