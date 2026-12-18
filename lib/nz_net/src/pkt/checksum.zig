//! 报文校验和重算（对照 `spec/netwib/pkt.md` 与工具 17）。
//!
//! 首期覆盖 Ethernet/RAW 下的 IPv4、IPv6，以及 UDP/TCP/ICMP 校验和；
//! IPv4 分片只重算 IP 头，无法完整解码的报文由调用方保留原包。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");
const ethernet = @import("ethernet.zig");
const ipv4 = @import("ipv4.zig");
const ipv6 = @import("ipv6.zig");
const tcp = @import("tcp.zig");
const udp = @import("udp.zig");

/// 重算校验和时支持的输入 DLT。
pub const Dlt = enum { ether, raw };

/// 原地重算单包校验和并返回新缓冲。
///
/// 无法解析或未支持的协议返回 `InvalidParameter`；工具 17 按 spec 将
/// 原包原样写出。IPv4 分片只更新 IP 头校验和。
pub fn recompute(
    allocator: std.mem.Allocator,
    dlt: Dlt,
    packet: []const u8,
) err.Error![]u8 {
    const copy = allocator.dupe(u8, packet) catch return err.Error.OutOfMemory;
    errdefer allocator.free(copy);

    switch (dlt) {
        .ether => {
            const decoded = try ethernet.EthernetFrame.decode(copy);
            const ether_type = decoded.frame.resolvedEtherType();
            if (ether_type.eql(.ipv4)) {
                try recomputeIpv4(allocator, copy, 14);
            } else if (ether_type.eql(.ipv6)) {
                try recomputeIpv6(allocator, copy, 14);
            } else {
                return err.Error.InvalidParameter;
            }
        },
        .raw => {
            if (copy.len == 0) return err.Error.InvalidParameter;
            switch (copy[0] >> 4) {
                4 => try recomputeIpv4(allocator, copy, 0),
                6 => try recomputeIpv6(allocator, copy, 0),
                else => return err.Error.InvalidParameter,
            }
        },
    }
    return copy;
}

fn recomputeIpv4(
    allocator: std.mem.Allocator,
    bytes: []u8,
    offset: usize,
) err.Error!void {
    if (offset > bytes.len) return err.Error.InvalidParameter;
    const ip_bytes = bytes[offset..];
    const decoded = try ipv4.Ipv4Packet.decode(ip_bytes);
    const header_length: usize = @as(usize, decoded.packet.internet_header_length orelse 5) * 4;
    if (header_length < 20 or header_length > ip_bytes.len) return err.Error.InvalidParameter;
    const total_length_value = decoded.packet.total_length orelse return err.Error.InvalidParameter;
    const total_length: usize = total_length_value;
    if (total_length < header_length or total_length > ip_bytes.len) return err.Error.InvalidParameter;

    std.mem.writeInt(u16, bytes[offset + 10 ..][0..2], 0, .big);
    const header_checksum = dat.checksumBytes(bytes[offset .. offset + header_length]);
    std.mem.writeInt(u16, bytes[offset + 10 ..][0..2], header_checksum, .big);

    if (decoded.packet.fragment_offset != 0 or decoded.packet.more_fragments) return;

    const payload_start = offset + header_length;
    const payload = bytes[payload_start .. offset + total_length];
    const protocol = decoded.packet.resolvedProtocol().asU8();
    switch (protocol) {
        17 => {
            if (payload.len < 8) return err.Error.InvalidParameter;
            const udp_length_value = std.mem.readInt(u16, payload[4..6], .big);
            const udp_length: usize = udp_length_value;
            if (udp_length < 8 or udp_length > payload.len) return err.Error.InvalidParameter;
            var checksum = try pseudoHeaderChecksumIpv4(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                protocol,
                payload[0..udp_length],
                6,
            );
            if (checksum == 0) checksum = 0xFFFF;
            std.mem.writeInt(u16, bytes[payload_start + 6 ..][0..2], checksum, .big);
        },
        6 => {
            _ = try tcp.TcpHeader.decode(payload);
            const checksum = try pseudoHeaderChecksumIpv4(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                protocol,
                payload,
                16,
            );
            std.mem.writeInt(u16, bytes[payload_start + 16 ..][0..2], checksum, .big);
        },
        1 => {
            if (payload.len < 4) return err.Error.InvalidParameter;
            std.mem.writeInt(u16, bytes[payload_start + 2 ..][0..2], 0, .big);
            const checksum = dat.checksumBytes(payload);
            std.mem.writeInt(u16, bytes[payload_start + 2 ..][0..2], checksum, .big);
        },
        else => {},
    }
}

fn recomputeIpv6(allocator: std.mem.Allocator, bytes: []u8, offset: usize) err.Error!void {
    if (offset > bytes.len) return err.Error.InvalidParameter;
    const ip_bytes = bytes[offset..];
    const decoded = try ipv6.Ipv6Packet.decode(ip_bytes);
    const payload_start = offset + ipv6.wire_len;
    const payload = bytes[payload_start .. payload_start + decoded.payload.len];

    switch (decoded.packet.next_header) {
        17 => {
            if (payload.len < 8) return err.Error.InvalidParameter;
            const udp_length_value = std.mem.readInt(u16, payload[4..6], .big);
            const udp_length: usize = udp_length_value;
            if (udp_length < 8 or udp_length > payload.len) return err.Error.InvalidParameter;
            var checksum = try pseudoHeaderChecksumIpv6(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                decoded.packet.next_header,
                payload[0..udp_length],
                6,
            );
            if (checksum == 0) checksum = 0xFFFF;
            std.mem.writeInt(u16, bytes[payload_start + 6 ..][0..2], checksum, .big);
        },
        6 => {
            _ = try tcp.TcpHeader.decode(payload);
            const checksum = try pseudoHeaderChecksumIpv6(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                decoded.packet.next_header,
                payload,
                16,
            );
            std.mem.writeInt(u16, bytes[payload_start + 16 ..][0..2], checksum, .big);
        },
        58 => {
            if (payload.len < 4) return err.Error.InvalidParameter;
            const checksum = try pseudoHeaderChecksumIpv6(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                decoded.packet.next_header,
                payload,
                2,
            );
            std.mem.writeInt(u16, bytes[payload_start + 2 ..][0..2], checksum, .big);
        },
        else => return err.Error.InvalidParameter,
    }
}

/// IPv4 伪头 + 传输段的校验和（校验和字段按 `checksum_offset` 置零）。
pub fn pseudoHeaderChecksumIpv4(
    allocator: std.mem.Allocator,
    source: ip.Ipv4Address,
    destination: ip.Ipv4Address,
    protocol: u8,
    segment: []const u8,
    checksum_offset: usize,
) err.Error!u16 {
    const segment_length = std.math.cast(u16, segment.len) orelse return err.Error.InvalidParameter;
    const buffer = allocator.alloc(u8, 12 + segment.len) catch return err.Error.OutOfMemory;
    defer allocator.free(buffer);
    @memcpy(buffer[0..4], &source.octets);
    @memcpy(buffer[4..8], &destination.octets);
    buffer[8] = 0;
    buffer[9] = protocol;
    std.mem.writeInt(u16, buffer[10..12], segment_length, .big);
    @memcpy(buffer[12..], segment);
    zeroChecksumField(buffer, 12, checksum_offset);
    return dat.checksumBytes(buffer);
}

/// IPv6 伪头 + 上层报文的校验和（校验和字段按 `checksum_offset` 置零）。
pub fn pseudoHeaderChecksumIpv6(
    allocator: std.mem.Allocator,
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
    protocol: u8,
    segment: []const u8,
    checksum_offset: usize,
) err.Error!u16 {
    const segment_length = std.math.cast(u32, segment.len) orelse return err.Error.InvalidParameter;
    const buffer = allocator.alloc(u8, 40 + segment.len) catch return err.Error.OutOfMemory;
    defer allocator.free(buffer);
    @memcpy(buffer[0..16], &source.octets);
    @memcpy(buffer[16..32], &destination.octets);
    std.mem.writeInt(u32, buffer[32..36], segment_length, .big);
    buffer[36] = 0;
    buffer[37] = 0;
    buffer[38] = 0;
    buffer[39] = protocol;
    @memcpy(buffer[40..], segment);
    zeroChecksumField(buffer, 40, checksum_offset);
    return dat.checksumBytes(buffer);
}

fn zeroChecksumField(buffer: []u8, prefix_len: usize, checksum_offset: usize) void {
    if (checksum_offset == 0) return;
    if (prefix_len + checksum_offset + 2 > buffer.len) return;
    std.mem.writeInt(u16, buffer[prefix_len + checksum_offset ..][0..2], 0, .big);
}

test "checksum_recompute_ipv4_udp_fixes_ip_and_udp" {
    const allocator = std.testing.allocator;
    const source = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 });
    const destination = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const udp_bytes = try (udp.UdpDatagram{
        .source_port = 12345,
        .destination_port = 53,
        .length = null,
        .checksum = null,
        .payload = "abc",
    }).encodeWithIpv4Pseudo(allocator, source, destination, .udp);
    defer allocator.free(udp_bytes);
    const ip_bytes = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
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
    }).encodeWithPayload(allocator, udp_bytes);
    defer allocator.free(ip_bytes);
    const frame = ethernet.EthernetFrame{
        .destination = ethernet.EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
        .source = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .ether_type = .ipv4,
    };
    const encoded = try frame.encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(encoded);

    const corrupted = try allocator.dupe(u8, encoded);
    defer allocator.free(corrupted);
    std.mem.writeInt(u16, corrupted[24..26], 0xDEAD, .big);
    std.mem.writeInt(u16, corrupted[40..42], 0xBEEF, .big);

    const fixed = try recompute(allocator, .ether, corrupted);
    defer allocator.free(fixed);
    try std.testing.expectEqualSlices(u8, encoded, fixed);
}

test "checksum_recompute_ipv6_udp" {
    const allocator = std.testing.allocator;
    const source = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    var udp_bytes = [_]u8{ 0, 1, 0, 2, 0, 8, 0, 0 };
    const expected = try pseudoHeaderChecksumIpv6(
        allocator,
        source,
        destination,
        17,
        &udp_bytes,
        6,
    );
    const packet = try (ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = &udp_bytes,
    }).encode(allocator);
    defer allocator.free(packet);
    std.mem.writeInt(u16, packet[46..48], 0x1234, .big);

    const fixed = try recompute(allocator, .raw, packet);
    defer allocator.free(fixed);
    try std.testing.expectEqual(expected, std.mem.readInt(u16, fixed[46..48], .big));
}
