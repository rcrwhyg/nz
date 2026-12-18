//! 报文 DLT 转换首期切片（对照 `spec/netwib/pkt.md` conv）。
//!
//! 当前实现 `ether <-> raw`，采用 `fillblank` 语义：能从 IP 版本推断的
//! EtherType 自动填入，无法获得的 Ethernet 地址位一律填零。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");
const ip = @import("../net/ip.zig");
const packet_ethernet = @import("ethernet.zig");
const packet_ipv4 = @import("ipv4.zig");
const packet_ipv6 = @import("ipv6.zig");

/// 当前 conv 支持的链路层类型。
pub const Dlt = enum { ether, raw };

/// 在两种 DLT 之间转换单包。
///
/// 相同 DLT 返回原包拷贝；当前只支持 `ether <-> raw`，其它转换或非
/// IP 载荷返回 `InvalidParameter`。
pub fn convert(
    allocator: std.mem.Allocator,
    input_dlt: Dlt,
    output_dlt: Dlt,
    packet: []const u8,
) err.Error![]u8 {
    if (input_dlt == output_dlt) {
        return allocator.dupe(u8, packet) catch err.Error.OutOfMemory;
    }
    if (input_dlt == .ether and output_dlt == .raw) {
        return etherToRaw(allocator, packet);
    }
    if (input_dlt == .raw and output_dlt == .ether) {
        return rawToEther(allocator, packet);
    }
    return err.Error.InvalidParameter;
}

fn etherToRaw(allocator: std.mem.Allocator, packet: []const u8) err.Error![]u8 {
    const decoded = try packet_ethernet.EthernetFrame.decode(packet);
    const ether_type = decoded.frame.resolvedEtherType();
    if (!ether_type.eql(.ipv4) and !ether_type.eql(.ipv6)) {
        return err.Error.InvalidParameter;
    }
    return allocator.dupe(u8, decoded.payload) catch err.Error.OutOfMemory;
}

fn rawToEther(allocator: std.mem.Allocator, packet: []const u8) err.Error![]u8 {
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
    const blank = ethernet.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });
    const frame = packet_ethernet.EthernetFrame{
        .destination = blank,
        .source = blank,
        .ether_type = ether_type,
    };
    return frame.encodeWithPayload(allocator, packet);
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
