//! ARP 报文编解码（RFC 826；Ethernet/IPv4 形态）。
//!
//! 对照 `netwib/dat/arp.h`（pkt.md 规划项）。固定 28 字节：
//! htype/ptype/hlen/plen/oper + sha/spa/tha/tpa。仅支持
//! Ethernet（htype=1）/IPv4（ptype=0x0800），其它形态返回参数错误。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const ethernet = @import("../net/ethernet.zig");

const Ipv4Address = ip.Ipv4Address;
const EthernetAddress = ethernet.EthernetAddress;

/// 线上固定长度。
pub const wire_len: usize = 28;

const hardware_type_ethernet: u16 = 1;
const protocol_type_ipv4: u16 = 0x0800;
const hardware_len: u8 = 6;
const protocol_len: u8 = 4;

/// ARP 操作码。
pub const ArpOperation = enum(u16) {
    request = 1,
    reply = 2,
    rarp_request = 3,
    rarp_reply = 4,
};

/// 一条 ARP 报文。
pub const ArpPacket = struct {
    /// 操作码。
    operation: ArpOperation,
    /// 发送方硬件地址。
    sender_hardware: EthernetAddress,
    /// 发送方协议地址。
    sender_protocol: Ipv4Address,
    /// 目标硬件地址（请求时常为零）。
    target_hardware: EthernetAddress,
    /// 目标协议地址。
    target_protocol: Ipv4Address,

    /// 编码为 28 字节（分配返回）。
    pub fn encode(self: *const ArpPacket, allocator: std.mem.Allocator) err.Error![]u8 {
        const bytes = allocator.alloc(u8, wire_len) catch return err.Error.System;
        encodeInto(self, bytes);
        return bytes;
    }

    /// 编码进给定缓冲（须 ≥ `wire_len`）。
    pub fn encodeInto(self: *const ArpPacket, buffer: []u8) void {
        std.debug.assert(buffer.len >= wire_len);
        std.mem.writeInt(u16, buffer[0..2], hardware_type_ethernet, .big);
        std.mem.writeInt(u16, buffer[2..4], protocol_type_ipv4, .big);
        buffer[4] = hardware_len;
        buffer[5] = protocol_len;
        std.mem.writeInt(u16, buffer[6..8], @backingInt(self.operation), .big);
        @memcpy(buffer[8..14], &self.sender_hardware.octets);
        @memcpy(buffer[14..18], &self.sender_protocol.octets);
        @memcpy(buffer[18..24], &self.target_hardware.octets);
        @memcpy(buffer[24..28], &self.target_protocol.octets);
    }

    /// 解码 28 字节报文。
    ///
    /// 截断或非 Ethernet/IPv4 形态时返回参数错误。
    pub fn decode(bytes: []const u8) err.Error!ArpPacket {
        if (bytes.len < wire_len) return err.Error.InvalidParameter;
        if (std.mem.readInt(u16, bytes[0..2], .big) != hardware_type_ethernet) return err.Error.InvalidParameter;
        if (std.mem.readInt(u16, bytes[2..4], .big) != protocol_type_ipv4) return err.Error.InvalidParameter;
        if (bytes[4] != hardware_len or bytes[5] != protocol_len) return err.Error.InvalidParameter;
        const operation: ArpOperation = switch (std.mem.readInt(u16, bytes[6..8], .big)) {
            1 => .request,
            2 => .reply,
            3 => .rarp_request,
            4 => .rarp_reply,
            else => return err.Error.InvalidParameter,
        };
        return .{
            .operation = operation,
            .sender_hardware = EthernetAddress.fromBytes(bytes[8..14].*),
            .sender_protocol = Ipv4Address.fromBytes(bytes[14..18].*),
            .target_hardware = EthernetAddress.fromBytes(bytes[18..24].*),
            .target_protocol = Ipv4Address.fromBytes(bytes[24..28].*),
        };
    }
};

test "arp_roundtrip" {
    const allocator = std.testing.allocator;
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }),
        .sender_protocol = Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = Ipv4Address.fromBytes(.{ 192, 168, 1, 1 }),
    };
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqual(wire_len, bytes.len);

    const decoded = try ArpPacket.decode(bytes);
    try std.testing.expectEqual(ArpOperation.request, decoded.operation);
    try std.testing.expect(decoded.sender_hardware.eql(packet.sender_hardware));
    try std.testing.expect(decoded.sender_protocol.eql(packet.sender_protocol));
    try std.testing.expect(decoded.target_protocol.eql(packet.target_protocol));
}

test "arp_known_vector_request" {
    const allocator = std.testing.allocator;
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = EthernetAddress.fromBytes(.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }),
        .sender_protocol = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }),
        .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }),
    };
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    const expected = [_]u8{
        0x00, 0x01, // htype = Ethernet
        0x08, 0x00, // ptype = IPv4
        0x06, 0x04, // hlen, plen
        0x00, 0x01, // oper = request
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // sha
        10, 0, 0, 2, // spa
        0, 0, 0, 0, 0, 0, // target hardware
        10, 0, 0, 1, // tpa
    };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
}

test "arp_decode_rejects_truncated_and_foreign" {
    const truncated: [27]u8 = @splat(0);
    try std.testing.expectError(err.Error.InvalidParameter, ArpPacket.decode(&truncated));

    var bytes: [wire_len]u8 = @splat(0);
    std.mem.writeInt(u16, bytes[0..2], 6, .big); // 非 Ethernet htype
    std.mem.writeInt(u16, bytes[2..4], protocol_type_ipv4, .big);
    bytes[4] = hardware_len;
    bytes[5] = protocol_len;
    try std.testing.expectError(err.Error.InvalidParameter, ArpPacket.decode(&bytes));
}

test "arp_netwib_vector" {
    // 官方 netwibtest_pkt_arphdr.c 向量。
    const allocator = std.testing.allocator;
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        .sender_protocol = Ipv4Address.fromBytes(.{ 0x11, 0x22, 0x33, 0x44 }),
        .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = Ipv4Address.fromBytes(.{ 0x55, 0x66, 0x77, 0x88 }),
    };
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    const expected = [_]u8{
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x11, 0x22,
        0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x66, 0x77, 0x88,
    };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
    const decoded = try ArpPacket.decode(bytes);
    try std.testing.expect(decoded.sender_protocol.eql(packet.sender_protocol));
    try std.testing.expect(decoded.target_protocol.eql(packet.target_protocol));
}

test "arp_rarp_op_fields" {
    const allocator = std.testing.allocator;
    const operations = [_]ArpOperation{ .rarp_request, .rarp_reply };
    for (operations) |operation| {
        const packet = ArpPacket{
            .operation = operation,
            .sender_hardware = EthernetAddress.fromBytes(.{ 0, 1, 2, 3, 4, 5 }),
            .sender_protocol = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }),
            .target_hardware = EthernetAddress.fromBytes(.{ 6, 7, 8, 9, 10, 11 }),
            .target_protocol = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }),
        };
        const bytes = try packet.encode(allocator);
        defer allocator.free(bytes);
        const decoded = try ArpPacket.decode(bytes);
        try std.testing.expectEqual(operation, decoded.operation);
        try std.testing.expect(decoded.sender_hardware.eql(packet.sender_hardware));
        try std.testing.expect(decoded.sender_protocol.eql(packet.sender_protocol));
        try std.testing.expect(decoded.target_hardware.eql(packet.target_hardware));
        try std.testing.expect(decoded.target_protocol.eql(packet.target_protocol));
    }
}
