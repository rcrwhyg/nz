//! Ethernet II 帧头编解码。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");

pub const EthernetAddress = ethernet.EthernetAddress;

/// 以太网类型字段常用值。
pub const EthernetType = union(enum) {
    /// IPv4（0x0800）。
    ipv4,
    /// ARP（0x0806）。
    arp,
    /// IPv6（0x86DD）。
    ipv6,
    /// 其它类型字面值。
    other: u16,

    /// 线序类型值。
    pub fn asU16(self: EthernetType) u16 {
        return switch (self) {
            .ipv4 => 0x0800,
            .arp => 0x0806,
            .ipv6 => 0x86DD,
            .other => |value| value,
        };
    }

    /// 从类型字解析。
    pub fn fromU16(value: u16) EthernetType {
        return switch (value) {
            0x0800 => .ipv4,
            0x0806 => .arp,
            0x86DD => .ipv6,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: EthernetType, other: EthernetType) bool {
        return self.asU16() == other.asU16();
    }
};

/// Ethernet II 头（不含 802.1Q）。
pub const EthernetFrame = struct {
    /// 目的 MAC。
    destination: EthernetAddress,
    /// 源 MAC。
    source: EthernetAddress,
    /// `EtherType`；null 表示组包时由上层推断。
    ether_type: ?EthernetType,

    /// 解析后得到的类型（缺省按 IPv4 仅用于内部推断）。
    pub fn resolvedEtherType(self: *const EthernetFrame) EthernetType {
        return self.ether_type orelse .ipv4;
    }

    /// 编码头 + 载荷（分配返回）。
    ///
    /// `ether_type` 未指定时返回参数错误。
    pub fn encodeWithPayload(
        self: *const EthernetFrame,
        allocator: std.mem.Allocator,
        payload: []const u8,
    ) err.Error![]u8 {
        const ether_type = self.ether_type orelse return err.Error.InvalidParameter;
        var bytes = allocator.alloc(u8, 14 + payload.len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        @memcpy(bytes[0..6], &self.destination.octets);
        @memcpy(bytes[6..12], &self.source.octets);
        std.mem.writeInt(u16, bytes[12..14], ether_type.asU16(), .big);
        @memcpy(bytes[14..], payload);
        return bytes;
    }

    /// 解码头，返回头与剩余载荷。
    ///
    /// 缓冲短于 14 字节时返回参数错误。
    pub fn decode(bytes: []const u8) err.Error!DecodedEthernetFrame {
        if (bytes.len < 14) return err.Error.InvalidParameter;
        const destination = EthernetAddress.fromBytes(bytes[0..6].*);
        const source = EthernetAddress.fromBytes(bytes[6..12].*);
        const type_value = std.mem.readInt(u16, bytes[12..14], .big);
        return .{
            .frame = .{
                .destination = destination,
                .source = source,
                .ether_type = EthernetType.fromU16(type_value),
            },
            .payload = bytes[14..],
        };
    }
};

/// 解码产物：帧头与剩余载荷。
pub const DecodedEthernetFrame = struct {
    frame: EthernetFrame,
    payload: []const u8,
};

test "ethernet_netwib_vector" {
    // 官方 netwibtest_pkt_linkhdr.c 向量。
    const allocator = std.testing.allocator;
    const frame = try (EthernetFrame{
        .destination = EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        .source = EthernetAddress.fromBytes(.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, &.{});
    defer allocator.free(frame);
    const expected = [_]u8{ 1, 2, 3, 4, 5, 6, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00 };
    try std.testing.expectEqualSlices(u8, &expected, frame);
}

test "ethernet_type_helpers" {
    try std.testing.expect(EthernetType.fromU16(0x0800).eql(.ipv4));
    try std.testing.expect(EthernetType.fromU16(0x86DD).eql(.ipv6));
    const other_type: EthernetType = .{ .other = 0x1234 };
    try std.testing.expectEqual(@as(u16, 0x1234), other_type.asU16());
}

test "ethernet_encode_requires_type_and_decode_roundtrip" {
    const allocator = std.testing.allocator;
    const frame = EthernetFrame{
        .destination = EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
        .source = EthernetAddress.fromBytes(.{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 }),
        .ether_type = null,
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        frame.encodeWithPayload(allocator, "abc"),
    );

    const typed_frame = EthernetFrame{ .destination = frame.destination, .source = frame.source, .ether_type = .arp };
    const encoded = try typed_frame.encodeWithPayload(allocator, "xyz");
    defer allocator.free(encoded);
    try std.testing.expectEqual(@as(usize, 17), encoded.len);

    const decoded = try EthernetFrame.decode(encoded);
    try std.testing.expect(decoded.frame.ether_type.?.eql(.arp));
    try std.testing.expectEqualStrings("xyz", decoded.payload);
}

test "ethernet_decode_truncated_is_error" {
    try std.testing.expectError(err.Error.InvalidParameter, EthernetFrame.decode(&[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }));
}
