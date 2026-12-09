//! IPv6 头编解码（RFC 8200 固定头；扩展头当不透明载荷）。
//!
//! 对照 netwib `pkt/iphdr.h` 与 `spec/netwib/pkt.md`。首期：40 字节固定头
//! 的编解码；扩展头链与 IPv6 选项待续（`next_header` 之后的载荷整体保留）。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");

pub const Ipv6Address = ip.Ipv6Address;

/// 固定头长度。
pub const wire_len: usize = 40;

/// IPv6 固定头。
pub const Ipv6Packet = struct {
    /// 流量类别（8 位）。
    traffic_class: u8,
    /// 流标签（20 位）。
    flow_label: u20,
    /// 下一头类型（扩展头待续，按原值保留）。
    next_header: u8,
    /// 跳数限制。
    hop_limit: u8,
    /// 源地址。
    source: Ipv6Address,
    /// 目的地址。
    destination: Ipv6Address,
    /// 载荷（扩展头 + 上层数据，整体保留）。
    payload: []const u8,
    /// 载荷长度；null 自动取 `payload.len`，非 null 字面写入
    /// （对照 netwib 头展示的已知向量）。
    payload_length: ?u16 = null,

    /// 编码为线字节（分配返回）。
    pub fn encode(self: *const Ipv6Packet, allocator: std.mem.Allocator) err.Error![]u8 {
        const length: u16 = self.payload_length orelse
            std.math.cast(u16, self.payload.len) orelse return err.Error.InvalidParameter;
        var bytes = allocator.alloc(u8, wire_len + self.payload.len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        const first_word: u32 = (6 << 28) |
            (@as(u32, self.traffic_class) << 20) |
            @as(u32, self.flow_label);
        std.mem.writeInt(u32, bytes[0..4], first_word, .big);
        std.mem.writeInt(u16, bytes[4..6], length, .big);
        bytes[6] = self.next_header;
        bytes[7] = self.hop_limit;
        @memcpy(bytes[8..24], &self.source.octets);
        @memcpy(bytes[24..40], &self.destination.octets);
        @memcpy(bytes[wire_len..], self.payload);
        return bytes;
    }

    /// 解码固定头 + 载荷。
    ///
    /// 截断、版本非 6 或声明载荷超长时返回参数错误。
    pub fn decode(bytes: []const u8) err.Error!DecodedIpv6Packet {
        if (bytes.len < wire_len) return err.Error.InvalidParameter;
        const first_word = std.mem.readInt(u32, bytes[0..4], .big);
        if ((first_word >> 28) != 6) return err.Error.InvalidParameter;
        const payload_length = std.mem.readInt(u16, bytes[4..6], .big);
        if (wire_len + payload_length > bytes.len) return err.Error.InvalidParameter;
        return .{
            .packet = .{
                .traffic_class = @truncate((first_word >> 20) & 0xFF),
                .flow_label = @truncate(first_word & 0xFFFFF),
                .next_header = bytes[6],
                .hop_limit = bytes[7],
                .source = Ipv6Address.fromBytes(bytes[8..24].*),
                .destination = Ipv6Address.fromBytes(bytes[24..40].*),
                .payload = bytes[wire_len .. wire_len + payload_length],
                .payload_length = payload_length,
            },
            .payload = bytes[wire_len .. wire_len + payload_length],
        };
    }
};

/// 解码产物：包头与载荷。
pub const DecodedIpv6Packet = struct {
    packet: Ipv6Packet,
    payload: []const u8,
};

test "ipv6_roundtrip" {
    const allocator = std.testing.allocator;
    const packet = Ipv6Packet{
        .traffic_class = 0x81,
        .flow_label = 0x004D2,
        .next_header = 6,
        .hop_limit = 65,
        .source = Ipv6Address.fromBytes(.{
            0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0x05,
            0,    0,    0,    0x06, 0, 0, 0, 0x07,
        }),
        .destination = Ipv6Address.fromBytes(.{
            0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0x08,
            0,    0,    0,    0x09, 0, 0, 0, 0x00,
        }),
        .payload = "abc",
    };
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqual(wire_len + 3, bytes.len);
    const decoded = try Ipv6Packet.decode(bytes);
    try std.testing.expectEqual(@as(u8, 0x81), decoded.packet.traffic_class);
    try std.testing.expectEqual(@as(u20, 0x004D2), decoded.packet.flow_label);
    try std.testing.expectEqual(@as(u8, 6), decoded.packet.next_header);
    try std.testing.expectEqualStrings("abc", decoded.payload);
}

test "ipv6_netwib_vector" {
    // 官方 netwibtest_pkt_iphdr.c 向量（固定头，payload length 为字面值）。
    const allocator = std.testing.allocator;
    const packet = Ipv6Packet{
        .traffic_class = 0x81,
        .flow_label = 0x004D2,
        .next_header = 0x06,
        .hop_limit = 0x41,
        .source = Ipv6Address.fromBytes(.{
            0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0x05,
            0,    0,    0,    0x06, 0, 0, 0, 0x07,
        }),
        .destination = Ipv6Address.fromBytes(.{
            0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0x08,
            0,    0,    0,    0x09, 0, 0, 0, 0x00,
        }),
        .payload = &.{},
        .payload_length = 0x0022,
    };
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    const expected = [_]u8{
        0x68, 0x10, 0x04, 0xd2, 0x00, 0x22, 0x06, 0x41,
        0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x05,
        0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x07,
        0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
}

test "ipv6_decode_rejects_truncated_and_bad_version" {
    const short: [39]u8 = @splat(0);
    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Packet.decode(&short));

    var header: [wire_len]u8 = @splat(0);
    std.mem.writeInt(u32, header[0..4], 0x481004D2, .big); // version 4
    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Packet.decode(&header));

    std.mem.writeInt(u32, header[0..4], 0x681004D2, .big);
    std.mem.writeInt(u16, header[4..6], 10, .big); // 声明 10 字节载荷但缓冲没有
    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Packet.decode(&header));
}
