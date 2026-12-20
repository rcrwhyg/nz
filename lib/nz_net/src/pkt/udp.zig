//! UDP 数据报编解码（含 IPv4 伪头校验和）。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ipv4 = @import("ipv4.zig");
const ip = @import("../net/ip.zig");

pub const Ipv4Protocol = ipv4.Ipv4Protocol;
pub const Ipv4Address = ip.Ipv4Address;
pub const Ipv6Address = ip.Ipv6Address;

/// UDP 头与载荷。
///
/// `length` / `checksum` 为 null 时组包自动计算。
pub const UdpDatagram = struct {
    /// 源端口。
    source_port: u16,
    /// 目的端口。
    destination_port: u16,
    /// 长度（头+载荷）；null 自动。
    length: ?u16,
    /// 校验和；null 自动（含伪头），非 null 字面写入。
    checksum: ?u16,
    /// 载荷。
    payload: []const u8,

    /// 使用 IPv4 伪头编码（分配返回）。
    ///
    /// `length` 非 null 时仅作为头字段字面写入，线上仍保留完整载荷；
    /// 载荷长度溢出时返回参数错误。
    pub fn encodeWithIpv4Pseudo(
        self: *const UdpDatagram,
        allocator: std.mem.Allocator,
        source: Ipv4Address,
        destination: Ipv4Address,
        protocol: Ipv4Protocol,
    ) err.Error![]u8 {
        return self.encodeWithPseudo(allocator, .{ .ipv4 = .{
            .source = source,
            .destination = destination,
            .protocol = protocol,
        } });
    }

    /// 使用 IPv6 伪头编码（分配返回）。
    ///
    /// `length` / `checksum` 非 null 时按字面写入；checksum 为 null 时按
    /// IPv6 伪头计算，零值按 RFC 768/2460 规范写成 0xFFFF。
    pub fn encodeWithIpv6Pseudo(
        self: *const UdpDatagram,
        allocator: std.mem.Allocator,
        source: Ipv6Address,
        destination: Ipv6Address,
        protocol: u8,
    ) err.Error![]u8 {
        return self.encodeWithPseudo(allocator, .{ .ipv6 = .{
            .source = source,
            .destination = destination,
            .protocol = protocol,
        } });
    }

    fn encodeWithPseudo(
        self: *const UdpDatagram,
        allocator: std.mem.Allocator,
        pseudo: PseudoHeader,
    ) err.Error![]u8 {
        const wire_len = std.math.add(usize, 8, self.payload.len) catch
            return err.Error.InvalidParameter;
        if (wire_len > std.math.maxInt(u16)) return err.Error.InvalidParameter;
        const length: u16 = self.length orelse
            @intCast(wire_len);

        var bytes = allocator.alloc(u8, wire_len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        std.mem.writeInt(u16, bytes[0..2], self.source_port, .big);
        std.mem.writeInt(u16, bytes[2..4], self.destination_port, .big);
        std.mem.writeInt(u16, bytes[4..6], length, .big);
        std.mem.writeInt(u16, bytes[6..8], 0, .big);
        @memcpy(bytes[8..], self.payload);

        const checksum_value = self.checksum orelse switch (pseudo) {
            .ipv4 => |value| ipv4UdpChecksum(
                value.source,
                value.destination,
                value.protocol,
                bytes,
            ),
            .ipv6 => |value| ipv6UdpChecksum(
                value.source,
                value.destination,
                value.protocol,
                bytes,
            ),
        };
        std.mem.writeInt(u16, bytes[6..8], checksum_value, .big);
        return bytes;
    }

    /// 解码 UDP（不校验伪头和，保留线上海校验和字段）。
    ///
    /// 缓冲短于 8 字节或 length 非法时返回错误。载荷为分配的拷贝。
    pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) err.Error!UdpDatagram {
        if (bytes.len < 8) return err.Error.InvalidParameter;
        const length = std.mem.readInt(u16, bytes[4..6], .big);
        if (length < 8 or length > bytes.len) return err.Error.InvalidParameter;
        const payload = allocator.dupe(u8, bytes[8..length]) catch return err.Error.System;
        errdefer allocator.free(payload);
        return .{
            .source_port = std.mem.readInt(u16, bytes[0..2], .big),
            .destination_port = std.mem.readInt(u16, bytes[2..4], .big),
            .length = length,
            .checksum = std.mem.readInt(u16, bytes[6..8], .big),
            .payload = payload,
        };
    }
};

const PseudoHeader = union(enum) {
    ipv4: struct {
        source: Ipv4Address,
        destination: Ipv4Address,
        protocol: Ipv4Protocol,
    },
    ipv6: struct {
        source: Ipv6Address,
        destination: Ipv6Address,
        protocol: u8,
    },
};

fn ipv4UdpChecksum(
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: Ipv4Protocol,
    udp_bytes: []const u8,
) u16 {
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    hasher.update(&[_]u8{ 0, protocol.asU8() });
    const udp_length: u16 = std.math.cast(u16, udp_bytes.len) orelse std.math.maxInt(u16);
    var length_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &length_bytes, udp_length, .big);
    hasher.update(&length_bytes);
    hasher.update(udp_bytes);
    var value = hasher.finish();
    // RFC 768：算出 0 时改为 0xFFFF
    if (value == 0) value = 0xFFFF;
    return value;
}

fn ipv6UdpChecksum(
    source: Ipv6Address,
    destination: Ipv6Address,
    protocol: u8,
    udp_bytes: []const u8,
) u16 {
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    var length_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &length_bytes, @intCast(udp_bytes.len), .big);
    hasher.update(&length_bytes);
    hasher.update(&[_]u8{ 0, 0, 0, protocol });
    hasher.update(udp_bytes);
    var value = hasher.finish();
    if (value == 0) value = 0xFFFF;
    return value;
}

test "udp_decode_rejects_short" {
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpDatagram.decode(std.testing.allocator, &[_]u8{ 0, 0, 0, 0 }),
    );
}

test "udp_encode_empty_payload_is_header_only" {
    const allocator = std.testing.allocator;
    const datagram = UdpDatagram{
        .source_port = 1,
        .destination_port = 2,
        .length = null,
        .checksum = null,
        .payload = "",
    };
    const encoded = try datagram.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 1, 1, 1, 1 }),
        Ipv4Address.fromBytes(.{ 2, 2, 2, 2 }),
        .udp,
    );
    defer allocator.free(encoded);
    try std.testing.expectEqual(@as(usize, 8), encoded.len);
}

test "udp_literal_checksum_preserved" {
    const allocator = std.testing.allocator;
    const datagram = UdpDatagram{
        .source_port = 12345,
        .destination_port = 53,
        .length = null,
        .checksum = 0x1111,
        .payload = "hello",
    };
    const encoded = try datagram.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .udp,
    );
    defer allocator.free(encoded);
    const decoded = try UdpDatagram.decode(allocator, encoded);
    defer allocator.free(@constCast(decoded.payload));
    try std.testing.expectEqual(@as(?u16, 0x1111), decoded.checksum);
    try std.testing.expectEqualStrings("hello", decoded.payload);
}

test "udp_literal_length_preserves_payload" {
    const allocator = std.testing.allocator;
    const datagram = UdpDatagram{
        .source_port = 12345,
        .destination_port = 53,
        .length = 4,
        .checksum = 0x1234,
        .payload = "hello",
    };
    const encoded = try datagram.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .udp,
    );
    defer allocator.free(encoded);
    try std.testing.expectEqual(@as(usize, 13), encoded.len);
    try std.testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, encoded[4..6], .big));
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, encoded[6..8], .big));
    try std.testing.expectEqualStrings("hello", encoded[8..]);
}

test "udp_encode_ipv6_pseudo_checksum" {
    const allocator = std.testing.allocator;
    const source = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    const datagram = UdpDatagram{
        .source_port = 1234,
        .destination_port = 53,
        .length = null,
        .checksum = null,
        .payload = "hello",
    };
    const encoded = try datagram.encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
        17,
    );
    defer allocator.free(encoded);

    const checksum_copy = try allocator.dupe(u8, encoded);
    defer allocator.free(checksum_copy);
    checksum_copy[6] = 0;
    checksum_copy[7] = 0;
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    var length_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &length_bytes, @intCast(encoded.len), .big);
    hasher.update(&length_bytes);
    hasher.update(&[_]u8{ 0, 0, 0, 17 });
    hasher.update(checksum_copy);
    try std.testing.expectEqual(hasher.finish(), std.mem.readInt(u16, encoded[6..8], .big));
}

test "udp_netwib_vector" {
    // 官方 netwibtest_pkt_udphdr.c 向量（字面 length/checksum 原样写入）。
    const allocator = std.testing.allocator;
    const packet = UdpDatagram{
        .source_port = 1,
        .destination_port = 2,
        .length = 8,
        .checksum = 0,
        .payload = &.{},
    };
    const bytes = try packet.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }),
        Ipv4Address.fromBytes(.{ 5, 6, 7, 8 }),
        .udp,
    );
    defer allocator.free(bytes);
    const expected = [_]u8{ 0x00, 0x01, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00 };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
    const decoded = try UdpDatagram.decode(allocator, bytes);
    defer allocator.free(@constCast(decoded.payload));
    try std.testing.expectEqual(@as(u16, 1), decoded.source_port);
    try std.testing.expectEqual(@as(u16, 2), decoded.destination_port);
}
