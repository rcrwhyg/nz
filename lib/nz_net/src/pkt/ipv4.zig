//! IPv4 头编解码（含自动 ihl / totlen / checksum）。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");

pub const Ipv4Address = ip.Ipv4Address;

/// IPv4 协议号常用值。
pub const Ipv4Protocol = union(enum) {
    /// ICMP。
    icmp,
    /// TCP。
    tcp,
    /// UDP。
    udp,
    /// 其它协议号。
    other: u8,

    /// 协议号字节。
    pub fn asU8(self: Ipv4Protocol) u8 {
        return switch (self) {
            .icmp => 1,
            .tcp => 6,
            .udp => 17,
            .other => |value| value,
        };
    }

    /// 从协议号解析。
    pub fn fromU8(value: u8) Ipv4Protocol {
        return switch (value) {
            1 => .icmp,
            6 => .tcp,
            17 => .udp,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: Ipv4Protocol, other: Ipv4Protocol) bool {
        return self.asU8() == other.asU8();
    }
};

/// IPv4 头字段。
///
/// `internet_header_length` / `total_length` / `header_checksum` / `protocol` 为
/// null 时组包自动填。
pub const Ipv4Packet = struct {
    /// TOS。
    type_of_service: u8,
    /// 标识。
    identification: u16,
    /// DF 标志。
    dont_fragment: bool,
    /// MF 标志。
    more_fragments: bool,
    /// 片偏移（以 8 字节为单位）。
    fragment_offset: u16,
    /// TTL。
    time_to_live: u8,
    /// 协议；null 由上层推断。
    protocol: ?Ipv4Protocol,
    /// 头校验和；null 自动计算，非 null 字面写入。
    header_checksum: ?u16,
    /// 源地址。
    source: Ipv4Address,
    /// 目的地址。
    destination: Ipv4Address,
    /// 选项（长度须 4 字节对齐）。
    options: []const u8,
    /// 总长度；null 自动。
    total_length: ?u16,
    /// IHL（32 位字）；null 自动。
    internet_header_length: ?u8,
    /// 保留标志位（0x8000）；默认关闭。
    reserved: bool = false,

    /// 解析后的协议（缺省 UDP 仅作占位，调用方应检查）。
    pub fn resolvedProtocol(self: *const Ipv4Packet) Ipv4Protocol {
        return self.protocol orelse .udp;
    }

    /// 若未设置则返回默认值，否则返回已设协议。
    pub fn protocolOrDefault(self: *const Ipv4Packet, default: Ipv4Protocol) Ipv4Protocol {
        return self.protocol orelse default;
    }

    /// 编码头 + 载荷（分配返回）。
    ///
    /// 选项未对齐、长度溢出或协议缺失时返回错误。
    pub fn encodeWithPayload(
        self: *const Ipv4Packet,
        allocator: std.mem.Allocator,
        payload: []const u8,
    ) err.Error![]u8 {
        if (self.options.len % 4 != 0) return err.Error.InvalidParameter;
        if (self.internet_header_length) |ihl| {
            if (ihl > 0x0F) return err.Error.InvalidParameter;
        }
        const header_length: usize = 20 + self.options.len;
        if (header_length > 60) return err.Error.InvalidParameter;
        const ihl: u8 = self.internet_header_length orelse
            std.math.cast(u8, header_length / 4) orelse 5;
        const protocol = self.protocol orelse return err.Error.InvalidParameter;
        const total_length: u16 = self.total_length orelse
            std.math.cast(u16, header_length + payload.len) orelse
            return err.Error.InvalidParameter;

        var bytes = allocator.alloc(u8, header_length + payload.len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        const header = bytes[0..header_length];
        @memset(header, 0);

        header[0] = 0x40 | (ihl & 0x0F);
        header[1] = self.type_of_service;
        std.mem.writeInt(u16, header[2..4], total_length, .big);
        std.mem.writeInt(u16, header[4..6], self.identification, .big);
        var flags_offset: u16 = self.fragment_offset & 0x1FFF;
        if (self.reserved) flags_offset |= 1 << 15;
        if (self.dont_fragment) flags_offset |= 1 << 14;
        if (self.more_fragments) flags_offset |= 1 << 13;
        std.mem.writeInt(u16, header[6..8], flags_offset, .big);
        header[8] = self.time_to_live;
        header[9] = protocol.asU8();
        @memcpy(header[12..16], &self.source.octets);
        @memcpy(header[16..20], &self.destination.octets);
        if (self.options.len > 0) {
            @memcpy(header[20..], self.options);
        }

        const header_checksum = self.header_checksum orelse dat.checksumBytes(header);
        std.mem.writeInt(u16, header[10..12], header_checksum, .big);

        @memcpy(bytes[header_length..], payload);
        return bytes;
    }

    /// 解码头，返回头与载荷。
    ///
    /// 截断或 IHL 非法时返回错误。
    pub fn decode(bytes: []const u8) err.Error!DecodedIpv4Packet {
        if (bytes.len < 20) return err.Error.InvalidParameter;
        const version_ihl = bytes[0];
        if (version_ihl >> 4 != 4) return err.Error.InvalidParameter;
        const ihl = version_ihl & 0x0F;
        const header_length: usize = @as(usize, ihl) * 4;
        if (header_length < 20 or bytes.len < header_length) return err.Error.InvalidParameter;
        const total_length = std.mem.readInt(u16, bytes[2..4], .big);
        const flags_offset = std.mem.readInt(u16, bytes[6..8], .big);
        const payload_end: usize = @min(@as(usize, total_length), bytes.len);
        if (payload_end < header_length) return err.Error.InvalidParameter;

        return .{
            .packet = .{
                .type_of_service = bytes[1],
                .identification = std.mem.readInt(u16, bytes[4..6], .big),
                .reserved = (flags_offset & (1 << 15)) != 0,
                .dont_fragment = (flags_offset & (1 << 14)) != 0,
                .more_fragments = (flags_offset & (1 << 13)) != 0,
                .fragment_offset = flags_offset & 0x1FFF,
                .time_to_live = bytes[8],
                .protocol = Ipv4Protocol.fromU8(bytes[9]),
                .header_checksum = std.mem.readInt(u16, bytes[10..12], .big),
                .source = Ipv4Address.fromBytes(bytes[12..16].*),
                .destination = Ipv4Address.fromBytes(bytes[16..20].*),
                .options = bytes[20..header_length],
                .total_length = total_length,
                .internet_header_length = ihl,
            },
            .payload = bytes[header_length..payload_end],
        };
    }
};

/// 解码产物：包头与载荷。
pub const DecodedIpv4Packet = struct {
    packet: Ipv4Packet,
    payload: []const u8,
};

test "ipv4_options_and_flags_roundtrip" {
    const allocator = std.testing.allocator;
    const packet = Ipv4Packet{
        .type_of_service = 0,
        .identification = 1,
        .reserved = true,
        .dont_fragment = true,
        .more_fragments = true,
        .fragment_offset = 8,
        .time_to_live = 32,
        .protocol = .udp,
        .header_checksum = null,
        .source = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }),
        .destination = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 }),
        .options = &[_]u8{ 0x01, 0x00, 0x00, 0x00 },
        .total_length = null,
        .internet_header_length = null,
    };
    const encoded = try packet.encodeWithPayload(allocator, "xy");
    defer allocator.free(encoded);
    const decoded = try Ipv4Packet.decode(encoded);
    try std.testing.expect(decoded.packet.reserved);
    try std.testing.expect(decoded.packet.dont_fragment);
    try std.testing.expect(decoded.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 8), decoded.packet.fragment_offset);
    try std.testing.expectEqualStrings("xy", decoded.payload);

    // 选项未对齐（3 字节）→ 参数错误；此处复用其余字段。
    var misaligned = packet;
    misaligned.options = &[_]u8{ 1, 2, 3 };
    try std.testing.expectError(err.Error.InvalidParameter, misaligned.encodeWithPayload(allocator, ""));

    var bad_ihl = packet;
    bad_ihl.internet_header_length = 0x10;
    try std.testing.expectError(err.Error.InvalidParameter, bad_ihl.encodeWithPayload(allocator, ""));
}

test "ipv4_decode_rejects_short_and_non_ipv4" {
    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Packet.decode(&[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }));
    var not_ipv4 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    not_ipv4[0] = 0x60; // IPv6 版本号
    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Packet.decode(&not_ipv4));
}

test "ipv4_netwib_literal_vector" {
    // 官方 netwibtest_pkt_iphdr.c 向量（字面 ihl/totlen/checksum 原样写入）。
    const allocator = std.testing.allocator;
    const packet = Ipv4Packet{
        .type_of_service = 0x12,
        .identification = 0xfade,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 0x80,
        .protocol = .tcp,
        .header_checksum = 0x1234,
        .source = Ipv4Address.fromBytes(.{ 0x11, 0x22, 0x33, 0x44 }),
        .destination = Ipv4Address.fromBytes(.{ 0x55, 0x66, 0x77, 0x88 }),
        .options = &.{},
        .total_length = 0x0014,
        .internet_header_length = 5,
    };
    const bytes = try packet.encodeWithPayload(allocator, &.{});
    defer allocator.free(bytes);
    const expected = [_]u8{
        0x45, 0x12, 0x00, 0x14, 0xfa, 0xde, 0x00, 0x00,
        0x80, 0x06, 0x12, 0x34, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
    };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
    const decoded = try Ipv4Packet.decode(bytes);
    try std.testing.expectEqual(@as(?u16, 0x1234), decoded.packet.header_checksum);
    try std.testing.expectEqual((Ipv4Protocol{ .tcp = {} }).asU8(), decoded.packet.resolvedProtocol().asU8());
}
