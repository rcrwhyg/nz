//! IPv6 头编解码（RFC 8200 固定头、扩展链扫描与定位）。
//!
//! 对照 netwib `pkt/iphdr.h` 与 `spec/netwib/pkt.md`。覆盖 40 字节固定头
//! 的编解码；逐扩展类型化编解码与展示见 `ip6ext.zig`。扩展头内 option
//! 语义解析与上游一致，属于非目标。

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
    /// 下一头类型（按原值保留，可交给扩展链扫描器）。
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

/// IPv6 扩展链扫描结果。
pub const ExtensionScan = struct {
    /// 扩展链之后的下一层协议号。
    next_protocol: u8,
    /// 扩展链占用字节数。
    payload_offset: usize,
    /// 最后一个已识别扩展的 next-header 字节偏移；无扩展时为 null。
    last_next_header_offset: ?usize,
    /// 扩展链是否含 Fragment 头；调用方需据此拒绝未重组分片。
    has_fragment_header: bool,
};

/// 扫描 0/43/44/51/60 扩展头链。
///
/// 长度字段沿用 netwib 语义：0/43/60 为 `8 * byte[1]`，AH 为
/// `4 * byte[1] + 8`，Fragment 固定 8 字节且 byte[1] 必须为 0。
/// 截断、非法长度或非零分片偏移后仍有已识别扩展时返回 `InvalidParameter`。
pub fn scanExtensions(
    first_next_header: u8,
    bytes: []const u8,
) err.Error!ExtensionScan {
    var protocol = first_next_header;
    var offset: usize = 0;
    var last_offset: ?usize = null;
    var has_fragment_header = false;
    while (isExtensionHeader(protocol)) {
        if (offset >= bytes.len) return err.Error.InvalidParameter;
        const header_len = try extensionHeaderLength(
            protocol,
            bytes[offset..],
        );
        const extension_protocol = protocol;
        last_offset = offset;
        const next_protocol = bytes[offset];
        offset += header_len;
        protocol = next_protocol;
        if (extension_protocol == 44) {
            has_fragment_header = true;
            // Fragment headers with a nonzero offset terminate the parsed chain.
            const flag_offset = std.mem.readInt(
                u16,
                bytes[last_offset.? + 2 ..][0..2],
                .big,
            );
            if ((flag_offset >> 3) != 0) {
                break;
            }
        }
    }
    return .{
        .next_protocol = protocol,
        .payload_offset = offset,
        .last_next_header_offset = last_offset,
        .has_fragment_header = has_fragment_header,
    };
}

/// 定位 IPv6 扩展链之后的上层载荷。
pub fn locateUpperLayer(
    first_next_header: u8,
    payload: []const u8,
) err.Error!ExtensionScan {
    if (!isExtensionHeader(first_next_header)) {
        return .{
            .next_protocol = first_next_header,
            .payload_offset = 0,
            .last_next_header_offset = null,
            .has_fragment_header = false,
        };
    }
    return scanExtensions(first_next_header, payload);
}

/// 在 IPv6 扩展链末端写入上层协议号。
///
/// 无扩展时直接改写固定头 next header；有扩展时必须至少识别一层扩展，
/// 否则返回 `InvalidParameter`（避免 C 实现的越界写副作用）。
pub fn setUpperProtocol(
    next_header: *u8,
    extensions: []u8,
    upper_protocol: u8,
) err.Error!void {
    if (extensions.len == 0) {
        next_header.* = upper_protocol;
        return;
    }
    const scan = try scanExtensions(next_header.*, extensions);
    const last_offset = scan.last_next_header_offset orelse
        return err.Error.InvalidParameter;
    extensions[last_offset] = upper_protocol;
}

/// 判断协议号是否对应已支持的 IPv6 扩展头。
pub fn isExtensionHeader(protocol: u8) bool {
    return protocol == 0 or protocol == 43 or protocol == 44 or
        protocol == 51 or protocol == 60;
}

/// 校验扩展头并返回其字节长度。
pub fn extensionHeaderLength(protocol: u8, bytes: []const u8) err.Error!usize {
    if (bytes.len < 2) return err.Error.InvalidParameter;
    switch (protocol) {
        44 => {
            if (bytes.len < 8 or bytes[1] != 0) return err.Error.InvalidParameter;
            return 8;
        },
        51 => {
            const length = 4 * @as(usize, bytes[1]) + 8;
            if (length > bytes.len) return err.Error.InvalidParameter;
            return length;
        },
        0, 43, 60 => {
            const length = 8 * @as(usize, bytes[1]);
            if (length == 0 or length > bytes.len) return err.Error.InvalidParameter;
            return length;
        },
        else => return err.Error.InvalidParameter,
    }
}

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

test "ipv6_extension_scan_and_upper_protocol" {
    var extensions = [_]u8{
        43, 1, 0, 0, 0, 0, 0, 0,
        17, 1, 0, 0, 0, 0, 0, 0,
    };
    var first_next_header: u8 = 0;
    const scan = try scanExtensions(first_next_header, &extensions);
    try std.testing.expectEqual(@as(u8, 17), scan.next_protocol);
    try std.testing.expectEqual(@as(usize, 16), scan.payload_offset);
    try std.testing.expectEqual(@as(?usize, 8), scan.last_next_header_offset);
    try std.testing.expect(!scan.has_fragment_header);

    try setUpperProtocol(&first_next_header, &extensions, 6);
    try std.testing.expectEqual(@as(u8, 0), first_next_header);
    try std.testing.expectEqual(@as(u8, 6), extensions[8]);
}

test "ipv6_extension_scan_marks_fragment_header" {
    const extensions = [_]u8{
        17, 0, 0, 1, 0, 0, 0, 1,
    };
    const scan = try scanExtensions(44, &extensions);
    try std.testing.expect(scan.has_fragment_header);
    try std.testing.expectEqual(@as(u8, 17), scan.next_protocol);
}

test "ipv6_extension_scan_rejects_truncated_and_unknown_chain" {
    const truncated = [_]u8{ 17, 1, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        scanExtensions(0, &truncated),
    );
    var unknown = [_]u8{ 17, 0, 0, 0 };
    var first: u8 = 253;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        setUpperProtocol(&first, &unknown, 6),
    );
}
