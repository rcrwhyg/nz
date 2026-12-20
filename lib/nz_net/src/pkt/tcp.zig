//! TCP 头编解码（RFC 793）。
//!
//! 对照 netwib `pkt/tcphdr.h` 与 `spec/netwib/pkt.md`。编码支持 options、
//! IPv4/IPv6 伪头校验和，以及高级字段的字面 doff/checksum。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");
const ipv4 = @import("ipv4.zig");

const Ipv4Address = ip.Ipv4Address;
const Ipv4Protocol = ipv4.Ipv4Protocol;
const Ipv6Address = ip.Ipv6Address;

/// 线上最小头长。
pub const wire_len: usize = 20;

/// TCP 头字段。
pub const TcpHeader = struct {
    /// 源端口。
    source_port: u16,
    /// 目的端口。
    destination_port: u16,
    /// 序列号。
    sequence_number: u32,
    /// 确认号。
    acknowledgement_number: u32,
    /// 数据偏移（32 位字）；null 按 20 字节头 + options 自动计算。
    data_offset: ?u8,
    /// 保留位 1（字节 12 的 0x8）。
    reserved1: bool = false,
    /// 保留位 2（字节 12 的 0x4）。
    reserved2: bool = false,
    /// 保留位 3（字节 12 的 0x2）。
    reserved3: bool = false,
    /// 保留位 4（字节 12 的 0x1）。
    reserved4: bool = false,
    /// CWR 标志。
    cwr: bool,
    /// ECE 标志。
    ece: bool,
    /// FIN 标志。
    fin: bool,
    /// SYN 标志。
    syn: bool,
    /// RST 标志。
    rst: bool,
    /// PSH 标志。
    psh: bool,
    /// ACK 标志。
    ack: bool,
    /// URG 标志。
    urg: bool,
    /// 窗口。
    window: u16,
    /// 头校验和；null 自动计算，非 null 字面写入。
    checksum: ?u16,
    /// 紧急指针。
    urgent_pointer: u16,
    /// TCP options（长度须 4 字节对齐，且不超过 40 字节）。
    options: []const u8 = &.{},

    /// 编码 TCP 段（头 + options + 载荷），使用 IPv4 伪头计算校验和。
    ///
    /// `data_offset` / `checksum` 非 null 时按字面写入；options 未对齐、
    /// 超过 40 字节、doff 超过 15 或段长超过 65535 时返回参数错误。
    pub fn encodeWithIpv4Pseudo(
        self: *const TcpHeader,
        allocator: std.mem.Allocator,
        source: Ipv4Address,
        destination: Ipv4Address,
        protocol: Ipv4Protocol,
        payload: []const u8,
    ) err.Error![]u8 {
        return self.encodeWithPseudo(
            allocator,
            .{ .ipv4 = .{
                .source = source,
                .destination = destination,
                .protocol = protocol,
            } },
            payload,
        );
    }

    /// 编码 TCP 段（头 + options + 载荷），使用 IPv6 伪头计算校验和。
    ///
    /// `data_offset` / `checksum` 非 null 时按字面写入；options 未对齐、
    /// 超过 40 字节、doff 超过 15 或段长超过 65535 时返回参数错误。
    pub fn encodeWithIpv6Pseudo(
        self: *const TcpHeader,
        allocator: std.mem.Allocator,
        source: Ipv6Address,
        destination: Ipv6Address,
        protocol: u8,
        payload: []const u8,
    ) err.Error![]u8 {
        return self.encodeWithPseudo(
            allocator,
            .{ .ipv6 = .{
                .source = source,
                .destination = destination,
                .protocol = protocol,
            } },
            payload,
        );
    }

    fn encodeWithPseudo(
        self: *const TcpHeader,
        allocator: std.mem.Allocator,
        pseudo: PseudoHeader,
        payload: []const u8,
    ) err.Error![]u8 {
        if (self.options.len % 4 != 0 or self.options.len > 40) {
            return err.Error.InvalidParameter;
        }
        const header_length = wire_len + self.options.len;
        const effective_offset: u8 = if (self.data_offset) |value|
            if (value > 0x0F) return err.Error.InvalidParameter else value
        else
            @intCast(header_length / 4);
        const segment_length = std.math.add(usize, header_length, payload.len) catch
            return err.Error.InvalidParameter;
        if (segment_length > std.math.maxInt(u16)) return err.Error.InvalidParameter;

        var bytes = allocator.alloc(u8, segment_length) catch return err.Error.System;
        errdefer allocator.free(bytes);
        std.mem.writeInt(u16, bytes[0..2], self.source_port, .big);
        std.mem.writeInt(u16, bytes[2..4], self.destination_port, .big);
        std.mem.writeInt(u32, bytes[4..8], self.sequence_number, .big);
        std.mem.writeInt(u32, bytes[8..12], self.acknowledgement_number, .big);

        var offset_byte: u8 = effective_offset << 4;
        if (self.reserved1) offset_byte |= 0x08;
        if (self.reserved2) offset_byte |= 0x04;
        if (self.reserved3) offset_byte |= 0x02;
        if (self.reserved4) offset_byte |= 0x01;
        bytes[12] = offset_byte;

        var flags: u8 = 0;
        if (self.cwr) flags |= 0x80;
        if (self.ece) flags |= 0x40;
        if (self.urg) flags |= 0x20;
        if (self.ack) flags |= 0x10;
        if (self.psh) flags |= 0x08;
        if (self.rst) flags |= 0x04;
        if (self.syn) flags |= 0x02;
        if (self.fin) flags |= 0x01;
        bytes[13] = flags;

        std.mem.writeInt(u16, bytes[14..16], self.window, .big);
        std.mem.writeInt(u16, bytes[16..18], 0, .big);
        std.mem.writeInt(u16, bytes[18..20], self.urgent_pointer, .big);
        if (self.options.len > 0) {
            @memcpy(bytes[20..header_length], self.options);
        }
        @memcpy(bytes[header_length..], payload);

        const checksum_value = self.checksum orelse switch (pseudo) {
            .ipv4 => |value| ipv4TcpChecksum(
                value.source,
                value.destination,
                value.protocol,
                bytes,
            ),
            .ipv6 => |value| ipv6TcpChecksum(
                value.source,
                value.destination,
                value.protocol,
                bytes,
            ),
        };
        std.mem.writeInt(u16, bytes[16..18], checksum_value, .big);
        return bytes;
    }

    /// 解码 20 字节起的 TCP 头。
    ///
    /// 截断或数据偏移非法时返回参数错误。
    pub fn decode(bytes: []const u8) err.Error!TcpHeader {
        if (bytes.len < wire_len) return err.Error.InvalidParameter;
        const data_offset = bytes[12] >> 4;
        if (data_offset < 5) return err.Error.InvalidParameter;
        const header_len: usize = @as(usize, data_offset) * 4;
        if (header_len > bytes.len) return err.Error.InvalidParameter;
        const offset_reserved = bytes[12];
        const flags = bytes[13];
        return .{
            .source_port = std.mem.readInt(u16, bytes[0..2], .big),
            .destination_port = std.mem.readInt(u16, bytes[2..4], .big),
            .sequence_number = std.mem.readInt(u32, bytes[4..8], .big),
            .acknowledgement_number = std.mem.readInt(u32, bytes[8..12], .big),
            .data_offset = data_offset,
            .reserved1 = offset_reserved & 0x08 != 0,
            .reserved2 = offset_reserved & 0x04 != 0,
            .reserved3 = offset_reserved & 0x02 != 0,
            .reserved4 = offset_reserved & 0x01 != 0,
            .cwr = flags & 0x80 != 0,
            .ece = flags & 0x40 != 0,
            .fin = flags & 0x01 != 0,
            .syn = flags & 0x02 != 0,
            .rst = flags & 0x04 != 0,
            .psh = flags & 0x08 != 0,
            .ack = flags & 0x10 != 0,
            .urg = flags & 0x20 != 0,
            .window = std.mem.readInt(u16, bytes[14..16], .big),
            .checksum = std.mem.readInt(u16, bytes[16..18], .big),
            .urgent_pointer = std.mem.readInt(u16, bytes[18..20], .big),
            .options = bytes[20..header_len],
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

fn ipv4TcpChecksum(
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: Ipv4Protocol,
    segment: []const u8,
) u16 {
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    hasher.update(&[_]u8{ 0, protocol.asU8() });
    var length_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &length_bytes, @intCast(segment.len), .big);
    hasher.update(&length_bytes);
    hasher.update(segment);
    return hasher.finish();
}

fn ipv6TcpChecksum(
    source: Ipv6Address,
    destination: Ipv6Address,
    protocol: u8,
    segment: []const u8,
) u16 {
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    var length_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &length_bytes, @intCast(segment.len), .big);
    hasher.update(&length_bytes);
    hasher.update(&[_]u8{ 0, 0, 0, protocol });
    hasher.update(segment);
    return hasher.finish();
}

test "tcp_netwib_vector" {
    // 官方 netwibtest_pkt_tcphdr.c 向量。
    const expected = [_]u8{
        0x00, 0x01, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44,
        0x00, 0x00, 0x00, 0x00, 0x5a, 0x55, 0x34, 0x34,
        0x00, 0x00, 0x12, 0x12,
    };
    const header = try TcpHeader.decode(&expected);
    try std.testing.expectEqual(@as(u16, 1), header.source_port);
    try std.testing.expectEqual(@as(u16, 2), header.destination_port);
    try std.testing.expectEqual(@as(u32, 0x11223344), header.sequence_number);
    try std.testing.expect(header.ece and header.ack and header.rst and header.fin);
    try std.testing.expect(!header.syn and !header.urg and !header.psh and !header.cwr);
    try std.testing.expectEqual(@as(u16, 0x3434), header.window);
    try std.testing.expectEqual(@as(u16, 0x1212), header.urgent_pointer);
    try std.testing.expectEqual(@as(?u8, 5), header.data_offset);
    try std.testing.expect(header.reserved1);
    try std.testing.expect(!header.reserved2);
    try std.testing.expect(header.reserved3);
    try std.testing.expect(!header.reserved4);
}

test "tcp_decode_ports_and_flags" {
    var bytes: [20]u8 = @splat(0);
    std.mem.writeInt(u16, bytes[0..2], 443, .big);
    std.mem.writeInt(u16, bytes[2..4], 12345, .big);
    bytes[12] = 5 << 4;
    bytes[13] = 0x12; // SYN+ACK
    std.mem.writeInt(u16, bytes[14..16], 65535, .big);
    const header = try TcpHeader.decode(&bytes);
    try std.testing.expectEqual(@as(u16, 443), header.source_port);
    try std.testing.expectEqual(@as(u16, 12345), header.destination_port);
    try std.testing.expect(header.syn and header.ack);
    try std.testing.expect(!header.fin and !header.rst and !header.psh and !header.urg);
    try std.testing.expect(!header.cwr and !header.ece);
    try std.testing.expectEqual(@as(?u8, 5), header.data_offset);
}

test "tcp_decode_rejects_truncated_and_bad_offset" {
    const short: [19]u8 = @splat(0);
    try std.testing.expectError(err.Error.InvalidParameter, TcpHeader.decode(&short));
    var bytes: [20]u8 = @splat(0);
    bytes[12] = 4 << 4; // 数据偏移 < 5
    try std.testing.expectError(err.Error.InvalidParameter, TcpHeader.decode(&bytes));
    bytes[12] = 15 << 4; // 头长超过缓冲
    try std.testing.expectError(err.Error.InvalidParameter, TcpHeader.decode(&bytes));
}

test "tcp_syn_flags" {
    const allocator = std.testing.allocator;
    const header = TcpHeader{
        .source_port = 1234,
        .destination_port = 80,
        .sequence_number = 0x11223344,
        .acknowledgement_number = 0,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 0,
        .checksum = null,
        .urgent_pointer = 0,
    };
    const bytes = try header.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .tcp,
        &.{},
    );
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(u8, 5 << 4), bytes[12]);
    try std.testing.expectEqual(@as(u8, 0x02), bytes[13]);
    const decoded = try TcpHeader.decode(bytes);
    try std.testing.expect(decoded.syn);
    try std.testing.expect(!decoded.ack);
}

test "tcp_encode_options_checksum_and_literal_fields" {
    const allocator = std.testing.allocator;
    const header = TcpHeader{
        .source_port = 1234,
        .destination_port = 80,
        .sequence_number = 0x11223344,
        .acknowledgement_number = 0x55667788,
        .data_offset = null,
        .reserved1 = true,
        .reserved2 = true,
        .reserved3 = true,
        .reserved4 = true,
        .cwr = true,
        .ece = true,
        .fin = true,
        .syn = true,
        .rst = true,
        .psh = true,
        .ack = true,
        .urg = true,
        .window = 0xffff,
        .checksum = null,
        .urgent_pointer = 0x1234,
        .options = &[_]u8{ 2, 4, 0x05, 0xb4 },
    };
    const bytes = try header.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .tcp,
        "hello",
    );
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 29), bytes.len);
    try std.testing.expectEqual(@as(u8, 0x6f), bytes[12]);
    try std.testing.expectEqual(@as(u8, 0xff), bytes[13]);
    try std.testing.expectEqualStrings("hello", bytes[24..]);
    const decoded = try TcpHeader.decode(bytes);
    try std.testing.expectEqual(@as(?u8, 6), decoded.data_offset);
    try std.testing.expectEqualSlices(u8, header.options, decoded.options);
    try std.testing.expect(decoded.cwr and decoded.ece and decoded.urg and decoded.ack);
    try std.testing.expect(decoded.psh and decoded.rst and decoded.syn and decoded.fin);

    const stored_checksum = decoded.checksum.?;
    std.mem.writeInt(u16, bytes[16..18], 0, .big);
    const expected_checksum = ipv4TcpChecksum(
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .tcp,
        bytes,
    );
    try std.testing.expectEqual(expected_checksum, stored_checksum);

    var literal = header;
    literal.data_offset = 4;
    literal.checksum = 0x1234;
    const literal_bytes = try literal.encodeWithIpv4Pseudo(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .tcp,
        "hi",
    );
    defer allocator.free(literal_bytes);
    try std.testing.expectEqual(@as(u8, 4), literal_bytes[12] >> 4);
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, literal_bytes[16..18], .big));
    try std.testing.expectEqualStrings("hi", literal_bytes[24..]);
}

test "tcp_encode_rejects_bad_options_and_offset" {
    const allocator = std.testing.allocator;
    var header = TcpHeader{
        .source_port = 1,
        .destination_port = 2,
        .sequence_number = 3,
        .acknowledgement_number = 4,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = false,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 0,
        .checksum = null,
        .urgent_pointer = 0,
    };
    const source = Ipv4Address.fromBytes(.{ 1, 1, 1, 1 });
    const destination = Ipv4Address.fromBytes(.{ 2, 2, 2, 2 });
    header.options = &[_]u8{ 1, 2, 3 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        header.encodeWithIpv4Pseudo(allocator, source, destination, .tcp, ""),
    );
    header.options = &[_]u8{};
    header.data_offset = 0x10;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        header.encodeWithIpv4Pseudo(allocator, source, destination, .tcp, ""),
    );
}

test "tcp_encode_ipv6_pseudo_checksum" {
    const allocator = std.testing.allocator;
    const source = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    const header = TcpHeader{
        .source_port = 12345,
        .destination_port = 443,
        .sequence_number = 0x11223344,
        .acknowledgement_number = 0x55667788,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &[_]u8{ 2, 4, 0x05, 0xb4 },
    };
    const bytes = try header.encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
        6,
        "hello",
    );
    defer allocator.free(bytes);

    const decoded = try TcpHeader.decode(bytes);
    try std.testing.expect(decoded.syn);
    try std.testing.expectEqual(@as(?u8, 6), decoded.data_offset);
    try std.testing.expectEqualSlices(u8, header.options, decoded.options);

    const zeroed = try allocator.dupe(u8, bytes);
    defer allocator.free(zeroed);
    zeroed[16] = 0;
    zeroed[17] = 0;
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    var length_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &length_bytes, @intCast(bytes.len), .big);
    hasher.update(&length_bytes);
    hasher.update(&[_]u8{ 0, 0, 0, 6 });
    hasher.update(zeroed);
    try std.testing.expectEqual(hasher.finish(), decoded.checksum.?);

    var literal = header;
    literal.data_offset = 4;
    literal.checksum = 0x1234;
    const literal_bytes = try literal.encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
        6,
        "hi",
    );
    defer allocator.free(literal_bytes);
    try std.testing.expectEqual(@as(u8, 4), literal_bytes[12] >> 4);
    try std.testing.expectEqual(
        @as(u16, 0x1234),
        std.mem.readInt(u16, literal_bytes[16..18], .big),
    );
}
