//! TCP 头编解码（RFC 793；首期切片：解码）。
//!
//! 对照 netwib `pkt/tcphdr.h` 与 `spec/netwib/pkt.md`。首期只交付解码
//! （工具 8 抽端口与 SYN/ACK 判断用）；编码、options 与校验和计算待续。

const std = @import("std");
const err = @import("../err.zig");

/// 线上最小头长。
pub const wire_len: usize = 20;

/// TCP 头字段（首期子集）。
pub const TcpHeader = struct {
    /// 源端口。
    source_port: u16,
    /// 目的端口。
    destination_port: u16,
    /// 序列号。
    sequence_number: u32,
    /// 确认号。
    acknowledgement_number: u32,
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
    /// 头校验和（线上值，不校验）。
    checksum: u16,
    /// 紧急指针。
    urgent_pointer: u16,
    /// 数据偏移（32 位字）；≥ 5。
    data_offset: u8,

    /// 解码 20 字节起的 TCP 头。
    ///
    /// 截断或数据偏移非法时返回参数错误。
    pub fn decode(bytes: []const u8) err.Error!TcpHeader {
        if (bytes.len < wire_len) return err.Error.InvalidParameter;
        const data_offset = bytes[12] >> 4;
        if (data_offset < 5) return err.Error.InvalidParameter;
        const header_len: usize = @as(usize, data_offset) * 4;
        if (header_len > bytes.len) return err.Error.InvalidParameter;
        const flags = bytes[13];
        return .{
            .source_port = std.mem.readInt(u16, bytes[0..2], .big),
            .destination_port = std.mem.readInt(u16, bytes[2..4], .big),
            .sequence_number = std.mem.readInt(u32, bytes[4..8], .big),
            .acknowledgement_number = std.mem.readInt(u32, bytes[8..12], .big),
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
            .data_offset = data_offset,
        };
    }
};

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
    try std.testing.expectEqual(@as(u8, 5), header.data_offset);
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
    try std.testing.expectEqual(@as(u8, 5), header.data_offset);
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
