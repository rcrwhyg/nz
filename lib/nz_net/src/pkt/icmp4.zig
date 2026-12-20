//! ICMPv4 编解码（RFC 792；对照 netwib `pkt/icmp4.h` 的已实现子集）。
//!
//! 支持 echo、unreachable、source quench、redirect、time exceeded、
//! parameter problem、timestamp 与 information 消息；未实现类型显式拒绝。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");

const Ipv4Address = ip.Ipv4Address;

/// ICMPv4 头最小长度。
pub const wire_header_len: usize = 4;

/// netwib 已实现的 ICMPv4 类型。
pub const Icmp4Type = enum(u8) {
    /// Echo reply。
    echo_reply = 0,
    /// Destination unreachable。
    destination_unreachable = 3,
    /// Source quench。
    source_quench = 4,
    /// Redirect。
    redirect = 5,
    /// Echo request。
    echo_request = 8,
    /// Time exceeded。
    time_exceeded = 11,
    /// Parameter problem。
    parameter_problem = 12,
    /// Timestamp request。
    timestamp_request = 13,
    /// Timestamp reply。
    timestamp_reply = 14,
    /// Information request。
    information_request = 15,
    /// Information reply。
    information_reply = 16,

    /// 从线上字节解析已支持类型。
    pub fn fromU8(value: u8) ?Icmp4Type {
        return switch (value) {
            0 => .echo_reply,
            3 => .destination_unreachable,
            4 => .source_quench,
            5 => .redirect,
            8 => .echo_request,
            11 => .time_exceeded,
            12 => .parameter_problem,
            13 => .timestamp_request,
            14 => .timestamp_reply,
            15 => .information_request,
            16 => .information_reply,
            else => null,
        };
    }

    /// 从 CLI 的 uint32 值解析已支持类型。
    pub fn fromNumber(value: u32) ?Icmp4Type {
        if (value > std.math.maxInt(u8)) return null;
        return fromU8(@intCast(value));
    }
};

/// Echo 请求/应答体。
pub const EchoMessage = struct {
    /// 标识符。
    id: u16 = 0,
    /// 序列号。
    sequence_number: u16 = 0,
    /// 附加数据。
    data: []const u8 = &.{},
};

/// 携带错误 IP 包内嵌信息的消息体。
pub const BadIpMessage = struct {
    /// 保留字段（redirect 中为网关地址）。
    reserved: u32 = 0,
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
};

/// Redirect 消息体。
pub const RedirectMessage = struct {
    /// 网关 IPv4。
    gateway: Ipv4Address = Ipv4Address.unspecified(),
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
};

/// Parameter problem 消息体。
pub const ParameterProblemMessage = struct {
    /// 出错字节指针。
    pointer: u8 = 0,
    /// 24 位保留字段。
    reserved: u24 = 0,
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
};

/// Timestamp 请求/应答体。
pub const TimestampMessage = struct {
    /// 标识符。
    id: u16 = 0,
    /// 序列号。
    sequence_number: u16 = 0,
    /// 发起时间。
    originate_timestamp: u32 = 0,
    /// 接收时间。
    receive_timestamp: u32 = 0,
    /// 发送时间。
    transmit_timestamp: u32 = 0,
};

/// Information 请求/应答体。
pub const InformationMessage = struct {
    /// 标识符。
    id: u16 = 0,
    /// 序列号。
    sequence_number: u16 = 0,
    /// 附加数据。
    data: []const u8 = &.{},
};

/// ICMPv4 类型相关消息体。
pub const Icmp4Message = union(enum) {
    /// Echo。
    echo: EchoMessage,
    /// Destination unreachable。
    destination_unreachable: BadIpMessage,
    /// Source quench。
    source_quench: BadIpMessage,
    /// Redirect。
    redirect: RedirectMessage,
    /// Time exceeded。
    time_exceeded: BadIpMessage,
    /// Parameter problem。
    parameter_problem: ParameterProblemMessage,
    /// Timestamp。
    timestamp: TimestampMessage,
    /// Information。
    information: InformationMessage,
};

/// 一条 ICMPv4 报文。
pub const Icmp4Packet = struct {
    /// 类型。
    kind: Icmp4Type,
    /// 代码。
    code: u8,
    /// 校验和；null 自动计算，非 null 字面写入。
    checksum: ?u16,
    /// 类型相关消息体。
    message: Icmp4Message,

    /// 按 netwib `netwib_icmp4_initdefault` 构造默认消息。
    ///
    /// 请求类消息的 id/sequence 通过 `random.nextU16()` 按 `1..65535`
    /// 范围生成；应答类为 0。
    pub fn initDefault(kind: Icmp4Type, random: anytype) Icmp4Packet {
        var packet = Icmp4Packet{
            .kind = kind,
            .code = 0,
            .checksum = null,
            .message = undefined,
        };
        switch (kind) {
            .echo_reply => packet.message = .{ .echo = .{} },
            .echo_request => {
                const id = nextNonZeroU16(random);
                const sequence = nextNonZeroU16(random);
                packet.message = .{ .echo = .{
                    .id = id,
                    .sequence_number = sequence,
                } };
            },
            .destination_unreachable => {
                packet.code = 1;
                packet.message = .{ .destination_unreachable = .{} };
            },
            .source_quench => packet.message = .{ .source_quench = .{} },
            .redirect => {
                packet.code = 1;
                packet.message = .{ .redirect = .{} };
            },
            .time_exceeded => packet.message = .{ .time_exceeded = .{} },
            .parameter_problem => packet.message = .{ .parameter_problem = .{} },
            .timestamp_request => {
                const id = nextNonZeroU16(random);
                const sequence = nextNonZeroU16(random);
                packet.message = .{ .timestamp = .{
                    .id = id,
                    .sequence_number = sequence,
                } };
            },
            .timestamp_reply => packet.message = .{ .timestamp = .{} },
            .information_request => {
                const id = nextNonZeroU16(random);
                const sequence = nextNonZeroU16(random);
                packet.message = .{ .information = .{
                    .id = id,
                    .sequence_number = sequence,
                } };
            },
            .information_reply => packet.message = .{ .information = .{} },
        }
        return packet;
    }

    /// 编码完整 ICMPv4 报文（分配返回）。
    ///
    /// 长度超过 65535 时返回参数错误；`checksum` 为 null 时自动计算。
    pub fn encode(self: *const Icmp4Packet, allocator: std.mem.Allocator) err.Error![]u8 {
        const body_len: usize = switch (self.message) {
            .echo => |message| 4 + message.data.len,
            .destination_unreachable => |message| 4 + message.bad_ip_packet.len,
            .source_quench => |message| 4 + message.bad_ip_packet.len,
            .redirect => |message| 4 + message.bad_ip_packet.len,
            .time_exceeded => |message| 4 + message.bad_ip_packet.len,
            .parameter_problem => |message| 4 + message.bad_ip_packet.len,
            .timestamp => 16,
            .information => |message| 4 + message.data.len,
        };
        const total_len = std.math.add(usize, wire_header_len, body_len) catch
            return err.Error.InvalidParameter;
        if (total_len > std.math.maxInt(u16)) return err.Error.InvalidParameter;

        var bytes = allocator.alloc(u8, total_len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        bytes[0] = @backingInt(self.kind);
        bytes[1] = self.code;
        std.mem.writeInt(u16, bytes[2..4], 0, .big);
        var offset: usize = wire_header_len;

        switch (self.message) {
            .echo => |message| {
                std.mem.writeInt(u16, bytes[offset..][0..2], message.id, .big);
                std.mem.writeInt(u16, bytes[offset + 2 ..][0..2], message.sequence_number, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.data);
            },
            .destination_unreachable => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .source_quench => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .redirect => |message| {
                @memcpy(bytes[offset..][0..4], &message.gateway.octets);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .time_exceeded => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .parameter_problem => |message| {
                bytes[offset] = message.pointer;
                bytes[offset + 1] = @truncate(message.reserved >> 16);
                bytes[offset + 2] = @truncate(message.reserved >> 8);
                bytes[offset + 3] = @truncate(message.reserved);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .timestamp => |message| {
                std.mem.writeInt(u16, bytes[offset..][0..2], message.id, .big);
                std.mem.writeInt(u16, bytes[offset + 2 ..][0..2], message.sequence_number, .big);
                std.mem.writeInt(u32, bytes[offset + 4 ..][0..4], message.originate_timestamp, .big);
                std.mem.writeInt(u32, bytes[offset + 8 ..][0..4], message.receive_timestamp, .big);
                std.mem.writeInt(u32, bytes[offset + 12 ..][0..4], message.transmit_timestamp, .big);
            },
            .information => |message| {
                std.mem.writeInt(u16, bytes[offset..][0..2], message.id, .big);
                std.mem.writeInt(u16, bytes[offset + 2 ..][0..2], message.sequence_number, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.data);
            },
        }

        const checksum = self.checksum orelse dat.checksumBytes(bytes);
        std.mem.writeInt(u16, bytes[2..4], checksum, .big);
        return bytes;
    }

    /// 解码 ICMPv4 报文（返回切片引用输入缓冲）。
    pub fn decode(bytes: []const u8) err.Error!Icmp4Packet {
        if (bytes.len < wire_header_len) return err.Error.InvalidParameter;
        const kind = Icmp4Type.fromU8(bytes[0]) orelse return err.Error.NotImplemented;
        const payload = bytes[wire_header_len..];
        const message: Icmp4Message = switch (kind) {
            .echo_reply, .echo_request => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .echo = .{
                    .id = std.mem.readInt(u16, payload[0..2], .big),
                    .sequence_number = std.mem.readInt(u16, payload[2..4], .big),
                    .data = payload[4..],
                } };
            },
            .destination_unreachable => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .destination_unreachable = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .source_quench => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .source_quench = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .redirect => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .redirect = .{
                    .gateway = Ipv4Address.fromBytes(payload[0..4].*),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .time_exceeded => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .time_exceeded = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .parameter_problem => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .parameter_problem = .{
                    .pointer = payload[0],
                    .reserved = (@as(u24, payload[1]) << 16) |
                        (@as(u24, payload[2]) << 8) |
                        @as(u24, payload[3]),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .timestamp_request, .timestamp_reply => blk: {
                if (payload.len != 16) return err.Error.InvalidParameter;
                break :blk .{ .timestamp = .{
                    .id = std.mem.readInt(u16, payload[0..2], .big),
                    .sequence_number = std.mem.readInt(u16, payload[2..4], .big),
                    .originate_timestamp = std.mem.readInt(u32, payload[4..8], .big),
                    .receive_timestamp = std.mem.readInt(u32, payload[8..12], .big),
                    .transmit_timestamp = std.mem.readInt(u32, payload[12..16], .big),
                } };
            },
            .information_request, .information_reply => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .information = .{
                    .id = std.mem.readInt(u16, payload[0..2], .big),
                    .sequence_number = std.mem.readInt(u16, payload[2..4], .big),
                    .data = payload[4..],
                } };
            },
        };
        return .{
            .kind = kind,
            .code = bytes[1],
            .checksum = std.mem.readInt(u16, bytes[2..4], .big),
            .message = message,
        };
    }
};

fn nextNonZeroU16(random: anytype) u16 {
    return 1 + (random.nextU16() % std.math.maxInt(u16));
}

const FixedRandom = struct {
    value: u16 = 0,

    fn nextU16(self: *FixedRandom) u16 {
        return self.value;
    }
};

test "icmp4_echo_defaults_and_checksum" {
    const allocator = std.testing.allocator;
    var random = FixedRandom{ .value = 0x1234 };
    const packet = Icmp4Packet.initDefault(.echo_request, &random);
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 8), bytes.len);
    try std.testing.expectEqual(@as(u8, 8), bytes[0]);
    try std.testing.expectEqual(@as(u16, 0x1235), std.mem.readInt(u16, bytes[4..6], .big));
    try std.testing.expectEqual(@as(u16, 0x1235), std.mem.readInt(u16, bytes[6..8], .big));
    try std.testing.expectEqual(@as(u16, 0), dat.checksumBytes(bytes));

    const decoded = try Icmp4Packet.decode(bytes);
    try std.testing.expectEqual(Icmp4Type.echo_request, decoded.kind);
    try std.testing.expectEqual(@as(u8, 0), decoded.code);
    try std.testing.expectEqual(@as(u16, 0x1235), decoded.message.echo.id);
}

test "icmp4_timestamp_and_literal_checksum" {
    const allocator = std.testing.allocator;
    var random = FixedRandom{};
    var packet = Icmp4Packet.initDefault(.timestamp_reply, &random);
    packet.checksum = 0x1234;
    const bytes = try packet.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 20), bytes.len);
    try std.testing.expectEqual(@as(u8, 14), bytes[0]);
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, bytes[2..4], .big));
    const decoded = try Icmp4Packet.decode(bytes);
    try std.testing.expectEqual(Icmp4Type.timestamp_reply, decoded.kind);
    try std.testing.expectEqual(@as(u16, 0), decoded.message.timestamp.id);
}

test "icmp4_rejects_unsupported_type_and_truncated" {
    const unsupported = [_]u8{ 30, 0, 0, 0 };
    try std.testing.expectError(err.Error.NotImplemented, Icmp4Packet.decode(&unsupported));
    const truncated = [_]u8{ 8, 0, 0, 0 };
    try std.testing.expectError(err.Error.InvalidParameter, Icmp4Packet.decode(&truncated));
}
