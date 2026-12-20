//! ICMPv6 编解码（RFC 4443 / RFC 4861）。
//!
//! 对照 netwib `pkt/icmp6.h` 已支持的 11 种类型；消息体默认值对齐
//! `netwib_icmp6_initdefault`，checksum 按 IPv6 伪头与协议号 58 计算。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");

const Ipv6Address = ip.Ipv6Address;

/// ICMPv6 公共头最小长度。
pub const wire_header_len: usize = 4;

/// netwib 已实现的 ICMPv6 类型。
pub const Icmp6Type = enum(u8) {
    /// Destination unreachable。
    destination_unreachable = 1,
    /// Packet too big。
    packet_too_big = 2,
    /// Time exceeded。
    time_exceeded = 3,
    /// Parameter problem。
    parameter_problem = 4,
    /// Echo request。
    echo_request = 128,
    /// Echo reply。
    echo_reply = 129,
    /// Router solicitation。
    router_solicitation = 133,
    /// Router advertisement。
    router_advertisement = 134,
    /// Neighbor solicitation。
    neighbor_solicitation = 135,
    /// Neighbor advertisement。
    neighbor_advertisement = 136,
    /// Redirect。
    redirect = 137,

    /// 从线上字节解析已支持类型。
    pub fn fromU8(value: u8) ?Icmp6Type {
        return switch (value) {
            1 => .destination_unreachable,
            2 => .packet_too_big,
            3 => .time_exceeded,
            4 => .parameter_problem,
            128 => .echo_request,
            129 => .echo_reply,
            133 => .router_solicitation,
            134 => .router_advertisement,
            135 => .neighbor_solicitation,
            136 => .neighbor_advertisement,
            137 => .redirect,
            else => null,
        };
    }

    /// 从 CLI 的 uint32 值解析已支持类型。
    pub fn fromNumber(value: u32) ?Icmp6Type {
        if (value > std.math.maxInt(u8)) return null;
        return fromU8(@intCast(value));
    }
};

/// 携带出错 IP 包的消息体。
pub const BadIpMessage = struct {
    /// 保留字段。
    reserved: u32 = 0,
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
};

/// Packet too big 消息体。
pub const PacketTooBigMessage = struct {
    /// 路径 MTU。
    mtu: u32 = 0,
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
};

/// Parameter problem 消息体。
pub const ParameterProblemMessage = struct {
    /// 出错字节偏移。
    pointer: u32 = 0,
    /// 出错的 IP 包。
    bad_ip_packet: []const u8 = &.{},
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

/// Router solicitation 消息体。
pub const RouterSolicitationMessage = struct {
    /// 保留字段。
    reserved: u32 = 0,
    /// 邻居发现选项原始字节。
    options: []const u8 = &.{},
};

/// Router advertisement 消息体。
pub const RouterAdvertisementMessage = struct {
    /// 当前跳数限制。
    current_hop_limit: u8 = 0,
    /// Managed address 标志。
    managed_address: bool = false,
    /// Other stateful 标志。
    other_stateful: bool = false,
    /// Flags 低 6 位保留值。
    reserved: u8 = 0,
    /// Router lifetime。
    router_lifetime: u16 = 0,
    /// Reachable time。
    reachable_time: u32 = 0,
    /// Retransmission timer。
    retransmission_timer: u32 = 0,
    /// 邻居发现选项原始字节。
    options: []const u8 = &.{},
};

/// Neighbor solicitation 消息体。
pub const NeighborSolicitationMessage = struct {
    /// 保留字段。
    reserved: u32 = 0,
    /// 目标 IPv6 地址。
    target: Ipv6Address = Ipv6Address.zero(),
    /// 邻居发现选项原始字节。
    options: []const u8 = &.{},
};

/// Neighbor advertisement 消息体。
pub const NeighborAdvertisementMessage = struct {
    /// Router 标志。
    router: bool = false,
    /// Solicited 标志。
    solicited: bool = false,
    /// Override 标志。
    override: bool = false,
    /// Flags 低 29 位保留值。
    reserved: u32 = 0,
    /// 目标 IPv6 地址。
    target: Ipv6Address = Ipv6Address.zero(),
    /// 邻居发现选项原始字节。
    options: []const u8 = &.{},
};

/// Redirect 消息体。
pub const RedirectMessage = struct {
    /// 保留字段。
    reserved: u32 = 0,
    /// 目标 IPv6 地址。
    target: Ipv6Address = Ipv6Address.zero(),
    /// 目的 IPv6 地址。
    destination: Ipv6Address = Ipv6Address.zero(),
    /// 邻居发现选项原始字节。
    options: []const u8 = &.{},
};

/// ICMPv6 类型相关消息体。
pub const Icmp6Message = union(enum) {
    /// Destination unreachable。
    destination_unreachable: BadIpMessage,
    /// Packet too big。
    packet_too_big: PacketTooBigMessage,
    /// Time exceeded。
    time_exceeded: BadIpMessage,
    /// Parameter problem。
    parameter_problem: ParameterProblemMessage,
    /// Echo。
    echo: EchoMessage,
    /// Router solicitation。
    router_solicitation: RouterSolicitationMessage,
    /// Router advertisement。
    router_advertisement: RouterAdvertisementMessage,
    /// Neighbor solicitation。
    neighbor_solicitation: NeighborSolicitationMessage,
    /// Neighbor advertisement。
    neighbor_advertisement: NeighborAdvertisementMessage,
    /// Redirect。
    redirect: RedirectMessage,
};

/// 一条 ICMPv6 报文。
pub const Icmp6Packet = struct {
    /// 类型。
    kind: Icmp6Type,
    /// 代码。
    code: u8,
    /// 校验和；null 使用 IPv6 伪头自动计算，非 null 字面写入。
    checksum: ?u16,
    /// 类型相关消息体。
    message: Icmp6Message,

    /// 按 netwib `netwib_icmp6_initdefault` 构造默认消息。
    ///
    /// Echo 请求的 id/sequence 通过 `random.nextU16()` 按 `1..65535`
    /// 生成；其余默认字段为零/false。Destination unreachable 的默认
    /// code 为 netwib 指定的 host（3）。
    pub fn initDefault(kind: Icmp6Type, random: anytype) Icmp6Packet {
        const default_code: u8 = if (kind == .destination_unreachable) 3 else 0;
        return .{
            .kind = kind,
            .code = default_code,
            .checksum = null,
            .message = switch (kind) {
                .destination_unreachable => .{
                    .destination_unreachable = .{},
                },
                .packet_too_big => .{
                    .packet_too_big = .{},
                },
                .time_exceeded => .{
                    .time_exceeded = .{},
                },
                .parameter_problem => .{
                    .parameter_problem = .{},
                },
                .echo_request => .{ .echo = .{
                    .id = nextNonZeroU16(random),
                    .sequence_number = nextNonZeroU16(random),
                } },
                .echo_reply => .{ .echo = .{} },
                .router_solicitation => .{
                    .router_solicitation = .{},
                },
                .router_advertisement => .{
                    .router_advertisement = .{},
                },
                .neighbor_solicitation => .{
                    .neighbor_solicitation = .{},
                },
                .neighbor_advertisement => .{
                    .neighbor_advertisement = .{},
                },
                .redirect => .{
                    .redirect = .{},
                },
            },
        };
    }

    /// 使用 IPv6 伪头编码完整 ICMPv6 报文（分配返回）。
    ///
    /// `checksum` 非 null 时按字面写入，否则使用源/目的地址、协议号 58
    /// 与 ICMPv6 全长计算。总长超过 65535 时返回参数错误。
    pub fn encodeWithIpv6Pseudo(
        self: *const Icmp6Packet,
        allocator: std.mem.Allocator,
        source: Ipv6Address,
        destination: Ipv6Address,
    ) err.Error![]u8 {
        var bytes = try self.encodeRaw(allocator);
        errdefer allocator.free(bytes);
        if (self.checksum == null) {
            const checksum = ipv6Icmp6Checksum(source, destination, bytes);
            std.mem.writeInt(u16, bytes[2..4], checksum, .big);
        }
        return bytes;
    }

    /// 解码 ICMPv6 报文（消息体切片引用输入缓冲）。
    pub fn decode(bytes: []const u8) err.Error!Icmp6Packet {
        if (bytes.len < wire_header_len) return err.Error.InvalidParameter;
        const kind = Icmp6Type.fromU8(bytes[0]) orelse return err.Error.NotImplemented;
        const payload = bytes[wire_header_len..];
        const message: Icmp6Message = switch (kind) {
            .destination_unreachable => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .destination_unreachable = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .packet_too_big => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .packet_too_big = .{
                    .mtu = std.mem.readInt(u32, payload[0..4], .big),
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
                    .pointer = std.mem.readInt(u32, payload[0..4], .big),
                    .bad_ip_packet = payload[4..],
                } };
            },
            .echo_request, .echo_reply => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .echo = .{
                    .id = std.mem.readInt(u16, payload[0..2], .big),
                    .sequence_number = std.mem.readInt(u16, payload[2..4], .big),
                    .data = payload[4..],
                } };
            },
            .router_solicitation => blk: {
                if (payload.len < 4) return err.Error.InvalidParameter;
                break :blk .{ .router_solicitation = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .options = payload[4..],
                } };
            },
            .router_advertisement => blk: {
                if (payload.len < 12) return err.Error.InvalidParameter;
                const flags = payload[1];
                break :blk .{ .router_advertisement = .{
                    .current_hop_limit = payload[0],
                    .managed_address = flags & 0x80 != 0,
                    .other_stateful = flags & 0x40 != 0,
                    .reserved = flags & 0x3F,
                    .router_lifetime = std.mem.readInt(u16, payload[2..4], .big),
                    .reachable_time = std.mem.readInt(u32, payload[4..8], .big),
                    .retransmission_timer = std.mem.readInt(u32, payload[8..12], .big),
                    .options = payload[12..],
                } };
            },
            .neighbor_solicitation => blk: {
                if (payload.len < 20) return err.Error.InvalidParameter;
                break :blk .{ .neighbor_solicitation = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .target = Ipv6Address.fromBytes(payload[4..20].*),
                    .options = payload[20..],
                } };
            },
            .neighbor_advertisement => blk: {
                if (payload.len < 20) return err.Error.InvalidParameter;
                const flags = std.mem.readInt(u32, payload[0..4], .big);
                break :blk .{ .neighbor_advertisement = .{
                    .router = flags & 0x80000000 != 0,
                    .solicited = flags & 0x40000000 != 0,
                    .override = flags & 0x20000000 != 0,
                    .reserved = flags & 0x1FFFFFFF,
                    .target = Ipv6Address.fromBytes(payload[4..20].*),
                    .options = payload[20..],
                } };
            },
            .redirect => blk: {
                if (payload.len < 36) return err.Error.InvalidParameter;
                break :blk .{ .redirect = .{
                    .reserved = std.mem.readInt(u32, payload[0..4], .big),
                    .target = Ipv6Address.fromBytes(payload[4..20].*),
                    .destination = Ipv6Address.fromBytes(payload[20..36].*),
                    .options = payload[36..],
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

    fn encodeRaw(self: *const Icmp6Packet, allocator: std.mem.Allocator) err.Error![]u8 {
        const body_len = messageLength(self.message);
        const total_len = std.math.add(usize, wire_header_len, body_len) catch
            return err.Error.InvalidParameter;
        if (total_len > std.math.maxInt(u16)) return err.Error.InvalidParameter;

        var bytes = allocator.alloc(u8, total_len) catch return err.Error.System;
        errdefer allocator.free(bytes);
        bytes[0] = @backingInt(self.kind);
        bytes[1] = self.code;
        std.mem.writeInt(u16, bytes[2..4], self.checksum orelse 0, .big);
        var offset: usize = wire_header_len;

        switch (self.message) {
            .destination_unreachable => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .packet_too_big => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.mtu, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .time_exceeded => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .parameter_problem => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.pointer, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.bad_ip_packet);
            },
            .echo => |message| {
                std.mem.writeInt(u16, bytes[offset..][0..2], message.id, .big);
                std.mem.writeInt(
                    u16,
                    bytes[offset + 2 ..][0..2],
                    message.sequence_number,
                    .big,
                );
                offset += 4;
                @memcpy(bytes[offset..], message.data);
            },
            .router_solicitation => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                offset += 4;
                @memcpy(bytes[offset..], message.options);
            },
            .router_advertisement => |message| {
                bytes[offset] = message.current_hop_limit;
                var flags = message.reserved;
                if (message.managed_address) flags |= 0x80;
                if (message.other_stateful) flags |= 0x40;
                bytes[offset + 1] = flags;
                std.mem.writeInt(
                    u16,
                    bytes[offset + 2 ..][0..2],
                    message.router_lifetime,
                    .big,
                );
                std.mem.writeInt(
                    u32,
                    bytes[offset + 4 ..][0..4],
                    message.reachable_time,
                    .big,
                );
                std.mem.writeInt(
                    u32,
                    bytes[offset + 8 ..][0..4],
                    message.retransmission_timer,
                    .big,
                );
                offset += 12;
                @memcpy(bytes[offset..], message.options);
            },
            .neighbor_solicitation => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                @memcpy(bytes[offset + 4 ..][0..16], &message.target.octets);
                offset += 20;
                @memcpy(bytes[offset..], message.options);
            },
            .neighbor_advertisement => |message| {
                var flags = message.reserved;
                if (message.router) flags |= @as(u32, 1) << 31;
                if (message.solicited) flags |= @as(u32, 1) << 30;
                if (message.override) flags |= @as(u32, 1) << 29;
                std.mem.writeInt(u32, bytes[offset..][0..4], flags, .big);
                @memcpy(bytes[offset + 4 ..][0..16], &message.target.octets);
                offset += 20;
                @memcpy(bytes[offset..], message.options);
            },
            .redirect => |message| {
                std.mem.writeInt(u32, bytes[offset..][0..4], message.reserved, .big);
                @memcpy(bytes[offset + 4 ..][0..16], &message.target.octets);
                @memcpy(bytes[offset + 20 ..][0..16], &message.destination.octets);
                offset += 36;
                @memcpy(bytes[offset..], message.options);
            },
        }
        return bytes;
    }
};

fn messageLength(message: Icmp6Message) usize {
    return switch (message) {
        .destination_unreachable => |value| 4 + value.bad_ip_packet.len,
        .packet_too_big => |value| 4 + value.bad_ip_packet.len,
        .time_exceeded => |value| 4 + value.bad_ip_packet.len,
        .parameter_problem => |value| 4 + value.bad_ip_packet.len,
        .echo => |value| 4 + value.data.len,
        .router_solicitation => |value| 4 + value.options.len,
        .router_advertisement => |value| 12 + value.options.len,
        .neighbor_solicitation => |value| 20 + value.options.len,
        .neighbor_advertisement => |value| 20 + value.options.len,
        .redirect => |value| 36 + value.options.len,
    };
}

fn ipv6Icmp6Checksum(
    source: Ipv6Address,
    destination: Ipv6Address,
    segment: []const u8,
) u16 {
    var hasher = dat.InternetChecksum.init();
    hasher.update(&source.octets);
    hasher.update(&destination.octets);
    var length_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &length_bytes, @intCast(segment.len), .big);
    hasher.update(&length_bytes);
    hasher.update(&[_]u8{ 0, 0, 0, 58 });
    hasher.update(segment);
    return hasher.finish();
}

fn nextNonZeroU16(random: anytype) u16 {
    return 1 + (random.nextU16() % std.math.maxInt(u16));
}

const FixedRandom = struct {
    value: u16 = 0,

    fn nextU16(self: *FixedRandom) u16 {
        return self.value;
    }
};

test "icmp6_echo_defaults_and_checksum" {
    const allocator = std.testing.allocator;
    const source = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    var random = FixedRandom{ .value = 0x1234 };
    const packet = Icmp6Packet.initDefault(.echo_request, &random);
    const bytes = try packet.encodeWithIpv6Pseudo(allocator, source, destination);
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 8), bytes.len);
    try std.testing.expectEqual(@as(u8, 128), bytes[0]);
    try std.testing.expectEqual(@as(u8, 0), bytes[1]);
    try std.testing.expectEqual(@as(u16, 0x1235), std.mem.readInt(u16, bytes[4..6], .big));
    try std.testing.expectEqual(@as(u16, 0x1235), std.mem.readInt(u16, bytes[6..8], .big));

    const decoded = try Icmp6Packet.decode(bytes);
    try std.testing.expectEqual(Icmp6Type.echo_request, decoded.kind);
    try std.testing.expectEqual(@as(u8, 0), decoded.code);
    try std.testing.expectEqual(@as(u16, 0x1235), decoded.message.echo.id);
    const stored_checksum = decoded.checksum.?;
    bytes[2] = 0;
    bytes[3] = 0;
    try std.testing.expectEqual(
        ipv6Icmp6Checksum(source, destination, bytes),
        stored_checksum,
    );
}

test "icmp6_all_supported_defaults" {
    const allocator = std.testing.allocator;
    const source = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    const cases = [_]struct { kind: Icmp6Type, code: u8, size: usize }{
        .{ .kind = .destination_unreachable, .code = 3, .size = 8 },
        .{ .kind = .packet_too_big, .code = 0, .size = 8 },
        .{ .kind = .time_exceeded, .code = 0, .size = 8 },
        .{ .kind = .parameter_problem, .code = 0, .size = 8 },
        .{ .kind = .echo_request, .code = 0, .size = 8 },
        .{ .kind = .echo_reply, .code = 0, .size = 8 },
        .{ .kind = .router_solicitation, .code = 0, .size = 8 },
        .{ .kind = .router_advertisement, .code = 0, .size = 16 },
        .{ .kind = .neighbor_solicitation, .code = 0, .size = 24 },
        .{ .kind = .neighbor_advertisement, .code = 0, .size = 24 },
        .{ .kind = .redirect, .code = 0, .size = 40 },
    };
    for (cases) |case| {
        var random = FixedRandom{};
        const packet = Icmp6Packet.initDefault(case.kind, &random);
        const bytes = try packet.encodeWithIpv6Pseudo(allocator, source, destination);
        defer allocator.free(bytes);
        try std.testing.expectEqual(case.size, bytes.len);
        try std.testing.expectEqual(@as(u8, @backingInt(case.kind)), bytes[0]);
        try std.testing.expectEqual(case.code, bytes[1]);

        const decoded = try Icmp6Packet.decode(bytes);
        try std.testing.expectEqual(case.kind, decoded.kind);
        try std.testing.expectEqual(case.code, decoded.code);
        const stored_checksum = decoded.checksum.?;
        bytes[2] = 0;
        bytes[3] = 0;
        try std.testing.expectEqual(
            ipv6Icmp6Checksum(source, destination, bytes),
            stored_checksum,
        );
    }
}

test "icmp6_neighbor_solicit_decode" {
    const target = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55 });
    var bytes: [24]u8 = @splat(0);
    bytes[0] = 135;
    @memcpy(bytes[8..24], &target.octets);
    const decoded = try Icmp6Packet.decode(&bytes);
    try std.testing.expectEqual(Icmp6Type.neighbor_solicitation, decoded.kind);
    try std.testing.expectEqual(@as(u32, 0), decoded.message.neighbor_solicitation.reserved);
    try std.testing.expect(decoded.message.neighbor_solicitation.target.eql(target));
    try std.testing.expectEqual(@as(usize, 0), decoded.message.neighbor_solicitation.options.len);
}

test "icmp6_message_bodies_roundtrip" {
    const allocator = std.testing.allocator;
    const source = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    const target = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55 });
    const redirect_destination =
        Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x66 });
    const neighbor_options = [_]u8{ 1, 1, 2, 3, 4, 5, 6, 7 };
    const packets = [_]struct { packet: Icmp6Packet, size: usize }{
        .{
            .packet = .{
                .kind = .destination_unreachable,
                .code = 4,
                .checksum = null,
                .message = .{ .destination_unreachable = .{
                    .reserved = 0x11223344,
                    .bad_ip_packet = &.{ 1, 2, 3 },
                } },
            },
            .size = 11,
        },
        .{
            .packet = .{
                .kind = .packet_too_big,
                .code = 0,
                .checksum = 0x1234,
                .message = .{ .packet_too_big = .{
                    .mtu = 1280,
                    .bad_ip_packet = &.{ 4, 5 },
                } },
            },
            .size = 10,
        },
        .{
            .packet = .{
                .kind = .time_exceeded,
                .code = 1,
                .checksum = null,
                .message = .{ .time_exceeded = .{
                    .reserved = 0x55667788,
                    .bad_ip_packet = &.{ 6, 7 },
                } },
            },
            .size = 10,
        },
        .{
            .packet = .{
                .kind = .parameter_problem,
                .code = 2,
                .checksum = null,
                .message = .{ .parameter_problem = .{
                    .pointer = 40,
                    .bad_ip_packet = &.{ 8, 9 },
                } },
            },
            .size = 10,
        },
        .{
            .packet = .{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = 0x1234,
                    .sequence_number = 0xabcd,
                    .data = "abc",
                } },
            },
            .size = 11,
        },
        .{
            .packet = .{
                .kind = .router_solicitation,
                .code = 0,
                .checksum = null,
                .message = .{ .router_solicitation = .{
                    .reserved = 0x10203040,
                    .options = &neighbor_options,
                } },
            },
            .size = 16,
        },
        .{
            .packet = .{
                .kind = .router_advertisement,
                .code = 0,
                .checksum = null,
                .message = .{ .router_advertisement = .{
                    .current_hop_limit = 64,
                    .managed_address = true,
                    .other_stateful = true,
                    .reserved = 0x15,
                    .router_lifetime = 1800,
                    .reachable_time = 0x01020304,
                    .retransmission_timer = 0x05060708,
                    .options = &neighbor_options,
                } },
            },
            .size = 24,
        },
        .{
            .packet = .{
                .kind = .neighbor_solicitation,
                .code = 0,
                .checksum = null,
                .message = .{ .neighbor_solicitation = .{
                    .reserved = 0x11223344,
                    .target = target,
                    .options = &neighbor_options,
                } },
            },
            .size = 32,
        },
        .{
            .packet = .{
                .kind = .neighbor_advertisement,
                .code = 0,
                .checksum = null,
                .message = .{ .neighbor_advertisement = .{
                    .router = true,
                    .solicited = true,
                    .override = true,
                    .reserved = 0x00123456,
                    .target = target,
                    .options = &neighbor_options,
                } },
            },
            .size = 32,
        },
        .{
            .packet = .{
                .kind = .redirect,
                .code = 0,
                .checksum = null,
                .message = .{ .redirect = .{
                    .reserved = 0x87654321,
                    .target = target,
                    .destination = redirect_destination,
                    .options = &neighbor_options,
                } },
            },
            .size = 48,
        },
    };
    for (packets) |case| {
        const bytes = try case.packet.encodeWithIpv6Pseudo(allocator, source, destination);
        defer allocator.free(bytes);
        try std.testing.expectEqual(case.size, bytes.len);
        const decoded = try Icmp6Packet.decode(bytes);
        try std.testing.expectEqual(case.packet.kind, decoded.kind);
        try std.testing.expectEqual(case.packet.code, decoded.code);
        if (case.packet.checksum) |literal| {
            try std.testing.expectEqual(literal, decoded.checksum.?);
        }
        const reencoded = try decoded.encodeWithIpv6Pseudo(allocator, source, destination);
        defer allocator.free(reencoded);
        try std.testing.expectEqualSlices(u8, bytes, reencoded);
    }
}

test "icmp6_rejects_unsupported_and_truncated" {
    const unsupported = [_]u8{ 30, 0, 0, 0 };
    try std.testing.expectError(err.Error.NotImplemented, Icmp6Packet.decode(&unsupported));
    const truncated_echo = [_]u8{ 128, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Icmp6Packet.decode(&truncated_echo),
    );
    const truncated_router_advert = [_]u8{ 134, 0, 0, 0, 0, 0, 0, 0 } ++
        [_]u8{ 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Icmp6Packet.decode(&truncated_router_advert),
    );
}
