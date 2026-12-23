//! 分层报文的公共链路层与传输层封装。
//!
//! 对照 netwib `pkt/layer.c`：链路层按 DLT 解码，组包时由上层协议推断
//! EtherType；IPv4/IPv6/TCP/UDP/ICMP 的逐层编解码复用各自 codec。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");
const ip = @import("../net/ip.zig");
const packet_ethernet = @import("ethernet.zig");
const packet_ipv4 = @import("ipv4.zig");
const packet_ipv6 = @import("ipv6.zig");
const packet_tcp = @import("tcp.zig");
const packet_udp = @import("udp.zig");
const packet_icmp4 = @import("icmp4.zig");
const packet_icmp6 = @import("icmp6.zig");
const conv = @import("conv.zig");

pub const Dlt = conv.Dlt;
pub const EthernetAddress = ethernet.EthernetAddress;
pub const EthernetFrame = packet_ethernet.EthernetFrame;
pub const EthernetType = packet_ethernet.EthernetType;
pub const Ipv4Packet = packet_ipv4.Ipv4Packet;
pub const Ipv4Protocol = packet_ipv4.Ipv4Protocol;
pub const Ipv6Packet = packet_ipv6.Ipv6Packet;
pub const TcpHeader = packet_tcp.TcpHeader;
pub const Icmp4Packet = packet_icmp4.Icmp4Packet;
pub const Icmp6Packet = packet_icmp6.Icmp6Packet;

const af_inet: u32 = 2;
const af_inet6: u32 = if (builtin.target.os.tag == .macos) 30 else 10;
const ppp_proto_ipv4: u16 = 0x0021;
const ppp_proto_ipv6: u16 = 0x0057;
const ppp_proto_ipx: u16 = 0x002b;
const linux_sll_header_len: usize = 16;

/// Linux cooked capture（SLL）头。
pub const LinuxSllHeader = struct {
    /// 包类型。
    packet_type: u16 = 0,
    /// 硬件类型。
    hardware_type: u16 = 1,
    /// 地址长度。
    address_length: u16 = 6,
    /// 链路层地址（只使用前 `address_length` 字节）。
    address: [8]u8 = @splat(0),
    /// 上层协议。
    protocol: ?EthernetType = null,
};

/// 已支持的链路层头。
pub const LinkHeader = union(enum) {
    /// Ethernet II。
    ethernet: EthernetFrame,
    /// 无链路头（raw/raw4/raw6）。
    raw,
    /// BSD loopback（本机字节序）。
    null_layer: struct {
        /// 地址族/协议字；null 表示按上层协议自动填写。
        family: ?u32 = null,
    },
    /// BSD loopback（网络字节序）。
    loop: struct {
        /// 地址族/协议字；null 表示按上层协议自动填写。
        family: ?u32 = null,
    },
    /// PPP 4 字节头（address/control/protocol）。
    ppp: struct {
        /// PPP 协议号；null 表示按上层协议自动填写。
        protocol: ?u16 = null,
    },
    /// Linux SLL。
    linux_sll: LinuxSllHeader,

    /// 为指定 DLT 构造空白链路头。
    pub fn defaultFor(dlt: Dlt) LinkHeader {
        return switch (dlt) {
            .ether => .{ .ethernet = .{
                .destination = EthernetAddress.fromBytes(@splat(0)),
                .source = EthernetAddress.fromBytes(@splat(0)),
                .ether_type = null,
            } },
            .raw, .raw4, .raw6 => .raw,
            .null => .{ .null_layer = .{} },
            .loop => .{ .loop = .{} },
            .ppp => .{ .ppp = .{} },
            .linux_sll => .{ .linux_sll = .{} },
        };
    }

    /// 编码链路头与载荷。
    ///
    /// `protocol` 非 null 时覆盖链路头中的协议字段，用于 packet 自动填入；
    /// 为 null 时使用链路头自身字段（适用于不透明 link data）。
    pub fn encode(
        self: LinkHeader,
        allocator: std.mem.Allocator,
        dlt: Dlt,
        protocol: ?EthernetType,
        payload: []const u8,
    ) err.Error![]u8 {
        return switch (dlt) {
            .ether => encodeEthernet(allocator, self, protocol, payload),
            .raw => blk: {
                try requireTag(self, .raw);
                break :blk dupeOrOom(allocator, payload);
            },
            .raw4 => blk: {
                try requireTag(self, .raw);
                try requireVersion(payload, 4);
                if (protocol) |value| try requireProtocol(value, .ipv4);
                break :blk dupeOrOom(allocator, payload);
            },
            .raw6 => blk: {
                try requireTag(self, .raw);
                try requireVersion(payload, 6);
                if (protocol) |value| try requireProtocol(value, .ipv6);
                break :blk dupeOrOom(allocator, payload);
            },
            .null => encodeFamilyHeader(
                allocator,
                self,
                .null_layer,
                protocol,
                payload,
            ),
            .loop => encodeFamilyHeader(
                allocator,
                self,
                .loop,
                protocol,
                payload,
            ),
            .ppp => encodePpp(allocator, self, protocol, payload),
            .linux_sll => encodeLinuxSll(allocator, self, protocol, payload),
        };
    }
};

/// 链路层解码产物。
pub const DecodedLink = struct {
    /// 原 DLT。
    dlt: Dlt,
    /// 解码得到的链路头。
    header: LinkHeader,
    /// 上层协议。
    protocol: EthernetType,
    /// 链路载荷（引用输入缓冲）。
    payload: []const u8,
};

/// 按 DLT 解码链路头。
pub fn decodeLink(dlt: Dlt, bytes: []const u8) err.Error!DecodedLink {
    return switch (dlt) {
        .ether => blk: {
            const decoded = try EthernetFrame.decode(bytes);
            break :blk .{
                .dlt = dlt,
                .header = .{ .ethernet = decoded.frame },
                .protocol = decoded.frame.resolvedEtherType(),
                .payload = decoded.payload,
            };
        },
        .raw => blk: {
            if (bytes.len == 0) return err.Error.InvalidParameter;
            const protocol: EthernetType = switch (bytes[0] >> 4) {
                4 => blk2: {
                    _ = try packet_ipv4.Ipv4Packet.decode(bytes);
                    break :blk2 .ipv4;
                },
                6 => blk2: {
                    _ = try packet_ipv6.Ipv6Packet.decode(bytes);
                    break :blk2 .ipv6;
                },
                else => .{ .other = 0 },
            };
            break :blk .{
                .dlt = dlt,
                .header = .raw,
                .protocol = protocol,
                .payload = bytes,
            };
        },
        .raw4 => blk: {
            try requireVersion(bytes, 4);
            break :blk .{
                .dlt = dlt,
                .header = .raw,
                .protocol = .ipv4,
                .payload = bytes,
            };
        },
        .raw6 => blk: {
            try requireVersion(bytes, 6);
            break :blk .{
                .dlt = dlt,
                .header = .raw,
                .protocol = .ipv6,
                .payload = bytes,
            };
        },
        .null => decodeFamilyHeader(dlt, bytes, true),
        .loop => decodeFamilyHeader(dlt, bytes, false),
        .ppp => blk: {
            if (bytes.len < 4) return err.Error.InvalidParameter;
            const protocol_value = std.mem.readInt(u16, bytes[2..4], .big);
            const protocol: EthernetType = switch (protocol_value) {
                ppp_proto_ipv4 => .ipv4,
                ppp_proto_ipv6 => .ipv6,
                ppp_proto_ipx => .{ .other = 0x8137 },
                else => .{ .other = protocol_value },
            };
            break :blk .{
                .dlt = dlt,
                .header = .{ .ppp = .{ .protocol = protocol_value } },
                .protocol = protocol,
                .payload = bytes[4..],
            };
        },
        .linux_sll => blk: {
            if (bytes.len < linux_sll_header_len) {
                return err.Error.InvalidParameter;
            }
            const protocol = EthernetType.fromU16(
                std.mem.readInt(u16, bytes[14..16], .big),
            );
            break :blk .{
                .dlt = dlt,
                .header = .{ .linux_sll = .{
                    .packet_type = std.mem.readInt(u16, bytes[0..2], .big),
                    .hardware_type = std.mem.readInt(u16, bytes[2..4], .big),
                    .address_length = std.mem.readInt(u16, bytes[4..6], .big),
                    .address = bytes[6..14].*,
                    .protocol = protocol,
                } },
                .protocol = protocol,
                .payload = bytes[linux_sll_header_len..],
            };
        },
    };
}

fn encodeEthernet(
    allocator: std.mem.Allocator,
    header: LinkHeader,
    protocol: ?EthernetType,
    payload: []const u8,
) err.Error![]u8 {
    var frame = switch (header) {
        .ethernet => |value| value,
        else => return err.Error.InvalidParameter,
    };
    if (protocol) |value| frame.ether_type = value;
    return frame.encodeWithPayload(allocator, payload);
}

fn encodeFamilyHeader(
    allocator: std.mem.Allocator,
    header: LinkHeader,
    comptime tag: std.meta.Tag(LinkHeader),
    protocol: ?EthernetType,
    payload: []const u8,
) err.Error![]u8 {
    const explicit_family = switch (header) {
        .null_layer => |value| if (tag == .null_layer)
            value.family
        else
            return err.Error.InvalidParameter,
        .loop => |value| if (tag == .loop)
            value.family
        else
            return err.Error.InvalidParameter,
        else => return err.Error.InvalidParameter,
    };
    const family = explicit_family orelse
        familyForProtocol(protocol orelse return err.Error.InvalidParameter);
    const result = allocator.alloc(u8, 4 + payload.len) catch
        return err.Error.OutOfMemory;
    std.mem.writeInt(
        u32,
        result[0..4],
        family,
        if (tag == .null_layer) .native else .big,
    );
    @memcpy(result[4..], payload);
    return result;
}

fn decodeFamilyHeader(
    dlt: Dlt,
    bytes: []const u8,
    native_order: bool,
) err.Error!DecodedLink {
    if (bytes.len < 4) return err.Error.InvalidParameter;
    const native_word = std.mem.readInt(u32, bytes[0..4], .native);
    const big_word = std.mem.readInt(u32, bytes[0..4], .big);
    const word = if (native_order) blk: {
        if (protocolForFamily(native_word)) |protocol| {
            _ = protocol;
            break :blk native_word;
        }
        break :blk big_word;
    } else big_word;
    const protocol = protocolForFamily(word) orelse
        return err.Error.InvalidParameter;
    return .{
        .dlt = dlt,
        .header = if (native_order)
            .{ .null_layer = .{ .family = word } }
        else
            .{ .loop = .{ .family = word } },
        .protocol = protocol,
        .payload = bytes[4..],
    };
}

fn encodePpp(
    allocator: std.mem.Allocator,
    header: LinkHeader,
    protocol: ?EthernetType,
    payload: []const u8,
) err.Error![]u8 {
    const explicit_protocol = switch (header) {
        .ppp => |value| value.protocol,
        else => return err.Error.InvalidParameter,
    };
    const ppp_protocol = explicit_protocol orelse switch (protocol orelse
        return err.Error.InvalidParameter) {
        .ipv4 => ppp_proto_ipv4,
        .ipv6 => ppp_proto_ipv6,
        .other => |value| if (value == 0x8137)
            ppp_proto_ipx
        else
            return err.Error.InvalidParameter,
        else => return err.Error.InvalidParameter,
    };
    const result = allocator.alloc(u8, 4 + payload.len) catch
        return err.Error.OutOfMemory;
    result[0] = 0;
    result[1] = 0;
    std.mem.writeInt(u16, result[2..4], ppp_protocol, .big);
    @memcpy(result[4..], payload);
    return result;
}

fn encodeLinuxSll(
    allocator: std.mem.Allocator,
    header: LinkHeader,
    protocol: ?EthernetType,
    payload: []const u8,
) err.Error![]u8 {
    const sll = switch (header) {
        .linux_sll => |value| value,
        else => return err.Error.InvalidParameter,
    };
    const resolved_protocol = protocol orelse sll.protocol orelse
        return err.Error.InvalidParameter;
    const result = allocator.alloc(u8, linux_sll_header_len + payload.len) catch
        return err.Error.OutOfMemory;
    std.mem.writeInt(u16, result[0..2], sll.packet_type, .big);
    std.mem.writeInt(u16, result[2..4], sll.hardware_type, .big);
    std.mem.writeInt(u16, result[4..6], sll.address_length, .big);
    @memcpy(result[6..14], &sll.address);
    std.mem.writeInt(u16, result[14..16], resolved_protocol.asU16(), .big);
    @memcpy(result[linux_sll_header_len..], payload);
    return result;
}

fn requireTag(header: LinkHeader, comptime tag: std.meta.Tag(LinkHeader)) err.Error!void {
    if (std.meta.activeTag(header) != tag) return err.Error.InvalidParameter;
}

fn requireVersion(bytes: []const u8, version: u8) err.Error!void {
    if (bytes.len == 0 or (bytes[0] >> 4) != version) {
        return err.Error.InvalidParameter;
    }
}

fn requireProtocol(actual: EthernetType, expected: EthernetType) err.Error!void {
    if (!actual.eql(expected)) return err.Error.InvalidParameter;
}

fn dupeOrOom(allocator: std.mem.Allocator, bytes: []const u8) err.Error![]u8 {
    return allocator.dupe(u8, bytes) catch err.Error.OutOfMemory;
}

fn familyForProtocol(protocol: EthernetType) u32 {
    return switch (protocol.asU16()) {
        0x0800 => af_inet,
        0x86DD => af_inet6,
        else => |value| value,
    };
}

fn protocolForFamily(family: u32) ?EthernetType {
    return switch (family) {
        0x0800, af_inet => .ipv4,
        0x86DD, 10, 23, 28, 30 => .ipv6,
        0x0806 => .arp,
        else => if (family <= std.math.maxInt(u16))
            .{ .other = @intCast(family) }
        else
            null,
    };
}

/// IPv4/IPv6 伪头。
pub const PseudoHeader = union(enum) {
    ipv4: struct {
        source: ip.Ipv4Address,
        destination: ip.Ipv4Address,
        protocol: Ipv4Protocol,
    },
    ipv6: struct {
        source: ip.Ipv6Address,
        destination: ip.Ipv6Address,
        protocol: u8,
    },
};

/// UDP 头（载荷由 packet 单独保存）。
pub const UdpHeader = struct {
    source_port: u16,
    destination_port: u16,
    length: ?u16 = null,
    checksum: ?u16 = null,
};

/// 已支持的上层传输头。
pub const TransportHeader = union(enum) {
    udp: UdpHeader,
    tcp: TcpHeader,
    icmp4: Icmp4Packet,
    icmp6: Icmp6Packet,

    /// 传输头对应的 IP 协议号。
    pub fn protocolNumber(self: TransportHeader) u8 {
        return switch (self) {
            .udp => 17,
            .tcp => 6,
            .icmp4 => 1,
            .icmp6 => 58,
        };
    }
};

/// 编码传输层；ICMP 消息体自带载荷，因此 payload 必须为空。
pub fn encodeTransport(
    allocator: std.mem.Allocator,
    header: TransportHeader,
    pseudo: PseudoHeader,
    payload: []const u8,
) err.Error![]u8 {
    return switch (header) {
        .udp => |udp| encodeUdp(allocator, udp, pseudo, payload),
        .tcp => |tcp| encodeTcp(allocator, tcp, pseudo, payload),
        .icmp4 => |icmp| switch (pseudo) {
            .ipv4 => if (payload.len == 0)
                icmp.encode(allocator)
            else
                err.Error.InvalidParameter,
            .ipv6 => err.Error.InvalidParameter,
        },
        .icmp6 => |icmp| switch (pseudo) {
            .ipv6 => |value| if (payload.len == 0)
                icmp.encodeWithIpv6Pseudo(
                    allocator,
                    value.source,
                    value.destination,
                )
            else
                err.Error.InvalidParameter,
            .ipv4 => err.Error.InvalidParameter,
        },
    };
}

fn encodeUdp(
    allocator: std.mem.Allocator,
    header: UdpHeader,
    pseudo: PseudoHeader,
    payload: []const u8,
) err.Error![]u8 {
    const datagram = packet_udp.UdpDatagram{
        .source_port = header.source_port,
        .destination_port = header.destination_port,
        .length = header.length,
        .checksum = header.checksum,
        .payload = payload,
    };
    return switch (pseudo) {
        .ipv4 => |value| datagram.encodeWithIpv4Pseudo(
            allocator,
            value.source,
            value.destination,
            value.protocol,
        ),
        .ipv6 => |value| datagram.encodeWithIpv6Pseudo(
            allocator,
            value.source,
            value.destination,
            value.protocol,
        ),
    };
}

fn encodeTcp(
    allocator: std.mem.Allocator,
    header: TcpHeader,
    pseudo: PseudoHeader,
    payload: []const u8,
) err.Error![]u8 {
    return switch (pseudo) {
        .ipv4 => |value| header.encodeWithIpv4Pseudo(
            allocator,
            value.source,
            value.destination,
            value.protocol,
            payload,
        ),
        .ipv6 => |value| header.encodeWithIpv6Pseudo(
            allocator,
            value.source,
            value.destination,
            value.protocol,
            payload,
        ),
    };
}

/// 传输层解码产物。
pub const DecodedTransport = struct {
    /// 解码得到的传输头。
    header: TransportHeader,
    /// 传输层载荷（引用输入缓冲）。
    payload: []const u8,
};

/// 解码已知传输协议；未知或与 IP 版本不匹配的协议返回 null。
pub fn decodeTransport(
    ipv6: bool,
    protocol: u8,
    bytes: []const u8,
) err.Error!?DecodedTransport {
    return switch (protocol) {
        17 => blk: {
            if (bytes.len < 8) return err.Error.InvalidParameter;
            const declared_length = std.mem.readInt(u16, bytes[4..6], .big);
            if (declared_length < 8 or declared_length > bytes.len) {
                return err.Error.InvalidParameter;
            }
            const header = UdpHeader{
                .source_port = std.mem.readInt(u16, bytes[0..2], .big),
                .destination_port = std.mem.readInt(u16, bytes[2..4], .big),
                .length = declared_length,
                .checksum = std.mem.readInt(u16, bytes[6..8], .big),
            };
            break :blk .{ .header = .{ .udp = header }, .payload = bytes[8..declared_length] };
        },
        6 => blk: {
            const tcp = try TcpHeader.decode(bytes);
            const header_len: usize = @as(usize, tcp.data_offset.?) * 4;
            break :blk .{ .header = .{ .tcp = tcp }, .payload = bytes[header_len..] };
        },
        1 => if (ipv6) null else blk: {
            const icmp = try Icmp4Packet.decode(bytes);
            break :blk .{ .header = .{ .icmp4 = icmp }, .payload = &.{} };
        },
        58 => if (!ipv6) null else blk: {
            const icmp = try Icmp6Packet.decode(bytes);
            break :blk .{ .header = .{ .icmp6 = icmp }, .payload = &.{} };
        },
        else => null,
    };
}

test "layer_link_dlts_roundtrip" {
    const allocator = std.testing.allocator;
    const payload = [_]u8{
        0x45, 0,  0, 20, 0,   1, 0, 0,
        64,   17, 0, 0,  192, 0, 2, 1,
        192,  0,  2, 2,
    };
    const cases = [_]struct {
        dlt: Dlt,
        protocol: EthernetType,
    }{
        .{ .dlt = .ether, .protocol = .ipv4 },
        .{ .dlt = .raw, .protocol = .ipv4 },
        .{ .dlt = .raw4, .protocol = .ipv4 },
        .{ .dlt = .null, .protocol = .ipv4 },
        .{ .dlt = .loop, .protocol = .ipv4 },
        .{ .dlt = .ppp, .protocol = .ipv4 },
        .{ .dlt = .linux_sll, .protocol = .ipv4 },
    };
    for (cases) |case| {
        const encoded = try LinkHeader.defaultFor(case.dlt).encode(
            allocator,
            case.dlt,
            case.protocol,
            &payload,
        );
        defer allocator.free(encoded);
        const decoded = try decodeLink(case.dlt, encoded);
        try std.testing.expect(decoded.protocol.eql(case.protocol));
        try std.testing.expectEqualSlices(u8, &payload, decoded.payload);
    }
}

test "layer_unknown_link_protocol_is_preserved" {
    const allocator = std.testing.allocator;
    const frame = try (EthernetFrame{
        .destination = EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        .source = EthernetAddress.fromBytes(.{ 6, 5, 4, 3, 2, 1 }),
        .ether_type = .{ .other = 0x88B5 },
    }).encodeWithPayload(allocator, "opaque");
    defer allocator.free(frame);
    const decoded = try decodeLink(.ether, frame);
    try std.testing.expectEqual(@as(u16, 0x88B5), decoded.protocol.asU16());
    try std.testing.expectEqualStrings("opaque", decoded.payload);
}
