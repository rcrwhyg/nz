//! 链路层 / IP 层 / 传输层的有序组合编解码。
//!
//! 对照 netwib `pkt/packet.c`：可从链路或 IP 起解，并在组包时自动填充
//! EtherType、IPv4/IPv6 协议、长度与校验和。未知上层协议保留为原始载荷。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const packet_arp = @import("arp.zig");
const packet_ipv4 = @import("ipv4.zig");
const packet_ipv6 = @import("ipv6.zig");
const layer = @import("layer.zig");

pub const Dlt = layer.Dlt;
pub const LinkHeader = layer.LinkHeader;
pub const EthernetFrame = layer.EthernetFrame;
pub const EthernetType = layer.EthernetType;
pub const Ipv4Packet = layer.Ipv4Packet;
pub const TcpHeader = layer.TcpHeader;
pub const Icmp4Packet = layer.Icmp4Packet;
pub const Icmp6Packet = layer.Icmp6Packet;
pub const TransportHeader = layer.TransportHeader;
pub const UdpHeader = layer.UdpHeader;
pub const ArpPacket = packet_arp.ArpPacket;

/// IPv6 固定头（载荷由 `Packet` 的扩展链与传输层字段给出）。
pub const Ipv6Header = struct {
    /// 流量类别。
    traffic_class: u8 = 0,
    /// 流标签。
    flow_label: u20 = 0,
    /// 下一头类型；含扩展链时为第一个扩展头类型。
    next_header: u8 = 17,
    /// 跳数限制。
    hop_limit: u8 = 64,
    /// 源地址。
    source: ip.Ipv6Address,
    /// 目的地址。
    destination: ip.Ipv6Address,
    /// 载荷长度；null 自动计算，非 null 字面写入。
    payload_length: ?u16 = null,
};

/// IP 层（或 ARP）头。
pub const NetworkLayer = union(enum) {
    /// IPv4。
    ipv4: Ipv4Packet,
    /// IPv6。
    ipv6: Ipv6Header,
    /// ARP/RARP。
    arp: ArpPacket,
};

/// 一条有序报文；编码结果由分配器返回，解码切片引用输入缓冲。
pub const Packet = struct {
    /// 链路层类型。
    dlt: Dlt = .raw,
    /// 链路层头；null 时按 `dlt` 使用空白头。
    link: ?LinkHeader = null,
    /// IP/ARP 层；null 表示仅 link data。
    network: ?NetworkLayer = null,
    /// 传输层；null 时 `payload` 为 IP 载荷或未知协议载荷。
    transport: ?TransportHeader = null,
    /// 最上层载荷。
    payload: []const u8 = &.{},
    /// IPv6 扩展头条带（仅在 IPv6 且含扩展时非空）。
    ipv6_extensions: []const u8 = &.{},

    /// 编码完整报文。
    pub fn encode(self: *const Packet, allocator: std.mem.Allocator) err.Error![]u8 {
        if (self.network) |network| {
            const network_bytes = try encodeNetwork(
                allocator,
                network,
                self.transport,
                self.payload,
                self.ipv6_extensions,
            );
            defer allocator.free(network_bytes);
            const link_header = self.link orelse LinkHeader.defaultFor(self.dlt);
            return link_header.encode(
                allocator,
                self.dlt,
                networkProtocol(network),
                network_bytes,
            );
        }

        if (self.transport != null or self.ipv6_extensions.len != 0) {
            return err.Error.InvalidParameter;
        }
        const link_header = self.link orelse LinkHeader.defaultFor(self.dlt);
        return link_header.encode(
            allocator,
            self.dlt,
            explicitLinkProtocol(link_header),
            self.payload,
        );
    }

    /// 按 DLT 从链路或 IP 起解。
    pub fn decode(dlt: Dlt, bytes: []const u8) err.Error!Packet {
        const decoded_link = try layer.decodeLink(dlt, bytes);
        var packet = Packet{
            .dlt = dlt,
            .link = decoded_link.header,
            .payload = decoded_link.payload,
        };

        switch (decoded_link.protocol.asU16()) {
            0x0800 => {
                const decoded_ip = try Ipv4Packet.decode(decoded_link.payload);
                packet.network = .{ .ipv4 = decoded_ip.packet };
                packet.payload = decoded_ip.payload;
                if (decoded_ip.packet.fragment_offset == 0) {
                    const protocol = decoded_ip.packet.protocol orelse
                        return err.Error.InvalidParameter;
                    if (try layer.decodeTransport(
                        false,
                        protocol.asU8(),
                        decoded_ip.payload,
                    )) |transport| {
                        packet.transport = transport.header;
                        packet.payload = transport.payload;
                    }
                }
            },
            0x86DD => {
                const decoded_ip = try packet_ipv6.Ipv6Packet.decode(
                    decoded_link.payload,
                );
                packet.network = .{ .ipv6 = .{
                    .traffic_class = decoded_ip.packet.traffic_class,
                    .flow_label = decoded_ip.packet.flow_label,
                    .next_header = decoded_ip.packet.next_header,
                    .hop_limit = decoded_ip.packet.hop_limit,
                    .source = decoded_ip.packet.source,
                    .destination = decoded_ip.packet.destination,
                    .payload_length = decoded_ip.packet.payload_length,
                } };
                const scan = try packet_ipv6.locateUpperLayer(
                    decoded_ip.packet.next_header,
                    decoded_ip.payload,
                );
                packet.ipv6_extensions = decoded_ip.payload[0..scan.payload_offset];
                packet.payload = decoded_ip.payload[scan.payload_offset..];
                if (!scan.has_fragment_header) {
                    if (try layer.decodeTransport(
                        true,
                        scan.next_protocol,
                        packet.payload,
                    )) |transport| {
                        packet.transport = transport.header;
                        packet.payload = transport.payload;
                    }
                }
            },
            0x0806, 0x8035 => {
                const arp = try ArpPacket.decode(decoded_link.payload);
                packet.network = .{ .arp = arp };
                packet.payload = decoded_link.payload[packet_arp.wire_len..];
            },
            else => {},
        }

        return packet;
    }
};

fn encodeNetwork(
    allocator: std.mem.Allocator,
    network: NetworkLayer,
    transport: ?TransportHeader,
    payload: []const u8,
    ipv6_extensions: []const u8,
) err.Error![]u8 {
    return switch (network) {
        .ipv4 => |original| blk: {
            var header = original;
            if (transport) |transport_header| {
                const protocol = packet_ipv4.Ipv4Protocol.fromU8(
                    transport_header.protocolNumber(),
                );
                const segment = try layer.encodeTransport(
                    allocator,
                    transport_header,
                    .{ .ipv4 = .{
                        .source = header.source,
                        .destination = header.destination,
                        .protocol = protocol,
                    } },
                    payload,
                );
                defer allocator.free(segment);
                header.protocol = protocol;
                break :blk header.encodeWithPayload(allocator, segment);
            }
            break :blk header.encodeWithPayload(allocator, payload);
        },
        .ipv6 => |header| blk: {
            const body = try encodeIpv6Body(
                allocator,
                header,
                transport,
                payload,
                ipv6_extensions,
            );
            defer allocator.free(body.bytes);
            const packet = packet_ipv6.Ipv6Packet{
                .traffic_class = header.traffic_class,
                .flow_label = header.flow_label,
                .next_header = body.next_header,
                .hop_limit = header.hop_limit,
                .source = header.source,
                .destination = header.destination,
                .payload = body.bytes,
                .payload_length = header.payload_length,
            };
            break :blk packet.encode(allocator);
        },
        .arp => |arp| blk: {
            if (transport != null or ipv6_extensions.len != 0) {
                return err.Error.InvalidParameter;
            }
            break :blk arp.encode(allocator);
        },
    };
}

const Ipv6Body = struct {
    bytes: []u8,
    next_header: u8,
};

fn encodeIpv6Body(
    allocator: std.mem.Allocator,
    header: Ipv6Header,
    transport: ?TransportHeader,
    payload: []const u8,
    extensions: []const u8,
) err.Error!Ipv6Body {
    var next_header = header.next_header;
    if (transport) |transport_header| {
        const segment = try layer.encodeTransport(
            allocator,
            transport_header,
            .{ .ipv6 = .{
                .source = header.source,
                .destination = header.destination,
                .protocol = transport_header.protocolNumber(),
            } },
            payload,
        );
        defer allocator.free(segment);

        if (extensions.len == 0) {
            next_header = transport_header.protocolNumber();
            return .{
                .bytes = allocator.dupe(u8, segment) catch
                    return err.Error.OutOfMemory,
                .next_header = next_header,
            };
        }

        const extension_copy = allocator.dupe(u8, extensions) catch
            return err.Error.OutOfMemory;
        defer allocator.free(extension_copy);
        try packet_ipv6.setUpperProtocol(
            &next_header,
            extension_copy,
            transport_header.protocolNumber(),
        );
        const combined_len = std.math.add(
            usize,
            extension_copy.len,
            segment.len,
        ) catch return err.Error.InvalidParameter;
        const combined = allocator.alloc(u8, combined_len) catch
            return err.Error.OutOfMemory;
        @memcpy(combined[0..extension_copy.len], extension_copy);
        @memcpy(combined[extension_copy.len..], segment);
        return .{ .bytes = combined, .next_header = next_header };
    }

    const combined_len = std.math.add(
        usize,
        extensions.len,
        payload.len,
    ) catch return err.Error.InvalidParameter;
    const combined = allocator.alloc(u8, combined_len) catch
        return err.Error.OutOfMemory;
    if (extensions.len > 0) {
        @memcpy(combined[0..extensions.len], extensions);
    }
    if (payload.len > 0) {
        @memcpy(combined[extensions.len..], payload);
    }
    return .{ .bytes = combined, .next_header = next_header };
}

fn networkProtocol(network: NetworkLayer) EthernetType {
    return switch (network) {
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
        .arp => |arp| switch (arp.operation) {
            .request, .reply => .arp,
            .rarp_request, .rarp_reply => .{ .other = 0x8035 },
        },
    };
}

fn explicitLinkProtocol(link: LinkHeader) ?EthernetType {
    return switch (link) {
        .ethernet => |frame| frame.ether_type,
        .raw => null,
        .null_layer => |header| if (header.family) |family|
            protocolForFamilyWord(family)
        else
            null,
        .loop => |header| if (header.family) |family|
            protocolForFamilyWord(family)
        else
            null,
        .ppp => |header| if (header.protocol) |value| switch (value) {
            0x0021 => .ipv4,
            0x0057 => .ipv6,
            0x002B => .{ .other = 0x8137 },
            else => .{ .other = value },
        } else null,
        .linux_sll => |header| header.protocol,
    };
}

fn protocolForFamilyWord(word: u32) ?EthernetType {
    return switch (word) {
        2, 0x0800 => .ipv4,
        10, 23, 28, 30, 0x86DD => .ipv6,
        0x0806 => .arp,
        else => if (word <= std.math.maxInt(u16))
            .{ .other = @intCast(word) }
        else
            null,
    };
}

fn sampleTcp() TcpHeader {
    return .{
        .source_port = 40000,
        .destination_port = 80,
        .sequence_number = 7,
        .acknowledgement_number = 11,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 4096,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
}

test "packet_eth_ipv4_udp_autofill_and_decode" {
    const allocator = std.testing.allocator;
    const packet = Packet{
        .dlt = .ether,
        .link = .{ .ethernet = .{
            .destination = layer.EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
            .source = layer.EthernetAddress.fromBytes(.{ 6, 5, 4, 3, 2, 1 }),
            .ether_type = null,
        } },
        .network = .{ .ipv4 = .{
            .type_of_service = 0,
            .identification = 0x1234,
            .dont_fragment = true,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = null,
            .header_checksum = null,
            .source = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
            .destination = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 }),
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        } },
        .transport = .{ .udp = .{
            .source_port = 12345,
            .destination_port = 53,
        } },
        .payload = "hello",
    };
    const encoded = try packet.encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, encoded[12..14]);
    try std.testing.expectEqual(@as(u8, 17), encoded[23]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 13 }, encoded[38..40]);

    const decoded = try Packet.decode(.ether, encoded);
    switch (decoded.link.?) {
        .ethernet => |frame| try std.testing.expect(frame.resolvedEtherType().eql(.ipv4)),
        else => return error.TestUnexpectedResult,
    }
    switch (decoded.transport.?) {
        .udp => |udp| {
            try std.testing.expectEqual(@as(u16, 12345), udp.source_port);
            try std.testing.expectEqual(@as(?u16, 13), udp.length);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("hello", decoded.payload);

    const reencoded = try decoded.encode(allocator);
    defer allocator.free(reencoded);
    try std.testing.expectEqualSlices(u8, encoded, reencoded);
}

test "packet_raw_ipv6_tcp_with_extension" {
    const allocator = std.testing.allocator;
    const extension = [_]u8{ 6, 1, 0, 0, 0, 0, 0, 0 };
    const source = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 });
    const packet = Packet{
        .dlt = .raw6,
        .network = .{ .ipv6 = .{
            .next_header = 0,
            .source = source,
            .destination = destination,
        } },
        .transport = .{ .tcp = sampleTcp() },
        .payload = "data",
        .ipv6_extensions = &extension,
    };
    const encoded = try packet.encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expectEqual(@as(u8, 0), encoded[6]);
    try std.testing.expectEqual(@as(u8, 6), encoded[40]);
    try std.testing.expectEqualSlices(u8, &.{ 0x9C, 0x40 }, encoded[48..50]);

    const decoded = try Packet.decode(.raw6, encoded);
    try std.testing.expectEqualSlices(u8, &extension, decoded.ipv6_extensions);
    switch (decoded.transport.?) {
        .tcp => |tcp| {
            try std.testing.expectEqual(@as(u16, 40000), tcp.source_port);
            try std.testing.expectEqual(@as(u16, 80), tcp.destination_port);
            try std.testing.expect(tcp.syn);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("data", decoded.payload);
}

test "packet_ipv4_icmp4_and_ipv6_icmp6" {
    const allocator = std.testing.allocator;
    const icmp4 = Icmp4Packet{
        .kind = .echo_request,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{ .id = 1, .sequence_number = 2, .data = "ping" } },
    };
    const packet4 = Packet{
        .network = .{ .ipv4 = .{
            .type_of_service = 0,
            .identification = 1,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = null,
            .header_checksum = null,
            .source = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
            .destination = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 }),
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        } },
        .transport = .{ .icmp4 = icmp4 },
    };
    const bytes4 = try packet4.encode(allocator);
    defer allocator.free(bytes4);
    const decoded4 = try Packet.decode(.raw4, bytes4);
    switch (decoded4.transport.?) {
        .icmp4 => |decoded| try std.testing.expectEqual(
            @as(u16, 1),
            decoded.message.echo.id,
        ),
        else => return error.TestUnexpectedResult,
    }

    const icmp6 = Icmp6Packet{
        .kind = .echo_request,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{ .id = 3, .sequence_number = 4, .data = "pong" } },
    };
    const packet6 = Packet{
        .network = .{ .ipv6 = .{
            .source = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
            .destination = ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
        } },
        .transport = .{ .icmp6 = icmp6 },
    };
    const bytes6 = try packet6.encode(allocator);
    defer allocator.free(bytes6);
    const decoded6 = try Packet.decode(.raw6, bytes6);
    switch (decoded6.transport.?) {
        .icmp6 => |decoded| try std.testing.expectEqual(
            @as(u16, 3),
            decoded.message.echo.id,
        ),
        else => return error.TestUnexpectedResult,
    }
}

test "packet_link_arp_infers_type_and_decodes" {
    const allocator = std.testing.allocator;
    const arp = ArpPacket{
        .operation = .request,
        .sender_hardware = layer.EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        .sender_protocol = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        .target_hardware = layer.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 }),
    };
    const packet = Packet{
        .dlt = .ether,
        .network = .{ .arp = arp },
    };
    const encoded = try packet.encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x06 }, encoded[12..14]);
    const decoded = try Packet.decode(.ether, encoded);
    switch (decoded.network.?) {
        .arp => |value| try std.testing.expectEqual(arp.operation, value.operation),
        else => return error.TestUnexpectedResult,
    }
}

test "packet_unknown_transport_preserves_payload" {
    const allocator = std.testing.allocator;
    const packet = Packet{
        .network = .{ .ipv4 = .{
            .type_of_service = 0,
            .identification = 9,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 32,
            .protocol = .{ .other = 99 },
            .header_checksum = null,
            .source = ip.Ipv4Address.fromBytes(.{ 198, 51, 100, 1 }),
            .destination = ip.Ipv4Address.fromBytes(.{ 198, 51, 100, 2 }),
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        } },
        .payload = "opaque",
    };
    const encoded = try packet.encode(allocator);
    defer allocator.free(encoded);
    const decoded = try Packet.decode(.raw, encoded);
    try std.testing.expect(decoded.network != null);
    try std.testing.expect(decoded.transport == null);
    try std.testing.expectEqualStrings("opaque", decoded.payload);
}

test "packet_rejects_mismatched_transport_and_truncated_input" {
    const allocator = std.testing.allocator;
    const icmp6 = Icmp6Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = 0,
        .message = .{ .echo = .{} },
    };
    const packet = Packet{
        .network = .{ .ipv6 = .{
            .source = ip.Ipv6Address.zero(),
            .destination = ip.Ipv6Address.zero(),
        } },
        .transport = .{ .icmp6 = icmp6 },
    };
    const encoded = try packet.encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Packet.decode(.raw4, encoded),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Packet.decode(.ether, encoded[0..10]),
    );
}
