//! spoof 族共用的默认地址与 array 显示辅助。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const memfmt = @import("../../memfmt.zig");

const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const Device = nz_net.net.Device;
const IpOnDevice = nz_net.net.IpOnDevice;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;

/// 对照 toolarg 在无本机网卡时的源 MAC 回退值。
pub const default_eth_src = EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });
/// 对照 toolarg 的目的 MAC 缺省值。
pub const default_eth_dst = EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });
/// 对照 toolarg 在没有可用网卡地址时的源 IPv4 回退值。
pub const fallback_ipv4_source = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 });

/// IPv4 array 显示所需的线上字段。
pub const Ipv4Display = struct {
    /// 头部显示字段。
    internet_header_length: u8,
    type_of_service: u8,
    total_length: u16,
    identification: u16,
    reserved: bool,
    dont_fragment: bool,
    more_fragments: bool,
    fragment_offset: u16,
    time_to_live: u8,
    protocol: u8,
    checksum: u16,
    source: Ipv4Address,
    destination: Ipv4Address,
    options: []const u8,
};

/// IPv6 array 显示所需的线上字段。
pub const Ipv6Display = struct {
    /// traffic class。
    traffic_class: u8,
    /// 20 位 flow label。
    flow_label: u20,
    /// 固定头中的 payload length。
    payload_length: u16,
    /// 固定头中的 next header。
    next_header: u8,
    /// hop limit。
    hop_limit: u8,
    /// 源地址。
    source: Ipv6Address,
    /// 目的地址。
    destination: Ipv6Address,
};

/// UDP array 显示字段。
pub const UdpDisplay = struct {
    /// UDP 头字段。
    source_port: u16,
    destination_port: u16,
    length: u16,
    checksum: u16,
};

/// 生产随机源：IPv4 ID 来自命令级 IO 的随机接口。
pub const SystemRandom = struct {
    /// 命令级 IO。
    io: std.Io,

    /// 返回一个随机 `u16`。
    pub fn nextU16(self: *SystemRandom) u16 {
        var bytes: [2]u8 = undefined;
        self.io.random(&bytes);
        return std.mem.readInt(u16, &bytes, .big);
    }

    /// 返回一个随机 `u32`。
    pub fn nextU32(self: *SystemRandom) u32 {
        var bytes: [4]u8 = undefined;
        self.io.random(&bytes);
        return std.mem.readInt(u32, &bytes, .big);
    }
};

/// 测试随机源：固定返回给定值，避免依赖真实熵。
pub const FixedRandom = struct {
    /// 返回值。
    value: u32 = 0,

    /// 返回固定值的低 16 位。
    pub fn nextU16(self: *FixedRandom) u16 {
        return @truncate(self.value);
    }

    /// 返回固定值。
    pub fn nextU32(self: *FixedRandom) u32 {
        return self.value;
    }
};

/// 从本机设备/地址表选择 toolarg 偏好的源 IPv4。
///
/// 偏好顺序与对照源一致：Ethernet > PPP > loopback；同级取先出现的设备。
pub fn selectDefaultIpv4Source(
    devices: []const Device,
    addresses: []const IpOnDevice,
) ?Ipv4Address {
    var selected: ?Ipv4Address = null;
    var selected_points: u8 = 0;
    for (devices) |device| {
        const points: u8 = switch (device.hardware_type) {
            .loopback => 1,
            .ppp => 2,
            .ethernet => 3,
            else => 0,
        };
        if (points <= selected_points) continue;
        var candidate: ?Ipv4Address = null;
        for (addresses) |entry| {
            if (entry.device_number != device.number) continue;
            switch (entry.address) {
                .v4 => |address| {
                    candidate = address;
                    break;
                },
                .v6 => {},
            }
        }
        if (candidate) |address| {
            selected = address;
            selected_points = points;
        }
    }
    return selected;
}

/// 读取本机配置并选择默认源 IPv4；无可用地址时使用 toolarg 回退值。
pub fn defaultIpv4Source(ctx: *cli_mod.RunCtx) Ipv4Address {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch return fallback_ipv4_source;
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    return selectDefaultIpv4Source(snapshot.devices, snapshot.ip_addresses) orelse
        fallback_ipv4_source;
}

/// 写入一个数组显示标题框头。
pub fn writeArrayHead(
    output: *memfmt.Buf,
    title: []const u8,
) error{OutOfMemory}!void {
    try output.writeAll(title);
    var width: usize = title.len;
    while (width < 64) : (width += 1) try output.writeByte('_');
    try output.writeAll(".\n");
}

/// 写入数组显示中的一行（63 列内容区）。
pub fn writeArrayLine(
    output: *memfmt.Buf,
    detail: []const u8,
) error{OutOfMemory}!void {
    try output.writeByte('|');
    try output.writeAll(detail);
    var width: usize = detail.len;
    while (width < 63) : (width += 1) try output.writeByte(' ');
    try output.writeAll("|\n");
}

/// 写入数组显示底边。
pub fn writeArrayTail(output: *memfmt.Buf) error{OutOfMemory}!void {
    try output.writeAll("|_______________________________________________________________|\n");
}

fn writeFormattedArrayLine(
    output: *memfmt.Buf,
    allocator: std.mem.Allocator,
    comptime format: []const u8,
    args: anytype,
) error{OutOfMemory}!void {
    var line = memfmt.Buf.init(allocator);
    defer line.deinit();
    try line.print(format, args);
    try writeArrayLine(output, line.slice());
}

/// 写入 Ethernet 头的 array 显示。
pub fn writeEthernetArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    source: EthernetAddress,
    destination: EthernetAddress,
    ether_type: u16,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "Ethernet");
    const source_text = try source.textAlloc(allocator);
    defer allocator.free(source_text);
    const destination_text = try destination.textAlloc(allocator);
    defer allocator.free(destination_text);
    var detail = memfmt.Buf.init(allocator);
    defer detail.deinit();
    try detail.print(
        " {s}->{s} type:0x{x:0>4}",
        .{ source_text, destination_text, ether_type },
    );
    try writeArrayLine(output, detail.slice());
    try writeArrayTail(output);
}

/// 写入 IPv4 头的 array 显示。
pub fn writeIpv4Array(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    header: Ipv4Display,
) error{OutOfMemory}!void {
    const source_text = try header.source.textAlloc(allocator);
    defer allocator.free(source_text);
    const destination_text = try header.destination.textAlloc(allocator);
    defer allocator.free(destination_text);

    try writeArrayHead(output, "IP");
    try writeFormattedArrayLine(
        output,
        allocator,
        " version:4 ihl:{d} tos:0x{x:0>2} totlen:0x{x:0>4}",
        .{ header.internet_header_length, header.type_of_service, header.total_length },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " id:0x{x:0>4} r:{d} D:{d} M:{d} offsetfrag:0x{x:0>4}",
        .{
            header.identification,
            @intFromBool(header.reserved),
            @intFromBool(header.dont_fragment),
            @intFromBool(header.more_fragments),
            header.fragment_offset,
        },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " ttl:0x{x:0>2} protocol:0x{x:0>2} checksum:0x{x:0>4}",
        .{ header.time_to_live, header.protocol, header.checksum },
    );
    try writeFormattedArrayLine(output, allocator, " source: {s}", .{source_text});
    try writeFormattedArrayLine(output, allocator, " destination: {s}", .{destination_text});

    var offset: usize = 0;
    while (offset < header.options.len) : (offset += 16) {
        {
            const chunk = header.options[offset..@min(offset + 16, header.options.len)];
            const hex = try nz_net.dat.encodeBytes(allocator, chunk, .hexa);
            defer allocator.free(hex);
            try writeFormattedArrayLine(output, allocator, " options: {s}", .{hex});
        }
    }
    try writeArrayTail(output);
}

/// 从解码后的 `Ipv4Packet` 写入 IPv4 array 显示。
pub fn writeIpv4PacketArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: Ipv4Packet,
) error{OutOfMemory}!void {
    try writeIpv4Array(allocator, output, .{
        .internet_header_length = packet.internet_header_length orelse 5,
        .type_of_service = packet.type_of_service,
        .total_length = packet.total_length orelse 0,
        .identification = packet.identification,
        .reserved = packet.reserved,
        .dont_fragment = packet.dont_fragment,
        .more_fragments = packet.more_fragments,
        .fragment_offset = packet.fragment_offset,
        .time_to_live = packet.time_to_live,
        .protocol = packet.resolvedProtocol().asU8(),
        .checksum = packet.header_checksum orelse 0,
        .source = packet.source,
        .destination = packet.destination,
        .options = packet.options,
    });
}

/// 写入 IPv6 固定头的 array 显示。
pub fn writeIpv6Array(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    header: Ipv6Display,
) error{OutOfMemory}!void {
    const source_text = try header.source.textAlloc(allocator);
    defer allocator.free(source_text);
    const destination_text = try header.destination.textAlloc(allocator);
    defer allocator.free(destination_text);

    try writeArrayHead(output, "IP");
    try writeFormattedArrayLine(
        output,
        allocator,
        " version:6 trafficclass:{d} flowlabel:{d}",
        .{ header.traffic_class, header.flow_label },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " payloadlength:0x{x:0>4} nextheader:0x{x:0>2} hoplimit:{d}",
        .{ header.payload_length, header.next_header, header.hop_limit },
    );
    try writeFormattedArrayLine(output, allocator, " source: {s}", .{source_text});
    try writeFormattedArrayLine(
        output,
        allocator,
        " destination: {s}",
        .{destination_text},
    );
    try writeArrayTail(output);
}

/// 从解码后的 `Ipv6Packet` 写入 IPv6 array 显示。
pub fn writeIpv6PacketArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: Ipv6Packet,
) error{OutOfMemory}!void {
    try writeIpv6Array(allocator, output, .{
        .traffic_class = packet.traffic_class,
        .flow_label = packet.flow_label,
        .payload_length = packet.payload_length orelse 0,
        .next_header = packet.next_header,
        .hop_limit = packet.hop_limit,
        .source = packet.source,
        .destination = packet.destination,
    });
}

/// 写入 UDP 头的 array 显示。
pub fn writeUdpArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    header: UdpDisplay,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "UDP");
    try writeFormattedArrayLine(
        output,
        allocator,
        " source port:{d} destination port:{d}",
        .{ header.source_port, header.destination_port },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " length:{d} checksum:0x{x:0>4}",
        .{ header.length, header.checksum },
    );
    try writeArrayTail(output);
}

/// 写入 TCP 头的 array 显示。
pub fn writeTcpArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    header: TcpHeader,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "TCP");
    try writeFormattedArrayLine(
        output,
        allocator,
        " source port:{d} destination port:{d}",
        .{ header.source_port, header.destination_port },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " seqnum:0x{x:0>8} acknum:0x{x:0>8}",
        .{ header.sequence_number, header.acknowledgement_number },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " doff:{d} r:{d}{d}{d}{d} C:{d} E:{d} U:{d} A:{d} P:{d} R:{d} S:{d} F:{d}",
        .{
            header.data_offset orelse 5,
            @intFromBool(header.reserved1),
            @intFromBool(header.reserved2),
            @intFromBool(header.reserved3),
            @intFromBool(header.reserved4),
            @intFromBool(header.cwr),
            @intFromBool(header.ece),
            @intFromBool(header.urg),
            @intFromBool(header.ack),
            @intFromBool(header.psh),
            @intFromBool(header.rst),
            @intFromBool(header.syn),
            @intFromBool(header.fin),
        },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " window:0x{x:0>4} checksum:0x{x:0>4} urgptr:0x{x:0>4}",
        .{
            header.window,
            header.checksum orelse 0,
            header.urgent_pointer,
        },
    );
    var offset: usize = 0;
    while (offset < header.options.len) : (offset += 16) {
        {
            const chunk = header.options[offset..@min(offset + 16, header.options.len)];
            const hex = try nz_net.dat.encodeBytes(allocator, chunk, .hexa);
            defer allocator.free(hex);
            try writeFormattedArrayLine(output, allocator, " options: {s}", .{hex});
        }
    }
    try writeArrayTail(output);
}

fn writeHexChunks(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    prefix: []const u8,
    data: []const u8,
) error{OutOfMemory}!void {
    var offset: usize = 0;
    while (offset < data.len) : (offset += 16) {
        {
            const chunk = data[offset..@min(offset + 16, data.len)];
            const hex = try nz_net.dat.encodeBytes(allocator, chunk, .hexa);
            defer allocator.free(hex);
            try writeFormattedArrayLine(output, allocator, "{s} {s}", .{ prefix, hex });
        }
    }
}

/// 写入 ICMPv4 报文的 array 显示。
pub fn writeIcmp4Array(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: Icmp4Packet,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "ICMP4");
    try writeFormattedArrayLine(
        output,
        allocator,
        " type:{d} code:{d} checksum:0x{x:0>4}",
        .{ @backingInt(packet.kind), packet.code, packet.checksum orelse 0 },
    );
    switch (packet.message) {
        .echo => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " echo id:{d} seq:{d}",
                .{ message.id, message.sequence_number },
            );
            try writeHexChunks(allocator, output, " data:", message.data);
        },
        .destination_unreachable => |message| {
            try writeBadIpLines(allocator, output, message.reserved, message.bad_ip_packet);
        },
        .source_quench => |message| {
            try writeBadIpLines(allocator, output, message.reserved, message.bad_ip_packet);
        },
        .redirect => |message| {
            const gateway_text = try message.gateway.textAlloc(allocator);
            defer allocator.free(gateway_text);
            try writeFormattedArrayLine(
                output,
                allocator,
                " gateway:{s}",
                .{gateway_text},
            );
            if (message.bad_ip_packet.len == 0) {
                try writeArrayLine(output, " bad IP packet: empty");
            } else {
                try writeHexChunks(allocator, output, " bad IP:", message.bad_ip_packet);
            }
        },
        .time_exceeded => |message| {
            try writeBadIpLines(allocator, output, message.reserved, message.bad_ip_packet);
        },
        .parameter_problem => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " pointer:{d} reserved:0x{x:0>6}",
                .{ message.pointer, @as(u32, message.reserved) },
            );
            if (message.bad_ip_packet.len == 0) {
                try writeArrayLine(output, " bad IP packet: empty");
            } else {
                try writeHexChunks(allocator, output, " bad IP:", message.bad_ip_packet);
            }
        },
        .timestamp => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " timestamp id:{d} seq:{d}",
                .{ message.id, message.sequence_number },
            );
            try writeFormattedArrayLine(
                output,
                allocator,
                " originate:{d}",
                .{message.originate_timestamp},
            );
            try writeFormattedArrayLine(
                output,
                allocator,
                " receive:{d}",
                .{message.receive_timestamp},
            );
            try writeFormattedArrayLine(
                output,
                allocator,
                " transmit:{d}",
                .{message.transmit_timestamp},
            );
        },
        .information => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " info id:{d} seq:{d}",
                .{ message.id, message.sequence_number },
            );
            try writeHexChunks(allocator, output, " data:", message.data);
        },
    }
    try writeArrayTail(output);
}

/// 写入 ICMPv6 报文的 array 显示。
pub fn writeIcmp6Array(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: Icmp6Packet,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "ICMP6");
    try writeFormattedArrayLine(
        output,
        allocator,
        " type:{d} code:{d} checksum:0x{x:0>4}",
        .{ @backingInt(packet.kind), packet.code, packet.checksum orelse 0 },
    );
    switch (packet.message) {
        .echo => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " echo id:{d} seq:{d}",
                .{ message.id, message.sequence_number },
            );
            try writeHexChunks(allocator, output, " data:", message.data);
        },
        .destination_unreachable => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " reserved:0x{x:0>8}",
                .{message.reserved},
            );
            try writeIcmp6BadIp(allocator, output, message.bad_ip_packet);
        },
        .packet_too_big => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " mtu:{d}",
                .{message.mtu},
            );
            try writeIcmp6BadIp(allocator, output, message.bad_ip_packet);
        },
        .time_exceeded => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " reserved:0x{x:0>8}",
                .{message.reserved},
            );
            try writeIcmp6BadIp(allocator, output, message.bad_ip_packet);
        },
        .parameter_problem => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " pointer:{d}",
                .{message.pointer},
            );
            try writeIcmp6BadIp(allocator, output, message.bad_ip_packet);
        },
        .router_solicitation => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " reserved:0x{x:0>8}",
                .{message.reserved},
            );
            try writeIcmp6Options(allocator, output, message.options);
        },
        .router_advertisement => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " hoplimit:{d} M:{d} O:{d} reserved:0x{x:0>2}",
                .{
                    message.current_hop_limit,
                    @intFromBool(message.managed_address),
                    @intFromBool(message.other_stateful),
                    message.reserved,
                },
            );
            try writeFormattedArrayLine(
                output,
                allocator,
                " lifetime:{d} reachable:{d} retrans:{d}",
                .{
                    message.router_lifetime,
                    message.reachable_time,
                    message.retransmission_timer,
                },
            );
            try writeIcmp6Options(allocator, output, message.options);
        },
        .neighbor_solicitation => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " reserved:0x{x:0>8}",
                .{message.reserved},
            );
            const target_text = try message.target.textAlloc(allocator);
            defer allocator.free(target_text);
            try writeFormattedArrayLine(
                output,
                allocator,
                " target:{s}",
                .{target_text},
            );
            try writeIcmp6Options(allocator, output, message.options);
        },
        .neighbor_advertisement => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " R:{d} S:{d} O:{d} reserved:0x{x:0>8}",
                .{
                    @intFromBool(message.router),
                    @intFromBool(message.solicited),
                    @intFromBool(message.override),
                    message.reserved,
                },
            );
            const target_text = try message.target.textAlloc(allocator);
            defer allocator.free(target_text);
            try writeFormattedArrayLine(
                output,
                allocator,
                " target:{s}",
                .{target_text},
            );
            try writeIcmp6Options(allocator, output, message.options);
        },
        .redirect => |message| {
            try writeFormattedArrayLine(
                output,
                allocator,
                " reserved:0x{x:0>8}",
                .{message.reserved},
            );
            const target_text = try message.target.textAlloc(allocator);
            defer allocator.free(target_text);
            const destination_text = try message.destination.textAlloc(allocator);
            defer allocator.free(destination_text);
            try writeFormattedArrayLine(
                output,
                allocator,
                " target:{s}",
                .{target_text},
            );
            try writeFormattedArrayLine(
                output,
                allocator,
                " destination:{s}",
                .{destination_text},
            );
            try writeIcmp6Options(allocator, output, message.options);
        },
    }
    try writeArrayTail(output);
}

fn writeIcmp6BadIp(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    bad_ip_packet: []const u8,
) error{OutOfMemory}!void {
    if (bad_ip_packet.len == 0) {
        try writeArrayLine(output, " bad IP packet: empty");
    } else {
        try writeHexChunks(allocator, output, " bad IP:", bad_ip_packet);
    }
}

fn writeIcmp6Options(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    options: []const u8,
) error{OutOfMemory}!void {
    if (options.len == 0) return;
    try writeHexChunks(allocator, output, " options:", options);
}

fn writeBadIpLines(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    reserved: u32,
    bad_ip_packet: []const u8,
) error{OutOfMemory}!void {
    try writeFormattedArrayLine(
        output,
        allocator,
        " reserved:0x{x:0>8}",
        .{reserved},
    );
    if (bad_ip_packet.len == 0) {
        try writeArrayLine(output, " bad IP packet: empty");
    } else {
        try writeHexChunks(allocator, output, " bad IP:", bad_ip_packet);
    }
}

/// 追加原始字节 dump；空数据不产生额外空行。
pub fn writeRawDump(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    bytes: []const u8,
) error{OutOfMemory}!void {
    if (bytes.len == 0) return;
    const dump = try nz_net.dat.encodeBytes(allocator, bytes, .dump);
    defer allocator.free(dump);
    try output.writeAll(dump);
    try output.writeByte('\n');
}

/// 追加高级字段覆盖时的非法包警告与原始字节 dump。
pub fn writeAdvancedOverrideWarning(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    try output.writeAll("Those options generate an invalid packet. Do not trust sniffer display.\n");
    try output.writeAll("Raw packet display (correct):\n");
    try writeRawDump(allocator, output, packet);
    try output.writeAll("Nice packet display (don't trust it):\n");
}

const sample_devices = [_]Device{
    .{
        .number = 1,
        .easy_name = "Lo0",
        .real_name = "lo0",
        .hardware_type = .loopback,
        .mtu = 65536,
        .ethernet_address = null,
    },
    .{
        .number = 2,
        .easy_name = "Eth0",
        .real_name = "en0",
        .hardware_type = .ethernet,
        .mtu = 1500,
        .ethernet_address = null,
    },
};

const sample_addresses = [_]IpOnDevice{
    .{
        .device_number = 1,
        .address = .{ .v4 = Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) },
        .netmask = .{ .v4 = Ipv4Address.fromBytes(.{ 255, 0, 0, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    },
    .{
        .device_number = 2,
        .address = .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        .netmask = .{ .v4 = Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    },
};

test "spoof_common_selects_preferred_ipv4" {
    const selected = selectDefaultIpv4Source(&sample_devices, &sample_addresses).?;
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, &selected.octets);
}
