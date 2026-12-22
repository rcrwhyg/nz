//! DHCPv4 报文编解码。
//!
//! 对照 `spec/netwib/pkt-dhcp.md`、`modules/dhcp4/dhcp4hdr.c` 与
//! `modules/dhcp4/dhcp4opt.c`：固定 236 字节头、magic cookie、TLV 选项，
//! 仅支持 Ethernet 客户端。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");
const ip = @import("../net/ip.zig");

pub const EthernetAddress = ethernet.EthernetAddress;
pub const Ipv4Address = ip.Ipv4Address;

/// DHCPv4 固定头长度（不含 magic cookie）。
pub const header_wire_len: usize = 236;
/// magic cookie 长度。
pub const cookie_len: usize = 4;
/// 最小线上报文长度（固定头 + magic cookie）。
pub const min_wire_len: usize = header_wire_len + cookie_len;
/// DHCP 客户端 UDP 端口。
pub const client_port: u16 = 68;
/// DHCP 服务端 UDP 端口。
pub const server_port: u16 = 67;
/// DHCP magic cookie。
pub const magic_cookie = [_]u8{ 99, 130, 83, 99 };
/// 无租约选项时的续租间隔（秒）。
pub const default_extend_seconds: u32 = 30;

/// BOOTP opcode。
pub const Opcode = enum(u8) {
    /// 未知。
    unknown = 0,
    /// BOOTREQUEST。
    request = 1,
    /// BOOTREPLY。
    reply = 2,

    /// 线上字节。
    pub fn asU8(self: Opcode) u8 {
        return @backingInt(self);
    }

    /// 从字节解析。
    pub fn fromU8(value: u8) Opcode {
        return switch (value) {
            1 => .request,
            2 => .reply,
            else => .unknown,
        };
    }
};

/// DHCP message type（option 53）。
pub const MessageType = union(enum) {
    /// DISCOVER。
    discover,
    /// OFFER。
    offer,
    /// REQUEST。
    request,
    /// DECLINE。
    decline,
    /// ACK。
    ack,
    /// NAK。
    nak,
    /// RELEASE。
    release,
    /// INFORM。
    inform,
    /// 未知值。
    other: u8,

    /// 线上字节。
    pub fn asU8(self: MessageType) u8 {
        return switch (self) {
            .discover => 1,
            .offer => 2,
            .request => 3,
            .decline => 4,
            .ack => 5,
            .nak => 6,
            .release => 7,
            .inform => 8,
            .other => |value| value,
        };
    }

    /// 从字节解析。
    pub fn fromU8(value: u8) MessageType {
        return switch (value) {
            1 => .discover,
            2 => .offer,
            3 => .request,
            4 => .decline,
            5 => .ack,
            6 => .nak,
            7 => .release,
            8 => .inform,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: MessageType, other: MessageType) bool {
        return self.asU8() == other.asU8();
    }
};

/// DHCPv4 固定头（不含 magic cookie 与选项）。
pub const Header = struct {
    /// BOOTREQUEST / BOOTREPLY。
    opcode: Opcode = .request,
    /// 转接次数。
    hops: u8 = 0,
    /// 事务 ID。
    xid: u32,
    /// 客户端已用秒数。
    secs: u16 = 0,
    /// flags（bit 15 表示广播）。
    flags: u16 = 0,
    /// ciaddr。
    client_ip: Ipv4Address = Ipv4Address.unspecified(),
    /// yiaddr。
    your_ip: Ipv4Address = Ipv4Address.unspecified(),
    /// siaddr。
    server_ip: Ipv4Address = Ipv4Address.unspecified(),
    /// giaddr。
    agent_ip: Ipv4Address = Ipv4Address.unspecified(),
    /// chaddr 前 6 字节。
    client_ethernet: EthernetAddress,
    /// sname 文本（最多 63 字节）。
    sname: []const u8 = "",
    /// file 文本（最多 127 字节）。
    file: []const u8 = "",
};

/// TLV 选项。
pub const Option = struct {
    /// 选项编号。
    code: u8,
    /// 选项数据；0/255 选项必须为空。
    data: []const u8,
};

/// 解码后的 DHCPv4 报文。
pub const DecodedPacket = struct {
    /// 固定头。
    header: Header,
    /// 已解析选项（数据切片借用原始报文）。
    options: std.ArrayList(Option),
    /// 分配器。
    allocator: std.mem.Allocator,

    /// 释放选项列表。
    pub fn deinit(self: *DecodedPacket) void {
        self.options.deinit(self.allocator);
        self.options = .empty;
    }

    /// 返回首个指定编号选项的数据。
    pub fn findOption(self: *const DecodedPacket, code: u8) ?[]const u8 {
        for (self.options.items) |option| {
            if (option.code == code) return option.data;
        }
        return null;
    }

    /// 解析 option 53 message type。
    pub fn messageType(self: *const DecodedPacket) ?MessageType {
        const data = self.findOption(53) orelse return null;
        if (data.len != 1) return null;
        return MessageType.fromU8(data[0]);
    }

    /// 解析 option 51 租约时间（秒）。
    pub fn leaseTimeSeconds(self: *const DecodedPacket) ?u32 {
        const data = self.findOption(51) orelse return null;
        if (data.len != 4) return null;
        return std.mem.readInt(u32, data[0..4], .big);
    }
};

/// 编码 DHCPv4 报文（固定头 + magic cookie + 选项）。
///
/// 不自动追加 END 选项，以对齐原版调用方逐项构造的选项字节。
pub fn encode(
    allocator: std.mem.Allocator,
    header: Header,
    options: []const Option,
) err.Error![]u8 {
    if (header.sname.len > 63 or header.file.len > 127) {
        return err.Error.InvalidParameter;
    }
    var options_len: usize = 0;
    for (options) |option| {
        if (option.code == 0 or option.code == 255) {
            if (option.data.len != 0) return err.Error.InvalidParameter;
            options_len += 1;
        } else {
            if (option.data.len > 255) return err.Error.InvalidParameter;
            options_len += 2 + option.data.len;
        }
    }
    const total = std.math.add(
        usize,
        min_wire_len,
        options_len,
    ) catch return err.Error.InvalidParameter;
    const bytes = allocator.alloc(u8, total) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    @memset(bytes, 0);

    bytes[0] = header.opcode.asU8();
    bytes[1] = 1;
    bytes[2] = 6;
    bytes[3] = header.hops;
    std.mem.writeInt(u32, bytes[4..8], header.xid, .big);
    std.mem.writeInt(u16, bytes[8..10], header.secs, .big);
    std.mem.writeInt(u16, bytes[10..12], header.flags, .big);
    @memcpy(bytes[12..16], &header.client_ip.octets);
    @memcpy(bytes[16..20], &header.your_ip.octets);
    @memcpy(bytes[20..24], &header.server_ip.octets);
    @memcpy(bytes[24..28], &header.agent_ip.octets);
    @memcpy(bytes[28..34], &header.client_ethernet.octets);
    @memcpy(bytes[44 .. 44 + header.sname.len], header.sname);
    @memcpy(bytes[108 .. 108 + header.file.len], header.file);
    @memcpy(bytes[236..240], &magic_cookie);

    var cursor: usize = min_wire_len;
    for (options) |option| {
        bytes[cursor] = option.code;
        cursor += 1;
        if (option.code == 0 or option.code == 255) continue;
        bytes[cursor] = @intCast(option.data.len);
        cursor += 1;
        @memcpy(bytes[cursor .. cursor + option.data.len], option.data);
        cursor += option.data.len;
    }
    return bytes;
}

/// 解码 DHCPv4 报文。
///
/// 支持带或不带 magic cookie 的 236 字节头；选项数据切片借用输入报文。
pub fn decode(
    allocator: std.mem.Allocator,
    packet: []const u8,
) err.Error!DecodedPacket {
    if (packet.len < header_wire_len) return err.Error.InvalidParameter;
    if (packet[1] != 1 or packet[2] != 6) return err.Error.InvalidParameter;

    const sname_end = std.mem.indexOfScalar(
        u8,
        packet[44..108],
        0,
    ) orelse return err.Error.InvalidParameter;
    const file_end = std.mem.indexOfScalar(
        u8,
        packet[108..236],
        0,
    ) orelse return err.Error.InvalidParameter;

    var cursor: usize = header_wire_len;
    if (packet.len >= min_wire_len and
        std.mem.eql(u8, packet[236..240], &magic_cookie))
    {
        cursor = min_wire_len;
    }

    var options: std.ArrayList(Option) = .empty;
    errdefer options.deinit(allocator);
    while (cursor < packet.len) {
        const code = packet[cursor];
        cursor += 1;
        if (code == 0) continue;
        if (code == 255) break;
        if (cursor >= packet.len) return err.Error.InvalidParameter;
        const length = packet[cursor];
        cursor += 1;
        if (@as(usize, length) > packet.len - cursor) {
            return err.Error.InvalidParameter;
        }
        options.append(allocator, .{
            .code = code,
            .data = packet[cursor .. cursor + length],
        }) catch return err.Error.OutOfMemory;
        cursor += length;
    }

    return .{
        .header = .{
            .opcode = Opcode.fromU8(packet[0]),
            .hops = packet[3],
            .xid = std.mem.readInt(u32, packet[4..8], .big),
            .secs = std.mem.readInt(u16, packet[8..10], .big),
            .flags = std.mem.readInt(u16, packet[10..12], .big),
            .client_ip = Ipv4Address.fromBytes(packet[12..16].*),
            .your_ip = Ipv4Address.fromBytes(packet[16..20].*),
            .server_ip = Ipv4Address.fromBytes(packet[20..24].*),
            .agent_ip = Ipv4Address.fromBytes(packet[24..28].*),
            .client_ethernet = EthernetAddress.fromBytes(packet[28..34].*),
            .sname = packet[44 .. 44 + sname_end],
            .file = packet[108 .. 108 + file_end],
        },
        .options = options,
        .allocator = allocator,
    };
}

/// 原版候选 DHCP 参数请求列表（option 55）。
pub const parameter_request_list = [_]u8{
    1,  3,  4,  5,  6,  7,  9,  12, 15, 28, 31, 33, 40,
    41, 51, 58, 59, 64, 65, 66, 69, 70, 71, 72, 74,
};

/// 将 DHCP 报文格式化为可读文本（含选项摘要）。
pub fn formatPacket(
    allocator: std.mem.Allocator,
    packet: []const u8,
) err.Error![]u8 {
    var decoded = try decode(allocator, packet);
    defer decoded.deinit();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "DHCP op={s} hops={d} xid=0x{X:0>8} secs={d} flags=0x{X:0>4}\n",
        .{
            opcodeText(decoded.header.opcode),
            decoded.header.hops,
            decoded.header.xid,
            decoded.header.secs,
            decoded.header.flags,
        },
    );
    try out.appendSlice(allocator, "  client=");
    try appendIpv4(allocator, &out, decoded.header.client_ip);
    try out.appendSlice(allocator, " your=");
    try appendIpv4(allocator, &out, decoded.header.your_ip);
    try out.appendSlice(allocator, " server=");
    try appendIpv4(allocator, &out, decoded.header.server_ip);
    try out.appendSlice(allocator, " agent=");
    try appendIpv4(allocator, &out, decoded.header.agent_ip);
    const client_ethernet_text = decoded.header.client_ethernet.textAlloc(
        allocator,
    ) catch return err.Error.OutOfMemory;
    defer allocator.free(client_ethernet_text);
    try out.print(
        allocator,
        " clienteth={s}\n",
        .{client_ethernet_text},
    );

    for (decoded.options.items) |option| {
        try appendOptionText(allocator, &out, option);
    }
    return out.toOwnedSlice(allocator);
}

fn appendOptionText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option: Option,
) err.Error!void {
    try out.print(allocator, "  option {d}", .{option.code});
    switch (option.code) {
        53 => {
            try out.appendSlice(allocator, " message-type=");
            if (option.data.len == 1) {
                const message_type = MessageType.fromU8(option.data[0]);
                try out.appendSlice(
                    allocator,
                    messageTypeText(message_type),
                );
            } else {
                try appendHex(allocator, out, option.data);
            }
        },
        1, 28, 50, 54 => {
            try out.appendSlice(allocator, " ip=");
            if (option.data.len == 4) {
                try appendIpv4(
                    allocator,
                    out,
                    Ipv4Address.fromBytes(option.data[0..4].*),
                );
            } else {
                try appendHex(allocator, out, option.data);
            }
        },
        3, 4, 5, 6, 7, 9, 41, 42, 44, 45, 65, 66, 69, 70, 71, 72, 74 => {
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, ipArrayLabel(option.code));
            try out.append(allocator, '=');
            try appendIpv4Array(allocator, out, option.data);
        },
        51, 58, 59 => {
            try out.appendSlice(allocator, " seconds=");
            if (option.data.len == 4) {
                try out.print(
                    allocator,
                    "{d}",
                    .{std.mem.readInt(u32, option.data[0..4], .big)},
                );
            } else {
                try appendHex(allocator, out, option.data);
            }
        },
        55 => {
            try out.appendSlice(allocator, " requested=");
            for (option.data, 0..) |code, index| {
                if (index != 0) try out.append(allocator, ',');
                try out.print(allocator, "{d}", .{code});
            }
        },
        61 => {
            try out.appendSlice(allocator, " client-id=");
            try appendHex(allocator, out, option.data);
        },
        else => {
            try out.appendSlice(allocator, " data=");
            try appendHex(allocator, out, option.data);
        },
    }
    try out.append(allocator, '\n');
}

fn appendIpv4(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    address: Ipv4Address,
) err.Error!void {
    const text = address.textAlloc(allocator) catch
        return err.Error.OutOfMemory;
    defer allocator.free(text);
    try out.appendSlice(allocator, text);
}

fn appendIpv4Array(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    bytes: []const u8,
) err.Error!void {
    if (bytes.len == 0 or bytes.len % 4 != 0) {
        try appendHex(allocator, out, bytes);
        return;
    }
    var offset: usize = 0;
    while (offset < bytes.len) : (offset += 4) {
        if (offset != 0) try out.append(allocator, ',');
        try appendIpv4(
            allocator,
            out,
            Ipv4Address.fromBytes(bytes[offset..][0..4].*),
        );
    }
}

fn ipArrayLabel(code: u8) []const u8 {
    return switch (code) {
        3 => "gateways",
        4 => "time-servers",
        5 => "name-servers",
        6 => "dns",
        7 => "log-servers",
        9 => "lpr-servers",
        41 => "nis-servers",
        42 => "ntp-servers",
        44 => "netbios-ns",
        45 => "netbios-dd",
        65 => "nis+-servers",
        66 => "tftp-servers",
        69 => "smtp-servers",
        70 => "pop3-servers",
        71 => "nntp-servers",
        72 => "www-servers",
        74 => "irc-servers",
        else => "ip-list",
    };
}

fn appendHex(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    bytes: []const u8,
) err.Error!void {
    const hex = "0123456789abcdef";
    for (bytes) |byte| {
        try out.append(allocator, hex[byte >> 4]);
        try out.append(allocator, hex[byte & 0x0F]);
    }
}

fn opcodeText(opcode: Opcode) []const u8 {
    return switch (opcode) {
        .request => "request",
        .reply => "reply",
        .unknown => "unknown",
    };
}

fn messageTypeText(message_type: MessageType) []const u8 {
    return switch (message_type) {
        .discover => "discover",
        .offer => "offer",
        .request => "request",
        .decline => "decline",
        .ack => "ack",
        .nak => "nak",
        .release => "release",
        .inform => "inform",
        .other => "other",
    };
}

test "dhcp_packet_roundtrip_options" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const discover_type: MessageType = .discover;
    const message_type = [_]u8{discover_type.asU8()};
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_mac.octets);
    const options = [_]Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 61, .data = &client_id },
        .{ .code = 55, .data = &parameter_request_list },
        .{ .code = 255, .data = &.{} },
    };
    const bytes = try encode(allocator, .{
        .xid = 0x12345678,
        .client_ethernet = client_mac,
    }, &options);
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 240 + 3 + 9 + 27 + 1), bytes.len);
    try std.testing.expectEqualSlices(u8, &magic_cookie, bytes[236..240]);

    var decoded = try decode(allocator, bytes);
    defer decoded.deinit();
    try std.testing.expectEqual(Opcode.request, decoded.header.opcode);
    try std.testing.expectEqual(@as(u32, 0x12345678), decoded.header.xid);
    try std.testing.expect(decoded.header.client_ethernet.eql(client_mac));
    try std.testing.expect(decoded.messageType().?.eql(.discover));
    try std.testing.expectEqualSlices(
        u8,
        &client_id,
        decoded.findOption(61).?,
    );
}
