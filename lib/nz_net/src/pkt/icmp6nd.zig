//! ICMPv6 Neighbor Discovery 选项编解码（RFC 2461 / netwib `icmp6nd.*`）。
//!
//! 支持 netwib 定义的 5 种选项：source/destination link-layer address、
//! prefix information、redirected header 与 MTU。选项总长按 8 字节单位
//! 校验；Redirected Header 的坏 IP 包按上游语义只保留完整的 8 字节单元。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("../net/ethernet.zig");
const ip = @import("../net/ip.zig");

const EthernetAddress = ethernet.EthernetAddress;
const Ipv6Address = ip.Ipv6Address;

/// Neighbor Discovery 选项类型编号。
pub const OptionType = enum(u8) {
    source_link_layer = 1,
    destination_link_layer = 2,
    prefix_information = 3,
    redirected_header = 4,
    mtu = 5,

    /// 从线上类型字节解析；未知类型返回 null。
    pub fn fromU8(value: u8) ?OptionType {
        return switch (value) {
            1 => .source_link_layer,
            2 => .destination_link_layer,
            3 => .prefix_information,
            4 => .redirected_header,
            5 => .mtu,
            else => null,
        };
    }
};

/// Prefix Information 字段。
pub const PrefixInformation = struct {
    prefix_length: u8 = 0,
    on_link: bool = false,
    autonomous: bool = false,
    reserved1: u8 = 0,
    valid_lifetime: u32 = 0,
    preferred_lifetime: u32 = 0,
    reserved2: u32 = 0,
    prefix: Ipv6Address = Ipv6Address.zero(),
};

/// Redirected Header 字段；`bad_ip_packet` 借用输入或由调用方持有。
pub const RedirectedHeader = struct {
    reserved1: u16 = 0,
    reserved2: u32 = 0,
    bad_ip_packet: []const u8 = &.{},
};

/// MTU 字段。
pub const Mtu = struct {
    reserved: u16 = 0,
    mtu: u32 = 0,
};

/// 一条已解析的 Neighbor Discovery 选项。
pub const Option = union(enum) {
    source_link_layer: EthernetAddress,
    destination_link_layer: EthernetAddress,
    prefix_information: PrefixInformation,
    redirected_header: RedirectedHeader,
    mtu: Mtu,

    /// 返回选项类型。
    pub fn kind(self: Option) OptionType {
        return switch (self) {
            .source_link_layer => .source_link_layer,
            .destination_link_layer => .destination_link_layer,
            .prefix_information => .prefix_information,
            .redirected_header => .redirected_header,
            .mtu => .mtu,
        };
    }

    /// 按上游 `netwib_icmp6nd_initdefault` 构造全零默认值。
    pub fn initDefault(option_type: OptionType) Option {
        return switch (option_type) {
            .source_link_layer => .{
                .source_link_layer = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
            },
            .destination_link_layer => .{
                .destination_link_layer = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
            },
            .prefix_information => .{ .prefix_information = .{} },
            .redirected_header => .{ .redirected_header = .{} },
            .mtu => .{ .mtu = .{} },
        };
    }

    /// 编码为线上字节；调用方拥有结果。
    ///
    /// Redirected Header 的 `bad_ip_packet` 按 8 字节向下取整，与上游
    /// `netwib_ip64bits_init_ippkt` 后按选项单元裁剪的行为一致；总长超过
    /// 255 个 8 字节单元时返回 `InvalidParameter`。
    pub fn encode(self: Option, allocator: std.mem.Allocator) err.Error![]u8 {
        return switch (self) {
            .source_link_layer => |address| encodeLink(
                allocator,
                .source_link_layer,
                address,
            ),
            .destination_link_layer => |address| encodeLink(
                allocator,
                .destination_link_layer,
                address,
            ),
            .prefix_information => |value| encodePrefix(allocator, value),
            .redirected_header => |value| encodeRedirect(allocator, value),
            .mtu => |value| encodeMtu(allocator, value),
        };
    }
};

/// 解码结果；`option` 中重定向坏包切片的寿命等同输入字节。
pub const DecodedOption = struct {
    option: Option,
    length: usize,
};

/// 解码一条选项并返回其总长。
pub fn decode(bytes: []const u8) err.Error!DecodedOption {
    if (bytes.len < 2) return err.Error.InvalidParameter;
    const kind = OptionType.fromU8(bytes[0]) orelse
        return err.Error.NotImplemented;
    const units = bytes[1];
    if (units == 0) return err.Error.InvalidParameter;
    const total_length = @as(usize, units) * 8;
    if (total_length > bytes.len) return err.Error.InvalidParameter;
    const option_bytes = bytes[0..total_length];

    const option: Option = switch (kind) {
        .source_link_layer, .destination_link_layer => blk: {
            if (total_length != 8) return err.Error.InvalidParameter;
            const address = EthernetAddress.fromBytes(
                option_bytes[2..8].*,
            );
            break :blk if (kind == .source_link_layer)
                .{ .source_link_layer = address }
            else
                .{ .destination_link_layer = address };
        },
        .prefix_information => blk: {
            if (total_length != 32) return err.Error.InvalidParameter;
            const flags = option_bytes[3];
            break :blk .{ .prefix_information = .{
                .prefix_length = option_bytes[2],
                .on_link = flags & 0x80 != 0,
                .autonomous = flags & 0x40 != 0,
                .reserved1 = flags & 0x3F,
                .valid_lifetime = std.mem.readInt(
                    u32,
                    option_bytes[4..8],
                    .big,
                ),
                .preferred_lifetime = std.mem.readInt(
                    u32,
                    option_bytes[8..12],
                    .big,
                ),
                .reserved2 = std.mem.readInt(
                    u32,
                    option_bytes[12..16],
                    .big,
                ),
                .prefix = Ipv6Address.fromBytes(option_bytes[16..32].*),
            } };
        },
        .redirected_header => .{ .redirected_header = .{
            .reserved1 = std.mem.readInt(u16, option_bytes[2..4], .big),
            .reserved2 = std.mem.readInt(u32, option_bytes[4..8], .big),
            .bad_ip_packet = option_bytes[8..],
        } },
        .mtu => blk: {
            if (total_length != 8) return err.Error.InvalidParameter;
            break :blk .{ .mtu = .{
                .reserved = std.mem.readInt(
                    u16,
                    option_bytes[2..4],
                    .big,
                ),
                .mtu = std.mem.readInt(u32, option_bytes[4..8], .big),
            } };
        },
    };
    return .{ .option = option, .length = total_length };
}

/// 遍历一段连续 ND options；末尾恰好耗尽时返回 null。
pub const Iterator = struct {
    bytes: []const u8,
    offset: usize = 0,

    /// 解析下一条选项；任一条畸形即返回错误且不推进。
    pub fn next(self: *Iterator) err.Error!?DecodedOption {
        if (self.offset >= self.bytes.len) return null;
        const decoded = try decode(self.bytes[self.offset..]);
        self.offset += decoded.length;
        return decoded;
    }
};

/// 从选项字节切片创建迭代器。
pub fn iterator(bytes: []const u8) Iterator {
    return .{ .bytes = bytes };
}

fn encodeLink(
    allocator: std.mem.Allocator,
    kind: OptionType,
    address: EthernetAddress,
) err.Error![]u8 {
    const bytes = allocator.alloc(u8, 8) catch return err.Error.OutOfMemory;
    bytes[0] = @backingInt(kind);
    bytes[1] = 1;
    @memcpy(bytes[2..8], &address.octets);
    return bytes;
}

fn encodePrefix(
    allocator: std.mem.Allocator,
    value: PrefixInformation,
) err.Error![]u8 {
    const bytes = allocator.alloc(u8, 32) catch return err.Error.OutOfMemory;
    @memset(bytes, 0);
    bytes[0] = @backingInt(OptionType.prefix_information);
    bytes[1] = 4;
    bytes[2] = value.prefix_length;
    bytes[3] = (value.reserved1 & 0x3F) |
        (if (value.on_link) @as(u8, 0x80) else 0) |
        (if (value.autonomous) @as(u8, 0x40) else 0);
    std.mem.writeInt(u32, bytes[4..8], value.valid_lifetime, .big);
    std.mem.writeInt(u32, bytes[8..12], value.preferred_lifetime, .big);
    std.mem.writeInt(u32, bytes[12..16], value.reserved2, .big);
    @memcpy(bytes[16..32], &value.prefix.octets);
    return bytes;
}

fn encodeRedirect(
    allocator: std.mem.Allocator,
    value: RedirectedHeader,
) err.Error![]u8 {
    const included_len = (value.bad_ip_packet.len / 8) * 8;
    const total_length = std.math.add(usize, 8, included_len) catch
        return err.Error.InvalidParameter;
    if (total_length / 8 > std.math.maxInt(u8)) {
        return err.Error.InvalidParameter;
    }
    const bytes = allocator.alloc(u8, total_length) catch
        return err.Error.OutOfMemory;
    bytes[0] = @backingInt(OptionType.redirected_header);
    bytes[1] = @intCast(total_length / 8);
    std.mem.writeInt(u16, bytes[2..4], value.reserved1, .big);
    std.mem.writeInt(u32, bytes[4..8], value.reserved2, .big);
    @memcpy(bytes[8..], value.bad_ip_packet[0..included_len]);
    return bytes;
}

fn encodeMtu(
    allocator: std.mem.Allocator,
    value: Mtu,
) err.Error![]u8 {
    const bytes = allocator.alloc(u8, 8) catch return err.Error.OutOfMemory;
    bytes[0] = @backingInt(OptionType.mtu);
    bytes[1] = 1;
    std.mem.writeInt(u16, bytes[2..4], value.reserved, .big);
    std.mem.writeInt(u32, bytes[4..8], value.mtu, .big);
    return bytes;
}

test "icmp6nd_init_defaults" {
    const allocator = std.testing.allocator;
    const kinds = [_]OptionType{
        .source_link_layer,
        .destination_link_layer,
        .prefix_information,
        .redirected_header,
        .mtu,
    };
    for (kinds) |option_type| {
        const option = Option.initDefault(option_type);
        const bytes = try option.encode(allocator);
        defer allocator.free(bytes);
        const expected_len: usize = if (option_type == .prefix_information)
            32
        else
            8;
        try std.testing.expectEqual(expected_len, bytes.len);
        try std.testing.expectEqual(@backingInt(option_type), bytes[0]);
        try std.testing.expectEqual(@as(u8, @intCast(expected_len / 8)), bytes[1]);
        for (bytes[2..]) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    }
}

test "icmp6nd_all_five_options_roundtrip" {
    const allocator = std.testing.allocator;
    const source_mac = EthernetAddress.fromBytes(.{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    });
    const destination_mac = EthernetAddress.fromBytes(.{
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    });
    const prefix = Ipv6Address.fromBytes(.{
        0x20, 0x01, 0x0d, 0xb8, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    });
    const options = [_]Option{
        .{ .source_link_layer = source_mac },
        .{ .destination_link_layer = destination_mac },
        .{ .prefix_information = .{
            .prefix_length = 64,
            .on_link = true,
            .autonomous = true,
            .reserved1 = 0x15,
            .valid_lifetime = 0x11223344,
            .preferred_lifetime = 0x55667788,
            .reserved2 = 0x99aabbcc,
            .prefix = prefix,
        } },
        .{ .redirected_header = .{
            .reserved1 = 0x1234,
            .reserved2 = 0x56789abc,
            .bad_ip_packet = "0123456789abcdef",
        } },
        .{ .mtu = .{
            .reserved = 0xabcd,
            .mtu = 1500,
        } },
    };

    for (options) |option| {
        const bytes = try option.encode(allocator);
        defer allocator.free(bytes);
        const decoded = try decode(bytes);
        try std.testing.expectEqual(bytes.len, decoded.length);
        try std.testing.expectEqual(option.kind(), decoded.option.kind());
        switch (option) {
            .source_link_layer => |address| try std.testing.expect(
                decoded.option.source_link_layer.eql(address),
            ),
            .destination_link_layer => |address| try std.testing.expect(
                decoded.option.destination_link_layer.eql(address),
            ),
            .prefix_information => |value| {
                const actual = decoded.option.prefix_information;
                try std.testing.expectEqual(value.prefix_length, actual.prefix_length);
                try std.testing.expectEqual(value.on_link, actual.on_link);
                try std.testing.expectEqual(value.autonomous, actual.autonomous);
                try std.testing.expectEqual(value.reserved1, actual.reserved1);
                try std.testing.expectEqual(
                    value.valid_lifetime,
                    actual.valid_lifetime,
                );
                try std.testing.expectEqual(
                    value.preferred_lifetime,
                    actual.preferred_lifetime,
                );
                try std.testing.expectEqual(value.reserved2, actual.reserved2);
                try std.testing.expect(actual.prefix.eql(value.prefix));
            },
            .redirected_header => |value| {
                const actual = decoded.option.redirected_header;
                try std.testing.expectEqual(value.reserved1, actual.reserved1);
                try std.testing.expectEqual(value.reserved2, actual.reserved2);
                try std.testing.expectEqualStrings(
                    value.bad_ip_packet,
                    actual.bad_ip_packet,
                );
            },
            .mtu => |value| {
                try std.testing.expectEqual(value.reserved, decoded.option.mtu.reserved);
                try std.testing.expectEqual(value.mtu, decoded.option.mtu.mtu);
            },
        }
    }
}

test "icmp6nd_iterator_and_redirect_truncation" {
    const allocator = std.testing.allocator;
    const source = Option{ .source_link_layer = EthernetAddress.fromBytes(.{
        1, 2, 3, 4, 5, 6,
    }) };
    const redirect = Option{ .redirected_header = .{
        .reserved1 = 0x0102,
        .reserved2 = 0x03040506,
        .bad_ip_packet = "abcdefghijk",
    } };
    const mtu = Option{ .mtu = .{ .reserved = 0, .mtu = 1280 } };

    const first = try source.encode(allocator);
    defer allocator.free(first);
    const second = try redirect.encode(allocator);
    defer allocator.free(second);
    const third = try mtu.encode(allocator);
    defer allocator.free(third);
    try std.testing.expectEqual(@as(usize, 16), second.len);

    const joined = try std.mem.concat(
        allocator,
        u8,
        &.{ first, second, third },
    );
    defer allocator.free(joined);
    var options = iterator(joined);
    const decoded_first = (try options.next()).?;
    try std.testing.expectEqual(OptionType.source_link_layer, decoded_first.option.kind());
    const decoded_second = (try options.next()).?;
    try std.testing.expectEqualStrings(
        "abcdefgh",
        decoded_second.option.redirected_header.bad_ip_packet,
    );
    const decoded_third = (try options.next()).?;
    try std.testing.expectEqual(@as(u32, 1280), decoded_third.option.mtu.mtu);
    try std.testing.expect((try options.next()) == null);
}

test "icmp6nd_rejects_malformed_options" {
    const short = [_]u8{1};
    try std.testing.expectError(err.Error.InvalidParameter, decode(&short));

    const zero_length = [_]u8{ 1, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&zero_length),
    );

    const truncated = [_]u8{ 1, 1, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&truncated),
    );

    const wrong_link_length = [_]u8{ 1, 2, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&wrong_link_length),
    );

    const wrong_prefix_length = [_]u8{ 3, 1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&wrong_prefix_length),
    );

    const unsupported = [_]u8{ 6, 1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.NotImplemented,
        decode(&unsupported),
    );
}
