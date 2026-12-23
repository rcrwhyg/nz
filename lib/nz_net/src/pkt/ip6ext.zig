//! IPv6 扩展头类型化编解码与 array 展示（netwib `pkt/ip6ext.*`）。
//!
//! 支持 Hop-by-Hop、Destination Options、Routing、Fragment 与 Authentication
//! Header。长度字段沿用 netwib：0/43/60 为 `8 * byte[1]`，Fragment 固定
//! 8 字节，AH 为 `4 * byte[1] + 8`。

const std = @import("std");
const err = @import("../err.zig");
const ipv6 = @import("ipv6.zig");

/// 已支持的 IPv6 扩展头类型。
pub const ExtensionKind = enum(u8) {
    hop_by_hop = 0,
    routing = 43,
    fragment = 44,
    authentication = 51,
    destination_options = 60,

    /// 从协议号解析；未知值返回 null。
    pub fn fromU8(value: u8) ?ExtensionKind {
        return switch (value) {
            0 => .hop_by_hop,
            43 => .routing,
            44 => .fragment,
            51 => .authentication,
            60 => .destination_options,
            else => null,
        };
    }
};

/// Hop-by-Hop / Destination Options 载荷；保持原始选项字节及填充。
pub const Options = struct {
    next_header: u8 = 59,
    data: []const u8 = &.{},
};

/// Routing 扩展头。
pub const Routing = struct {
    next_header: u8 = 59,
    routing_type: u8 = 0,
    segments_left: u8 = 0,
    /// 首 4 字节之后的数据；上游默认保留 4 字节零。
    data: []const u8 = &.{},
};

/// Fragment 扩展头。
pub const Fragment = struct {
    next_header: u8 = 59,
    fragment_offset: u16 = 0,
    reserved1: bool = false,
    reserved2: bool = false,
    more_fragments: bool = false,
    identification: u32 = 1,
};

/// Authentication Header。
pub const Authentication = struct {
    next_header: u8 = 59,
    reserved: u16 = 0,
    spi: u32 = 0,
    sequence_number: u32 = 0,
    data: []const u8 = &.{},
};

/// 单个 IPv6 扩展头。
pub const ExtensionHeader = union(enum) {
    hop_by_hop: Options,
    destination_options: Options,
    routing: Routing,
    fragment: Fragment,
    authentication: Authentication,

    /// 返回扩展头类型。
    pub fn kind(self: ExtensionHeader) ExtensionKind {
        return switch (self) {
            .hop_by_hop => .hop_by_hop,
            .destination_options => .destination_options,
            .routing => .routing,
            .fragment => .fragment,
            .authentication => .authentication,
        };
    }

    /// 下一头协议号。
    pub fn nextHeader(self: ExtensionHeader) u8 {
        return switch (self) {
            .hop_by_hop => |value| value.next_header,
            .destination_options => |value| value.next_header,
            .routing => |value| value.next_header,
            .fragment => |value| value.next_header,
            .authentication => |value| value.next_header,
        };
    }

    /// 按上游默认值构造扩展头；非目标协议返回 `InvalidParameter`。
    pub fn initDefault(protocol: u8) err.Error!ExtensionHeader {
        const extension_kind = ExtensionKind.fromU8(protocol) orelse
            return err.Error.InvalidParameter;
        return switch (extension_kind) {
            .hop_by_hop => .{ .hop_by_hop = .{} },
            .destination_options => .{ .destination_options = .{} },
            .routing => .{ .routing = .{} },
            .fragment => .{ .fragment = .{} },
            .authentication => .{ .authentication = .{} },
        };
    }

    /// 编码为线上扩展头；调用方拥有结果。
    pub fn encode(
        self: ExtensionHeader,
        allocator: std.mem.Allocator,
    ) err.Error![]u8 {
        return switch (self) {
            .hop_by_hop => |value| encodeOptions(
                allocator,
                value,
            ),
            .destination_options => |value| encodeOptions(
                allocator,
                value,
            ),
            .routing => |value| encodeRouting(allocator, value),
            .fragment => |value| encodeFragment(allocator, value),
            .authentication => |value| encodeAuthentication(allocator, value),
        };
    }

    /// 格式化为 netwox array 风格文本（含尾换行）。
    pub fn formatArray(
        self: ExtensionHeader,
        allocator: std.mem.Allocator,
    ) err.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try appendTitle(allocator, &out, switch (self) {
            .hop_by_hop => "IP6 Hop-by-Hop options",
            .destination_options => "IP6 Destination options",
            .routing => "IP6 Routing",
            .fragment => "IP6 Fragment",
            .authentication => "IP6 Authentication Header",
        });
        var line: std.ArrayList(u8) = .empty;
        defer line.deinit(allocator);
        switch (self) {
            .hop_by_hop, .destination_options => |value| {
                try line.print(
                    allocator,
                    " next header=0x{X:0>2} hdr ext len={d}",
                    .{
                        value.next_header,
                        encodedOptionUnits(value.data),
                    },
                );
                try appendBoxLine(allocator, &out, line.items);
                try appendDataLines(allocator, &out, "options", value.data);
            },
            .routing => |value| {
                try line.print(
                    allocator,
                    " next header=0x{X:0>2} hdr ext len={d} routing type=0x{X:0>2}",
                    .{
                        value.next_header,
                        encodedRoutingUnits(value.data),
                        value.routing_type,
                    },
                );
                try appendBoxLine(allocator, &out, line.items);
                line.clearRetainingCapacity();
                try line.print(
                    allocator,
                    " segments left={d}",
                    .{value.segments_left},
                );
                try appendBoxLine(allocator, &out, line.items);
                try appendDataLines(allocator, &out, "data", value.data);
            },
            .fragment => |value| {
                try line.print(
                    allocator,
                    " next header=0x{X:0>2} reserved={d} fragment offset={d} flags={s}",
                    .{
                        value.next_header,
                        @as(u8, 0),
                        value.fragment_offset,
                        fragmentFlagsText(value),
                    },
                );
                try appendBoxLine(allocator, &out, line.items);
                line.clearRetainingCapacity();
                try line.print(
                    allocator,
                    " identification=0x{X:0>8}",
                    .{value.identification},
                );
                try appendBoxLine(allocator, &out, line.items);
            },
            .authentication => |value| {
                try line.print(
                    allocator,
                    " next header=0x{X:0>2} payload len={d} reserved=0x{X:0>4}",
                    .{
                        value.next_header,
                        encodedAuthenticationPayloadLen(value.data),
                        value.reserved,
                    },
                );
                try appendBoxLine(allocator, &out, line.items);
                line.clearRetainingCapacity();
                try line.print(
                    allocator,
                    " spi=0x{X:0>8} sequence=0x{X:0>8}",
                    .{ value.spi, value.sequence_number },
                );
                try appendBoxLine(allocator, &out, line.items);
                try appendDataLines(allocator, &out, "data", value.data);
            },
        }
        try out.appendSlice(
            allocator,
            "|_______________________________________________________________|\n",
        );
        return out.toOwnedSlice(allocator);
    }
};

/// 解码结果；数据切片借用输入。
pub const DecodedExtension = struct {
    header: ExtensionHeader,
    length: usize,
};

/// 按协议号解码一个扩展头。
pub fn decode(
    protocol: u8,
    bytes: []const u8,
) err.Error!DecodedExtension {
    const kind = ExtensionKind.fromU8(protocol) orelse
        return err.Error.NotImplemented;
    const length = ipv6.extensionHeaderLength(protocol, bytes) catch
        return err.Error.InvalidParameter;
    if (kind == .authentication and length < 12) {
        return err.Error.InvalidParameter;
    }
    const raw = bytes[0..length];
    const header: ExtensionHeader = switch (kind) {
        .hop_by_hop => .{ .hop_by_hop = .{
            .next_header = raw[0],
            .data = raw[2..],
        } },
        .destination_options => .{ .destination_options = .{
            .next_header = raw[0],
            .data = raw[2..],
        } },
        .routing => .{ .routing = .{
            .next_header = raw[0],
            .routing_type = raw[2],
            .segments_left = raw[3],
            .data = raw[4..],
        } },
        .fragment => blk: {
            const flags = std.mem.readInt(u16, raw[2..4], .big);
            break :blk .{ .fragment = .{
                .next_header = raw[0],
                .fragment_offset = flags >> 3,
                .reserved1 = flags & 4 != 0,
                .reserved2 = flags & 2 != 0,
                .more_fragments = flags & 1 != 0,
                .identification = std.mem.readInt(u32, raw[4..8], .big),
            } };
        },
        .authentication => .{ .authentication = .{
            .next_header = raw[0],
            .reserved = std.mem.readInt(u16, raw[2..4], .big),
            .spi = std.mem.readInt(u32, raw[4..8], .big),
            .sequence_number = std.mem.readInt(u32, raw[8..12], .big),
            .data = raw[12..],
        } },
    };
    return .{ .header = header, .length = length };
}

/// 遍历连续 IPv6 扩展头，直到上层协议或非零分片偏移。
pub const Iterator = struct {
    bytes: []const u8,
    protocol: u8,
    offset: usize = 0,
    stopped: bool = false,

    /// 解析下一扩展头；耗尽、上层协议或已中止时返回 null。
    pub fn next(self: *Iterator) err.Error!?DecodedExtension {
        if (self.stopped or !ipv6.isExtensionHeader(self.protocol)) return null;
        if (self.offset >= self.bytes.len) return err.Error.InvalidParameter;
        const decoded = try decode(
            self.protocol,
            self.bytes[self.offset..],
        );
        self.offset += decoded.length;
        self.protocol = decoded.header.nextHeader();
        if (decoded.header == .fragment and
            decoded.header.fragment.fragment_offset != 0)
        {
            self.stopped = true;
        }
        return decoded;
    }
};

/// 从首个 next-header 与扩展字节创建迭代器。
pub fn iterator(first_next_header: u8, bytes: []const u8) Iterator {
    return .{ .bytes = bytes, .protocol = first_next_header };
}

/// 格式化整条 IPv6 扩展链；非扩展协议返回空文本。
pub fn formatChain(
    allocator: std.mem.Allocator,
    first_next_header: u8,
    bytes: []const u8,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var extensions = iterator(first_next_header, bytes);
    while (try extensions.next()) |extension| {
        const text = try extension.header.formatArray(allocator);
        defer allocator.free(text);
        try out.appendSlice(allocator, text);
    }
    return out.toOwnedSlice(allocator);
}

fn encodeOptions(
    allocator: std.mem.Allocator,
    value: Options,
) err.Error![]u8 {
    const raw_length = std.math.add(usize, 2, value.data.len) catch
        return err.Error.InvalidParameter;
    const units = (raw_length + 7) / 8;
    if (units == 0 or units > std.math.maxInt(u8)) {
        return err.Error.InvalidParameter;
    }
    const length = units * 8;
    const bytes = allocator.alloc(u8, length) catch return err.Error.OutOfMemory;
    @memset(bytes, 0);
    bytes[0] = value.next_header;
    bytes[1] = @intCast(units);
    @memcpy(bytes[2..raw_length], value.data);
    writePad(bytes[raw_length..]);
    return bytes;
}

fn encodeRouting(
    allocator: std.mem.Allocator,
    value: Routing,
) err.Error![]u8 {
    const raw_length = std.math.add(usize, 4, value.data.len) catch
        return err.Error.InvalidParameter;
    if (raw_length != 4 and raw_length % 8 != 0) {
        return err.Error.InvalidParameter;
    }
    const total_length = if (raw_length == 4) 8 else raw_length;
    if (total_length / 8 > std.math.maxInt(u8)) {
        return err.Error.InvalidParameter;
    }
    const bytes = allocator.alloc(u8, total_length) catch
        return err.Error.OutOfMemory;
    @memset(bytes, 0);
    bytes[0] = value.next_header;
    bytes[1] = @intCast(total_length / 8);
    bytes[2] = value.routing_type;
    bytes[3] = value.segments_left;
    if (value.data.len > 0) @memcpy(bytes[4..raw_length], value.data);
    return bytes;
}

fn encodeFragment(
    allocator: std.mem.Allocator,
    value: Fragment,
) err.Error![]u8 {
    if (value.fragment_offset > 0x1FFF) return err.Error.InvalidParameter;
    const bytes = allocator.alloc(u8, 8) catch return err.Error.OutOfMemory;
    bytes[0] = value.next_header;
    bytes[1] = 0;
    const flags: u16 = (value.fragment_offset << 3) |
        (if (value.reserved1) @as(u16, 0x04) else 0) |
        (if (value.reserved2) @as(u16, 0x02) else 0) |
        (if (value.more_fragments) @as(u16, 1) else 0);
    std.mem.writeInt(u16, bytes[2..4], flags, .big);
    std.mem.writeInt(u32, bytes[4..8], value.identification, .big);
    return bytes;
}

fn encodeAuthentication(
    allocator: std.mem.Allocator,
    value: Authentication,
) err.Error![]u8 {
    const exact_length = std.math.add(usize, 12, value.data.len) catch
        return err.Error.InvalidParameter;
    if (exact_length % 4 != 0) return err.Error.InvalidParameter;
    const payload_length = exact_length / 4 - 2;
    if (payload_length > std.math.maxInt(u8)) {
        return err.Error.InvalidParameter;
    }
    const bytes = allocator.alloc(u8, exact_length) catch
        return err.Error.OutOfMemory;
    bytes[0] = value.next_header;
    bytes[1] = @intCast(payload_length);
    std.mem.writeInt(u16, bytes[2..4], value.reserved, .big);
    std.mem.writeInt(u32, bytes[4..8], value.spi, .big);
    std.mem.writeInt(u32, bytes[8..12], value.sequence_number, .big);
    if (value.data.len > 0) @memcpy(bytes[12..], value.data);
    return bytes;
}

fn writePad(destination: []u8) void {
    switch (destination.len) {
        0 => {},
        1 => destination[0] = 0,
        else => {
            destination[0] = 1;
            destination[1] = @intCast(destination.len - 2);
            @memset(destination[2..], 0);
        },
    }
}

fn encodedOptionUnits(data: []const u8) usize {
    return (2 + data.len + 7) / 8;
}

fn encodedRoutingUnits(data: []const u8) usize {
    const raw_length = 4 + data.len;
    return if (raw_length == 4) 1 else raw_length / 8;
}

fn encodedAuthenticationPayloadLen(data: []const u8) usize {
    return (12 + data.len) / 4 - 2;
}

fn fragmentFlagsText(value: Fragment) []const u8 {
    const index: usize =
        (@as(usize, @intFromBool(value.reserved1)) << 2) |
        (@as(usize, @intFromBool(value.reserved2)) << 1) |
        @as(usize, @intFromBool(value.more_fragments));
    const labels = [_][]const u8{
        "000", "001", "010", "011",
        "100", "101", "110", "111",
    };
    return labels[index];
}

fn appendTitle(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    title: []const u8,
) err.Error!void {
    try out.appendSlice(allocator, title);
    var width = title.len;
    while (width < 64) : (width += 1) try out.append(allocator, '_');
    try out.appendSlice(allocator, ".\n");
}

fn appendDataLines(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    label: []const u8,
    data: []const u8,
) err.Error!void {
    if (data.len == 0) return;
    var offset: usize = 0;
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    while (offset < data.len) {
        const end = @min(offset + 16, data.len);
        line.clearRetainingCapacity();
        if (offset == 0) {
            try line.print(allocator, " {s}=", .{label});
        } else {
            try line.appendSlice(allocator, "                    ");
        }
        for (data[offset..end], 0..) |byte, index| {
            if (index > 0) try line.append(allocator, ' ');
            try line.print(allocator, "{X:0>2}", .{byte});
        }
        try appendBoxLine(allocator, out, line.items);
        offset = end;
    }
}

fn appendBoxLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    detail: []const u8,
) err.Error!void {
    try out.append(allocator, '|');
    try out.appendSlice(allocator, detail);
    var width = detail.len;
    while (width < 63) : (width += 1) try out.append(allocator, ' ');
    try out.appendSlice(allocator, "|\n");
}

test "ipv6_ext_all_header_types_roundtrip" {
    const allocator = std.testing.allocator;
    const headers = [_]ExtensionHeader{
        .{ .hop_by_hop = .{
            .next_header = 43,
            .data = &.{ 0x01, 2, 0, 0 },
        } },
        .{ .destination_options = .{
            .next_header = 17,
            .data = &.{ 0x01, 4, 0, 0, 0, 0 },
        } },
        .{ .routing = .{
            .next_header = 44,
            .routing_type = 2,
            .segments_left = 1,
            .data = &.{ 0, 0, 0, 0 },
        } },
        .{ .fragment = .{
            .next_header = 6,
            .fragment_offset = 0x123,
            .reserved1 = true,
            .reserved2 = false,
            .more_fragments = true,
            .identification = 0x89abcdef,
        } },
        .{ .authentication = .{
            .next_header = 17,
            .reserved = 0x1234,
            .spi = 0xdeadbeef,
            .sequence_number = 0x01020304,
            .data = &.{ 0xaa, 0xbb, 0xcc, 0xdd },
        } },
    };
    for (headers) |header| {
        const bytes = try header.encode(allocator);
        defer allocator.free(bytes);
        const decoded = try decode(@backingInt(header.kind()), bytes);
        try std.testing.expectEqual(bytes.len, decoded.length);
        try std.testing.expectEqual(header.kind(), decoded.header.kind());
        try std.testing.expectEqual(header.nextHeader(), decoded.header.nextHeader());
        if (header == .fragment) {
            const expected = header.fragment;
            const actual = decoded.header.fragment;
            try std.testing.expectEqual(expected.fragment_offset, actual.fragment_offset);
            try std.testing.expectEqual(expected.reserved1, actual.reserved1);
            try std.testing.expectEqual(expected.reserved2, actual.reserved2);
            try std.testing.expectEqual(expected.more_fragments, actual.more_fragments);
            try std.testing.expectEqual(expected.identification, actual.identification);
        }
        const reencoded = try decoded.header.encode(allocator);
        defer allocator.free(reencoded);
        try std.testing.expectEqualSlices(u8, bytes, reencoded);
    }
}

test "ipv6_ext_chain_iterator_and_array_display" {
    const allocator = std.testing.allocator;
    const hop = ExtensionHeader{ .hop_by_hop = .{
        .next_header = 43,
        .data = &.{ 0x01, 0, 0, 0, 0, 0 },
    } };
    const routing = ExtensionHeader{ .routing = .{
        .next_header = 44,
        .routing_type = 2,
        .segments_left = 1,
        .data = &.{ 0, 0, 0, 0 },
    } };
    const fragment = ExtensionHeader{ .fragment = .{
        .next_header = 51,
        .fragment_offset = 0,
        .more_fragments = true,
        .identification = 0x12345678,
    } };
    const authentication = ExtensionHeader{ .authentication = .{
        .next_header = 60,
        .reserved = 0x1234,
        .spi = 0xdeadbeef,
        .sequence_number = 0x01020304,
        .data = &.{ 0xaa, 0xbb, 0xcc, 0xdd },
    } };
    const destination = ExtensionHeader{ .destination_options = .{
        .next_header = 17,
        .data = &.{},
    } };
    const chain = [_]ExtensionHeader{
        hop,
        routing,
        fragment,
        authentication,
        destination,
    };
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    for (chain) |header| {
        const encoded = try header.encode(allocator);
        defer allocator.free(encoded);
        try bytes.appendSlice(allocator, encoded);
    }

    var extensions = iterator(0, bytes.items);
    const decoded_hop = (try extensions.next()).?;
    try std.testing.expectEqual(ExtensionKind.hop_by_hop, decoded_hop.header.kind());
    const decoded_routing = (try extensions.next()).?;
    try std.testing.expectEqual(ExtensionKind.routing, decoded_routing.header.kind());
    try std.testing.expectEqual(@as(u8, 2), decoded_routing.header.routing.routing_type);
    try std.testing.expectEqual(@as(u8, 1), decoded_routing.header.routing.segments_left);
    const decoded_fragment = (try extensions.next()).?;
    try std.testing.expectEqual(@as(u16, 0), decoded_fragment.header.fragment.fragment_offset);
    try std.testing.expect(decoded_fragment.header.fragment.more_fragments);
    const decoded_authentication = (try extensions.next()).?;
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), decoded_authentication.header.authentication.spi);
    try std.testing.expectEqual(@as(u32, 0x01020304), decoded_authentication.header.authentication.sequence_number);
    const decoded_destination = (try extensions.next()).?;
    try std.testing.expectEqual(ExtensionKind.destination_options, decoded_destination.header.kind());
    try std.testing.expect((try extensions.next()) == null);

    const rendered = try formatChain(allocator, 0, bytes.items);
    defer allocator.free(rendered);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "IP6 Hop-by-Hop options") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "hdr ext len=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "routing type=0x02") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "segments left=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "fragment offset=0 flags=001") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "identification=0x12345678") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "spi=0xDEADBEEF sequence=0x01020304") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "IP6 Destination options") != null);
}

test "ipv6_ext_iterator_stops_after_nonzero_fragment" {
    const fragment = ExtensionHeader{ .fragment = .{
        .next_header = 60,
        .fragment_offset = 2,
        .more_fragments = true,
        .identification = 7,
    } };
    const destination = ExtensionHeader{ .destination_options = .{} };
    const first = try fragment.encode(std.testing.allocator);
    defer std.testing.allocator.free(first);
    const second = try destination.encode(std.testing.allocator);
    defer std.testing.allocator.free(second);
    const bytes = try std.mem.concat(
        std.testing.allocator,
        u8,
        &.{ first, second },
    );
    defer std.testing.allocator.free(bytes);
    var extensions = iterator(44, bytes);
    try std.testing.expect((try extensions.next()) != null);
    try std.testing.expect((try extensions.next()) == null);
}

test "ipv6_ext_rejects_malformed_headers" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        ExtensionHeader.initDefault(99),
    );
    const empty = [_]u8{};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(43, &empty),
    );
    const zero_length = [_]u8{ 17, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(60, &zero_length),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        decode(99, &zero_length),
    );

    const bad_routing = ExtensionHeader{ .routing = .{
        .next_header = 17,
        .data = &.{ 1, 2, 3 },
    } };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        bad_routing.encode(allocator),
    );
    const bad_authentication = ExtensionHeader{ .authentication = .{
        .next_header = 17,
        .data = &.{1},
    } };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        bad_authentication.encode(allocator),
    );
}
