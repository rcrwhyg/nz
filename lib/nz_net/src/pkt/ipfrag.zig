//! IPv4/IPv6 分片（对照 `spec/netwib/pkt.md` 与 netwib `pkt/ipfrag.c`）。
//!
//! 片载荷上限向上取整到 8 字节；总长上限含每片 IP 头。首片携带完整
//! IPv4 options，后续片只保留 RFC 791 要求的可复制选项；IPv6 在不可分片
//! 扩展链后插入 Fragment 头，并保持全部分片使用同一 identification。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ipv4 = @import("ipv4.zig");
const ipv6 = @import("ipv6.zig");

/// 单片 IPv4 报文的线上字节；调用方拥有。
pub const Fragment = []u8;

/// 按载荷或报文总长上限拆分 IPv4 报文。
///
/// `max_fragment_payload_bytes` 与 `max_packet_bytes` 为 0 表示不限制；
/// 超过输入报文长度时按无限制处理。无需分片时返回一份原始报文拷贝。
/// 输入超过 65535 字节、上限无法容纳 IP 头、扩展链非法或 IPv4 options
/// 非法时返回 `InvalidParameter`。
pub fn split(
    allocator: std.mem.Allocator,
    packet: []const u8,
    max_fragment_payload_bytes: u32,
    max_packet_bytes: u32,
) err.Error![]Fragment {
    if (packet.len > std.math.maxInt(u16)) return err.Error.InvalidParameter;

    var payload_limit = max_fragment_payload_bytes;
    var total_limit = max_packet_bytes;
    if (total_limit > packet.len) total_limit = 0;
    if (payload_limit > packet.len) payload_limit = 0;
    if (payload_limit == 0 and total_limit == 0) {
        return singleFragment(allocator, packet);
    }
    if (packet.len > 0 and packet[0] >> 4 == 6) {
        return splitIpv6(allocator, packet, payload_limit, total_limit);
    }

    const decoded = ipv4.Ipv4Packet.decode(packet) catch return err.Error.InvalidParameter;
    const payload = decoded.payload;
    if (payload_limit > payload.len) {
        if (total_limit == 0) return singleFragment(allocator, packet);
        payload_limit = 0;
    }

    const rounded_payload_limit = roundUpToEight(payload_limit);
    const first_header_len = ipv4_wire_header_len + decoded.packet.options.len;
    const first_capacity = try fragmentCapacity(
        total_limit,
        rounded_payload_limit,
        first_header_len,
    );
    if (first_capacity >= payload.len) return singleFragment(allocator, packet);

    var fragments: std.ArrayList(Fragment) = .empty;
    errdefer freeFragmentList(allocator, &fragments);

    try appendFragment(
        &fragments,
        allocator,
        decoded.packet,
        decoded.packet.options,
        payload[0..first_capacity],
        0,
        true,
    );

    const copied_options = try copyFragmentableOptions(
        allocator,
        decoded.packet.options,
    );
    defer if (copied_options) |options| allocator.free(options);
    const subsequent_options: []const u8 = copied_options orelse &.{};
    const subsequent_capacity = try fragmentCapacity(
        total_limit,
        rounded_payload_limit,
        ipv4_wire_header_len + subsequent_options.len,
    );

    var payload_offset: usize = first_capacity;
    var sent_payload_bytes: usize = first_capacity;
    while (payload.len - payload_offset > subsequent_capacity) {
        try appendFragment(
            &fragments,
            allocator,
            decoded.packet,
            subsequent_options,
            payload[payload_offset..][0..subsequent_capacity],
            sent_payload_bytes,
            true,
        );
        payload_offset += subsequent_capacity;
        sent_payload_bytes += subsequent_capacity;
    }

    try appendFragment(
        &fragments,
        allocator,
        decoded.packet,
        subsequent_options,
        payload[payload_offset..],
        sent_payload_bytes,
        false,
    );
    return fragments.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

fn splitIpv6(
    allocator: std.mem.Allocator,
    packet: []const u8,
    max_fragment_payload_bytes: u32,
    max_packet_bytes: u32,
) err.Error![]Fragment {
    const decoded = ipv6.Ipv6Packet.decode(packet) catch
        return err.Error.InvalidParameter;
    const full_scan = ipv6.scanExtensions(
        decoded.packet.next_header,
        decoded.packet.payload,
    ) catch return err.Error.InvalidParameter;
    if (full_scan.has_fragment_header) return err.Error.InvalidParameter;

    const prefix = try scanUnfragmentable(
        decoded.packet.next_header,
        decoded.packet.payload,
    );
    const fragmentable = decoded.packet.payload[prefix.len..];
    var payload_limit = max_fragment_payload_bytes;
    if (payload_limit > fragmentable.len) {
        if (max_packet_bytes == 0) return singleFragment(allocator, packet);
        payload_limit = 0;
    }

    const rounded_payload_limit = roundUpToEight(payload_limit);
    const base_header_len =
        ipv6.wire_len + prefix.len + ipv6_fragment_header_len;
    var capacity = try fragmentCapacity(
        max_packet_bytes,
        rounded_payload_limit,
        base_header_len,
    );
    const field_limit =
        std.math.maxInt(u16) - prefix.len - ipv6_fragment_header_len;
    if (capacity > field_limit) capacity = (field_limit / 8) * 8;
    if (capacity == 0) return err.Error.InvalidParameter;
    if (capacity >= fragmentable.len) return singleFragment(allocator, packet);

    const identification = ipv6FragmentIdentification(packet);
    var fragments: std.ArrayList(Fragment) = .empty;
    errdefer freeFragmentList(allocator, &fragments);

    var offset: usize = 0;
    while (fragmentable.len - offset > capacity) {
        try appendIpv6Fragment(
            &fragments,
            allocator,
            &decoded.packet,
            prefix,
            fragmentable[offset..][0..capacity],
            offset,
            true,
            identification,
        );
        offset += capacity;
    }
    try appendIpv6Fragment(
        &fragments,
        allocator,
        &decoded.packet,
        prefix,
        fragmentable[offset..],
        offset,
        false,
        identification,
    );
    return fragments.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

const UnfragmentablePrefix = struct {
    len: usize,
    last_next_header_offset: ?usize,
    next_protocol: u8,
};

fn scanUnfragmentable(
    first_next_header: u8,
    payload: []const u8,
) err.Error!UnfragmentablePrefix {
    var protocol = first_next_header;
    var offset: usize = 0;
    var last_next_header_offset: ?usize = null;
    while (protocol == 0 or protocol == 43 or protocol == 60) {
        if (offset >= payload.len) return err.Error.InvalidParameter;
        const header_len = try ipv6.extensionHeaderLength(
            protocol,
            payload[offset..],
        );
        const current_protocol = protocol;
        last_next_header_offset = offset;
        protocol = payload[offset];
        offset += header_len;
        if (current_protocol == 43) break;
    }
    return .{
        .len = offset,
        .last_next_header_offset = last_next_header_offset,
        .next_protocol = protocol,
    };
}

fn ipv6FragmentIdentification(packet: []const u8) u32 {
    var hash: u32 = 2166136261;
    for (packet) |byte| {
        hash ^= byte;
        hash *%= 16777619;
    }
    return if (hash == 0) 1 else hash;
}

fn appendIpv6Fragment(
    fragments: *std.ArrayList(Fragment),
    allocator: std.mem.Allocator,
    original: *const ipv6.Ipv6Packet,
    prefix: UnfragmentablePrefix,
    fragment_data: []const u8,
    fragment_offset_bytes: usize,
    more_fragments: bool,
    identification: u32,
) err.Error!void {
    if (fragment_offset_bytes % 8 != 0) return err.Error.InvalidParameter;
    const offset_units = std.math.cast(u13, fragment_offset_bytes / 8) orelse
        return err.Error.InvalidParameter;
    const payload_length =
        prefix.len + ipv6_fragment_header_len + fragment_data.len;
    if (payload_length > std.math.maxInt(u16)) {
        return err.Error.InvalidParameter;
    }

    const payload = allocator.alloc(u8, payload_length) catch
        return err.Error.OutOfMemory;
    defer allocator.free(payload);
    if (prefix.len > 0) {
        @memcpy(payload[0..prefix.len], original.payload[0..prefix.len]);
        payload[prefix.last_next_header_offset.?] = 44;
    }
    const fragment_header =
        payload[prefix.len..][0..ipv6_fragment_header_len];
    fragment_header[0] = prefix.next_protocol;
    fragment_header[1] = 0;
    const offset_and_flags: u16 =
        (@as(u16, offset_units) << 3) |
        @as(u16, @intFromBool(more_fragments));
    std.mem.writeInt(u16, fragment_header[2..4], offset_and_flags, .big);
    std.mem.writeInt(u32, fragment_header[4..8], identification, .big);
    @memcpy(
        payload[prefix.len + ipv6_fragment_header_len ..],
        fragment_data,
    );

    const fragment_packet = ipv6.Ipv6Packet{
        .traffic_class = original.traffic_class,
        .flow_label = original.flow_label,
        .next_header = if (prefix.len == 0) 44 else original.next_header,
        .hop_limit = original.hop_limit,
        .source = original.source,
        .destination = original.destination,
        .payload = payload,
    };
    const bytes = try fragment_packet.encode(allocator);
    fragments.append(allocator, bytes) catch {
        allocator.free(bytes);
        return err.Error.OutOfMemory;
    };
}

/// 释放 `split` 返回的全部分片和切片数组。
pub fn freeFragments(allocator: std.mem.Allocator, fragments: []Fragment) void {
    for (fragments) |fragment| allocator.free(fragment);
    allocator.free(fragments);
}

const ipv4_wire_header_len: usize = 20;
const ipv6_fragment_header_len: usize = 8;

fn singleFragment(allocator: std.mem.Allocator, packet: []const u8) err.Error![]Fragment {
    const fragments = allocator.alloc(Fragment, 1) catch return err.Error.OutOfMemory;
    errdefer allocator.free(fragments);
    const copy = allocator.dupe(u8, packet) catch return err.Error.OutOfMemory;
    fragments[0] = copy;
    return fragments;
}

fn freeFragmentList(
    allocator: std.mem.Allocator,
    fragments: *std.ArrayList(Fragment),
) void {
    for (fragments.items) |fragment| allocator.free(fragment);
    fragments.deinit(allocator);
}

fn roundUpToEight(value: u32) u32 {
    if (value == 0) return 0;
    const rounded = ((@as(u64, value) + 7) / 8) * 8;
    return @intCast(@min(rounded, @as(u64, std.math.maxInt(u32))));
}

fn fragmentCapacity(
    total_limit: u32,
    rounded_payload_limit: u32,
    header_len: usize,
) err.Error!usize {
    var capacity: u64 = if (rounded_payload_limit == 0)
        std.math.maxInt(u32)
    else
        rounded_payload_limit;
    if (total_limit != 0) {
        if (total_limit <= header_len) return err.Error.InvalidParameter;
        const total_capacity = ((@as(u64, total_limit) - header_len) / 8) * 8;
        if (total_capacity < capacity) capacity = total_capacity;
    }
    if (capacity == 0) return err.Error.InvalidParameter;
    return @intCast(capacity);
}

fn appendFragment(
    fragments: *std.ArrayList(Fragment),
    allocator: std.mem.Allocator,
    base_header: ipv4.Ipv4Packet,
    options: []const u8,
    payload: []const u8,
    fragment_offset_bytes: usize,
    more_fragments: bool,
) err.Error!void {
    if (fragment_offset_bytes % 8 != 0) return err.Error.InvalidParameter;
    const fragment_offset = std.math.cast(u16, fragment_offset_bytes / 8) orelse
        return err.Error.InvalidParameter;

    var header = base_header;
    header.dont_fragment = false;
    header.more_fragments = more_fragments;
    header.fragment_offset = fragment_offset;
    header.options = options;
    header.header_checksum = null;
    header.total_length = null;
    header.internet_header_length = null;

    const bytes = try header.encodeWithPayload(allocator, payload);
    fragments.append(allocator, bytes) catch {
        allocator.free(bytes);
        return err.Error.OutOfMemory;
    };
}

fn copyFragmentableOptions(
    allocator: std.mem.Allocator,
    options: []const u8,
) err.Error!?[]u8 {
    if (options.len == 0) return null;

    var copied: std.ArrayList(u8) = .empty;
    errdefer copied.deinit(allocator);

    var offset: usize = 0;
    while (offset < options.len) {
        const option_type = options[offset];
        if (option_type == 0) break;
        if (option_type == 1) {
            copied.append(allocator, option_type) catch return err.Error.OutOfMemory;
            offset += 1;
            continue;
        }
        if (options.len - offset < 2) break;
        const option_len: usize = options[offset + 1];
        // A zero or one-byte option cannot make forward progress in the C parser.
        if (option_len < 2) break;
        if (option_len > options.len - offset) break;
        if (option_type & 0x80 != 0) {
            copied.appendSlice(
                allocator,
                options[offset..][0..option_len],
            ) catch return err.Error.OutOfMemory;
        }
        offset += option_len;
    }

    if (copied.items.len % 4 != 0) {
        copied.append(allocator, 0) catch return err.Error.OutOfMemory;
    }
    if (copied.items.len == 0) {
        copied.deinit(allocator);
        return null;
    }
    return copied.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

fn testPacket(
    allocator: std.mem.Allocator,
    options: []const u8,
    payload: []const u8,
) ![]u8 {
    return (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .tcp,
        .header_checksum = null,
        .source = ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        .destination = ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .options = options,
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, payload);
}

test "ipfrag_split_rounds_to_8" {
    const allocator = std.testing.allocator;
    const payload = "0123456789abcdefghij";
    const packet = try testPacket(allocator, &.{}, payload);
    defer allocator.free(packet);

    const fragments = try split(allocator, packet, 1, 0);
    defer freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 3), fragments.len);

    const sizes = [_]usize{ 8, 8, 4 };
    var assembled: [payload.len]u8 = undefined;
    var assembled_offset: usize = 0;
    for (fragments, 0..) |fragment, index| {
        const decoded = try ipv4.Ipv4Packet.decode(fragment);
        try std.testing.expectEqual(@as(u16, @intCast(index)), decoded.packet.fragment_offset);
        try std.testing.expectEqual(index < fragments.len - 1, decoded.packet.more_fragments);
        try std.testing.expect(!decoded.packet.dont_fragment);
        try std.testing.expectEqual(sizes[index], decoded.payload.len);
        try std.testing.expectEqual(@as(u16, 0), dat.checksumBytes(fragment[0..20]));
        @memcpy(
            assembled[assembled_offset..][0..decoded.payload.len],
            decoded.payload,
        );
        assembled_offset += decoded.payload.len;
    }
    try std.testing.expectEqualStrings(payload, &assembled);
}

test "ipfrag_total_size_limit_and_no_fragment_passthrough" {
    const allocator = std.testing.allocator;
    const payload = "0123456789abcdefghij";
    const packet = try testPacket(allocator, &.{}, payload);
    defer allocator.free(packet);

    const limited = try split(allocator, packet, 0, 28);
    defer freeFragments(allocator, limited);
    try std.testing.expectEqual(@as(usize, 3), limited.len);

    const original_copy = try split(allocator, packet, 0, 64);
    defer freeFragments(allocator, original_copy);
    try std.testing.expectEqual(@as(usize, 1), original_copy.len);
    try std.testing.expectEqualSlices(u8, packet, original_copy[0]);
}

test "ipfrag_copies_only_fragmentable_options" {
    const allocator = std.testing.allocator;
    const options = [_]u8{
        131, 4, 0, 0,
        7,   4, 0, 0,
        1,   1, 1, 0,
    };
    const payload = "abcdefghijklmnopqrstuvwx";
    const packet = try testPacket(allocator, &options, payload);
    defer allocator.free(packet);

    const fragments = try split(allocator, packet, 8, 0);
    defer freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 3), fragments.len);

    const first = try ipv4.Ipv4Packet.decode(fragments[0]);
    try std.testing.expectEqualSlices(u8, &options, first.packet.options);
    const copied_expected = [_]u8{ 131, 4, 0, 0, 1, 1, 1, 0 };
    for (fragments[1..]) |fragment| {
        const decoded = try ipv4.Ipv4Packet.decode(fragment);
        try std.testing.expectEqualSlices(
            u8,
            &copied_expected,
            decoded.packet.options,
        );
    }
}

test "ipfrag_rejects_impossible_limit_and_ipv6" {
    const allocator = std.testing.allocator;
    const packet = try testPacket(allocator, &.{}, "0123456789abcdef");
    defer allocator.free(packet);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        split(allocator, packet, 0, 24),
    );

    var truncated_ipv6: [20]u8 = @splat(0);
    truncated_ipv6[0] = 0x60;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        split(allocator, &truncated_ipv6, 0, 20),
    );
}

fn testIpv6Packet(
    allocator: std.mem.Allocator,
    next_header: u8,
    payload: []const u8,
) ![]u8 {
    const packet = ipv6.Ipv6Packet{
        .traffic_class = 0x12,
        .flow_label = 0x34567,
        .next_header = next_header,
        .hop_limit = 64,
        .source = ipv6.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x10,
        }),
        .destination = ipv6.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x20,
        }),
        .payload = payload,
    };
    return packet.encode(allocator);
}

test "ipfrag_ipv6_split_rounds_to_8" {
    const allocator = std.testing.allocator;
    const payload = "0123456789abcdefghij";
    const packet = try testIpv6Packet(allocator, 17, payload);
    defer allocator.free(packet);

    const fragments = try split(allocator, packet, 1, 0);
    defer freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 3), fragments.len);

    const sizes = [_]usize{ 8, 8, 4 };
    var assembled: [payload.len]u8 = undefined;
    var assembled_offset: usize = 0;
    var identification: ?u32 = null;
    for (fragments, 0..) |fragment, index| {
        const decoded = try ipv6.Ipv6Packet.decode(fragment);
        try std.testing.expectEqual(@as(u8, 44), decoded.packet.next_header);
        try std.testing.expectEqual(@as(usize, 8 + sizes[index]), decoded.payload.len);
        const fragment_header = decoded.payload[0..8];
        try std.testing.expectEqual(@as(u8, 17), fragment_header[0]);
        try std.testing.expectEqual(@as(u8, 0), fragment_header[1]);
        const flags = std.mem.readInt(u16, fragment_header[2..4], .big);
        try std.testing.expectEqual(@as(u16, @intCast(index)), flags >> 3);
        try std.testing.expect(((flags & 1) != 0) == (index != fragments.len - 1));
        const id = std.mem.readInt(u32, fragment_header[4..8], .big);
        if (identification) |expected| {
            try std.testing.expectEqual(expected, id);
        } else {
            identification = id;
        }

        const fragment_data = decoded.payload[8..];
        try std.testing.expectEqual(sizes[index], fragment_data.len);
        @memcpy(
            assembled[assembled_offset..][0..fragment_data.len],
            fragment_data,
        );
        assembled_offset += fragment_data.len;
    }
    try std.testing.expectEqualStrings(payload, &assembled);
}

test "ipfrag_ipv6_unfragmentable_extensions_and_fragment_id" {
    const allocator = std.testing.allocator;
    var original_payload: [32]u8 = @splat(0);
    @memcpy(original_payload[0..8], &[_]u8{ 43, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[8..16], &[_]u8{ 60, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[16..24], &[_]u8{ 17, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[24..32], "abcdefgh");
    const packet = try testIpv6Packet(allocator, 0, &original_payload);
    defer allocator.free(packet);

    const fragments = try split(allocator, packet, 8, 0);
    defer freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 2), fragments.len);

    var first_id: ?u32 = null;
    for (fragments, 0..) |fragment, index| {
        const decoded = try ipv6.Ipv6Packet.decode(fragment);
        try std.testing.expectEqual(@as(u8, 0), decoded.packet.next_header);
        try std.testing.expectEqual(@as(usize, 32), decoded.payload.len);
        try std.testing.expectEqual(@as(u8, 43), decoded.payload[0]);
        try std.testing.expectEqual(@as(u8, 44), decoded.payload[8]);

        const fragment_header = decoded.payload[16..24];
        try std.testing.expectEqual(@as(u8, 60), fragment_header[0]);
        const flags = std.mem.readInt(u16, fragment_header[2..4], .big);
        try std.testing.expectEqual(@as(u16, @intCast(index)), flags >> 3);
        try std.testing.expect(((flags & 1) != 0) == (index == 0));
        const id = std.mem.readInt(u32, fragment_header[4..8], .big);
        if (first_id) |expected| {
            try std.testing.expectEqual(expected, id);
        } else {
            first_id = id;
        }
        if (index == 0) {
            try std.testing.expectEqualSlices(
                u8,
                &[_]u8{ 17, 1, 0, 0, 0, 0, 0, 0 },
                decoded.payload[24..32],
            );
        } else {
            try std.testing.expectEqualStrings("abcdefgh", decoded.payload[24..32]);
        }
    }
}

test "ipfrag_ipv6_rejects_existing_fragment" {
    const allocator = std.testing.allocator;
    const fragment_payload = [_]u8{ 17, 0, 0, 0, 0, 0, 0, 1 };
    const packet = try testIpv6Packet(allocator, 44, &fragment_payload);
    defer allocator.free(packet);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        split(allocator, packet, 8, 0),
    );
}
