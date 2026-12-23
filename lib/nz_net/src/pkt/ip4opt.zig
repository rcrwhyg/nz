//! IPv4 options 类型化编解码。
//!
//! 对照 `pkt/ip4opt.c`、`ip4opt.h` 与 `ip4opts.h`：支持 END、NOOP、
//! Record Route、Timestamp 和 LSRR/SSRR；Security 与 Stream 保持上游
//! 明确未实现的语义。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");

/// 单个 IPv4 option 的最大线上长度。
pub const max_len: usize = 40;

/// IPv4 option 的地址/时间戳槽数量上限。
pub const max_addresses: usize = 9;
/// Timestamp 的 IP+时间戳槽数量上限。
pub const max_address_timestamps: usize = 4;

/// 线上 option 类型字节。
pub const OptionType = enum(u8) {
    /// End of option list。
    end = 0,
    /// No Operation。
    noop = 1,
    /// Record Route。
    rr = 7,
    /// Internet Timestamp。
    timestamp = 68,
    /// DOD security/compartmentation（上游未实现）。
    security = 130,
    /// Loose Source and Record Route。
    lsrr = 131,
    /// SATNET stream identifier（上游未实现）。
    stream = 136,
    /// Strict Source and Record Route。
    ssrr = 137,
};

/// Record Route option。
pub const RecordRoute = struct {
    /// 9 个 IPv4 槽中的已分配槽数（0–9）。
    storage_size: u8 = 0,
    /// 已记录地址数（0–`storage_size`）。
    stored_values: u8 = 0,
    /// 地址槽；未记录项保持 0.0.0.0。
    addresses: [max_addresses]ip.Ipv4Address = @splat(
        ip.Ipv4Address.unspecified(),
    ),
};

/// LSRR 或 SSRR option。
pub const SourceRoute = struct {
    /// 9 个 IPv4 槽中的已分配槽数（0–9）。
    storage_size: u8 = 0,
    /// 已消费地址数（0–`storage_size`）。
    used_values: u8 = 0,
    /// 路由地址槽。
    addresses: [max_addresses]ip.Ipv4Address = @splat(
        ip.Ipv4Address.unspecified(),
    ),
};

/// Timestamp option 的第四字节低 4 位。
pub const TimeFlag = enum(u4) {
    /// 仅时间戳。
    timestamp = 0,
    /// IPv4 地址后跟时间戳。
    ip_timestamp = 1,
    /// 预置 IPv4 地址后跟时间戳。
    ip_and_timestamp = 3,
};

/// IPv4 Timestamp option。
pub const Timestamp = struct {
    /// Timestamp 槽数（TS 为 0–9，其余 flag 为 0–4）。
    storage_size: u8 = 0,
    /// 已写入槽数（不超过 `storage_size`）。
    stored_values: u8 = 0,
    /// 4 位 overflow 计数（0–15）。
    overflow: u8 = 0,
    /// 记录格式。
    flag: TimeFlag = .timestamp,
    /// IPv4 地址槽（非 TS flag 使用）。
    addresses: [max_address_timestamps]ip.Ipv4Address = @splat(
        ip.Ipv4Address.unspecified(),
    ),
    /// 时间戳槽（TS 最多 9 个，其余 flag 最多 4 个）。
    timestamps: [max_addresses]u32 = @splat(0),
};

/// 类型化 IPv4 option。
pub const Option = union(enum) {
    /// End of option list。
    end: void,
    /// No Operation。
    noop: void,
    /// Record Route。
    rr: RecordRoute,
    /// Timestamp。
    timestamp: Timestamp,
    /// Loose Source and Record Route。
    lsrr: SourceRoute,
    /// Strict Source and Record Route。
    ssrr: SourceRoute,
};

/// 单次解码结果。
pub const Decoded = struct {
    /// 已解码 option。
    option: Option,
    /// 该 option 在输入中占用的字节数。
    consumed: usize,
};

/// 按上游 `ip4opt_initdefault` 构造默认 option。
pub fn initDefault(option_type: OptionType) err.Error!Option {
    return switch (option_type) {
        .end => .{ .end = {} },
        .noop => .{ .noop = {} },
        .rr => .{ .rr = .{} },
        .timestamp => .{ .timestamp = .{} },
        .lsrr => .{ .lsrr = .{} },
        .ssrr => .{ .ssrr = .{} },
        .security, .stream => err.Error.NotImplemented,
    };
}

/// 编码一个 option 并追加到输出缓冲。
pub fn append(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option: Option,
) err.Error!void {
    switch (option) {
        .end => out.append(allocator, @backingInt(OptionType.end)) catch
            return err.Error.OutOfMemory,
        .noop => out.append(
            allocator,
            @backingInt(OptionType.noop),
        ) catch return err.Error.OutOfMemory,
        .rr => |value| try appendRecordRoute(allocator, out, value),
        .timestamp => |value| try appendTimestamp(
            allocator,
            out,
            value,
        ),
        .lsrr => |value| try appendSourceRoute(
            allocator,
            out,
            OptionType.lsrr,
            value,
        ),
        .ssrr => |value| try appendSourceRoute(
            allocator,
            out,
            OptionType.ssrr,
            value,
        ),
    }
}

/// 编码一个 option 时先校验字段，失败时不改动输出缓冲。
fn appendRecordRoute(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: RecordRoute,
) err.Error!void {
    if (value.storage_size > max_addresses or
        value.stored_values > value.storage_size)
    {
        return err.Error.InvalidParameter;
    }
    const length: u8 = @intCast(3 + @as(usize, value.storage_size) * 4);
    out.ensureUnusedCapacity(allocator, length) catch
        return err.Error.OutOfMemory;
    out.appendAssumeCapacity(@backingInt(OptionType.rr));
    out.appendAssumeCapacity(length);
    out.appendAssumeCapacity(@intCast(4 * (value.stored_values + 1)));
    for (value.addresses[0..value.stored_values]) |address| {
        out.appendSliceAssumeCapacity(&address.octets);
    }
    appendZeroBytes(
        out,
        @as(usize, value.storage_size - value.stored_values) * 4,
    );
}

fn appendSourceRoute(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option_type: OptionType,
    value: SourceRoute,
) err.Error!void {
    if (value.storage_size > max_addresses or
        value.used_values > value.storage_size)
    {
        return err.Error.InvalidParameter;
    }
    const length: u8 = @intCast(3 + @as(usize, value.storage_size) * 4);
    out.ensureUnusedCapacity(allocator, length) catch
        return err.Error.OutOfMemory;
    out.appendAssumeCapacity(@backingInt(option_type));
    out.appendAssumeCapacity(length);
    out.appendAssumeCapacity(@intCast(4 * (value.used_values + 1)));
    for (value.addresses[0..value.storage_size]) |address| {
        out.appendSliceAssumeCapacity(&address.octets);
    }
}

fn appendTimestamp(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: Timestamp,
) err.Error!void {
    const max_slots: usize = if (value.flag == .timestamp)
        max_addresses
    else
        max_address_timestamps;
    if (value.storage_size > max_slots or
        value.stored_values > value.storage_size or
        value.overflow > 0x0F)
    {
        return err.Error.InvalidParameter;
    }
    const slot_size: usize = if (value.flag == .timestamp) 4 else 8;
    const length: u8 = @intCast(
        4 + @as(usize, value.storage_size) * slot_size,
    );
    out.ensureUnusedCapacity(allocator, length) catch
        return err.Error.OutOfMemory;
    out.appendAssumeCapacity(@backingInt(OptionType.timestamp));
    out.appendAssumeCapacity(length);
    out.appendAssumeCapacity(@intCast(
        5 + @as(usize, value.stored_values) * slot_size,
    ));
    out.appendAssumeCapacity(
        (value.overflow << 4) | @backingInt(value.flag),
    );
    switch (value.flag) {
        .timestamp => {
            for (value.timestamps[0..value.stored_values]) |timestamp| {
                appendU32AssumeCapacity(out, timestamp);
            }
            appendZeroBytes(
                out,
                @as(usize, value.storage_size - value.stored_values) * 4,
            );
        },
        .ip_timestamp => {
            var index: usize = 0;
            while (index < value.storage_size) : (index += 1) {
                if (index < value.stored_values) {
                    out.appendSliceAssumeCapacity(
                        &value.addresses[index].octets,
                    );
                    appendU32AssumeCapacity(
                        out,
                        value.timestamps[index],
                    );
                } else {
                    appendZeroBytes(out, 8);
                }
            }
        },
        .ip_and_timestamp => {
            var index: usize = 0;
            while (index < value.storage_size) : (index += 1) {
                out.appendSliceAssumeCapacity(
                    &value.addresses[index].octets,
                );
                appendU32AssumeCapacity(
                    out,
                    if (index < value.stored_values)
                        value.timestamps[index]
                    else
                        0,
                );
            }
        },
    }
}

/// 从输入起始位置解码一个 option，返回 option 与实际占用字节。
pub fn decode(data: []const u8) err.Error!Decoded {
    if (data.len == 0) return err.Error.InvalidParameter;
    const option_type: OptionType = switch (data[0]) {
        0 => .end,
        1 => .noop,
        7 => .rr,
        68 => .timestamp,
        130 => .security,
        131 => .lsrr,
        136 => .stream,
        137 => .ssrr,
        else => return err.Error.NotImplemented,
    };
    return switch (option_type) {
        .end => .{ .option = .{ .end = {} }, .consumed = 1 },
        .noop => .{ .option = .{ .noop = {} }, .consumed = 1 },
        .rr => try decodeRecordRoute(data),
        .timestamp => try decodeTimestamp(data),
        .lsrr => try decodeSourceRoute(data, .lsrr),
        .ssrr => try decodeSourceRoute(data, .ssrr),
        .security, .stream => err.Error.NotImplemented,
    };
}

fn decodeRecordRoute(data: []const u8) err.Error!Decoded {
    const header = try decodeVariableHeader(data, 3);
    if ((header.length - 3) % 4 != 0) {
        return err.Error.InvalidParameter;
    }
    const storage_size = @as(u8, @intCast((header.length - 3) / 4));
    const stored_values = @as(u8, @intCast(header.pointer / 4 - 1));
    if (stored_values > storage_size) return err.Error.InvalidParameter;
    var value = RecordRoute{
        .storage_size = storage_size,
        .stored_values = stored_values,
    };
    var index: usize = 0;
    while (index < stored_values) : (index += 1) {
        value.addresses[index] = readAddress(data, 3 + index * 4);
    }
    return .{ .option = .{ .rr = value }, .consumed = header.length };
}

fn decodeSourceRoute(
    data: []const u8,
    option_type: OptionType,
) err.Error!Decoded {
    const header = try decodeVariableHeader(data, 3);
    if ((header.length - 3) % 4 != 0) {
        return err.Error.InvalidParameter;
    }
    const storage_size = @as(u8, @intCast((header.length - 3) / 4));
    const used_values = @as(u8, @intCast(header.pointer / 4 - 1));
    if (used_values > storage_size) return err.Error.InvalidParameter;
    var value = SourceRoute{
        .storage_size = storage_size,
        .used_values = used_values,
    };
    var index: usize = 0;
    while (index < storage_size) : (index += 1) {
        value.addresses[index] = readAddress(data, 3 + index * 4);
    }
    return .{
        .option = if (option_type == .lsrr)
            .{ .lsrr = value }
        else
            .{ .ssrr = value },
        .consumed = header.length,
    };
}

const VariableHeader = struct {
    length: u8,
    pointer: u8,
};

fn decodeVariableHeader(
    data: []const u8,
    minimum_length: u8,
) err.Error!VariableHeader {
    if (data.len < 3) return err.Error.InvalidParameter;
    const length = data[1];
    if (length > max_len or length < minimum_length or
        length > data.len)
    {
        return err.Error.InvalidParameter;
    }
    const pointer = data[2];
    if (pointer < 4 or pointer > length + 1) {
        return err.Error.InvalidParameter;
    }
    return .{ .length = length, .pointer = pointer };
}

fn decodeTimestamp(data: []const u8) err.Error!Decoded {
    const header = try decodeVariableHeader(data, 4);
    const flag_raw = data[3] & 0x0F;
    const flag: TimeFlag = switch (flag_raw) {
        0 => .timestamp,
        1 => .ip_timestamp,
        3 => .ip_and_timestamp,
        else => return err.Error.InvalidParameter,
    };
    const slot_size: u8 = if (flag == .timestamp) 4 else 8;
    if ((header.length - 4) % slot_size != 0) {
        return err.Error.InvalidParameter;
    }
    if (header.pointer < 5) return err.Error.InvalidParameter;
    const storage_size = @as(
        u8,
        @intCast((header.length - 4) / slot_size),
    );
    const stored_values = @as(
        u8,
        @intCast((header.pointer - 5) / slot_size),
    );
    const max_slots: usize = if (flag == .timestamp)
        max_addresses
    else
        max_address_timestamps;
    if (storage_size > max_slots or stored_values > storage_size) {
        return err.Error.InvalidParameter;
    }

    var value = Timestamp{
        .storage_size = storage_size,
        .stored_values = stored_values,
        .overflow = data[3] >> 4,
        .flag = flag,
    };
    if (flag == .timestamp) {
        var index: usize = 0;
        while (index < stored_values) : (index += 1) {
            value.timestamps[index] = std.mem.readInt(
                u32,
                data[4 + index * 4 ..][0..4],
                .big,
            );
        }
    } else {
        var index: usize = 0;
        while (index < storage_size) : (index += 1) {
            value.addresses[index] = readAddress(
                data,
                4 + index * 8,
            );
            value.timestamps[index] = std.mem.readInt(
                u32,
                data[4 + index * 8 + 4 ..][0..4],
                .big,
            );
        }
    }
    return .{
        .option = .{ .timestamp = value },
        .consumed = header.length,
    };
}

fn readAddress(data: []const u8, offset: usize) ip.Ipv4Address {
    return ip.Ipv4Address.fromBytes(data[offset..][0..4].*);
}

fn appendU32AssumeCapacity(
    out: *std.ArrayList(u8),
    value: u32,
) void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    out.appendSliceAssumeCapacity(&bytes);
}

fn appendZeroBytes(
    out: *std.ArrayList(u8),
    count: usize,
) void {
    out.appendNTimesAssumeCapacity(0, count);
}

fn expectOptionBytes(
    option: Option,
    expected: []const u8,
) !void {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try append(allocator, &bytes, option);
    try std.testing.expectEqualSlices(u8, expected, bytes.items);
    const decoded = try decode(bytes.items);
    try std.testing.expectEqual(bytes.items.len, decoded.consumed);
    var roundtrip: std.ArrayList(u8) = .empty;
    defer roundtrip.deinit(allocator);
    try append(allocator, &roundtrip, decoded.option);
    try std.testing.expectEqualSlices(
        u8,
        bytes.items,
        roundtrip.items,
    );
}

test "ip4opt_end_noop_and_defaults" {
    try expectOptionBytes(.{ .end = {} }, &.{0});
    try expectOptionBytes(.{ .noop = {} }, &.{1});
    try std.testing.expect((initDefault(.end) catch unreachable) == .end);
    try std.testing.expect((initDefault(.noop) catch unreachable) == .noop);
    try std.testing.expectError(
        err.Error.NotImplemented,
        initDefault(.security),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        initDefault(.stream),
    );
}

test "ip4opt_record_route_vector_and_roundtrip" {
    var value = RecordRoute{
        .storage_size = 9,
        .stored_values = 2,
    };
    value.addresses[0] = try ip.Ipv4Address.parse("1.2.3.4");
    value.addresses[1] = try ip.Ipv4Address.parse("5.6.7.8");
    var expected: [39]u8 = @splat(0);
    expected[0] = 7;
    expected[1] = 39;
    expected[2] = 12;
    expected[3..7].* = .{ 1, 2, 3, 4 };
    expected[7..11].* = .{ 5, 6, 7, 8 };
    try expectOptionBytes(.{ .rr = value }, &expected);
}

test "ip4opt_source_route_vectors_and_roundtrip" {
    var value = SourceRoute{
        .storage_size = 2,
        .used_values = 1,
    };
    value.addresses[0] = try ip.Ipv4Address.parse("192.0.2.1");
    value.addresses[1] = try ip.Ipv4Address.parse("192.0.2.2");
    try expectOptionBytes(.{ .lsrr = value }, &.{
        131, 11,  8,
        192, 0,   2,
        1,   192, 0,
        2,   2,
    });
    try expectOptionBytes(.{ .ssrr = value }, &.{
        137, 11,  8,
        192, 0,   2,
        1,   192, 0,
        2,   2,
    });
}

test "ip4opt_timestamp_all_flags_roundtrip" {
    const timestamp = Timestamp{
        .storage_size = 2,
        .stored_values = 1,
        .timestamps = .{
            123_456, 0, 0, 0, 0, 0, 0, 0, 0,
        },
    };
    try expectOptionBytes(.{ .timestamp = timestamp }, &.{
        68, 12, 9,    0,
        0,  1,  0xe2, 0x40,
        0,  0,  0,    0,
    });

    var ip_timestamp = Timestamp{
        .storage_size = 2,
        .stored_values = 1,
        .flag = .ip_timestamp,
        .timestamps = .{ 7, 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    ip_timestamp.addresses[0] = try ip.Ipv4Address.parse("192.0.2.1");
    try expectOptionBytes(.{ .timestamp = ip_timestamp }, &.{
        68,  20, 13, 1,
        192, 0,  2,  1,
        0,   0,  0,  7,
        0,   0,  0,  0,
        0,   0,  0,  0,
    });

    var ippts = Timestamp{
        .storage_size = 2,
        .stored_values = 0,
        .flag = .ip_and_timestamp,
    };
    ippts.addresses[0] = try ip.Ipv4Address.parse("192.0.2.9");
    ippts.addresses[1] = try ip.Ipv4Address.parse("192.0.2.10");
    try expectOptionBytes(.{ .timestamp = ippts }, &.{
        68,  20, 5, 3,
        192, 0,  2, 9,
        0,   0,  0, 0,
        192, 0,  2, 10,
        0,   0,  0, 0,
    });
}

test "ip4opt_rejects_invalid_and_truncated_options" {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        append(allocator, &bytes, .{ .rr = .{
            .storage_size = 10,
        } }),
    );
    try std.testing.expectEqual(@as(usize, 0), bytes.items.len);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        append(allocator, &bytes, .{ .lsrr = .{
            .storage_size = 1,
            .used_values = 2,
        } }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        append(allocator, &bytes, .{ .timestamp = .{
            .storage_size = 5,
            .flag = .ip_timestamp,
        } }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 7, 39 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 7, 3, 3 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 7, 4, 4, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 68, 12, 4, 2, 0, 0, 0, 0, 0, 0, 0, 0 }),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        decode(&.{ 130, 3, 0 }),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        decode(&.{0xFE}),
    );
}
