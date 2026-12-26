//! IGMPv3 / MLDv2 共享语义（STD 100 / RFC 9776、STD 101 / RFC 9777）。
//!
//! 两种协议共享记录类型、查询控制位、报告标志与 RFC 9279 扩展 TLV 规则。
//! 本模块只提供协议无关的字段语义与资源上限，不处理 IPv4/IPv6 封装。

const std = @import("std");
const err = @import("../err.zig");

/// 组管理报文共用资源上限。
pub const Limits = struct {
    /// 单条协议消息最大字节数。
    max_message_bytes: usize = 65_535,
    /// 报告最大记录数。
    max_records: usize = 256,
    /// 单条消息内全部源地址上限。
    max_sources_per_message: usize = 4_096,
    /// 单条记录内源地址上限。
    max_sources_per_record: usize = 2_048,
    /// 单条记录辅助数据上限（字节）。
    max_auxiliary_bytes: usize = 1_024,
    /// 报文 Additional Data / Extension 上限（字节）。
    max_additional_bytes: usize = 1_024,
    /// RFC 9279 扩展 TLV 数量上限。
    max_extensions: usize = 256,
};

/// IGMPv3 / MLDv2 组记录类型（RFC 9776 §4.2.13、RFC 9777 §5.2.13）。
///
/// 未知类型保留原值，供分析未来扩展；合法收发语义由后续状态机决定。
pub const RecordType = union(enum) {
    mode_is_include,
    mode_is_exclude,
    change_to_include_mode,
    change_to_exclude_mode,
    allow_new_sources,
    block_old_sources,
    other: u8,

    /// 从线上 8 位值构造。
    pub fn fromU8(value: u8) RecordType {
        return switch (value) {
            1 => .mode_is_include,
            2 => .mode_is_exclude,
            3 => .change_to_include_mode,
            4 => .change_to_exclude_mode,
            5 => .allow_new_sources,
            6 => .block_old_sources,
            else => .{ .other = value },
        };
    }

    /// 返回线上 8 位值。
    pub fn asU8(self: RecordType) u8 {
        return switch (self) {
            .mode_is_include => 1,
            .mode_is_exclude => 2,
            .change_to_include_mode => 3,
            .change_to_exclude_mode => 4,
            .allow_new_sources => 5,
            .block_old_sources => 6,
            .other => |value| value,
        };
    }

    /// 标准名称；未知类型返回 null。
    pub fn knownName(self: RecordType) ?[]const u8 {
        return switch (self) {
            .mode_is_include => "mode-is-include",
            .mode_is_exclude => "mode-is-exclude",
            .change_to_include_mode => "change-to-include-mode",
            .change_to_exclude_mode => "change-to-exclude-mode",
            .allow_new_sources => "allow-new-sources",
            .block_old_sources => "block-old-sources",
            .other => null,
        };
    }

    /// 展示名称；未知类型返回 "other"。
    pub fn name(self: RecordType) []const u8 {
        return self.knownName() orelse "other";
    }

    /// 解析名称或十进制/0x 十六进制数值。
    pub fn parse(text: []const u8) ?RecordType {
        if (parseU8Number(text)) |value| return fromU8(value);
        if (std.ascii.eqlIgnoreCase(text, "mode-is-include") or
            std.ascii.eqlIgnoreCase(text, "mode_is_include") or
            std.ascii.eqlIgnoreCase(text, "is-in"))
        {
            return .mode_is_include;
        }
        if (std.ascii.eqlIgnoreCase(text, "mode-is-exclude") or
            std.ascii.eqlIgnoreCase(text, "mode_is_exclude") or
            std.ascii.eqlIgnoreCase(text, "is-ex"))
        {
            return .mode_is_exclude;
        }
        if (std.ascii.eqlIgnoreCase(text, "change-to-include-mode") or
            std.ascii.eqlIgnoreCase(text, "change_to_include_mode") or
            std.ascii.eqlIgnoreCase(text, "to-in"))
        {
            return .change_to_include_mode;
        }
        if (std.ascii.eqlIgnoreCase(text, "change-to-exclude-mode") or
            std.ascii.eqlIgnoreCase(text, "change_to_exclude_mode") or
            std.ascii.eqlIgnoreCase(text, "to-ex"))
        {
            return .change_to_exclude_mode;
        }
        if (std.ascii.eqlIgnoreCase(text, "allow-new-sources") or
            std.ascii.eqlIgnoreCase(text, "allow_new_sources") or
            std.ascii.eqlIgnoreCase(text, "allow"))
        {
            return .allow_new_sources;
        }
        if (std.ascii.eqlIgnoreCase(text, "block-old-sources") or
            std.ascii.eqlIgnoreCase(text, "block_old_sources") or
            std.ascii.eqlIgnoreCase(text, "block"))
        {
            return .block_old_sources;
        }
        return null;
    }

    /// 是否为当前状态记录。
    pub fn isCurrentState(self: RecordType) bool {
        return switch (self) {
            .mode_is_include, .mode_is_exclude => true,
            else => false,
        };
    }

    /// 是否为过滤模式变更记录。
    pub fn isModeChange(self: RecordType) bool {
        return switch (self) {
            .change_to_include_mode, .change_to_exclude_mode => true,
            else => false,
        };
    }

    /// 是否为源列表变更记录。
    pub fn isSourceListChange(self: RecordType) bool {
        return switch (self) {
            .allow_new_sources, .block_old_sources => true,
            else => false,
        };
    }
};

/// 查询控制字节（RFC 9279 §3.1/§3.3、RFC 9776 §4.1.4-4.1.7）。
pub const QueryControl = struct {
    /// RFC 9279 Extension 位。
    extension: bool = false,
    /// 其余 3 位保留 Flags。
    reserved_flags: u3 = 0,
    /// Suppress Router-Side Processing 位。
    suppress_router_processing: bool = false,
    /// Querier's Robustness Variable（0 表示默认值）。
    qrv: u3 = 0,

    /// 从线上控制字节解码。
    pub fn fromU8(value: u8) QueryControl {
        return .{
            .extension = (value & 0x80) != 0,
            .reserved_flags = @truncate((value >> 4) & 0x07),
            .suppress_router_processing = (value & 0x08) != 0,
            .qrv = @truncate(value & 0x07),
        };
    }

    /// 编码为线上控制字节。
    pub fn toU8(self: QueryControl) u8 {
        var value: u8 = self.qrv;
        if (self.suppress_router_processing) value |= 0x08;
        value |= @as(u8, self.reserved_flags) << 4;
        if (self.extension) value |= 0x80;
        return value;
    }
};

/// 报告 Flags 字段（RFC 9279 §3.2/§3.4）。
pub const ReportFlags = struct {
    /// RFC 9279 Extension 位。
    extension: bool = false,
    /// 其余 15 位保留 Flags。
    reserved: u15 = 0,

    /// 从线上 16 位值解码。
    pub fn fromU16(value: u16) ReportFlags {
        return .{
            .extension = (value & 0x8000) != 0,
            .reserved = @truncate(value & 0x7FFF),
        };
    }

    /// 编码为线上 16 位值。
    pub fn toU16(self: ReportFlags) u16 {
        var value: u16 = self.reserved;
        if (self.extension) value |= 0x8000;
        return value;
    }
};

/// RFC 9279 扩展 TLV。
///
/// `value` 借用输入或调用方缓冲；本类型不拥有切片。
pub const ExtensionTlv = struct {
    /// IANA IGMP/MLD Extension Types 值。
    extension_type: u16,
    /// 不透明值字节。
    value: []const u8,
};

/// 解码 8 位线性/指数编码。
///
/// 同时适用于 IGMP Max Resp Code（单位 0.1 秒）与 QQIC（单位秒）。
pub fn decodeCode8(code: u8) u32 {
    if (code < 128) return code;
    const exponent: u32 = (code >> 4) & 0x07;
    const mantissa: u32 = code & 0x0F;
    return (mantissa | 0x10) << @intCast(exponent + 3);
}

/// 解码 16 位线性/指数编码（MLDv2 Maximum Response Code，单位毫秒）。
pub fn decodeCode16(code: u16) u32 {
    if (code < 32_768) return code;
    const exponent: u32 = (code >> 12) & 0x07;
    const mantissa: u32 = code & 0x0FFF;
    return (mantissa | 0x1000) << @intCast(exponent + 3);
}

/// 将线性值编码为 8 位线性/指数字段。
///
/// 不可精确表示时选择不大于请求值的最大可表示值（RFC 9776 §8.8 建议）。
pub fn encodeCode8(value: u32) u8 {
    if (value < 128) return @intCast(value);
    var best_value: u32 = 128;
    var best_code: u8 = 0x80;
    var exponent: u32 = 0;
    while (exponent < 8) : (exponent += 1) {
        var mantissa: u32 = 0;
        while (mantissa < 16) : (mantissa += 1) {
            const candidate = (mantissa | 0x10) << @intCast(exponent + 3);
            if (candidate > value) break;
            if (candidate >= best_value) {
                best_value = candidate;
                best_code = 0x80 | (@as(u8, @intCast(exponent)) << 4) |
                    @as(u8, @intCast(mantissa));
            }
        }
    }
    return best_code;
}

/// 将线性值编码为 16 位线性/指数字段。
///
/// 不可精确表示时选择不大于请求值的最大可表示值（RFC 9777 §9.8 建议）。
pub fn encodeCode16(value: u32) u16 {
    if (value < 32_768) return @intCast(value);
    var best_value: u32 = 32_768;
    var best_code: u16 = 0x8000;
    var exponent: u32 = 0;
    while (exponent < 8) : (exponent += 1) {
        var mantissa: u32 = 0;
        while (mantissa < 4_096) : (mantissa += 1) {
            const candidate = (mantissa | 0x1000) << @intCast(exponent + 3);
            if (candidate > value) break;
            if (candidate >= best_value) {
                best_value = candidate;
                best_code = 0x8000 | (@as(u16, @intCast(exponent)) << 12) |
                    @as(u16, @intCast(mantissa));
            }
        }
    }
    return best_code;
}

/// 校验并解析 RFC 9279 Additional Data TLV 列表。
///
/// 调用方仅在 E 位为 1 时调用。空列表、截断、长度越界、尾部残片或超限
/// 均返回 `InvalidParameter`；返回数组由调用方释放，值切片借用 `data`。
pub fn parseExtensions(
    allocator: std.mem.Allocator,
    data: []const u8,
    limits: Limits,
) err.Error![]ExtensionTlv {
    const count = validateExtensions(data, limits) orelse return err.Error.InvalidParameter;
    const items = allocator.alloc(ExtensionTlv, count) catch return err.Error.OutOfMemory;
    var cursor: usize = 0;
    for (items) |*item| {
        const extension_type = std.mem.readInt(u16, data[cursor..][0..2], .big);
        const value_len: usize = std.mem.readInt(u16, data[cursor + 2 ..][0..2], .big);
        cursor += 4;
        item.* = .{
            .extension_type = extension_type,
            .value = data[cursor .. cursor + value_len],
        };
        cursor += value_len;
    }
    return items;
}

/// 校验 RFC 9279 TLV 列表，成功时返回 TLV 数量。
pub fn validateExtensions(data: []const u8, limits: Limits) ?usize {
    if (data.len == 0 or data.len > limits.max_additional_bytes) return null;
    var cursor: usize = 0;
    var count: usize = 0;
    while (cursor < data.len) {
        if (data.len - cursor < 4) return null;
        const value_len: usize = std.mem.readInt(u16, data[cursor + 2 ..][0..2], .big);
        cursor += 4;
        if (value_len > data.len - cursor) return null;
        cursor += value_len;
        count += 1;
        if (count > limits.max_extensions) return null;
    }
    return if (cursor == data.len and count > 0) count else null;
}

fn parseU8Number(text: []const u8) ?u8 {
    if (text.len == 0) return null;
    if (text.len > 2 and text[0] == '0' and (text[1] == 'x' or text[1] == 'X')) {
        return std.fmt.parseInt(u8, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u8, text, 10) catch null;
}

test "multicast_membership_record_types_and_control_bits" {
    const include: RecordType = .mode_is_include;
    const allow: RecordType = .allow_new_sources;
    try std.testing.expectEqual(include, RecordType.fromU8(1));
    try std.testing.expectEqual(allow, RecordType.parse("allow-new-sources").?);
    try std.testing.expectEqual(@as(u8, 0xFE), RecordType.fromU8(0xFE).asU8());
    try std.testing.expect(allow.isSourceListChange());
    try std.testing.expect(!allow.isCurrentState());
    const change: RecordType = .change_to_exclude_mode;
    try std.testing.expect(change.isModeChange());
    const exclude: RecordType = .mode_is_exclude;
    try std.testing.expect(exclude.knownName() != null);
    try std.testing.expect(RecordType.fromU8(250).knownName() == null);

    const control: QueryControl = .{
        .extension = true,
        .reserved_flags = 5,
        .suppress_router_processing = true,
        .qrv = 6,
    };
    try std.testing.expectEqual(@as(u8, 0xDE), control.toU8());
    try std.testing.expectEqual(control, QueryControl.fromU8(0xDE));

    const flags: ReportFlags = .{ .extension = true, .reserved = 0x1234 };
    try std.testing.expectEqual(@as(u16, 0x9234), flags.toU16());
    try std.testing.expectEqual(flags, ReportFlags.fromU16(0x9234));
}

test "multicast_membership_exponential_codes" {
    try std.testing.expectEqual(@as(u32, 127), decodeCode8(127));
    try std.testing.expectEqual(@as(u32, 128), decodeCode8(128));
    try std.testing.expectEqual(@as(u32, 136), decodeCode8(129));
    try std.testing.expectEqual(@as(u32, 31_744), decodeCode8(255));

    try std.testing.expectEqual(@as(u32, 32_767), decodeCode16(32_767));
    try std.testing.expectEqual(@as(u32, 32_768), decodeCode16(32_768));
    try std.testing.expectEqual(@as(u32, 32_776), decodeCode16(32_769));
    try std.testing.expectEqual(@as(u32, 8_387_584), decodeCode16(65_535));

    try std.testing.expectEqual(@as(u8, 0), encodeCode8(0));
    try std.testing.expectEqual(@as(u8, 127), encodeCode8(127));
    try std.testing.expectEqual(@as(u8, 128), encodeCode8(128));
    try std.testing.expectEqual(@as(u32, 992), decodeCode8(encodeCode8(1_000)));
    try std.testing.expectEqual(@as(u8, 255), encodeCode8(100_000));

    try std.testing.expectEqual(@as(u16, 10_000), encodeCode16(10_000));
    try std.testing.expectEqual(@as(u16, 65_535), encodeCode16(8_387_584));
    try std.testing.expectEqual(@as(u16, 65_535), encodeCode16(9_000_000));
}

test "multicast_membership_extensions_validate_and_parse" {
    const allocator = std.testing.allocator;
    const raw = [_]u8{
        0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,
        0x00, 0x01, 0x00, 0x00,
    };
    const limits: Limits = .{};
    try std.testing.expectEqual(@as(?usize, 2), validateExtensions(&raw, limits));
    const parsed = try parseExtensions(allocator, &raw, limits);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqual(@as(u16, 0), parsed[0].extension_type);
    try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB }, parsed[0].value);
    try std.testing.expectEqual(@as(u16, 1), parsed[1].extension_type);
    try std.testing.expectEqual(@as(usize, 0), parsed[1].value.len);

    try std.testing.expect(validateExtensions(&.{}, limits) == null);
    try std.testing.expect(validateExtensions(raw[0 .. raw.len - 1], limits) == null);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        parseExtensions(allocator, raw[0..5], limits),
    );
}
