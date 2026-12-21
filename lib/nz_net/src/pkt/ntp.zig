//! NTP/SNTP 48 字节头编解码（工具 180/181 共用；首期覆盖 180 所需字段）。
//!
//! 对照 `netwox-ntp/ntphdr.c`：保留扩展与认证区为不透明字节；编码校验字段
//! 位宽，解码按对照源只接受版本 1–4 与模式 0–5。NTP 纪元为 1900-01-01，
//! Unix 纪元换算固定偏移 2_208_988_800 秒。

const std = @import("std");
const err = @import("../err.zig");

/// NTP 头固定长度。
pub const wire_len: usize = 48;
/// 1900-01-01 到 1970-01-01 的秒数。
pub const unix_epoch_offset: u32 = 2_208_988_800;

/// 闰秒指示（2 位）。
pub const LeapIndicator = enum(u2) {
    /// 正常。
    normal = 0,
    /// 当日最后一分钟 61 秒。
    last_61s = 1,
    /// 当日最后一分钟 59 秒。
    last_59s = 2,
    /// 未同步。
    not_synchronized = 3,
};

/// NTP 模式（3 位）。
pub const Mode = enum(u3) {
    /// 保留。
    reserved = 0,
    /// 对称主动。
    symmetric_active = 1,
    /// 对称被动。
    symmetric_passive = 2,
    /// 客户端。
    client = 3,
    /// 服务端。
    server = 4,
    /// 广播。
    broadcast = 5,
    /// 控制（解码时拒绝）。
    control = 6,
    /// 私有（解码时拒绝）。
    private = 7,
};

/// NTP 64 位时间戳（秒与 32 位小数部分）。
pub const NtpTimestamp = struct {
    /// NTP 纪元起的秒数。
    seconds: u32,
    /// 秒的小数部分（单位 2^-32 秒）。
    fraction: u32,

    /// 零时间戳。
    pub const zero: NtpTimestamp = .{ .seconds = 0, .fraction = 0 };
};

/// Unix 纪元下的秒与纳秒。
pub const UnixTime = struct {
    /// Unix 秒。
    seconds: u32,
    /// 自秒起算的纳秒，范围 0–999_999_999。
    nanoseconds: u32,
};

/// 解码后的 NTP/SNTP 头。
pub const NtpHeader = struct {
    /// 闰秒指示。
    leap_indicator: LeapIndicator = .normal,
    /// 版本号（0–7 可编码；解码仅接受 1–4）。
    version: u3 = 3,
    /// 模式。
    mode: Mode = .reserved,
    /// 层级。
    stratum: u8 = 0,
    /// 轮询间隔（有符号）。
    poll: i8 = 0,
    /// 精度（有符号）。
    precision: i8 = 0,
    /// 根延迟（16.16 定点，保留线上位型）。
    root_delay: i32 = 0,
    /// 根离散度（16.16 定点）。
    root_dispersion: u32 = 0,
    /// 参考标识。
    reference_id: [4]u8 = @splat(0),
    /// 参考时间戳。
    reference_timestamp: NtpTimestamp = .zero,
    /// 发起时间戳。
    originate_timestamp: NtpTimestamp = .zero,
    /// 接收时间戳。
    receive_timestamp: NtpTimestamp = .zero,
    /// 发送时间戳。
    transmit_timestamp: NtpTimestamp = .zero,
    /// 48 字节头后的扩展/认证区；解码结果借用输入缓冲。
    extensions: []const u8 = &.{},

    /// 构造客户端请求头；版本大于 7 时返回参数错误。
    pub fn defaultRequest(version: u32) err.Error!NtpHeader {
        if (version > 7) return err.Error.InvalidParameter;
        return .{
            .version = @intCast(version),
            .mode = .client,
        };
    }

    /// 编码为线上字节；扩展区原样附在 48 字节头后。
    pub fn encode(
        self: *const NtpHeader,
        allocator: std.mem.Allocator,
    ) err.Error![]u8 {
        const total_length = std.math.add(usize, wire_len, self.extensions.len) catch
            return err.Error.InvalidParameter;
        var bytes = allocator.alloc(u8, total_length) catch
            return err.Error.OutOfMemory;
        errdefer allocator.free(bytes);
        @memset(bytes, 0);

        bytes[0] = (@as(u8, @backingInt(self.leap_indicator)) << 6) |
            (@as(u8, self.version) << 3) |
            @as(u8, @backingInt(self.mode));
        bytes[1] = self.stratum;
        bytes[2] = @bitCast(self.poll);
        bytes[3] = @bitCast(self.precision);
        std.mem.writeInt(u32, bytes[4..8], @bitCast(self.root_delay), .big);
        std.mem.writeInt(u32, bytes[8..12], self.root_dispersion, .big);
        @memcpy(bytes[12..16], &self.reference_id);
        writeTimestamp(bytes[16..24], self.reference_timestamp);
        writeTimestamp(bytes[24..32], self.originate_timestamp);
        writeTimestamp(bytes[32..40], self.receive_timestamp);
        writeTimestamp(bytes[40..48], self.transmit_timestamp);
        if (self.extensions.len > 0) {
            @memcpy(bytes[wire_len..], self.extensions);
        }
        return bytes;
    }

    /// 解码 NTP/SNTP 头；短于 48 字节、版本不在 1–4 或模式大于 5 时失败。
    pub fn decode(bytes: []const u8) err.Error!NtpHeader {
        if (bytes.len < wire_len) return err.Error.InvalidParameter;
        const first = bytes[0];
        const version_value: u3 = @truncate((first >> 3) & 0x07);
        const mode_value: u3 = @truncate(first & 0x07);
        if (version_value == 0 or version_value > 4) return err.Error.InvalidParameter;
        if (mode_value > 5) return err.Error.InvalidParameter;
        return .{
            .leap_indicator = @fromBackingInt(@as(u2, @truncate(first >> 6))),
            .version = version_value,
            .mode = @fromBackingInt(mode_value),
            .stratum = bytes[1],
            .poll = @bitCast(bytes[2]),
            .precision = @bitCast(bytes[3]),
            .root_delay = @bitCast(std.mem.readInt(u32, bytes[4..8], .big)),
            .root_dispersion = std.mem.readInt(u32, bytes[8..12], .big),
            .reference_id = bytes[12..16].*,
            .reference_timestamp = readTimestamp(bytes[16..24]),
            .originate_timestamp = readTimestamp(bytes[24..32]),
            .receive_timestamp = readTimestamp(bytes[32..40]),
            .transmit_timestamp = readTimestamp(bytes[40..48]),
            .extensions = bytes[wire_len..],
        };
    }
};

/// NTP 时间戳转 Unix 秒与纳秒；早于 1970 的时间戳返回参数错误。
pub fn timestampToUnix(timestamp: NtpTimestamp) err.Error!UnixTime {
    if (timestamp.seconds < unix_epoch_offset) return err.Error.InvalidParameter;
    const nanoseconds: u64 =
        (@as(u64, timestamp.fraction) * std.time.ns_per_s) >> 32;
    return .{
        .seconds = timestamp.seconds - unix_epoch_offset,
        .nanoseconds = @intCast(nanoseconds),
    };
}

/// Unix 秒与纳秒转 NTP 时间戳；纳秒超过 999_999_999 或秒域溢出时失败。
pub fn timestampFromUnix(unix_time: UnixTime) err.Error!NtpTimestamp {
    if (unix_time.nanoseconds >= std.time.ns_per_s) {
        return err.Error.InvalidParameter;
    }
    const seconds = std.math.add(
        u32,
        unix_time.seconds,
        unix_epoch_offset,
    ) catch return err.Error.InvalidParameter;
    const fraction: u64 =
        (@as(u64, unix_time.nanoseconds) * (@as(u64, 1) << 32)) /
        std.time.ns_per_s;
    return .{
        .seconds = seconds,
        .fraction = @intCast(fraction),
    };
}

fn writeTimestamp(destination: []u8, timestamp: NtpTimestamp) void {
    std.mem.writeInt(u32, destination[0..4], timestamp.seconds, .big);
    std.mem.writeInt(u32, destination[4..8], timestamp.fraction, .big);
}

fn readTimestamp(source: []const u8) NtpTimestamp {
    return .{
        .seconds = std.mem.readInt(u32, source[0..4], .big),
        .fraction = std.mem.readInt(u32, source[4..8], .big),
    };
}

test "ntp_default_request_version3_mode_client" {
    const allocator = std.testing.allocator;
    const header = try NtpHeader.defaultRequest(3);
    const bytes = try header.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 48), bytes.len);
    try std.testing.expectEqual(@as(u8, 0x1B), bytes[0]);
    for (bytes[1..]) |byte| {
        try std.testing.expectEqual(@as(u8, 0), byte);
    }
    const decoded = try NtpHeader.decode(bytes);
    try std.testing.expectEqual(@as(u3, 3), decoded.version);
    try std.testing.expectEqual(Mode.client, decoded.mode);
}

test "ntp_roundtrip_all_fields_and_extensions" {
    const allocator = std.testing.allocator;
    const header = NtpHeader{
        .leap_indicator = .last_61s,
        .version = 4,
        .mode = .server,
        .stratum = 2,
        .poll = -5,
        .precision = 6,
        .root_delay = -123456,
        .root_dispersion = 0x11223344,
        .reference_id = .{ 0x41, 0x42, 0x43, 0x44 },
        .reference_timestamp = .{ .seconds = 1, .fraction = 2 },
        .originate_timestamp = .{ .seconds = 3, .fraction = 4 },
        .receive_timestamp = .{ .seconds = 5, .fraction = 6 },
        .transmit_timestamp = .{ .seconds = 7, .fraction = 8 },
        .extensions = &.{ 0xAA, 0xBB, 0xCC },
    };
    const bytes = try header.encode(allocator);
    defer allocator.free(bytes);
    const decoded = try NtpHeader.decode(bytes);
    try std.testing.expectEqual(header.leap_indicator, decoded.leap_indicator);
    try std.testing.expectEqual(header.version, decoded.version);
    try std.testing.expectEqual(header.mode, decoded.mode);
    try std.testing.expectEqual(header.stratum, decoded.stratum);
    try std.testing.expectEqual(header.poll, decoded.poll);
    try std.testing.expectEqual(header.precision, decoded.precision);
    try std.testing.expectEqual(header.root_delay, decoded.root_delay);
    try std.testing.expectEqual(header.root_dispersion, decoded.root_dispersion);
    try std.testing.expectEqualSlices(u8, &header.reference_id, &decoded.reference_id);
    try std.testing.expectEqual(header.reference_timestamp, decoded.reference_timestamp);
    try std.testing.expectEqual(header.originate_timestamp, decoded.originate_timestamp);
    try std.testing.expectEqual(header.receive_timestamp, decoded.receive_timestamp);
    try std.testing.expectEqual(header.transmit_timestamp, decoded.transmit_timestamp);
    try std.testing.expectEqualSlices(u8, header.extensions, decoded.extensions);
}

test "ntp_decode_rejects_truncated_and_unimplemented_version_or_mode" {
    const short: [47]u8 = @splat(0);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        NtpHeader.decode(&short),
    );

    var packet: [48]u8 = @splat(0);
    packet[0] = 0x1B;
    packet[0] = 0x03; // version 0, mode 3
    try std.testing.expectError(err.Error.InvalidParameter, NtpHeader.decode(&packet));

    packet[0] = 0x1B; // version 3, mode 3
    try std.testing.expect((try NtpHeader.decode(&packet)).mode == .client);
    packet[0] = 0x1E; // version 3, mode 6
    try std.testing.expectError(err.Error.InvalidParameter, NtpHeader.decode(&packet));
}

test "ntp_timestamp_unix_conversion" {
    const epoch = NtpTimestamp{ .seconds = unix_epoch_offset, .fraction = 0 };
    const converted = try timestampToUnix(epoch);
    try std.testing.expectEqual(@as(u32, 0), converted.seconds);
    try std.testing.expectEqual(@as(u32, 0), converted.nanoseconds);

    const half_second = try timestampToUnix(.{
        .seconds = unix_epoch_offset + 1,
        .fraction = 0x80000000,
    });
    try std.testing.expectEqual(@as(u32, 1), half_second.seconds);
    try std.testing.expectEqual(@as(u32, 500_000_000), half_second.nanoseconds);

    const maximum = try timestampToUnix(.{
        .seconds = unix_epoch_offset,
        .fraction = std.math.maxInt(u32),
    });
    try std.testing.expectEqual(@as(u32, 999_999_999), maximum.nanoseconds);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        timestampToUnix(.{ .seconds = unix_epoch_offset - 1, .fraction = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        timestampFromUnix(.{ .seconds = 0, .nanoseconds = 1_000_000_000 }),
    );

    const rebuilt = try timestampFromUnix(.{
        .seconds = 0,
        .nanoseconds = 500_000_000,
    });
    try std.testing.expectEqual(unix_epoch_offset, rebuilt.seconds);
    try std.testing.expectEqual(@as(u32, 0x80000000), rebuilt.fraction);
}
