//! 日历时间分解与展示格式（对照 netwib `dat/time.h` 最小切片）。
//!
//! v1 仅 UTC（zone 恒 `+0000`）；本地时区转换待 TZif 解析
//! （记录于 `spec/netwox/info/187.md` 与 `doc/gaps.md`）。
//! 工具 187 与后续 SNTP（180/181）共用；禁止每工具一套。

const std = @import("std");

const wday_names = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
const mon_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// UTC 日历时间（对照 `netwib_localtime` 的展示字段）。
pub const DateTime = struct {
    /// 完整年份。
    year: u32,
    /// 月（1–12）。
    month: u8,
    /// 日（1–31）。
    day: u8,
    /// 时（0–23）。
    hour: u8,
    /// 分（0–59）。
    minute: u8,
    /// 秒（0–59）。
    second: u8,
    /// 星期（0=Sunday … 6=Saturday）。
    weekday: u8,
    /// 纳秒（0–999_999_999）。
    nanosecond: u32,

    /// RFC 822：`Thu,  1 Jan 1970 00:00:00 +0000`（日为空格填充 2 位）。
    pub fn formatRfc822(self: DateTime, writer: anytype) !void {
        try self.writeWdayMonDayYearTime(writer);
        try writer.writeAll(" +0000");
    }

    /// date(1) 风格：`Thu Jan  1 00:00:00 1970`。
    pub fn formatUnixDate(self: DateTime, writer: anytype) !void {
        try writer.print("{s} {s} {d: >2} {d:0>2}:{d:0>2}:{d:0>2} {d}", .{
            wday_names[self.weekday],
            mon_names[self.month - 1],
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.year,
        });
    }

    /// 人类可读：`Thu,  1 Jan 1970 00:00:00 0ns +0000`。
    pub fn formatHuman(self: DateTime, writer: anytype) !void {
        try self.writeWdayMonDayYearTime(writer);
        try writer.print(" {d}ns +0000", .{self.nanosecond});
    }

    /// syslog 时间头：`Jan  1 00:00:00`（月短名 + 空格填充日 + 时分秒）。
    pub fn formatSyslogTimestamp(self: DateTime, writer: anytype) !void {
        try writer.print("{s} {d: >2} {d:0>2}:{d:0>2}:{d:0>2}", .{
            mon_names[self.month - 1],
            self.day,
            self.hour,
            self.minute,
            self.second,
        });
    }

    fn writeWdayMonDayYearTime(self: DateTime, writer: anytype) !void {
        try writer.print("{s}, {d: >2} {s} {d} {d:0>2}:{d:0>2}:{d:0>2}", .{
            wday_names[self.weekday],
            self.day,
            mon_names[self.month - 1],
            self.year,
            self.hour,
            self.minute,
            self.second,
        });
    }
};

/// Unix 秒（0 = 1970-01-01 UTC）→ UTC 日历时间。
///
/// 输入为 u32，与原版 `netwib_time.sec` 语义一致（1970–2106）。
pub fn fromUnixSeconds(sec: u32, nanosecond: u32) DateTime {
    const days: u64 = sec / std.time.s_per_day;
    const rem: u32 = sec % std.time.s_per_day;
    const civil = civilFromDays(days);
    return .{
        .year = civil.year,
        .month = civil.month,
        .day = civil.day,
        .hour = @intCast(rem / std.time.s_per_hour),
        .minute = @intCast((rem % std.time.s_per_hour) / std.time.s_per_min),
        .second = @intCast(rem % std.time.s_per_min),
        .weekday = @intCast((days + 4) % 7),
        .nanosecond = nanosecond,
    };
}

const Civil = struct { year: u32, month: u8, day: u8 };

/// days since 1970-01-01 → 年月日（civil-from-days；u32 秒域内全为正数）。
fn civilFromDays(days: u64) Civil {
    const z: u64 = days + 719468;
    const era: u64 = z / 146097;
    const doe: u64 = z % 146097;
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const month: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: u64 = yoe + era * 400 + (if (month <= 2) @as(u64, 1) else 0);
    return .{
        .year = @intCast(year),
        .month = @intCast(month),
        .day = @intCast(day),
    };
}

test "time_epoch_formats" {
    const allocator = std.testing.allocator;
    const epoch = fromUnixSeconds(0, 0);
    try std.testing.expectEqual(@as(u32, 1970), epoch.year);
    try std.testing.expectEqual(@as(u8, 1), epoch.month);
    try std.testing.expectEqual(@as(u8, 1), epoch.day);
    try std.testing.expectEqual(@as(u8, 4), epoch.weekday);

    var rfc = std.Io.Writer.Allocating.init(allocator);
    defer rfc.deinit();
    try epoch.formatRfc822(&rfc.writer);
    try std.testing.expectEqualStrings("Thu,  1 Jan 1970 00:00:00 +0000", rfc.written());

    var unix = std.Io.Writer.Allocating.init(allocator);
    defer unix.deinit();
    try epoch.formatUnixDate(&unix.writer);
    try std.testing.expectEqualStrings("Thu Jan  1 00:00:00 1970", unix.written());

    var human = std.Io.Writer.Allocating.init(allocator);
    defer human.deinit();
    try epoch.formatHuman(&human.writer);
    try std.testing.expectEqualStrings("Thu,  1 Jan 1970 00:00:00 0ns +0000", human.written());
}

test "time_day_rollover_and_leap" {
    const next_day = fromUnixSeconds(std.time.s_per_day, 0);
    try std.testing.expectEqual(@as(u32, 1970), next_day.year);
    try std.testing.expectEqual(@as(u8, 1), next_day.month);
    try std.testing.expectEqual(@as(u8, 2), next_day.day);
    try std.testing.expectEqual(@as(u8, 5), next_day.weekday); // Friday

    // 1970 非闰年：第 58 天是 2 月 28 日，次日进 3 月。
    const feb_last = fromUnixSeconds(58 * std.time.s_per_day, 0);
    try std.testing.expectEqual(@as(u8, 2), feb_last.month);
    try std.testing.expectEqual(@as(u8, 28), feb_last.day);
    const mar_first = fromUnixSeconds(59 * std.time.s_per_day, 0);
    try std.testing.expectEqual(@as(u8, 3), mar_first.month);
    try std.testing.expectEqual(@as(u8, 1), mar_first.day);

    // 2000-03-01 00:00:00 UTC（闰年已过 2 月 29 日）是星期三。
    const y2k = fromUnixSeconds(951868800, 123456789);
    try std.testing.expectEqual(@as(u32, 2000), y2k.year);
    try std.testing.expectEqual(@as(u8, 3), y2k.month);
    try std.testing.expectEqual(@as(u8, 1), y2k.day);
    try std.testing.expectEqual(@as(u8, 3), y2k.weekday);
    try std.testing.expectEqual(@as(u32, 123456789), y2k.nanosecond);

    // 23:59:59 不跨天。
    const late = fromUnixSeconds(std.time.s_per_day - 1, 0);
    try std.testing.expectEqual(@as(u8, 23), late.hour);
    try std.testing.expectEqual(@as(u8, 59), late.minute);
    try std.testing.expectEqual(@as(u8, 59), late.second);
}

test "time_syslog_timestamp" {
    const allocator = std.testing.allocator;
    const epoch = fromUnixSeconds(0, 0);
    var epoch_buffer = std.Io.Writer.Allocating.init(allocator);
    defer epoch_buffer.deinit();
    try epoch.formatSyslogTimestamp(&epoch_buffer.writer);
    try std.testing.expectEqualStrings("Jan  1 00:00:00", epoch_buffer.written());

    const christmas = fromUnixSeconds(1703462400, 0);
    var christmas_buffer = std.Io.Writer.Allocating.init(allocator);
    defer christmas_buffer.deinit();
    try christmas.formatSyslogTimestamp(&christmas_buffer.writer);
    try std.testing.expectEqualStrings("Dec 25 00:00:00", christmas_buffer.written());
}
