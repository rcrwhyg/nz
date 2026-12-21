//! SYSLOG（RFC 3164）消息格式化（工具 97 使用，工具 188 可复用后续解析）。
//!
//! 对照 netwox `modules/syslog.c` 的 `netwox_syslog_msg_init`：消息体为
//! `<priority>Mmm dd hh:mm:ss source message`，不附加换行；优先级按传入
//! 无符号整数直接输出。时间由调用方提供，确保测试不依赖墙钟。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const time = @import("time.zig");

pub const DateTime = time.DateTime;
pub const IpAddress = ip.IpAddress;

/// 构造 RFC 3164 文本；调用方释放返回值。
///
/// 时间使用 `DateTime.formatSyslogTimestamp` 的 UTC 字段，源地址以 IP 文本
/// 写出；`message` 原样追加且不转义，空消息保留源地址后的空格。
pub fn formatMessage(
    allocator: std.mem.Allocator,
    priority: u32,
    date_time: DateTime,
    source: IpAddress,
    message: []const u8,
) err.Error![]u8 {
    var output = std.Io.Writer.Allocating.init(allocator);
    errdefer output.deinit();
    output.writer.print("<{d}>", .{priority}) catch
        return err.Error.OutOfMemory;
    date_time.formatSyslogTimestamp(&output.writer) catch
        return err.Error.OutOfMemory;
    const source_text = try source.textAlloc(allocator);
    defer allocator.free(source_text);
    output.writer.print(" {s} {s}", .{ source_text, message }) catch
        return err.Error.OutOfMemory;
    return output.toOwnedSlice() catch return err.Error.OutOfMemory;
}

test "syslog_format_message" {
    const allocator = std.testing.allocator;
    const timestamp = time.fromUnixSeconds(1_703_462_400, 0);
    const source = try IpAddress.parse("192.0.2.10");
    const message = try formatMessage(
        allocator,
        14,
        timestamp,
        source,
        "test alert",
    );
    defer allocator.free(message);
    try std.testing.expectEqualStrings(
        "<14>Dec 25 00:00:00 192.0.2.10 test alert",
        message,
    );
}

test "syslog_format_ipv6_and_empty_message" {
    const allocator = std.testing.allocator;
    const timestamp = time.fromUnixSeconds(0, 0);
    const source = try IpAddress.parse("2001:db8::1");
    const message = try formatMessage(allocator, 13, timestamp, source, "");
    defer allocator.free(message);
    try std.testing.expectEqualStrings(
        "<13>Jan  1 00:00:00 2001:db8::1 ",
        message,
    );
}
