//! TCP/IP Internet 校验和（一补码）。
//!
//! 对照 `netwib/dat/checksum.h`：结果为**主机序** `u16`；空缓冲为 `0xFFFF`。
//! 支持整块计算与分段 [`InternetChecksum`] update/finish，供 IP/TCP/UDP 伪头使用。

const std = @import("std");

/// 对整块数据计算 Internet 校验和。
///
/// 空切片返回 `0xFFFF`（spec `checksum_empty_is_ffff`）。
pub fn checksumBytes(data: []const u8) u16 {
    var hasher = InternetChecksum.init();
    hasher.update(data);
    return hasher.finish();
}

/// 分段累加 Internet 校验和。
pub const InternetChecksum = struct {
    sum: u32 = 0,
    /// 奇数字节挂起（等待与下一字节组成 16 位字）。
    pending_byte: ?u8 = null,

    /// 创建空累加器。
    pub fn init() InternetChecksum {
        return .{};
    }

    /// 追加数据；可多次调用。
    pub fn update(self: *InternetChecksum, data: []const u8) void {
        var index: usize = 0;

        if (self.pending_byte) |high| {
            self.pending_byte = null;
            if (index < data.len) {
                self.addWord(high, data[index]);
                index += 1;
            } else {
                self.pending_byte = high;
                return;
            }
        }

        while (index + 1 < data.len) : (index += 2) {
            self.addWord(data[index], data[index + 1]);
        }

        if (index < data.len) {
            self.pending_byte = data[index];
        }
    }

    /// 完成计算并返回主机序校验和。
    pub fn finish(self: *InternetChecksum) u16 {
        if (self.pending_byte) |high| {
            self.pending_byte = null;
            self.addWord(high, 0);
        }
        return foldToOnesComplement(self.sum);
    }

    fn addWord(self: *InternetChecksum, high: u8, low: u8) void {
        self.sum += (@as(u32, high) << 8) | @as(u32, low);
    }
};

fn foldToOnesComplement(sum: u32) u16 {
    var value = sum;
    while (value > 0xFFFF) {
        value = (value & 0xFFFF) + (value >> 16);
    }
    // 折叠后 value 必在 u16 范围内。
    return @intCast(~value & 0xFFFF);
}

test "checksum_empty_is_ffff" {
    try std.testing.expectEqual(@as(u16, 0xFFFF), checksumBytes(&[_]u8{}));
    var hasher = InternetChecksum.init();
    try std.testing.expectEqual(@as(u16, 0xFFFF), hasher.finish());
}

test "checksum_incremental_matches_oneshot" {
    const data = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04 };
    const whole = checksumBytes(&data);

    var hasher = InternetChecksum.init();
    hasher.update(data[0..2]);
    hasher.update(data[2..]);
    try std.testing.expectEqual(whole, hasher.finish());

    var split = InternetChecksum.init();
    split.update(data[0..1]);
    split.update(data[1..4]);
    split.update(data[4..]);
    try std.testing.expectEqual(whole, split.finish());
}

test "checksum_known_vector" {
    // RFC 1071 附录 A："123456789" → 0xF62A（主机序一补码）
    try std.testing.expectEqual(@as(u16, 0xF62A), checksumBytes("123456789"));
}

test "checksum_pending_byte_with_empty_update" {
    var hasher = InternetChecksum.init();
    hasher.update(&[_]u8{0x01});
    hasher.update(&[_]u8{});
    hasher.update(&[_]u8{0x02});
    try std.testing.expectEqual(checksumBytes(&[_]u8{ 0x01, 0x02 }), hasher.finish());
}

test "checksum_netwib_vectors" {
    // 官方 netwibtest_dat_checksum.c 向量（主机序一补码）。
    try std.testing.expectEqual(@as(u16, 65535), checksumBytes(""));
    try std.testing.expectEqual(@as(u16, 40703), checksumBytes("a"));
    try std.testing.expectEqual(@as(u16, 40605), checksumBytes("ab"));
    try std.testing.expectEqual(@as(u16, 15261), checksumBytes("abc"));
    try std.testing.expectEqual(@as(u16, 1280), checksumBytes("abcdefghij"));
}
