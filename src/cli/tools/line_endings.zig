//! 文本行尾转换辅助（工具 30/31 共用）。
//!
//! 行切分对齐 netwib `init_data_line`：识别 LF、CRLF、CR；连续 CR
//! 与紧随的单个 LF 折叠为一个行尾。每个输入行都以指定行尾写出，
//! 末行无行尾时补写；空输入保持空输出。

const std = @import("std");

/// 输出行尾类型。
pub const LineEnding = enum {
    /// Unix 行尾：`0x0A`。
    unix,
    /// DOS/Windows 行尾：`0x0D0A`。
    dos,

    /// 返回该行尾的字节序列。
    pub fn bytes(self: LineEnding) []const u8 {
        return switch (self) {
            .unix => "\n",
            .dos => "\r\n",
        };
    }
};

/// 按 C line IO 语义切行，并以指定行尾重写整个文本。
pub fn convert(
    allocator: std.mem.Allocator,
    input: []const u8,
    ending: LineEnding,
) error{OutOfMemory}![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);

    var line_start: usize = 0;
    var index: usize = 0;
    while (index < input.len) {
        const byte = input[index];
        if (byte == '\n') {
            try appendLine(allocator, &output, input[line_start..index], ending);
            index += 1;
            line_start = index;
            continue;
        }
        if (byte == '\r') {
            try appendLine(allocator, &output, input[line_start..index], ending);
            index += 1;
            // 连续 CR 及其后的单个 LF 在 C 的行读取器中是一个行尾。
            while (index < input.len and input[index] == '\r') : (index += 1) {}
            if (index < input.len and input[index] == '\n') index += 1;
            line_start = index;
            continue;
        }
        index += 1;
    }

    if (line_start < input.len) {
        try appendLine(allocator, &output, input[line_start..], ending);
    }
    return output.toOwnedSlice(allocator);
}

fn appendLine(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    line: []const u8,
    ending: LineEnding,
) error{OutOfMemory}!void {
    try output.appendSlice(allocator, line);
    try output.appendSlice(allocator, ending.bytes());
}

test "line_endings_folds_repeated_cr_before_lf" {
    const dos = try convert(std.testing.allocator, "a\r\r\nb", .dos);
    defer std.testing.allocator.free(dos);
    try std.testing.expectEqualStrings("a\r\nb\r\n", dos);

    const unix = try convert(std.testing.allocator, "a\r\r\nb", .unix);
    defer std.testing.allocator.free(unix);
    try std.testing.expectEqualStrings("a\nb\n", unix);
}
