//! 简易命令行分词（对齐 netwox cmdline 常用引号路径）。

const std = @import("std");
const error_mod = @import("error.zig");

const ParseFailure = error_mod.ParseFailure;
const fail = error_mod.fail;

/// 将一行命令文本拆成 argv 风格 token（分配返回，调用方释放）。
///
/// 支持双引号 / 单引号；引号内 `\` 与转义下一字符。
///
/// 未闭合引号或尾随反斜杠时失败。
pub fn tokenize(
    allocator: std.mem.Allocator,
    input: []const u8,
    failure: ?*ParseFailure,
) error_mod.ParseError![][]const u8 {
    var tokens: std.ArrayList([]const u8) = .empty;
    errdefer tokens.deinit(allocator);
    var current: std.ArrayList(u8) = .empty;
    defer current.deinit(allocator);
    var index: usize = 0;
    var in_double = false;
    var in_single = false;

    while (index < input.len) : (index += 1) {
        const byte = input[index];
        if (in_double) {
            switch (byte) {
                '"' => in_double = false,
                '\\' => try pushEscaped(allocator, &current, input, &index, failure),
                else => try current.append(allocator, byte),
            }
            continue;
        }
        if (in_single) {
            switch (byte) {
                '\'' => in_single = false,
                '\\' => try pushEscaped(allocator, &current, input, &index, failure),
                else => try current.append(allocator, byte),
            }
            continue;
        }

        switch (byte) {
            ' ', '\t', '\n', '\r' => {
                if (current.items.len > 0) {
                    try tokens.append(allocator, try current.toOwnedSlice(allocator));
                }
            },
            '"' => in_double = true,
            '\'' => in_single = true,
            '\\' => try pushEscaped(allocator, &current, input, &index, failure),
            else => try current.append(allocator, byte),
        }
    }

    if (in_double or in_single) {
        return fail(failure, .argfile_tokenize, "failed to tokenize argfile content: {s}", .{"unclosed quote"});
    }
    if (current.items.len > 0) {
        try tokens.append(allocator, try current.toOwnedSlice(allocator));
    }
    return tokens.toOwnedSlice(allocator);
}

fn pushEscaped(
    allocator: std.mem.Allocator,
    current: *std.ArrayList(u8),
    input: []const u8,
    index: *usize,
    failure: ?*ParseFailure,
) error_mod.ParseError!void {
    index.* += 1;
    if (index.* >= input.len) {
        return fail(failure, .argfile_tokenize, "failed to tokenize argfile content: {s}", .{"trailing backslash"});
    }
    try current.append(allocator, input[index.*]);
}

test "splits_simple_and_quoted" {
    const allocator = std.testing.allocator;
    const tokens = try tokenize(allocator, "prog -a 1 --name \"hello world\" 'x y'", null);
    defer {
        for (tokens) |token| allocator.free(@constCast(token));
        allocator.free(tokens);
    }
    const expected = [_][]const u8{ "prog", "-a", "1", "--name", "hello world", "x y" };
    try std.testing.expectEqual(@as(usize, 6), tokens.len);
    for (expected, tokens) |want, got| {
        try std.testing.expectEqualStrings(want, got);
    }
}
