//! `--argfile`：读文件、跳过注释、分词。

const std = @import("std");
const error_mod = @import("error.zig");
const cmdline = @import("cmdline.zig");

const ParseFailure = error_mod.ParseFailure;
const fail = error_mod.fail;

/// 读取 argfile，返回不含伪程序名的参数列表（分配返回，调用方释放）。
///
/// 规则对齐 netwox conffile 读路径：跳过空行与 `#` 开头行，行内容以空格拼接后再分词。
///
/// IO 或分词失败。
pub fn loadArgfileTokens(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    failure: ?*ParseFailure,
) error_mod.ParseError![][]const u8 {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20)) catch {
        return fail(failure, .argfile_io, "failed to read argfile '{s}'", .{path});
    };
    defer allocator.free(text);

    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(allocator);
    try joined.appendSlice(allocator, "programnameignored");
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        try joined.append(allocator, ' ');
        try joined.appendSlice(allocator, trimmed);
    }

    const tokens = try cmdline.tokenize(allocator, joined.items, failure);
    if (tokens.len == 0) {
        return tokens;
    }
    // 丢弃伪 argv[0]
    allocator.free(@constCast(tokens[0]));
    std.mem.copyForwards([]const u8, tokens[0 .. tokens.len - 1], tokens[1..]);
    return allocator.realloc(tokens, tokens.len - 1) catch tokens[0 .. tokens.len - 1];
}

test "argfile_skips_comments_and_blanks" {
    const allocator = std.testing.allocator;
    const text = "# comment\n\n-t --name alice";
    // 直接以内存内容模拟：走 tokenize 等价路径。
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(allocator);
    try joined.appendSlice(allocator, "programnameignored");
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        try joined.append(allocator, ' ');
        try joined.appendSlice(allocator, trimmed);
    }
    const tokens = try cmdline.tokenize(allocator, joined.items, null);
    defer {
        for (tokens) |token| allocator.free(@constCast(token));
        allocator.free(tokens);
    }
    // 伪 argv[0] + "-t" + "--name" + "alice"
    try std.testing.expectEqual(@as(usize, 4), tokens.len);
    try std.testing.expectEqualStrings("-t", tokens[1]);
}
