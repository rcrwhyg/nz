//! 文件分块工具的编号路径辅助（工具 128/129 共用）。

const std = @import("std");

/// 生成 `<base_path>.<number>` 形式的块路径。
pub fn numberedPath(
    allocator: std.mem.Allocator,
    base_path: []const u8,
    number: u64,
) error{OutOfMemory}![]u8 {
    return allocator.print("{s}.{d}", .{ base_path, number });
}
