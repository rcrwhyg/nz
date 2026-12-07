//! 工具 0 `--error`：把数值码格式化为可读文本（不与 C 1:1）。

const std = @import("std");

/// 对照 netwib 分区语义的粗粒度说明（分配返回，调用方 arena 统一回收）。
pub fn describe(allocator: std.mem.Allocator, code: u32) ![]u8 {
    if (code == 0) {
        return allocator.dupe(u8, "ok");
    }
    if (code >= 1000 and code < 2000) {
        return std.fmt.allocPrint(allocator, "data or route error ({d})", .{code});
    }
    if (code >= 2000 and code < 3000) {
        return std.fmt.allocPrint(allocator, "invalid parameter ({d})", .{code});
    }
    if (code >= 3000 and code < 4000) {
        return std.fmt.allocPrint(allocator, "logic error ({d})", .{code});
    }
    if (code >= 4000 and code < 10000) {
        return std.fmt.allocPrint(allocator, "system error ({d})", .{code});
    }
    if (code >= 10000) {
        return std.fmt.allocPrint(allocator, "user-defined error ({d})", .{code});
    }
    return std.fmt.allocPrint(allocator, "unknown error code ({d})", .{code});
}
