//! 文件类工具共用的顺序读取与整块写入辅助。

const std = @import("std");

/// 顺序读取失败。
pub const ReadError = error{ OutOfMemory, System };

/// 文件写入失败。
pub const WriteError = error{System};

/// 用 streaming 槽位读至 EOF（兼容 procfs/sysfs 等不支持 pread 的文件）。
pub fn readAllStreaming(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) ReadError![]u8 {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch
        return error.System;
    defer file.close(io);

    var contents: std.ArrayList(u8) = .empty;
    errdefer contents.deinit(allocator);
    var buffer: [4096]u8 = undefined;
    while (true) {
        const read_len = file.readStreaming(io, &.{&buffer}) catch |read_error|
            switch (read_error) {
                error.EndOfStream => break,
                else => return error.System,
            };
        if (read_len == 0) break;
        contents.appendSlice(allocator, buffer[0..read_len]) catch
            return error.OutOfMemory;
    }
    return contents.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// 创建或截断目标文件并整块写入。
pub fn writeAll(io: std.Io, path: []const u8, data: []const u8) WriteError!void {
    const file = std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true }) catch
        return error.System;
    defer file.close(io);
    file.writeStreamingAll(io, data) catch return error.System;
}

/// 先写目标目录临时文件，完整写入后再原子替换目标。
///
/// 对齐 netwox 文本转换工具“写临时文件再改名”的行为：写入或替换失败时，
/// 既有目标文件保持不变，临时文件由 `File.Atomic.deinit` 清理。
pub fn writeAllAtomic(io: std.Io, path: []const u8, data: []const u8) WriteError!void {
    var atomic_file = std.Io.Dir.cwd().createFileAtomic(io, path, .{
        .permissions = .default_file,
        .make_path = true,
        .replace = true,
    }) catch return error.System;
    defer atomic_file.deinit(io);
    atomic_file.file.writeStreamingAll(io, data) catch return error.System;
    atomic_file.replace(io) catch return error.System;
}
