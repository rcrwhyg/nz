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
