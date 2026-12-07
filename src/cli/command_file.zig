//! 命令文件：读入、跳过注释、分词；读成功后删除。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../cli.zig");
const memfmt = @import("memfmt.zig");

const Fail = cli_mod.Fail;

/// 命令文件错误。
pub const CommandFileError = error{
    /// 读、写或删除失败。
    Io,
    /// 分词失败。
    Tokenize,
} || error{OutOfMemory};

/// 读命令文件得到 token 列表（分配返回，调用方 arena 统一回收）。
///
/// 跳过空行与 `#` 注释，行内容空格拼接后再分词。
/// 成功读到文件后**删除**该文件（即使随后解析失败）。读失败不删。
pub fn readCommandFileThenDelete(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    failure: ?*Fail,
) CommandFileError![][]const u8 {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20)) catch {
        if (failure) |f| f.setText("command file '{s}': failed to read", .{path});
        return CommandFileError.Io;
    };

    std.Io.Dir.cwd().deleteFile(io, path) catch {
        if (failure) |f| f.setText("command file '{s}': read ok but delete failed", .{path});
        return CommandFileError.Io;
    };

    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        try buf.print(" {s}", .{trimmed});
    }

    return nz_arg.tokenize(allocator, buf.slice(), failure) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => blk: {
            // tokenize 已把原始文案写进 failure；复制后再加前缀，避免自引用。
            if (failure) |f| {
                var raw: [512]u8 = undefined;
                const copied_len = @min(f.message().len, raw.len);
                @memcpy(raw[0..copied_len], f.message()[0..copied_len]);
                f.setText("command file tokenize: {s}", .{raw[0..copied_len]});
            }
            break :blk CommandFileError.Tokenize;
        },
    };
}
