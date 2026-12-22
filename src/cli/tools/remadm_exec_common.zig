//! remadm 命令执行共用逻辑（工具 93、126）。
//!
//! 命令按命令行规则分词后直接启动可执行文件，不经过 shell 重定向或管道。

const std = @import("std");
const nz_net = @import("nz_net");
const remadm = nz_net.net.remadm;

/// 使用系统进程执行 remadm 命令。
pub const SystemExecutor = struct {
    io: std.Io,

    pub fn run(
        self: *SystemExecutor,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) !remadm.ExecOutcome {
        const arguments = try splitCommandLine(allocator, command);
        defer {
            for (arguments) |argument| allocator.free(argument);
            allocator.free(arguments);
        }
        if (arguments.len == 0) return error.CommandFailed;
        const argv = allocator.alloc(
            []const u8,
            arguments.len,
        ) catch return error.OutOfMemory;
        defer allocator.free(argv);
        for (arguments, 0..) |argument, index| argv[index] = argument;
        const result = std.process.run(
            allocator,
            self.io,
            .{ .argv = argv },
        ) catch return error.CommandFailed;
        allocator.free(result.stderr);
        const exit_code: u32 = switch (result.term) {
            .exited => |code| code,
            .signal, .stopped => 128,
            .unknown => |code| code,
        };
        const exited_normally = switch (result.term) {
            .exited => true,
            else => false,
        };
        return .{
            .output = result.stdout,
            .exit_code = exit_code,
            .exited_normally = exited_normally,
        };
    }
};

/// 将命令文本拆分为参数数组；支持双引号与常见反斜杠转义。
pub fn splitCommandLine(
    allocator: std.mem.Allocator,
    text: []const u8,
) ![][]u8 {
    var result: std.ArrayList([]u8) = .empty;
    errdefer {
        for (result.items) |item| allocator.free(item);
        result.deinit(allocator);
    }
    var cursor: usize = 0;
    while (cursor < text.len) {
        while (cursor < text.len and isCommandSpace(text[cursor])) {
            cursor += 1;
        }
        if (cursor >= text.len) break;
        var token: std.ArrayList(u8) = .empty;
        errdefer token.deinit(allocator);
        if (text[cursor] == '"') {
            cursor += 1;
            var closed = false;
            while (cursor < text.len) {
                const byte = text[cursor];
                cursor += 1;
                if (byte == '"') {
                    closed = true;
                    break;
                }
                if (byte == '\\') {
                    if (cursor >= text.len) return error.InvalidCommand;
                    const escaped = text[cursor];
                    cursor += 1;
                    switch (escaped) {
                        'a' => try token.append(allocator, 0x07),
                        'b' => try token.append(allocator, 0x08),
                        't' => try token.append(allocator, '\t'),
                        'n' => try token.append(allocator, '\n'),
                        'r' => try token.append(allocator, '\r'),
                        'x' => {
                            if (cursor + 2 > text.len) {
                                return error.InvalidCommand;
                            }
                            const high = hexDigit(
                                text[cursor],
                            ) orelse return error.InvalidCommand;
                            const low = hexDigit(
                                text[cursor + 1],
                            ) orelse return error.InvalidCommand;
                            cursor += 2;
                            try token.append(
                                allocator,
                                (high << 4) | low,
                            );
                        },
                        else => try token.append(allocator, escaped),
                    }
                } else {
                    try token.append(allocator, byte);
                }
            }
            if (!closed) return error.InvalidCommand;
        } else {
            while (cursor < text.len and !isCommandSpace(text[cursor])) {
                try token.append(allocator, text[cursor]);
                cursor += 1;
            }
        }
        const owned = try token.toOwnedSlice(allocator);
        result.append(allocator, owned) catch |append_error| {
            allocator.free(owned);
            return append_error;
        };
    }
    return try result.toOwnedSlice(allocator);
}

fn isCommandSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn hexDigit(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}
