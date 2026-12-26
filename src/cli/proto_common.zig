//! `nz proto <protocol>` 子命令共用参数、文本和结构化错误辅助。

const std = @import("std");
const nz_arg = @import("nz_arg");
const machine_protocol = @import("protocol.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
pub const RunCtx = runtime.RunCtx;

/// 将静态 ArgSpec 列表转为已校验 schema。
pub fn schemaFrom(specs: []const nz_arg.ArgSpec) nz_arg.ArgSchema {
    return nz_arg.ArgSchema.tryFromSpecs(specs, null) catch unreachable;
}

/// 渲染 schema 帮助文本。
pub fn renderHelp(
    allocator: std.mem.Allocator,
    usage_text: []const u8,
    schema: *const nz_arg.ArgSchema,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try out.writer.print("{s}\nOptions:\n", .{usage_text});
    for (schema.specs) |spec| {
        if (spec.class == .more) {
            try out.writer.print("  --  {s}\n", .{spec.help});
            continue;
        }
        try out.writer.print("  -{c}, --{s}", .{ spec.key, spec.long_name });
        if (spec.value_kind != .boolean) try out.writer.writeAll(" <value>");
        try out.writer.print("  {s}", .{spec.help});
        if (spec.default) |default| {
            try out.writer.print(" (default: {s})", .{default});
        } else if (spec.default_u32) |default| {
            try out.writer.print(" (default: {d})", .{default});
        }
        try out.writer.writeByte('\n');
    }
    return out.toOwnedSlice();
}

/// 判断参数前缀中是否显式请求 JSON 输出。
pub fn wantsJson(arguments: []const []const u8) bool {
    for (arguments) |argument| {
        if (std.mem.eql(u8, argument, "--json") or
            std.mem.eql(u8, argument, "-j"))
        {
            return true;
        }
    }
    return false;
}

/// 把解析失败转成统一结构化参数错误。
pub fn reportParseFailure(
    ctx: *RunCtx,
    command: []const u8,
    json: bool,
    failure: *const Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    failure.write(&out.writer) catch return error.OutOfMemory;
    return reportError(ctx, command, json, "invalid_arguments", out.written(), 2);
}

/// 输出统一 `nz.error.v1` JSON 或人类错误文本。
pub fn reportError(
    ctx: *RunCtx,
    command: []const u8,
    json: bool,
    code: []const u8,
    message: []const u8,
    exit_code: i32,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (json) {
        const rendered = try machine_protocol.renderStandaloneError(
            ctx.allocator,
            null,
            command,
            code,
            message,
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
    } else {
        try ctx.stderr.print("{s}: {s}: {s}\n", .{ command, code, message });
    }
    return exit_code;
}

/// 解码偶数位 HEX；非法时返回 `InvalidParameter`。
pub fn decodeHex(
    allocator: std.mem.Allocator,
    text: []const u8,
) error{ InvalidParameter, OutOfMemory }![]u8 {
    if (text.len % 2 != 0) return error.InvalidParameter;
    const out = allocator.alloc(u8, text.len / 2) catch return error.OutOfMemory;
    errdefer allocator.free(out);
    for (out, 0..) |*byte, index| {
        const high = hexNibble(text[index * 2]) orelse return error.InvalidParameter;
        const low = hexNibble(text[index * 2 + 1]) orelse return error.InvalidParameter;
        byte.* = (high << 4) | low;
    }
    return out;
}

/// 将字节编码为小写 HEX。
pub fn hexData(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) error{OutOfMemory}![]u8 {
    const digits = "0123456789abcdef";
    const out = try allocator.alloc(u8, bytes.len * 2);
    for (bytes, 0..) |byte, index| {
        out[index * 2] = digits[byte >> 4];
        out[index * 2 + 1] = digits[byte & 0x0f];
    }
    return out;
}

/// 向 JSON writer 写入小写 HEX 字符串。
pub fn writeHex(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    bytes: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    const text = try hexData(allocator, bytes);
    defer allocator.free(text);
    try json.write(text);
}

/// 解析十进制或 `0x` 前缀的 `u16`。
pub fn parseU16Text(text: []const u8) ?u16 {
    if (text.len == 0) return null;
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u16, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u16, text, 10) catch null;
}

/// 解析十进制或 `0x` 前缀的 `u32`。
pub fn parseU32Text(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u32, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u32, text, 10) catch null;
}

/// 写入文本并保证以换行结尾。
pub fn writeTextLine(
    writer: *std.Io.Writer,
    text: []const u8,
) error{WriteFailed}!void {
    try writer.writeAll(text);
    if (!std.mem.endsWith(u8, text, "\n")) try writer.writeByte('\n');
}

fn hexNibble(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}
