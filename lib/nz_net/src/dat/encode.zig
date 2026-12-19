//! 字节缓冲编码写出。
//!
//! 对照 netwib `dat/bufenc.h` 与工具 12 表单别名。`hexa`=`hexa1`，
//! `mixed`=`mixed1`，`array`=`array8`。

const std = @import("std");
const err = @import("../err.zig");

/// 编码输出格式（相位 1 子集）。
pub const EncodeFormat = enum {
    /// 按 Latin-1 原样写入可表示字符（不可表示字节按 `\xHH` 逃逸）。
    data,
    /// 字节间空格的十六进制（`hexa1`）。
    hexa,
    /// 可打印 ASCII 用引号，其余用十六进制（`mixed1`）。
    mixed,
    /// 标准 Base64。
    base64,
    /// 标准 Base64，每 54 个输入字节折行（`base64_wrap`）。
    base64_wrap,
    /// UTF-8 文本（不可解码时替换 U+FFFD）。
    text,
    /// 空串。
    nothing,
    /// 合成可读串：可打印字符直出，其余空格分隔 hex。
    synth,
    /// 十六进制转储（偏移 + 十六进制 + ASCII 栏）。
    dump,
    /// C 风格 `{0xNN, …}`（`array8`）。
    array,
    /// [`EncodeFormat.hexa`] 并按列宽折行。
    hexa_wrap,
    /// [`EncodeFormat.mixed`] 并按列宽折行。
    mixed_wrap,
    /// 仅 hex 的 mixed 风格折行（`mixedh_wrap`）。
    mixed_hex_wrap,
    /// 十六进制小写。
    lowercase,
    /// 十六进制大写。
    uppercase,

    /// 从参数名解析编码格式（对齐工具 12；允许 `hexa1`/`mixed1`/`array8`）。
    pub fn parse(text: []const u8) err.Error!EncodeFormat {
        if (std.mem.eql(u8, text, "data")) return .data;
        if (std.mem.eql(u8, text, "hexa") or std.mem.eql(u8, text, "hexa1")) return .hexa;
        if (std.mem.eql(u8, text, "mixed") or std.mem.eql(u8, text, "mixed1")) return .mixed;
        if (std.mem.eql(u8, text, "base64")) return .base64;
        if (std.mem.eql(u8, text, "base64_wrap")) return .base64_wrap;
        if (std.mem.eql(u8, text, "text")) return .text;
        if (std.mem.eql(u8, text, "nothing")) return .nothing;
        if (std.mem.eql(u8, text, "synth")) return .synth;
        if (std.mem.eql(u8, text, "dump")) return .dump;
        if (std.mem.eql(u8, text, "array") or std.mem.eql(u8, text, "array8")) return .array;
        if (std.mem.eql(u8, text, "hexa_wrap")) return .hexa_wrap;
        if (std.mem.eql(u8, text, "mixed_wrap")) return .mixed_wrap;
        if (std.mem.eql(u8, text, "mixedh_wrap")) return .mixed_hex_wrap;
        if (std.mem.eql(u8, text, "lowercase")) return .lowercase;
        if (std.mem.eql(u8, text, "uppercase")) return .uppercase;
        return err.Error.InvalidParameter;
    }
};

/// 默认折行宽度（对照 netwib wrap 常用 76 列）。
const WRAP_WIDTH: usize = 76;

const HexCase = enum { lower, upper };

/// 把字节切片编码为文本（返回分配的字符串，调用方负责释放）。
pub fn encodeBytes(allocator: std.mem.Allocator, data: []const u8, format: EncodeFormat) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    switch (format) {
        .data => try encodeData(allocator, &out, data),
        .hexa, .hexa_wrap => {
            try encodeHexa(allocator, &out, data, .lower);
            if (format == .hexa_wrap) try wrapLines(allocator, &out);
        },
        .mixed, .mixed_wrap => {
            try encodeMixed(allocator, &out, data);
            if (format == .mixed_wrap) try wrapLines(allocator, &out);
        },
        .mixed_hex_wrap => {
            try encodeHexa(allocator, &out, data, .lower);
            try wrapLines(allocator, &out);
        },
        .base64 => try encodeBase64(allocator, &out, data),
        .base64_wrap => try encodeBase64Wrap(allocator, &out, data),
        .text => try encodeLossyUtf8(allocator, &out, data),
        .nothing => {},
        .synth => try encodeSynth(allocator, &out, data),
        .dump => try encodeDump(allocator, &out, data),
        .array => try encodeArray(allocator, &out, data),
        .lowercase => try encodeHexa(allocator, &out, data, .lower),
        .uppercase => try encodeHexa(allocator, &out, data, .upper),
    }
    return out.toOwnedSlice(allocator);
}

fn isPrintable(byte: u8) bool {
    // 对照 Rust is_ascii_graphic + 空格：0x21..=0x7E 或 0x20。
    return byte >= 0x20 and byte <= 0x7E;
}

fn appendByteHex(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    byte: u8,
    case: HexCase,
) !void {
    var tmp: [2]u8 = undefined;
    const digits = if (case == .lower) "0123456789abcdef" else "0123456789ABCDEF";
    tmp[0] = digits[byte >> 4];
    tmp[1] = digits[byte & 0x0F];
    try out.appendSlice(allocator, &tmp);
}

fn encodeData(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    for (data) |byte| {
        if (isPrintable(byte)) {
            try out.append(allocator, byte);
        } else {
            try out.appendSlice(allocator, "\\x");
            try appendByteHex(out, allocator, byte, .lower);
        }
    }
}

fn encodeHexa(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    data: []const u8,
    case: HexCase,
) !void {
    for (data, 0..) |byte, index| {
        if (index > 0) try out.append(allocator, ' ');
        try appendByteHex(out, allocator, byte, case);
    }
}

fn encodeMixed(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    var index: usize = 0;
    while (index < data.len) {
        const printable = isPrintable(data[index]);
        const start = index;
        while (index < data.len and isPrintable(data[index]) == printable) : (index += 1) {}
        const run = data[start..index];
        if (printable) {
            try encodeQuoted(allocator, out, run);
        } else {
            try encodeHexa(allocator, out, run, .lower);
        }
        if (index < data.len) try out.append(allocator, ' ');
    }
}

fn encodeQuoted(allocator: std.mem.Allocator, out: *std.ArrayList(u8), bytes: []const u8) !void {
    try out.append(allocator, '\'');
    for (bytes) |byte| {
        if (byte == '\'') {
            try out.appendSlice(allocator, "''");
        } else {
            try out.append(allocator, byte);
        }
    }
    try out.append(allocator, '\'');
}

fn encodeSynth(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    if (data.len == 0) {
        try out.appendSlice(allocator, "<empty>");
        return;
    }
    for (data, 0..) |byte, index| {
        if (index > 0) try out.append(allocator, ' ');
        if (byte >= 0x21 and byte <= 0x7E) {
            try out.append(allocator, '\'');
            try out.append(allocator, byte);
            try out.append(allocator, '\'');
        } else {
            try appendByteHex(out, allocator, byte, .lower);
        }
    }
}

fn encodeDump(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) : (offset += 16) {
        if (offset > 0) try out.append(allocator, '\n');
        const chunk = data[offset..@min(offset + 16, data.len)];
        var line_len: usize = 0;
        for (chunk, 0..) |byte, i| {
            if (i > 0) {
                try out.append(allocator, ' ');
                line_len += 1;
            }
            try appendByteHex(out, allocator, byte, .lower);
            line_len += 2;
            if ((i + 1) % 4 == 0 and i + 1 < chunk.len) {
                try out.append(allocator, ' ');
                line_len += 1;
            }
        }
        // 对齐 C：十六进制列固定到第 52 列，随后是 `# ` 与 ASCII 注释列。
        while (line_len < 52) : (line_len += 1) try out.append(allocator, ' ');
        try out.appendSlice(allocator, "# ");
        for (chunk) |byte| {
            try out.append(allocator, if (isPrintable(byte)) byte else '.');
        }
    }
}

fn encodeArray(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    if (data.len == 0) {
        try out.appendSlice(allocator, "{}");
        return;
    }
    try out.append(allocator, '{');
    for (data, 0..) |byte, index| {
        if (index > 0) try out.appendSlice(allocator, ", ");
        try out.appendSlice(allocator, "0x");
        try appendByteHex(out, allocator, byte, .lower);
    }
    try out.append(allocator, '}');
}

fn encodeBase64(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var index: usize = 0;
    while (index < data.len) {
        const remaining = data.len - index;
        const b0 = data[index];
        const b1: u8 = if (remaining > 1) data[index + 1] else 0;
        const b2: u8 = if (remaining > 2) data[index + 2] else 0;

        try out.append(allocator, table[b0 >> 2]);
        try out.append(allocator, table[((b0 & 0x03) << 4) | (b1 >> 4)]);
        const third = if (remaining > 1)
            table[((b1 & 0x0F) << 2) | (b2 >> 6)]
        else
            '=';
        try out.append(allocator, third);
        try out.append(allocator, if (remaining > 2) table[b2 & 0x3F] else '=');
        index += 3;
    }
}

fn encodeBase64Wrap(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    data: []const u8,
) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        if (offset != 0) try out.append(allocator, '\n');
        const end = @min(offset + 54, data.len);
        try encodeBase64(allocator, out, data[offset..end]);
        offset = end;
    }
}

/// UTF-8 lossy：非法序列替换 U+FFFD（对照 Rust from_utf8_lossy）。
fn encodeLossyUtf8(allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !void {
    var index: usize = 0;
    while (index < data.len) {
        const length = std.unicode.utf8ByteSequenceLength(data[index]) catch {
            try out.appendSlice(allocator, "\xEF\xBF\xBD");
            index += 1;
            continue;
        };
        if (index + length > data.len or
            (std.unicode.utf8ValidateSlice(data[index .. index + length]) == false))
        {
            try out.appendSlice(allocator, "\xEF\xBF\xBD");
            index += 1;
            continue;
        }
        try out.appendSlice(allocator, data[index .. index + length]);
        index += length;
    }
}

/// 按 [`WRAP_WIDTH`] 贪心折行：把缓冲内的空格分隔 token 重排为多行。
fn wrapLines(allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    const text = out.items;
    if (text.len <= WRAP_WIDTH) return;
    var wrapped: std.ArrayList(u8) = .empty;
    defer wrapped.deinit(allocator);
    var current_start: usize = 0;
    var current_len: usize = 0;
    var cursor: usize = 0;
    while (cursor <= text.len) {
        const token_start = cursor;
        while (cursor < text.len and text[cursor] != ' ') : (cursor += 1) {}
        const token = text[token_start..cursor];
        const extra: usize = if (current_len == 0) token.len else token.len + 1;
        if (current_len != 0 and current_len + extra > WRAP_WIDTH) {
            try wrapped.appendSlice(allocator, text[current_start .. current_start + current_len]);
            try wrapped.append(allocator, '\n');
            current_start = token_start;
            current_len = token.len;
        } else {
            if (current_len != 0) current_len += 1; // 保留一个空格
            current_len += token.len;
        }
        if (cursor == text.len) break;
        cursor += 1; // 跳过空格
    }
    if (current_len != 0) {
        try wrapped.appendSlice(allocator, text[current_start .. current_start + current_len]);
    }
    out.clearRetainingCapacity();
    try out.appendSlice(allocator, wrapped.items);
}

test "encode_hexa1_spaces" {
    const out = try encodeBytes(std.testing.allocator, &[_]u8{ 0x01, 0x02 }, .hexa);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("01 02", out);
}

test "encode_nothing_is_empty" {
    const out = try encodeBytes(std.testing.allocator, &[_]u8{0x01}, .nothing);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("", out);
}

test "encode_mixed_matches_decode_examples" {
    const out = try encodeBytes(std.testing.allocator, "a'b", .mixed);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("'a''b'", out);
}

test "encode_base64_abc" {
    const out = try encodeBytes(std.testing.allocator, "ABC", .base64);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("QUJD", out);
}

test "encode_base64_padding_lengths" {
    const one = try encodeBytes(std.testing.allocator, "A", .base64);
    defer std.testing.allocator.free(one);
    try std.testing.expectEqualStrings("QQ==", one);
    const two = try encodeBytes(std.testing.allocator, "AB", .base64);
    defer std.testing.allocator.free(two);
    try std.testing.expectEqualStrings("QUI=", two);
}

test "encode_base64_wrap_54_byte_blocks" {
    const allocator = std.testing.allocator;
    const data: [60]u8 = @splat('A');
    const out = try encodeBytes(allocator, &data, .base64_wrap);
    defer allocator.free(out);
    const first = try encodeBytes(allocator, data[0..54], .base64);
    defer allocator.free(first);
    const second = try encodeBytes(allocator, data[54..], .base64);
    defer allocator.free(second);
    const expected = try allocator.print("{s}\n{s}", .{ first, second });
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, out);
    try std.testing.expectEqual(@as(usize, 54), data[0..54].len);
}

test "encode_array_format" {
    const out = try encodeBytes(std.testing.allocator, &[_]u8{ 0x01, 0x02 }, .array);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("{0x01, 0x02}", out);
}

test "encode_lowercase_and_uppercase_hex" {
    const lower = try encodeBytes(std.testing.allocator, &[_]u8{0xAB}, .lowercase);
    defer std.testing.allocator.free(lower);
    try std.testing.expectEqualStrings("ab", lower);
    const upper = try encodeBytes(std.testing.allocator, &[_]u8{0xAB}, .uppercase);
    defer std.testing.allocator.free(upper);
    try std.testing.expectEqualStrings("AB", upper);
}

test "encode_wrap_inserts_newlines_for_long_hex" {
    var data: [40]u8 = undefined;
    @memset(&data, 0x11);
    const wrapped = try encodeBytes(std.testing.allocator, &data, .hexa_wrap);
    defer std.testing.allocator.free(wrapped);
    try std.testing.expect(std.mem.indexOfScalar(u8, wrapped, '\n') != null);
}

test "encode_hexa_wrap_short_text_unchanged" {
    const out = try encodeBytes(std.testing.allocator, &[_]u8{ 0x01, 0x02 }, .hexa_wrap);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("01 02", out);
}

test "encode_data_text_synth_and_dump_are_non_empty" {
    const allocator = std.testing.allocator;
    const bytes = "Hi!\x00";

    const data = try encodeBytes(allocator, bytes, .data);
    defer allocator.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "\\x00") != null);

    const text = try encodeBytes(allocator, "Hi", .text);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("Hi", text);

    const synth = try encodeBytes(allocator, bytes, .synth);
    defer allocator.free(synth);
    try std.testing.expect(std.mem.indexOf(u8, synth, "00") != null);

    const dump = try encodeBytes(allocator, bytes, .dump);
    defer allocator.free(dump);
    try std.testing.expect(std.mem.indexOf(u8, dump, "48 69 21 00") != null);
    try std.testing.expect(std.mem.indexOf(u8, dump, "# Hi!.") != null);

    const empty_synth = try encodeBytes(allocator, "", .synth);
    defer allocator.free(empty_synth);
    try std.testing.expectEqualStrings("<empty>", empty_synth);
}

test "encode_dump_aligns_ascii_comment_column" {
    const dump = try encodeBytes(std.testing.allocator, "AB\x00", .dump);
    defer std.testing.allocator.free(dump);
    try std.testing.expectEqual(@as(usize, 57), dump.len);
    try std.testing.expectEqual(@as(u8, '#'), dump[52]);
    try std.testing.expectEqualStrings("# AB.", dump[52..]);
}

test "encode_mixed_wrap_can_wrap" {
    var data: [120]u8 = undefined;
    @memset(&data, 'a');
    const wrapped = try encodeBytes(std.testing.allocator, &data, .mixed_wrap);
    defer std.testing.allocator.free(wrapped);
    try std.testing.expect(wrapped[0] == '\'');
}

test "encode_mixed_hex_wrap_and_empty_dump" {
    const allocator = std.testing.allocator;
    const data = [_]u8{ 0x01, 0x02 };
    const mixed_hex = try encodeBytes(allocator, &data, .mixed_hex_wrap);
    defer allocator.free(mixed_hex);
    try std.testing.expect(std.mem.indexOf(u8, mixed_hex, "01") != null);

    const empty_dump = try encodeBytes(allocator, "", .dump);
    defer allocator.free(empty_dump);
    try std.testing.expectEqualStrings("", empty_dump);

    const data_out = try encodeBytes(allocator, "abc", .data);
    defer allocator.free(data_out);
    try std.testing.expectEqualStrings("abc", data_out);
}
