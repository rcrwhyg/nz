//! 字节缓冲解码读入。
//!
//! 对照 netwib `dat/bufdec.h`。非法 hex / mixed / base64 归 `err.Error.InvalidParameter`。
//! 注：按字节而非码点处理（netwib mixed 文本面向 Latin-1/ASCII；与本包 mixed 编码
//! 输出互逆——编码侧非 ASCII 字节走 hex 路径，引号段只含可打印 ASCII）。

const std = @import("std");
const err = @import("../err.zig");

/// 解码输入格式（相位 1 子集）。
pub const DecodeFormat = enum {
    /// 输入文本按字节原样读入。
    data,
    /// 连续十六进制对，可含空白。
    hexa,
    /// 引号文本与十六进制混排（`mixed1`）。
    mixed,
    /// 标准 Base64（含 padding）。
    base64,

    /// 从 CLI 参数名解析解码格式（与工具 12 的取值一致）。
    pub fn parse(text: []const u8) err.Error!DecodeFormat {
        if (std.mem.eql(u8, text, "data")) return .data;
        if (std.mem.eql(u8, text, "hexa")) return .hexa;
        if (std.mem.eql(u8, text, "mixed")) return .mixed;
        if (std.mem.eql(u8, text, "base64")) return .base64;
        return err.Error.InvalidParameter;
    }
};

/// 按格式把文本解码为字节（返回分配的切片，调用方负责释放）。
///
/// 非法 hex、mixed 或 base64 语法时返回 `err.Error.InvalidParameter`。
pub fn decodeInput(
    allocator: std.mem.Allocator,
    input: []const u8,
    format: DecodeFormat,
) err.Error![]u8 {
    return switch (format) {
        .data => allocator.dupe(u8, input),
        .hexa => decodeHexPairs(allocator, input),
        .mixed => decodeMixed(allocator, input),
        .base64 => decodeBase64(allocator, input),
    };
}

fn isWhitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\n' or byte == '\r' or byte == 0x0B or byte == 0x0C;
}

fn decodeHexPairs(allocator: std.mem.Allocator, input: []const u8) err.Error![]u8 {
    var digits: std.ArrayList(u8) = .empty;
    defer digits.deinit(allocator);
    for (input) |byte| {
        if (!isWhitespace(byte)) try digits.append(allocator, byte);
    }
    if (digits.items.len == 0) return allocator.alloc(u8, 0);
    if (digits.items.len % 2 != 0) return err.Error.InvalidParameter;
    for (digits.items) |byte| {
        if (!std.ascii.isHex(byte)) return err.Error.InvalidParameter;
    }

    var out = try allocator.alloc(u8, digits.items.len / 2);
    errdefer allocator.free(out);
    var index: usize = 0;
    while (index < out.len) : (index += 1) {
        const high = try hexNibble(digits.items[index * 2]);
        const low = try hexNibble(digits.items[index * 2 + 1]);
        out[index] = (high << 4) | low;
    }
    return out;
}

fn decodeMixed(allocator: std.mem.Allocator, input: []const u8) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var index: usize = 0;

    while (index < input.len) {
        if (isWhitespace(input[index])) {
            index += 1;
            continue;
        }
        if (input[index] == '\'') {
            index += 1;
            try decodeQuotedSegment(allocator, &out, input, &index);
        } else {
            try decodeHexRun(allocator, &out, input, &index);
        }
    }
    return out.toOwnedSlice(allocator);
}

fn decodeQuotedSegment(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    index: *usize,
) err.Error!void {
    while (index.* < input.len) {
        const byte = input[index.*];
        index.* += 1;
        if (byte == '\'') {
            if (index.* < input.len and input[index.*] == '\'') {
                index.* += 1;
                try out.append(allocator, '\'');
            } else {
                return;
            }
        } else {
            try out.append(allocator, byte);
        }
    }
    return err.Error.InvalidParameter; // 未闭合引号
}

fn decodeHexRun(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    index: *usize,
) err.Error!void {
    var digits: std.ArrayList(u8) = .empty;
    defer digits.deinit(allocator);
    while (index.* < input.len) {
        const byte = input[index.*];
        if (isWhitespace(byte) or byte == '\'') break;
        if (!std.ascii.isHex(byte)) return err.Error.InvalidParameter;
        try digits.append(allocator, byte);
        index.* += 1;
    }

    if (digits.items.len == 0) return err.Error.InvalidParameter;
    if (digits.items.len % 2 != 0) return err.Error.InvalidParameter;

    var pair_index: usize = 0;
    while (pair_index < digits.items.len) : (pair_index += 2) {
        const high = try hexNibble(digits.items[pair_index]);
        const low = try hexNibble(digits.items[pair_index + 1]);
        try out.append(allocator, (high << 4) | low);
    }
}

fn hexNibble(byte: u8) err.Error!u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => err.Error.InvalidParameter,
    };
}

fn decodeBase64(allocator: std.mem.Allocator, input: []const u8) err.Error![]u8 {
    if (input.len % 4 != 0) return err.Error.InvalidParameter;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var index: usize = 0;
    while (index < input.len) : (index += 4) {
        const quartet = input[index..][0..4];
        const value0 = base64Value(quartet[0]) orelse
            return err.Error.InvalidParameter;
        const value1 = base64Value(quartet[1]) orelse
            return err.Error.InvalidParameter;

        if (quartet[2] == '=') {
            if (quartet[3] != '=' or index + 4 != input.len) {
                return err.Error.InvalidParameter;
            }
            if ((value1 & 0x0F) != 0) return err.Error.InvalidParameter;
            try out.append(allocator, @truncate((value0 << 2) | (value1 >> 4)));
            continue;
        }

        const value2 = base64Value(quartet[2]) orelse
            return err.Error.InvalidParameter;
        if (quartet[3] == '=') {
            if (index + 4 != input.len) return err.Error.InvalidParameter;
            if ((value2 & 0x03) != 0) return err.Error.InvalidParameter;
            try out.append(allocator, @truncate((value0 << 2) | (value1 >> 4)));
            try out.append(
                allocator,
                @truncate(((value1 & 0x0F) << 4) | (value2 >> 2)),
            );
            continue;
        }

        const value3 = base64Value(quartet[3]) orelse
            return err.Error.InvalidParameter;
        try out.append(allocator, @truncate((value0 << 2) | (value1 >> 4)));
        try out.append(
            allocator,
            @truncate(((value1 & 0x0F) << 4) | (value2 >> 2)),
        );
        try out.append(allocator, @truncate((value2 << 6) | value3));
    }
    return out.toOwnedSlice(allocator);
}

fn base64Value(byte: u8) ?u32 {
    return switch (byte) {
        'A'...'Z' => byte - 'A',
        'a'...'z' => byte - 'a' + 26,
        '0'...'9' => byte - '0' + 52,
        '+' => 62,
        '/' => 63,
        else => null,
    };
}

test "decode_mixed_quoted_and_hex" {
    const allocator = std.testing.allocator;
    const first = try decodeInput(allocator, "'AB' 00", .mixed);
    defer allocator.free(first);
    try std.testing.expectEqualSlices(u8, "AB\x00", first);

    const second = try decodeInput(allocator, "'a''b'", .mixed);
    defer allocator.free(second);
    try std.testing.expectEqualSlices(u8, "a'b", second);

    const third = try decodeInput(allocator, "'hello' 09 'bob'", .mixed);
    defer allocator.free(third);
    try std.testing.expectEqualSlices(u8, "hello\tbob", third);
}

test "decode_bad_hex_is_param_error" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "abc", .hexa));
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "gg", .hexa));
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "'open", .mixed));
}

test "decode_hexa_ignores_whitespace" {
    const out = try decodeInput(std.testing.allocator, "01 02", .hexa);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x02 }, out);
}

test "decode_data_is_utf8_bytes" {
    const out = try decodeInput(std.testing.allocator, "hello", .data);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualSlices(u8, "hello", out);
}

test "decode_base64_roundtrip_vector" {
    const out = try decodeInput(std.testing.allocator, "QUJD", .base64);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualSlices(u8, "ABC", out);
}

test "decode_base64_invalid_character" {
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeInput(std.testing.allocator, "Q@JD", .base64),
    );
}

test "decode_invalid_parameter_messages" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "0", .hexa));
    const empty = try decodeInput(allocator, "", .base64);
    allocator.free(empty);
}

test "decode_hexa_empty_input" {
    const out = try decodeInput(std.testing.allocator, "  ", .hexa);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqual(@as(usize, 0), out.len);
}

test "decode_mixed_hex_only_run" {
    const out = try decodeInput(std.testing.allocator, "4142", .mixed);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualSlices(u8, "AB", out);
}

test "decode_mixed_empty_hex_run_is_error" {
    const allocator = std.testing.allocator;
    const empty_quotes = try decodeInput(allocator, "''", .mixed);
    allocator.free(empty_quotes);
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "xy", .mixed));
    try std.testing.expectError(err.Error.InvalidParameter, decodeInput(allocator, "010", .mixed));
}

test "decode_base64_requires_canonical_length_and_padding" {
    const allocator = std.testing.allocator;
    const one = try decodeInput(allocator, "QQ==", .base64);
    defer allocator.free(one);
    try std.testing.expectEqualSlices(u8, "A", one);

    const two = try decodeInput(allocator, "QUI=", .base64);
    defer allocator.free(two);
    try std.testing.expectEqualSlices(u8, "AB", two);

    const invalid = [_][]const u8{ "A", "QUI", "Q=JD", "AB==", "QUJ=", "QUJD=" };
    for (invalid) |input| {
        try std.testing.expectError(
            err.Error.InvalidParameter,
            decodeInput(allocator, input, .base64),
        );
    }
}

test "decode_format_parse_names" {
    try std.testing.expectEqual(DecodeFormat.data, try DecodeFormat.parse("data"));
    try std.testing.expectEqual(DecodeFormat.hexa, try DecodeFormat.parse("hexa"));
    try std.testing.expectEqual(DecodeFormat.mixed, try DecodeFormat.parse("mixed"));
    try std.testing.expectEqual(DecodeFormat.base64, try DecodeFormat.parse("base64"));
    try std.testing.expectError(
        err.Error.InvalidParameter,
        DecodeFormat.parse("unknown"),
    );
}
