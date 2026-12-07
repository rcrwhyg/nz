//! 解析错误类型。
//!
//! Rust 期 `ParseError` 是带负载的枚举（`Display` 文本直接面向用户）；
//! Zig 错误集不带负载，故拆成两层：[`ParseError`]（错误集，供程序化匹配）
//! 与 [`ParseFailure`]（可选诊断缓冲，保留面向用户的原文案）。
//! 解析函数接受 `?*ParseFailure`；不关心文案时传 null。

const std = @import("std");

/// argv / schema 解析失败原因（与 [`ParseErrorKind`] 一一对应）。
pub const ParseError = error{
    /// Schema 构建非法。
    InvalidSchema,
    /// 未知短选项或长选项。
    UnknownOption,
    /// 长名前缀命中多个参数。
    AmbiguousPrefix,
    /// 取值选项缺少后续值。
    MissingValue,
    /// 值无法按类型解析。
    InvalidValue,
    /// 必选参数未给出。
    MissingRequired,
    /// 不允许 MORE 时仍有尾部参数。
    UnexpectedPositional,
    /// `--argfile` 缺少路径。
    ArgFileMissingPath,
    /// 读取 argfile 失败。
    ArgFileIo,
    /// argfile 内命令行分词失败。
    ArgFileTokenize,
    /// `--kbd` 交互未实现。
    InteractiveNotSupported,
    /// 裸 `-` 或 `+`。
    BareSign,
    /// 短选项连写中含非布尔。
    NonBooleanInCluster,
    /// 内存分配失败。
    OutOfMemory,
};

/// 失败类别（程序化匹配用；与 [`ParseError`] 一一对应）。
pub const ParseErrorKind = enum {
    invalid_schema,
    unknown_option,
    ambiguous_prefix,
    missing_value,
    invalid_value,
    missing_required,
    unexpected_positional,
    argfile_missing_path,
    argfile_io,
    argfile_tokenize,
    interactive_not_supported,
    bare_sign,
    non_boolean_in_cluster,
    out_of_memory,
};

/// 面向用户的诊断缓冲（对齐 Rust 期 `Display` 文案）。
pub const ParseFailure = struct {
    kind: ParseErrorKind = .invalid_schema,
    message_buf: [512]u8 = undefined,
    message_len: usize = 0,

    /// 人类可读错误文案。
    pub fn message(self: *const ParseFailure) []const u8 {
        return self.message_buf[0..self.message_len];
    }

    fn set(self: *ParseFailure, kind: ParseErrorKind, comptime fmt: []const u8, args: anytype) void {
        self.kind = kind;
        self.setText(fmt, args);
    }

    /// 写入一条格式化文案（不改 kind；CLI 复用本结构作通用错误文案载体）。
    pub fn setText(self: *ParseFailure, comptime fmt: []const u8, args: anytype) void {
        const text = std.fmt.bufPrint(&self.message_buf, fmt, args) catch blk: {
            // 放不下时截断（保留已写部分）。
            break :blk self.message_buf[0..self.message_buf.len];
        };
        self.message_len = text.len;
    }
};

/// 记录失败并返回对应错误。
pub fn fail(
    failure: ?*ParseFailure,
    kind: ParseErrorKind,
    comptime fmt: []const u8,
    args: anytype,
) ParseError {
    if (failure) |target| {
        target.set(kind, fmt, args);
    }
    return switch (kind) {
        .invalid_schema => ParseError.InvalidSchema,
        .unknown_option => ParseError.UnknownOption,
        .ambiguous_prefix => ParseError.AmbiguousPrefix,
        .missing_value => ParseError.MissingValue,
        .invalid_value => ParseError.InvalidValue,
        .missing_required => ParseError.MissingRequired,
        .unexpected_positional => ParseError.UnexpectedPositional,
        .argfile_missing_path => ParseError.ArgFileMissingPath,
        .argfile_io => ParseError.ArgFileIo,
        .argfile_tokenize => ParseError.ArgFileTokenize,
        .interactive_not_supported => ParseError.InteractiveNotSupported,
        .bare_sign => ParseError.BareSign,
        .non_boolean_in_cluster => ParseError.NonBooleanInCluster,
        .out_of_memory => ParseError.OutOfMemory,
    };
}

test "parse_failure_keeps_message" {
    var failure = ParseFailure{};
    const result = fail(&failure, .unknown_option, "unknown option: {s}", .{"--zzz"});
    try std.testing.expectEqual(ParseError.UnknownOption, result);
    try std.testing.expectEqualStrings("unknown option: --zzz", failure.message());
    try std.testing.expectEqual(ParseErrorKind.unknown_option, failure.kind);

    const silent: ?*ParseFailure = null;
    const quiet = fail(silent, .bare_sign, "option '{s}' is not recognized", .{"-"});
    try std.testing.expectEqual(ParseError.BareSign, quiet);
}
