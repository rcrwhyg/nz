//! 解析错误模型。
//!
//! `ParseError` 是 Zig error set，负责 `try`/`catch` 控制流；
//! `ParseFailure` 是 `union(enum)`，在可选输出参数中携带结构化负载。
//! 文案按负载延迟渲染，不使用固定长度缓冲。

const std = @import("std");

/// argv / schema 解析失败标签（供 `try`/`catch` 与穷尽匹配）。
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

/// 参数定义引用（借用调用方 schema 生命周期）。
pub const OptionRef = struct {
    /// 短选项字符。
    key: u8,
    /// 长选项名（不含 `--`）。
    long_name: []const u8,
};

/// Schema 构建失败的具体原因。
pub const SchemaIssue = union(enum) {
    /// 短键为非法字符 `-`。
    invalid_key: u8,
    /// 短键重复。
    duplicate_key: u8,
    /// 长名重复。
    duplicate_long: []const u8,
    /// 该短键的长名为空。
    empty_long: u8,
    /// 长名占用保留名。
    reserved_long: struct {
        key: u8,
        name: []const u8,
    },
};

/// 未知选项的表达形式。
pub const UnknownOption = union(enum) {
    /// 未知短键 `-x`。
    short: u8,
    /// 未知取反键 `+x`。
    plus: u8,
    /// 未知长名（不含 `--`）。
    long_name: []const u8,
    /// 原始选项 token（例如 `--no-nonbool`）。
    token: []const u8,
};

/// 长名歧义前缀信息。
pub const AmbiguousPrefix = struct {
    /// 用户给出的前缀。
    prefix: []const u8,
    /// 第一个匹配长名。
    first: []const u8,
    /// 第二个匹配长名。
    second: []const u8,
};

/// 取值缺失时的两种调用形态。
pub const MissingValue = union(enum) {
    /// 原始选项 token 后缺少值。
    token: []const u8,
    /// 已知非布尔参数缺少值。
    option: OptionRef,
};

/// 值解析失败信息。
pub const InvalidValue = struct {
    /// 对应参数定义。
    option: OptionRef,
    /// 用户提供的原始值。
    raw: []const u8,
};

/// 布尔短选项连写中遇到非布尔项。
pub const NonBooleanInCluster = struct {
    /// 非布尔短键。
    key: u8,
    /// 原始连写 token。
    token: []const u8,
};

/// argfile 分词失败原因。
pub const TokenizeIssue = enum {
    /// 引号未闭合。
    unclosed_quote,
    /// 末尾反斜杠无被转义字符。
    trailing_backslash,
};

/// argfile 读取失败信息。
pub const ArgFileIo = struct {
    /// 读取路径（借用调用方生命周期）。
    path: []const u8,
};

/// 面向用户的解析诊断负载。
///
/// 所有切片均为借用：来自 argv、schema、argfile token 或调用方 arena。
pub const ParseFailure = union(enum) {
    /// Schema 构建失败。
    invalid_schema: SchemaIssue,
    /// 未知选项。
    unknown_option: UnknownOption,
    /// 长名前缀冲突。
    ambiguous_prefix: AmbiguousPrefix,
    /// 取值选项缺少值。
    missing_value: MissingValue,
    /// 值无法解析。
    invalid_value: InvalidValue,
    /// 必选参数缺失。
    missing_required: OptionRef,
    /// 多余位置参数。
    unexpected_positional: []const u8,
    /// `--argfile` 缺少路径。
    argfile_missing_path,
    /// argfile 读取失败。
    argfile_io: ArgFileIo,
    /// argfile 分词失败。
    argfile_tokenize: TokenizeIssue,
    /// `--kbd` 未实现。
    interactive_not_supported,
    /// 裸 `-`/`+`。
    bare_sign: []const u8,
    /// 短选项连写中遇到非布尔项。
    non_boolean_in_cluster: NonBooleanInCluster,
    /// 内存不足。
    out_of_memory,

    /// 返回对应控制流错误标签。
    pub fn code(self: ParseFailure) ParseError {
        return switch (self) {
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

    /// 将诊断写入任意 writer，不分配也不截断。
    pub fn write(self: *const ParseFailure, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.*) {
            .invalid_schema => |issue| switch (issue) {
                .invalid_key => |key| try writer.print(
                    "option key '{c}' is invalid",
                    .{key},
                ),
                .duplicate_key => |key| try writer.print(
                    "duplicate short key '-{c}'",
                    .{key},
                ),
                .duplicate_long => |long_name| try writer.print(
                    "duplicate long name '--{s}'",
                    .{long_name},
                ),
                .empty_long => |key| try writer.print(
                    "option '-{c}' has empty long name",
                    .{key},
                ),
                .reserved_long => |reserved| try writer.print(
                    "option '-{c}' has reserved long name '--{s}'",
                    .{ reserved.key, reserved.name },
                ),
            },
            .unknown_option => |unknown| switch (unknown) {
                .short => |key| try writer.print("unknown option: -{c}", .{key}),
                .plus => |key| try writer.print("unknown option: +{c}", .{key}),
                .long_name => |name| try writer.print("unknown option: --{s}", .{name}),
                .token => |token| try writer.print("unknown option: {s}", .{token}),
            },
            .ambiguous_prefix => |ambiguous| try writer.print(
                "ambiguous long option prefix '{s}' matches --{s} and --{s}",
                .{ ambiguous.prefix, ambiguous.first, ambiguous.second },
            ),
            .missing_value => |missing| switch (missing) {
                .token => |token| try writer.print(
                    "option '{s}' requires a value",
                    .{token},
                ),
                .option => |option| try writer.print(
                    "option '-{c}|--{s}' requires a value",
                    .{ option.key, option.long_name },
                ),
            },
            .invalid_value => |invalid| try writer.print(
                "option '-{c}|--{s}' could not parse value '{s}'",
                .{ invalid.option.key, invalid.option.long_name, invalid.raw },
            ),
            .missing_required => |option| try writer.print(
                "required option '-{c}|--{s}' is missing",
                .{ option.key, option.long_name },
            ),
            .unexpected_positional => |token| try writer.print(
                "unexpected positional argument: {s}",
                .{token},
            ),
            .argfile_missing_path => try writer.writeAll(
                "option '--argfile' must be followed by a filename",
            ),
            .argfile_io => |io_failure| try writer.print(
                "failed to read argfile '{s}'",
                .{io_failure.path},
            ),
            .argfile_tokenize => |issue| try writer.print(
                "failed to tokenize argfile content: {s}",
                .{switch (issue) {
                    .unclosed_quote => "unclosed quote",
                    .trailing_backslash => "trailing backslash",
                }},
            ),
            .interactive_not_supported => try writer.writeAll(
                "interactive --kbd is not supported in nz-arg MVP",
            ),
            .bare_sign => |token| try writer.print(
                "option '{s}' is not recognized",
                .{token},
            ),
            .non_boolean_in_cluster => |cluster| try writer.print(
                "option '{c}' is not boolean (in '{s}')",
                .{ cluster.key, cluster.token },
            ),
            .out_of_memory => try writer.writeAll("out of memory"),
        }
    }

    /// 渲染为 allocator 拥有的字符串，便于测试与边界展示。
    pub fn renderAlloc(
        self: *const ParseFailure,
        allocator: std.mem.Allocator,
    ) error{OutOfMemory}![]u8 {
        var allocating: std.Io.Writer.Allocating = .init(allocator);
        errdefer allocating.deinit();
        self.write(&allocating.writer) catch return error.OutOfMemory;
        return allocating.toOwnedSlice();
    }
};

/// 记录结构化失败并返回对应错误标签。
pub fn fail(failure: ?*ParseFailure, value: ParseFailure) ParseError {
    if (failure) |target| {
        target.* = value;
    }
    return value.code();
}

test "parse_failure_keeps_structured_payload" {
    var failure: ParseFailure = .out_of_memory;
    const result = fail(
        &failure,
        .{ .unknown_option = .{ .token = "--zzz" } },
    );
    try std.testing.expectEqual(ParseError.UnknownOption, result);
    try std.testing.expectEqualStrings("--zzz", failure.unknown_option.token);
    const text = try failure.renderAlloc(std.testing.allocator);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqualStrings("unknown option: --zzz", text);

    const quiet = fail(null, .out_of_memory);
    try std.testing.expectEqual(ParseError.OutOfMemory, quiet);
}

test "parse_failure_render_is_not_truncated" {
    const token: [700]u8 = @splat('x');
    const failure: ParseFailure = .{ .unexpected_positional = &token };
    const text = try failure.renderAlloc(std.testing.allocator);
    defer std.testing.allocator.free(text);
    try std.testing.expect(text.len > token.len);
    try std.testing.expect(std.mem.endsWith(u8, text, &token));
}
