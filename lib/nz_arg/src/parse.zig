//! argv 解析状态机。

const std = @import("std");
const error_mod = @import("error.zig");
const argfile = @import("argfile.zig");
const schema_mod = @import("schema.zig");
const value_mod = @import("value.zig");

const ParseFailure = error_mod.ParseFailure;
const fail = error_mod.fail;
const ParseError = error_mod.ParseError;
const ArgSchema = schema_mod.ArgSchema;
const ParsedArgs = value_mod.ParsedArgs;

/// 解析模式。
pub const ParseMode = enum {
    /// 普通 CLI：处理 help / argfile；kbd 报错。
    cli,
    /// 工具 0 formupdate：抑制 help / argfile / kbd 特殊分支。
    form_update,
};

/// 解析成功结果。
pub const ParseOutcome = union(enum) {
    /// 得到参数值。
    parsed: ParsedArgs,
    /// 用户请求帮助（库不打印正文）。
    help: struct {
        /// 是否包含 Advanced。
        include_advanced: bool,
    },
};

/// 解析工具参数（`args` **不含**程序名）。
///
/// 分配器用于 MORE 收集与 argfile token；产物切片引用调用方数据，建议 arena。
/// `failure` 可选：需要面向用户文案时传入。
pub fn parse(
    allocator: std.mem.Allocator,
    io: std.Io,
    schema: *const ArgSchema,
    args: []const []const u8,
    mode: ParseMode,
    failure: ?*ParseFailure,
) ParseError!ParseOutcome {
    var parsed = ParsedArgs{};
    try parsed.initFromSchema(schema, failure);
    if (try parseInto(allocator, io, schema, args, mode, failure, &parsed)) |outcome| {
        return outcome;
    }
    if (mode == .cli) {
        try parsed.checkRequired(schema, failure);
    }
    return .{ .parsed = parsed };
}

fn parseInto(
    allocator: std.mem.Allocator,
    io: std.Io,
    schema: *const ArgSchema,
    tokens: []const []const u8,
    mode: ParseMode,
    failure: ?*ParseFailure,
    parsed: *ParsedArgs,
) ParseError!?ParseOutcome {
    var index: usize = 0;
    while (index < tokens.len) {
        const token = tokens[index];
        if (std.mem.eql(u8, token, "--")) {
            index += 1;
            try collectMore(allocator, schema, failure, parsed, tokens[index..]);
            return null;
        }
        if (std.mem.startsWith(u8, token, "--")) {
            if (try handleLong(allocator, io, schema, tokens, mode, failure, parsed, &index)) |outcome| {
                return outcome;
            }
            index += 1;
            continue;
        }
        if (token.len > 0 and token[0] == '+') {
            try handlePlus(schema, token, failure, parsed);
            index += 1;
            continue;
        }
        if (token.len > 0 and token[0] == '-') {
            try handleShort(schema, tokens, failure, parsed, &index);
            index += 1;
            continue;
        }
        // 位置参数：先填 Required，否则进 MORE
        if (parsed.firstUnsetRequiredKey(schema)) |key| {
            try parsed.setRaw(schema, key, token, failure);
            index += 1;
            continue;
        }
        try collectMore(allocator, schema, failure, parsed, tokens[index..]);
        return null;
    }
    return null;
}

fn collectMore(
    allocator: std.mem.Allocator,
    schema: *const ArgSchema,
    failure: ?*ParseFailure,
    parsed: *ParsedArgs,
    rest: []const []const u8,
) ParseError!void {
    if (rest.len == 0) return;
    if (!schema.allowsMore()) {
        return fail(failure, .unexpected_positional, "unexpected positional argument: {s}", .{rest[0]});
    }
    for (rest) |token| {
        try parsed.pushMore(allocator, token);
    }
}

fn handleLong(
    allocator: std.mem.Allocator,
    io: std.Io,
    schema: *const ArgSchema,
    tokens: []const []const u8,
    mode: ParseMode,
    failure: ?*ParseFailure,
    parsed: *ParsedArgs,
    index: *usize,
) ParseError!?ParseOutcome {
    const token = tokens[index.*];
    if (std.mem.eql(u8, token, "--")) {
        return null;
    }

    if (mode == .cli) {
        if (std.mem.eql(u8, token, "--help") or std.mem.eql(u8, token, "--?")) {
            return .{ .help = .{ .include_advanced = false } };
        }
        if (std.mem.eql(u8, token, "--help2") or std.mem.eql(u8, token, "--??")) {
            return .{ .help = .{ .include_advanced = true } };
        }
        if (std.mem.eql(u8, token, "--argfile")) {
            index.* += 1;
            if (index.* >= tokens.len) {
                return fail(failure, .argfile_missing_path, "option '--argfile' must be followed by a filename", .{});
            }
            // argfile token 有意保留在分配器上：ParsedArgs 的字符串值引用这些切片，
            // 由调用方 arena 统一回收（见 root.zig 内存约定）。
            const file_tokens = try argfile.loadArgfileTokens(allocator, io, tokens[index.*], failure);
            if (try parseInto(allocator, io, schema, file_tokens, mode, failure, parsed)) |outcome| {
                return outcome;
            }
            return null;
        }
        if (std.mem.eql(u8, token, "--kbd") or std.mem.startsWith(u8, token, "--kbd-")) {
            return fail(failure, .interactive_not_supported, "interactive --kbd is not supported in nz-arg MVP", .{});
        }
    }

    if (std.mem.startsWith(u8, token, "--no-")) {
        const name = token[5..];
        const spec = try schema.resolveLongName(name, failure);
        if (spec.value_kind != .boolean) {
            return fail(failure, .unknown_option, "unknown option: {s}", .{token});
        }
        try parsed.setBoolean(spec.key, false, failure);
        return null;
    }

    const name = token[2..];
    if (name.len == 0) {
        return fail(failure, .bare_sign, "option '{s}' is not recognized", .{token});
    }
    const spec = try schema.resolveLongName(name, failure);
    if (spec.value_kind == .boolean) {
        try parsed.setBoolean(spec.key, true, failure);
        return null;
    }
    index.* += 1;
    if (index.* >= tokens.len) {
        return fail(failure, .missing_value, "option '{s}' requires a value", .{token});
    }
    try parsed.setRaw(schema, spec.key, tokens[index.*], failure);
    return null;
}

fn handlePlus(
    schema: *const ArgSchema,
    token: []const u8,
    failure: ?*ParseFailure,
    parsed: *ParsedArgs,
) ParseError!void {
    if (std.mem.eql(u8, token, "+")) {
        return fail(failure, .bare_sign, "option '{s}' is not recognized", .{token});
    }
    const keys = token[1..];
    if (keys.len == 0) {
        return fail(failure, .bare_sign, "option '{s}' is not recognized", .{token});
    }
    for (keys) |key| {
        const spec = schema.findByKey(key) orelse {
            return fail(failure, .unknown_option, "unknown option: +{c}", .{key});
        };
        if (spec.value_kind != .boolean) {
            return fail(failure, .non_boolean_in_cluster, "option '{c}' is not boolean (in '{s}')", .{ key, token });
        }
        try parsed.setBoolean(key, false, failure);
    }
}

fn handleShort(
    schema: *const ArgSchema,
    tokens: []const []const u8,
    failure: ?*ParseFailure,
    parsed: *ParsedArgs,
    index: *usize,
) ParseError!void {
    const token = tokens[index.*];
    if (std.mem.eql(u8, token, "-")) {
        return fail(failure, .bare_sign, "option '{s}' is not recognized", .{token});
    }
    const body = token[1..];
    if (body.len == 0) {
        return fail(failure, .bare_sign, "option '{s}' is not recognized", .{token});
    }

    // 多字符：全部必须是布尔连写
    if (body.len > 1) {
        for (body) |key| {
            const spec = schema.findByKey(key) orelse {
                return fail(failure, .unknown_option, "unknown option: -{c}", .{key});
            };
            if (spec.value_kind != .boolean) {
                return fail(failure, .non_boolean_in_cluster, "option '{c}' is not boolean (in '{s}')", .{ key, token });
            }
            try parsed.setBoolean(key, true, failure);
        }
        return;
    }

    const key = body[0];
    const spec = schema.findByKey(key) orelse {
        return fail(failure, .unknown_option, "unknown option: -{c}", .{key});
    };
    if (spec.value_kind == .boolean) {
        try parsed.setBoolean(key, true, failure);
        return;
    }
    index.* += 1;
    if (index.* >= tokens.len) {
        return fail(failure, .missing_value, "option '-{c}|--{s}' requires a value", .{ key, spec.long_name });
    }
    try parsed.setRaw(schema, key, tokens[index.*], failure);
}
