//! `nz-arg`：对齐 netwox toolarg 语义的参数描述与解析。
//!
//! 供 `nz` CLI、工具 0、未来 GUI Form 共用。不依赖 `nz-net`，不打印帮助，不删文件。
//!
//! 内存约定：解析产物（`ParsedArgs.more` 与 argfile token）在调用方分配器上分配；
//! 值切片引用传入的 token / schema 静态数据——调用方应使用 arena，
//! 并保证 `args` 与 schema 数据在 `ParsedArgs` 使用期间存活。

const std = @import("std");

pub const error_mod = @import("error.zig");
pub const schema = @import("schema.zig");
pub const value = @import("value.zig");
pub const cmdline = @import("cmdline.zig");
pub const argfile = @import("argfile.zig");
pub const parse_mod = @import("parse.zig");

pub const ParseError = error_mod.ParseError;
pub const ParseErrorKind = error_mod.ParseErrorKind;
pub const ParseFailure = error_mod.ParseFailure;
pub const ArgClass = schema.ArgClass;
pub const ValueKind = schema.ValueKind;
pub const ArgSpec = schema.ArgSpec;
pub const ArgSchema = schema.ArgSchema;
pub const ArgValue = value.ArgValue;
pub const ParsedArgs = value.ParsedArgs;
pub const tokenize = cmdline.tokenize;
pub const loadArgfileTokens = argfile.loadArgfileTokens;
pub const ParseMode = parse_mod.ParseMode;
pub const ParseOutcome = parse_mod.ParseOutcome;
pub const parse = parse_mod.parse;

test {
    std.testing.refAllDecls(@This());
    _ = @import("error.zig");
    _ = @import("schema.zig");
    _ = @import("value.zig");
    _ = @import("cmdline.zig");
    _ = @import("argfile.zig");
    _ = @import("parse.zig");
    _ = @import("acceptance_tests.zig");
    _ = @import("edge_tests.zig");
}
