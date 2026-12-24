//! `nz` CLI 库面：登记表、工具 0、分发（二进制入口见 `main.zig`）。

const std = @import("std");
const nz_arg = @import("nz_arg");

pub const contract = @import("cli/contract.zig");
pub const privacy = @import("cli/privacy.zig");
pub const security = @import("cli/security.zig");
pub const tool_model = @import("cli/tool_model.zig");
pub const tool_security = @import("cli/tool_security.zig");
pub const tool_disposition = @import("cli/tool_disposition.zig");
pub const tool_schemas = @import("cli/tool_schemas.zig");
pub const version = @import("cli/version.zig");
pub const failure = @import("cli/failure.zig");
pub const runtime = @import("cli/runtime.zig");
pub const session = @import("cli/session.zig");
pub const session_protocol = @import("cli/session_protocol.zig");
pub const api = @import("cli/api.zig");
pub const protocol = @import("cli/protocol.zig");
pub const error_text = @import("cli/error_text.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("cli/registry.zig");
    _ = @import("cli/contract.zig");
    _ = @import("cli/privacy.zig");
    _ = @import("cli/security.zig");
    _ = @import("cli/tool_model.zig");
    _ = @import("cli/tool_security.zig");
    _ = @import("cli/tool_disposition.zig");
    _ = @import("cli/tool_schemas.zig");
    _ = @import("cli/failure.zig");
    _ = @import("cli/runtime.zig");
    _ = @import("cli/session.zig");
    _ = @import("cli/session_protocol.zig");
    _ = @import("cli/api.zig");
    _ = @import("cli/protocol.zig");
    _ = @import("cli/app.zig");
    _ = @import("cli/command_file.zig");
    _ = @import("cli/error_text.zig");
    _ = @import("cli/surface.zig");
    _ = @import("cli/tool0.zig");
    _ = @import("cli/tools/tools.zig");
}

/// CLI 失败负载（`union(enum)`）；error set 仍用于控制流。
pub const Fail = failure.Fail;

/// 参数解析包装：把结构化 `nz_arg.ParseFailure` 装入 CLI `Fail`。
pub const parseArgs = failure.parseArgs;

/// 一次 CLI 运行或库调用的公共资源。
pub const RunCtx = runtime.RunCtx;

/// 工具 0 可注入行为。
pub const Tool0Hooks = runtime.Tool0Hooks;

test "m3_internal_execution_not_exported" {
    try std.testing.expect(!@hasDecl(@This(), "tools"));
    try std.testing.expect(!@hasDecl(@This(), "registry"));
    try std.testing.expect(!@hasDecl(@This(), "tool0"));
    try std.testing.expect(!@hasDecl(@This(), "command_file"));
    try std.testing.expect(!@hasDecl(@This(), "app"));
    try std.testing.expect(!@hasDecl(@This(), "surface"));
    try std.testing.expect(@hasDecl(@This(), "api"));
    try std.testing.expect(@hasDecl(@This(), "security"));
}
