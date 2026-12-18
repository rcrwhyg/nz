//! `nz` CLI 库面：登记表、工具 0、分发（二进制入口见 `main.zig`）。

const std = @import("std");
const nz_arg = @import("nz_arg");

pub const registry = @import("cli/registry.zig");
pub const tool_schemas = @import("cli/tool_schemas.zig");
pub const version = @import("cli/version.zig");
pub const command_file = @import("cli/command_file.zig");
pub const failure = @import("cli/failure.zig");
pub const error_text = @import("cli/error_text.zig");
pub const surface = @import("cli/surface.zig");
pub const tool0 = @import("cli/tool0.zig");
pub const tools = @import("cli/tools/tools.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("cli/registry.zig");
    _ = @import("cli/tool_schemas.zig");
    _ = @import("cli/failure.zig");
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

/// 一次 CLI 运行的公共资源（命令级 arena + io + 输出流）。
///
/// 测试可注入 `std.Io.Writer.Allocating` 的 writer 捕获输出。
pub const RunCtx = struct {
    /// 命令级 arena；产物统一挂这里。
    allocator: std.mem.Allocator,
    io: std.Io,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    /// 工具 0 可注入行为（测试跳过按键等待）。
    tool0_hooks: tool0.Tool0Hooks = .{},
};
