//! CLI 执行上下文与工具入口共享契约。
//!
//! 工具实现只依赖此模块，不反向导入包根 `cli.zig`。

const std = @import("std");
pub const failure = @import("failure.zig");

/// CLI 失败负载。
pub const Fail = failure.Fail;

/// 参数解析包装：把结构化 `nz_arg.ParseFailure` 装入 CLI `Fail`。
pub const parseArgs = failure.parseArgs;

/// 工具 0 可注入行为（测试跳过按键等待）。
pub const Tool0Hooks = struct {
    /// 为 true 时 `--run-key` 不阻塞等待按键。
    skip_key_wait: bool = false,
};

/// 一次 CLI 运行或库调用的公共资源。
///
/// 测试可注入 `std.Io.Writer.Allocating` 的 writer 捕获输出。
pub const RunCtx = struct {
    /// 命令级 arena；产物统一挂这里。
    allocator: std.mem.Allocator,
    io: std.Io,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    /// 工具 0 可注入行为（测试跳过按键等待）。
    tool0_hooks: Tool0Hooks = .{},
};

test {
    std.testing.refAllDecls(@This());
    _ = failure;
}
