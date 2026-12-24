//! 测试专用 harness：堆分配保证 ctx 指针稳定。
//!
//! 仅测试引用；不进生产二进制。

const std = @import("std");
const cli_mod = @import("runtime.zig");

pub const TestHarness = struct {
    threaded: std.Io.Threaded,
    arena: std.heap.ArenaAllocator,
    out_aw: std.Io.Writer.Allocating,
    err_aw: std.Io.Writer.Allocating,
    ctx: cli_mod.RunCtx,

    /// 创建并返回稳定地址的 harness。
    pub fn init() error{OutOfMemory}!*TestHarness {
        const self = try std.heap.page_allocator.create(TestHarness);
        errdefer std.heap.page_allocator.destroy(self);
        self.* = .{
            .threaded = std.Io.Threaded.init(std.heap.page_allocator, .{}),
            .arena = std.heap.ArenaAllocator.init(std.heap.page_allocator),
            .out_aw = undefined,
            .err_aw = undefined,
            .ctx = undefined,
        };
        const allocator = self.arena.allocator();
        self.out_aw = .init(allocator);
        self.err_aw = .init(allocator);
        self.ctx = .{
            .allocator = allocator,
            .io = self.threaded.io(),
            .stdout = &self.out_aw.writer,
            .stderr = &self.err_aw.writer,
        };
        return self;
    }

    /// 释放 harness（含 arena 与 io）。
    pub fn deinit(self: *TestHarness) void {
        self.arena.deinit();
        self.threaded.deinit();
        std.heap.page_allocator.destroy(self);
    }

    /// 至此捕获的 stdout 文本（非破坏性，可多次读取）。
    pub fn stdoutText(self: *TestHarness) []const u8 {
        return self.out_aw.written();
    }

    /// 至此捕获的 stderr 文本（非破坏性，可多次读取）。
    pub fn stderrText(self: *TestHarness) []const u8 {
        return self.err_aw.written();
    }
};
