//! 内存缓冲格式化。
//!
//! `std.Io.Writer.Allocating` 以分配器为后备，写失败唯一可能是 OOM；
//! 接口签名里的 `WriteFailed` 在此封装层集中标记 `unreachable`，
//! 使上层格式化辅助函数的错误集收窄为 `error{OutOfMemory}`。

const std = @import("std");

/// RAII 式内存格式化缓冲。
pub const Buf = struct {
    aw: std.Io.Writer.Allocating,

    /// 以给定分配器初始化。
    pub fn init(allocator: std.mem.Allocator) Buf {
        return .{ .aw = .init(allocator) };
    }

    /// 释放缓冲。
    pub fn deinit(self: *Buf) void {
        self.aw.deinit();
    }

    /// 底层 writer（print/writeAll 走 Buf 方法以免 WriteFailed 污染错误集）。
    pub fn w(self: *Buf) *std.Io.Writer {
        return &self.aw.writer;
    }

    /// 格式化写入。
    pub fn print(self: *Buf, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!void {
        // Allocating 后备写入唯一的失败路径是扩容 OOM（实现映射为 WriteFailed）。
        self.aw.writer.print(fmt, args) catch return error.OutOfMemory;
    }

    /// 原样写入。
    pub fn writeAll(self: *Buf, text: []const u8) error{OutOfMemory}!void {
        // 同 print：WriteFailed 即扩容 OOM。
        self.aw.writer.writeAll(text) catch return error.OutOfMemory;
    }

    /// 写入单字节。
    pub fn writeByte(self: *Buf, byte: u8) error{OutOfMemory}!void {
        // 同 print：WriteFailed 即扩容 OOM。
        self.aw.writer.writeByte(byte) catch return error.OutOfMemory;
    }

    /// 至此已写入的内容（引用内部缓冲，`deinit`/`toOwned` 后失效）。
    pub fn slice(self: *Buf) []const u8 {
        return self.aw.writer.buffered();
    }

    /// 转移所有权返回（之后 `deinit` 不再持有内存）。
    pub fn toOwned(self: *Buf) error{OutOfMemory}![]u8 {
        return self.aw.toOwnedSlice();
    }
};
