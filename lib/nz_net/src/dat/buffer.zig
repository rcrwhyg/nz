//! 可变字节缓冲。
//!
//! 对照 netwib `dat/buf.h` 的读写语义；不暴露 C 窗指针，内部用 `ArrayList(u8)`。

const std = @import("std");

/// 可读写的字节缓冲。
///
/// 写入后再读出应得到相同字节序列（spec `buf_roundtrip_bytes`）。
/// 增长操作显式携带分配器；不自动持有全局分配器。
pub const ByteBuffer = struct {
    bytes: std.ArrayList(u8) = .empty,

    /// 创建空缓冲。
    pub fn empty() ByteBuffer {
        return .{ .bytes = .empty };
    }

    /// 从已有字节切片复制创建缓冲。
    pub fn fromSlice(allocator: std.mem.Allocator, data: []const u8) !ByteBuffer {
        var buffer = ByteBuffer.empty();
        try buffer.bytes.appendSlice(allocator, data);
        return buffer;
    }

    /// 当前内容长度（字节）。
    pub fn length(self: *const ByteBuffer) usize {
        return self.bytes.items.len;
    }

    /// 缓冲是否为空。
    pub fn isEmpty(self: *const ByteBuffer) bool {
        return self.bytes.items.len == 0;
    }

    /// 只读视图。
    pub fn slice(self: *const ByteBuffer) []const u8 {
        return self.bytes.items;
    }

    /// 追加单字节。
    pub fn pushByte(self: *ByteBuffer, allocator: std.mem.Allocator, byte: u8) !void {
        try self.bytes.append(allocator, byte);
    }

    /// 追加字节切片。
    pub fn appendSlice(self: *ByteBuffer, allocator: std.mem.Allocator, data: []const u8) !void {
        try self.bytes.appendSlice(allocator, data);
    }

    /// 清空内容，保留已分配容量。
    pub fn clear(self: *ByteBuffer) void {
        self.bytes.clearRetainingCapacity();
    }

    /// 取出内部字节切片（所有权移交调用方）。
    pub fn toOwnedSlice(self: *ByteBuffer, allocator: std.mem.Allocator) ![]u8 {
        return self.bytes.toOwnedSlice(allocator);
    }

    /// 释放缓冲内存。
    pub fn deinit(self: *ByteBuffer, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
    }
};

test "buf_roundtrip_bytes" {
    const allocator = std.testing.allocator;
    var buffer = ByteBuffer.empty();
    defer buffer.deinit(allocator);
    try buffer.appendSlice(allocator, &[_]u8{ 0x01, 0x02, 0xFF });
    try buffer.pushByte(allocator, 0x00);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x02, 0xFF, 0x00 }, buffer.slice());
    try std.testing.expectEqual(@as(usize, 4), buffer.length());
    try std.testing.expect(!buffer.isEmpty());
    buffer.clear();
    try std.testing.expect(buffer.isEmpty());
    const owned = try buffer.toOwnedSlice(allocator);
    defer allocator.free(owned);
    try std.testing.expectEqual(@as(usize, 0), owned.len);
}

test "buffer_from_slice_constructor" {
    const allocator = std.testing.allocator;
    var buffer = try ByteBuffer.fromSlice(allocator, &[_]u8{ 0xAA, 0xBB });
    defer buffer.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, buffer.slice());
}
