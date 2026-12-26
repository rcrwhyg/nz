//! DNS over TLS（RFC 7858）消息帧编解码。
//!
//! DoT 在 TLS 记录之上复用 RFC 1035 TCP DNS 的两字节大端长度前缀。本模块只
//! 处理流帧边界与 DNS 最小消息约束；TLS 连接由 `nz_net.crypto` 的显式 provider
//! 负责，不在这里隐式打开网络或读取系统熵。

const std = @import("std");
const err = @import("../err.zig");
const dns = @import("dns.zig");

/// 单条 DNS 消息的最大线上长度（RFC 1035 长度字段上限）。
pub const max_message_len: usize = std.math.maxInt(u16);

/// 流解析资源上限。
pub const Limits = struct {
    /// 输入流总字节上限。
    max_stream_bytes: usize = 1_048_576,
    /// 单次解析允许的帧数上限。
    max_frames: usize = 4_096,
};

/// 已切分的一帧，`payload` 借用输入流内存。
pub const Frame = struct {
    /// 两字节长度前缀在输入流中的偏移。
    prefix_offset: usize,
    /// 去掉长度前缀后的 DNS 消息。
    payload: []const u8,
};

/// 解码后的 DNS-over-TLS 帧流。
pub const DecodedStream = struct {
    frames: []Frame,
    allocator: std.mem.Allocator,

    /// 释放帧数组；载荷切片仍由调用方的输入流持有。
    pub fn deinit(self: *DecodedStream) void {
        self.allocator.free(self.frames);
        self.* = undefined;
    }
};

/// 按 RFC 7858 切分完整的 DoT 流。
///
/// 截断前缀、截断载荷、小于 DNS 头长度的消息、零帧输入和超过限额的流都返回
/// `InvalidParameter`。不校验长度前缀之外是否还有 TLS 记录层。
pub fn decodeStream(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedStream {
    if (bytes.len == 0 or bytes.len > limits.max_stream_bytes) {
        return err.Error.InvalidParameter;
    }
    var frames: std.ArrayList(Frame) = .empty;
    errdefer frames.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < bytes.len) {
        if (bytes.len - cursor < 2) return err.Error.InvalidParameter;
        const length = std.mem.readInt(u16, bytes[cursor..][0..2], .big);
        if (length < dns.header_wire_len) return err.Error.InvalidParameter;
        const payload_start = cursor + 2;
        const payload_end = payload_start + length;
        if (payload_end > bytes.len) return err.Error.InvalidParameter;
        if (frames.items.len >= limits.max_frames) {
            return err.Error.InvalidParameter;
        }
        frames.append(allocator, .{
            .prefix_offset = cursor,
            .payload = bytes[payload_start..payload_end],
        }) catch return err.Error.OutOfMemory;
        cursor = payload_end;
    }
    const owned = frames.toOwnedSlice(allocator) catch
        return err.Error.OutOfMemory;
    return .{
        .frames = owned,
        .allocator = allocator,
    };
}

/// 为单条 DNS 消息添加两字节大端长度前缀。
pub fn encodeFrame(
    allocator: std.mem.Allocator,
    message: []const u8,
) err.Error![]u8 {
    if (message.len < dns.header_wire_len or message.len > max_message_len) {
        return err.Error.InvalidParameter;
    }
    const out = allocator.alloc(u8, message.len + 2) catch
        return err.Error.OutOfMemory;
    std.mem.writeInt(u16, out[0..2], @intCast(message.len), .big);
    @memcpy(out[2..], message);
    return out;
}

fn testDnsHeader(id: u16, qr: bool) [dns.header_wire_len]u8 {
    var header: [dns.header_wire_len]u8 = @splat(0);
    std.mem.writeInt(u16, header[0..2], id, .big);
    header[2] = if (qr) 0x80 else 0x00;
    return header;
}

test "dot_encodes_and_decodes_multiple_frames" {
    const allocator = std.testing.allocator;
    const first = testDnsHeader(0x1234, false);
    const second = testDnsHeader(0xabcd, true);
    const first_frame = try encodeFrame(allocator, &first);
    defer allocator.free(first_frame);
    const second_frame = try encodeFrame(allocator, &second);
    defer allocator.free(second_frame);

    const stream = try allocator.alloc(u8, first_frame.len + second_frame.len);
    defer allocator.free(stream);
    @memcpy(stream[0..first_frame.len], first_frame);
    @memcpy(stream[first_frame.len..], second_frame);

    var decoded = try decodeStream(allocator, stream, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 2), decoded.frames.len);
    try std.testing.expectEqual(@as(usize, 0), decoded.frames[0].prefix_offset);
    try std.testing.expectEqual(@as(usize, first_frame.len), decoded.frames[1].prefix_offset);
    try std.testing.expectEqualSlices(u8, &first, decoded.frames[0].payload);
    try std.testing.expectEqualSlices(u8, &second, decoded.frames[1].payload);
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, decoded.frames[0].payload[0..2], .big));
    try std.testing.expect((decoded.frames[1].payload[2] & 0x80) != 0);
}

test "dot_rejects_truncated_invalid_and_over_limit_streams" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, &.{}, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, &.{0}, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, &.{ 0, 0 }, .{}),
    );
    const short_message = [_]u8{ 0, 11 } ++ @as([11]u8, @splat(0));
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, &short_message, .{}),
    );
    const truncated = [_]u8{ 0, 12 } ++ @as([11]u8, @splat(0));
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, &truncated, .{}),
    );

    const header = testDnsHeader(1, false);
    const frame = try encodeFrame(allocator, &header);
    defer allocator.free(frame);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, frame, .{ .max_stream_bytes = frame.len - 1 }),
    );
    const two_frames = try allocator.alloc(u8, frame.len * 2);
    defer allocator.free(two_frames);
    @memcpy(two_frames[0..frame.len], frame);
    @memcpy(two_frames[frame.len..], frame);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeStream(allocator, two_frames, .{ .max_frames = 1 }),
    );
}

test "dot_rejects_invalid_encode_lengths" {
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeFrame(std.testing.allocator, &.{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeFrame(std.testing.allocator, &@as([11]u8, @splat(0))),
    );
}

test "dot_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    var seed: u32 = 0x444f545f;
    var buffer: [96]u8 = undefined;
    for (0..256) |_| {
        seed = seed *% 1_664_525 +% 1_013_904_223;
        const length = seed % (buffer.len + 1);
        var cursor: usize = 0;
        while (cursor < length) : (cursor += 1) {
            seed = seed *% 1_664_525 +% 1_013_904_223;
            buffer[cursor] = @truncate(seed >> 16);
        }
        if (decodeStream(allocator, buffer[0..length], .{})) |decoded_value| {
            var decoded = decoded_value;
            decoded.deinit();
        } else |_| {}
    }
}
