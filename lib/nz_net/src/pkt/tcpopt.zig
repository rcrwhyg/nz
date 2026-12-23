//! TCP options 类型化编解码。
//!
//! 对照 `pkt/tcpopt.c`、`tcpopt.h` 与 `tcpopts.h`：覆盖 END、NOOP、MSS、
//! Window Scale、SACK Permitted、SACK、Echo、Timestamp 与 CC 选项。

const std = @import("std");
const err = @import("../err.zig");

/// 单个 TCP option 的最大线上长度。
pub const max_len: usize = 40;
/// SACK 最大 block 数。
pub const max_sack_blocks: usize = 4;

/// 线上 TCP option 类型字节。
pub const OptionType = enum(u8) {
    /// End of option list。
    end = 0,
    /// No Operation。
    noop = 1,
    /// Maximum Segment Size。
    mss = 2,
    /// Window Scale。
    window_scale = 3,
    /// SACK Permitted。
    sack_permitted = 4,
    /// Selective Acknowledgment。
    sack = 5,
    /// TCP Echo Request。
    echo_request = 6,
    /// TCP Echo Reply。
    echo_reply = 7,
    /// TCP Timestamp。
    timestamp = 8,
    /// Connection Count。
    cc = 11,
    /// Connection Count New。
    ccnew = 12,
    /// Connection Count Echo。
    ccecho = 13,
};

/// MSS option。
pub const Mss = struct {
    /// 最大段大小。
    max_segment_size: u16 = 0,
};

/// Window Scale option。
pub const WindowScale = struct {
    /// 左移位数；上游缺省为 1。
    shift: u8 = 1,
};

/// SACK option。
pub const Sack = struct {
    /// 有效 block 数（0–4）。
    stored_values: u8 = 0,
    /// block 左边界。
    left_edge: [max_sack_blocks]u32 = @splat(0),
    /// block 右边界。
    right_edge: [max_sack_blocks]u32 = @splat(0),
};

/// Echo Request/Reply option。
pub const Echo = struct {
    /// 32 位 echo 数据。
    data: u32 = 0,
};

/// Timestamp option。
pub const Timestamp = struct {
    /// 当前发送方时间戳。
    val: u32 = 0,
    /// 最近收到的对端时间戳。
    echo_reply: u32 = 0,
};

/// Connection Count 系列 option。
pub const ConnectionCount = struct {
    /// 32 位连接计数。
    count: u32 = 0,
};

/// 类型化 TCP option。
pub const Option = union(enum) {
    /// End of option list。
    end: void,
    /// No Operation。
    noop: void,
    /// Maximum Segment Size。
    mss: Mss,
    /// Window Scale。
    window_scale: WindowScale,
    /// SACK Permitted。
    sack_permitted: void,
    /// SACK。
    sack: Sack,
    /// Echo Request。
    echo_request: Echo,
    /// Echo Reply。
    echo_reply: Echo,
    /// Timestamp。
    timestamp: Timestamp,
    /// Connection Count。
    cc: ConnectionCount,
    /// Connection Count New。
    ccnew: ConnectionCount,
    /// Connection Count Echo。
    ccecho: ConnectionCount,
};

/// 单次解码结果。
pub const Decoded = struct {
    /// 已解码 option。
    option: Option,
    /// 该 option 在输入中占用的字节数。
    consumed: usize,
};

/// 按上游 `tcpopt_initdefault` 构造默认 option。
///
/// Echo Request 使用 `random.nextU16()` 生成 1..65535 的确定性可注入初值。
pub fn initDefault(
    option_type: OptionType,
    random: anytype,
) err.Error!Option {
    return switch (option_type) {
        .end => .{ .end = {} },
        .noop => .{ .noop = {} },
        .mss => .{ .mss = .{} },
        .window_scale => .{ .window_scale = .{} },
        .sack_permitted => .{ .sack_permitted = {} },
        .sack => .{ .sack = .{} },
        .echo_request => .{ .echo_request = .{
            .data = 1 + (random.nextU16() % 0xFFFF),
        } },
        .echo_reply => .{ .echo_reply = .{} },
        .timestamp => .{ .timestamp = .{} },
        .cc => .{ .cc = .{} },
        .ccnew => .{ .ccnew = .{} },
        .ccecho => .{ .ccecho = .{} },
    };
}

/// 编码一个 option 并追加到输出缓冲。
pub fn append(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option: Option,
) err.Error!void {
    switch (option) {
        .end => try appendSingle(allocator, out, .end),
        .noop => try appendSingle(allocator, out, .noop),
        .mss => |value| {
            try ensureAndAppendHeader(allocator, out, 4);
            out.appendAssumeCapacity(@backingInt(OptionType.mss));
            out.appendAssumeCapacity(4);
            appendU16AssumeCapacity(out, value.max_segment_size);
        },
        .window_scale => |value| {
            try ensureAndAppendHeader(allocator, out, 3);
            out.appendAssumeCapacity(@backingInt(OptionType.window_scale));
            out.appendAssumeCapacity(3);
            out.appendAssumeCapacity(value.shift);
        },
        .sack_permitted => {
            try ensureAndAppendHeader(allocator, out, 2);
            out.appendAssumeCapacity(
                @backingInt(OptionType.sack_permitted),
            );
            out.appendAssumeCapacity(2);
        },
        .sack => |value| try appendSack(allocator, out, value),
        .echo_request => |value| try appendEcho(
            allocator,
            out,
            OptionType.echo_request,
            value,
        ),
        .echo_reply => |value| try appendEcho(
            allocator,
            out,
            OptionType.echo_reply,
            value,
        ),
        .timestamp => |value| {
            try ensureAndAppendHeader(allocator, out, 10);
            out.appendAssumeCapacity(@backingInt(OptionType.timestamp));
            out.appendAssumeCapacity(10);
            appendU32AssumeCapacity(out, value.val);
            appendU32AssumeCapacity(out, value.echo_reply);
        },
        .cc => |value| try appendConnectionCount(
            allocator,
            out,
            OptionType.cc,
            value,
        ),
        .ccnew => |value| try appendConnectionCount(
            allocator,
            out,
            OptionType.ccnew,
            value,
        ),
        .ccecho => |value| try appendConnectionCount(
            allocator,
            out,
            OptionType.ccecho,
            value,
        ),
    }
}

fn appendSingle(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option_type: OptionType,
) err.Error!void {
    out.append(allocator, @backingInt(option_type)) catch
        return err.Error.OutOfMemory;
}

fn ensureAndAppendHeader(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    length: usize,
) err.Error!void {
    out.ensureUnusedCapacity(allocator, length) catch
        return err.Error.OutOfMemory;
}

fn appendSack(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: Sack,
) err.Error!void {
    if (value.stored_values > max_sack_blocks) {
        return err.Error.InvalidParameter;
    }
    const length: u8 = @intCast(2 + value.stored_values * 8);
    try ensureAndAppendHeader(allocator, out, length);
    out.appendAssumeCapacity(@backingInt(OptionType.sack));
    out.appendAssumeCapacity(length);
    var index: usize = 0;
    while (index < value.stored_values) : (index += 1) {
        appendU32AssumeCapacity(out, value.left_edge[index]);
        appendU32AssumeCapacity(out, value.right_edge[index]);
    }
}

fn appendEcho(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option_type: OptionType,
    value: Echo,
) err.Error!void {
    try ensureAndAppendHeader(allocator, out, 6);
    out.appendAssumeCapacity(@backingInt(option_type));
    out.appendAssumeCapacity(6);
    appendU32AssumeCapacity(out, value.data);
}

fn appendConnectionCount(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    option_type: OptionType,
    value: ConnectionCount,
) err.Error!void {
    try ensureAndAppendHeader(allocator, out, 6);
    out.appendAssumeCapacity(@backingInt(option_type));
    out.appendAssumeCapacity(6);
    appendU32AssumeCapacity(out, value.count);
}

fn appendU16AssumeCapacity(
    out: *std.ArrayList(u8),
    value: u16,
) void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    out.appendSliceAssumeCapacity(&bytes);
}

fn appendU32AssumeCapacity(
    out: *std.ArrayList(u8),
    value: u32,
) void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    out.appendSliceAssumeCapacity(&bytes);
}

/// 从输入起始位置解码一个 option，返回 option 与实际占用字节。
pub fn decode(data: []const u8) err.Error!Decoded {
    if (data.len == 0) return err.Error.InvalidParameter;
    const option_type: OptionType = switch (data[0]) {
        0 => .end,
        1 => .noop,
        2 => .mss,
        3 => .window_scale,
        4 => .sack_permitted,
        5 => .sack,
        6 => .echo_request,
        7 => .echo_reply,
        8 => .timestamp,
        11 => .cc,
        12 => .ccnew,
        13 => .ccecho,
        else => return err.Error.NotImplemented,
    };
    if (option_type == .end or option_type == .noop) {
        return .{
            .option = if (option_type == .end)
                .{ .end = {} }
            else
                .{ .noop = {} },
            .consumed = 1,
        };
    }
    if (data.len < 2) return err.Error.InvalidParameter;
    const length = data[1];
    if (length < 2 or length > max_len or length > data.len) {
        return err.Error.InvalidParameter;
    }
    switch (option_type) {
        .end, .noop => unreachable,
        .mss => {
            if (length != 4) return err.Error.InvalidParameter;
            return .{
                .option = .{ .mss = .{
                    .max_segment_size = std.mem.readInt(
                        u16,
                        data[2..4],
                        .big,
                    ),
                } },
                .consumed = length,
            };
        },
        .window_scale => {
            if (length != 3) return err.Error.InvalidParameter;
            return .{
                .option = .{ .window_scale = .{
                    .shift = data[2],
                } },
                .consumed = length,
            };
        },
        .sack_permitted => {
            if (length != 2) return err.Error.InvalidParameter;
            return .{
                .option = .{ .sack_permitted = {} },
                .consumed = length,
            };
        },
        .sack => {
            const payload_len = length - 2;
            if (payload_len % 8 != 0) {
                return err.Error.InvalidParameter;
            }
            const stored_values = payload_len / 8;
            if (stored_values > max_sack_blocks) {
                return err.Error.InvalidParameter;
            }
            var value = Sack{
                .stored_values = @intCast(stored_values),
            };
            var index: usize = 0;
            while (index < stored_values) : (index += 1) {
                const offset = 2 + index * 8;
                value.left_edge[index] = std.mem.readInt(
                    u32,
                    data[offset..][0..4],
                    .big,
                );
                value.right_edge[index] = std.mem.readInt(
                    u32,
                    data[offset + 4 ..][0..4],
                    .big,
                );
            }
            return .{
                .option = .{ .sack = value },
                .consumed = length,
            };
        },
        .echo_request, .echo_reply => {
            if (length != 6) return err.Error.InvalidParameter;
            const echo = Echo{
                .data = std.mem.readInt(u32, data[2..6], .big),
            };
            return .{
                .option = if (option_type == .echo_request)
                    .{ .echo_request = echo }
                else
                    .{ .echo_reply = echo },
                .consumed = length,
            };
        },
        .timestamp => {
            if (length != 10) return err.Error.InvalidParameter;
            return .{
                .option = .{ .timestamp = .{
                    .val = std.mem.readInt(u32, data[2..6], .big),
                    .echo_reply = std.mem.readInt(
                        u32,
                        data[6..10],
                        .big,
                    ),
                } },
                .consumed = length,
            };
        },
        .cc, .ccnew, .ccecho => {
            if (length != 6) return err.Error.InvalidParameter;
            const value = ConnectionCount{
                .count = std.mem.readInt(u32, data[2..6], .big),
            };
            return .{
                .option = switch (option_type) {
                    .cc => .{ .cc = value },
                    .ccnew => .{ .ccnew = value },
                    .ccecho => .{ .ccecho = value },
                    else => unreachable,
                },
                .consumed = length,
            };
        },
    }
}

const FixedRandom = struct {
    value: u16 = 0x1234,

    fn nextU16(self: *FixedRandom) u16 {
        const result = self.value;
        self.value +%= 1;
        return result;
    }
};

fn expectOptionBytes(
    option: Option,
    expected: []const u8,
) !void {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try append(allocator, &bytes, option);
    try std.testing.expectEqualSlices(u8, expected, bytes.items);
    const decoded = try decode(bytes.items);
    try std.testing.expectEqual(bytes.items.len, decoded.consumed);
    var roundtrip: std.ArrayList(u8) = .empty;
    defer roundtrip.deinit(allocator);
    try append(allocator, &roundtrip, decoded.option);
    try std.testing.expectEqualSlices(
        u8,
        bytes.items,
        roundtrip.items,
    );
}

test "tcpopt_defaults_and_echo_request_random" {
    var random = FixedRandom{};
    try std.testing.expect(
        (try initDefault(.mss, &random)) == .mss,
    );
    try std.testing.expectEqual(
        @as(u8, 1),
        (try initDefault(.window_scale, &random)).window_scale.shift,
    );
    const echo = try initDefault(.echo_request, &random);
    try std.testing.expectEqual(
        @as(u32, 0x1235),
        echo.echo_request.data,
    );
    const reply = try initDefault(.echo_reply, &random);
    try std.testing.expectEqual(@as(u32, 0), reply.echo_reply.data);
}

test "tcpopt_fixed_vectors_and_roundtrip" {
    try expectOptionBytes(.{ .end = {} }, &.{0});
    try expectOptionBytes(.{ .noop = {} }, &.{1});
    try expectOptionBytes(
        .{ .mss = .{ .max_segment_size = 1460 } },
        &.{ 2, 4, 0x05, 0xb4 },
    );
    try expectOptionBytes(
        .{ .window_scale = .{ .shift = 7 } },
        &.{ 3, 3, 7 },
    );
    try expectOptionBytes(.{ .sack_permitted = {} }, &.{ 4, 2 });
    try expectOptionBytes(
        .{ .echo_request = .{ .data = 0x12345678 } },
        &.{ 6, 6, 0x12, 0x34, 0x56, 0x78 },
    );
    try expectOptionBytes(
        .{ .echo_reply = .{ .data = 0x87654321 } },
        &.{ 7, 6, 0x87, 0x65, 0x43, 0x21 },
    );
    try expectOptionBytes(
        .{ .timestamp = .{ .val = 1, .echo_reply = 2 } },
        &.{ 8, 10, 0, 0, 0, 1, 0, 0, 0, 2 },
    );
    try expectOptionBytes(
        .{ .cc = .{ .count = 10 } },
        &.{ 11, 6, 0, 0, 0, 10 },
    );
    try expectOptionBytes(
        .{ .ccnew = .{ .count = 11 } },
        &.{ 12, 6, 0, 0, 0, 11 },
    );
    try expectOptionBytes(
        .{ .ccecho = .{ .count = 12 } },
        &.{ 13, 6, 0, 0, 0, 12 },
    );
}

test "tcpopt_sack_blocks_and_roundtrip" {
    var value = Sack{
        .stored_values = 2,
    };
    value.left_edge[0] = 100;
    value.right_edge[0] = 200;
    value.left_edge[1] = 300;
    value.right_edge[1] = 400;
    try expectOptionBytes(.{ .sack = value }, &.{
        5, 18, 0, 0,   0, 100,
        0, 0,  0, 200, 0, 0,
        1, 44, 0, 0,   1, 144,
    });
}

test "tcpopt_rejects_invalid_and_truncated_options" {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        append(allocator, &bytes, .{ .sack = .{
            .stored_values = 5,
        } }),
    );
    try std.testing.expectEqual(@as(usize, 0), bytes.items.len);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{2}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 2, 3, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 5, 11, 0, 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(&.{ 5, 42 }),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        decode(&.{30}),
    );
}
