//! netwox 性能测量私有协议（工具 155–158）。
//!
//! 所有整数字段均为大端。公共头为 `size` 与 `type`；HELLO/DATA/BYE/BYEACK
//! 分别编码为 20/≥24/12/8 字节，对齐 `modules/perf.c`。

const std = @import("std");

/// 性能消息类型数值。
pub const MessageType = enum(u32) {
    /// HELLO，携带版本、duration 与数据块大小。
    hello = 1,
    /// DATA，携带发送/接收时间戳。
    data = 2,
    /// BYE，携带已发送 DATA 数。
    bye = 3,
    /// BYEACK。
    bye_ack = 4,
};

/// UDP 时间戳（秒 + 纳秒）。
pub const Timestamp = struct {
    /// Unix 秒。
    sec: u32 = 0,
    /// 纳秒。
    nsec: u32 = 0,
};

/// HELLO 负载。
pub const Hello = struct {
    /// 协议版本；当前仅支持 1。
    version: u32 = 1,
    /// 测试持续时间（毫秒）。
    duration_ms: u32,
    /// DATA 帧总长度。
    data_size: u32,
};

/// DATA 负载。
pub const Data = struct {
    /// DATA 帧总长度（含头和 24 字节有效字段）。
    total_size: u32,
    /// 发送端时间戳。
    send_time: Timestamp = .{},
    /// 接收端时间戳。
    receive_time: Timestamp = .{},
};

/// BYE 负载。
pub const Bye = struct {
    /// 已发送 DATA 帧数。
    num_data_sent: u32,
};

/// 一条完整 perf 消息。
pub const Message = union(enum) {
    /// HELLO。
    hello: Hello,
    /// DATA。
    data: Data,
    /// BYE。
    bye: Bye,
    /// BYEACK。
    bye_ack: void,
};

/// 流式读取结果。
pub const ReadEvent = union(enum) {
    /// 完整消息。
    message: Message,
    /// 对端关闭。
    ended,
    /// 在时限内没有完整消息。
    timeout,
};

/// perf 协议与传输失败。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 字段或长度非法。
    InvalidParameter,
    /// 帧格式、版本或类型非法。
    Protocol,
    /// 在时限内未收到完整帧。
    Timeout,
    /// 底层通道失败或提前关闭。
    Channel,
};

/// 性能客户端失败集合。
pub const ClientError = Error || error{
    /// 标准输出失败。
    Output,
};

/// 时钟源；与真实 `netwib_time` 相同，全部使用实时钟。
pub const TimeSource = struct {
    context: ?*anyopaque = null,
    now_ns: *const fn (?*anyopaque, std.Io) i96,

    /// 读取当前 Unix 纳秒时间。
    pub fn nowNs(self: TimeSource, io: std.Io) i96 {
        return self.now_ns(self.context, io);
    }

    /// 使用系统实时钟。
    pub fn real() TimeSource {
        return .{ .now_ns = realNowNs };
    }
};

/// 性能客户端配置。
pub const ClientConfig = struct {
    /// 请求服务端发送的 DATA 帧长度。
    chunk_size: u32 = 500,
    /// 请求测试时长（毫秒）；发送 HELLO 时额外加 200 ms。
    duration_ms: u32 = 5000,
};

/// 性能客户端传输语义；仅影响结束提示和 UDP 汇总。
pub const ClientMode = enum {
    /// TCP 客户端。
    tcp,
    /// UDP 客户端。
    udp,
};

const hello_size: usize = 20;
const data_header_size: usize = 24;
const bye_size: usize = 12;
const bye_ack_size: usize = 8;

/// 编码完整 perf 帧；DATA 的 `total_size` 小于 24 时失败。
pub fn encode(
    allocator: std.mem.Allocator,
    message: Message,
) Error![]u8 {
    const frame_size: usize = switch (message) {
        .hello => hello_size,
        .data => |data| if (data.total_size < data_header_size)
            return error.InvalidParameter
        else
            @intCast(data.total_size),
        .bye => bye_size,
        .bye_ack => bye_ack_size,
    };
    const bytes = allocator.alloc(u8, frame_size) catch
        return error.OutOfMemory;
    errdefer allocator.free(bytes);
    @memset(bytes, 0);
    std.mem.writeInt(u32, bytes[0..4], @intCast(frame_size), .big);

    switch (message) {
        .hello => |hello| {
            if (hello.version != 1) return error.InvalidParameter;
            std.mem.writeInt(
                u32,
                bytes[4..8],
                @backingInt(MessageType.hello),
                .big,
            );
            std.mem.writeInt(u32, bytes[8..12], hello.version, .big);
            std.mem.writeInt(u32, bytes[12..16], hello.duration_ms, .big);
            std.mem.writeInt(u32, bytes[16..20], hello.data_size, .big);
        },
        .data => |data| {
            std.mem.writeInt(
                u32,
                bytes[4..8],
                @backingInt(MessageType.data),
                .big,
            );
            std.mem.writeInt(u32, bytes[8..12], data.send_time.sec, .big);
            std.mem.writeInt(u32, bytes[12..16], data.send_time.nsec, .big);
            std.mem.writeInt(u32, bytes[16..20], data.receive_time.sec, .big);
            std.mem.writeInt(u32, bytes[20..24], data.receive_time.nsec, .big);
        },
        .bye => |bye| {
            std.mem.writeInt(
                u32,
                bytes[4..8],
                @backingInt(MessageType.bye),
                .big,
            );
            std.mem.writeInt(u32, bytes[8..12], bye.num_data_sent, .big);
        },
        .bye_ack => {
            std.mem.writeInt(
                u32,
                bytes[4..8],
                @backingInt(MessageType.bye_ack),
                .big,
            );
        },
    }
    return bytes;
}

/// 当前实时时间，截断到 `u32` 字段范围。
pub fn timestampNow(io: std.Io) Timestamp {
    return timestampFromNanoseconds(
        std.Io.Timestamp.now(io, .real).nanoseconds,
    );
}

fn timestampFromNanoseconds(nanoseconds: i96) Timestamp {
    if (nanoseconds <= 0) return .{};
    const seconds = @divFloor(nanoseconds, std.time.ns_per_s);
    if (seconds > std.math.maxInt(u32)) {
        return .{ .sec = std.math.maxInt(u32) };
    }
    return .{
        .sec = @intCast(seconds),
        .nsec = @intCast(@mod(nanoseconds, std.time.ns_per_s)),
    };
}

fn realNowNs(_: ?*anyopaque, io: std.Io) i96 {
    return std.Io.Timestamp.now(io, .real).nanoseconds;
}

const DecodeProgress = union(enum) {
    incomplete,
    frame: struct {
        message: Message,
        consumed: usize,
    },
};

fn decodeAvailable(bytes: []const u8) Error!DecodeProgress {
    if (bytes.len < 4) return .incomplete;
    const declared_size = std.mem.readInt(u32, bytes[0..4], .big);
    if (declared_size < 8) return error.Protocol;
    if (bytes.len < 8) return .incomplete;
    const raw_type = std.mem.readInt(u32, bytes[4..8], .big);
    const message_type: MessageType = switch (raw_type) {
        1 => .hello,
        2 => .data,
        3 => .bye,
        4 => .bye_ack,
        else => return error.Protocol,
    };
    const expected_size: usize = @intCast(declared_size);
    switch (message_type) {
        .hello => if (expected_size != hello_size) return error.Protocol,
        .data => if (expected_size < data_header_size) return error.Protocol,
        .bye => if (expected_size != bye_size) return error.Protocol,
        .bye_ack => if (expected_size != bye_ack_size) return error.Protocol,
    }
    if (bytes.len < expected_size) return .incomplete;

    const message: Message = switch (message_type) {
        .hello => blk: {
            const version = std.mem.readInt(u32, bytes[8..12], .big);
            if (version != 1) return error.Protocol;
            break :blk .{ .hello = .{
                .version = version,
                .duration_ms = std.mem.readInt(u32, bytes[12..16], .big),
                .data_size = std.mem.readInt(u32, bytes[16..20], .big),
            } };
        },
        .data => .{ .data = .{
            .total_size = declared_size,
            .send_time = .{
                .sec = std.mem.readInt(u32, bytes[8..12], .big),
                .nsec = std.mem.readInt(u32, bytes[12..16], .big),
            },
            .receive_time = .{
                .sec = std.mem.readInt(u32, bytes[16..20], .big),
                .nsec = std.mem.readInt(u32, bytes[20..24], .big),
            },
        } },
        .bye => .{ .bye = .{
            .num_data_sent = std.mem.readInt(u32, bytes[8..12], .big),
        } },
        .bye_ack => .bye_ack,
    };
    return .{ .frame = .{
        .message = message,
        .consumed = expected_size,
    } };
}

/// 基于任意流式字节通道的 perf 帧读取器。
pub fn Reader(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        buffer: std.ArrayList(u8) = .empty,
        start: usize = 0,
        end_reached: bool = false,

        /// 构造帧读取器；不执行 I/O。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
            };
        }

        /// 释放内部接收缓冲。
        pub fn deinit(self: *@This()) void {
            self.buffer.deinit(self.allocator);
        }

        /// 读取下一条完整消息；超时覆盖整次等待。
        pub fn next(
            self: *@This(),
            timeout_ms: ?u32,
        ) Error!ReadEvent {
            const deadline: ?std.Io.Clock.Timestamp = if (timeout_ms) |ms|
                std.Io.Clock.Timestamp.fromNow(self.io, .{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(@intCast(ms)),
                })
            else
                null;
            var first_read = true;
            while (true) {
                const data = self.buffer.items[self.start..];
                switch (try decodeAvailable(data)) {
                    .frame => |decoded| {
                        self.start += decoded.consumed;
                        if (self.start == self.buffer.items.len) {
                            self.buffer.clearRetainingCapacity();
                            self.start = 0;
                        }
                        return .{ .message = decoded.message };
                    },
                    .incomplete => {},
                }
                if (self.end_reached) {
                    if (data.len == 0) return .ended;
                    return error.Channel;
                }
                self.compact();
                const wait_ms: ?u32 = if (timeout_ms) |ms| blk: {
                    if (first_read) {
                        if (ms == 0) return .timeout;
                        break :blk ms;
                    }
                    const remaining = deadline.?.durationFromNow(self.io);
                    if (remaining.raw.nanoseconds <= 0) return .timeout;
                    const value = @divCeil(
                        remaining.raw.nanoseconds,
                        std.time.ns_per_ms,
                    );
                    break :blk @intCast(@min(
                        value,
                        @as(i96, std.math.maxInt(u32)),
                    ));
                } else null;
                first_read = false;

                var chunk: [4096]u8 = undefined;
                const result = self.transport.read(
                    &chunk,
                    wait_ms,
                ) catch |read_error| return mapTransportError(read_error);
                switch (result) {
                    .data => |bytes| self.buffer.appendSlice(
                        self.allocator,
                        bytes,
                    ) catch return error.OutOfMemory,
                    .ended => self.end_reached = true,
                    .timeout => return .timeout,
                }
            }
        }

        fn compact(self: *@This()) void {
            if (self.start == 0) return;
            const remaining = self.buffer.items[self.start..];
            if (remaining.len == 0) {
                self.buffer.clearRetainingCapacity();
                self.start = 0;
                return;
            }
            std.mem.copyForwards(
                u8,
                self.buffer.items[0..remaining.len],
                remaining,
            );
            self.buffer.shrinkRetainingCapacity(remaining.len);
            self.start = 0;
        }
    };
}

/// 单连接 TCP 性能服务：等待 HELLO，发送 DATA 直到期限，再发 BYE 并等待 BYEACK。
pub fn serve(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
) Error!void {
    var reader = Reader(@TypeOf(transport)).init(allocator, io, transport);
    defer reader.deinit();

    var hello: Hello = undefined;
    while (true) {
        const event = try reader.next(null);
        switch (event) {
            .message => |message| switch (message) {
                .hello => |value| {
                    hello = value;
                    break;
                },
                else => {},
            },
            .ended => return,
            .timeout => return error.Timeout,
        }
    }

    const deadline: ?std.Io.Clock.Timestamp = if (hello.duration_ms != 0)
        std.Io.Clock.Timestamp.fromNow(io, .{
            .clock = .awake,
            .raw = std.Io.Duration.fromMilliseconds(
                @intCast(hello.duration_ms),
            ),
        })
    else
        null;
    var num_data_sent: u32 = 0;
    while (true) {
        const frame = try encode(allocator, .{ .data = .{
            .total_size = hello.data_size,
            .send_time = timestampNow(io),
            .receive_time = .{},
        } });
        defer allocator.free(frame);
        try writeAll(transport, frame);
        num_data_sent +%= 1;
        if (deadline) |limit| {
            if (limit.durationFromNow(io).raw.nanoseconds <= 0) break;
        }
    }

    const bye = try encode(allocator, .{ .bye = .{
        .num_data_sent = num_data_sent,
    } });
    defer allocator.free(bye);
    try writeAll(transport, bye);

    const bye_ack_deadline = std.Io.Clock.Timestamp.fromNow(io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(10_000),
    });
    while (true) {
        const remaining = bye_ack_deadline.durationFromNow(io);
        if (remaining.raw.nanoseconds <= 0) return error.Timeout;
        const remaining_ms = @divCeil(
            remaining.raw.nanoseconds,
            std.time.ns_per_ms,
        );
        const event = try reader.next(@intCast(@min(
            remaining_ms,
            @as(i96, std.math.maxInt(u32)),
        )));
        switch (event) {
            .message => |message| switch (message) {
                .bye_ack => return,
                else => {},
            },
            .ended => return,
            .timeout => return error.Timeout,
        }
    }
}

/// 运行 TCP 性能客户端，向 `output` 写周期统计和结束提示。
pub fn runTcpClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    output: *std.Io.Writer,
    config: ClientConfig,
) ClientError!void {
    return runTcpClientWithClock(
        allocator,
        io,
        transport,
        output,
        config,
        TimeSource.real(),
    );
}

/// 使用注入时钟运行 TCP 性能客户端（测试/回放）。
pub fn runTcpClientWithClock(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    output: *std.Io.Writer,
    config: ClientConfig,
    clock: TimeSource,
) ClientError!void {
    return runClientWithClock(
        allocator,
        io,
        transport,
        output,
        config,
        clock,
        .tcp,
    );
}

/// 运行 UDP 性能客户端，向 `output` 写周期统计和结束提示。
pub fn runUdpClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    output: *std.Io.Writer,
    config: ClientConfig,
) ClientError!void {
    return runUdpClientWithClock(
        allocator,
        io,
        transport,
        output,
        config,
        TimeSource.real(),
    );
}

/// 使用注入时钟运行 UDP 性能客户端（测试/回放）。
pub fn runUdpClientWithClock(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    output: *std.Io.Writer,
    config: ClientConfig,
    clock: TimeSource,
) ClientError!void {
    return runClientWithClock(
        allocator,
        io,
        transport,
        output,
        config,
        clock,
        .udp,
    );
}

fn runClientWithClock(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    output: *std.Io.Writer,
    config: ClientConfig,
    clock: TimeSource,
    mode: ClientMode,
) ClientError!void {
    const start_ns = clock.nowNs(io);
    var display_deadline = start_ns + std.time.ns_per_s;
    const extra_ms: i96 = @as(i96, config.duration_ms) + 1000;
    const end_deadline = start_ns + extra_ms * std.time.ns_per_ms;

    const hello = try encode(allocator, .{ .hello = .{
        .version = 1,
        .duration_ms = config.duration_ms +% 200,
        .data_size = config.chunk_size,
    } });
    defer allocator.free(hello);
    try writeAll(transport, hello);

    var reader = Reader(@TypeOf(transport)).init(allocator, io, transport);
    defer reader.deinit();
    var num_data_recv: u32 = 0;
    var total_recv: u64 = 0;
    var jitter_usec: i64 = 0;
    var last_delay_usec: i64 = 0;
    var num_data_sent: ?u32 = null;

    receive_loop: while (true) {
        const now_ns = clock.nowNs(io);
        if (now_ns >= end_deadline) break :receive_loop;
        const remaining_ns = end_deadline - now_ns;
        const remaining_ms: u32 = @intCast(@min(
            @divCeil(remaining_ns, @as(i96, std.time.ns_per_ms)),
            @as(i96, std.math.maxInt(u32)),
        ));
        const event = try reader.next(remaining_ms);
        switch (event) {
            .timeout, .ended => break :receive_loop,
            .message => |message| switch (message) {
                .bye => |bye| {
                    num_data_sent = bye.num_data_sent;
                    const ack = try encode(allocator, .bye_ack);
                    defer allocator.free(ack);
                    try writeAll(transport, ack);
                    break :receive_loop;
                },
                .data => |data| {
                    const recv_ns = clock.nowNs(io);
                    const recv_time = timestampFromNanoseconds(recv_ns);
                    const delay_usec = diffUsec(data.send_time, recv_time);
                    if (num_data_recv != 0) {
                        const difference = if (delay_usec >= last_delay_usec)
                            delay_usec - last_delay_usec
                        else
                            last_delay_usec - delay_usec;
                        jitter_usec += @divTrunc(
                            difference - jitter_usec,
                            16,
                        );
                    }
                    last_delay_usec = delay_usec;
                    num_data_recv +%= 1;
                    total_recv += data.total_size;

                    const display_now = clock.nowNs(io);
                    if (display_now >= display_deadline) {
                        const elapsed_ms: u64 = @intCast(@divFloor(
                            display_now - display_deadline,
                            std.time.ns_per_ms,
                        ));
                        const msec = elapsed_ms + 1000;
                        const bps64 = @divTrunc(total_recv * 1000, msec);
                        const bps: u32 = @intCast(@min(
                            bps64,
                            @as(u64, std.math.maxInt(u32)),
                        ));
                        const kbit64 = (19 * @as(u64, bps)) / 2120;
                        const kbit: u32 = @intCast(@min(
                            kbit64,
                            @as(u64, std.math.maxInt(u32)),
                        ));
                        const nonnegative_jitter: u64 = @intCast(
                            @max(jitter_usec, 0),
                        );
                        const jitter: u32 = @intCast(@min(
                            nonnegative_jitter,
                            @as(u64, std.math.maxInt(u32)),
                        ));
                        output.print(
                            "{d:>10} Bytes/sec [=~= {d:>7} kbit/sec]    " ++
                                "jitter={d:>8} usec\n",
                            .{ bps, kbit, jitter },
                        ) catch return error.Output;
                        output.flush() catch return error.Output;
                        total_recv = 0;
                        display_deadline = display_now + std.time.ns_per_s;
                    }
                },
                else => {},
            },
        }
    }

    try writeClientSummary(
        output,
        num_data_recv,
        num_data_sent,
        mode,
    );
    output.flush() catch return error.Output;
}

fn writeClientSummary(
    output: *std.Io.Writer,
    num_data_recv: u32,
    num_data_sent: ?u32,
    mode: ClientMode,
) error{Output}!void {
    if (num_data_recv == 0) {
        output.writeAll(
            "No packet was received (did you setup the server side ?).\n",
        ) catch return error.Output;
        return;
    }
    if (num_data_sent == null) {
        output.writeAll(
            "No packet received during last second: ",
        ) catch return error.Output;
        switch (mode) {
            .tcp => output.writeAll(
                "connection was perhaps lost.\n",
            ) catch return error.Output,
            .udp => output.writeAll(
                "the BYE packet was perhaps lost.\n",
            ) catch return error.Output,
        }
    }
    if (mode != .udp) return;

    output.writeAll(
        "Packets sent by server: ",
    ) catch return error.Output;
    if (num_data_sent) |sent| {
        output.print("{d}\n", .{sent}) catch return error.Output;
    } else {
        output.writeAll(
            "unknown (no BYE packet)\n",
        ) catch return error.Output;
    }
    output.print(
        "Packets recv by client: {d}\n",
        .{num_data_recv},
    ) catch return error.Output;
}

fn diffUsec(send: Timestamp, recv: Timestamp) i64 {
    const send_ns = @as(i128, send.sec) * std.time.ns_per_s + send.nsec;
    const recv_ns = @as(i128, recv.sec) * std.time.ns_per_s + recv.nsec;
    return @intCast(@divTrunc(
        recv_ns - send_ns,
        std.time.ns_per_us,
    ));
}

fn writeAll(transport: anytype, bytes: []const u8) Error!void {
    transport.write(bytes) catch |write_error|
        return mapTransportError(write_error);
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

test "perf_roundtrip_all_messages" {
    const allocator = std.testing.allocator;
    const messages = [_]Message{
        .{ .hello = .{
            .version = 1,
            .duration_ms = 300,
            .data_size = 40,
        } },
        .{ .data = .{
            .total_size = 40,
            .send_time = .{ .sec = 11, .nsec = 22 },
            .receive_time = .{ .sec = 33, .nsec = 44 },
        } },
        .{ .bye = .{ .num_data_sent = 12 } },
        .bye_ack,
    };
    for (messages) |message| {
        const frame = try encode(allocator, message);
        defer allocator.free(frame);
        const decoded = switch (try decodeAvailable(frame)) {
            .frame => |value| value,
            .incomplete => return error.TestUnexpectedResult,
        };
        try std.testing.expectEqual(frame.len, decoded.consumed);
        switch (message) {
            .hello => |expected| {
                const actual = decoded.message.hello;
                try std.testing.expectEqual(expected.version, actual.version);
                try std.testing.expectEqual(expected.duration_ms, actual.duration_ms);
                try std.testing.expectEqual(expected.data_size, actual.data_size);
            },
            .data => |expected| {
                const actual = decoded.message.data;
                try std.testing.expectEqual(expected.total_size, actual.total_size);
                try std.testing.expectEqual(expected.send_time.sec, actual.send_time.sec);
                try std.testing.expectEqual(expected.send_time.nsec, actual.send_time.nsec);
                try std.testing.expectEqual(expected.receive_time.sec, actual.receive_time.sec);
                try std.testing.expectEqual(expected.receive_time.nsec, actual.receive_time.nsec);
            },
            .bye => |expected| {
                try std.testing.expectEqual(
                    expected.num_data_sent,
                    decoded.message.bye.num_data_sent,
                );
            },
            .bye_ack => try std.testing.expect(decoded.message == .bye_ack),
        }
    }
}

test "perf_reader_handles_stream_framing" {
    const sock = @import("sock.zig");
    const allocator = std.testing.allocator;
    const hello = try encode(allocator, .{ .hello = .{
        .duration_ms = 1,
        .data_size = 24,
    } });
    defer allocator.free(hello);
    const bye_ack = try encode(allocator, .bye_ack);
    defer allocator.free(bye_ack);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    try wire.appendSlice(allocator, hello);
    try wire.appendSlice(allocator, bye_ack);
    const events = [_]sock.FakeTcpEvent{.{ .data = wire.items }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var reader = Reader(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
    );
    defer reader.deinit();

    const first = try reader.next(null);
    try std.testing.expect(first.message == .hello);
    const second = try reader.next(null);
    try std.testing.expect(second.message == .bye_ack);
    try std.testing.expect((try reader.next(null)) == .ended);
}

test "perf_decode_rejects_unsupported_version" {
    var frame: [20]u8 = @splat(0);
    std.mem.writeInt(u32, frame[0..4], 20, .big);
    std.mem.writeInt(u32, frame[4..8], 1, .big);
    std.mem.writeInt(u32, frame[8..12], 2, .big);
    try std.testing.expectError(error.Protocol, decodeAvailable(&frame));
}
