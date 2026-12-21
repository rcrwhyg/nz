//! 工具 110：在双网卡之间桥接 Ethernet 流量并按方向限速（eth-bridge）。
//!
//! 对照 `spec/netwox/transport/110.md` 与 `tools/000110.c`：读取 device1
//! 的帧经 device2 发出，读取 device2 的帧经 device1 发出；按各侧学习到的
//! 源 MAC 过滤来自对侧 LAN 的帧；`--max12` / `--max21` 为 0 时不等待，
//! 非 0 时超速帧进入 FIFO 并在允许时间到达后逐个放行。

const std = @import("std");
const builtin = @import("builtin");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 110 失败。
pub const EthBridgeError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路嗅探/发送后端。
    NotImplemented,
    /// 通道打开、轮询、读取或发送失败。
    Channel,
    /// 通道不是 Ethernet DLT。
    InvalidDlt,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const capture_buffer_len: usize = 65550;

const Options = struct {
    device1: []const u8,
    device2: []const u8,
    max12: u32,
    max21: u32,
    verbose: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const BridgeState = struct {
    max_rate: [2]u32,
    verbose: bool,
    known_macs: [2]std.ArrayList(EthernetAddress) = .{ .empty, .empty },
    queues: [2]std.ArrayList([]u8) = .{ .empty, .empty },
    next_allowed: [2]std.Io.Clock.Timestamp,

    fn init(
        max12: u32,
        max21: u32,
        verbose: bool,
        now: std.Io.Clock.Timestamp,
    ) BridgeState {
        return .{
            .max_rate = .{ max12, max21 },
            .verbose = verbose,
            .next_allowed = .{ now, now },
        };
    }

    fn deinit(self: *BridgeState, allocator: std.mem.Allocator) void {
        for (0..2) |side| {
            for (self.queues[side].items) |packet| allocator.free(packet);
            self.queues[side].deinit(allocator);
            self.known_macs[side].deinit(allocator);
        }
    }

    fn hasQueued(self: *const BridgeState) bool {
        return self.queues[0].items.len > 0 or self.queues[1].items.len > 0;
    }

    fn nextDeadline(
        self: *const BridgeState,
        now: std.Io.Clock.Timestamp,
    ) ?std.Io.Clock.Timestamp {
        var earliest: ?std.Io.Clock.Timestamp = null;
        for (0..2) |side| {
            if (self.queues[side].items.len == 0) continue;
            const candidate = if (self.max_rate[side] == 0)
                now
            else
                self.next_allowed[side];
            if (earliest) |current| {
                if (candidate.compare(.lt, current)) earliest = candidate;
            } else {
                earliest = candidate;
            }
        }
        return earliest;
    }

    fn macKnownOn(list: []const EthernetAddress, address: EthernetAddress) bool {
        for (list) |known| {
            if (known.eql(address)) return true;
        }
        return false;
    }

    fn learnAndAllow(
        self: *BridgeState,
        allocator: std.mem.Allocator,
        side: u1,
        frame: []const u8,
    ) !bool {
        const link = EthernetFrame.decode(frame) catch return true;
        const source = link.frame.source;
        if (macKnownOn(self.known_macs[side].items, source)) return true;
        const other: u1 = 1 - side;
        if (macKnownOn(self.known_macs[other].items, source)) return false;
        try self.known_macs[side].append(allocator, source);
        return true;
    }

    fn flushQueued(
        self: *BridgeState,
        ctx: *RunCtx,
        allocator: std.mem.Allocator,
        side: u1,
        spoof: anytype,
        failure: ?*Fail,
    ) EthBridgeError!void {
        while (self.queues[side].items.len > 0) {
            const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
            if (self.max_rate[side] != 0 and
                now.compare(.lt, self.next_allowed[side]))
            {
                break;
            }
            const packet = self.queues[side].orderedRemove(0);
            defer allocator.free(packet);
            try self.sendFrame(ctx, side, packet, spoof, failure);
            if (self.max_rate[side] == 0) continue;
            const after = std.Io.Clock.Timestamp.now(ctx.io, .awake);
            if (after.compare(.lt, self.next_allowed[side])) break;
        }
    }

    fn ingestFrame(
        self: *BridgeState,
        ctx: *RunCtx,
        allocator: std.mem.Allocator,
        side: u1,
        frame: []const u8,
        spoof0: anytype,
        spoof1: anytype,
        failure: ?*Fail,
    ) EthBridgeError!void {
        if (frame.len == 0) return;
        if (!try self.learnAndAllow(allocator, side, frame)) return;
        if (self.verbose) {
            try writeFormatted(
                ctx,
                "SNIFF{d} : {d} bytes\n",
                .{ @as(u32, side) + 1, frame.len },
                failure,
            );
        }

        const spoof = switch (side) {
            0 => spoof0,
            1 => spoof1,
        };
        try self.flushQueued(ctx, allocator, side, spoof, failure);
        if (self.max_rate[side] == 0) {
            try self.sendFrame(ctx, side, frame, spoof, failure);
            return;
        }
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        if (now.compare(.gte, self.next_allowed[side])) {
            try self.sendFrame(ctx, side, frame, spoof, failure);
            return;
        }
        const stored = allocator.dupe(u8, frame) catch return error.OutOfMemory;
        self.queues[side].append(allocator, stored) catch {
            allocator.free(stored);
            return error.OutOfMemory;
        };
    }

    fn sendFrame(
        self: *BridgeState,
        ctx: *RunCtx,
        side: u1,
        frame: []const u8,
        spoof: anytype,
        failure: ?*Fail,
    ) EthBridgeError!void {
        if (self.verbose) {
            try writeFormatted(
                ctx,
                "SPOOF{d} : {d} bytes\n",
                .{ 2 - @as(u32, side), frame.len },
                failure,
            );
        }
        spoof.send(frame) catch |send_error| switch (send_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => {
                setUnsupported(failure, "link spoof is");
                return EthBridgeError.NotImplemented;
            },
            else => {
                setOperationFailure(failure, "spoof bridge packet");
                return EthBridgeError.Channel;
            },
        };
        if (self.max_rate[side] != 0) {
            const delay_ms =
                (@as(u64, frame.len) * 1000) / self.max_rate[side];
            self.next_allowed[side] = std.Io.Clock.Timestamp.now(
                ctx.io,
                .awake,
            ).addDuration(.{
                .clock = .awake,
                .raw = std.Io.Duration.fromMilliseconds(@intCast(delay_ms)),
            });
        }
    }
};

/// 默认入口：打开两组 Sniff/LinkSpoof 并运行双向桥接循环。
pub fn runEthBridge(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) EthBridgeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            if (comptime builtin.target.os.tag == .windows) {
                setUnsupported(failure, "bridge polling is");
                return EthBridgeError.NotImplemented;
            }

            var sniff0 = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device1,
                null,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return EthBridgeError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device1);
                    return EthBridgeError.Channel;
                },
            };
            defer sniff0.close();
            try validateDlt(sniff0.dlt(), "sniff1 dlt", failure);

            var sniff1 = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device2,
                null,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return EthBridgeError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device2);
                    return EthBridgeError.Channel;
                },
            };
            defer sniff1.close();
            try validateDlt(sniff1.dlt(), "sniff2 dlt", failure);

            var spoof0 = LinkSpoof.open(ctx.io, options.device2) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return EthBridgeError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device2);
                        return EthBridgeError.Channel;
                    },
                };
            defer spoof0.close();
            try validateDlt(spoof0.dlt(), "spoof1 dlt", failure);

            var spoof1 = LinkSpoof.open(ctx.io, options.device1) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return EthBridgeError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device1);
                        return EthBridgeError.Channel;
                    },
                };
            defer spoof1.close();
            try validateDlt(spoof1.dlt(), "spoof2 dlt", failure);

            var state = BridgeState.init(
                options.max12,
                options.max21,
                options.verbose,
                std.Io.Clock.Timestamp.now(ctx.io, .awake),
            );
            defer state.deinit(ctx.allocator);
            const buffer0 = ctx.allocator.alloc(u8, capture_buffer_len) catch
                return error.OutOfMemory;
            defer ctx.allocator.free(buffer0);
            const buffer1 = ctx.allocator.alloc(u8, capture_buffer_len) catch
                return error.OutOfMemory;
            defer ctx.allocator.free(buffer1);

            var poll_fds = [2]std.posix.pollfd{
                .{
                    .fd = sniff0.fd,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                },
                .{
                    .fd = sniff1.fd,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                },
            };
            while (true) {
                try state.flushQueued(ctx, ctx.allocator, 0, &spoof0, failure);
                try state.flushQueued(ctx, ctx.allocator, 1, &spoof1, failure);
                const deadline = state.nextDeadline(
                    std.Io.Clock.Timestamp.now(ctx.io, .awake),
                );
                const timeout_ms = pollTimeoutMilliseconds(ctx.io, deadline);
                poll_fds[0].revents = 0;
                poll_fds[1].revents = 0;
                _ = std.posix.poll(&poll_fds, timeout_ms) catch {
                    setOperationFailure(failure, "bridge poll");
                    return EthBridgeError.Channel;
                };
                if ((poll_fds[0].revents & std.posix.POLL.IN) != 0) {
                    if (try readChannel(&sniff0, buffer0, failure)) |frame| {
                        try state.ingestFrame(
                            ctx,
                            ctx.allocator,
                            0,
                            frame,
                            &spoof0,
                            &spoof1,
                            failure,
                        );
                    }
                }
                if ((poll_fds[1].revents & std.posix.POLL.IN) != 0) {
                    if (try readChannel(&sniff1, buffer1, failure)) |frame| {
                        try state.ingestFrame(
                            ctx,
                            ctx.allocator,
                            1,
                            frame,
                            &spoof0,
                            &spoof1,
                            failure,
                        );
                    }
                }
            }
        },
    }
}

/// 注入两路嗅探和两路发送通道运行（测试/回放）。
///
/// `spoof0` 将从 device1 读到的帧发往 device2；`spoof1` 反向发送。
pub fn runEthBridgeWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff0: anytype,
    sniff1: anytype,
    spoof0: anytype,
    spoof1: anytype,
    failure: ?*Fail,
) EthBridgeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff0.dlt(), "sniff1 dlt", failure);
            try validateDlt(sniff1.dlt(), "sniff2 dlt", failure);
            try validateDlt(spoof0.dlt(), "spoof1 dlt", failure);
            try validateDlt(spoof1.dlt(), "spoof2 dlt", failure);
            var state = BridgeState.init(
                options.max12,
                options.max21,
                options.verbose,
                std.Io.Clock.Timestamp.now(ctx.io, .awake),
            );
            defer state.deinit(ctx.allocator);
            const buffer0 = ctx.allocator.alloc(u8, capture_buffer_len) catch
                return error.OutOfMemory;
            defer ctx.allocator.free(buffer0);
            const buffer1 = ctx.allocator.alloc(u8, capture_buffer_len) catch
                return error.OutOfMemory;
            defer ctx.allocator.free(buffer1);

            while (true) {
                try state.flushQueued(ctx, ctx.allocator, 0, spoof0, failure);
                try state.flushQueued(ctx, ctx.allocator, 1, spoof1, failure);
                var progressed = false;
                if (try readChannel(sniff0, buffer0, failure)) |frame| {
                    progressed = true;
                    try state.ingestFrame(
                        ctx,
                        ctx.allocator,
                        0,
                        frame,
                        spoof0,
                        spoof1,
                        failure,
                    );
                }
                if (try readChannel(sniff1, buffer1, failure)) |frame| {
                    progressed = true;
                    try state.ingestFrame(
                        ctx,
                        ctx.allocator,
                        1,
                        frame,
                        spoof0,
                        spoof1,
                        failure,
                    );
                }
                if (sniff0.ended() and sniff1.ended() and !state.hasQueued()) {
                    break;
                }
                if (!progressed) {
                    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
                    if (state.nextDeadline(now)) |deadline| {
                        try waitUntil(ctx, deadline, failure);
                    } else {
                        break;
                    }
                }
            }
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn readChannel(
    channel: anytype,
    buffer: []u8,
    failure: ?*Fail,
) EthBridgeError!?[]u8 {
    return channel.read(buffer, 0) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "read bridge packet");
            return EthBridgeError.Channel;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) EthBridgeError!ParseOutcome {
    const schema = tool_schemas.tool110Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return EthBridgeError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const device1 = values.getString('d') orelse "";
            if (device1.len == 0) {
                setOperationFailure(failure, "device1 must be set");
                return EthBridgeError.Parse;
            }
            const device2 = values.getString('D') orelse "";
            if (device2.len == 0) {
                setOperationFailure(failure, "device2 must be set");
                return EthBridgeError.Parse;
            }
            return .{ .options = .{
                .device1 = device1,
                .device2 = device2,
                .max12 = values.getU32('m') orelse 0,
                .max21 = values.getU32('M') orelse 0,
                .verbose = values.getBool('v') orelse true,
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) EthBridgeError!void {
    if (dlt == .ether) return;
    if (failure) |f| {
        f.* = .{
            .mismatch = .{
                .left_label = label,
                .left_value = dlt.asText(),
                .right_label = "required dlt",
                .right_value = "ether",
            },
        };
    }
    return EthBridgeError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(110).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device1         first device (required)");
    try buf.writeAll("\n  -D|--device2         second device (required)");
    try buf.writeAll("\n  -m|--max12           max byte/sec from 1 to 2 (0=unlimited)");
    try buf.writeAll("\n  -M|--max21           max byte/sec from 2 to 1 (0=unlimited)");
    try buf.writeAll("\n  -v|--verbose         display SNIFF/SPOOF lines (default: yes)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn pollTimeoutMilliseconds(
    io: std.Io,
    deadline: ?std.Io.Clock.Timestamp,
) i32 {
    const target = deadline orelse return -1;
    const now = std.Io.Clock.Timestamp.now(io, .awake);
    if (now.compare(.gte, target)) return 0;
    const duration = now.durationTo(target);
    const milliseconds = duration.raw.toMilliseconds();
    if (milliseconds <= 0) return 0;
    if (milliseconds >= std.math.maxInt(i32)) return std.math.maxInt(i32);
    return @intCast(milliseconds);
}

fn waitUntil(
    ctx: *RunCtx,
    deadline: std.Io.Clock.Timestamp,
    failure: ?*Fail,
) EthBridgeError!void {
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "bridge wait");
        return EthBridgeError.Channel;
    };
}

fn writeFormatted(
    ctx: *RunCtx,
    comptime fmt: []const u8,
    args: anytype,
    failure: ?*Fail,
) EthBridgeError!void {
    var buf = memfmt.Buf.init(ctx.allocator);
    defer buf.deinit();
    try buf.print(fmt, args);
    ctx.stdout.writeAll(buf.slice()) catch {
        setOperationFailure(failure, "packet display");
        return EthBridgeError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return EthBridgeError.Output;
    };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .unsupported = .{
                .subject = subject,
                .platform = true,
            },
        };
    }
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: []const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

const harness = @import("../test_harness.zig");

const test_mac_a = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 1 });
const test_mac_b = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 2 });
const test_dst_mac = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 9 });

fn buildTestFrame(
    allocator: std.mem.Allocator,
    source: EthernetAddress,
    payload: []const u8,
) ![]u8 {
    return (EthernetFrame{
        .destination = test_dst_mac,
        .source = source,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, payload);
}

fn parseBridgeOptions(
    ctx: *RunCtx,
    args: []const []const u8,
) !Options {
    const parsed = try parseOptions(ctx, args, null);
    return switch (parsed) {
        .options => |options| options,
        .help => unreachable,
    };
}

// spec `t110_help_parses`
test "t110_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff0 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var sniff1 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof0 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof0.deinit();
    var spoof1 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof1.deinit();
    const output = try runEthBridgeWith(
        &t.ctx,
        &.{"--help"},
        &sniff0,
        &sniff1,
        &spoof0,
        &spoof1,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "eth-bridge") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--device1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--max12") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof0.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), spoof1.sent.items.len);
}

// spec `t110_forwards_between_devices`
test "t110_forwards_between_devices" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame_a = try buildTestFrame(t.ctx.allocator, test_mac_a, "from-device1");
    defer t.ctx.allocator.free(frame_a);
    const frame_b = try buildTestFrame(t.ctx.allocator, test_mac_b, "from-device2");
    defer t.ctx.allocator.free(frame_b);
    var frames0 = [_][]const u8{frame_a};
    var frames1 = [_][]const u8{frame_b};
    var sniff0 = nz_net.net.sniff.FakeSniff.withDlt(&frames0, .ether);
    var sniff1 = nz_net.net.sniff.FakeSniff.withDlt(&frames1, .ether);
    var spoof0 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof0.deinit();
    var spoof1 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof1.deinit();
    _ = try runEthBridgeWith(
        &t.ctx,
        &.{ "--device1", "eth0", "--device2", "eth1" },
        &sniff0,
        &sniff1,
        &spoof0,
        &spoof1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof0.sent.items.len);
    try std.testing.expectEqualSlices(u8, frame_a, spoof0.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 1), spoof1.sent.items.len);
    try std.testing.expectEqualSlices(u8, frame_b, spoof1.sent.items[0]);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "SNIFF1") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "SPOOF2") != null);
}

// spec `t110_max_zero_no_delay`
test "t110_max_zero_no_delay" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const options = try parseBridgeOptions(
        &t.ctx,
        &.{
            "--device1", "eth0",
            "--device2", "eth1",
            "--max12",   "0",
            "--max21",   "0",
        },
    );
    try std.testing.expectEqual(@as(u32, 0), options.max12);
    try std.testing.expectEqual(@as(u32, 0), options.max21);
}

// spec `t110_verbose_default_on`
test "t110_verbose_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const options = try parseBridgeOptions(
        &t.ctx,
        &.{ "--device1", "eth0", "--device2", "eth1" },
    );
    try std.testing.expect(options.verbose);
}

test "t110_filters_mac_seen_on_other_lan" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try buildTestFrame(t.ctx.allocator, test_mac_a, "same-source");
    defer t.ctx.allocator.free(frame);
    var frames0 = [_][]const u8{frame};
    var frames1 = [_][]const u8{frame};
    var sniff0 = nz_net.net.sniff.FakeSniff.withDlt(&frames0, .ether);
    var sniff1 = nz_net.net.sniff.FakeSniff.withDlt(&frames1, .ether);
    var spoof0 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof0.deinit();
    var spoof1 = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof1.deinit();
    _ = try runEthBridgeWith(
        &t.ctx,
        &.{ "--device1", "eth0", "--device2", "eth1" },
        &sniff0,
        &sniff1,
        &spoof0,
        &spoof1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof0.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), spoof1.sent.items.len);
}
