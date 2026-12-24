//! 工具 216：终端响铃（beep）。
//!
//! 对照 `spec/netwox/files/216.md` 与 `tools/000216.c`：默认响铃一次；
//! `--alarm` 在 800、600、400、200ms 后各再响一次，共 5 次。Unix 原版
//! 向 stdout 写 BEL（0x07）并立即 flush。

const std = @import("std");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sleep_ms = @import("sleep_ms.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 216 失败。
pub const BeepError = error{ Parse, Output, Sleep } || error{OutOfMemory};

/// 生产 beeper：向 stdout 写 BEL 并 flush。
pub const RealBeep = struct {
    stdout: *std.Io.Writer,

    /// 发出一次终端蜂鸣。
    pub fn beep(self: *RealBeep) std.Io.Writer.Error!void {
        try self.stdout.writeByte(0x07);
        try self.stdout.flush();
    }
};

/// 测试 beeper：只记录调用次数。
pub const FakeBeep = struct {
    count: usize = 0,

    /// 记录一次蜂鸣。
    pub fn beep(self: *FakeBeep) std.Io.Writer.Error!void {
        self.count += 1;
    }
};

/// 默认入口。
pub fn runBeep(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) BeepError![]u8 {
    var beeper = RealBeep{ .stdout = ctx.stdout };
    var sleeper = sleep_ms.RealSleeper{ .io = ctx.io };
    return runBeepWith(ctx, tool_arguments, &beeper, &sleeper, failure);
}

/// 注入 beeper 与 sleeper 运行（测试/回放）。
pub fn runBeepWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    beeper: anytype,
    sleeper: anytype,
    failure: ?*Fail,
) BeepError![]u8 {
    const schema = tool_schemas.tool216Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return BeepError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            try emitBeep(beeper, failure);
            if (values.getBool('a') orelse false) {
                var sleep_milliseconds: u32 = 800;
                while (sleep_milliseconds != 0) : (sleep_milliseconds -= 200) {
                    sleeper.sleepMilliseconds(sleep_milliseconds) catch {
                        if (failure) |f| f.* = .{ .operation_failed = "sleep" };
                        return BeepError.Sleep;
                    };
                    try emitBeep(beeper, failure);
                }
            }
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn emitBeep(beeper: anytype, failure: ?*Fail) BeepError!void {
    beeper.beep() catch {
        if (failure) |f| f.* = .{ .operation_failed = "beep output" };
        return BeepError.Output;
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(216).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -a|--alarm  use several beeps");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

const RecordingClock = struct {
    intervals: [4]u32 = undefined,
    calls: usize = 0,
    total_milliseconds: u64 = 0,

    pub fn sleepMilliseconds(self: *RecordingClock, milliseconds: u32) error{Canceled}!void {
        if (self.calls < self.intervals.len) {
            self.intervals[self.calls] = milliseconds;
        }
        self.calls += 1;
        self.total_milliseconds += milliseconds;
    }
};

// spec `t216_help_parses`
test "t216_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var beeper: FakeBeep = .{};
    var clock: RecordingClock = .{};
    const output = try runBeepWith(&t.ctx, &.{"--help"}, &beeper, &clock, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "beep") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--alarm") != null);
    try std.testing.expectEqual(@as(usize, 0), beeper.count);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
}

// spec `t216_one_beep`
test "t216_one_beep" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var beeper: FakeBeep = .{};
    var clock: RecordingClock = .{};
    _ = try runBeepWith(&t.ctx, &.{}, &beeper, &clock, null);
    try std.testing.expectEqual(@as(usize, 1), beeper.count);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
}

// spec `t216_alarm_five_beeps`
test "t216_alarm_five_beeps" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var beeper: FakeBeep = .{};
    var clock: RecordingClock = .{};
    _ = try runBeepWith(&t.ctx, &.{"-a"}, &beeper, &clock, null);
    try std.testing.expectEqual(@as(usize, 5), beeper.count);
    try std.testing.expectEqual(@as(usize, 4), clock.calls);
    try std.testing.expectEqualSlices(u32, &.{ 800, 600, 400, 200 }, &clock.intervals);
    try std.testing.expectEqual(@as(u64, 2000), clock.total_milliseconds);
}

test "t216_real_beep_writes_bel" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var beeper = RealBeep{ .stdout = t.ctx.stdout };
    var clock: RecordingClock = .{};
    _ = try runBeepWith(&t.ctx, &.{}, &beeper, &clock, null);
    try std.testing.expectEqualStrings("\x07", t.stdoutText());
}
