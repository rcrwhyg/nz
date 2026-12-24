//! 工具 186：按毫秒休眠（sleep-ms）。
//!
//! 对照 `spec/netwox/files/186.md` 与 `tools/000186.c`：真实睡眠允许因操作系统
//! 调度略长于请求值；测试使用注入时钟，不进行真实等待。

const std = @import("std");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 186 失败。
pub const SleepMsError = error{Parse} || error{OutOfMemory};

/// 生产 sleeper：通过 `std.Io.sleep` 等待。
pub const RealSleeper = struct {
    io: std.Io,

    /// 等待指定毫秒；取消映射为 `Canceled`。
    pub fn sleepMilliseconds(self: *RealSleeper, milliseconds: u32) error{Canceled}!void {
        if (milliseconds == 0) return;
        self.io.sleep(
            .fromMilliseconds(@intCast(milliseconds)),
            .awake,
        ) catch return error.Canceled;
    }
};

/// 测试时钟：记录请求时长但不进行真实等待。
pub const FakeClock = struct {
    advanced_milliseconds: u64 = 0,
    calls: usize = 0,

    /// 推进虚拟时间。
    pub fn sleepMilliseconds(self: *FakeClock, milliseconds: u32) error{Canceled}!void {
        self.calls += 1;
        self.advanced_milliseconds +%= milliseconds;
    }
};

/// 默认入口。
pub fn runSleepMs(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SleepMsError![]u8 {
    var sleeper = RealSleeper{ .io = ctx.io };
    return runSleepMsWith(ctx, tool_arguments, &sleeper, failure);
}

/// 注入 sleeper 运行（测试/回放）。
pub fn runSleepMsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sleeper: anytype,
    failure: ?*Fail,
) SleepMsError![]u8 {
    const schema = tool_schemas.tool186Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SleepMsError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const milliseconds = values.getU32('m').?;
            if (milliseconds != 0) {
                sleeper.sleepMilliseconds(milliseconds) catch {
                    if (failure) |f| f.* = .{ .operation_failed = "sleep" };
                    return SleepMsError.Parse;
                };
            }
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(186).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -m|--millisecond  milliseconds to sleep (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t186_help_parses`
test "t186_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: FakeClock = .{};
    const output = try runSleepMsWith(&t.ctx, &.{"--help"}, &clock, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "sleep-ms") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--millisecond") != null);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
}

// spec `t186_fake_clock_sleeps_requested`
test "t186_fake_clock_sleeps_requested" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: FakeClock = .{};
    const output = try runSleepMsWith(&t.ctx, &.{ "-m", "50" }, &clock, null);
    try std.testing.expectEqual(@as(u64, 50), clock.advanced_milliseconds);
    try std.testing.expectEqual(@as(usize, 1), clock.calls);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}

// spec `t186_zero_returns`
test "t186_zero_returns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: FakeClock = .{};
    const output = try runSleepMsWith(&t.ctx, &.{ "-m", "0" }, &clock, null);
    try std.testing.expectEqual(@as(u64, 0), clock.advanced_milliseconds);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}

test "t186_cancel_reports_failure" {
    const FailingSleeper = struct {
        pub fn sleepMilliseconds(_: *@This(), _: u32) error{Canceled}!void {
            return error.Canceled;
        }
    };
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sleeper: FailingSleeper = .{};
    var failure: cli_mod.Fail = .none;
    const result = runSleepMsWith(
        &t.ctx,
        &.{ "-m", "50" },
        &sleeper,
        &failure,
    );
    try std.testing.expectError(SleepMsError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expectEqualStrings("sleep failed", message);
}
