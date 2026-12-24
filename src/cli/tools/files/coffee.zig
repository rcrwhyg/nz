//! 工具 190：制作 ASCII 咖啡（coffee，玩笑工具）。
//!
//! 对照 `spec/netwox/files/190.md` 与 `tools/000190.c`：每杯输出
//! `Work in progress...`、30 个进度点和固定 ASCII 咖啡杯；测试通过假时钟
//! 跳过真实等待。

const std = @import("std");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sleep_ms = @import("sleep_ms.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

const default_num_cups: u32 = 1;
const progress_steps: u32 = 30;
const progress_step_ms: u32 = 100;

const cup_art =
    "                             )    )    )\n" ++
    "                            (    (    (\n" ++
    "                         ____)____)____)____\n" ++
    "                        |                   |______\n" ++
    "                        |                   |-----.)\n" ++
    "                        |                   |    //\n" ++
    "                        |                   |___//\n" ++
    "                        |                   |---'\n" ++
    "                        |                   |\n" ++
    "                        `-.---------------.-'\n" ++
    "                          |_______________|";

/// 工具 190 失败。
pub const CoffeeError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runCoffee(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) CoffeeError![]u8 {
    var sleeper = sleep_ms.RealSleeper{ .io = ctx.io };
    return runCoffeeWith(ctx, tool_arguments, &sleeper, failure);
}

/// 注入 sleeper 运行（测试/回放）。
pub fn runCoffeeWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sleeper: anytype,
    failure: ?*Fail,
) CoffeeError![]u8 {
    const schema = tool_schemas.tool190Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return CoffeeError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const num_cups = values.getU32('n') orelse default_num_cups;
            var output: std.ArrayList(u8) = .empty;
            errdefer output.deinit(ctx.allocator);
            var cup_index: u32 = 0;
            while (cup_index < num_cups) : (cup_index += 1) {
                if (cup_index > 0) {
                    try output.appendSlice(ctx.allocator, "\n\n");
                }
                try appendCup(ctx.allocator, &output, sleeper, failure);
            }
            return output.toOwnedSlice(ctx.allocator);
        },
    }
}

fn appendCup(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    sleeper: anytype,
    failure: ?*Fail,
) CoffeeError!void {
    try output.appendSlice(allocator, "Work in progress...");
    var step: u32 = 0;
    while (step < progress_steps) : (step += 1) {
        sleeper.sleepMilliseconds(progress_step_ms) catch {
            if (failure) |f| f.* = .{ .operation_failed = "sleep" };
            return CoffeeError.Parse;
        };
        try output.append(allocator, '.');
    }
    try output.appendSlice(allocator, "\nHere is your cup:\n\n");
    try output.appendSlice(allocator, cup_art);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(190).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -n|--numcups  number of cups (default 1)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t190_help_parses`
test "t190_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: sleep_ms.FakeClock = .{};
    const output = try runCoffeeWith(&t.ctx, &.{"--help"}, &clock, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "coffee") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numcups") != null);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
}

// spec `t190_one_cup_ascii`
test "t190_one_cup_ascii" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: sleep_ms.FakeClock = .{};
    const output = try runCoffeeWith(&t.ctx, &.{}, &clock, null);
    try std.testing.expectEqual(
        @as(usize, 1),
        std.mem.count(u8, output, "|_______________|"),
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "Work in progress...") != null);
    try std.testing.expectEqual(@as(usize, progress_steps), clock.calls);
    try std.testing.expectEqual(
        @as(u64, progress_steps * progress_step_ms),
        clock.advanced_milliseconds,
    );
}

// spec `t190_two_cups`
test "t190_two_cups" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: sleep_ms.FakeClock = .{};
    const output = try runCoffeeWith(&t.ctx, &.{ "-n", "2" }, &clock, null);
    try std.testing.expectEqual(
        @as(usize, 2),
        std.mem.count(u8, output, "|_______________|"),
    );
    try std.testing.expectEqual(
        @as(usize, progress_steps * 2),
        clock.calls,
    );
}

test "t190_zero_cups_is_empty" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var clock: sleep_ms.FakeClock = .{};
    const output = try runCoffeeWith(&t.ctx, &.{ "-n", "0" }, &clock, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
    try std.testing.expectEqual(@as(usize, 0), clock.calls);
}
