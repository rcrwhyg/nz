//! 工具 187：显示日期与时间（datetime）。
//!
//! 对照 `spec/netwox/info/187.md` 与 `tools/000187.c`：五种格式 radio1
//! 互斥（缺省 rfc822）；`--time` 未给用现在，给了则 nsec=0。
//! v1 全 UTC（zone 恒 `+0000`；本地时区待 TZif 解析，见 dat/time.zig）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 187 失败。
pub const DateTimeError = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// radio1 五选项（对照 C：一次只打一种，缺省 rfc822）。
const radio_keys = [_]u8{ 'r', 'u', 'h', 's', 'n' };

/// 默认入口。
pub fn runDatetime(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) DateTimeError![]u8 {
    const schema = tool_schemas.tool187Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DateTimeError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            // nz_arg 的 RADIO1 尚未落地（gap 已记），工具侧强制互斥：
            // 多个同时给出报参数错误；全关用缺省 rfc822。
            var chosen: u8 = 'r';
            var chosen_count: usize = 0;
            for (radio_keys) |key| {
                if (values.isset(key)) {
                    chosen = key;
                    chosen_count += 1;
                }
            }
            if (chosen_count > 1) {
                if (failure) |f| f.* = .{ .conflict = "radio display options" };
                return DateTimeError.Parse;
            }

            var sec: u32 = 0;
            var nsec: u32 = 0;
            if (values.isset('t')) {
                // 对照 C：显式 --time 时 nsec=0。
                sec = values.getU32('t').?;
            } else {
                const now = std.Io.Timestamp.now(ctx.io, .real);
                sec = clampUnixSeconds(@divFloor(now.nanoseconds, std.time.ns_per_s));
                nsec = @intCast(@mod(now.nanoseconds, std.time.ns_per_s));
            }

            var buf = memfmt.Buf.init(ctx.allocator);
            defer buf.deinit();
            const date_time = nz_net.dat.fromUnixSeconds(sec, nsec);
            switch (chosen) {
                'r' => try date_time.formatRfc822(&buf),
                'u' => try date_time.formatUnixDate(&buf),
                'h' => try date_time.formatHuman(&buf),
                's' => try buf.print("{d}", .{sec}),
                'n' => try buf.print("{d}:{d}", .{ sec, nsec }),
                else => unreachable, // chosen 恒为 radio_keys 之一或缺省
            }
            try buf.writeAll("\n");
            return buf.toOwned();
        },
    }
}

/// 当前墙钟超出 u32 秒域（2106 年）时钳到上限。
fn clampUnixSeconds(total_seconds: i96) u32 {
    if (total_seconds < 0) return 0;
    if (total_seconds > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(total_seconds);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(187).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -t|--time        time in seconds since epoch (default: now)");
    try buf.writeAll("\n  -r|--disp-rfc822    RFC 822 format (default)");
    try buf.writeAll("\n  -u|--disp-unixdate  date(1) format");
    try buf.writeAll("\n  -h|--disp-human     human readable format");
    try buf.writeAll("\n  -s|--disp-sec       seconds");
    try buf.writeAll("\n  -n|--disp-secnsec   seconds + nanoseconds");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t187_help_parses`
test "t187_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDatetime(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--time") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "disp-sec") != null);
}

// spec `t187_default_rfc822_at_epoch`：`-t 0` 缺省格式为 RFC 822 的 1970
test "t187_default_rfc822_at_epoch" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDatetime(&t.ctx, &.{ "-t", "0" }, null);
    try std.testing.expectEqualStrings("Thu,  1 Jan 1970 00:00:00 +0000\n", output);
}

// spec `t187_sec_is_zero`：`-t 0 -s` 为 `0`
test "t187_sec_is_zero" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDatetime(&t.ctx, &.{ "-t", "0", "-s" }, null);
    try std.testing.expectEqualStrings("0\n", output);
}

// spec `t187_radio_exclusive`：`-u` 时输出 date(1) 风格而非缺省 RFC 822
test "t187_radio_exclusive" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDatetime(&t.ctx, &.{ "-t", "0", "-u" }, null);
    try std.testing.expectEqualStrings("Thu Jan  1 00:00:00 1970\n", output);
    const secnsec = try runDatetime(&t.ctx, &.{ "-t", "0", "-n" }, null);
    try std.testing.expectEqualStrings("0:0\n", secnsec);
    const human = try runDatetime(&t.ctx, &.{ "-t", "0", "-h" }, null);
    try std.testing.expectEqualStrings("Thu,  1 Jan 1970 00:00:00 0ns +0000\n", human);
}

// radio1 互斥：多个同时给出报参数错误
test "t187_radio_conflict_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runDatetime(&t.ctx, &.{ "-s", "-n" }, &failure);
    try std.testing.expectError(DateTimeError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "mutually exclusive") != null);
}
