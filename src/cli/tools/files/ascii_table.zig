//! 工具 23：ASCII 字节表（ascii-table）。
//!
//! 对照 `spec/netwox/files/023.md` 与 `tools/000023.c`：默认显示 0–127；
//! `--extended` 增加 128–255，`--all` 还会显示 128–159 控制字节本身。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 23 失败。
pub const AsciiTableError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runAsciiTable(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) AsciiTableError![]u8 {
    const schema = tool_schemas.tool23Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return AsciiTableError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            var extended = values.getBool('e') orelse false;
            const all = values.getBool('E') orelse false;
            if (all) extended = true;

            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            try renderRange(&output, 0, 128, false);
            if (extended) {
                try output.writeAll("--\n");
                try renderRange(&output, 128, 256, all);
            }
            return output.toOwned();
        },
    }
}

fn renderRange(
    output: *memfmt.Buf,
    start: usize,
    end: usize,
    all: bool,
) error{OutOfMemory}!void {
    // 原版每行跨越 22 个码位，并把 0–127 与扩展段各自排成六列。
    const row_count = 22;
    const column_count = 6;
    const stride = 22;
    for (start..end) |row| {
        if (row >= start + row_count) break;
        var first_column = true;
        for (0..column_count) |column| {
            const value = row + column * stride;
            if (value >= end) break;
            if (!first_column) try output.writeAll(" | ");
            first_column = false;
            try appendEntry(output, @intCast(value), all);
        }
        try output.writeByte('\n');
    }
}

fn appendEntry(output: *memfmt.Buf, value: u8, all: bool) error{OutOfMemory}!void {
    if (value < 0x20 or value == 0x7F) {
        try output.print(
            "{d:>3} {X:0>2} {s:<3}",
            .{ value, value, controlName(value) },
        );
        return;
    }
    if (value >= 0x80 and value < 0xA0 and !all) {
        try output.print("{d:>3} {X:0>2}    ", .{ value, value });
        return;
    }
    if (value < 0x80) {
        try output.print("{d:>3} {X:0>2} '{c}'", .{ value, value, value });
        return;
    }
    try output.print("{d:>3} {X:0>2}   {c}", .{ value, value, value });
}

fn controlName(value: u8) []const u8 {
    return switch (value) {
        0 => "\\0",
        1 => "SOH",
        2 => "STX",
        3 => "ETX",
        4 => "EOT",
        5 => "ENQ",
        6 => "ACK",
        7 => "\\a",
        8 => "\\b",
        9 => "\\t",
        10 => "\\n",
        11 => "\\v",
        12 => "\\f",
        13 => "\\r",
        14 => "SO",
        15 => "SI",
        16 => "DLE",
        17 => "DC1",
        18 => "DC2",
        19 => "DC3",
        20 => "DC4",
        21 => "NAK",
        22 => "SYN",
        23 => "ETB",
        24 => "CAN",
        25 => "EM",
        26 => "SUB",
        27 => "ESC",
        28 => "FS",
        29 => "GS",
        30 => "RS",
        31 => "US",
        127 => "DEL",
        else => "",
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(23).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -e|--extended  also display extended chars");
    try buf.writeAll("\n  -E|--all       display all extended chars");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t023_help_parses`
test "t023_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runAsciiTable(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ascii-table") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--extended") != null);
}

// spec `t023_default_has_del`
test "t023_default_has_del" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runAsciiTable(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "  0 00 \\0") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "127 7F DEL") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "128 80") == null);
}

// spec `t023_extended_has_128`
test "t023_extended_has_128" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runAsciiTable(&t.ctx, &.{"--extended"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "128 80") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "255 FF") != null);
}

test "t023_extended_blanks_high_controls" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runAsciiTable(&t.ctx, &.{ "-e", "+E" }, null);
    for (output) |byte| {
        try std.testing.expect(!(byte >= 0x80 and byte < 0xA0));
    }
}

test "t023_all_prints_high_controls" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runAsciiTable(&t.ctx, &.{"--all"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "255 FF") != null);
    var found_high_control = false;
    for (output) |byte| {
        if (byte >= 0x80 and byte < 0xA0) found_high_control = true;
    }
    try std.testing.expect(found_high_control);
}
