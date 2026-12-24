//! 工具 21：数字进制转换（conv-num）。
//!
//! 对照 `spec/netwox/files/021.md` 与 `tools/000021.c`：输入为无符号 64 位，
//! 支持十进制/二进制/八进制/十六进制/单字符；输出开关全关时全部打开。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 21 失败。
pub const ConvNumError = error{Parse} || error{OutOfMemory};

const InputBase = enum { decimal, binary, octal, hexadecimal, char };

/// 默认入口。
pub fn runConvNum(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ConvNumError![]u8 {
    const schema = tool_schemas.tool21Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ConvNumError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const number_text = values.getString('n').?;
            const input_options = [_]struct { key: u8, base: InputBase }{
                .{ .key = 'd', .base = .decimal },
                .{ .key = 'b', .base = .binary },
                .{ .key = 'o', .base = .octal },
                .{ .key = 'x', .base = .hexadecimal },
                .{ .key = 'c', .base = .char },
            };
            var input_base: ?InputBase = null;
            var selected: u8 = 0;
            for (input_options) |option| {
                if (!values.isset(option.key)) continue;
                if (!(values.getBool(option.key) orelse false)) continue;
                input_base = option.base;
                selected += 1;
            }
            if (selected > 1) {
                if (failure) |f| f.* = .{ .conflict = "input base options" };
                return ConvNumError.Parse;
            }
            if (selected == 0) {
                if (!values.isset('d') and (values.getBool('d') orelse false)) {
                    input_base = .decimal;
                } else {
                    if (failure) |f| {
                        f.* = .{ .invalid_argument = "one input base" };
                    }
                    return ConvNumError.Parse;
                }
            }
            const value = parseNumber(number_text, input_base.?) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "number",
                            .value = number_text,
                        },
                    };
                }
                return ConvNumError.Parse;
            };

            var show_title = values.getBool('t') orelse false;
            var show_decimal = values.getBool('D') orelse false;
            var show_binary = values.getBool('B') orelse false;
            var show_octal = values.getBool('O') orelse false;
            var show_hexadecimal = values.getBool('X') orelse false;
            var show_char = values.getBool('C') orelse false;
            if (!show_title and !show_decimal and !show_binary and
                !show_octal and !show_hexadecimal and !show_char)
            {
                show_title = true;
                show_decimal = true;
                show_binary = true;
                show_octal = true;
                show_hexadecimal = true;
                show_char = true;
            }

            var buf = memfmt.Buf.init(ctx.allocator);
            defer buf.deinit();
            if (show_binary) {
                if (show_title) try buf.writeAll("binary:  ");
                try buf.print("{b}\n", .{value});
            }
            if (show_octal) {
                if (show_title) try buf.writeAll("octal:   ");
                try buf.print("{o}\n", .{value});
            }
            if (show_decimal) {
                if (show_title) try buf.writeAll("decimal: ");
                try buf.print("{d}\n", .{value});
            }
            if (show_hexadecimal) {
                if (show_title) try buf.writeAll("hexa:    ");
                try buf.print("{X}\n", .{value});
            }
            if (show_char and value <= 0xFF) {
                const byte: u8 = @intCast(value);
                if (byte >= 0x20 and byte <= 0x7E) {
                    if (show_title) try buf.writeAll("char:    ");
                    try buf.writeByte(byte);
                    try buf.writeByte('\n');
                }
            }
            return buf.toOwned();
        },
    }
}

fn parseNumber(text: []const u8, base: InputBase) ?u64 {
    return switch (base) {
        .decimal => std.fmt.parseInt(u64, text, 10) catch null,
        .binary => std.fmt.parseInt(u64, text, 2) catch null,
        .octal => std.fmt.parseInt(u64, text, 8) catch null,
        .hexadecimal => std.fmt.parseInt(u64, text, 16) catch null,
        .char => if (text.len > 1) null else if (text.len == 0) 0 else @as(u64, text[0]),
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(21).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -n|--number       number to convert (required)");
    try buf.writeAll("\n  -d|--decimal      input is decimal (default)");
    try buf.writeAll("\n  -b|--binary       input is binary");
    try buf.writeAll("\n  -o|--octal        input is octal");
    try buf.writeAll("\n  -x|--hexadecimal  input is hexadecimal");
    try buf.writeAll("\n  -c|--char         input is one character");
    try buf.writeAll("\n  -t|--title        display titles");
    try buf.writeAll("\n  -D|--disp-decimal display decimal");
    try buf.writeAll("\n  -B|--disp-binary  display binary");
    try buf.writeAll("\n  -O|--disp-octal   display octal");
    try buf.writeAll("\n  -X|--disp-hexadecimal display hexadecimal");
    try buf.writeAll("\n  -C|--disp-char    display character when printable");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t021_help_parses`
test "t021_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvNum(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "conv-num") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "hexadecimal") != null);
}

// spec `t021_hexa_to_decimal`
test "t021_hexa_to_decimal" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvNum(&t.ctx, &.{ "--hexa", "3D4B", "--disp-decimal" }, null);
    try std.testing.expectEqualStrings("15691\n", output);
}

// spec `t021_all_off_prints_all`
test "t021_all_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvNum(&t.ctx, &.{ "-n", "10" }, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "binary:  1010\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "octal:   12\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "decimal: 10\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "hexa:    A\n") != null);
}

// spec `t021_char_too_long_fails`
test "t021_char_too_long_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        ConvNumError.Parse,
        runConvNum(&t.ctx, &.{ "--char", "ab" }, &failure),
    );
    const char_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, char_message, "ab") != null);
}

test "t021_char_ascii_converts" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvNum(&t.ctx, &.{ "--char", "A", "--disp-decimal" }, null);
    try std.testing.expectEqualStrings("65\n", output);
    const char_output = try runConvNum(&t.ctx, &.{ "--char", "A", "--disp-char" }, null);
    try std.testing.expectEqualStrings("A\n", char_output);
}

test "t021_radio_conflict_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        ConvNumError.Parse,
        runConvNum(&t.ctx, &.{ "-n", "10", "-d", "-x" }, &failure),
    );
    const radio_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, radio_message, "mutually exclusive") != null);
}
