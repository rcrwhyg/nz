//! 工具 22：字符串、编码与摘要转换（conv-str）。
//!
//! 对照 `spec/netwox/files/022.md` 与 `tools/000022.c`：输入按 radio1 解码，
//! 输出按开关显示 string/hexa/mixed/base64 与十种摘要；
//! 所有开关关闭时全部打开。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const HashAlg = nz_net.dat.HashAlg;

/// 工具 22 失败。
pub const ConvStrError = error{Parse} || error{OutOfMemory};

const InputFormat = enum {
    string,
    hexa,
    mixed,
    base64,

    fn name(self: InputFormat) []const u8 {
        return switch (self) {
            .string => "string",
            .hexa => "hexa",
            .mixed => "mixed",
            .base64 => "base64",
        };
    }
};

const input_options = [_]struct { key: u8, format: InputFormat }{
    .{ .key = 's', .format = .string },
    .{ .key = 'h', .format = .hexa },
    .{ .key = 'm', .format = .mixed },
    .{ .key = 'b', .format = .base64 },
};

const hash_options = [_]struct { key: u8, alg: HashAlg }{
    .{ .key = '2', .alg = .md2 },
    .{ .key = '4', .alg = .md4 },
    .{ .key = '5', .alg = .md5 },
    .{ .key = 'C', .alg = .ripemd128 },
    .{ .key = 'D', .alg = .ripemd160 },
    .{ .key = 'E', .alg = .sha1 },
    .{ .key = 'F', .alg = .sha224 },
    .{ .key = 'G', .alg = .sha256 },
    .{ .key = 'J', .alg = .sha384 },
    .{ .key = 'K', .alg = .sha512 },
};

/// 默认入口。
pub fn runConvStr(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ConvStrError![]u8 {
    const schema = tool_schemas.tool22Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ConvStrError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const input_text = values.getString('d').?;
            var input_format: ?InputFormat = null;
            var selected_inputs: u8 = 0;
            for (input_options) |option| {
                if (!values.isset(option.key)) continue;
                if (!(values.getBool(option.key) orelse false)) continue;
                input_format = option.format;
                selected_inputs += 1;
            }
            if (selected_inputs > 1) {
                if (failure) |f| {
                    f.* = .{ .conflict = "input encoding options" };
                }
                return ConvStrError.Parse;
            }
            if (selected_inputs == 0) {
                if (!values.isset('s') and (values.getBool('s') orelse false)) {
                    input_format = .string;
                } else {
                    if (failure) |f| {
                        f.* = .{ .invalid_argument = "one input encoding" };
                    }
                    return ConvStrError.Parse;
                }
            }

            const decode_format: nz_net.dat.DecodeFormat = switch (input_format.?) {
                .string => .data,
                .hexa => .hexa,
                .mixed => .mixed,
                .base64 => .base64,
            };
            const decoded = nz_net.dat.decodeInput(
                ctx.allocator,
                input_text,
                decode_format,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "input",
                                .value = input_format.?.name(),
                            },
                        };
                    }
                    return ConvStrError.Parse;
                },
            };
            defer ctx.allocator.free(decoded);

            var show_title = values.getBool('t') orelse false;
            var show_string = values.getBool('S') orelse false;
            var show_hexa = values.getBool('H') orelse false;
            var show_mixed = values.getBool('M') orelse false;
            var show_base64 = values.getBool('B') orelse false;
            var show_hashes: [HashAlg.all.len]bool = @splat(false);
            for (hash_options) |option| {
                show_hashes[hashIndex(option.alg)] = values.getBool(option.key) orelse false;
            }

            if (!show_title and !show_string and !show_hexa and
                !show_mixed and !show_base64)
            {
                var any_hash = false;
                for (show_hashes) |enabled| {
                    if (enabled) any_hash = true;
                }
                if (!any_hash) {
                    show_title = true;
                    show_string = true;
                    show_hexa = true;
                    show_mixed = true;
                    show_base64 = true;
                    @memset(&show_hashes, true);
                }
            }

            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            if (show_string) {
                if (show_title) try output.writeAll("string: ");
                try output.writeAll(decoded);
                try output.writeByte('\n');
            }
            if (show_hexa) {
                try appendEncodedLine(
                    ctx,
                    &output,
                    decoded,
                    .hexa,
                    "hexa: ",
                    show_title,
                );
            }
            if (show_mixed) {
                try appendEncodedLine(
                    ctx,
                    &output,
                    decoded,
                    .mixed,
                    "mixed: ",
                    show_title,
                );
            }
            if (show_base64) {
                try appendEncodedLine(
                    ctx,
                    &output,
                    decoded,
                    .base64,
                    "base64: ",
                    show_title,
                );
            }
            for (HashAlg.all, 0..) |alg, index| {
                if (!show_hashes[index]) continue;
                if (show_title) try output.print("{s}: ", .{alg.name()});
                const digest_hex = try nz_net.dat.hashHex(ctx.allocator, alg, decoded);
                defer ctx.allocator.free(digest_hex);
                try output.writeAll(digest_hex);
                try output.writeByte('\n');
            }
            return output.toOwned();
        },
    }
}

fn hashIndex(alg: HashAlg) usize {
    return switch (alg) {
        .md2 => 0,
        .md4 => 1,
        .md5 => 2,
        .ripemd128 => 3,
        .ripemd160 => 4,
        .sha1 => 5,
        .sha224 => 6,
        .sha256 => 7,
        .sha384 => 8,
        .sha512 => 9,
    };
}

fn appendEncodedLine(
    ctx: *RunCtx,
    output: *memfmt.Buf,
    decoded: []const u8,
    format: nz_net.dat.EncodeFormat,
    title: []const u8,
    show_title: bool,
) error{OutOfMemory}!void {
    if (show_title) try output.writeAll(title);
    const encoded = try nz_net.dat.encodeBytes(ctx.allocator, decoded, format);
    defer ctx.allocator.free(encoded);
    try output.writeAll(encoded);
    try output.writeByte('\n');
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(22).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--data          data to convert (required)");
    try buf.writeAll("\n  -s|--string        input is string (default)");
    try buf.writeAll("\n  -h|--hexa          input is hexadecimal");
    try buf.writeAll("\n  -m|--mixed         input is mixed");
    try buf.writeAll("\n  -b|--base64        input is base64");
    try buf.writeAll("\n  -t|--title         display titles");
    try buf.writeAll("\n  -S|--disp-string   display string");
    try buf.writeAll("\n  -H|--disp-hexa     display hexadecimal");
    try buf.writeAll("\n  -M|--disp-mixed    display mixed");
    try buf.writeAll("\n  -B|--disp-base64   display base64");
    try buf.writeAll("\n  -2|--disp-md2      display MD2");
    try buf.writeAll("\n  -4|--disp-md4      display MD4");
    try buf.writeAll("\n  -5|--disp-md5      display MD5");
    try buf.writeAll("\n  -C|--disp-ripemd128 display RIPEMD-128");
    try buf.writeAll("\n  -D|--disp-ripemd160 display RIPEMD-160");
    try buf.writeAll("\n  -E|--disp-sha1     display SHA-1");
    try buf.writeAll("\n  -F|--disp-sha224   display SHA-224");
    try buf.writeAll("\n  -G|--disp-sha256   display SHA-256");
    try buf.writeAll("\n  -J|--disp-sha384   display SHA-384");
    try buf.writeAll("\n  -K|--disp-sha512   display SHA-512");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t022_help_parses`
test "t022_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "conv-str") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--disp-sha512") != null);
}

// spec `t022_hexa_to_mixed`
test "t022_hexa_to_mixed" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(
        &t.ctx,
        &.{ "--hexa", "4142", "--disp-mixed" },
        null,
    );
    try std.testing.expectEqualStrings("'AB'\n", output);
}

// spec `t022_md5_hello`
test "t022_md5_hello" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(
        &t.ctx,
        &.{ "--string", "hello", "--disp-md5" },
        null,
    );
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592\n",
        output,
    );
}

// spec `t022_hash_only_does_not_enable_string`
test "t022_hash_only_does_not_enable_string" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(
        &t.ctx,
        &.{ "-d", "hello", "--disp-md5" },
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "string:") == null);
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592\n",
        output,
    );
}

// spec `t022_title_only_prints_nothing`
test "t022_title_only_prints_nothing" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(&t.ctx, &.{ "-d", "hello", "-t" }, null);
    try std.testing.expectEqualStrings("", output);
}

test "t022_all_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(&t.ctx, &.{ "--string", "hello" }, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "string: hello\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "base64: aGVsbG8=\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "md2: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "sha512: ") != null);
}

test "t022_base64_input_decodes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(
        &t.ctx,
        &.{ "--base64", "QUJD", "--disp-string" },
        null,
    );
    try std.testing.expectEqualStrings("ABC\n", output);
}

test "t022_title_with_hash_only" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runConvStr(
        &t.ctx,
        &.{ "-d", "hello", "-t", "--disp-md5" },
        null,
    );
    try std.testing.expectEqualStrings(
        "md5: 5d41402abc4b2a76b9719d911017c592\n",
        output,
    );
}

test "t022_radio_conflict_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        ConvStrError.Parse,
        runConvStr(
            &t.ctx,
            &.{ "-d", "00", "--hexa", "--mixed" },
            &failure,
        ),
    );
    const conflict_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, conflict_message, "mutually exclusive") != null);
}

test "t022_invalid_hex_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        ConvStrError.Parse,
        runConvStr(&t.ctx, &.{ "--hexa", "0" }, &failure),
    );
    const invalid_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, invalid_message, "hexa") != null);
}
