//! 工具 220：将二进制文件编码为 Base64 文本（file-b64-enc）。
//!
//! 对照 `spec/netwox/files/220.md` 与 `tools/000220.c`：使用 `base64_wrap`
//! 每 54 个输入字节折成一行（72 列），非空输出末尾补换行。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 220 失败。
pub const FileB64EncError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileB64Enc(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileB64EncError![]u8 {
    const schema = tool_schemas.tool220Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileB64EncError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('i').?;
            const destination_path = values.getString('o').?;
            const contents = file_io.readAllStreaming(
                ctx.allocator,
                ctx.io,
                source_path,
            ) catch |read_error| switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.System => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .read,
                                .subject = "source file",
                                .path = source_path,
                            },
                        };
                    }
                    return FileB64EncError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const encoded = try nz_net.dat.encodeBytes(
                ctx.allocator,
                contents,
                .base64_wrap,
            );
            defer ctx.allocator.free(encoded);
            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            try output.writeAll(encoded);
            if (encoded.len != 0) try output.writeByte('\n');

            file_io.writeAll(
                ctx.io,
                destination_path,
                output.slice(),
            ) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .write,
                            .subject = "destination file",
                            .path = destination_path,
                        },
                    };
                }
                return FileB64EncError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(220).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  source binary file (required)");
    try buf.writeAll("\n  -o|--dst-file  destination Base64 file (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn tempPath(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
) ![]u8 {
    return std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t220_help_parses`
test "t220_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileB64Enc(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-b64-enc") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t220_ab_is_qui`
test "t220_ab_is_qui" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "ab.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "ab.b64");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = "AB",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileB64Enc(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        destination_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings("QUI=\n", written);
}

// spec `t220_wraps_at_54`
test "t220_wraps_at_54" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "wrap.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "wrap.b64");
    defer allocator.free(destination_path);
    var input: [108]u8 = undefined;
    for (&input, 0..) |*byte, index| {
        byte.* = @truncate(index);
    }
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = &input,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileB64Enc(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        destination_path,
        allocator,
        .limited(4096),
    );
    defer allocator.free(written);

    const first_expected = try nz_net.dat.encodeBytes(allocator, input[0..54], .base64);
    defer allocator.free(first_expected);
    const second_expected = try nz_net.dat.encodeBytes(allocator, input[54..108], .base64);
    defer allocator.free(second_expected);
    var expected = memfmt.Buf.init(allocator);
    defer expected.deinit();
    try expected.print("{s}\n{s}\n", .{ first_expected, second_expected });
    try std.testing.expectEqualStrings(expected.slice(), written);
}

test "t220_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty.b64");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileB64Enc(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        destination_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(written);
    try std.testing.expectEqual(@as(usize, 0), written.len);
}

test "t220_missing_source_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "missing.b64");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileB64Enc(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(FileB64EncError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
