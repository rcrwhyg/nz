//! 工具 30：将 Unix 换行文本转换为 DOS 换行文本（unix2dos）。
//!
//! 对照 `spec/netwox/files/030.md` 与 `tools/000030.c`：按行识别
//! LF / CRLF / CR，每行统一写出 CRLF；末行无行尾时仍补 CRLF，写临时文件
//! 后原子替换目标。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const file_io = @import("file_io.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 30 失败。
pub const UnixToDosError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runUnixToDos(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UnixToDosError![]u8 {
    const schema = tool_schemas.tool30Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return UnixToDosError.Parse,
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
                    return UnixToDosError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const converted = try convertUnixToDos(ctx.allocator, contents);
            defer ctx.allocator.free(converted);
            file_io.writeAllAtomic(
                ctx.io,
                destination_path,
                converted,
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
                return UnixToDosError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn convertUnixToDos(
    allocator: std.mem.Allocator,
    input: []const u8,
) error{OutOfMemory}![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);

    var line_start: usize = 0;
    var index: usize = 0;
    while (index < input.len) {
        const byte = input[index];
        if (byte == '\n') {
            try output.appendSlice(allocator, input[line_start..index]);
            try output.appendSlice(allocator, "\r\n");
            index += 1;
            line_start = index;
            continue;
        }
        if (byte == '\r') {
            try output.appendSlice(allocator, input[line_start..index]);
            try output.appendSlice(allocator, "\r\n");
            index += 1;
            // C 的 line IO 把连续 CR 及其后的单个 LF 当作一个行尾。
            while (index < input.len and input[index] == '\r') : (index += 1) {}
            if (index < input.len and input[index] == '\n') index += 1;
            line_start = index;
            continue;
        }
        index += 1;
    }

    if (line_start < input.len) {
        try output.appendSlice(allocator, input[line_start..]);
        try output.appendSlice(allocator, "\r\n");
    }
    return output.toOwnedSlice(allocator);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(30).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  source filename (required)");
    try buf.writeAll("\n  -o|--dst-file  destination filename (required)");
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

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

// spec `t030_help_parses`
test "t030_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runUnixToDos(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "unix2dos") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t030_lf_to_crlf`
test "t030_lf_to_crlf" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "lf.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "lf-dos.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "a\nb",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings("a\r\nb\r\n", written);
}

// spec `t030_crlf_stays_crlf`
test "t030_crlf_stays_crlf" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "crlf.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "crlf-dos.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "a\r\nb\r\n",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings("a\r\nb\r\n", written);
}

// spec `t030_does_not_overwrite_src`
test "t030_does_not_overwrite_src" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "destination.txt");
    defer allocator.free(destination_path);
    const source_data = "first\nsecond";
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = source_data,
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = destination_path,
        .data = "old destination",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const source_after = try std.Io.Dir.cwd().readFileAlloc(
        io,
        source_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(source_after);
    const destination_after = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(destination_after);
    try std.testing.expectEqualStrings(source_data, source_after);
    try std.testing.expectEqualStrings("first\r\nsecond\r\n", destination_after);
}

test "t030_mixed_endings_and_nul_are_preserved" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "mixed-endings.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "mixed-endings.out");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "one\rtwo\r\nthree\n\x00four",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings(
        "one\r\ntwo\r\nthree\r\n\x00four\r\n",
        written,
    );
}

test "t030_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty-dos.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqual(@as(usize, 0), written.len);
}

test "t030_missing_source_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "missing.out");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(UnixToDosError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
