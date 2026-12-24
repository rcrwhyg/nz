//! 工具 31：将 DOS 换行文本转换为 Unix 换行文本（dos2unix）。
//!
//! 对照 `spec/netwox/files/031.md` 与 `tools/000031.c`：按 C line IO 语义
//! 识别 LF / CRLF / CR，每行统一写出 LF；末行无行尾时仍补 LF，写临时文件
//! 后原子替换目标。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const line_endings = @import("line_endings.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 31 失败。
pub const DosToUnixError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runDosToUnix(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DosToUnixError![]u8 {
    const schema = tool_schemas.tool31Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DosToUnixError.Parse,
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
                    return DosToUnixError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const converted = try line_endings.convert(ctx.allocator, contents, .unix);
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
                return DosToUnixError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(31).?;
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

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");
const unix_to_dos = @import("unix_to_dos.zig");

// spec `t031_help_parses`
test "t031_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDosToUnix(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dos2unix") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t031_crlf_to_lf`
test "t031_crlf_to_lf" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "dos.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "unix.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "a\r\nb",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runDosToUnix(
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
    try std.testing.expectEqualStrings("a\nb\n", written);
}

// spec `t031_roundtrip_with_030`
test "t031_roundtrip_with_030" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.txt");
    defer allocator.free(source_path);
    const dos_path = try tempPath(allocator, &temp, "dos.txt");
    defer allocator.free(dos_path);
    const restored_path = try tempPath(allocator, &temp, "restored.txt");
    defer allocator.free(restored_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "alpha\nbeta",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try unix_to_dos.runUnixToDos(
        &t.ctx,
        &.{ "-i", source_path, "-o", dos_path },
        null,
    );
    _ = try runDosToUnix(
        &t.ctx,
        &.{ "-i", dos_path, "-o", restored_path },
        null,
    );
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        restored_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualStrings("alpha\nbeta\n", restored);
}

test "t031_cr_and_lf_are_normalized" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "mixed.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "unix.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "one\rtwo\nthree\r\r\n\x00four",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runDosToUnix(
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
        "one\ntwo\nthree\n\x00four\n",
        written,
    );
}

test "t031_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty-unix.txt");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runDosToUnix(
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

test "t031_missing_source_fails" {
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
    const result = runDosToUnix(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(DosToUnixError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
