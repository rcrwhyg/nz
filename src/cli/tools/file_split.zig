//! 工具 128：将文件切成顺序编号的小块（file-split）。
//!
//! 对照 `spec/netwox/files/128.md` 与 `tools/000128.c`：默认每块
//! 1400000 字节，输出 `<file>.1`、`<file>.2`……；已有块文件时失败，
//! 空输入仍创建空的 `<file>.1`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

const default_chunk_size: u32 = 1_400_000;
const read_buffer_size: usize = 64 * 1024;

/// 工具 128 失败。
pub const FileSplitError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileSplit(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileSplitError![]u8 {
    const schema = tool_schemas.tool128Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileSplitError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('f').?;
            const chunk_size = values.getU32('s') orelse default_chunk_size;
            if (chunk_size == 0) {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "chunk-size",
                            .value = "0",
                        },
                    };
                }
                return FileSplitError.Parse;
            }

            try splitFile(ctx, source_path, chunk_size, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn splitFile(
    ctx: *RunCtx,
    source_path: []const u8,
    chunk_size: u32,
    failure: ?*Fail,
) FileSplitError!void {
    const source_file = std.Io.Dir.cwd().openFile(ctx.io, source_path, .{}) catch {
        if (failure) |f| {
            f.* = .{
                .io_failure = .{
                    .operation = .read,
                    .subject = "source file",
                    .path = source_path,
                },
            };
        }
        return FileSplitError.Parse;
    };
    defer source_file.close(ctx.io);

    var chunk_number: u64 = 1;
    var chunk_path = try buildChunkPath(ctx.allocator, source_path, chunk_number);
    var chunk_file = try createChunkFile(ctx.io, chunk_path, failure);
    var chunk_open = true;
    defer if (chunk_open) chunk_file.close(ctx.io);

    var remaining: u32 = chunk_size;
    var buffer: [read_buffer_size]u8 = undefined;
    var buffer_start: usize = 0;
    var buffer_end: usize = 0;

    while (true) {
        if (buffer_start == buffer_end) {
            const read_len = source_file.readStreaming(ctx.io, &.{&buffer}) catch |read_error|
                switch (read_error) {
                    error.EndOfStream => 0,
                    else => {
                        setReadFailure(failure, source_path);
                        return FileSplitError.Parse;
                    },
                };
            if (read_len == 0) break;
            buffer_start = 0;
            buffer_end = read_len;
        }

        if (!chunk_open) {
            chunk_number += 1;
            chunk_path = try buildChunkPath(ctx.allocator, source_path, chunk_number);
            chunk_file = try createChunkFile(ctx.io, chunk_path, failure);
            chunk_open = true;
            remaining = chunk_size;
        }

        const available = buffer_end - buffer_start;
        const write_len = @min(available, remaining);
        chunk_file.writeStreamingAll(
            ctx.io,
            buffer[buffer_start .. buffer_start + write_len],
        ) catch {
            setWriteFailure(failure, chunk_path);
            return FileSplitError.Parse;
        };
        buffer_start += write_len;
        remaining -= @intCast(write_len);

        if (remaining == 0) {
            chunk_file.close(ctx.io);
            chunk_open = false;
        }
    }
}

fn buildChunkPath(
    allocator: std.mem.Allocator,
    source_path: []const u8,
    chunk_number: u64,
) error{OutOfMemory}![]u8 {
    return allocator.print("{s}.{d}", .{ source_path, chunk_number });
}

fn createChunkFile(
    io: std.Io,
    chunk_path: []const u8,
    failure: ?*Fail,
) FileSplitError!std.Io.File {
    return std.Io.Dir.cwd().createFile(
        io,
        chunk_path,
        .{ .exclusive = true },
    ) catch |create_error| switch (create_error) {
        error.PathAlreadyExists => {
            if (failure) |f| {
                f.* = .{
                    .invalid_state = .{
                        .subject = chunk_path,
                        .detail = "already exists",
                    },
                };
            }
            return FileSplitError.Parse;
        },
        else => {
            setWriteFailure(failure, chunk_path);
            return FileSplitError.Parse;
        },
    };
}

fn setReadFailure(failure: ?*Fail, source_path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .read,
                .subject = "source file",
                .path = source_path,
            },
        };
    }
}

fn setWriteFailure(failure: ?*Fail, chunk_path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .write,
                .subject = "chunk file",
                .path = chunk_path,
            },
        };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(128).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--file        source filename (required)");
    try buf.writeAll("\n  -s|--chunk-size  max chunk size in bytes (default 1400000)");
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

// spec `t128_help_parses`
test "t128_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileSplit(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-split") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--chunk-size") != null);
}

// spec `t128_splits_from_one`
test "t128_splits_from_one" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "split.bin");
    defer allocator.free(source_path);
    const data = "0123456789abcdefghijklmnopqrst";
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = data,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileSplit(
        &t.ctx,
        &.{ "-f", source_path, "-s", "10" },
        null,
    );

    const first_path = try allocator.print("{s}.1", .{source_path});
    defer allocator.free(first_path);
    const second_path = try allocator.print("{s}.2", .{source_path});
    defer allocator.free(second_path);
    const third_path = try allocator.print("{s}.3", .{source_path});
    defer allocator.free(third_path);
    const zero_path = try allocator.print("{s}.0", .{source_path});
    defer allocator.free(zero_path);

    const first = try std.Io.Dir.cwd().readFileAlloc(io, first_path, allocator, .limited(1024));
    defer allocator.free(first);
    const second = try std.Io.Dir.cwd().readFileAlloc(io, second_path, allocator, .limited(1024));
    defer allocator.free(second);
    const third = try std.Io.Dir.cwd().readFileAlloc(io, third_path, allocator, .limited(1024));
    defer allocator.free(third);
    try std.testing.expectEqualStrings(data[0..10], first);
    try std.testing.expectEqualStrings(data[10..20], second);
    try std.testing.expectEqualStrings(data[20..30], third);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(io, zero_path, .{}),
    );
}

// spec `t128_exists_fails`
test "t128_exists_fails" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "exists.bin");
    defer allocator.free(source_path);
    const first_path = try allocator.print("{s}.1", .{source_path});
    defer allocator.free(first_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "source data",
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = first_path,
        .data = "keep me",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileSplit(
        &t.ctx,
        &.{ "-f", source_path, "-s", "4" },
        &failure,
    );
    try std.testing.expectError(FileSplitError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, first_path) != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "already exists") != null);
    const existing = try std.Io.Dir.cwd().readFileAlloc(
        io,
        first_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(existing);
    try std.testing.expectEqualStrings("keep me", existing);
}

// spec `t128_empty_creates_dot1`
test "t128_empty_creates_dot1" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(source_path);
    const first_path = try allocator.print("{s}.1", .{source_path});
    defer allocator.free(first_path);
    const second_path = try allocator.print("{s}.2", .{source_path});
    defer allocator.free(second_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileSplit(&t.ctx, &.{ "-f", source_path }, null);

    const first = try std.Io.Dir.cwd().readFileAlloc(io, first_path, allocator, .limited(1024));
    defer allocator.free(first);
    try std.testing.expectEqual(@as(usize, 0), first.len);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(io, second_path, .{}),
    );
}

test "t128_exact_multiple_has_no_extra_empty_chunk" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "exact.bin");
    defer allocator.free(source_path);
    const third_path = try allocator.print("{s}.3", .{source_path});
    defer allocator.free(third_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "0123456789abcdefghij",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileSplit(&t.ctx, &.{ "-f", source_path, "-s", "10" }, null);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(io, third_path, .{}),
    );
}

test "t128_zero_chunk_size_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "zero.bin");
    defer allocator.free(source_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = "abc",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileSplit(&t.ctx, &.{ "-f", source_path, "-s", "0" }, &failure);
    try std.testing.expectError(FileSplitError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "chunk-size") != null);
}

test "t128_missing_source_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(source_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileSplit(&t.ctx, &.{ "-f", source_path }, &failure);
    try std.testing.expectError(FileSplitError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
