//! 工具 129：按编号拼接分块文件（file-join）。
//!
//! 对照 `spec/netwox/files/129.md` 与 `tools/000129.c`：`-f` 同时是
//! 块文件基名和输出路径；依次读取 `<file>.1`、`<file>.2`……，遇到首个
//! 缺失块即成功结束。输出已存在或缺少 `.1` 时失败。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const chunk_files = @import("chunk_files.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

const copy_buffer_size: usize = 64 * 1024;

/// 工具 129 失败。
pub const FileJoinError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileJoin(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileJoinError![]u8 {
    const schema = tool_schemas.tool129Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileJoinError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const output_path = values.getString('f').?;
            try joinFile(ctx, output_path, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn joinFile(
    ctx: *RunCtx,
    output_path: []const u8,
    failure: ?*Fail,
) FileJoinError!void {
    var chunk_number: u64 = 1;
    var chunk_path = try chunk_files.numberedPath(ctx.allocator, output_path, chunk_number);
    var chunk_file = (try openChunk(ctx.io, chunk_path, true, failure)).?;

    const output_file = createOutputFile(ctx.io, output_path, failure) catch |output_error| {
        chunk_file.close(ctx.io);
        return output_error;
    };
    defer output_file.close(ctx.io);

    while (true) {
        try appendChunk(
            ctx.io,
            chunk_file,
            output_file,
            chunk_path,
            output_path,
            failure,
        );

        chunk_number += 1;
        chunk_path = try chunk_files.numberedPath(
            ctx.allocator,
            output_path,
            chunk_number,
        );
        chunk_file = (try openChunk(ctx.io, chunk_path, false, failure)) orelse break;
    }
}

fn appendChunk(
    io: std.Io,
    chunk_file: std.Io.File,
    output_file: std.Io.File,
    chunk_path: []const u8,
    output_path: []const u8,
    failure: ?*Fail,
) FileJoinError!void {
    defer chunk_file.close(io);

    var buffer: [copy_buffer_size]u8 = undefined;
    while (true) {
        const read_len = chunk_file.readStreaming(io, &.{&buffer}) catch |read_error|
            switch (read_error) {
                error.EndOfStream => break,
                else => {
                    setReadFailure(failure, chunk_path);
                    return FileJoinError.Parse;
                },
            };
        if (read_len == 0) break;
        output_file.writeStreamingAll(io, buffer[0..read_len]) catch {
            setWriteFailure(failure, output_path);
            return FileJoinError.Parse;
        };
    }
}

fn openChunk(
    io: std.Io,
    chunk_path: []const u8,
    required: bool,
    failure: ?*Fail,
) FileJoinError!?std.Io.File {
    return std.Io.Dir.cwd().openFile(io, chunk_path, .{}) catch |open_error|
        switch (open_error) {
            error.FileNotFound => {
                if (required) {
                    if (failure) |f| {
                        f.* = .{
                            .not_found = .{
                                .subject = "source chunk",
                                .path = chunk_path,
                            },
                        };
                    }
                    return FileJoinError.Parse;
                }
                return null;
            },
            else => {
                setReadFailure(failure, chunk_path);
                return FileJoinError.Parse;
            },
        };
}

fn createOutputFile(
    io: std.Io,
    output_path: []const u8,
    failure: ?*Fail,
) FileJoinError!std.Io.File {
    return std.Io.Dir.cwd().createFile(
        io,
        output_path,
        .{ .exclusive = true },
    ) catch |create_error| switch (create_error) {
        error.PathAlreadyExists => {
            if (failure) |f| {
                f.* = .{
                    .invalid_state = .{
                        .subject = output_path,
                        .detail = "already exists",
                    },
                };
            }
            return FileJoinError.Parse;
        },
        else => {
            setWriteFailure(failure, output_path);
            return FileJoinError.Parse;
        },
    };
}

fn setReadFailure(failure: ?*Fail, chunk_path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .read,
                .subject = "source chunk",
                .path = chunk_path,
            },
        };
    }
}

fn setWriteFailure(failure: ?*Fail, output_path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .write,
                .subject = "output file",
                .path = output_path,
            },
        };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(129).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--file  filename without .1/.2 extension (required)");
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
const file_split = @import("file_split.zig");

// spec `t129_help_parses`
test "t129_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileJoin(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-join") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file") != null);
}

// spec `t129_roundtrip_with_128`
test "t129_roundtrip_with_128" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file_path = try tempPath(allocator, &temp, "roundtrip.bin");
    defer allocator.free(file_path);
    const payload = "0123456789abcdefghijklmnopqrst";
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = file_path,
        .data = payload,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try file_split.runFileSplit(
        &t.ctx,
        &.{ "-f", file_path, "-s", "3" },
        null,
    );
    try std.Io.Dir.cwd().deleteFile(io, file_path);
    _ = try runFileJoin(&t.ctx, &.{ "-f", file_path }, null);
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        file_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualStrings(payload, restored);
}

// spec `t129_missing_dot1_fails`
test "t129_missing_dot1_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(file_path);
    const first_path = try allocator.print("{s}.1", .{file_path});
    defer allocator.free(first_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileJoin(&t.ctx, &.{ "-f", file_path }, &failure);
    try std.testing.expectError(FileJoinError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, first_path) != null);
}

// spec `t129_output_exists_fails`
test "t129_output_exists_fails" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file_path = try tempPath(allocator, &temp, "existing.bin");
    defer allocator.free(file_path);
    const first_path = try allocator.print("{s}.1", .{file_path});
    defer allocator.free(first_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = file_path,
        .data = "keep me",
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = first_path,
        .data = "chunk",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileJoin(&t.ctx, &.{ "-f", file_path }, &failure);
    try std.testing.expectError(FileJoinError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, file_path) != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "already exists") != null);
    const existing = try std.Io.Dir.cwd().readFileAlloc(
        io,
        file_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(existing);
    try std.testing.expectEqualStrings("keep me", existing);
}

// spec `t129_stops_at_gap`
test "t129_stops_at_gap" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file_path = try tempPath(allocator, &temp, "gap.bin");
    defer allocator.free(file_path);
    const first_path = try allocator.print("{s}.1", .{file_path});
    defer allocator.free(first_path);
    const third_path = try allocator.print("{s}.3", .{file_path});
    defer allocator.free(third_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = first_path,
        .data = "first chunk",
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = third_path,
        .data = "ignored chunk",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileJoin(&t.ctx, &.{ "-f", file_path }, null);
    const joined = try std.Io.Dir.cwd().readFileAlloc(
        io,
        file_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(joined);
    try std.testing.expectEqualStrings("first chunk", joined);
}

test "t129_empty_first_chunk_creates_empty_output" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(file_path);
    const first_path = try allocator.print("{s}.1", .{file_path});
    defer allocator.free(first_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = first_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileJoin(&t.ctx, &.{ "-f", file_path }, null);
    const joined = try std.Io.Dir.cwd().readFileAlloc(
        io,
        file_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(joined);
    try std.testing.expectEqual(@as(usize, 0), joined.len);
}
