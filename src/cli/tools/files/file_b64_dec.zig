//! 工具 221：将 Base64 文本解码为二进制文件（file-b64-dec）。
//!
//! 对照 `spec/netwox/files/221.md` 与 `tools/000221.c`：按 C 行 IO 语义
//! 逐行读取，去除行首尾空白后解码，再顺序写出二进制。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const line_endings = @import("line_endings.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 221 失败。
pub const FileB64DecError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileB64Dec(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileB64DecError![]u8 {
    const schema = tool_schemas.tool221Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileB64DecError.Parse,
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
                    return FileB64DecError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const normalized = try line_endings.convert(ctx.allocator, contents, .unix);
            defer ctx.allocator.free(normalized);
            var decoded_output: std.ArrayList(u8) = .empty;
            defer decoded_output.deinit(ctx.allocator);
            var lines = std.mem.splitScalar(u8, normalized, '\n');
            while (lines.next()) |line| {
                const stripped = std.mem.trim(u8, line, " \t");
                if (stripped.len == 0) continue;
                const decoded = nz_net.dat.decodeInput(
                    ctx.allocator,
                    stripped,
                    .base64,
                ) catch |decode_error| switch (decode_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .invalid_value = .{
                                    .field = "source base64",
                                    .value = source_path,
                                },
                            };
                        }
                        return FileB64DecError.Parse;
                    },
                };
                defer ctx.allocator.free(decoded);
                try decoded_output.appendSlice(ctx.allocator, decoded);
            }

            file_io.writeAll(
                ctx.io,
                destination_path,
                decoded_output.items,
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
                return FileB64DecError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(221).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  source Base64 file (required)");
    try buf.writeAll("\n  -o|--dst-file  destination binary file (required)");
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
const file_b64_enc = @import("file_b64_enc.zig");

// spec `t221_help_parses`
test "t221_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileB64Dec(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-b64-dec") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t221_roundtrip_with_220`
test "t221_roundtrip_with_220" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.bin");
    defer allocator.free(source_path);
    const encoded_path = try tempPath(allocator, &temp, "encoded.b64");
    defer allocator.free(encoded_path);
    const restored_path = try tempPath(allocator, &temp, "restored.bin");
    defer allocator.free(restored_path);

    var payload: [120]u8 = undefined;
    for (&payload, 0..) |*byte, index| {
        byte.* = @truncate(index * 37 + 11);
    }
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = &payload,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try file_b64_enc.runFileB64Enc(
        &t.ctx,
        &.{ "-i", source_path, "-o", encoded_path },
        null,
    );
    _ = try runFileB64Dec(
        &t.ctx,
        &.{ "-i", encoded_path, "-o", restored_path },
        null,
    );
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        restored_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualSlices(u8, &payload, restored);
}

// spec `t221_strips_spaces`
test "t221_strips_spaces" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "spaces.b64");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "spaces.bin");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "  QUI= \t\r\n  QkQ=\t\n",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileB64Dec(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        destination_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings("ABBD", written);
}

test "t221_invalid_base64_fails" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "invalid.b64");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "invalid.bin");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "QUI",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileB64Dec(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(FileB64DecError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}

test "t221_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.b64");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileB64Dec(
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
