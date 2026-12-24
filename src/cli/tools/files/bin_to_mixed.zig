//! 工具 28：将二进制文件转为可编辑的 dump 文本（bin-to-mixed）。
//!
//! 对照 `spec/netwox/files/028.md` 与 `tools/000028.c`：C 实际使用
//! `NETWIB_ENCODETYPE_DUMP`，每块 dump 后追加换行；本实现整文件编码后写盘。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 28 失败。
pub const BinToMixedError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runBinToMixed(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) BinToMixedError![]u8 {
    const schema = tool_schemas.tool28Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return BinToMixedError.Parse,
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
                    return BinToMixedError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const encoded = try nz_net.dat.encodeBytes(
                ctx.allocator,
                contents,
                .dump,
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
                return BinToMixedError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(28).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  source binary file (required)");
    try buf.writeAll("\n  -o|--dst-file  destination dump file (required)");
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

// spec `t028_help_parses`
test "t028_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runBinToMixed(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "bin-to-mixed") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t028_writes_dump`
test "t028_writes_dump" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "destination.dump");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "AB\x00",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runBinToMixed(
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
    try std.testing.expect(std.mem.indexOf(u8, written, "41 42 00") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "AB.") != null);
    try std.testing.expect(std.mem.endsWith(u8, written, "\n"));
}

test "t028_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty.dump");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runBinToMixed(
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

test "t028_missing_source_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "missing.dump");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runBinToMixed(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(BinToMixedError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
