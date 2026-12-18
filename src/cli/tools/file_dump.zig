//! 工具 26：按编码显示文件内容（file-dump）。
//!
//! 对照 `spec/netwox/files/026.md` 与 `tools/000026.c`：顺序读取整个文件，
//! 复用 `nz_net.dat.encodeBytes`；默认 `dump` 左侧十六进制、右侧不可打印改点。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 26 失败。
pub const FileDumpError = error{Parse} || error{OutOfMemory};

const FileReadError = error{ OutOfMemory, System };

/// 默认入口。
pub fn runFileDump(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileDumpError![]u8 {
    const schema = tool_schemas.tool26Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileDumpError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const path = values.getString('f').?;
            const encoding_text = values.getString('e') orelse "dump";
            const encoding = nz_net.dat.EncodeFormat.parse(encoding_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "encode",
                            .value = encoding_text,
                        },
                    };
                }
                return FileDumpError.Parse;
            };
            const contents = readFileStreaming(ctx.allocator, ctx.io, path) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.System => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .read,
                                    .subject = "file",
                                    .path = path,
                                },
                            };
                        }
                        return FileDumpError.Parse;
                    },
                };
            defer ctx.allocator.free(contents);
            return nz_net.dat.encodeBytes(ctx.allocator, contents, encoding);
        },
    }
}

fn readFileStreaming(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) FileReadError![]u8 {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch
        return error.System;
    defer file.close(io);

    var contents: std.ArrayList(u8) = .empty;
    errdefer contents.deinit(allocator);
    var buffer: [4096]u8 = undefined;
    while (true) {
        const read_len = file.readStreaming(io, &.{&buffer}) catch |read_error|
            switch (read_error) {
                error.EndOfStream => break,
                else => return error.System,
            };
        if (read_len == 0) break;
        contents.appendSlice(allocator, buffer[0..read_len]) catch
            return error.OutOfMemory;
    }
    return contents.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(26).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file  source filename (required)");
    try buf.writeAll("\n  -e|--encode    encoding type (default dump)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn writeTempFile(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
    data: []const u8,
) ![]u8 {
    const path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
    errdefer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = data,
    });
    return path;
}

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

// spec `t026_help_parses`
test "t026_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileDump(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-dump") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--encode") != null);
}

// spec `t026_dump_shows_hex_and_dot`
test "t026_dump_shows_hex_and_dot" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "sample.bin",
        "AB\x00",
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileDump(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "41 42 00") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "AB.") != null);
}

// spec `t026_base64`
test "t026_base64" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "sample.b64",
        "AB",
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileDump(
        &t.ctx,
        &.{ "-f", path, "--encode", "base64" },
        null,
    );
    try std.testing.expectEqualStrings("QUI=", output);
}

// spec `t026_missing_file_fails`
test "t026_missing_file_fails" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.bin" },
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileDump(&t.ctx, &.{ "-f", path }, &failure);
    try std.testing.expectError(FileDumpError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, path) != null);
}

test "t026_base64_wrap_uses_54_byte_blocks" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const payload: [60]u8 = @splat('A');
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "wrap.b64",
        &payload,
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileDump(
        &t.ctx,
        &.{ "-f", path, "-e", "base64_wrap" },
        null,
    );
    try std.testing.expectEqual(@as(?usize, 72), std.mem.indexOfScalar(u8, output, '\n'));
    try std.testing.expectEqual(@as(usize, 81), output.len);
}

test "t026_invalid_encode_fails" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "invalid-encode.bin",
        "",
    );
    defer std.testing.allocator.free(path);
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileDump(
        &t.ctx,
        &.{ "-f", path, "-e", "not-an-encoding" },
        &failure,
    );
    try std.testing.expectError(FileDumpError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "not-an-encoding") != null);
}
