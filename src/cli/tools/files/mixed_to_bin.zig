//! 工具 29：将可读文本记录还原为二进制文件（mixed-to-bin）。
//!
//! 对照 `spec/netwox/files/029.md` 与 `tools/000029.c`：按 record 读法识别
//! bin/pcap/文本输入，文本使用 C 的 mixed 语义解码，顺序写出全部记录载荷。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const RecordReader = nz_net.sys.RecordReader;

/// 工具 29 失败。
pub const MixedToBinError = error{Parse} || error{OutOfMemory};

/// 工具 29 的领域结果。
pub const MixedToBinResult = struct {
    /// 输入文本路径（借用 argv）。
    source: []const u8,
    /// 目标二进制路径（借用 argv）。
    destination: []const u8,
    /// 写出的记录数。
    records: u64,
    /// 写出的载荷总字节数。
    bytes_written: u64,
};

/// 工具 29 的模型调用结果。
pub const MixedToBinOutcome = union(enum) {
    /// 转换成功。
    result: MixedToBinResult,
    /// 请求的是帮助文本。
    help: []u8,
};

/// 默认入口。
pub fn runMixedToBin(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) MixedToBinError![]u8 {
    return switch (try runMixedToBinStructured(ctx, tool_arguments, failure)) {
        .result => ctx.allocator.alloc(u8, 0),
        .help => |help| help,
    };
}

/// 解析参数，转换文件并返回记录数/字节数摘要。
pub fn runMixedToBinStructured(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) MixedToBinError!MixedToBinOutcome {
    const schema = tool_schemas.tool29Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return MixedToBinError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{
            .help = try formatHelp(ctx.allocator, help.include_advanced),
        },
        .parsed => |*values| {
            const source_path = values.getString('i').?;
            const destination_path = values.getString('o').?;
            var reader = RecordReader.open(
                ctx.io,
                ctx.allocator,
                source_path,
                .mixed,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    if (failure) |f| f.* = .{ .invalid_argument = "source record" };
                    return MixedToBinError.Parse;
                },
                else => {
                    setReadFailure(failure, source_path);
                    return MixedToBinError.Parse;
                },
            };
            defer reader.close();

            const destination_file = std.Io.Dir.cwd().createFile(
                ctx.io,
                destination_path,
                .{ .truncate = true },
            ) catch {
                setWriteFailure(failure, destination_path);
                return MixedToBinError.Parse;
            };
            defer destination_file.close(ctx.io);

            var records: u64 = 0;
            var bytes_written: u64 = 0;
            while (true) {
                const maybe_packet = reader.next() catch |read_error| switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidParameter => {
                        if (failure) |f| f.* = .{ .invalid_argument = "source record" };
                        return MixedToBinError.Parse;
                    },
                    else => {
                        setReadFailure(failure, source_path);
                        return MixedToBinError.Parse;
                    },
                };
                const packet = maybe_packet orelse break;
                destination_file.writeStreamingAll(ctx.io, packet) catch {
                    setWriteFailure(failure, destination_path);
                    return MixedToBinError.Parse;
                };
                records += 1;
                bytes_written += packet.len;
            }
            return .{
                .result = .{
                    .source = source_path,
                    .destination = destination_path,
                    .records = records,
                    .bytes_written = bytes_written,
                },
            };
        },
    }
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

fn setWriteFailure(failure: ?*Fail, destination_path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .write,
                .subject = "destination file",
                .path = destination_path,
            },
        };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(29).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  source text file (required)");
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
const bin_to_mixed = @import("bin_to_mixed.zig");

// spec `t029_help_parses`
test "t029_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runMixedToBin(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "mixed-to-bin") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t029_roundtrip_with_028`
test "t029_roundtrip_with_028" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.bin");
    defer allocator.free(source_path);
    const text_path = try tempPath(allocator, &temp, "encoded.txt");
    defer allocator.free(text_path);
    const restored_path = try tempPath(allocator, &temp, "restored.bin");
    defer allocator.free(restored_path);

    const payload = [_]u8{
        0x00, 0x01, 0x1f, 0x20, 0x21, 0x27, 0x7e, 0x7f,
        0x80, 0xff, 'A',  'B',  'C',  '\n', '\r', '\t',
        '0',  '1',  '2',  '3',  '4',  '5',  '6',  '7',
        '8',  '9',  'a',  'b',  'c',  'd',  'e',  'f',
        'g',  'h',  'i',  'j',  'k',  'l',  'm',  'n',
    };
    try std.testing.expectEqual(@as(usize, 40), payload.len);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = &payload,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try bin_to_mixed.runBinToMixed(
        &t.ctx,
        &.{ "-i", source_path, "-o", text_path },
        null,
    );
    _ = try runMixedToBin(
        &t.ctx,
        &.{ "-i", text_path, "-o", restored_path },
        null,
    );
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        restored_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualSlices(u8, &payload, restored);
}

test "t029_decodes_mixed_text_with_inline_comment" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "mixed.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "mixed.bin");
    defer allocator.free(destination_path);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "'AB' 00 # comment\n43 44\n",
    });
    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runMixedToBin(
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
    try std.testing.expectEqualSlices(u8, "AB\x00CD", written);
}

test "t029_empty_input_writes_empty_file" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty.txt");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(destination_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runMixedToBin(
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

test "t029_missing_source_and_invalid_mixed_fail" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const missing_path = try tempPath(allocator, &temp, "missing.txt");
    defer allocator.free(missing_path);
    const destination_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const missing_result = runMixedToBin(
        &t.ctx,
        &.{ "-i", missing_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(MixedToBinError.Parse, missing_result);
    const missing_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, missing_message, missing_path) != null);

    const invalid_path = try tempPath(allocator, &temp, "invalid.txt");
    defer allocator.free(invalid_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = invalid_path,
        .data = "41 4",
    });
    const invalid_result = runMixedToBin(
        &t.ctx,
        &.{ "-i", invalid_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(MixedToBinError.Parse, invalid_result);
    const invalid_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expectEqualStrings("invalid source record", invalid_message);
}
