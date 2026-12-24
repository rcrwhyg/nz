//! 工具 19：按包号切片 record（record-slice）。
//!
//! 对照 `spec/netwox/record/019.md` 与 `tools/000019.c`：包号从 1 起且含端点；
//! `--start 0` 当作 1，`--end 0` 表示无上限。输入 record 由库内容嗅探，
//! 输出编码缺省 `bin`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const RecordEncode = nz_net.sys.RecordEncode;
const RecordReader = nz_net.sys.RecordReader;
const RecordWriter = nz_net.sys.RecordWriter;

/// 工具 19 失败。
pub const RecordSliceError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读写失败。
    Record,
} || error{OutOfMemory};

/// 默认入口。
pub fn runRecordSlice(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) RecordSliceError![]u8 {
    const schema = tool_schemas.tool19Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordSliceError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('f').?;
            const destination_path = values.getString('F').?;
            const encoding_text = values.getString('r') orelse "bin";
            const encoding = RecordEncode.parse(encoding_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "recordencode",
                            .value = encoding_text,
                        },
                    };
                }
                return RecordSliceError.Parse;
            };

            var start = values.getU32('s') orelse 0;
            var end = values.getU32('e') orelse 0;
            if (start == 0) start = 1;
            if (end == 0) end = std.math.maxInt(u32);
            if (start > end) {
                if (failure) |f| {
                    f.* = .{
                        .invalid_state = .{
                            .subject = "invalid packet range:",
                            .detail = "start > end",
                        },
                    };
                }
                return RecordSliceError.Parse;
            }

            try sliceRecord(ctx, source_path, destination_path, encoding, start, end, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn sliceRecord(
    ctx: *RunCtx,
    source_path: []const u8,
    destination_path: []const u8,
    encoding: RecordEncode,
    start: u32,
    end: u32,
    failure: ?*Fail,
) RecordSliceError!void {
    var reader = RecordReader.open(ctx.io, ctx.allocator, source_path, null) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "input record",
                        .path = source_path,
                    },
                };
            }
            return RecordSliceError.Record;
        },
    };
    defer reader.close();

    var writer = RecordWriter.open(ctx.io, ctx.allocator, destination_path, encoding, false) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "output record",
                        .path = destination_path,
                    },
                };
            }
            return RecordSliceError.Record;
        },
    };
    defer writer.close();

    var packet_number: u32 = 1;
    while (true) {
        const packet = reader.next() catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .read,
                            .subject = "input record",
                            .path = source_path,
                        },
                    };
                }
                return RecordSliceError.Record;
            },
        } orelse break;

        if (packet_number >= start and packet_number <= end) {
            writer.write(packet) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .write,
                                .subject = "output record",
                                .path = destination_path,
                            },
                        };
                    }
                    return RecordSliceError.Record;
                },
            };
        }
        packet_number = std.math.add(u32, packet_number, 1) catch {
            // `RecordReader` 的 64 MiB 上限保证不会到达 u32 包号上限；仍按溢出失败。
            if (failure) |f| f.* = .{ .overflow = "packet number" };
            return RecordSliceError.Record;
        };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(19).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file        input record file (required)");
    try buf.writeAll("\n  -F|--dst-file        output record file (required)");
    try buf.writeAll("\n  -r|--recordencode    encoding type for output record (default: bin)");
    try buf.writeAll("\n  -s|--start           start packet (default: 1)");
    try buf.writeAll("\n  -e|--end             end packet (default: no limit)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-slice-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeTestRecord(ctx: *RunCtx, path: []const u8, packets: []const []const u8) !void {
    var writer = try RecordWriter.open(ctx.io, ctx.allocator, path, .pcap, false);
    defer writer.close();
    for (packets) |packet| try writer.write(packet);
}

fn expectRecord(ctx: *RunCtx, path: []const u8, expected: []const []const u8) !void {
    try expectRecordDecoded(ctx, path, expected, null);
}

fn expectRecordDecoded(
    ctx: *RunCtx,
    path: []const u8,
    expected: []const []const u8,
    text_decode: ?nz_net.dat.DecodeFormat,
) !void {
    var reader = try RecordReader.open(ctx.io, ctx.allocator, path, text_decode);
    defer reader.close();
    for (expected) |packet| {
        try std.testing.expectEqualStrings(packet, (try reader.next()).?);
    }
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

const sample_packets = [_][]const u8{ "one", "two", "three", "four", "five", "six" };

// spec `t019_help_parses`
test "t019_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordSlice(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dst-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "start") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "end") != null);
}

// spec `t019_slice_2_to_5`
test "t019_slice_2_to_5" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);

    try writeTestRecord(&t.ctx, source_path, &sample_packets);
    _ = try runRecordSlice(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-s", "2", "-e", "5" }, null);
    try expectRecord(&t.ctx, destination_path, sample_packets[1..5]);
}

// spec `t019_start_zero_is_one`
test "t019_start_zero_is_one" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);

    try writeTestRecord(&t.ctx, source_path, &sample_packets);
    _ = try runRecordSlice(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-s", "0", "-e", "1" }, null);
    try expectRecord(&t.ctx, destination_path, sample_packets[0..1]);
}

// spec `t019_end_zero_to_eof`
test "t019_end_zero_to_eof" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);

    try writeTestRecord(&t.ctx, source_path, &sample_packets);
    _ = try runRecordSlice(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-s", "2" }, null);
    try expectRecord(&t.ctx, destination_path, sample_packets[1..]);
}

// spec `t019_start_gt_end_fails`
test "t019_start_gt_end_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordSliceError.Parse,
        runRecordSlice(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-s", "5", "-e", "2" }, &failure),
    );
    const range_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, range_message, "start > end") != null);
}

// 输出编码参数可映射到工具 12 的枚举并写出可读文本。
test "t019_recordencode_mixed_wrap" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);

    try writeTestRecord(&t.ctx, source_path, &sample_packets);
    _ = try runRecordSlice(
        &t.ctx,
        &.{ "-f", source_path, "-F", destination_path, "-r", "mixed_wrap" },
        null,
    );
    try expectRecordDecoded(&t.ctx, destination_path, &sample_packets, .mixed);
}

test "t019_invalid_recordencode_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordSliceError.Parse,
        runRecordSlice(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-r", "bogus" }, &failure),
    );
    const encoding_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, encoding_message, "bogus") != null);
}
