//! 工具 16：转换 record 格式并可转换 DLT（record-convert）。
//!
//! 对照 `spec/netwox/record/016.md` 与 `tools/000016.c`：输入 record 按内容
//! 嗅探，输出编码由 `--recordencode` 选择；相同 DLT 原样拷贝，不同 DLT
//! 走 `nz_net.pkt.conv`。当前覆盖 `ether`、`raw`、`null`、`loop` 与
//! `linux-sll`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const dlt_compat = @import("../common/dlt_compat.zig");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const RecordEncode = nz_net.sys.RecordEncode;
const RecordReader = nz_net.sys.RecordReader;
const RecordWriter = nz_net.sys.RecordWriter;

/// 工具 16 失败。
pub const RecordConvertError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读写失败。
    Record,
    /// 单包 DLT 转换失败。
    Convert,
    /// 上游不支持的 DLT 组合。
    Unsupported,
} || error{OutOfMemory};

const Conversion = struct {
    input: nz_net.pkt.conv.Dlt,
    output: nz_net.pkt.conv.Dlt,
};

/// 默认入口。
pub fn runRecordConvert(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordConvertError![]u8 {
    const schema = tool_schemas.tool16Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordConvertError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('f').?;
            const destination_path = values.getString('F').?;
            const input_dlt_text = values.getString('t') orelse "ether";
            const output_dlt_text = values.getString('T') orelse "ether";
            const input_kind = dlt_compat.parse(input_dlt_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "input-dlt",
                            .value = input_dlt_text,
                        },
                    };
                }
                return RecordConvertError.Parse;
            };
            const output_kind = dlt_compat.parse(output_dlt_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "output-dlt",
                            .value = output_dlt_text,
                        },
                    };
                }
                return RecordConvertError.Parse;
            };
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
                return RecordConvertError.Parse;
            };

            var conversion: ?Conversion = null;
            if (!std.mem.eql(u8, input_dlt_text, output_dlt_text)) {
                const input_dlt = convertibleDlt(input_kind);
                const output_dlt = convertibleDlt(output_kind);
                if (input_dlt == null or output_dlt == null) {
                    if (failure) |f| {
                        f.* = .{
                            .conversion_not_implemented = .{
                                .from = input_dlt_text,
                                .to = output_dlt_text,
                            },
                        };
                    }
                    return RecordConvertError.Unsupported;
                }
                conversion = .{ .input = input_dlt.?, .output = output_dlt.? };
            }

            try convertRecord(ctx, source_path, destination_path, encoding, conversion, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn convertibleDlt(kind: dlt_compat.DltKind) ?nz_net.pkt.conv.Dlt {
    return switch (kind) {
        .ether => .ether,
        .raw => .raw,
        .null => .null,
        .loop => .loop,
        .ppp => .ppp,
        .linux_sll => .linux_sll,
        .opaque_link => null,
    };
}

fn convertRecord(
    ctx: *RunCtx,
    source_path: []const u8,
    destination_path: []const u8,
    encoding: RecordEncode,
    conversion: ?Conversion,
    failure: ?*Fail,
) RecordConvertError!void {
    var reader = RecordReader.open(ctx.io, ctx.allocator, source_path, .mixed) catch |e| switch (e) {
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
            return RecordConvertError.Record;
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
            return RecordConvertError.Record;
        },
    };
    defer writer.close();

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
                return RecordConvertError.Record;
            },
        } orelse break;

        if (conversion) |pair| {
            const converted = nz_net.pkt.conv.convert(ctx.allocator, pair.input, pair.output, packet) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .conversion_failed = .{
                                .from = @tagName(pair.input),
                                .to = @tagName(pair.output),
                            },
                        };
                    }
                    return RecordConvertError.Convert;
                },
            };
            defer ctx.allocator.free(converted);
            try writePacket(&writer, converted, destination_path, failure);
        } else {
            try writePacket(&writer, packet, destination_path, failure);
        }
    }
}

fn writePacket(
    writer: *RecordWriter,
    packet: []const u8,
    destination_path: []const u8,
    failure: ?*Fail,
) RecordConvertError!void {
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
            return RecordConvertError.Record;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(16).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file      input record file (required)");
    try buf.writeAll("\n  -t|--input-dlt     dlt type of input record (default: ether)");
    try buf.writeAll("\n  -F|--dst-file      output record file (required)");
    try buf.writeAll("\n  -T|--output-dlt    dlt type of output record (default: ether)");
    try buf.writeAll("\n  -r|--recordencode  encoding type for output record (default: bin)");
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
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-convert-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writePcapRecord(ctx: *RunCtx, path: []const u8, packets: []const []const u8) !void {
    var writer = try RecordWriter.open(ctx.io, ctx.allocator, path, .pcap, false);
    defer writer.close();
    for (packets) |packet| try writer.write(packet);
}

fn samplePacket(ctx: *RunCtx) ![]u8 {
    const packet = nz_net.pkt.sampleEthernetIpv4Udp();
    return packet.encode(ctx.allocator);
}

// spec `t016_help_parses`
test "t016_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordConvert(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-convert") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "input-dlt") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "output-dlt") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode") != null);
}

// spec `t016_pcap_to_bin_roundtrip_bytes`
test "t016_pcap_to_bin_roundtrip_bytes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "first packet", "second" };
    try writePcapRecord(&t.ctx, source_path, &packets);

    _ = try runRecordConvert(&t.ctx, &.{ "-f", source_path, "-F", destination_path }, null);
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    try std.testing.expectEqual(nz_net.sys.RecordFormat.bin, reader.format);
    for (packets) |expected| {
        try std.testing.expectEqualStrings(expected, (try reader.next()).?);
    }
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// spec `t016_ether_to_raw_strips_l2`
test "t016_ether_to_raw_strips_l2" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packet = try samplePacket(&t.ctx);
    try writePcapRecord(&t.ctx, source_path, &.{packet});

    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", source_path, "-t", "ether", "-F", destination_path, "-T", "raw" },
        null,
    );
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    const converted = (try reader.next()).?;
    try std.testing.expectEqualSlices(u8, packet[14..], converted);
}

// spec `t016_mixedh_wrap_accepted`
test "t016_mixedh_wrap_accepted" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packet = try samplePacket(&t.ctx);
    try writePcapRecord(&t.ctx, source_path, &.{packet});

    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", source_path, "-F", destination_path, "-r", "mixedh_wrap" },
        null,
    );
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, .mixed);
    defer reader.close();
    try std.testing.expectEqual(nz_net.sys.RecordFormat.text, reader.format);
    try std.testing.expectEqualSlices(u8, packet, (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "t016_raw_to_ether_fillblank" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packet = try samplePacket(&t.ctx);
    var writer = try RecordWriter.open(t.ctx.io, t.ctx.allocator, source_path, .bin, false);
    defer writer.close();
    try writer.write(packet[14..]);

    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", source_path, "-t", "raw", "-F", destination_path, "-T", "ether" },
        null,
    );
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    const converted = (try reader.next()).?;
    try std.testing.expectEqual(@as(usize, packet.len), converted.len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, converted[0..6]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, converted[6..12]);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, converted[12..14]);
    try std.testing.expectEqualSlices(u8, packet[14..], converted[14..]);
}

// spec `t016_new_dlt_conversion`
test "t016_new_dlt_conversion" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    defer deleteQuietly(t.ctx.io, source_path);
    const packet = try samplePacket(&t.ctx);
    defer t.ctx.allocator.free(packet);
    try writePcapRecord(&t.ctx, source_path, &.{packet});

    for ([_][]const u8{ "null", "loop" }) |dlt_name| {
        const destination_path = try tempPath(t.ctx.allocator, dlt_name);
        defer deleteQuietly(t.ctx.io, destination_path);
        _ = try runRecordConvert(
            &t.ctx,
            &.{ "-f", source_path, "-t", "ether", "-F", destination_path, "-T", dlt_name },
            null,
        );
        var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
        defer reader.close();
        const converted = (try reader.next()).?;
        try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0x08, 0 }, converted[0..4]);
        try std.testing.expectEqualSlices(u8, packet[14..], converted[4..]);
    }

    const sll_path = try tempPath(t.ctx.allocator, "linux-sll");
    defer deleteQuietly(t.ctx.io, sll_path);
    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", source_path, "-t", "ether", "-F", sll_path, "-T", "linux-sll" },
        null,
    );
    var sll_reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, sll_path, null);
    defer sll_reader.close();
    const sll_packet = (try sll_reader.next()).?;
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x01, 0x00, 0x01, 0x00, 0x06 }, sll_packet[0..6]);
    try std.testing.expectEqualSlices(u8, packet[6..12], sll_packet[6..12]);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, sll_packet[14..16]);
    try std.testing.expectEqualSlices(u8, packet[14..], sll_packet[16..]);

    const ppp_path = try tempPath(t.ctx.allocator, "ppp");
    defer deleteQuietly(t.ctx.io, ppp_path);
    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", source_path, "-t", "ether", "-F", ppp_path, "-T", "ppp" },
        null,
    );
    var ppp_reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, ppp_path, null);
    defer ppp_reader.close();
    const ppp_packet = (try ppp_reader.next()).?;
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0x21 }, ppp_packet[0..4]);
    try std.testing.expectEqualSlices(u8, packet[14..], ppp_packet[4..]);

    const ppp_ether_path = try tempPath(t.ctx.allocator, "ppp-ether");
    defer deleteQuietly(t.ctx.io, ppp_ether_path);
    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", ppp_path, "-t", "ppp", "-F", ppp_ether_path, "-T", "ether" },
        null,
    );
    var ppp_ether_reader = try RecordReader.open(
        t.ctx.io,
        t.ctx.allocator,
        ppp_ether_path,
        null,
    );
    defer ppp_ether_reader.close();
    const ppp_ether_packet = (try ppp_ether_reader.next()).?;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00 },
        ppp_ether_packet[0..14],
    );
    try std.testing.expectEqualSlices(
        u8,
        packet[14..],
        ppp_ether_packet[14..],
    );

    const ether_path = try tempPath(t.ctx.allocator, "ether");
    defer deleteQuietly(t.ctx.io, ether_path);
    _ = try runRecordConvert(
        &t.ctx,
        &.{ "-f", sll_path, "-t", "linux-sll", "-F", ether_path, "-T", "ether" },
        null,
    );
    var ether_reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, ether_path, null);
    defer ether_reader.close();
    try std.testing.expectEqualSlices(u8, packet, (try ether_reader.next()).?);
}

test "t016_invalid_dlt_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordConvertError.Parse,
        runRecordConvert(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-T", "bogus" }, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "bogus") != null);
}
