//! 工具 17：重算 record 中报文的校验和（record-csum）。
//!
//! 对照 `spec/netwox/record/017.md` 与 `tools/000017.c`：按输入 DLT
//! 重算 IPv4/IPv6 及 UDP/TCP/ICMP 校验和；某包无法解析时原包原样写出，
//! 不丢包。无特权。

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

/// 工具 17 失败。
pub const RecordCsumError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读写失败。
    Record,
} || error{OutOfMemory};

/// 默认入口。
pub fn runRecordCsum(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordCsumError![]u8 {
    const schema = tool_schemas.tool17Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordCsumError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('f').?;
            const destination_path = values.getString('F').?;
            const dlt_text = values.getString('t') orelse "ether";
            const dlt_kind = dlt_compat.parse(dlt_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "input-dlt",
                            .value = dlt_text,
                        },
                    };
                }
                return RecordCsumError.Parse;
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
                return RecordCsumError.Parse;
            };
            const checksum_dlt: ?nz_net.pkt.checksum.Dlt = switch (dlt_kind) {
                .ether => .ether,
                .raw => .raw,
                .null, .loop, .ppp, .linux_sll, .opaque_link => null,
            };
            try checksumRecord(ctx, source_path, destination_path, encoding, checksum_dlt, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn checksumRecord(
    ctx: *RunCtx,
    source_path: []const u8,
    destination_path: []const u8,
    encoding: RecordEncode,
    dlt: ?nz_net.pkt.checksum.Dlt,
    failure: ?*Fail,
) RecordCsumError!void {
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
            return RecordCsumError.Record;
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
            return RecordCsumError.Record;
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
                return RecordCsumError.Record;
            },
        } orelse break;

        if (dlt) |checksum_dlt| {
            const maybe_fixed = nz_net.pkt.checksum.recompute(ctx.allocator, checksum_dlt, packet) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            };
            if (maybe_fixed) |fixed| {
                defer ctx.allocator.free(fixed);
                try writePacket(&writer, fixed, destination_path, failure);
            } else {
                // 解不出 DLT/IP 的包按 spec 原样拷贝，不丢包。
                try writePacket(&writer, packet, destination_path, failure);
            }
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
) RecordCsumError!void {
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
            return RecordCsumError.Record;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(17).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file      input record file (required)");
    try buf.writeAll("\n  -t|--input-dlt     dlt type of input record (default: ether)");
    try buf.writeAll("\n  -F|--dst-file      output record file (required)");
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
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-csum-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeSampleRecord(ctx: *RunCtx, path: []const u8, packet: []const u8) !void {
    var writer = try RecordWriter.open(ctx.io, ctx.allocator, path, .pcap, false);
    defer writer.close();
    try writer.write(packet);
}

// spec `t017_help_parses`
test "t017_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordCsum(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-csum") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "input-dlt") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode") != null);
}

// spec `t017_fixes_bad_udp_checksum`
test "t017_fixes_bad_udp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packet = try (nz_net.pkt.sampleEthernetIpv4Udp()).encode(t.ctx.allocator);
    const corrupted = try t.ctx.allocator.dupe(u8, packet);
    std.mem.writeInt(u16, corrupted[24..26], 0xDEAD, .big);
    std.mem.writeInt(u16, corrupted[40..42], 0xBEEF, .big);
    try writeSampleRecord(&t.ctx, source_path, corrupted);

    _ = try runRecordCsum(&t.ctx, &.{ "-f", source_path, "-F", destination_path }, null);
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    const fixed = (try reader.next()).?;
    try std.testing.expectEqualSlices(u8, packet, fixed);
}

// spec `t017_unparsable_copied`
test "t017_unparsable_copied" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packet = [_]u8{ 0x12, 0x34, 0x56, 0x78 };
    try writeSampleRecord(&t.ctx, source_path, &packet);

    _ = try runRecordCsum(
        &t.ctx,
        &.{ "-f", source_path, "-t", "raw", "-F", destination_path },
        null,
    );
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    try std.testing.expectEqualSlices(u8, &packet, (try reader.next()).?);
}

test "t017_invalid_dlt_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordCsumError.Parse,
        runRecordCsum(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-t", "bogus" }, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "bogus") != null);
}
