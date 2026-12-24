//! 工具 18：重组 record 中 IPv4 分片并可选重排 TCP 序号（record-reasm）。
//!
//! 对照 `spec/netwox/record/018.md` 与 `tools/000018.c`。v1 只做 IPv4
//! 分片重组和同流 TCP 序号重排；缺失分片允许丢弃，完整 TCP 字节流重组
//! 不在本工具范围内。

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
const Reassembler = nz_net.pkt.reasm.Ipv4Reassembler;
const PacketSlot = nz_net.pkt.reasm.PacketSlot;

/// 工具 18 失败。
pub const RecordReasmError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读写失败。
    Record,
    /// 重组库失败。
    Reasm,
} || error{OutOfMemory};

const Options = struct {
    source_path: []const u8,
    destination_path: []const u8,
    encoding: RecordEncode,
    dlt: ?nz_net.pkt.reasm.Dlt,
    tcpreord: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口。
pub fn runRecordReasm(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordReasmError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try reasmRecord(ctx, options, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordReasmError!ParseOutcome {
    const schema = tool_schemas.tool18Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordReasmError.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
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
                return RecordReasmError.Parse;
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
                return RecordReasmError.Parse;
            };
            const dlt: ?nz_net.pkt.reasm.Dlt = switch (dlt_kind) {
                .ether => .ether,
                .raw => .raw,
                .ppp => .ppp,
                .null, .loop, .linux_sll, .opaque_link => null,
            };
            return .{ .options = .{
                .source_path = values.getString('f').?,
                .destination_path = values.getString('F').?,
                .encoding = encoding,
                .dlt = dlt,
                .tcpreord = values.getBool('o') orelse false,
            } };
        },
    }
}

fn reasmRecord(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) RecordReasmError!void {
    var reader = RecordReader.open(ctx.io, ctx.allocator, options.source_path, .mixed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "input record",
                        .path = options.source_path,
                    },
                };
            }
            return RecordReasmError.Record;
        },
    };
    defer reader.close();

    var writer = RecordWriter.open(ctx.io, ctx.allocator, options.destination_path, options.encoding, false) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "output record",
                        .path = options.destination_path,
                    },
                };
            }
            return RecordReasmError.Record;
        },
    };
    defer writer.close();

    var reassembler = Reassembler.init(ctx.allocator, options.dlt);
    defer reassembler.deinit();

    if (options.tcpreord and options.dlt != null) {
        var slots: std.ArrayList(PacketSlot) = .empty;
        defer {
            for (slots.items) |slot| ctx.allocator.free(@constCast(slot.data));
            slots.deinit(ctx.allocator);
        }

        while (true) {
            const packet = (try nextPacket(&reader, options.source_path, failure)) orelse break;
            const feed: nz_net.pkt.reasm.FeedResult = reassembler.push(packet) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => .passthrough,
            };
            switch (feed) {
                .passthrough => try appendCopy(ctx.allocator, &slots, packet),
                .packet => |owned| appendOwned(ctx.allocator, &slots, owned) catch |e| {
                    ctx.allocator.free(owned);
                    return e;
                },
                .pending, .rejected => {},
            }
        }
        nz_net.pkt.reasm.reorderTcpPackets(ctx.allocator, options.dlt.?, slots.items) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .reorder,
                            .subject = "TCP packets",
                        },
                    };
                }
                return RecordReasmError.Reasm;
            },
        };
        for (slots.items) |slot| {
            try writePacket(&writer, slot.data, options.destination_path, failure);
        }
        return;
    }

    while (true) {
        const packet = (try nextPacket(&reader, options.source_path, failure)) orelse break;
        const feed: nz_net.pkt.reasm.FeedResult = reassembler.push(packet) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .passthrough,
        };
        switch (feed) {
            .passthrough => try writePacket(&writer, packet, options.destination_path, failure),
            .packet => |owned| {
                defer ctx.allocator.free(owned);
                try writePacket(&writer, owned, options.destination_path, failure);
            },
            .pending, .rejected => {},
        }
    }
}

fn nextPacket(
    reader: *RecordReader,
    source_path: []const u8,
    failure: ?*Fail,
) RecordReasmError!?[]const u8 {
    return reader.next() catch |e| switch (e) {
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
            return RecordReasmError.Record;
        },
    };
}

fn appendCopy(
    allocator: std.mem.Allocator,
    slots: *std.ArrayList(PacketSlot),
    packet: []const u8,
) RecordReasmError!void {
    const copy = allocator.dupe(u8, packet) catch return error.OutOfMemory;
    appendOwned(allocator, slots, copy) catch |e| {
        allocator.free(copy);
        return e;
    };
}

fn appendOwned(
    allocator: std.mem.Allocator,
    slots: *std.ArrayList(PacketSlot),
    owned: []u8,
) RecordReasmError!void {
    slots.append(allocator, .{ .data = owned }) catch return error.OutOfMemory;
}

fn writePacket(
    writer: *RecordWriter,
    packet: []const u8,
    destination_path: []const u8,
    failure: ?*Fail,
) RecordReasmError!void {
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
            return RecordReasmError.Record;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(18).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file      input record file (required)");
    try buf.writeAll("\n  -t|--input-dlt     dlt type of input record (default: ether)");
    try buf.writeAll("\n  -F|--dst-file      output record file (required)");
    try buf.writeAll("\n  -r|--recordencode  encoding type for output record (default: bin)");
    try buf.writeAll("\n  -o|--tcpreord      reorder TCP packets (default: off)");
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
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-reasm-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeRecord(ctx: *RunCtx, path: []const u8, packets: []const []const u8) !void {
    var writer = try RecordWriter.open(ctx.io, ctx.allocator, path, .bin, false);
    defer writer.close();
    for (packets) |packet| try writer.write(packet);
}

fn ethernetIpv4(
    ctx: *RunCtx,
    ip_packet: *const nz_net.pkt.Ipv4Packet,
    payload: []const u8,
) ![]u8 {
    const ip_bytes = try ip_packet.encodeWithPayload(ctx.allocator, payload);
    defer ctx.allocator.free(ip_bytes);
    const frame = nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
        .source = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .ether_type = .ipv4,
    };
    return frame.encodeWithPayload(ctx.allocator, ip_bytes);
}

fn ipv4Fragment(ctx: *RunCtx, payload: []const u8, offset: u16, more: bool) ![]u8 {
    const ip_packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = more,
        .fragment_offset = offset,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return ethernetIpv4(ctx, &ip_packet, payload);
}

fn tcpFrame(ctx: *RunCtx, sequence: u32) ![]u8 {
    var tcp_bytes: [20]u8 = @splat(0);
    std.mem.writeInt(u16, tcp_bytes[0..2], 1234, .big);
    std.mem.writeInt(u16, tcp_bytes[2..4], 80, .big);
    std.mem.writeInt(u32, tcp_bytes[4..8], sequence, .big);
    tcp_bytes[12] = 5 << 4;
    tcp_bytes[13] = 0x18;
    std.mem.writeInt(u16, tcp_bytes[14..16], 4096, .big);
    const ip_packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4343,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return ethernetIpv4(ctx, &ip_packet, &tcp_bytes);
}

fn decodeTcpSequence(packet: []const u8) !u32 {
    const ethernet_frame = try nz_net.pkt.EthernetFrame.decode(packet);
    const ip = try nz_net.pkt.Ipv4Packet.decode(ethernet_frame.payload);
    const tcp = try nz_net.pkt.TcpHeader.decode(ip.payload);
    return tcp.sequence_number;
}

// spec `t018_help_parses`
test "t018_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordReasm(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-reasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "tcpreord") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode") != null);
}

// spec `t018_reassembles_two_frags`
test "t018_reassembles_two_frags" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const first = try ipv4Fragment(&t.ctx, "abcdefgh", 0, true);
    const second = try ipv4Fragment(&t.ctx, "ijkl", 1, false);
    try writeRecord(&t.ctx, source_path, &.{ first, second });

    _ = try runRecordReasm(&t.ctx, &.{ "-f", source_path, "-F", destination_path }, null);
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    const packet = (try reader.next()).?;
    const ethernet_frame = try nz_net.pkt.EthernetFrame.decode(packet);
    const ip = try nz_net.pkt.Ipv4Packet.decode(ethernet_frame.payload);
    try std.testing.expectEqualStrings("abcdefghijkl", ip.payload);
    try std.testing.expect(!ip.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 0), ip.packet.fragment_offset);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// spec `t018_missing_frag_may_drop`
test "t018_missing_frag_may_drop" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const first = try ipv4Fragment(&t.ctx, "abcdefgh", 0, true);
    try writeRecord(&t.ctx, source_path, &.{first});

    _ = try runRecordReasm(&t.ctx, &.{ "-f", source_path, "-F", destination_path }, null);
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// spec `t018_tcpreord_orders_seq`
test "t018_tcpreord_orders_seq" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const third = try tcpFrame(&t.ctx, 3);
    const first = try tcpFrame(&t.ctx, 1);
    const second = try tcpFrame(&t.ctx, 2);
    try writeRecord(&t.ctx, source_path, &.{ third, first, second });

    _ = try runRecordReasm(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-o" }, null);
    var reader = try RecordReader.open(t.ctx.io, t.ctx.allocator, destination_path, null);
    defer reader.close();
    const expected = [_]u32{ 1, 2, 3 };
    for (expected) |sequence| {
        const packet = (try reader.next()).?;
        try std.testing.expectEqual(sequence, try decodeTcpSequence(packet));
    }
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "t018_invalid_dlt_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordReasmError.Parse,
        runRecordReasm(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-t", "bogus" }, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "bogus") != null);
}
