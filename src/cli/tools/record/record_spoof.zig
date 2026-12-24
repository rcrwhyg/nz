//! 工具 14：按 record 发送报文（record-spoof）。
//!
//! 对照 `spec/netwox/record/014.md` 与 `tools/000014.c`：DLT 非 raw 时
//! 走链路发送；raw IP 记录走 `IpSpoof`。测试通过假通道验证逐包发送、
//! DLT 校验和 --keypress。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const dlt_compat = @import("../common/dlt_compat.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const RecordReader = nz_net.sys.RecordReader;

/// 工具 14 失败。
pub const RecordSpoofError = error{
    /// 参数解析失败。
    Parse,
    /// 底层通道或平台不支持。
    Unsupported,
    /// spoof 通道打开或发送失败。
    Channel,
    /// record DLT 与通道 DLT 不一致。
    InvalidDlt,
    /// record 文件读写失败。
    Record,
    /// 屏幕输出失败。
    Output,
    /// 键盘输入失败。
    Input,
} || error{OutOfMemory};

const Options = struct {
    file_path: []const u8,
    dlt_text: []const u8,
    dlt_kind: dlt_compat.DltKind,
    screen: bool,
    keypress: bool,
    device: ?[]const u8,
    spoofip: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 Linux 链路通道 + 阻塞式 stdin 按键。
pub fn runRecordSpoof(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordSpoofError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            if (options.dlt_kind == .raw) {
                const strategy = nz_net.net.spoof.IpSpoofStrategy.parse(
                    options.spoofip,
                ) orelse {
                    if (failure) |f| {
                        f.* = .{ .invalid_value = .{
                            .field = "spoofip",
                            .value = options.spoofip,
                        } };
                    }
                    return RecordSpoofError.Parse;
                };
                var channel = nz_net.net.spoof.IpSpoof.open(
                    ctx.io,
                    ctx.allocator,
                    strategy,
                ) catch |open_error| switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .open,
                                    .subject = "IP spoof channel",
                                },
                            };
                        }
                        return RecordSpoofError.Channel;
                    },
                };
                defer channel.close();
                var keys = StdinKeyPress{};
                try runWithOptions(ctx, options, &channel, &keys, failure);
                return ctx.allocator.alloc(u8, 0);
            }
            if (options.dlt_kind != .ether) {
                if (failure) |f| {
                    f.* = .{
                        .mismatch = .{
                            .left_label = "record dlt",
                            .left_value = options.dlt_text,
                            .right_label = "spoof dlt",
                            .right_value = "ether",
                        },
                    };
                }
                return RecordSpoofError.InvalidDlt;
            }

            const device_name: []const u8 = if (options.device) |name| name else blk: {
                break :blk sniff_common.defaultDevice(ctx) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .select,
                                    .subject = "spoof device",
                                },
                            };
                        }
                        return RecordSpoofError.Channel;
                    },
                };
            };
            var channel = nz_net.net.spoof.LinkSpoof.open(ctx.io, device_name) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    if (failure) |f| {
                        f.* = .{
                            .unsupported = .{
                                .subject = "link spoof is",
                                .platform = true,
                            },
                        };
                    }
                    return RecordSpoofError.Channel;
                },
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .open,
                                .subject = "spoof channel",
                                .path = device_name,
                            },
                        };
                    }
                    return RecordSpoofError.Channel;
                },
            };
            defer channel.close();
            var keys = StdinKeyPress{};
            try runWithOptions(ctx, options, &channel, &keys, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道与按键源运行（测试/回放）。
pub fn runRecordSpoofWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    keys: anytype,
    failure: ?*Fail,
) RecordSpoofError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try runWithOptions(ctx, options, channel, keys, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordSpoofError!ParseOutcome {
    const schema = tool_schemas.tool14Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordSpoofError.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const dlt_text = values.getString('t') orelse "ether";
            const dlt_kind = dlt_compat.parse(dlt_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{ .field = "dlt", .value = dlt_text },
                    };
                }
                return RecordSpoofError.Parse;
            };
            const device_raw = values.getString('d') orelse "";
            return .{ .options = .{
                .file_path = values.getString('f').?,
                .dlt_text = dlt_text,
                .dlt_kind = dlt_kind,
                .screen = values.getBool('s') orelse false,
                .keypress = values.getBool('k') orelse false,
                .device = if (device_raw.len == 0) null else device_raw,
                .spoofip = values.getString('i') orelse "best",
            } };
        },
    }
}

fn runWithOptions(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    keys: anytype,
    failure: ?*Fail,
) RecordSpoofError!void {
    const requested_dlt: nz_net.net.sniff.Dlt = switch (options.dlt_kind) {
        .ether => .ether,
        .raw => .raw,
        .null, .loop, .ppp, .linux_sll, .opaque_link => .other,
    };
    if (channel.dlt() != requested_dlt) {
        if (failure) |f| {
            f.* = .{
                .mismatch = .{
                    .left_label = "record dlt",
                    .left_value = options.dlt_text,
                    .right_label = "spoof dlt",
                    .right_value = channel.dlt().asText(),
                },
            };
        }
        return RecordSpoofError.InvalidDlt;
    }

    var reader = RecordReader.open(ctx.io, ctx.allocator, options.file_path, .mixed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "input record",
                        .path = options.file_path,
                    },
                };
            }
            return RecordSpoofError.Record;
        },
    };
    defer reader.close();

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
                            .path = options.file_path,
                        },
                    };
                }
                return RecordSpoofError.Record;
            },
        } orelse break;

        if (options.screen) displayPacket(ctx, packet_number, options, packet) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WriteFailed => return RecordSpoofError.Output,
        };
        if (options.keypress) keys.wait() catch {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .read,
                        .subject = "keypress",
                    },
                };
            }
            return RecordSpoofError.Input;
        };
        channel.send(packet) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .send,
                            .subject = "packet",
                        },
                    };
                }
                return RecordSpoofError.Channel;
            },
        };
        packet_number = std.math.add(u32, packet_number, 1) catch {
            if (failure) |f| f.* = .{ .overflow = "packet number" };
            return RecordSpoofError.Record;
        };
    }
}

fn displayPacket(
    ctx: *RunCtx,
    packet_number: u32,
    options: Options,
    packet: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    const header_len: usize = switch (options.dlt_kind) {
        .raw => if (packet.len > 0 and packet[0] >> 4 == 6)
            @min(packet.len, nz_net.pkt.stack_ipv6.wire_len)
        else
            @min(packet.len, 20),
        else => @min(packet.len, 14),
    };
    const header_text = try nz_net.dat.encodeBytes(ctx.allocator, packet[0..header_len], .synth);
    defer ctx.allocator.free(header_text);
    try ctx.stdout.print("Packet {d}: len={d}\n  Header: {s}\n", .{
        packet_number,
        packet.len,
        header_text,
    });
}

/// 生产按键源：阻塞读取 stdin 一个字节。
pub const StdinKeyPress = struct {
    /// 等待用户按任意键。
    pub fn wait(self: *StdinKeyPress) RecordSpoofError!void {
        _ = self;
        const stdin = std.Io.File.stdin();
        var byte: [1]u8 = undefined;
        const count = std.posix.read(stdin.handle, &byte) catch return RecordSpoofError.Input;
        if (count != 1) return RecordSpoofError.Input;
    }
};

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(14).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--file         read from record file (required)");
    try buf.writeAll("\n  -t|--dlt          dlt type of data stored in record (default: ether)");
    try buf.writeAll("\n  -s|--screen       display packets before sending them");
    try buf.writeAll("\n  -k|--keypress     press a key for each packet");
    try buf.writeAll("\n  -d|--device       device for spoof if dlt!=raw (advanced)");
    try buf.writeAll("\n  -i|--spoofip      ip spoof type if dlt==raw (advanced, default: best)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-spoof-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeRecord(ctx: *RunCtx, path: []const u8, packets: []const []const u8) !void {
    var writer = try nz_net.sys.RecordWriter.open(ctx.io, ctx.allocator, path, .bin, false);
    defer writer.close();
    for (packets) |packet| try writer.write(packet);
}

const FakeKeys = struct {
    waits: usize = 0,

    fn wait(self: *FakeKeys) RecordSpoofError!void {
        self.waits += 1;
    }
};

// spec `t014_help_parses`
test "t014_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var keys = FakeKeys{};
    const output = try runRecordSpoofWith(&t.ctx, &.{"--help"}, &channel, &keys, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-spoof") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "keypress") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoofip") != null);
}

// spec `t014_sends_all_packets`
test "t014_sends_all_packets" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "sends");
    defer deleteQuietly(t.ctx.io, path);
    const packets = [_][]const u8{ "one", "two", "three" };
    try writeRecord(&t.ctx, path, &packets);
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var keys = FakeKeys{};

    _ = try runRecordSpoofWith(&t.ctx, &.{ "-f", path }, &channel, &keys, null);
    try std.testing.expectEqual(@as(usize, 3), channel.sent.items.len);
    for (packets, 0..) |expected, index| {
        try std.testing.expectEqualStrings(expected, channel.sent.items[index]);
    }
}

// spec `t014_dlt_mismatch_fails`
test "t014_dlt_mismatch_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var keys = FakeKeys{};
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordSpoofError.InvalidDlt,
        runRecordSpoofWith(&t.ctx, &.{ "-f", "unused" }, &channel, &keys, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "must match") != null);
}

// spec `t014_keypress_waits`
test "t014_keypress_waits" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "keys");
    defer deleteQuietly(t.ctx.io, path);
    const packets = [_][]const u8{ "one", "two" };
    try writeRecord(&t.ctx, path, &packets);
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var keys = FakeKeys{};

    _ = try runRecordSpoofWith(&t.ctx, &.{ "-f", path, "-k" }, &channel, &keys, null);
    try std.testing.expectEqual(@as(usize, 2), keys.waits);
    try std.testing.expectEqual(@as(usize, 2), channel.sent.items.len);
}

test "t014_raw_dlt_uses_raw_spoof_channel" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "raw");
    defer deleteQuietly(t.ctx.io, path);
    const packets = [_][]const u8{
        &[_]u8{ 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2 },
    };
    try writeRecord(&t.ctx, path, &packets);
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var keys = FakeKeys{};
    _ = try runRecordSpoofWith(
        &t.ctx,
        &.{ "-f", path, "-t", "raw" },
        &channel,
        &keys,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
}

// spec `t014_stdin_flag_in_tool0`
test "t014_stdin_flag_in_tool0" {
    const registry_entries = @import("../../registry_entries.zig");
    for (registry_entries.TOOL_ENTRIES) |entry| {
        if (entry.id == 14) {
            try std.testing.expect(entry.needs_stdin);
            return;
        }
    }
    return error.TestUnexpectedResult;
}
