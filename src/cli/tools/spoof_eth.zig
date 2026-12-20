//! 工具 32：发送原始 Ethernet 帧（spoof-eth）。
//!
//! 对照 `spec/netwox/spoof/032.md` 与 `tools/000032.c`：要求 spoof 通道
//! DLT 为 ether；发送前输出 Ethernet array 头与载荷 dump；载荷使用 mixed
//! 语法解析。生产走 `LinkSpoof`，测试注入 `FakeSpoof`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const sniff_common = @import("sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.stack_eth.EthernetFrame;
const EthernetType = nz_net.pkt.stack_eth.EthernetType;

const default_eth_src = EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });
const default_eth_dst = EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });

/// 工具 32 失败。
pub const SpoofEthError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    NotImplemented,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    eth_src: EthernetAddress,
    eth_dst: EthernetAddress,
    eth_type: u16,
    eth_data: []u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.eth_data);
            const device_name: []const u8 = options.device orelse blk: {
                break :blk sniff_common.defaultDevice(ctx) catch |select_error|
                    switch (select_error) {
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
                            return SpoofEthError.Channel;
                        },
                    };
            };
            var channel = nz_net.net.spoof.LinkSpoof.open(ctx.io, device_name) catch |open_error|
                switch (open_error) {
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
                        return SpoofEthError.NotImplemented;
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
                        return SpoofEthError.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.eth_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthError!ParseOutcome {
    const schema = tool_schemas.tool32Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const device = if (values.isset('d')) values.getString('d').? else null;

            const eth_src = try parseAddressOption(
                values,
                'a',
                "eth-src",
                default_eth_src,
                failure,
            );
            const eth_dst = try parseAddressOption(
                values,
                'b',
                "eth-dst",
                default_eth_dst,
                failure,
            );
            const eth_type: u16 = @truncate(values.getU32('c') orelse 0);

            const mixed_text = values.getString('e') orelse "";
            const eth_data = nz_net.dat.decodeInput(
                ctx.allocator,
                mixed_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "eth-data",
                                .value = mixed_text,
                            },
                        };
                    }
                    return SpoofEthError.Parse;
                },
            };
            return .{ .options = .{
                .device = device,
                .eth_src = eth_src,
                .eth_dst = eth_dst,
                .eth_type = eth_type,
                .eth_data = eth_data,
            } };
        },
    }
}

fn parseAddressOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) SpoofEthError!EthernetAddress {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = text,
                },
            };
        }
        return SpoofEthError.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthError!void {
    if (channel.dlt() != .ether) {
        if (failure) |f| {
            f.* = .{
                .mismatch = .{
                    .left_label = "spoof dlt",
                    .left_value = channel.dlt().asText(),
                    .right_label = "required dlt",
                    .right_value = "ether",
                },
            };
        }
        return SpoofEthError.InvalidDlt;
    }

    const frame = EthernetFrame{
        .destination = options.eth_dst,
        .source = options.eth_src,
        .ether_type = EthernetType.fromU16(options.eth_type),
    };
    const packet = frame.encodeWithPayload(
        ctx.allocator,
        options.eth_data,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthError.Encode;
    };
    defer ctx.allocator.free(packet);

    try displayPacket(ctx, options, failure);
    channel.send(packet) catch |send_error| switch (send_error) {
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
            return SpoofEthError.Channel;
        },
    };
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SpoofEthError!void {
    const source_text = try options.eth_src.textAlloc(ctx.allocator);
    defer ctx.allocator.free(source_text);
    const destination_text = try options.eth_dst.textAlloc(ctx.allocator);
    defer ctx.allocator.free(destination_text);

    var detail = memfmt.Buf.init(ctx.allocator);
    defer detail.deinit();
    try detail.print(
        " {s}->{s} type:0x{x:0>4}",
        .{ source_text, destination_text, options.eth_type },
    );

    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    try display.writeAll("Ethernet");
    var title_width: usize = "Ethernet".len;
    while (title_width < 64) : (title_width += 1) try display.writeByte('_');
    try display.writeAll(".\n|");
    try display.writeAll(detail.slice());
    var detail_width: usize = detail.slice().len;
    while (detail_width < 63) : (detail_width += 1) try display.writeByte(' ');
    try display.writeAll("|\n|_______________________________________________________________|\n");

    if (options.eth_data.len != 0) {
        const dump = try nz_net.dat.encodeBytes(
            ctx.allocator,
            options.eth_data,
            .dump,
        );
        defer ctx.allocator.free(dump);
        try display.writeAll(dump);
        try display.writeByte('\n');
    }

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthError.Output;
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(32).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device    device for spoof (default: first Ethernet device)");
    try buf.writeAll("\n  -a|--eth-src   Ethernet src (default: 00:02:03:04:05:06)");
    try buf.writeAll("\n  -b|--eth-dst   Ethernet dst (default: 00:08:09:0a:0b:0c)");
    try buf.writeAll("\n  -c|--eth-type  Ethernet type (default: 0)");
    try buf.writeAll("\n  -e|--eth-data  Ethernet data in mixed syntax");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

// spec `t032_help_parses`
test "t032_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--eth-data") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t032_sends_eth_frame`
test "t032_sends_eth_frame" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthWith(
        &t.ctx,
        &.{ "--eth-dst", "0:8:9:a:b:c", "--eth-data", "'hello'" },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const frame = channel.sent.items[0];
    const decoded = try EthernetFrame.decode(frame);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c },
        &decoded.frame.destination.octets,
    );
    try std.testing.expectEqualStrings("hello", decoded.payload);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "Ethernet") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "68 65 6c 6c  6f") != null);
}

// spec `t032_eth_type_default_0`
test "t032_eth_type_default_0" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthWith(&t.ctx, &.{}, &channel, null);
    const frame = channel.sent.items[0];
    try std.testing.expectEqual(@as(u8, 0), frame[12]);
    try std.testing.expectEqual(@as(u8, 0), frame[13]);
}

// spec `t032_non_ether_fails`
test "t032_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthWith(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthError.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t032_invalid_mac_and_data_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_mac = runSpoofEthWith(
        &t.ctx,
        &.{ "--eth-dst", "not-a-mac" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthError.Parse, bad_mac);
    const mac_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, mac_message, "eth-dst") != null);

    const bad_data = runSpoofEthWith(
        &t.ctx,
        &.{ "--eth-data", "zz" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthError.Parse, bad_data);
    const data_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, data_message, "eth-data") != null);
}
