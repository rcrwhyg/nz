//! 工具 144：通过 IP 级通道发送 IPv6 报文（spoof-ip6）。
//!
//! 对照 `spec/netwox/spoof/144.md` 与 `tools/000144.c`：无设备参数，
//! `--spoofip` 决定 IPv4/IPv6 raw/link 发送策略；基础组包自动填 IPv6
//! payload length，`--ip6-payloadlength` 显式出现后按字面重装并警告。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spoof_common = @import("../common/spoof_common.zig");
const ipv6_common = @import("spoof_ip6_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

/// 工具 144 失败。
pub const SpoofIp6Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv6 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    header: ipv6_common.HeaderOptions,
    ipv6_data: []u8,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.header.payload_length_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const parse_keys = ipv6_common.ParseKeys{
    .device = null,
    .eth_src = null,
    .eth_dst = null,
    .eth_type = null,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofIp6(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.ipv6_data);
            var channel = IpSpoof.open(ctx.io, ctx.allocator, options.spoofip) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .open,
                                    .subject = "spoof IP channel",
                                },
                            };
                        }
                        return SpoofIp6Error.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp6With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.ipv6_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp6Error!ParseOutcome {
    const schema = tool_schemas.tool144Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp6Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const spoofip_text = values.getString('a') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return SpoofIp6Error.Parse;
            };

            var header = try ipv6_common.parseHeaderOptions(
                ctx,
                values,
                parse_keys,
                failure,
            );
            errdefer header.deinit(ctx.allocator);

            const data_text = values.getString('k') orelse "";
            const ipv6_data = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "ip6-data", data_text);
                    return SpoofIp6Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv6_data);

            return .{ .options = .{
                .spoofip = spoofip,
                .header = header,
                .ipv6_data = ipv6_data,
            } };
        },
    }
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp6Error!void {
    const packet = try buildPacket(ctx, options, failure);
    defer ctx.allocator.free(packet);

    try displayPacket(ctx, options, packet, failure);
    channel.send(packet) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            if (failure) |f| {
                f.* = .{
                    .unsupported = .{
                        .subject = "spoof IP is",
                        .platform = true,
                    },
                };
            }
            return SpoofIp6Error.Unsupported;
        },
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .send,
                        .subject = "packet",
                    },
                };
            }
            return SpoofIp6Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SpoofIp6Error![]u8 {
    var mutable_header = options.header;
    const initial_packet = ipv6_common.encodeIpPacket(
        ctx.allocator,
        &mutable_header,
        options.ipv6_data,
        null,
        failure,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Encode => return SpoofIp6Error.Encode,
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded = Ipv6Packet.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Error.Encode;
    };
    var final_ip = decoded.packet;
    final_ip.payload_length = options.header.payload_length_override;
    const final_packet = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp6Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6Error.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded = Ipv6Packet.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
        return;
    };
    try spoof_common.writeIpv6PacketArray(allocator, output, decoded.packet);
    try spoof_common.writeRawDump(allocator, output, decoded.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(144).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -c|--ip6-trafficclass IPv6 traffic class (default: 0)");
    try buf.writeAll("\n  -l|--ip6-flowlabel   IPv6 flow label (default: 0)");
    try buf.writeAll("\n  -f|--ip6-protocol    IPv6 next header (default: 0)");
    try buf.writeAll("\n  -g|--ip6-ttl         IPv6 hop limit (default: 0)");
    try buf.writeAll("\n  -h|--ip6-src         IPv6 source (default: ::)");
    try buf.writeAll("\n  -i|--ip6-dst         IPv6 destination (default: ::)");
    try buf.writeAll("\n  -j|--ip6-exts        extension protocol + bytes in mixed syntax");
    try buf.writeAll("\n  -k|--ip6-data        payload in mixed syntax");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

// spec `t144_help_parses`
test "t144_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp6With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip6") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip6-data") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t144_sends_ipv6`
test "t144_sends_ipv6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6With(
        &t.ctx,
        &.{
            "--spoofip",      "raw",
            "--ip6-src",      "2001:db8::10",
            "--ip6-dst",      "2001:db8::20",
            "--ip6-ttl",      "64",
            "--ip6-protocol", "253",
            "--ip6-data",     "'hello'",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const packet = channel.sent.items[0];
    const decoded = try Ipv6Packet.decode(packet);
    try std.testing.expectEqual(@as(u8, 253), decoded.packet.next_header);
    try std.testing.expectEqual(@as(u8, 64), decoded.packet.hop_limit);
    try std.testing.expectEqualStrings("hello", decoded.payload);
    try std.testing.expectEqual(@as(?u16, 5), decoded.packet.payload_length);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "source: 2001:db8::10") != null);
}

// spec `t144_literal_payloadlength`
test "t144_literal_payloadlength" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6With(
        &t.ctx,
        &.{
            "--ip6-payloadlength", "100",
            "--ip6-data",          "'hello'",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(usize, 45), packet.len);
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[4..6], .big));
    try std.testing.expectEqualStrings("hello", packet[40..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t144_ipv6_extension_data" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6With(
        &t.ctx,
        &.{
            "--ip6-exts", "2b06000000",
            "--ip6-data", "'hi'",
        },
        &channel,
        null,
    );
    const decoded = try Ipv6Packet.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 43), decoded.packet.next_header);
    try std.testing.expectEqual(@as(?u16, 6), decoded.packet.payload_length);
    try std.testing.expectEqualSlices(u8, &.{ 6, 0, 0, 0, 'h', 'i' }, decoded.payload);
}

test "t144_default_spoofip_is_best" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            defer options.header.deinit(t.ctx.allocator);
            defer t.ctx.allocator.free(options.ipv6_data);
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
        },
    }
}

test "t144_invalid_spoofip_and_fields_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofIp6Error.Parse,
        runSpoofIp6With(&t.ctx, &.{ "--spoofip", "invalid" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6Error.Parse,
        runSpoofIp6With(&t.ctx, &.{ "--ip6-flowlabel", "1048576" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6Error.Encode,
        runSpoofIp6With(&t.ctx, &.{ "--ip6-exts", "2b060000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
