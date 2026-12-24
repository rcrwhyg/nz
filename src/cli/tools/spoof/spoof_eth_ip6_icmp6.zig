//! 工具 143：发送 Ethernet + IPv6 + ICMPv6 报文（spoof-eth-ip6-icmp6）。
//!
//! 对照 `spec/netwox/spoof/143.md` 与 `tools/000143.c`：复用 IPv6 公共
//! 头参数；未给类型时默认 Echo Request（128），按 netwib 默认体构造；
//! checksum 使用 IPv6 伪头。扩展链末层强制写 ICMPv6，高级字段字面重装。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");
const spoof_common = @import("../common/spoof_common.zig");
const ipv6_common = @import("spoof_ip6_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const Icmp6Type = nz_net.pkt.Icmp6Type;

/// 工具 143 失败。
pub const SpoofEthIp6Icmp6Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// Ethernet/IPv6/ICMPv6 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    header: ipv6_common.HeaderOptions,
    icmp_kind: Icmp6Type,
    icmp_code_override: ?u8,
    icmp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.header.hasHeaderOverrides() or
            self.icmp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const parse_keys = ipv6_common.ParseKeys{
    .device = 'd',
    .eth_src = 'a',
    .eth_dst = 'b',
    .eth_type = 'q',
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp6Icmp6(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);

            const device_name: []const u8 = options.header.device orelse blk: {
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
                            return SpoofEthIp6Icmp6Error.Channel;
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
                        return SpoofEthIp6Icmp6Error.Unsupported;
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
                        return SpoofEthIp6Icmp6Error.Channel;
                    },
                };
            defer channel.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannel(ctx, options, &channel, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthIp6Icmp6With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error![]u8 {
    var random = spoof_common.FixedRandom{};
    return runSpoofEthIp6Icmp6WithRandom(
        ctx,
        tool_arguments,
        channel,
        &random,
        failure,
    );
}

fn runSpoofEthIp6Icmp6WithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            try runWithChannel(ctx, options, channel, random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error!ParseOutcome {
    const schema = tool_schemas.tool143Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp6Icmp6Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            var header = try ipv6_common.parseHeaderOptions(
                ctx,
                values,
                parse_keys,
                failure,
            );
            errdefer header.deinit(ctx.allocator);

            const type_text = if (values.isset('o'))
                values.getU32('o').?
            else
                128;
            const icmp_kind = Icmp6Type.fromNumber(type_text) orelse {
                setInvalid(failure, "icmp-type", "unsupported ICMPv6 type");
                return SpoofEthIp6Icmp6Error.Parse;
            };

            const icmp_code_override: ?u8 = if (values.isset('p')) blk: {
                const raw = values.getU32('p').?;
                if (raw > std.math.maxInt(u8)) {
                    setInvalid(failure, "icmp-code", "expected 0-255");
                    return SpoofEthIp6Icmp6Error.Parse;
                }
                break :blk @intCast(raw);
            } else null;
            const icmp_checksum_override: ?u16 = if (values.isset('r'))
                @truncate(values.getU32('r').?)
            else
                null;

            return .{ .options = .{
                .header = header,
                .icmp_kind = icmp_kind,
                .icmp_code_override = icmp_code_override,
                .icmp_checksum_override = icmp_checksum_override,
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
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error!void {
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
        return SpoofEthIp6Icmp6Error.InvalidDlt;
    }

    const packet = try buildPacket(ctx, options, random, failure);
    defer ctx.allocator.free(packet);

    try displayPacket(ctx, options, packet, failure);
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
            return SpoofEthIp6Icmp6Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error![]u8 {
    var initial_icmp = Icmp6Packet.initDefault(options.icmp_kind, random);
    if (options.icmp_code_override) |value| initial_icmp.code = value;
    const initial_icmp_bytes = initial_icmp.encodeWithIpv6Pseudo(
        ctx.allocator,
        options.header.source,
        options.header.destination,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    defer ctx.allocator.free(initial_icmp_bytes);

    var mutable_header = options.header;
    const initial_packet = ipv6_common.encodeLinkPacket(
        ctx.allocator,
        &mutable_header,
        initial_icmp_bytes,
        58,
        failure,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Encode => return SpoofEthIp6Icmp6Error.Encode,
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_frame = EthernetFrame.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    const decoded_ip = Ipv6Packet.decode(decoded_frame.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    if (upper.next_protocol != 58) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    }
    var final_icmp = Icmp6Packet.decode(
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    if (options.icmp_checksum_override) |value| final_icmp.checksum = value;
    const final_icmp_bytes = final_icmp.encodeWithIpv6Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    defer ctx.allocator.free(final_icmp_bytes);

    const final_payload = ctx.allocator.alloc(
        u8,
        upper.payload_offset + final_icmp_bytes.len,
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(final_payload);
    @memcpy(
        final_payload[0..upper.payload_offset],
        decoded_ip.payload[0..upper.payload_offset],
    );
    @memcpy(final_payload[upper.payload_offset..], final_icmp_bytes);

    var final_ip = decoded_ip.packet;
    final_ip.payload = final_payload;
    if (options.header.payload_length_override) |value| {
        final_ip.payload_length = value;
    }
    const final_ip_bytes = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    defer ctx.allocator.free(final_ip_bytes);

    var final_frame = decoded_frame.frame;
    if (options.header.eth_type_override) |value| {
        final_frame.ether_type = EthernetType.fromU16(value);
    }
    const final_packet = final_frame.encodeWithPayload(
        ctx.allocator,
        final_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Icmp6Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp6Icmp6Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6Icmp6Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6Icmp6Error.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded_frame = EthernetFrame.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
        return;
    };
    const frame = decoded_frame.frame;
    const ether_type = frame.resolvedEtherType();
    try spoof_common.writeEthernetArray(
        allocator,
        output,
        frame.source,
        frame.destination,
        ether_type.asU16(),
    );
    if (!ether_type.eql(.ipv6)) {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
        return;
    }

    const decoded_ip = Ipv6Packet.decode(decoded_frame.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
        return;
    };
    try spoof_common.writeIpv6PacketArray(allocator, output, decoded_ip.packet);
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    if (upper.next_protocol != 58) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const icmp = Icmp6Packet.decode(
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    try spoof_common.writeIcmp6Array(allocator, output, icmp);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(143).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device          device for spoof");
    try buf.writeAll("\n  -a|--eth-src         Ethernet src");
    try buf.writeAll("\n  -b|--eth-dst         Ethernet dst");
    try buf.writeAll("\n  -c|--ip6-trafficclass IPv6 traffic class (default: 0)");
    try buf.writeAll("\n  -l|--ip6-flowlabel   IPv6 flow label (default: 0)");
    try buf.writeAll("\n  -f|--ip6-protocol    IPv6 next header (default: 0)");
    try buf.writeAll("\n  -g|--ip6-ttl         IPv6 hop limit (default: 0)");
    try buf.writeAll("\n  -h|--ip6-src         IPv6 source (default: ::)");
    try buf.writeAll("\n  -i|--ip6-dst         IPv6 destination (default: ::)");
    try buf.writeAll("\n  -j|--ip6-exts        extension protocol + bytes in mixed syntax");
    try buf.writeAll("\n  -o|--icmp-type       ICMPv6 type (default: 128)");
    try buf.writeAll("\n  -p|--icmp-code       ICMPv6 code (default: type-specific)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    try buf.writeAll("\n  -q|--eth-type        Ethernet type (advanced, example: 2048)");
    try buf.writeAll("\n  -r|--icmp-checksum   ICMPv6 checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

// spec `t143_help_parses`
test "t143_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp6Icmp6With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip6-icmp6") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t143_echo_request_default`
test "t143_echo_request_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6Icmp6With(
        &t.ctx,
        &.{
            "--ip6-src", "2001:db8::10",
            "--ip6-dst", "2001:db8::20",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u16, 0x86DD), frame.frame.ether_type.?.asU16());
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 58), ip.packet.next_header);
    try std.testing.expectEqual(@as(u16, 8), ip.packet.payload_length.?);
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp6Type.echo_request, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    try std.testing.expectEqual(@as(u16, 1), icmp.message.echo.id);
    try std.testing.expectEqual(@as(u16, 1), icmp.message.echo.sequence_number);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "type:128") != null);

    const recomputed = try nz_net.pkt.checksum.recompute(
        t.ctx.allocator,
        .ether,
        channel.sent.items[0],
    );
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, channel.sent.items[0], recomputed);
}

// spec `t143_literal_icmp_checksum`
test "t143_literal_icmp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6Icmp6With(
        &t.ctx,
        &.{
            "--icmp-type",     "129",
            "--icmp-code",     "7",
            "--icmp-checksum", "4660",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv6Packet.decode(frame.payload);
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp6Type.echo_reply, icmp.kind);
    try std.testing.expectEqual(@as(u8, 7), icmp.code);
    try std.testing.expectEqual(@as(?u16, 4660), icmp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t143_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp6Icmp6With(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp6Icmp6Error.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t143_supported_types_default_bodies" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const cases = [_]struct { number: u32, kind: Icmp6Type, code: u8, size: usize }{
        .{ .number = 1, .kind = .destination_unreachable, .code = 3, .size = 8 },
        .{ .number = 2, .kind = .packet_too_big, .code = 0, .size = 8 },
        .{ .number = 3, .kind = .time_exceeded, .code = 0, .size = 8 },
        .{ .number = 4, .kind = .parameter_problem, .code = 0, .size = 8 },
        .{ .number = 128, .kind = .echo_request, .code = 0, .size = 8 },
        .{ .number = 129, .kind = .echo_reply, .code = 0, .size = 8 },
        .{ .number = 133, .kind = .router_solicitation, .code = 0, .size = 8 },
        .{ .number = 134, .kind = .router_advertisement, .code = 0, .size = 16 },
        .{ .number = 135, .kind = .neighbor_solicitation, .code = 0, .size = 24 },
        .{ .number = 136, .kind = .neighbor_advertisement, .code = 0, .size = 24 },
        .{ .number = 137, .kind = .redirect, .code = 0, .size = 40 },
    };
    for (cases, 0..) |case, index| {
        var number_buffer: [8]u8 = undefined;
        const number_text = try std.fmt.bufPrint(&number_buffer, "{d}", .{case.number});
        _ = try runSpoofEthIp6Icmp6With(
            &t.ctx,
            &.{
                "--ip6-src",   "2001:db8::10",
                "--ip6-dst",   "2001:db8::20",
                "--icmp-type", number_text,
            },
            &channel,
            null,
        );
        const frame = try EthernetFrame.decode(channel.sent.items[index]);
        const ip = try Ipv6Packet.decode(frame.payload);
        try std.testing.expectEqual(case.size, ip.payload.len);
        const icmp = try Icmp6Packet.decode(ip.payload);
        try std.testing.expectEqual(case.kind, icmp.kind);
        try std.testing.expectEqual(case.code, icmp.code);
        const recomputed = try nz_net.pkt.checksum.recompute(
            t.ctx.allocator,
            .ether,
            channel.sent.items[index],
        );
        defer t.ctx.allocator.free(recomputed);
        try std.testing.expectEqualSlices(u8, channel.sent.items[index], recomputed);
    }
}

test "t143_ipv6_extension_icmp6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6Icmp6With(
        &t.ctx,
        &.{
            "--ip6-exts",  "003b01000000000000",
            "--icmp-type", "128",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.next_header);
    const upper = try nz_net.pkt.locateIpv6UpperLayer(
        ip.packet.next_header,
        ip.payload,
    );
    try std.testing.expectEqual(@as(u8, 58), upper.next_protocol);
    try std.testing.expectEqual(@as(usize, 8), upper.payload_offset);
    try std.testing.expectEqual(@as(u8, 58), ip.payload[0]);
    const icmp_bytes = ip.payload[upper.payload_offset..];
    const icmp = try Icmp6Packet.decode(icmp_bytes);
    try std.testing.expectEqual(Icmp6Type.echo_request, icmp.kind);
    const expected_checksum = try nz_net.pkt.checksum.pseudoHeaderChecksumIpv6(
        t.ctx.allocator,
        ip.packet.source,
        ip.packet.destination,
        58,
        icmp_bytes,
        2,
    );
    try std.testing.expectEqual(expected_checksum, icmp.checksum.?);
}

test "t143_advanced_literals" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6Icmp6With(
        &t.ctx,
        &.{
            "--eth-type",          "4660",
            "--ip6-payloadlength", "100",
            "--icmp-code",         "7",
            "--icmp-checksum",     "4660",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u16, 4660), std.mem.readInt(u16, packet[12..14], .big));
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[18..20], .big));
    const icmp_offset = 14 + 40;
    try std.testing.expectEqual(@as(u8, 128), packet[icmp_offset]);
    try std.testing.expectEqual(@as(u8, 7), packet[icmp_offset + 1]);
    try std.testing.expectEqual(
        @as(u16, 4660),
        std.mem.readInt(u16, packet[icmp_offset + 2 ..][0..2], .big),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t143_invalid_type_and_code_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofEthIp6Icmp6Error.Parse,
        runSpoofEthIp6Icmp6With(&t.ctx, &.{ "--icmp-type", "30" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6Icmp6Error.Parse,
        runSpoofEthIp6Icmp6With(&t.ctx, &.{ "--icmp-code", "256" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6Icmp6Error.Encode,
        runSpoofEthIp6Icmp6With(&t.ctx, &.{ "--ip6-exts", "003b01000000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
