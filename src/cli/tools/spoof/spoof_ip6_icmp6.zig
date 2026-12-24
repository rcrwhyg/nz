//! 工具 147：通过 IP 级通道发送 IPv6 + ICMPv6 报文（spoof-ip6-icmp6）。
//!
//! 对照 `spec/netwox/spoof/147.md` 与 `tools/000147.c`：复用 IPv6 公共
//! 头参数与 ICMPv6 库；未给类型时默认 Echo Request（128），checksum 使用
//! IPv6 伪头。扩展链末层强制 ICMPv6，高级字段字面重装。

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
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const Icmp6Type = nz_net.pkt.Icmp6Type;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

/// 工具 147 失败。
pub const SpoofIp6Icmp6Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv6/ICMPv6 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    header: ipv6_common.HeaderOptions,
    icmp_kind: Icmp6Type,
    icmp_code_override: ?u8,
    icmp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.header.payload_length_override != null or
            self.icmp_checksum_override != null;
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
pub fn runSpoofIp6Icmp6(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp6Icmp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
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
                        return SpoofIp6Icmp6Error.Channel;
                    },
                };
            defer channel.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannel(ctx, options, &channel, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp6Icmp6With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp6Icmp6Error![]u8 {
    var random = spoof_common.FixedRandom{};
    return runSpoofIp6Icmp6WithRandom(ctx, tool_arguments, channel, &random, failure);
}

fn runSpoofIp6Icmp6WithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofIp6Icmp6Error![]u8 {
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
) SpoofIp6Icmp6Error!ParseOutcome {
    const schema = tool_schemas.tool147Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp6Icmp6Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const spoofip_text = values.getString('a') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return SpoofIp6Icmp6Error.Parse;
            };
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
                return SpoofIp6Icmp6Error.Parse;
            };
            const icmp_code_override: ?u8 = if (values.isset('p')) blk: {
                const raw = values.getU32('p').?;
                if (raw > std.math.maxInt(u8)) {
                    setInvalid(failure, "icmp-code", "expected 0-255");
                    return SpoofIp6Icmp6Error.Parse;
                }
                break :blk @intCast(raw);
            } else null;
            const icmp_checksum_override: ?u16 = if (values.isset('r'))
                @truncate(values.getU32('r').?)
            else
                null;

            return .{ .options = .{
                .spoofip = spoofip,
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
) SpoofIp6Icmp6Error!void {
    const packet = try buildPacket(ctx, options, random, failure);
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
            return SpoofIp6Icmp6Error.Unsupported;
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
            return SpoofIp6Icmp6Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    random: anytype,
    failure: ?*Fail,
) SpoofIp6Icmp6Error![]u8 {
    var initial_icmp = Icmp6Packet.initDefault(options.icmp_kind, random);
    if (options.icmp_code_override) |value| initial_icmp.code = value;
    const initial_icmp_bytes = initial_icmp.encodeWithIpv6Pseudo(
        ctx.allocator,
        options.header.source,
        options.header.destination,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    };
    defer ctx.allocator.free(initial_icmp_bytes);

    var mutable_header = options.header;
    const initial_packet = ipv6_common.encodeIpPacket(
        ctx.allocator,
        &mutable_header,
        initial_icmp_bytes,
        58,
        failure,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Encode => return SpoofIp6Icmp6Error.Encode,
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_ip = Ipv6Packet.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    };
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    };
    if (upper.next_protocol != 58) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    }
    var final_icmp = Icmp6Packet.decode(
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    };
    if (options.icmp_checksum_override) |value| final_icmp.checksum = value;
    const final_icmp_bytes = final_icmp.encodeWithIpv6Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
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
    const final_packet = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6Icmp6Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp6Icmp6Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6Icmp6Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6Icmp6Error.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded_ip = Ipv6Packet.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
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
    const meta = tool_schemas.textMetaForTool(147).?;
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
    try buf.writeAll("\n  -o|--icmp-type       ICMPv6 type (default: 128)");
    try buf.writeAll("\n  -p|--icmp-code       ICMPv6 code (default: type-specific)");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    try buf.writeAll("\n  -r|--icmp-checksum   ICMPv6 checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

// spec `t147_help_parses`
test "t147_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp6Icmp6With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip6-icmp6") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t147_echo6_default`
test "t147_echo6_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6Icmp6With(
        &t.ctx,
        &.{
            "--spoofip", "raw",
            "--ip6-src", "2001:db8::10",
            "--ip6-dst", "2001:db8::20",
        },
        &channel,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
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
        .raw,
        channel.sent.items[0],
    );
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, channel.sent.items[0], recomputed);
}

// spec `t147_spoofip_best_default`
test "t147_spoofip_best_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            defer options.header.deinit(t.ctx.allocator);
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
        },
    }
}

test "t147_supported_types_default_bodies" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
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
        _ = try runSpoofIp6Icmp6With(
            &t.ctx,
            &.{
                "--ip6-src",   "2001:db8::10",
                "--ip6-dst",   "2001:db8::20",
                "--icmp-type", number_text,
            },
            &channel,
            null,
        );
        const ip = try Ipv6Packet.decode(channel.sent.items[index]);
        try std.testing.expectEqual(case.size, ip.payload.len);
        const icmp = try Icmp6Packet.decode(ip.payload);
        try std.testing.expectEqual(case.kind, icmp.kind);
        try std.testing.expectEqual(case.code, icmp.code);
    }
}

test "t147_ipv6_extension_icmp6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6Icmp6With(
        &t.ctx,
        &.{
            "--ip6-exts",  "003b01000000000000",
            "--icmp-type", "128",
        },
        &channel,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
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

test "t147_literal_icmp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6Icmp6With(
        &t.ctx,
        &.{
            "--icmp-type",     "129",
            "--icmp-code",     "7",
            "--icmp-checksum", "4660",
        },
        &channel,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp6Type.echo_reply, icmp.kind);
    try std.testing.expectEqual(@as(u8, 7), icmp.code);
    try std.testing.expectEqual(@as(?u16, 4660), icmp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t147_advanced_literals" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6Icmp6With(
        &t.ctx,
        &.{
            "--ip6-payloadlength", "100",
            "--icmp-code",         "7",
            "--icmp-checksum",     "4660",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[4..6], .big));
    const icmp_offset = 40;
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

test "t147_invalid_fields_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofIp6Icmp6Error.Parse,
        runSpoofIp6Icmp6With(&t.ctx, &.{ "--icmp-type", "30" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6Icmp6Error.Parse,
        runSpoofIp6Icmp6With(&t.ctx, &.{ "--icmp-code", "256" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6Icmp6Error.Encode,
        runSpoofIp6Icmp6With(&t.ctx, &.{ "--ip6-exts", "003b01000000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
