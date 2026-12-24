//! 工具 41：通过 IP 级通道发送 IPv4 + ICMPv4 报文（spoof-ip4-icmp4）。
//!
//! 对照 `spec/netwox/spoof/041.md` 与 `tools/000041.c`：`--spoofip` 选择
//! raw/link 策略；先按 `--icmp-type` 调 `initDefault` 填体，高级字段显式
//! 出现后解码改写并按字面重装，不重算校验和。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spoof_common = @import("../common/spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp4Type = nz_net.pkt.Icmp4Type;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });

/// 工具 41 失败。
pub const SpoofIp4Icmp4Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv4/ICMPv4 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    ipv4_tos: u8,
    ipv4_id: ?u16,
    ipv4_reserved: bool,
    ipv4_dont_fragment: bool,
    ipv4_more_fragments: bool,
    ipv4_fragment_offset: u16,
    ipv4_ttl: u8,
    ipv4_source: ?Ipv4Address,
    ipv4_destination: Ipv4Address,
    ipv4_options: []u8,
    icmp_type: Icmp4Type,
    icmp_code_override: ?u8,
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,
    icmp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null or
            self.icmp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofIp4Icmp4(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4Icmp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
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
                        return SpoofIp4Icmp4Error.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp4Icmp4With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4Icmp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4Icmp4Error!ParseOutcome {
    const schema = tool_schemas.tool41Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp4Icmp4Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            // `--ip4-protocol` 仅由 schema 接受；分层 ICMPv4 组包强制协议为 1。
            const spoofip_text = values.getString('a') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "spoofip",
                            .value = spoofip_text,
                        },
                    };
                }
                return SpoofIp4Icmp4Error.Parse;
            };
            const ipv4_source: ?Ipv4Address = if (values.isset('l'))
                try parseIpv4Option(
                    values,
                    'l',
                    "ip4-src",
                    spoof_common.fallback_ipv4_source,
                    failure,
                )
            else
                null;
            const ipv4_destination = try parseIpv4Option(
                values,
                'm',
                "ip4-dst",
                default_ipv4_dst,
                failure,
            );

            const icmp_type_value = values.getU32('o') orelse 0;
            const icmp_type = Icmp4Type.fromNumber(icmp_type_value) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "icmp-type",
                            .value = "unsupported ICMPv4 type",
                        },
                    };
                }
                return SpoofIp4Icmp4Error.Parse;
            };
            const icmp_code_override: ?u8 = if (values.isset('p')) blk: {
                const raw = values.getU32('p').?;
                if (raw > std.math.maxInt(u8)) {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "icmp-code",
                                .value = "expected 0-255",
                            },
                        };
                    }
                    return SpoofIp4Icmp4Error.Parse;
                }
                break :blk @intCast(raw);
            } else null;

            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const ipv4_ihl_override: ?u8 = if (values.isset('r'))
                @as(u8, @truncate(values.getU32('r').?))
            else
                null;
            const ipv4_total_length_override: ?u16 = if (values.isset('s'))
                @as(u16, @truncate(values.getU32('s').?))
            else
                null;
            const ipv4_checksum_override: ?u16 = if (values.isset('t'))
                @as(u16, @truncate(values.getU32('t').?))
            else
                null;
            const icmp_checksum_override: ?u16 = if (values.isset('u'))
                @as(u16, @truncate(values.getU32('u').?))
            else
                null;

            const options_text = values.getString('n') orelse "";
            const ipv4_options = nz_net.dat.decodeInput(
                ctx.allocator,
                options_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "ip4-opt",
                                .value = options_text,
                            },
                        };
                    }
                    return SpoofIp4Icmp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            return .{ .options = .{
                .spoofip = spoofip,
                .ipv4_tos = @truncate(values.getU32('c') orelse 0),
                .ipv4_id = ipv4_id,
                .ipv4_reserved = values.getBool('f') orelse false,
                .ipv4_dont_fragment = values.getBool('g') orelse false,
                .ipv4_more_fragments = values.getBool('h') orelse false,
                .ipv4_fragment_offset = @truncate(values.getU32('i') orelse 0),
                .ipv4_ttl = @truncate(values.getU32('j') orelse 0),
                .ipv4_source = ipv4_source,
                .ipv4_destination = ipv4_destination,
                .ipv4_options = ipv4_options,
                .icmp_type = icmp_type,
                .icmp_code_override = icmp_code_override,
                .ipv4_ihl_override = ipv4_ihl_override,
                .ipv4_total_length_override = ipv4_total_length_override,
                .ipv4_checksum_override = ipv4_checksum_override,
                .icmp_checksum_override = icmp_checksum_override,
            } };
        },
    }
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofIp4Icmp4Error!Ipv4Address {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return Ipv4Address.parse(text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = text,
                },
            };
        }
        return SpoofIp4Icmp4Error.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4Icmp4Error!void {
    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    var random = spoof_common.SystemRandom{ .io = ctx.io };
    const identification = options.ipv4_id orelse random.nextU16();
    const packet = try buildPacket(
        ctx,
        options,
        source,
        identification,
        &random,
        failure,
    );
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
            return SpoofIp4Icmp4Error.Unsupported;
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
            return SpoofIp4Icmp4Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    random: anytype,
    failure: ?*Fail,
) SpoofIp4Icmp4Error![]u8 {
    var initial_icmp = Icmp4Packet.initDefault(options.icmp_type, random);
    if (options.icmp_code_override) |value| initial_icmp.code = value;
    const initial_icmp_bytes = initial_icmp.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    defer ctx.allocator.free(initial_icmp_bytes);

    const initial_ip = Ipv4Packet{
        .type_of_service = options.ipv4_tos,
        .identification = identification,
        .dont_fragment = options.ipv4_dont_fragment,
        .more_fragments = options.ipv4_more_fragments,
        .fragment_offset = options.ipv4_fragment_offset,
        .time_to_live = options.ipv4_ttl,
        // C 的分层组包通过 iphdr_set_proto 强制设为 ICMPv4。
        .protocol = .icmp,
        .header_checksum = null,
        .source = source,
        .destination = options.ipv4_destination,
        .options = options.ipv4_options,
        .total_length = null,
        .internet_header_length = null,
        .reserved = options.ipv4_reserved,
    };
    const initial_bytes = initial_ip.encodeWithPayload(
        ctx.allocator,
        initial_icmp_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_bytes;
    errdefer ctx.allocator.free(initial_bytes);

    const decoded_ip = Ipv4Packet.decode(initial_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    if (!decoded_ip.packet.resolvedProtocol().eql(.icmp)) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    }
    var final_icmp = Icmp4Packet.decode(decoded_ip.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    if (options.icmp_checksum_override) |value| final_icmp.checksum = value;
    const final_icmp_bytes = final_icmp.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    defer ctx.allocator.free(final_icmp_bytes);

    var final_ip = decoded_ip.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_bytes = final_ip.encodeWithPayload(ctx.allocator, final_icmp_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Icmp4Error.Encode;
    };
    ctx.allocator.free(initial_bytes);
    return final_bytes;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp4Icmp4Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4Icmp4Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4Icmp4Error.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded_ip = Ipv4Packet.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
        return;
    };
    try spoof_common.writeIpv4PacketArray(allocator, output, decoded_ip.packet);
    if (!decoded_ip.packet.resolvedProtocol().eql(.icmp)) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const icmp = Icmp4Packet.decode(decoded_ip.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    try spoof_common.writeIcmp4Array(allocator, output, icmp);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(41).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -c|--ip4-tos         IPv4 TOS (default: 0)");
    try buf.writeAll("\n  -e|--ip4-id          IPv4 id (random if unset)");
    try buf.writeAll("\n  -f|--ip4-reserved    IPv4 reserved flag");
    try buf.writeAll("\n  -g|--ip4-dontfrag    IPv4 don't-fragment flag");
    try buf.writeAll("\n  -h|--ip4-morefrag    IPv4 more-fragments flag");
    try buf.writeAll("\n  -i|--ip4-offsetfrag  IPv4 fragment offset (default: 0)");
    try buf.writeAll("\n  -j|--ip4-ttl         IPv4 TTL (default: 0)");
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (ICMPv4 layer sets 1)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
    try buf.writeAll("\n  -o|--icmp-type       ICMPv4 type (default: 0)");
    try buf.writeAll("\n  -p|--icmp-code       ICMPv4 code (default: type-specific)");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -r|--ip4-ihl         IPv4 IHL (advanced, example: 5)");
    try buf.writeAll("\n  -s|--ip4-totlen      IPv4 total length (advanced)");
    try buf.writeAll("\n  -t|--ip4-checksum    IPv4 checksum (advanced)");
    try buf.writeAll("\n  -u|--icmp-checksum   ICMPv4 checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t041_help_parses`
test "t041_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp4Icmp4With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip4-icmp4") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t041_echo`
test "t041_echo" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-id",    "1",
            "--ip4-src",   "192.0.2.10",
            "--ip4-dst",   "192.0.2.20",
            "--icmp-type", "8",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.icmp));
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_request, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "type:8") != null);

    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t041_spoofip_best_default`
test "t041_spoofip_best_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            defer t.ctx.allocator.free(options.ipv4_options);
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
        },
    }
}

test "t041_type_default_0" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-id",  "1",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
        },
        &channel,
        null,
    );
    const ip = try Ipv4Packet.decode(channel.sent.items[0]);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_reply, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    try std.testing.expectEqual(@as(u16, 0), icmp.message.echo.id);
    try std.testing.expectEqual(@as(u16, 0), icmp.message.echo.sequence_number);
}

test "t041_literal_icmp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-id",        "1",
            "--ip4-src",       "192.0.2.10",
            "--ip4-dst",       "192.0.2.20",
            "--icmp-type",     "8",
            "--icmp-code",     "7",
            "--icmp-checksum", "4660",
        },
        &channel,
        null,
    );
    const ip = try Ipv4Packet.decode(channel.sent.items[0]);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(@as(u8, 7), icmp.code);
    try std.testing.expectEqual(@as(?u16, 4660), icmp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t041_literal_ip4_overrides" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-id",        "1",
            "--ip4-src",       "192.0.2.10",
            "--ip4-dst",       "192.0.2.20",
            "--icmp-type",     "8",
            "--ip4-ihl",       "7",
            "--ip4-totlen",    "1500",
            "--ip4-checksum",  "4660",
            "--icmp-checksum", "22136",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u8, 7), packet[0] & 0x0f);
    try std.testing.expectEqual(@as(u16, 1500), std.mem.readInt(u16, packet[2..4], .big));
    try std.testing.expectEqual(@as(u16, 4660), std.mem.readInt(u16, packet[10..12], .big));
    try std.testing.expectEqual(@as(u16, 22136), std.mem.readInt(u16, packet[22..24], .big));
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t041_forced_protocol_and_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-id",       "1",
            "--ip4-protocol", "253",
            "--ip4-src",      "192.0.2.10",
        },
        &channel,
        null,
    );
    const ip = try Ipv4Packet.decode(channel.sent.items[0]);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.icmp));
    try std.testing.expectEqual(@as(u8, 0), ip.packet.time_to_live);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &ip.packet.destination.octets);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_reply, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
}

test "t041_invalid_spoofip_type_and_code_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_strategy = runSpoofIp4Icmp4With(
        &t.ctx,
        &.{ "--spoofip", "invalid" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4Icmp4Error.Parse, bad_strategy);
    const strategy_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, strategy_message, "spoofip") != null);

    const bad_type = runSpoofIp4Icmp4With(
        &t.ctx,
        &.{ "--icmp-type", "30" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4Icmp4Error.Parse, bad_type);
    const type_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, type_message, "icmp-type") != null);

    const bad_code = runSpoofIp4Icmp4With(
        &t.ctx,
        &.{ "--icmp-code", "256" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4Icmp4Error.Parse, bad_code);
    const code_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, code_message, "icmp-code") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
