//! 工具 39：通过 IP 级通道发送 IPv4 + UDP 报文（spoof-ip4-udp）。
//!
//! 对照 `spec/netwox/spoof/039.md` 与 `tools/000039.c`：`--spoofip` 选择
//! raw/link 策略；基础组包自动计算 IP/UDP 长度与校验和，高级字段显式出现
//! 后解码改写并按字面重装，不重算校验和。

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
const UdpDatagram = nz_net.pkt.UdpDatagram;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });
const default_udp_src: u16 = 1234;
const default_udp_dst: u16 = 80;

/// 工具 39 失败。
pub const SpoofIp4UdpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv4/UDP 组帧失败。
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
    udp_source_port: u16,
    udp_destination_port: u16,
    udp_data: []u8,
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,
    udp_length_override: ?u16,
    udp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null or
            self.udp_length_override != null or
            self.udp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofIp4Udp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.udp_data);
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
                        return SpoofIp4UdpError.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp4UdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.udp_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4UdpError!ParseOutcome {
    const schema = tool_schemas.tool39Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp4UdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            // `--ip4-protocol` 仅由 schema 接受；分层 UDP 组包强制协议为 17。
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
                return SpoofIp4UdpError.Parse;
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
            const udp_source_port = try parsePortOption(
                values,
                'o',
                "udp-src",
                default_udp_src,
                failure,
            );
            const udp_destination_port = try parsePortOption(
                values,
                'p',
                "udp-dst",
                default_udp_dst,
                failure,
            );

            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const ipv4_ihl_override: ?u8 = if (values.isset('s'))
                @as(u8, @truncate(values.getU32('s').?))
            else
                null;
            const ipv4_total_length_override: ?u16 = if (values.isset('t'))
                @as(u16, @truncate(values.getU32('t').?))
            else
                null;
            const ipv4_checksum_override: ?u16 = if (values.isset('u'))
                @as(u16, @truncate(values.getU32('u').?))
            else
                null;
            const udp_length_override: ?u16 = if (values.isset('v'))
                @as(u16, @truncate(values.getU32('v').?))
            else
                null;
            const udp_checksum_override: ?u16 = if (values.isset('w'))
                @as(u16, @truncate(values.getU32('w').?))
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
                    return SpoofIp4UdpError.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            const udp_text = values.getString('q') orelse "";
            const udp_data = nz_net.dat.decodeInput(
                ctx.allocator,
                udp_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "udp-data",
                                .value = udp_text,
                            },
                        };
                    }
                    return SpoofIp4UdpError.Parse;
                },
            };
            errdefer ctx.allocator.free(udp_data);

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
                .udp_source_port = udp_source_port,
                .udp_destination_port = udp_destination_port,
                .udp_data = udp_data,
                .ipv4_ihl_override = ipv4_ihl_override,
                .ipv4_total_length_override = ipv4_total_length_override,
                .ipv4_checksum_override = ipv4_checksum_override,
                .udp_length_override = udp_length_override,
                .udp_checksum_override = udp_checksum_override,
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
) SpoofIp4UdpError!Ipv4Address {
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
        return SpoofIp4UdpError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) SpoofIp4UdpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = "expected 0-65535",
                },
            };
        }
        return SpoofIp4UdpError.Parse;
    }
    return @intCast(raw);
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4UdpError!void {
    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    var random = spoof_common.SystemRandom{ .io = ctx.io };
    const identification = options.ipv4_id orelse random.nextU16();
    const packet = try buildPacket(ctx, options, source, identification, failure);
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
            return SpoofIp4UdpError.Unsupported;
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
            return SpoofIp4UdpError.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    failure: ?*Fail,
) SpoofIp4UdpError![]u8 {
    const initial_udp = UdpDatagram{
        .source_port = options.udp_source_port,
        .destination_port = options.udp_destination_port,
        .length = null,
        .checksum = null,
        .payload = options.udp_data,
    };
    const initial_udp_bytes = initial_udp.encodeWithIpv4Pseudo(
        ctx.allocator,
        source,
        options.ipv4_destination,
        .udp,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    defer ctx.allocator.free(initial_udp_bytes);

    const initial_ip = Ipv4Packet{
        .type_of_service = options.ipv4_tos,
        .identification = identification,
        .dont_fragment = options.ipv4_dont_fragment,
        .more_fragments = options.ipv4_more_fragments,
        .fragment_offset = options.ipv4_fragment_offset,
        .time_to_live = options.ipv4_ttl,
        // C 的分层组包通过 iphdr_set_proto 强制设为 UDP。
        .protocol = .udp,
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
        initial_udp_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_bytes;
    errdefer ctx.allocator.free(initial_bytes);

    const decoded_ip = Ipv4Packet.decode(initial_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    if (!decoded_ip.packet.resolvedProtocol().eql(.udp)) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    }
    const decoded_udp = UdpDatagram.decode(ctx.allocator, decoded_ip.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    defer ctx.allocator.free(@constCast(decoded_udp.payload));

    var final_udp = decoded_udp;
    final_udp.payload = options.udp_data;
    if (options.udp_length_override) |value| final_udp.length = value;
    if (options.udp_checksum_override) |value| final_udp.checksum = value;
    const final_udp_bytes = final_udp.encodeWithIpv4Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
        .udp,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    defer ctx.allocator.free(final_udp_bytes);

    var final_ip = decoded_ip.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_bytes = final_ip.encodeWithPayload(ctx.allocator, final_udp_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4UdpError.Encode;
    };
    ctx.allocator.free(initial_bytes);
    return final_bytes;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp4UdpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4UdpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4UdpError.Output;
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
    if (!decoded_ip.packet.resolvedProtocol().eql(.udp)) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const udp = UdpDatagram.decode(allocator, decoded_ip.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    defer allocator.free(@constCast(udp.payload));
    try spoof_common.writeUdpArray(allocator, output, .{
        .source_port = udp.source_port,
        .destination_port = udp.destination_port,
        .length = udp.length orelse 0,
        .checksum = udp.checksum orelse 0,
    });
    try spoof_common.writeRawDump(allocator, output, udp.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(39).?;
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
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (UDP layer sets 17)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
    try buf.writeAll("\n  -o|--udp-src         UDP source port (default: 1234)");
    try buf.writeAll("\n  -p|--udp-dst         UDP destination port (default: 80)");
    try buf.writeAll("\n  -q|--udp-data        UDP payload in mixed syntax");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -s|--ip4-ihl         IPv4 IHL (advanced, example: 5)");
    try buf.writeAll("\n  -t|--ip4-totlen      IPv4 total length (advanced)");
    try buf.writeAll("\n  -u|--ip4-checksum    IPv4 checksum (advanced)");
    try buf.writeAll("\n  -v|--udp-len         UDP length (advanced)");
    try buf.writeAll("\n  -w|--udp-checksum    UDP checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t039_help_parses`
test "t039_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp4UdpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip4-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--udp-data") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t039_udp_payload`
test "t039_udp_payload" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-id",   "1",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-dst",  "53",
            "--udp-data", "'hello'",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const ip = try Ipv4Packet.decode(channel.sent.items[0]);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.udp));
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1234), udp.source_port);
    try std.testing.expectEqual(@as(u16, 53), udp.destination_port);
    try std.testing.expectEqualStrings("hello", udp.payload);
}

// spec `t039_auto_udp_checksum`
test "t039_auto_udp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-id",   "1",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-data", "'abc'",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

test "t039_literal_udp_length_preserves_payload_and_checksums" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-id",   "1",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-data", "'hello'",
        },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];
    const normal_ip = try Ipv4Packet.decode(normal_packet);

    var advanced_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer advanced_channel.deinit();
    advanced_channel.dlt_type = .raw;
    _ = try runSpoofIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-id",   "1",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-len",  "4",
            "--udp-data", "'hello'",
        },
        &advanced_channel,
        null,
    );
    const advanced_packet = advanced_channel.sent.items[0];
    const advanced_ip = try Ipv4Packet.decode(advanced_packet);
    try std.testing.expectEqual(normal_ip.packet.total_length, advanced_ip.packet.total_length);
    try std.testing.expectEqualSlices(u8, normal_packet[10..12], advanced_packet[10..12]);
    try std.testing.expectEqual(
        @as(u16, 4),
        std.mem.readInt(u16, advanced_ip.payload[4..6], .big),
    );
    try std.testing.expectEqualSlices(u8, normal_ip.payload[6..8], advanced_ip.payload[6..8]);
    try std.testing.expectEqualStrings("hello", advanced_ip.payload[8..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t039_default_spoofip_and_forced_udp_protocol" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4UdpWith(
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
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.udp));
    try std.testing.expectEqual(@as(u8, 0), ip.packet.time_to_live);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &ip.packet.destination.octets);
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1234), udp.source_port);
    try std.testing.expectEqual(@as(u16, 80), udp.destination_port);
}

test "t039_invalid_spoofip_port_and_data_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_strategy = runSpoofIp4UdpWith(
        &t.ctx,
        &.{ "--spoofip", "invalid" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4UdpError.Parse, bad_strategy);
    const strategy_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, strategy_message, "spoofip") != null);

    const bad_port = runSpoofIp4UdpWith(
        &t.ctx,
        &.{ "--udp-dst", "70000" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4UdpError.Parse, bad_port);
    const port_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, port_message, "udp-dst") != null);

    const bad_data = runSpoofIp4UdpWith(
        &t.ctx,
        &.{ "--udp-data", "zz" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4UdpError.Parse, bad_data);
    const data_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, data_message, "udp-data") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
