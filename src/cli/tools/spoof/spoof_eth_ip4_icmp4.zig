//! 工具 37：发送 Ethernet + IPv4 + ICMPv4 报文（spoof-eth-ip4-icmp4）。
//!
//! 对照 `spec/netwox/spoof/037.md` 与 `tools/000037.c`：DLT 必须为 ether；
//! 先按 `--icmp-type` 调 `initDefault` 填体，`--icmp-code` 仅在 isset 时覆盖；
//! 高级字段显式出现后先解码再按字面重装，不重算校验和。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");
const spoof_common = @import("../common/spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp4Type = nz_net.pkt.Icmp4Type;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });

/// 工具 37 失败。
pub const SpoofEthIp4Icmp4Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// Ethernet/IPv4/ICMPv4 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    eth_src: EthernetAddress,
    eth_dst: EthernetAddress,
    eth_type_override: ?u16,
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
        return self.eth_type_override != null or
            self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null or
            self.icmp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp4Icmp4(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);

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
                            return SpoofEthIp4Icmp4Error.Channel;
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
                        return SpoofEthIp4Icmp4Error.Unsupported;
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
                        return SpoofEthIp4Icmp4Error.Channel;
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
pub fn runSpoofEthIp4Icmp4With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error![]u8 {
    var random = spoof_common.FixedRandom{};
    return runSpoofEthIp4Icmp4WithRandom(ctx, tool_arguments, channel, &random, failure);
}

fn runSpoofEthIp4Icmp4WithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            try runWithChannel(ctx, options, channel, random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error!ParseOutcome {
    const schema = tool_schemas.tool37Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp4Icmp4Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            // `--ip4-protocol` 仅由 schema 接受；分层 ICMPv4 组包强制协议为 1。
            const device = if (values.isset('d')) values.getString('d').? else null;
            const eth_src = try parseEthernetOption(
                values,
                'a',
                "eth-src",
                spoof_common.default_eth_src,
                failure,
            );
            const eth_dst = try parseEthernetOption(
                values,
                'b',
                "eth-dst",
                spoof_common.default_eth_dst,
                failure,
            );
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
                return SpoofEthIp4Icmp4Error.Parse;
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
                    return SpoofEthIp4Icmp4Error.Parse;
                }
                break :blk @intCast(raw);
            } else null;

            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const eth_type_override: ?u16 = if (values.isset('q'))
                @as(u16, @truncate(values.getU32('q').?))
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
                    return SpoofEthIp4Icmp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            return .{ .options = .{
                .device = device,
                .eth_src = eth_src,
                .eth_dst = eth_dst,
                .eth_type_override = eth_type_override,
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

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error!EthernetAddress {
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
        return SpoofEthIp4Icmp4Error.Parse;
    };
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error!Ipv4Address {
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
        return SpoofEthIp4Icmp4Error.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error!void {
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
        return SpoofEthIp4Icmp4Error.InvalidDlt;
    }

    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    const identification = options.ipv4_id orelse random.nextU16();
    const packet = try buildPacket(
        ctx,
        options,
        source,
        identification,
        random,
        failure,
    );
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
            return SpoofEthIp4Icmp4Error.Channel;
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
) SpoofEthIp4Icmp4Error![]u8 {
    var initial_icmp = Icmp4Packet.initDefault(options.icmp_type, random);
    if (options.icmp_code_override) |value| initial_icmp.code = value;
    const initial_icmp_bytes = initial_icmp.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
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
    const initial_ip_bytes = initial_ip.encodeWithPayload(
        ctx.allocator,
        initial_icmp_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    defer ctx.allocator.free(initial_ip_bytes);

    const initial_frame = EthernetFrame{
        .destination = options.eth_dst,
        .source = options.eth_src,
        .ether_type = .ipv4,
    };
    const initial_packet = initial_frame.encodeWithPayload(
        ctx.allocator,
        initial_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_frame = EthernetFrame.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    const decoded_ip = Ipv4Packet.decode(decoded_frame.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    if (!decoded_ip.packet.resolvedProtocol().eql(.icmp)) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    }
    var final_icmp = Icmp4Packet.decode(decoded_ip.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    if (options.icmp_checksum_override) |value| final_icmp.checksum = value;
    const final_icmp_bytes = final_icmp.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    defer ctx.allocator.free(final_icmp_bytes);

    var final_ip = decoded_ip.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_ip_bytes = final_ip.encodeWithPayload(
        ctx.allocator,
        final_icmp_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    defer ctx.allocator.free(final_ip_bytes);

    var final_frame = decoded_frame.frame;
    if (options.eth_type_override) |value| {
        final_frame.ether_type = EthernetType.fromU16(value);
    }
    const final_packet = final_frame.encodeWithPayload(
        ctx.allocator,
        final_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Icmp4Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp4Icmp4Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4Icmp4Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4Icmp4Error.Output;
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
    const ether_type = frame.ether_type orelse .ipv4;
    try spoof_common.writeEthernetArray(
        allocator,
        output,
        frame.source,
        frame.destination,
        ether_type.asU16(),
    );
    if (!ether_type.eql(.ipv4)) {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
        return;
    }

    const decoded_ip = Ipv4Packet.decode(decoded_frame.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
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
    const meta = tool_schemas.textMetaForTool(37).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device          device for spoof");
    try buf.writeAll("\n  -a|--eth-src         Ethernet src");
    try buf.writeAll("\n  -b|--eth-dst         Ethernet dst");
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
    try buf.writeAll("\n  -q|--eth-type        Ethernet type (advanced, example: 2048)");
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

// spec `t037_help_parses`
test "t037_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp4Icmp4With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip4-icmp4") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t037_echo_type8`
test "t037_echo_type8" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4Icmp4With(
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
    const ethernet = try EthernetFrame.decode(packet);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.icmp));
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_request, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    try std.testing.expectEqual(@as(u16, 1), icmp.message.echo.id);
    try std.testing.expectEqual(@as(u16, 1), icmp.message.echo.sequence_number);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "type:8") != null);

    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .ether, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t037_type_default_0`
test "t037_type_default_0" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
        },
        &channel,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_reply, icmp.kind);
    try std.testing.expectEqual(@as(u8, 0), icmp.code);
    try std.testing.expectEqual(@as(u16, 0), icmp.message.echo.id);
    try std.testing.expectEqual(@as(u16, 0), icmp.message.echo.sequence_number);
    try std.testing.expectEqual(@as(usize, 8), ip.payload.len);
}

// spec `t037_literal_icmp_checksum`
test "t037_literal_icmp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4Icmp4With(
        &t.ctx,
        &.{
            "--ip4-src",       "192.0.2.10",
            "--ip4-dst",       "192.0.2.20",
            "--icmp-type",     "8",
            "--icmp-code",     "7",
            "--icmp-checksum", "4660",
        },
        &channel,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    const icmp = try Icmp4Packet.decode(ip.payload);
    try std.testing.expectEqual(@as(u8, 7), icmp.code);
    try std.testing.expectEqual(@as(?u16, 4660), icmp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t037_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp4Icmp4With(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp4Icmp4Error.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t037_supported_types_default_bodies" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const cases = [_]struct { number: u32, kind: Icmp4Type, code: u8, size: usize }{
        .{ .number = 0, .kind = .echo_reply, .code = 0, .size = 8 },
        .{ .number = 3, .kind = .destination_unreachable, .code = 1, .size = 8 },
        .{ .number = 4, .kind = .source_quench, .code = 0, .size = 8 },
        .{ .number = 5, .kind = .redirect, .code = 1, .size = 8 },
        .{ .number = 8, .kind = .echo_request, .code = 0, .size = 8 },
        .{ .number = 11, .kind = .time_exceeded, .code = 0, .size = 8 },
        .{ .number = 12, .kind = .parameter_problem, .code = 0, .size = 8 },
        .{ .number = 13, .kind = .timestamp_request, .code = 0, .size = 20 },
        .{ .number = 14, .kind = .timestamp_reply, .code = 0, .size = 20 },
        .{ .number = 15, .kind = .information_request, .code = 0, .size = 8 },
        .{ .number = 16, .kind = .information_reply, .code = 0, .size = 8 },
    };
    for (cases, 0..) |case, index| {
        var number_buffer: [8]u8 = undefined;
        const number_text = try std.fmt.bufPrint(&number_buffer, "{d}", .{case.number});
        _ = try runSpoofEthIp4Icmp4With(
            &t.ctx,
            &.{
                "--ip4-id",    "0",
                "--ip4-src",   "192.0.2.10",
                "--ip4-dst",   "192.0.2.20",
                "--icmp-type", number_text,
            },
            &channel,
            null,
        );
        const ethernet = try EthernetFrame.decode(channel.sent.items[index]);
        const ip = try Ipv4Packet.decode(ethernet.payload);
        try std.testing.expectEqual(@as(usize, case.size), ip.payload.len);
        try std.testing.expectEqual(@as(u16, 0), nz_net.dat.checksumBytes(ip.payload));
        const icmp = try Icmp4Packet.decode(ip.payload);
        try std.testing.expectEqual(case.kind, icmp.kind);
        try std.testing.expectEqual(case.code, icmp.code);
        const expected_id: u16 = switch (case.kind) {
            .echo_request, .timestamp_request, .information_request => 1,
            else => 0,
        };
        switch (icmp.message) {
            .echo => |message| try std.testing.expectEqual(expected_id, message.id),
            .timestamp => |message| try std.testing.expectEqual(expected_id, message.id),
            .information => |message| try std.testing.expectEqual(expected_id, message.id),
            else => {},
        }
    }
}

test "t037_invalid_type_and_code_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_type = runSpoofEthIp4Icmp4With(
        &t.ctx,
        &.{ "--icmp-type", "30" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4Icmp4Error.Parse, bad_type);
    const type_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, type_message, "icmp-type") != null);

    const bad_code = runSpoofEthIp4Icmp4With(
        &t.ctx,
        &.{ "--icmp-code", "256" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4Icmp4Error.Parse, bad_code);
    const code_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, code_message, "icmp-code") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
