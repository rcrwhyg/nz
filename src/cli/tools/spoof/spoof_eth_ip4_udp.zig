//! 工具 35：发送 Ethernet + IPv4 + UDP 报文（spoof-eth-ip4-udp）。
//!
//! 对照 `spec/netwox/spoof/035.md` 与 `tools/000035.c`：DLT 必须为 ether；
//! 基础组包走 `EthernetIpv4Udp.encode` 自动计算各层长度与校验和；
//! 任一高级字段显式出现后，解码改写并按字面重装，不重算校验和。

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
const EthernetIpv4Udp = nz_net.pkt.EthernetIpv4Udp;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });
const default_udp_src: u16 = 1234;
const default_udp_dst: u16 = 80;

/// 工具 35 失败。
pub const SpoofEthIp4UdpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// Ethernet/IPv4/UDP 组帧失败。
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
    udp_source_port: u16,
    udp_destination_port: u16,
    udp_data: []u8,
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,
    udp_length_override: ?u16,
    udp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.eth_type_override != null or
            self.ipv4_ihl_override != null or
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

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp4Udp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.udp_data);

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
                            return SpoofEthIp4UdpError.Channel;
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
                        return SpoofEthIp4UdpError.Unsupported;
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
                        return SpoofEthIp4UdpError.Channel;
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
pub fn runSpoofEthIp4UdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp4UdpError![]u8 {
    var random = spoof_common.FixedRandom{};
    return runSpoofEthIp4UdpWithRandom(ctx, tool_arguments, channel, &random, failure);
}

fn runSpoofEthIp4UdpWithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.udp_data);
            try runWithChannel(ctx, options, channel, random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4UdpError!ParseOutcome {
    const schema = tool_schemas.tool35Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp4UdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            // `--ip4-protocol` 仅由 schema 接受；分层 UDP 组包强制协议为 17。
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
            const eth_type_override: ?u16 = if (values.isset('r'))
                @as(u16, @truncate(values.getU32('r').?))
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
                    return SpoofEthIp4UdpError.Parse;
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
                    return SpoofEthIp4UdpError.Parse;
                },
            };
            errdefer ctx.allocator.free(udp_data);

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

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) SpoofEthIp4UdpError!EthernetAddress {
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
        return SpoofEthIp4UdpError.Parse;
    };
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofEthIp4UdpError!Ipv4Address {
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
        return SpoofEthIp4UdpError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) SpoofEthIp4UdpError!u16 {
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
        return SpoofEthIp4UdpError.Parse;
    }
    return @intCast(raw);
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4UdpError!void {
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
        return SpoofEthIp4UdpError.InvalidDlt;
    }

    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    const identification = options.ipv4_id orelse random.nextU16();
    const packet = try buildPacket(ctx, options, source, identification, failure);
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
            return SpoofEthIp4UdpError.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    failure: ?*Fail,
) SpoofEthIp4UdpError![]u8 {
    const initial_stack = EthernetIpv4Udp{
        .ethernet = .{
            .destination = options.eth_dst,
            .source = options.eth_src,
            .ether_type = .ipv4,
        },
        .ipv4 = .{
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
        },
        .udp = .{
            .source_port = options.udp_source_port,
            .destination_port = options.udp_destination_port,
            .length = null,
            .checksum = null,
            .payload = options.udp_data,
        },
    };
    const initial_packet = initial_stack.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4UdpError.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded = EthernetIpv4Udp.decode(ctx.allocator, initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4UdpError.Encode;
    };
    defer ctx.allocator.free(@constCast(decoded.stack.udp.payload));

    var final_stack = decoded.stack;
    final_stack.udp.payload = options.udp_data;
    if (options.eth_type_override) |value| {
        final_stack.ethernet.ether_type = EthernetType.fromU16(value);
    }
    if (options.ipv4_ihl_override) |value| {
        final_stack.ipv4.internet_header_length = value;
    }
    if (options.ipv4_total_length_override) |value| {
        final_stack.ipv4.total_length = value;
    }
    if (options.ipv4_checksum_override) |value| {
        final_stack.ipv4.header_checksum = value;
    }
    if (options.udp_length_override) |value| {
        final_stack.udp.length = value;
    }
    if (options.udp_checksum_override) |value| {
        final_stack.udp.checksum = value;
    }

    const final_packet = final_stack.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4UdpError.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp4UdpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4UdpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4UdpError.Output;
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
    const meta = tool_schemas.textMetaForTool(35).?;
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
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (UDP layer sets 17)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
    try buf.writeAll("\n  -o|--udp-src         UDP source port (default: 1234)");
    try buf.writeAll("\n  -p|--udp-dst         UDP destination port (default: 80)");
    try buf.writeAll("\n  -q|--udp-data        UDP payload in mixed syntax");
    try buf.writeAll("\n  -r|--eth-type        Ethernet type (advanced, example: 2048)");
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

// spec `t035_help_parses`
test "t035_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp4UdpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip4-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--udp-dst") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--udp-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t035_udp_dst_port`
test "t035_udp_dst_port" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-dst",  "53",
            "--udp-data", "'hello'",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const packet = channel.sent.items[0];
    const ethernet = try EthernetFrame.decode(packet);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.udp));
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1234), udp.source_port);
    try std.testing.expectEqual(@as(u16, 53), udp.destination_port);
    try std.testing.expectEqualStrings("hello", udp.payload);

    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .ether, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t035_literal_udp_checksum`
test "t035_literal_udp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-src",      "192.0.2.10",
            "--ip4-dst",      "192.0.2.20",
            "--udp-dst",      "53",
            "--udp-checksum", "4660",
        },
        &channel,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(?u16, 4660), udp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t035_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp4UdpWith(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp4UdpError.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t035_literal_udp_length_preserves_payload_and_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    _ = try runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-data", "'hello'",
        },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];
    const normal_ethernet = try EthernetFrame.decode(normal_packet);
    const normal_ip = try Ipv4Packet.decode(normal_ethernet.payload);
    const normal_udp_header = normal_ip.payload[0..8];

    var advanced_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer advanced_channel.deinit();
    _ = try runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--udp-len",  "4",
            "--udp-data", "'hello'",
        },
        &advanced_channel,
        null,
    );
    const advanced_packet = advanced_channel.sent.items[0];
    const advanced_ethernet = try EthernetFrame.decode(advanced_packet);
    const advanced_ip_bytes = advanced_ethernet.payload;
    const advanced_ip = try Ipv4Packet.decode(advanced_ip_bytes);
    try std.testing.expectEqual(normal_ip.packet.total_length, advanced_ip.packet.total_length);
    try std.testing.expectEqual(
        std.mem.readInt(u16, advanced_ip_bytes[10..12], .big),
        std.mem.readInt(u16, normal_ethernet.payload[10..12], .big),
    );
    try std.testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, advanced_ip.payload[4..6], .big));
    try std.testing.expectEqualSlices(u8, normal_udp_header[6..8], advanced_ip.payload[6..8]);
    try std.testing.expectEqualStrings("hello", advanced_ip.payload[8..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t035_defaults_and_forced_udp_protocol" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var random = spoof_common.FixedRandom{ .value = 0x1234 };
    _ = try runSpoofEthIp4UdpWithRandom(
        &t.ctx,
        &.{
            "--ip4-src",      "192.0.2.10",
            "--ip4-protocol", "253",
            "--udp-data",     "'x'",
        },
        &channel,
        &random,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expectEqual(@as(u16, 0x1234), ip.packet.identification);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.time_to_live);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &ip.packet.destination.octets);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.udp));
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 1234), udp.source_port);
    try std.testing.expectEqual(@as(u16, 80), udp.destination_port);
    try std.testing.expectEqualStrings("x", udp.payload);
}

test "t035_invalid_ports_and_data_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_port = runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{ "--udp-dst", "70000" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4UdpError.Parse, bad_port);
    const port_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, port_message, "udp-dst") != null);

    const bad_data = runSpoofEthIp4UdpWith(
        &t.ctx,
        &.{ "--udp-data", "zz" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4UdpError.Parse, bad_data);
    const data_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, data_message, "udp-data") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
