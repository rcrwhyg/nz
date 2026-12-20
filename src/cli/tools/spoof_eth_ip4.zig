//! 工具 34：发送 Ethernet + IPv4 报文（spoof-eth-ip4）。
//!
//! 对照 `spec/netwox/spoof/034.md` 与 `tools/000034.c`：DLT 必须为 ether；
//! 基础组包使用 `Ipv4Packet` 与 `EthernetFrame`，自动填 IHL/totlen/checksum。
//! 用户显式给任一高级字段时，先正常组包再解码改写并按字面重装，避免重算。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const sniff_common = @import("sniff_common.zig");
const spoof_common = @import("spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv4Protocol = nz_net.pkt.Ipv4Protocol;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });

/// 工具 34 失败。
pub const SpoofEthIp4Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    NotImplemented,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// IPv4/Ethernet 组帧失败。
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
    ipv4_protocol: u8,
    ipv4_source: ?Ipv4Address,
    ipv4_destination: Ipv4Address,
    ipv4_options: []u8,
    ipv4_data: []u8,
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.eth_type_override != null or
            self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 生产随机源：IPv4 ID 来自命令级 IO 的随机接口。
const SystemRandom = struct {
    io: std.Io,

    fn nextU16(self: *SystemRandom) u16 {
        var bytes: [2]u8 = undefined;
        self.io.random(&bytes);
        return std.mem.readInt(u16, &bytes, .big);
    }
};

/// 单测默认随机源，避免依赖真实熵。
const FixedRandom = struct {
    value: u16 = 0,

    fn nextU16(self: *FixedRandom) u16 {
        return self.value;
    }
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp4(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.ipv4_data);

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
                            return SpoofEthIp4Error.Channel;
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
                        return SpoofEthIp4Error.NotImplemented;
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
                        return SpoofEthIp4Error.Channel;
                    },
                };
            defer channel.close();
            var random = SystemRandom{ .io = ctx.io };
            try runWithChannel(ctx, options, &channel, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthIp4With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp4Error![]u8 {
    var random = FixedRandom{};
    return runSpoofEthIp4WithRandom(ctx, tool_arguments, channel, &random, failure);
}

fn runSpoofEthIp4WithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.ipv4_data);
            try runWithChannel(ctx, options, channel, random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp4Error!ParseOutcome {
    const schema = tool_schemas.tool34Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp4Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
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

            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const eth_type_override: ?u16 = if (values.isset('p'))
                @as(u16, @truncate(values.getU32('p').?))
            else
                null;
            const ipv4_ihl_override: ?u8 = if (values.isset('q'))
                @as(u8, @truncate(values.getU32('q').?))
            else
                null;
            const ipv4_total_length_override: ?u16 = if (values.isset('r'))
                @as(u16, @truncate(values.getU32('r').?))
            else
                null;
            const ipv4_checksum_override: ?u16 = if (values.isset('s'))
                @as(u16, @truncate(values.getU32('s').?))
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
                    return SpoofEthIp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            const data_text = values.getString('o') orelse "";
            const ipv4_data = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "ip4-data",
                                .value = data_text,
                            },
                        };
                    }
                    return SpoofEthIp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_data);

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
                .ipv4_protocol = @truncate(values.getU32('k') orelse 0),
                .ipv4_source = ipv4_source,
                .ipv4_destination = ipv4_destination,
                .ipv4_options = ipv4_options,
                .ipv4_data = ipv4_data,
                .ipv4_ihl_override = ipv4_ihl_override,
                .ipv4_total_length_override = ipv4_total_length_override,
                .ipv4_checksum_override = ipv4_checksum_override,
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
) SpoofEthIp4Error!EthernetAddress {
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
        return SpoofEthIp4Error.Parse;
    };
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofEthIp4Error!Ipv4Address {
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
        return SpoofEthIp4Error.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofEthIp4Error!void {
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
        return SpoofEthIp4Error.InvalidDlt;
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
            return SpoofEthIp4Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    failure: ?*Fail,
) SpoofEthIp4Error![]u8 {
    const initial_ip = Ipv4Packet{
        .type_of_service = options.ipv4_tos,
        .identification = identification,
        .dont_fragment = options.ipv4_dont_fragment,
        .more_fragments = options.ipv4_more_fragments,
        .fragment_offset = options.ipv4_fragment_offset,
        .time_to_live = options.ipv4_ttl,
        .protocol = Ipv4Protocol.fromU8(options.ipv4_protocol),
        .header_checksum = null,
        .source = source,
        .destination = options.ipv4_destination,
        .options = options.ipv4_options,
        .total_length = null,
        .internet_header_length = null,
        .reserved = options.ipv4_reserved,
    };
    const initial_ip_bytes = initial_ip.encodeWithPayload(ctx.allocator, options.ipv4_data) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Error.Encode;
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
        return SpoofEthIp4Error.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_frame = EthernetFrame.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Error.Encode;
    };
    const decoded_ip = Ipv4Packet.decode(decoded_frame.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Error.Encode;
    };

    var final_ip = decoded_ip.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_ip_bytes = final_ip.encodeWithPayload(ctx.allocator, options.ipv4_data) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Error.Encode;
    };
    defer ctx.allocator.free(final_ip_bytes);

    var final_frame = decoded_frame.frame;
    if (options.eth_type_override) |value| {
        final_frame.ether_type = EthernetType.fromU16(value);
    }
    const final_packet = final_frame.encodeWithPayload(ctx.allocator, final_ip_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp4Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp4Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp4Error.Output;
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
    const ip = decoded_ip.packet;
    try spoof_common.writeIpv4Array(allocator, output, .{
        .internet_header_length = ip.internet_header_length orelse 5,
        .type_of_service = ip.type_of_service,
        .total_length = ip.total_length orelse 0,
        .identification = ip.identification,
        .reserved = ip.reserved,
        .dont_fragment = ip.dont_fragment,
        .more_fragments = ip.more_fragments,
        .fragment_offset = ip.fragment_offset,
        .time_to_live = ip.time_to_live,
        .protocol = ip.resolvedProtocol().asU8(),
        .checksum = ip.header_checksum orelse 0,
        .source = ip.source,
        .destination = ip.destination,
        .options = ip.options,
    });
    try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(34).?;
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
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (default: 0)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
    try buf.writeAll("\n  -o|--ip4-data        payload in mixed syntax");
    try buf.writeAll("\n  -p|--eth-type        Ethernet type (advanced, example: 2048)");
    try buf.writeAll("\n  -q|--ip4-ihl         IPv4 IHL (advanced, example: 5)");
    try buf.writeAll("\n  -r|--ip4-totlen      IPv4 total length (advanced)");
    try buf.writeAll("\n  -s|--ip4-checksum    IPv4 checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

// spec `t034_help_parses`
test "t034_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp4With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip4") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4-data") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t034_auto_ipv4_checksum`
test "t034_auto_ipv4_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4With(
        &t.ctx,
        &.{
            "--ip4-id",   "48879",
            "--ip4-ttl",  "64",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--ip4-data", "'hello'",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u16, 2048), ethernet.frame.ether_type.?.asU16());
    const ip = try Ipv4Packet.decode(ethernet.payload);
    const header_length = @as(usize, ip.packet.internet_header_length.?) * 4;
    try std.testing.expectEqual(
        @as(u16, 0),
        nz_net.dat.checksumBytes(ethernet.payload[0..header_length]),
    );
    try std.testing.expectEqualStrings("hello", ip.payload);
}

// spec `t034_literal_checksum`
test "t034_literal_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4With(
        &t.ctx,
        &.{
            "--ip4-src",      "192.0.2.10",
            "--ip4-dst",      "192.0.2.20",
            "--ip4-checksum", "4660",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expectEqual(@as(?u16, 4660), ip.packet.header_checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Raw packet display (correct):") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Nice packet display (don't trust it):") != null,
    );
}

// spec `t034_non_ether_fails`
test "t034_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp4With(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp4Error.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t034_fields_options_and_payload" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp4With(
        &t.ctx,
        &.{
            "--eth-dst",      "0:8:9:a:b:c",
            "--ip4-tos",      "16",
            "--ip4-id",       "48879",
            "--ip4-reserved", "--ip4-dontfrag",
            "--ip4-morefrag", "--ip4-offsetfrag",
            "8",              "--ip4-ttl",
            "64",             "--ip4-protocol",
            "253",            "--ip4-src",
            "192.0.2.10",     "--ip4-dst",
            "192.0.2.20",     "--ip4-opt",
            "01010100",       "--ip4-data",
            "'hello'",
        },
        &channel,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c },
        &ethernet.frame.destination.octets,
    );
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expectEqual(@as(u8, 16), ip.packet.type_of_service);
    try std.testing.expectEqual(@as(u16, 48879), ip.packet.identification);
    try std.testing.expect(ip.packet.reserved);
    try std.testing.expect(ip.packet.dont_fragment);
    try std.testing.expect(ip.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 8), ip.packet.fragment_offset);
    try std.testing.expectEqual(@as(u8, 64), ip.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 253), ip.packet.resolvedProtocol().asU8());
    try std.testing.expectEqualSlices(u8, &.{ 1, 1, 1, 0 }, ip.packet.options);
    try std.testing.expectEqualStrings("hello", ip.payload);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "source: 192.0.2.10") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "options: 01 01 01 00") != null);
}

test "t034_random_id_and_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var random = FixedRandom{ .value = 0xabcd };
    _ = try runSpoofEthIp4WithRandom(
        &t.ctx,
        &.{ "--ip4-src", "192.0.2.10" },
        &channel,
        &random,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv4Packet.decode(ethernet.payload);
    try std.testing.expectEqual(@as(u16, 0xabcd), ip.packet.identification);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.resolvedProtocol().asU8());
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &ip.packet.destination.octets);
}

test "t034_advanced_fields_literal_without_recompute" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    _ = try runSpoofEthIp4With(
        &t.ctx,
        &.{ "--ip4-src", "192.0.2.10", "--ip4-dst", "192.0.2.20" },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];

    var advanced_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer advanced_channel.deinit();
    _ = try runSpoofEthIp4With(
        &t.ctx,
        &.{
            "--ip4-src",    "192.0.2.10",
            "--ip4-dst",    "192.0.2.20",
            "--eth-type",   "4660",
            "--ip4-ihl",    "6",
            "--ip4-totlen", "40",
        },
        &advanced_channel,
        null,
    );
    const advanced_packet = advanced_channel.sent.items[0];
    try std.testing.expectEqual(
        @as(u16, 4660),
        std.mem.readInt(u16, advanced_packet[12..14], .big),
    );
    try std.testing.expectEqual(@as(u8, 0x46), advanced_packet[14]);
    try std.testing.expectEqual(
        @as(u16, 40),
        std.mem.readInt(u16, advanced_packet[16..18], .big),
    );
    try std.testing.expectEqualSlices(u8, normal_packet[24..26], advanced_packet[24..26]);
    try std.testing.expect(nz_net.dat.checksumBytes(advanced_packet[14..34]) != 0);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t034_invalid_fields_and_options_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_option = runSpoofEthIp4With(
        &t.ctx,
        &.{ "--ip4-opt", "zz" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4Error.Parse, bad_option);
    const option_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, option_message, "ip4-opt") != null);

    const misaligned = runSpoofEthIp4With(
        &t.ctx,
        &.{ "--ip4-src", "192.0.2.10", "--ip4-opt", "01" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4Error.Encode, misaligned);

    const bad_ihl = runSpoofEthIp4With(
        &t.ctx,
        &.{ "--ip4-src", "192.0.2.10", "--ip4-ihl", "16" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthIp4Error.Encode, bad_ihl);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
