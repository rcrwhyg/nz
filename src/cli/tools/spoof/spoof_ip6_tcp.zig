//! 工具 146：通过 IP 级通道发送 IPv6 + TCP 报文（spoof-ip6-tcp）。
//!
//! 对照 `spec/netwox/spoof/146.md` 与 `tools/000146.c`：复用 IPv6 公共
//! 头参数；TCP 默认随机序列号可注入，自动计算 IPv6 伪头校验和，存在扩展
//! 链时把末层 next header 强制写为 TCP。任一高级字段显式出现后按字面重装。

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
const TcpHeader = nz_net.pkt.TcpHeader;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

const default_tcp_src: u16 = 1234;
const default_tcp_dst: u16 = 80;

/// 工具 146 失败。
pub const SpoofIp6TcpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv6/TCP 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    header: ipv6_common.HeaderOptions,
    tcp_source_port: u16,
    tcp_destination_port: u16,
    tcp_sequence_number: ?u32,
    tcp_acknowledgement_number: u32,
    tcp_reserved1: bool,
    tcp_reserved2: bool,
    tcp_reserved3: bool,
    tcp_reserved4: bool,
    tcp_cwr: bool,
    tcp_ece: bool,
    tcp_urg: bool,
    tcp_ack: bool,
    tcp_psh: bool,
    tcp_rst: bool,
    tcp_syn: bool,
    tcp_fin: bool,
    tcp_window: u16,
    tcp_urgent_pointer: u16,
    tcp_options: []u8,
    tcp_data: []u8,
    tcp_data_offset_override: ?u8,
    tcp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.header.payload_length_override != null or
            self.tcp_data_offset_override != null or
            self.tcp_checksum_override != null;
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
pub fn runSpoofIp6Tcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp6TcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.tcp_options);
            defer ctx.allocator.free(options.tcp_data);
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
                        return SpoofIp6TcpError.Channel;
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
pub fn runSpoofIp6TcpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp6TcpError![]u8 {
    var random = spoof_common.FixedRandom{};
    return runSpoofIp6TcpWithRandom(ctx, tool_arguments, channel, &random, failure);
}

fn runSpoofIp6TcpWithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofIp6TcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.tcp_options);
            defer ctx.allocator.free(options.tcp_data);
            try runWithChannel(ctx, options, channel, random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp6TcpError!ParseOutcome {
    const schema = tool_schemas.tool146Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp6TcpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const spoofip_text = values.getString('a') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return SpoofIp6TcpError.Parse;
            };
            var header = try ipv6_common.parseHeaderOptions(
                ctx,
                values,
                parse_keys,
                failure,
            );
            errdefer header.deinit(ctx.allocator);

            const tcp_source_port = try parsePortOption(
                values,
                'o',
                "tcp-src",
                default_tcp_src,
                failure,
            );
            const tcp_destination_port = try parsePortOption(
                values,
                'p',
                "tcp-dst",
                default_tcp_dst,
                failure,
            );
            const tcp_sequence_number: ?u32 = if (values.isset('q'))
                values.getU32('q').?
            else
                null;

            const tcp_options_text = values.getString('G') orelse "";
            const tcp_options = nz_net.dat.decodeInput(
                ctx.allocator,
                tcp_options_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "tcp-opt", tcp_options_text);
                    return SpoofIp6TcpError.Parse;
                },
            };
            errdefer ctx.allocator.free(tcp_options);

            const tcp_data_text = values.getString('H') orelse "";
            const tcp_data = nz_net.dat.decodeInput(
                ctx.allocator,
                tcp_data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "tcp-data", tcp_data_text);
                    return SpoofIp6TcpError.Parse;
                },
            };
            errdefer ctx.allocator.free(tcp_data);

            return .{ .options = .{
                .spoofip = spoofip,
                .header = header,
                .tcp_source_port = tcp_source_port,
                .tcp_destination_port = tcp_destination_port,
                .tcp_sequence_number = tcp_sequence_number,
                .tcp_acknowledgement_number = values.getU32('r') orelse 0,
                .tcp_reserved1 = values.getBool('s') orelse false,
                .tcp_reserved2 = values.getBool('t') orelse false,
                .tcp_reserved3 = values.getBool('u') orelse false,
                .tcp_reserved4 = values.getBool('v') orelse false,
                .tcp_cwr = values.getBool('w') orelse false,
                .tcp_ece = values.getBool('x') orelse false,
                .tcp_urg = values.getBool('y') orelse false,
                .tcp_ack = values.getBool('z') orelse false,
                .tcp_psh = values.getBool('A') orelse false,
                .tcp_rst = values.getBool('B') orelse false,
                .tcp_syn = values.getBool('C') orelse false,
                .tcp_fin = values.getBool('D') orelse false,
                .tcp_window = @truncate(values.getU32('E') orelse 0),
                .tcp_urgent_pointer = @truncate(values.getU32('F') orelse 0),
                .tcp_options = tcp_options,
                .tcp_data = tcp_data,
                .tcp_data_offset_override = if (values.isset('J'))
                    @truncate(values.getU32('J').?)
                else
                    null,
                .tcp_checksum_override = if (values.isset('K'))
                    @truncate(values.getU32('K').?)
                else
                    null,
            } };
        },
    }
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) SpoofIp6TcpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SpoofIp6TcpError.Parse;
    }
    return @intCast(raw);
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

fn nextTcpSequence(random: anytype) u32 {
    return 1 + (random.nextU32() % std.math.maxInt(u32));
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    random: anytype,
    failure: ?*Fail,
) SpoofIp6TcpError!void {
    const sequence_number = options.tcp_sequence_number orelse
        nextTcpSequence(random);
    const packet = try buildPacket(ctx, options, sequence_number, failure);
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
            return SpoofIp6TcpError.Unsupported;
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
            return SpoofIp6TcpError.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    sequence_number: u32,
    failure: ?*Fail,
) SpoofIp6TcpError![]u8 {
    const initial_tcp = TcpHeader{
        .source_port = options.tcp_source_port,
        .destination_port = options.tcp_destination_port,
        .sequence_number = sequence_number,
        .acknowledgement_number = options.tcp_acknowledgement_number,
        .data_offset = null,
        .reserved1 = options.tcp_reserved1,
        .reserved2 = options.tcp_reserved2,
        .reserved3 = options.tcp_reserved3,
        .reserved4 = options.tcp_reserved4,
        .cwr = options.tcp_cwr,
        .ece = options.tcp_ece,
        .fin = options.tcp_fin,
        .syn = options.tcp_syn,
        .rst = options.tcp_rst,
        .psh = options.tcp_psh,
        .ack = options.tcp_ack,
        .urg = options.tcp_urg,
        .window = options.tcp_window,
        .checksum = null,
        .urgent_pointer = options.tcp_urgent_pointer,
        .options = options.tcp_options,
    };
    const initial_tcp_bytes = initial_tcp.encodeWithIpv6Pseudo(
        ctx.allocator,
        options.header.source,
        options.header.destination,
        6,
        options.tcp_data,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };
    defer ctx.allocator.free(initial_tcp_bytes);

    var mutable_header = options.header;
    const initial_packet = ipv6_common.encodeIpPacket(
        ctx.allocator,
        &mutable_header,
        initial_tcp_bytes,
        6,
        failure,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Encode => return SpoofIp6TcpError.Encode,
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_ip = Ipv6Packet.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };
    if (upper.next_protocol != 6) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    }
    const decoded_tcp = TcpHeader.decode(
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };

    var final_tcp = decoded_tcp;
    if (options.tcp_data_offset_override) |value| final_tcp.data_offset = value;
    if (options.tcp_checksum_override) |value| final_tcp.checksum = value;
    const final_tcp_bytes = final_tcp.encodeWithIpv6Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
        6,
        options.tcp_data,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };
    defer ctx.allocator.free(final_tcp_bytes);

    const final_payload = ctx.allocator.alloc(
        u8,
        upper.payload_offset + final_tcp_bytes.len,
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(final_payload);
    @memcpy(
        final_payload[0..upper.payload_offset],
        decoded_ip.payload[0..upper.payload_offset],
    );
    @memcpy(final_payload[upper.payload_offset..], final_tcp_bytes);

    var final_ip = decoded_ip.packet;
    final_ip.payload = final_payload;
    if (options.header.payload_length_override) |value| {
        final_ip.payload_length = value;
    }
    const final_packet = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp6TcpError.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp6TcpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6TcpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp6TcpError.Output;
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
    if (upper.next_protocol != 6) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const tcp_bytes = decoded_ip.payload[upper.payload_offset..];
    const tcp = TcpHeader.decode(tcp_bytes) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    const tcp_header_len = @as(usize, tcp.data_offset orelse 5) * 4;
    try spoof_common.writeTcpArray(allocator, output, tcp);
    try spoof_common.writeRawDump(allocator, output, tcp_bytes[tcp_header_len..]);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(146).?;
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
    try buf.writeAll("\n  -o|--tcp-src         TCP source port (default: 1234)");
    try buf.writeAll("\n  -p|--tcp-dst         TCP destination port (default: 80)");
    try buf.writeAll("\n  -q|--tcp-seqnum      TCP sequence number (random if unset)");
    try buf.writeAll("\n  -r|--tcp-acknum      TCP acknowledgement number (default: 0)");
    try buf.writeAll("\n  -s|--tcp-reserved1   TCP reserved1 flag");
    try buf.writeAll("\n  -t|--tcp-reserved2   TCP reserved2 flag");
    try buf.writeAll("\n  -u|--tcp-reserved3   TCP reserved3 flag");
    try buf.writeAll("\n  -v|--tcp-reserved4   TCP reserved4 flag");
    try buf.writeAll("\n  -w|--tcp-cwr         TCP CWR flag");
    try buf.writeAll("\n  -x|--tcp-ece         TCP ECE flag");
    try buf.writeAll("\n  -y|--tcp-urg         TCP URG flag");
    try buf.writeAll("\n  -z|--tcp-ack         TCP ACK flag");
    try buf.writeAll("\n  -A|--tcp-psh         TCP PSH flag");
    try buf.writeAll("\n  -B|--tcp-rst         TCP RST flag");
    try buf.writeAll("\n  -C|--tcp-syn         TCP SYN flag");
    try buf.writeAll("\n  -D|--tcp-fin         TCP FIN flag");
    try buf.writeAll("\n  -E|--tcp-window      TCP window (default: 0)");
    try buf.writeAll("\n  -F|--tcp-urgptr      TCP urgent pointer (default: 0)");
    try buf.writeAll("\n  -G|--tcp-opt         TCP options in mixed syntax");
    try buf.writeAll("\n  -H|--tcp-data        TCP payload in mixed syntax");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    try buf.writeAll("\n  -J|--tcp-doff        TCP data offset (advanced)");
    try buf.writeAll("\n  -K|--tcp-checksum    TCP checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

// spec `t146_help_parses`
test "t146_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp6TcpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip6-tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcp-syn") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcp-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t146_syn6`
test "t146_syn6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--spoofip", "raw",
            "--ip6-src", "2001:db8::10",
            "--ip6-dst", "2001:db8::20",
            "--ip6-ttl", "64",
            "--tcp-dst", "443",
            "--tcp-syn",
        },
        &channel,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 6), ip.packet.next_header);
    try std.testing.expectEqual(@as(u16, 20), ip.packet.payload_length.?);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expectEqual(@as(u16, 1234), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 443), tcp.destination_port);
    try std.testing.expect(tcp.syn);
    try std.testing.expect(!tcp.ack);
    const recomputed = try nz_net.pkt.checksum.recompute(
        t.ctx.allocator,
        .raw,
        channel.sent.items[0],
    );
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, channel.sent.items[0], recomputed);
}

// spec `t146_tcp_opt_mixed`
test "t146_tcp_opt_mixed" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--tcp-syn",
            "--tcp-opt",
            "020405b4",
            "--tcp-data",
            "'hello'",
        },
        &channel,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expectEqual(@as(?u8, 6), tcp.data_offset);
    try std.testing.expectEqualSlices(u8, &.{ 2, 4, 5, 180 }, tcp.options);
    try std.testing.expectEqualStrings("hello", ip.payload[24..]);
}

test "t146_seq_random_injectable" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var random = spoof_common.FixedRandom{ .value = 0x11223344 };
    _ = try runSpoofIp6TcpWithRandom(
        &t.ctx,
        &.{ "--tcp-syn", "--tcp-dst", "80" },
        &channel,
        &random,
        null,
    );
    const ip = try Ipv6Packet.decode(channel.sent.items[0]);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expectEqual(@as(u32, 0x11223345), tcp.sequence_number);
}

test "t146_ipv6_extension_tcp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--ip6-exts", "003b01000000000000",
            "--tcp-dst",  "443",
            "--tcp-syn",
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
    try std.testing.expectEqual(@as(u8, 6), upper.next_protocol);
    try std.testing.expectEqual(@as(usize, 8), upper.payload_offset);
    try std.testing.expectEqual(@as(u8, 6), ip.payload[0]);
    const tcp_bytes = ip.payload[upper.payload_offset..];
    const tcp = try TcpHeader.decode(tcp_bytes);
    try std.testing.expect(tcp.syn);
    const expected_checksum = try nz_net.pkt.checksum.pseudoHeaderChecksumIpv6(
        t.ctx.allocator,
        ip.packet.source,
        ip.packet.destination,
        6,
        tcp_bytes,
        16,
    );
    try std.testing.expectEqual(expected_checksum, tcp.checksum.?);
}

test "t146_literal_doff_preserves_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--ip6-src", "2001:db8::10",
            "--ip6-dst", "2001:db8::20",
            "--tcp-syn", "--tcp-data",
            "'hello'",
        },
        &normal_channel,
        null,
    );
    const normal_ip = try Ipv6Packet.decode(normal_channel.sent.items[0]);
    const normal_tcp = try TcpHeader.decode(normal_ip.payload);

    var advanced_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer advanced_channel.deinit();
    advanced_channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--ip6-src", "2001:db8::10",
            "--ip6-dst", "2001:db8::20",
            "--tcp-syn", "--tcp-doff",
            "6",         "--tcp-data",
            "'hello'",
        },
        &advanced_channel,
        null,
    );
    const advanced_ip = try Ipv6Packet.decode(advanced_channel.sent.items[0]);
    const advanced_tcp = try TcpHeader.decode(advanced_ip.payload);
    try std.testing.expectEqual(@as(?u8, 6), advanced_tcp.data_offset);
    try std.testing.expectEqual(normal_ip.packet.payload_length, advanced_ip.packet.payload_length);
    try std.testing.expectEqual(normal_tcp.checksum, advanced_tcp.checksum);
    try std.testing.expectEqualStrings("hello", advanced_ip.payload[20..]);
}

test "t146_advanced_literals" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp6TcpWith(
        &t.ctx,
        &.{
            "--ip6-payloadlength", "100",
            "--tcp-doff",          "4",
            "--tcp-checksum",      "4660",
            "--tcp-data",          "'hello'",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[4..6], .big));
    const tcp_offset = 40;
    try std.testing.expectEqual(@as(u8, 4), packet[tcp_offset + 12] >> 4);
    try std.testing.expectEqual(
        @as(u16, 4660),
        std.mem.readInt(u16, packet[tcp_offset + 16 ..][0..2], .big),
    );
    try std.testing.expectEqualStrings("hello", packet[tcp_offset + 20 ..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t146_default_spoofip_and_invalid_fields" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            defer options.header.deinit(t.ctx.allocator);
            defer t.ctx.allocator.free(options.tcp_options);
            defer t.ctx.allocator.free(options.tcp_data);
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
        },
    }

    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofIp6TcpError.Parse,
        runSpoofIp6TcpWith(&t.ctx, &.{ "--spoofip", "invalid" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6TcpError.Parse,
        runSpoofIp6TcpWith(&t.ctx, &.{ "--tcp-dst", "70000" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6TcpError.Encode,
        runSpoofIp6TcpWith(&t.ctx, &.{ "--tcp-opt", "01" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofIp6TcpError.Encode,
        runSpoofIp6TcpWith(&t.ctx, &.{ "--ip6-exts", "003b01000000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
