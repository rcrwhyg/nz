//! 工具 40：通过 IP 级通道发送 IPv4 + TCP 报文（spoof-ip4-tcp）。
//!
//! 对照 `spec/netwox/spoof/040.md` 与 `tools/000040.c`：`--spoofip` 选择
//! raw/link 策略；基础组包自动计算 IP/TCP 校验和，高级字段显式出现后
//! 先解码再按字面重装，不重算校验和。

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
const TcpHeader = nz_net.pkt.TcpHeader;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });
const default_tcp_src: u16 = 1234;
const default_tcp_dst: u16 = 80;

/// 工具 40 失败。
pub const SpoofIp4TcpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv4/TCP 组帧失败。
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
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,
    tcp_data_offset_override: ?u8,
    tcp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null or
            self.tcp_data_offset_override != null or
            self.tcp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofIp4Tcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4TcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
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
                        return SpoofIp4TcpError.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp4TcpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4TcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.tcp_options);
            defer ctx.allocator.free(options.tcp_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4TcpError!ParseOutcome {
    const schema = tool_schemas.tool40Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp4TcpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            // `--ip4-protocol` 仅由 schema 接受；分层 TCP 组包强制协议为 6。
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
                return SpoofIp4TcpError.Parse;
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

            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const tcp_sequence_number: ?u32 = if (values.isset('q'))
                values.getU32('q').?
            else
                null;
            const ipv4_ihl_override: ?u8 = if (values.isset('J'))
                @as(u8, @truncate(values.getU32('J').?))
            else
                null;
            const ipv4_total_length_override: ?u16 = if (values.isset('K'))
                @as(u16, @truncate(values.getU32('K').?))
            else
                null;
            const ipv4_checksum_override: ?u16 = if (values.isset('L'))
                @as(u16, @truncate(values.getU32('L').?))
            else
                null;
            const tcp_data_offset_override: ?u8 = if (values.isset('M'))
                @as(u8, @truncate(values.getU32('M').?))
            else
                null;
            const tcp_checksum_override: ?u16 = if (values.isset('N'))
                @as(u16, @truncate(values.getU32('N').?))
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
                    return SpoofIp4TcpError.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            const tcp_options_text = values.getString('G') orelse "";
            const tcp_options = nz_net.dat.decodeInput(
                ctx.allocator,
                tcp_options_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "tcp-opt",
                                .value = tcp_options_text,
                            },
                        };
                    }
                    return SpoofIp4TcpError.Parse;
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
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "tcp-data",
                                .value = tcp_data_text,
                            },
                        };
                    }
                    return SpoofIp4TcpError.Parse;
                },
            };
            errdefer ctx.allocator.free(tcp_data);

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
                .ipv4_ihl_override = ipv4_ihl_override,
                .ipv4_total_length_override = ipv4_total_length_override,
                .ipv4_checksum_override = ipv4_checksum_override,
                .tcp_data_offset_override = tcp_data_offset_override,
                .tcp_checksum_override = tcp_checksum_override,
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
) SpoofIp4TcpError!Ipv4Address {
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
        return SpoofIp4TcpError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) SpoofIp4TcpError!u16 {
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
        return SpoofIp4TcpError.Parse;
    }
    return @intCast(raw);
}

fn nextTcpSequence(random: anytype) u32 {
    return 1 + (random.nextU32() % std.math.maxInt(u32));
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4TcpError!void {
    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    var random = spoof_common.SystemRandom{ .io = ctx.io };
    const identification = options.ipv4_id orelse random.nextU16();
    const sequence_number = options.tcp_sequence_number orelse nextTcpSequence(&random);
    const packet = try buildPacket(
        ctx,
        options,
        source,
        identification,
        sequence_number,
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
            return SpoofIp4TcpError.Unsupported;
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
            return SpoofIp4TcpError.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    sequence_number: u32,
    failure: ?*Fail,
) SpoofIp4TcpError![]u8 {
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
    const initial_tcp_bytes = initial_tcp.encodeWithIpv4Pseudo(
        ctx.allocator,
        source,
        options.ipv4_destination,
        .tcp,
        options.tcp_data,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    defer ctx.allocator.free(initial_tcp_bytes);

    const initial_ip = Ipv4Packet{
        .type_of_service = options.ipv4_tos,
        .identification = identification,
        .dont_fragment = options.ipv4_dont_fragment,
        .more_fragments = options.ipv4_more_fragments,
        .fragment_offset = options.ipv4_fragment_offset,
        .time_to_live = options.ipv4_ttl,
        // C 的分层组包通过 iphdr_set_proto 强制设为 TCP。
        .protocol = .tcp,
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
        initial_tcp_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_bytes;
    errdefer ctx.allocator.free(initial_bytes);

    const decoded_ip = Ipv4Packet.decode(initial_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    if (!decoded_ip.packet.resolvedProtocol().eql(.tcp)) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    }
    var final_tcp = TcpHeader.decode(decoded_ip.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    if (options.tcp_data_offset_override) |value| final_tcp.data_offset = value;
    if (options.tcp_checksum_override) |value| final_tcp.checksum = value;
    const final_tcp_bytes = final_tcp.encodeWithIpv4Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
        .tcp,
        options.tcp_data,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    defer ctx.allocator.free(final_tcp_bytes);

    var final_ip = decoded_ip.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_bytes = final_ip.encodeWithPayload(ctx.allocator, final_tcp_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4TcpError.Encode;
    };
    ctx.allocator.free(initial_bytes);
    return final_bytes;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp4TcpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4TcpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4TcpError.Output;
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
    if (!decoded_ip.packet.resolvedProtocol().eql(.tcp)) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const tcp = TcpHeader.decode(decoded_ip.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    const tcp_header_len = @as(usize, tcp.data_offset orelse 5) * 4;
    try spoof_common.writeTcpArray(allocator, output, tcp);
    try spoof_common.writeRawDump(allocator, output, decoded_ip.payload[tcp_header_len..]);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(40).?;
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
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (TCP layer sets 6)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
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
    try buf.writeAll("\n  -J|--ip4-ihl         IPv4 IHL (advanced, example: 5)");
    try buf.writeAll("\n  -K|--ip4-totlen      IPv4 total length (advanced)");
    try buf.writeAll("\n  -L|--ip4-checksum    IPv4 checksum (advanced)");
    try buf.writeAll("\n  -M|--tcp-doff        TCP data offset (advanced)");
    try buf.writeAll("\n  -N|--tcp-checksum    TCP checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t040_help_parses`
test "t040_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp4TcpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip4-tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcp-syn") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t040_syn`
test "t040_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4TcpWith(
        &t.ctx,
        &.{
            "--ip4-id",  "1",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
            "--tcp-syn",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.tcp));
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expect(tcp.syn);
    try std.testing.expect(!tcp.ack);
    try std.testing.expect(!tcp.fin and !tcp.rst and !tcp.psh and !tcp.urg);

    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t040_tcp_data_mixed`
test "t040_tcp_data_mixed" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4TcpWith(
        &t.ctx,
        &.{
            "--ip4-id",     "1",
            "--ip4-src",    "192.0.2.10",
            "--ip4-dst",    "192.0.2.20",
            "--tcp-seqnum", "1",
            "--tcp-data",   "'hello'",
        },
        &channel,
        null,
    );
    const ip = try Ipv4Packet.decode(channel.sent.items[0]);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expectEqualStrings(
        "hello",
        ip.payload[@as(usize, tcp.data_offset.?) * 4 ..],
    );
}

test "t040_literal_doff_preserves_ip_and_tcp_checksums" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofIp4TcpWith(
        &t.ctx,
        &.{
            "--ip4-id",     "1",
            "--ip4-src",    "192.0.2.10",
            "--ip4-dst",    "192.0.2.20",
            "--tcp-seqnum", "1",
            "--tcp-data",   "'hello'",
        },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];

    var advanced_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer advanced_channel.deinit();
    advanced_channel.dlt_type = .raw;
    _ = try runSpoofIp4TcpWith(
        &t.ctx,
        &.{
            "--ip4-id",     "1",
            "--ip4-src",    "192.0.2.10",
            "--ip4-dst",    "192.0.2.20",
            "--tcp-seqnum", "1",
            "--tcp-doff",   "4",
            "--tcp-data",   "'hello'",
        },
        &advanced_channel,
        null,
    );
    const advanced_packet = advanced_channel.sent.items[0];
    const advanced_ip = try Ipv4Packet.decode(advanced_packet);
    try std.testing.expectEqual(@as(u8, 4), advanced_ip.payload[12] >> 4);
    try std.testing.expectEqualSlices(u8, normal_packet[10..12], advanced_packet[10..12]);
    try std.testing.expectEqualSlices(u8, normal_packet[36..38], advanced_ip.payload[16..18]);
    try std.testing.expectEqualStrings("hello", advanced_ip.payload[20..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t040_default_spoofip_and_forced_tcp_protocol" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4TcpWith(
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
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.tcp));
    try std.testing.expectEqual(@as(u8, 0), ip.packet.time_to_live);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &ip.packet.destination.octets);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expectEqual(@as(u16, 1234), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 80), tcp.destination_port);
    try std.testing.expectEqual(@as(u16, 0), tcp.window);
    try std.testing.expectEqual(@as(u16, 0), tcp.urgent_pointer);
}

test "t040_invalid_spoofip_port_data_and_options_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_strategy = runSpoofIp4TcpWith(
        &t.ctx,
        &.{ "--spoofip", "invalid" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4TcpError.Parse, bad_strategy);
    const strategy_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, strategy_message, "spoofip") != null);

    const bad_port = runSpoofIp4TcpWith(
        &t.ctx,
        &.{ "--tcp-dst", "70000" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4TcpError.Parse, bad_port);
    const port_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, port_message, "tcp-dst") != null);

    const bad_data = runSpoofIp4TcpWith(
        &t.ctx,
        &.{ "--tcp-data", "zz" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4TcpError.Parse, bad_data);
    const data_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, data_message, "tcp-data") != null);

    const bad_options = runSpoofIp4TcpWith(
        &t.ctx,
        &.{ "--ip4-src", "192.0.2.10", "--tcp-opt", "01" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4TcpError.Encode, bad_options);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
