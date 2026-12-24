//! 工具 51：通过 sniff+spoof 探测 TCP 端口（ping-tcp）。
//!
//! 对照 `spec/netwox/diagnose/051.md` 与 `modules/ping.c`：按本机路由
//! 选择源地址，发送 IPv4/IPv6 TCP SYN；SYN+ACK（开放）或 RST+ACK
//! （关闭但可达）都判定为 reached。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

/// 工具 51 失败。
pub const PingTcpError = ping_icmp.PingError;

const Options = struct {
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    destination_port: u16,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// TCP SYN 探测的 Ping Probe 适配器。
pub const TcpProbe = struct {
    /// 探测目的 TCP 端口。
    destination_port: u16,
    /// 本轮随机源端口；由 `buildRequest` 更新。
    source_port: u16 = 0,
    /// 命中 SYN+ACK 时是否回送 RST+ACK（EthIP 变体启用）。
    send_rst_on_syn_ack: bool = false,

    /// 构造一次 TCP SYN 探测报文并记录本轮源端口。
    pub fn buildRequest(
        self: *TcpProbe,
        allocator: std.mem.Allocator,
        config: ping_icmp.LoopConfig,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) PingTcpError![]u8 {
        self.source_port = nextEphemeralPort(random);
        return buildTcpRequest(
            allocator,
            config.source,
            config.destination,
            id,
            self.source_port,
            self.destination_port,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮 TCP SYN 的匹配应答。
    pub fn matchesReply(
        self: *const TcpProbe,
        config: ping_icmp.LoopConfig,
        id: u32,
        dlt: nz_net.net.sniff.Dlt,
        frame: []const u8,
    ) bool {
        return matchesTcpReply(
            config.source,
            config.destination,
            id,
            self.source_port,
            self.destination_port,
            dlt,
            frame,
        );
    }

    /// 匹配 SYN+ACK 后按 EthIP 语义回送 RST+ACK，避免目标维持半开连接。
    pub fn onMatched(
        self: *const TcpProbe,
        ctx: *RunCtx,
        config: ping_icmp.LoopConfig,
        dlt: nz_net.net.sniff.Dlt,
        frame: []const u8,
        spoof: anytype,
        random: anytype,
        failure: ?*Fail,
    ) PingTcpError!void {
        if (!self.send_rst_on_syn_ack) return;
        if (dlt != .ether) return;
        const link_template = config.link_frame orelse return;
        const decoded_link = EthernetFrame.decode(frame) catch return;
        if (!decoded_link.frame.destination.eql(link_template.source)) return;
        const reply = decodeTcpReply(
            config.source,
            config.destination,
            decoded_link.payload,
        ) orelse return;
        if (!reply.tcp.syn or !reply.tcp.ack) return;
        const header_len = @as(usize, reply.tcp.data_offset orelse 5) * 4;
        if (reply.payload.len != header_len) return;

        const rst_tcp = TcpHeader{
            .source_port = reply.tcp.destination_port,
            .destination_port = reply.tcp.source_port,
            .sequence_number = reply.tcp.acknowledgement_number,
            .acknowledgement_number = reply.tcp.sequence_number +% 1,
            .data_offset = null,
            .cwr = false,
            .ece = false,
            .fin = false,
            .syn = false,
            .rst = true,
            .psh = false,
            .ack = true,
            .urg = false,
            .window = 0,
            .checksum = null,
            .urgent_pointer = 0,
            .options = &.{},
        };
        const rst_frame = try buildTcpReplyFrame(
            ctx.allocator,
            config,
            decoded_link.frame.source,
            rst_tcp,
            random,
            failure,
        );
        defer ctx.allocator.free(rst_frame);
        spoof.send(rst_frame) catch |send_error| switch (send_error) {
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
                return PingTcpError.Unsupported;
            },
            else => {
                setOperationFailure(failure, "send tcp reset");
                return PingTcpError.Channel;
            },
        };
    }
};

/// 默认入口：真实本机路由、嗅探与 spoof 通道。
pub fn runPingTcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingTcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = TcpProbe{ .destination_port = options.destination_port };
            try ping_icmp.runRouted(
                ctx,
                options.destination,
                options.spoofip,
                options.loop,
                TcpProbe,
                &probe,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/发送通道运行（测试/回放）。
pub fn runPingTcpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingTcpError![]u8 {
    var random = spoof_common.FixedRandom{};
    return runPingTcpWithRandom(
        ctx,
        tool_arguments,
        source,
        sniff,
        spoof,
        &random,
        failure,
    );
}

fn runPingTcpWithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingTcpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = TcpProbe{ .destination_port = options.destination_port };
            try ping_icmp.runLoopWithProbe(
                TcpProbe,
                ctx,
                options.loop,
                .{ .source = source, .destination = options.destination },
                &probe,
                sniff,
                spoof,
                random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingTcpError!ParseOutcome {
    const schema = tool_schemas.tool51Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingTcpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingTcpError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                80,
                failure,
            );
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return PingTcpError.Parse;
            };
            return .{ .options = .{
                .destination = destination,
                .spoofip = spoofip,
                .destination_port = destination_port,
                .loop = .{
                    .max_count = values.getU32('c') orelse std.math.maxInt(u32),
                    .max_ms = values.getU32('m') orelse 1000,
                    .beep = values.getBool('b') orelse false,
                    .display01 = values.getBool('1') orelse false,
                },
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
) PingTcpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return PingTcpError.Parse;
    }
    return @intCast(raw);
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

fn buildTcpRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    source_port: u16,
    destination_port: u16,
    random: anytype,
    failure: ?*Fail,
) PingTcpError![]u8 {
    const tcp = TcpHeader{
        .source_port = source_port,
        .destination_port = destination_port,
        .sequence_number = id,
        .acknowledgement_number = 0,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return PingTcpError.Encode;
                },
            };
            const segment = tcp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .tcp,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .tcp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, segment) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return PingTcpError.Encode;
                },
                .v6 => |value| value,
            };
            const segment = tcp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                6,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 6,
                .hop_limit = 128,
                .source = src,
                .destination = dst,
                .payload = segment,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
        },
    };
}

fn matchesTcpReply(
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    source_port: u16,
    destination_port: u16,
    dlt: nz_net.net.sniff.Dlt,
    frame: []const u8,
) bool {
    const ip_bytes = ping_icmp.extractIpBytes(frame, dlt, null) orelse return false;
    const reply = decodeTcpReply(source, destination, ip_bytes) orelse return false;
    return matchesTcpHeader(
        reply.tcp,
        id +% 1,
        source_port,
        destination_port,
    );
}

const DecodedTcpReply = struct {
    tcp: TcpHeader,
    payload: []const u8,
};

fn decodeTcpReply(
    source: IpAddress,
    destination: IpAddress,
    ip_bytes: []const u8,
) ?DecodedTcpReply {
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => break :blk null,
            };
            const ip = Ipv4Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.resolvedProtocol().eql(.tcp)) break :blk null;
            if (!ip.packet.source.eql(dst)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const tcp = TcpHeader.decode(ip.payload) catch break :blk null;
            break :blk .{ .tcp = tcp, .payload = ip.payload };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => break :blk null,
                .v6 => |value| value,
            };
            const ip = Ipv6Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.source.eql(dst)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const upper = nz_net.pkt.locateIpv6UpperLayer(
                ip.packet.next_header,
                ip.payload,
            ) catch break :blk null;
            if (upper.next_protocol != 6) break :blk null;
            const segment = ip.payload[upper.payload_offset..];
            const tcp = TcpHeader.decode(segment) catch break :blk null;
            break :blk .{ .tcp = tcp, .payload = segment };
        },
    };
}

fn buildTcpReplyFrame(
    allocator: std.mem.Allocator,
    config: ping_icmp.LoopConfig,
    destination_ethernet: nz_net.net.ethernet.EthernetAddress,
    tcp: TcpHeader,
    random: anytype,
    failure: ?*Fail,
) PingTcpError![]u8 {
    const link_template = config.link_frame orelse {
        setOperationFailure(failure, "link frame");
        return PingTcpError.Encode;
    };
    const ip_bytes = switch (config.destination) {
        .v4 => |dst| blk: {
            const src = switch (config.source) {
                .v4 => |value| value,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return PingTcpError.Encode;
                },
            };
            const segment = tcp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .tcp,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .tcp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, segment) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (config.source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return PingTcpError.Encode;
                },
                .v6 => |value| value,
            };
            const segment = tcp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                6,
                &.{},
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
            defer allocator.free(segment);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 6,
                .hop_limit = 128,
                .source = src,
                .destination = dst,
                .payload = segment,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return PingTcpError.Encode;
            };
        },
    };
    defer allocator.free(ip_bytes);

    var frame = link_template;
    frame.destination = destination_ethernet;
    frame.ether_type = switch (config.destination) {
        .v4 => .ipv4,
        .v6 => .ipv6,
    };
    return frame.encodeWithPayload(allocator, ip_bytes) catch {
        setOperationFailure(failure, "packet encode");
        return PingTcpError.Encode;
    };
}

fn matchesTcpHeader(
    tcp: TcpHeader,
    expected_ack: u32,
    source_port: u16,
    destination_port: u16,
) bool {
    if (tcp.source_port != destination_port) return false;
    if (tcp.destination_port != source_port) return false;
    if (tcp.acknowledgement_number != expected_ack) return false;
    if (tcp.syn and tcp.ack) return true;
    if (tcp.rst and tcp.ack) return true;
    return false;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(51).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -p|--dst-port        TCP destination port (default: 80)");
    try buf.writeAll("\n  -s|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -c|--max-count       max requests (default: 4294967295, 0=infinite)");
    try buf.writeAll("\n  -m|--max-ms          max millisecond wait (default: 1000)");
    try buf.writeAll("\n  -b|--beep            beep if reached");
    try buf.writeAll("\n  -1|--display01       display only 0 or 1");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

const harness = @import("../../test_harness.zig");

fn buildReplyV4(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    destination: Ipv4Address,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = 80,
        .destination_port = 1024,
        .sequence_number = 0,
        .acknowledgement_number = 1,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = syn,
        .rst = rst,
        .psh = false,
        .ack = true,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const segment = try tcp.encodeWithIpv4Pseudo(
        allocator,
        source,
        destination,
        .tcp,
        &.{},
    );
    defer allocator.free(segment);
    const packet = Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .tcp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return packet.encodeWithPayload(allocator, segment);
}

fn buildReplyV6(
    allocator: std.mem.Allocator,
    source: Ipv6Address,
    destination: Ipv6Address,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = 80,
        .destination_port = 1024,
        .sequence_number = 0,
        .acknowledgement_number = 1,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = syn,
        .rst = rst,
        .psh = false,
        .ack = true,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const segment = try tcp.encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
        6,
        &.{},
    );
    defer allocator.free(segment);
    const packet = Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 128,
        .source = source,
        .destination = destination,
        .payload = segment,
        .payload_length = null,
    };
    return packet.encode(allocator);
}

// spec `t051_help_parses`
test "t051_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingTcpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

fn runReplyCase(syn: bool, rst: bool) !void {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply = try buildReplyV4(t.ctx.allocator, remote, local, syn, rst);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingTcpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--max-count", "1" },
        .{ .v4 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    const request = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expect(request.packet.resolvedProtocol().eql(.tcp));
    const tcp = try TcpHeader.decode(request.payload);
    try std.testing.expect(tcp.syn and !tcp.ack);
    try std.testing.expectEqual(@as(u16, 1024), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 80), tcp.destination_port);
    try std.testing.expectEqual(@as(u32, 0), tcp.sequence_number);
    try std.testing.expectEqual(@as(u16, 1500), tcp.window);
}

// spec `t051_synack_ok`
test "t051_synack_ok" {
    try runReplyCase(true, false);
}

// spec `t051_rst_ok`
test "t051_rst_ok" {
    try runReplyCase(false, true);
}

test "t051_ipv6_synack_display01" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 });
    const remote = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 });
    const reply = try buildReplyV6(t.ctx.allocator, remote, local, true, false);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingTcpWith(
        &t.ctx,
        &.{ "--dst-ip", "2001:db8::20", "--display01" },
        .{ .v6 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("1\n", t.stdoutText());
    const request = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 6), request.packet.next_header);
    const tcp = try TcpHeader.decode(request.payload);
    try std.testing.expect(tcp.syn and !tcp.ack);
}

test "t051_invalid_port_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingTcpError.Parse,
        runPingTcpWith(
            &t.ctx,
            &.{ "--dst-ip", "192.0.2.20", "--dst-port", "70000" },
            .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
