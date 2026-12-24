//! 工具 53：通过 sniff+spoof 探测 UDP 端口（ping-udp）。
//!
//! 对照 `spec/netwox/diagnose/053.md` 与 `modules/ping.c`：发送 IPv4/IPv6
//! UDP 探针；仅收到包含原始 IP+UDP 头的 ICMP 端口不可达时判定 reached，
//! UDP 开口通常无回包并按超时处理。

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
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

/// 工具 53 失败。
pub const PingUdpError = ping_icmp.PingError;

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

/// UDP 探测的 Ping Probe 适配器。
pub const UdpProbe = struct {
    /// 探测目的 UDP 端口。
    destination_port: u16,
    /// 本轮随机源端口；由 `buildRequest` 更新。
    source_port: u16 = 0,

    /// 构造一次 UDP 探针并记录本轮源端口。
    pub fn buildRequest(
        self: *UdpProbe,
        allocator: std.mem.Allocator,
        config: ping_icmp.LoopConfig,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) PingUdpError![]u8 {
        _ = id;
        self.source_port = nextEphemeralPort(random);
        return buildUdpRequest(
            allocator,
            config.source,
            config.destination,
            self.source_port,
            self.destination_port,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮探针的端口不可达应答。
    pub fn matchesReply(
        self: *const UdpProbe,
        config: ping_icmp.LoopConfig,
        id: u32,
        dlt: nz_net.net.sniff.Dlt,
        frame: []const u8,
    ) bool {
        _ = id;
        return matchesUdpReply(
            config.source,
            config.destination,
            self.source_port,
            self.destination_port,
            dlt,
            frame,
            config.expected_destination_ethernet,
        );
    }
};

/// 默认入口：真实本机路由、嗅探与 spoof 通道。
pub fn runPingUdp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = UdpProbe{ .destination_port = options.destination_port };
            try ping_icmp.runRouted(
                ctx,
                options.destination,
                options.spoofip,
                options.loop,
                UdpProbe,
                &probe,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/发送通道运行（测试/回放）。
pub fn runPingUdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingUdpError![]u8 {
    var random = spoof_common.FixedRandom{};
    return runPingUdpWithRandom(
        ctx,
        tool_arguments,
        source,
        sniff,
        spoof,
        &random,
        failure,
    );
}

fn runPingUdpWithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = UdpProbe{ .destination_port = options.destination_port };
            try ping_icmp.runLoopWithProbe(
                UdpProbe,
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
) PingUdpError!ParseOutcome {
    const schema = tool_schemas.tool53Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingUdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingUdpError.Parse;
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
                return PingUdpError.Parse;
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
) PingUdpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return PingUdpError.Parse;
    }
    return @intCast(raw);
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

fn buildUdpRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    random: anytype,
    failure: ?*Fail,
) PingUdpError![]u8 {
    const udp = UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = &.{},
    };
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return PingUdpError.Encode;
                },
            };
            const datagram = udp.encodeWithIpv4Pseudo(
                allocator,
                src,
                dst,
                .udp,
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingUdpError.Encode;
            };
            defer allocator.free(datagram);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .udp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, datagram) catch {
                setOperationFailure(failure, "packet encode");
                return PingUdpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return PingUdpError.Encode;
                },
                .v6 => |value| value,
            };
            const datagram = udp.encodeWithIpv6Pseudo(
                allocator,
                src,
                dst,
                17,
            ) catch {
                setOperationFailure(failure, "packet encode");
                return PingUdpError.Encode;
            };
            defer allocator.free(datagram);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 17,
                .hop_limit = 128,
                .source = src,
                .destination = dst,
                .payload = datagram,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return PingUdpError.Encode;
            };
        },
    };
}

fn matchesUdpReply(
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    dlt: nz_net.net.sniff.Dlt,
    frame: []const u8,
    expected_destination_ethernet: ?EthernetAddress,
) bool {
    const ip_bytes = ping_icmp.extractIpBytes(
        frame,
        dlt,
        expected_destination_ethernet,
    ) orelse return false;
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => break :blk false,
            };
            const outer = Ipv4Packet.decode(ip_bytes) catch break :blk false;
            if (!outer.packet.resolvedProtocol().eql(.icmp)) break :blk false;
            if (!outer.packet.destination.eql(src)) break :blk false;
            const icmp = Icmp4Packet.decode(outer.payload) catch break :blk false;
            if (icmp.kind != .destination_unreachable or icmp.code != 3) {
                break :blk false;
            }
            const bad_ip = switch (icmp.message) {
                .destination_unreachable => |message| message.bad_ip_packet,
                else => break :blk false,
            };
            const inner = Ipv4Packet.decode(bad_ip) catch break :blk false;
            if (!inner.packet.resolvedProtocol().eql(.udp)) break :blk false;
            if (!inner.packet.source.eql(src)) break :blk false;
            if (!inner.packet.destination.eql(dst)) break :blk false;
            const ports = parseUdpPorts(inner.payload) orelse break :blk false;
            break :blk ports.source == source_port and
                ports.destination == destination_port;
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => break :blk false,
                .v6 => |value| value,
            };
            const outer = Ipv6Packet.decode(ip_bytes) catch break :blk false;
            if (!outer.packet.destination.eql(src)) break :blk false;
            const icmp_upper = nz_net.pkt.locateIpv6UpperLayer(
                outer.packet.next_header,
                outer.payload,
            ) catch break :blk false;
            if (icmp_upper.next_protocol != 58) break :blk false;
            const icmp = Icmp6Packet.decode(
                outer.payload[icmp_upper.payload_offset..],
            ) catch break :blk false;
            if (icmp.kind != .destination_unreachable or icmp.code != 4) {
                break :blk false;
            }
            const bad_ip = switch (icmp.message) {
                .destination_unreachable => |message| message.bad_ip_packet,
                else => break :blk false,
            };
            const inner = Ipv6Packet.decode(bad_ip) catch break :blk false;
            if (!inner.packet.source.eql(src)) break :blk false;
            if (!inner.packet.destination.eql(dst)) break :blk false;
            const udp_upper = nz_net.pkt.locateIpv6UpperLayer(
                inner.packet.next_header,
                inner.payload,
            ) catch break :blk false;
            if (udp_upper.next_protocol != 17) break :blk false;
            const ports = parseUdpPorts(inner.payload[udp_upper.payload_offset..]) orelse
                break :blk false;
            break :blk ports.source == source_port and
                ports.destination == destination_port;
        },
    };
}

const UdpPorts = struct {
    source: u16,
    destination: u16,
};

fn parseUdpPorts(bytes: []const u8) ?UdpPorts {
    if (bytes.len < 8) return null;
    const length = std.mem.readInt(u16, bytes[4..6], .big);
    if (length < 8 or length > bytes.len) return null;
    return .{
        .source = std.mem.readInt(u16, bytes[0..2], .big),
        .destination = std.mem.readInt(u16, bytes[2..4], .big),
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(53).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -p|--dst-port        UDP destination port (default: 80)");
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

fn buildInnerUdpV4(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    destination: Ipv4Address,
) ![]u8 {
    const udp = UdpDatagram{
        .source_port = 1024,
        .destination_port = 80,
        .length = null,
        .checksum = null,
        .payload = &.{},
    };
    const datagram = try udp.encodeWithIpv4Pseudo(allocator, source, destination, .udp);
    defer allocator.free(datagram);
    const packet = Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return packet.encodeWithPayload(allocator, datagram);
}

fn buildPortUnreachV4(
    allocator: std.mem.Allocator,
    local: Ipv4Address,
    remote: Ipv4Address,
) ![]u8 {
    const inner = try buildInnerUdpV4(allocator, local, remote);
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .destination_unreachable,
        .code = 3,
        .checksum = null,
        .message = .{ .destination_unreachable = .{
            .bad_ip_packet = inner,
        } },
    };
    const payload = try icmp.encode(allocator);
    defer allocator.free(payload);
    const outer = Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = remote,
        .destination = local,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return outer.encodeWithPayload(allocator, payload);
}

fn buildPortUnreachV6(
    allocator: std.mem.Allocator,
    local: Ipv6Address,
    remote: Ipv6Address,
) ![]u8 {
    const udp = UdpDatagram{
        .source_port = 1024,
        .destination_port = 80,
        .length = null,
        .checksum = null,
        .payload = &.{},
    };
    const datagram = try udp.encodeWithIpv6Pseudo(allocator, local, remote, 17);
    defer allocator.free(datagram);
    const inner = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 128,
        .source = local,
        .destination = remote,
        .payload = datagram,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(inner);
    const icmp = Icmp6Packet{
        .kind = .destination_unreachable,
        .code = 4,
        .checksum = null,
        .message = .{ .destination_unreachable = .{
            .bad_ip_packet = inner,
        } },
    };
    const payload = try icmp.encodeWithIpv6Pseudo(allocator, remote, local);
    defer allocator.free(payload);
    const outer = Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = remote,
        .destination = local,
        .payload = payload,
        .payload_length = null,
    };
    return outer.encode(allocator);
}

// spec `t053_help_parses`
test "t053_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingUdpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t053_port_unreach_ok`
test "t053_port_unreach_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply = try buildPortUnreachV4(t.ctx.allocator, local, remote);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingUdpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--max-count", "1" },
        .{ .v4 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    const request = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expect(request.packet.resolvedProtocol().eql(.udp));
    const ports = parseUdpPorts(request.payload).?;
    try std.testing.expectEqual(@as(u16, 1024), ports.source);
    try std.testing.expectEqual(@as(u16, 80), ports.destination);
}

// spec `t053_open_timeout_no_ok`
test "t053_open_timeout_no_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingUdpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--max-count", "1" },
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

test "t053_ipv6_port_unreach_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 });
    const remote = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 });
    const reply = try buildPortUnreachV6(t.ctx.allocator, local, remote);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingUdpWith(
        &t.ctx,
        &.{ "--dst-ip", "2001:db8::20", "--max-count", "1" },
        .{ .v6 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    const request = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 17), request.packet.next_header);
}

test "t053_invalid_port_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingUdpError.Parse,
        runPingUdpWith(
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
