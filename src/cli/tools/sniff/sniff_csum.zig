//! 工具 11：嗅探并校验校验和（sniff-csum）。
//!
//! 对照 `spec/netwox/sniff/011.md`、`tools/000011.c` 与
//! `modules/checksum.c`：逐包校验 IPv4 头、UDP/TCP（含伪头）与 ICMPv4
//! 校验和；坏包显示「包内值!=期望值」。解不出时打印 `... not decoded`
//! 并继续。分片按未知载荷处理（只验 IP 头）。
//!
//! `--rawip`/`--ipreas` 复用 `sniff_common.FilteredChannel`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const checksumBytes = nz_net.dat.checksumBytes;
const packet_checksum = nz_net.pkt.checksum;

/// 工具 11 失败。
pub const SniffCsumError = error{
    /// 参数解析失败。
    Parse,
    /// 底层通道或平台不支持（显式拒绝）。
    Unsupported,
    /// 嗅探通道打开失败。
    Channel,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

/// 默认入口：真通道。
pub fn runSniffCsum(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) SniffCsumError![]u8 {
    var factory = sniff_common.SystemChannelFactory{ .ctx = ctx };
    return runSniffCsumWith(ctx, tool_arguments, &factory, failure);
}

/// 注入通道运行（测试/回放）。
pub fn runSniffCsumWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    failure: ?*Fail,
) SniffCsumError![]u8 {
    const schema = tool_schemas.tool11Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SniffCsumError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const device = optionalNonEmpty(values.getString('d'));
            const filter = optionalNonEmpty(values.getString('f'));
            var channel = channel_factory.open(device, filter) catch |e| switch (e) {
                error.NotImplemented => {
                    if (failure) |f| {
                        f.* = .{
                            .unsupported = .{
                                .subject = "sniff",
                                .platform = true,
                            },
                        };
                    }
                    return error.Unsupported;
                },
                error.InvalidParameter => {
                    if (failure) |f| f.* = .{ .invalid_argument = "filter" };
                    return error.Parse;
                },
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .open,
                                .subject = "sniff channel",
                            },
                        };
                    }
                    return error.Channel;
                },
            };
            defer channel.close();
            var prepared = sniff_common.FilteredChannel(@TypeOf(channel)).init(
                ctx.allocator,
                ctx.io,
                &channel,
                values.getBool('r') == true,
                values.getBool('i') == true,
                false,
            );
            defer prepared.deinit();

            var buffer: [65536]u8 = undefined;
            while (true) {
                const received = prepared.read(&buffer, 1000) catch break;
                const packet = received orelse {
                    if (prepared.ended()) break;
                    continue;
                };
                verify(ctx, prepared.dlt(), packet) catch return SniffCsumError.Output;
            }
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 单包校验（以太网链路；非 IPv4 跳过）。
fn verify(ctx: *RunCtx, dlt: nz_net.net.sniff.Dlt, packet: []const u8) !void {
    var ip_bytes: []const u8 = packet;
    if (dlt == .ether) {
        const decoded_eth = nz_net.pkt.EthernetFrame.decode(packet) catch return;
        const ether_type = decoded_eth.frame.resolvedEtherType();
        if (ether_type.eql(.{ .ipv6 = {} })) {
            try verifyIpv6(ctx, decoded_eth.payload);
            return;
        }
        if (!ether_type.eql(.{ .ipv4 = {} })) return;
        ip_bytes = decoded_eth.payload;
    } else if (dlt != .raw) {
        return;
    }

    const decoded_ip = nz_net.pkt.Ipv4Packet.decode(ip_bytes) catch {
        try ctx.stdout.print("IP packet not decoded\n", .{});
        return;
    };
    const ip_header_len: usize = @as(usize, decoded_ip.packet.internet_header_length orelse 5) * 4;
    if (ip_bytes.len < ip_header_len) {
        try ctx.stdout.print("IP packet not decoded\n", .{});
        return;
    }

    // 期望值：头校验和置 0 后的一补码和；包内值：线上字段。
    const header_copy = try ctx.allocator.alloc(u8, ip_header_len);
    defer ctx.allocator.free(header_copy);
    @memcpy(header_copy, ip_bytes[0..ip_header_len]);
    const ip_seen = std.mem.readInt(u16, header_copy[10..12], .big);
    std.mem.writeInt(u16, header_copy[10..12], 0, .big);
    const ip_expected = checksumBytes(header_copy);

    const payload = decoded_ip.payload;
    const source = decoded_ip.packet.source.octets;
    const destination = decoded_ip.packet.destination.octets;

    // 分片按未知载荷：只验 IP 头。
    const fragmented = decoded_ip.packet.fragment_offset != 0 or decoded_ip.packet.more_fragments;
    const protocol = decoded_ip.packet.resolvedProtocol().asU8();
    if (fragmented) {
        try ctx.stdout.print("{d}.{d}.{d}.{d}->{d}.{d}.{d}.{d} : ", .{
            source[0],      source[1],      source[2],      source[3],
            destination[0], destination[1], destination[2], destination[3],
        });
        try writeResult(ctx, "IP", ip_seen, ip_expected, true);
        return;
    }

    switch (protocol) {
        17 => {
            if (payload.len < 8) {
                try ctx.stdout.print("UDP packet not decoded\n", .{});
                return;
            }
            const source_port = std.mem.readInt(u16, payload[0..2], .big);
            const destination_port = std.mem.readInt(u16, payload[2..4], .big);
            try writeTransportPrefix(ctx, source, destination, source_port, destination_port);
            try writeResult(ctx, "IP", ip_seen, ip_expected, false);
            const expected = try packet_checksum.pseudoHeaderChecksumIpv4(
                ctx.allocator,
                decoded_ip.packet.source,
                decoded_ip.packet.destination,
                protocol,
                payload,
                6,
            );
            try writeResult(ctx, "UDP", std.mem.readInt(u16, payload[6..8], .big), expected, true);
        },
        6 => {
            if (payload.len < 20) {
                try ctx.stdout.print("TCP packet not decoded\n", .{});
                return;
            }
            const source_port = std.mem.readInt(u16, payload[0..2], .big);
            const destination_port = std.mem.readInt(u16, payload[2..4], .big);
            try writeTransportPrefix(ctx, source, destination, source_port, destination_port);
            try writeResult(ctx, "IP", ip_seen, ip_expected, false);
            const expected = try packet_checksum.pseudoHeaderChecksumIpv4(
                ctx.allocator,
                decoded_ip.packet.source,
                decoded_ip.packet.destination,
                protocol,
                payload,
                16,
            );
            try writeResult(ctx, "TCP", std.mem.readInt(u16, payload[16..18], .big), expected, true);
        },
        1 => {
            if (payload.len < 4) {
                try ctx.stdout.print("ICMP4 packet not decoded\n", .{});
                return;
            }
            try ctx.stdout.print("{d}.{d}.{d}.{d}->{d}.{d}.{d}.{d} : ", .{
                source[0],      source[1],      source[2],      source[3],
                destination[0], destination[1], destination[2], destination[3],
            });
            try writeResult(ctx, "IP", ip_seen, ip_expected, false);
            const copy = try ctx.allocator.dupe(u8, payload);
            defer ctx.allocator.free(copy);
            const seen = std.mem.readInt(u16, copy[2..4], .big);
            std.mem.writeInt(u16, copy[2..4], 0, .big);
            try writeResult(ctx, "ICMP4", seen, checksumBytes(copy), true);
        },
        58 => {
            // v1 无 ICMPv6 编解码；如实报告未解码。
            try ctx.stdout.print("ICMP6 packet not decoded\n", .{});
        },
        else => {
            try ctx.stdout.print("{d}.{d}.{d}.{d}->{d}.{d}.{d}.{d} : ", .{
                source[0],      source[1],      source[2],      source[3],
                destination[0], destination[1], destination[2], destination[3],
            });
            try writeResult(ctx, "IP", ip_seen, ip_expected, true);
        },
    }
}

/// IPv6：沿扩展头链定位上层协议并校验传输层校验和。
fn verifyIpv6(ctx: *RunCtx, bytes: []const u8) !void {
    const decoded = nz_net.pkt.Ipv6Packet.decode(bytes) catch {
        try ctx.stdout.print("IPv6 packet not decoded\n", .{});
        return;
    };
    const scan = nz_net.pkt.locateIpv6UpperLayer(
        decoded.packet.next_header,
        decoded.packet.payload,
    ) catch {
        try ctx.stdout.print("IPv6 packet not decoded\n", .{});
        return;
    };
    if (scan.has_fragment_header) {
        try ctx.stdout.print("IPv6 packet not decoded\n", .{});
        return;
    }
    const payload = decoded.packet.payload[scan.payload_offset..];
    const next_header = scan.next_protocol;
    switch (next_header) {
        17, 6 => {
            const minimum: usize = if (next_header == 17) 8 else 20;
            if (payload.len < minimum) {
                if (next_header == 17) {
                    try ctx.stdout.print("UDP packet not decoded\n", .{});
                } else {
                    try ctx.stdout.print("TCP packet not decoded\n", .{});
                }
                return;
            }
            try writeIpv6Prefix(ctx, decoded.packet.source, decoded.packet.destination);
            if (next_header == 17) {
                const expected = try packet_checksum.pseudoHeaderChecksumIpv6(
                    ctx.allocator,
                    decoded.packet.source,
                    decoded.packet.destination,
                    next_header,
                    payload,
                    6,
                );
                try writeResult(ctx, "UDP", std.mem.readInt(u16, payload[6..8], .big), expected, true);
            } else {
                const expected = try packet_checksum.pseudoHeaderChecksumIpv6(
                    ctx.allocator,
                    decoded.packet.source,
                    decoded.packet.destination,
                    next_header,
                    payload,
                    16,
                );
                try writeResult(ctx, "TCP", std.mem.readInt(u16, payload[16..18], .big), expected, true);
            }
        },
        58 => {
            if (payload.len < 4) {
                try ctx.stdout.print("ICMP6 packet not decoded\n", .{});
                return;
            }
            try writeIpv6Prefix(ctx, decoded.packet.source, decoded.packet.destination);
            const copy = try ctx.allocator.dupe(u8, payload);
            defer ctx.allocator.free(copy);
            const seen = std.mem.readInt(u16, copy[2..4], .big);
            std.mem.writeInt(u16, copy[2..4], 0, .big);
            const expected = try packet_checksum.pseudoHeaderChecksumIpv6(
                ctx.allocator,
                decoded.packet.source,
                decoded.packet.destination,
                next_header,
                copy,
                0,
            );
            try writeResult(ctx, "ICMP6", seen, expected, true);
        },
        else => try ctx.stdout.print("IPv6 packet not decoded\n", .{}),
    }
}

fn writeIpv6Prefix(
    ctx: *RunCtx,
    source: nz_net.net.Ipv6Address,
    destination: nz_net.net.Ipv6Address,
) error{ OutOfMemory, WriteFailed }!void {
    const source_text = try source.textAlloc(ctx.allocator);
    defer ctx.allocator.free(source_text);
    const destination_text = try destination.textAlloc(ctx.allocator);
    defer ctx.allocator.free(destination_text);
    try ctx.stdout.print("{s}->{s} : ", .{ source_text, destination_text });
}

fn writeTransportPrefix(
    ctx: *RunCtx,
    source: [4]u8,
    destination: [4]u8,
    source_port: u16,
    destination_port: u16,
) error{ OutOfMemory, WriteFailed }!void {
    try ctx.stdout.print("{d}.{d}.{d}.{d}:{d}->{d}.{d}.{d}.{d}:{d} : ", .{
        source[0],      source[1],      source[2],      source[3],      source_port,
        destination[0], destination[1], destination[2], destination[3], destination_port,
    });
}

/// `ok` 或 `{seen}!={expected}`；`newline` 为 true 时收行。
fn writeResult(
    ctx: *RunCtx,
    kind: []const u8,
    seen: u16,
    expected: u16,
    newline: bool,
) error{ OutOfMemory, WriteFailed }!void {
    if (seen == expected) {
        if (newline) {
            try ctx.stdout.print("{s}:ok\n", .{kind});
        } else {
            try ctx.stdout.print("{s}:ok ", .{kind});
        }
    } else {
        if (newline) {
            try ctx.stdout.print("{s}:{d}!={d}\n", .{ kind, seen, expected });
        } else {
            try ctx.stdout.print("{s}:{d}!={d} ", .{ kind, seen, expected });
        }
    }
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(11).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device   device to sniff (default: first ethernet)");
    try buf.writeAll("\n  -f|--filter   pcap filter (subset: host/net/port/tcp/udp/icmp/arp/ether host)");
    try buf.writeAll("\n  -r|--rawip    sniff at IP level (advanced)");
    try buf.writeAll("\n  -i|--ipreas   reassemble IP packets (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

/// 构造带正确 IP/UDP 校验和的帧；`corrupt_last` 翻转最后一个载荷字节。
fn udpFrame(allocator: std.mem.Allocator, corrupt_last: bool) ![]u8 {
    const source = nz_net.net.Ipv4Address.fromBytes(.{ 1, 2, 3, 4 });
    const destination = nz_net.net.Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });
    const udp_bytes = try (nz_net.pkt.UdpDatagram{
        .source_port = 1234,
        .destination_port = 53,
        .length = null,
        .checksum = null,
        .payload = "abc",
    }).encodeWithIpv4Pseudo(allocator, source, destination, .udp);
    defer allocator.free(udp_bytes);
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try packet.encodeWithPayload(allocator, udp_bytes);
    defer allocator.free(ip_bytes);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
    if (corrupt_last) frame[frame.len - 1] ^= 0xFF;
    return frame;
}

// spec `t011_help_parses`
test "t011_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{} };
    const output = try runSniffCsumWith(&t.ctx, &.{"--help"}, &factory, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "rawip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ipreas") != null);
}

// spec `t011_good_udp_ok`：正确 UDP 校验和输出含 ok
test "t011_good_udp_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try udpFrame(t.ctx.allocator, false);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings(
        "1.2.3.4:1234->5.6.7.8:53 : IP:ok UDP:ok\n",
        t.stdoutText(),
    );
}

// spec `t011_bad_udp_shows_both`：错误 UDP 校验和同时出现包内值与期望值
test "t011_bad_udp_shows_both" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try udpFrame(t.ctx.allocator, true);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "UDP:") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "!=") != null);
    // IP 头未受影响，仍为 ok。
    try std.testing.expect(std.mem.indexOf(u8, screen, "IP:ok ") != null);
}

// 解不出的 IP/UDP 打印 not decoded 并继续
test "t011_undecodable_prints_not_decoded" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const short_ip: [10]u8 = @splat(0);
    const ip_frame = try (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(t.ctx.allocator, &short_ip);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{ip_frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings("IP packet not decoded\n", t.stdoutText());
}

// `--rawip` 使用库层 raw-IP 读取层
test "t011_rawip_verifies_checksums" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try udpFrame(t.ctx.allocator, false);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(
        &t.ctx,
        &.{"-r"},
        &factory,
        null,
    );
    try std.testing.expectEqualStrings(
        "1.2.3.4:1234->5.6.7.8:53 : IP:ok UDP:ok\n",
        t.stdoutText(),
    );
}

fn ipv6PseudoHeader(
    buffer: *[40]u8,
    source: nz_net.net.Ipv6Address,
    destination: nz_net.net.Ipv6Address,
    protocol: u8,
    segment_len: u32,
) void {
    @memcpy(buffer[0..16], &source.octets);
    @memcpy(buffer[16..32], &destination.octets);
    std.mem.writeInt(u32, buffer[32..36], segment_len, .big);
    buffer[36] = 0;
    buffer[37] = 0;
    buffer[38] = 0;
    buffer[39] = protocol;
}

fn v6UdpFrame(allocator: std.mem.Allocator) ![]u8 {
    const source = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 1 });
    const destination = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 2 });
    var segment: [11]u8 = @splat(0);
    std.mem.writeInt(u16, segment[0..2], 1234, .big);
    std.mem.writeInt(u16, segment[2..4], 53, .big);
    std.mem.writeInt(u16, segment[4..6], 11, .big);
    @memcpy(segment[8..11], "abc");
    var pseudo: [40]u8 = undefined;
    ipv6PseudoHeader(&pseudo, source, destination, 17, 11);
    var hasher = nz_net.dat.InternetChecksum.init();
    hasher.update(&pseudo);
    hasher.update(&segment);
    std.mem.writeInt(u16, segment[6..8], hasher.finish(), .big);
    const packet = nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = &segment,
    };
    const ip_bytes = try packet.encode(allocator);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
}

fn v6Icmp6Frame(allocator: std.mem.Allocator) ![]u8 {
    const source = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 1 });
    const destination = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 2 });
    var segment: [8]u8 = @splat(0);
    segment[0] = 128; // echo request
    var pseudo: [40]u8 = undefined;
    ipv6PseudoHeader(&pseudo, source, destination, 58, 8);
    var hasher = nz_net.dat.InternetChecksum.init();
    hasher.update(&pseudo);
    hasher.update(&segment);
    std.mem.writeInt(u16, segment[2..4], hasher.finish(), .big);
    const packet = nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = &segment,
    };
    const ip_bytes = try packet.encode(allocator);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x33, 0x33, 0, 0, 0, 0x02 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
}

// IPv6 UDP 校验（IPv6 伪头）
test "t011_good_ipv6_udp_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try v6UdpFrame(t.ctx.allocator);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings(
        "2001:db8::1->2001:db8::2 : UDP:ok\n",
        t.stdoutText(),
    );
}

// IPv6 扩展头链后校验 UDP
test "t011_good_ipv6_extension_udp_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const base = try v6UdpFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(base);
    const eth = try nz_net.pkt.EthernetFrame.decode(base);
    const decoded = try nz_net.pkt.Ipv6Packet.decode(eth.payload);
    var payload: [19]u8 = undefined;
    @memset(&payload, 0);
    payload[0] = 17;
    payload[1] = 1;
    @memcpy(payload[8..], decoded.packet.payload);
    const extended = nz_net.pkt.Ipv6Packet{
        .traffic_class = decoded.packet.traffic_class,
        .flow_label = decoded.packet.flow_label,
        .next_header = 0,
        .hop_limit = decoded.packet.hop_limit,
        .source = decoded.packet.source,
        .destination = decoded.packet.destination,
        .payload = &payload,
    };
    const ip_bytes = try extended.encode(t.ctx.allocator);
    defer t.ctx.allocator.free(ip_bytes);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = eth.frame.destination,
        .source = eth.frame.source,
        .ether_type = .ipv6,
    }).encodeWithPayload(t.ctx.allocator, ip_bytes);
    defer t.ctx.allocator.free(frame);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings(
        "2001:db8::1->2001:db8::2 : UDP:ok\n",
        t.stdoutText(),
    );
}

// IPv6 ICMPv6 校验（IPv6 伪头）
test "t011_good_icmp6_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try v6Icmp6Frame(t.ctx.allocator);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffCsumWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings(
        "2001:db8::1->2001:db8::2 : ICMP6:ok\n",
        t.stdoutText(),
    );
}
