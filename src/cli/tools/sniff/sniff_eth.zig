//! 工具 9：嗅探并显示 Ethernet 地址（sniff-eth）。
//!
//! 对照 `spec/netwox/sniff/009.md` 与 `tools/000009.c`：从 ARP / IPv4
//! 推 `{eth}\t{ip}`。网卡 sniff DLT 必须为 `ether`，否则打印不支持并
//! **成功退出**（对齐 C 返回 OK）。
//!
//! IPv4：源侧恒打（跳过全 0 IP）；目的侧跳过以太网广播、
//! `33:33:ff:*` 组播与全 0 IP。ARP：源侧恒打，应答再打目的侧。
//! IPv6 固定头已解码；RARP 仍为已知缺口。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 9 失败。
pub const SniffEthError = error{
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
pub fn runSniffEth(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) SniffEthError![]u8 {
    var factory = sniff_common.SystemChannelFactory{ .ctx = ctx };
    return runSniffEthWith(ctx, tool_arguments, &factory, failure);
}

/// 注入通道运行（测试/回放）。
pub fn runSniffEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    failure: ?*Fail,
) SniffEthError![]u8 {
    const schema = tool_schemas.tool9Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SniffEthError.Parse,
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

            if (channel.dlt() != .ether) {
                // 对照 C：不支持以太网时只打印并成功退出。
                const name = device orelse "(default)";
                ctx.stdout.print("This device ({s}) does not support Ethernet (dlt={s})\n", .{
                    name, channel.dlt().asText(),
                }) catch return SniffEthError.Output;
                return ctx.allocator.dupe(u8, "");
            }

            var buffer: [65536]u8 = undefined;
            while (true) {
                const received = channel.read(&buffer, 1000) catch break;
                const packet = received orelse {
                    if (channel.ended()) break;
                    continue;
                };
                analyze(ctx, packet) catch return SniffEthError.Output;
            }
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 单包分析：以太网头 + IPv4 / ARP。
fn analyze(ctx: *RunCtx, packet: []const u8) error{ OutOfMemory, WriteFailed }!void {
    const decoded_eth = nz_net.pkt.EthernetFrame.decode(packet) catch return;
    const frame = decoded_eth.frame;
    const ether_type = frame.resolvedEtherType();

    if (ether_type.eql(.{ .ipv4 = {} })) {
        const decoded_ip = nz_net.pkt.Ipv4Packet.decode(decoded_eth.payload) catch return;
        if (!isZeroIpv4(decoded_ip.packet.source.octets)) {
            try printMapping(ctx, frame.source, decoded_ip.packet.source.octets);
        }
        if (isBroadcastMac(frame.destination)) return;
        if (isLinkLocalMulticastMac(frame.destination)) return;
        if (isZeroIpv4(decoded_ip.packet.destination.octets)) return;
        try printMapping(ctx, frame.destination, decoded_ip.packet.destination.octets);
        return;
    }
    if (ether_type.eql(.{ .ipv6 = {} })) {
        const decoded_ip = nz_net.pkt.Ipv6Packet.decode(decoded_eth.payload) catch return;
        if (!isZeroIpv6(decoded_ip.packet.source)) {
            try printMappingV6(ctx, frame.source, decoded_ip.packet.source);
        }
        if (isBroadcastMac(frame.destination)) return;
        if (isLinkLocalMulticastMac(frame.destination)) return;
        if (isZeroIpv6(decoded_ip.packet.destination)) return;
        try printMappingV6(ctx, frame.destination, decoded_ip.packet.destination);
        return;
    }
    if (ether_type.eql(.{ .arp = {} }) or ether_type.asU16() == 0x8035) {
        const arp = nz_net.pkt.ArpPacket.decode(decoded_eth.payload) catch return;
        try printMapping(ctx, arp.sender_hardware, arp.sender_protocol.octets);
        const is_rarp = ether_type.asU16() == 0x8035;
        if ((!is_rarp and arp.operation == .reply) or
            (is_rarp and arp.operation == .rarp_reply))
        {
            try printMapping(ctx, arp.target_hardware, arp.target_protocol.octets);
        }
    }
}

fn printMapping(
    ctx: *RunCtx,
    mac: nz_net.net.EthernetAddress,
    ip: [4]u8,
) error{ OutOfMemory, WriteFailed }!void {
    try ctx.stdout.print(
        "{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}\t{d}.{d}.{d}.{d}\n",
        .{
            mac.octets[0], mac.octets[1], mac.octets[2],
            mac.octets[3], mac.octets[4], mac.octets[5],
            ip[0],         ip[1],         ip[2],
            ip[3],
        },
    );
}

fn printMappingV6(
    ctx: *RunCtx,
    mac: nz_net.net.EthernetAddress,
    address: nz_net.net.Ipv6Address,
) error{ OutOfMemory, WriteFailed }!void {
    const text = try address.textAlloc(ctx.allocator);
    defer ctx.allocator.free(text);
    try ctx.stdout.print(
        "{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}\t{s}\n",
        .{
            mac.octets[0], mac.octets[1], mac.octets[2],
            mac.octets[3], mac.octets[4], mac.octets[5],
            text,
        },
    );
}

fn isZeroIpv6(address: nz_net.net.Ipv6Address) bool {
    for (address.octets) |octet| {
        if (octet != 0) return false;
    }
    return true;
}

fn isZeroIpv4(octets: [4]u8) bool {
    return octets[0] == 0 and octets[1] == 0 and octets[2] == 0 and octets[3] == 0;
}

fn isBroadcastMac(mac: nz_net.net.EthernetAddress) bool {
    for (mac.octets) |octet| {
        if (octet != 0xff) return false;
    }
    return true;
}

fn isLinkLocalMulticastMac(mac: nz_net.net.EthernetAddress) bool {
    return mac.octets[0] == 0x33 and mac.octets[1] == 0x33 and mac.octets[2] == 0xff;
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(9).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device   device to sniff (default: first ethernet)");
    try buf.writeAll("\n  -f|--filter   pcap filter (subset: host/net/port/tcp/udp/icmp/arp/ether host)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn ipv4Frame(
    allocator: std.mem.Allocator,
    source_mac: [6]u8,
    destination_mac: [6]u8,
    source_ip: [4]u8,
    destination_ip: [4]u8,
) ![]u8 {
    const payload: [4]u8 = @splat(0);
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = nz_net.net.Ipv4Address.fromBytes(source_ip),
        .destination = nz_net.net.Ipv4Address.fromBytes(destination_ip),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try packet.encodeWithPayload(allocator, &payload);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(destination_mac),
        .source = nz_net.net.EthernetAddress.fromBytes(source_mac),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

fn arpFrame(
    allocator: std.mem.Allocator,
    operation: nz_net.pkt.ArpOperation,
    sender_mac: [6]u8,
    sender_ip: [4]u8,
    target_mac: [6]u8,
    target_ip: [4]u8,
) ![]u8 {
    const payload = try (nz_net.pkt.ArpPacket{
        .operation = operation,
        .sender_hardware = nz_net.net.EthernetAddress.fromBytes(sender_mac),
        .sender_protocol = nz_net.net.Ipv4Address.fromBytes(sender_ip),
        .target_hardware = nz_net.net.EthernetAddress.fromBytes(target_mac),
        .target_protocol = nz_net.net.Ipv4Address.fromBytes(target_ip),
    }).encode(allocator);
    defer allocator.free(payload);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(target_mac),
        .source = nz_net.net.EthernetAddress.fromBytes(sender_mac),
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

fn rarpFrame(
    allocator: std.mem.Allocator,
    operation: nz_net.pkt.ArpOperation,
    sender_mac: [6]u8,
    sender_ip: [4]u8,
    target_mac: [6]u8,
    target_ip: [4]u8,
) ![]u8 {
    const payload = try (nz_net.pkt.ArpPacket{
        .operation = operation,
        .sender_hardware = nz_net.net.EthernetAddress.fromBytes(sender_mac),
        .sender_protocol = nz_net.net.Ipv4Address.fromBytes(sender_ip),
        .target_hardware = nz_net.net.EthernetAddress.fromBytes(target_mac),
        .target_protocol = nz_net.net.Ipv4Address.fromBytes(target_ip),
    }).encode(allocator);
    defer allocator.free(payload);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(target_mac),
        .source = nz_net.net.EthernetAddress.fromBytes(sender_mac),
        .ether_type = .{ .other = 0x8035 },
    }).encodeWithPayload(allocator, payload);
}

// spec `t009_help_parses`
test "t009_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{} };
    const output = try runSniffEthWith(&t.ctx, &.{"--help"}, &factory, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "device") != null);
}

// spec `t009_ip4_src_mapping`：单播 IPv4 打出源 MAC 与源 IP
test "t009_ip4_src_mapping" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv4Frame(
        t.ctx.allocator,
        .{ 0x02, 0, 0, 0, 0, 0x02 },
        .{ 0x02, 0, 0, 0, 0, 0x01 },
        .{ 1, 2, 3, 4 },
        .{ 5, 6, 7, 8 },
    );
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "02:00:00:00:00:02\t1.2.3.4\n") != null);
    // 单播目的也打出。
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "02:00:00:00:00:01\t5.6.7.8\n") != null);
}

// spec `t009_skip_broadcast_dst`：目的广播不打目的侧
test "t009_skip_broadcast_dst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv4Frame(
        t.ctx.allocator,
        .{ 0x02, 0, 0, 0, 0, 0x02 },
        .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .{ 1, 2, 3, 4 },
        .{ 5, 6, 7, 8 },
    );
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "02:00:00:00:00:02\t1.2.3.4\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "5.6.7.8") == null);
}

// spec `t009_arp_reply_both_sides`：ARP 应答两行
test "t009_arp_reply_both_sides" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try arpFrame(
        t.ctx.allocator,
        .reply,
        .{ 0x02, 0, 0, 0, 0, 0x02 },
        .{ 1, 2, 3, 4 },
        .{ 0x02, 0, 0, 0, 0, 0x01 },
        .{ 5, 6, 7, 8 },
    );
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:02\t1.2.3.4\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:01\t5.6.7.8\n") != null);
}

// RARP 应答同样输出源/目的映射
test "t009_rarp_reply_both_sides" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try rarpFrame(
        t.ctx.allocator,
        .rarp_reply,
        .{ 0x02, 0, 0, 0, 0, 0x02 },
        .{ 1, 2, 3, 4 },
        .{ 0x02, 0, 0, 0, 0, 0x01 },
        .{ 5, 6, 7, 8 },
    );
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:02\t1.2.3.4\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:01\t5.6.7.8\n") != null);
}

// spec `t009_non_ether_ok_exit`：假 raw 通道打印不支持且成功退出
test "t009_non_ether_ok_exit" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = sniff_common.FakeChannelFactory{
        .frames = &.{},
        .dlt_type = .raw,
    };
    const output = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "does not support Ethernet") != null);
}

fn ipv6Frame(
    allocator: std.mem.Allocator,
    source_mac: [6]u8,
    destination_mac: [6]u8,
) ![]u8 {
    const packet = nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 59, // no next header
        .hop_limit = 64,
        .source = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 1 }),
        .destination = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 2 }),
        .payload = &.{},
    };
    const ip_bytes = try packet.encode(allocator);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(destination_mac),
        .source = nz_net.net.EthernetAddress.fromBytes(source_mac),
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
}

// IPv6：打出源/目的 MAC 与 IPv6 文本
test "t009_ipv6_mapping" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv6Frame(
        t.ctx.allocator,
        .{ 0x02, 0, 0, 0, 0, 0x02 },
        .{ 0x02, 0, 0, 0, 0, 0x01 },
    );
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffEthWith(&t.ctx, &.{}, &factory, null);
    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:02\t2001:db8::1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "02:00:00:00:00:01\t2001:db8::2\n") != null);
}
