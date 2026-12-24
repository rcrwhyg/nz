//! 工具 10：嗅探并显示网络统计（sniff-stats）。
//!
//! 对照 `spec/netwox/sniff/010.md` 与 `tools/000010.c`：七组计数
//! （LINK/ARP/IP4/IP6/UDP/TCP/ICMP），每组含 count、size 与两级百分比
//! （ARP/IP4/IP6 相对 LINK；UDP/TCP/ICMP 相对 IP4+IP6）。字节数为解完
//! 链路头后的长度（对齐 C）。最多每秒刷新一次（墙钟秒变化）。
//!
//! IPv6 沿扩展头链定位传输层；非以太 DLT 仅计 LINK。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 10 失败。
pub const SniffStatsError = error{
    /// 参数解析失败。
    Parse,
    /// 底层通道或平台不支持（显式拒绝）。
    Unsupported,
    /// 嗅探通道打开失败。
    Channel,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

/// 七组计数（对照 C `t000010_netstat`）。
pub const NetStat = struct {
    count_link: u32 = 0,
    count_arp: u32 = 0,
    count_ip4: u32 = 0,
    count_ip6: u32 = 0,
    count_udp: u32 = 0,
    count_tcp: u32 = 0,
    count_icmp: u32 = 0,
    size_link: u32 = 0,
    size_arp: u32 = 0,
    size_ip4: u32 = 0,
    size_ip6: u32 = 0,
    size_udp: u32 = 0,
    size_tcp: u32 = 0,
    size_icmp: u32 = 0,
};

/// 墙钟秒来源（测试注入假时钟）。
pub const RealClock = struct {
    io: std.Io,

    /// 当前 Unix 秒。
    pub fn nowSeconds(self: *RealClock) u32 {
        const ns = std.Io.Timestamp.now(self.io, .real).nanoseconds;
        if (ns < 0) return 0;
        const seconds = @divFloor(ns, std.time.ns_per_s);
        if (seconds > std.math.maxInt(u32)) return std.math.maxInt(u32);
        return @intCast(seconds);
    }
};

/// 假时钟：按脚本逐次给秒；耗尽后保持最后一个值。
pub const FakeClock = struct {
    /// 秒序列。
    seconds: []const u32,
    index: usize = 0,
    last: u32 = 0,

    /// 下一个秒值。
    pub fn nowSeconds(self: *FakeClock) u32 {
        if (self.index >= self.seconds.len) return self.last;
        const value = self.seconds[self.index];
        self.index += 1;
        self.last = value;
        return value;
    }
};

/// 默认入口：真通道 + 墙钟。
pub fn runSniffStats(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) SniffStatsError![]u8 {
    var factory = sniff_common.SystemChannelFactory{ .ctx = ctx };
    var clock = RealClock{ .io = ctx.io };
    return runSniffStatsWith(ctx, tool_arguments, &factory, &clock, failure);
}

/// 注入通道与时钟运行（测试/回放）。
pub fn runSniffStatsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    clock: anytype,
    failure: ?*Fail,
) SniffStatsError![]u8 {
    const schema = tool_schemas.tool10Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SniffStatsError.Parse,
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

            var stats = NetStat{};
            var last_display_second: u32 = 0;
            var buffer: [65536]u8 = undefined;
            while (true) {
                const received = channel.read(&buffer, 1000) catch break;
                const packet = received orelse {
                    if (channel.ended()) break;
                    continue;
                };
                analyze(channel.dlt(), packet, &stats);
                const now_second = clock.nowSeconds();
                if (now_second > last_display_second) {
                    display(ctx.stdout, &stats) catch return SniffStatsError.Output;
                    last_display_second = now_second;
                }
            }
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 单包归类（对齐 C：size 为解完链路头后的长度）。
fn analyze(dlt: nz_net.net.sniff.Dlt, packet: []const u8, stats: *NetStat) void {
    if (dlt != .ether) {
        stats.count_link +|= 1;
        stats.size_link +|= @intCast(@min(packet.len, std.math.maxInt(u32)));
        return;
    }
    const decoded_eth = nz_net.pkt.EthernetFrame.decode(packet) catch return;
    const size: u32 = @intCast(@min(decoded_eth.payload.len, std.math.maxInt(u32)));
    stats.count_link +|= 1;
    stats.size_link +|= size;

    const ether_type = decoded_eth.frame.resolvedEtherType();
    if (ether_type.eql(.{ .ipv4 = {} })) {
        const decoded_ip = nz_net.pkt.Ipv4Packet.decode(decoded_eth.payload) catch return;
        stats.count_ip4 +|= 1;
        stats.size_ip4 +|= size;
        classifyTransport(decoded_ip.packet.resolvedProtocol().asU8(), stats, size);
        return;
    }
    if (ether_type.eql(.{ .ipv6 = {} })) {
        const decoded_ip = nz_net.pkt.Ipv6Packet.decode(decoded_eth.payload) catch return;
        stats.count_ip6 +|= 1;
        stats.size_ip6 +|= size;
        const upper = nz_net.pkt.locateIpv6UpperLayer(
            decoded_ip.packet.next_header,
            decoded_ip.packet.payload,
        ) catch return;
        classifyTransport(upper.next_protocol, stats, size);
        return;
    }
    if (ether_type.eql(.{ .arp = {} })) {
        stats.count_arp +|= 1;
        stats.size_arp +|= size;
    }
}

fn classifyTransport(protocol: u8, stats: *NetStat, size: u32) void {
    switch (protocol) {
        17 => {
            stats.count_udp +|= 1;
            stats.size_udp +|= size;
        },
        6 => {
            stats.count_tcp +|= 1;
            stats.size_tcp +|= size;
        },
        1, 58 => {
            stats.count_icmp +|= 1;
            stats.size_icmp +|= size;
        },
        else => {},
    }
}

/// 打印统计表（列与累计值对齐 C）。
fn display(writer: *std.Io.Writer, stats: *const NetStat) error{ OutOfMemory, WriteFailed }!void {
    try writer.writeAll("           LINK       ARP       IP4       IP6       UDP       TCP      ICMP\n");
    try writer.print("count {d: >9} {d: >9} {d: >9} {d: >9} {d: >9} {d: >9} {d: >9}\n", .{
        stats.count_link, stats.count_arp, stats.count_ip4,  stats.count_ip6,
        stats.count_udp,  stats.count_tcp, stats.count_icmp,
    });
    try writer.print("size  {d: >9} {d: >9} {d: >9} {d: >9} {d: >9} {d: >9} {d: >9}\n", .{
        stats.size_link, stats.size_arp, stats.size_ip4,  stats.size_ip6,
        stats.size_udp,  stats.size_tcp, stats.size_icmp,
    });
    const ip_count = stats.count_ip4 +| stats.count_ip6;
    try writer.print("c%           {d: >3}     [ {d: >3}       {d: >3}       {d: >3} ]   [ {d: >3}       {d: >3}       {d: >3} ]\n", .{
        100,
        percent(stats.count_arp, stats.count_link),
        percent(stats.count_ip4, stats.count_link),
        percent(stats.count_ip6, stats.count_link),
        percent(stats.count_udp, ip_count),
        percent(stats.count_tcp, ip_count),
        percent(stats.count_icmp, ip_count),
    });
    const ip_size = stats.size_ip4 +| stats.size_ip6;
    try writer.print("s%           {d: >3}     [ {d: >3}       {d: >3}       {d: >3} ]   [ {d: >3}       {d: >3}       {d: >3} ]\n", .{
        100,
        percent(stats.size_arp, stats.size_link),
        percent(stats.size_ip4, stats.size_link),
        percent(stats.size_ip6, stats.size_link),
        percent(stats.size_udp, ip_size),
        percent(stats.size_tcp, ip_size),
        percent(stats.size_icmp, ip_size),
    });
}

fn percent(value: u32, total: u32) u32 {
    if (total == 0) return 0;
    return @intCast(@min(@as(u64, 100) * value / total, std.math.maxInt(u32)));
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(10).?;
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

fn arpFrame(allocator: std.mem.Allocator) ![]u8 {
    const payload = try (nz_net.pkt.ArpPacket{
        .operation = .reply,
        .sender_hardware = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .sender_protocol = nz_net.net.Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }),
        .target_hardware = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .target_protocol = nz_net.net.Ipv4Address.fromBytes(.{ 5, 6, 7, 8 }),
    }).encode(allocator);
    defer allocator.free(payload);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

fn udpFrame(allocator: std.mem.Allocator) ![]u8 {
    const tcp_like_udp: [8]u8 = @splat(0);
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = nz_net.net.Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }),
        .destination = nz_net.net.Ipv4Address.fromBytes(.{ 5, 6, 7, 8 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try packet.encodeWithPayload(allocator, &tcp_like_udp);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

/// 取输出中所有以 `count ` 开头的行数。
fn countRows(text: []const u8) usize {
    var total: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "count ")) total += 1;
    }
    return total;
}

/// 取最后一张 count 表的数值列（LINK ARP IP4 IP6 UDP TCP ICMP）。
fn countValues(text: []const u8) [7]u32 {
    var values: [7]u32 = @splat(0);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "count ")) continue;
        var fields = std.mem.tokenizeAny(u8, line, " ");
        _ = fields.next(); // "count"
        var index: usize = 0;
        while (fields.next()) |field| : (index += 1) {
            if (index >= 7) break;
            values[index] = std.fmt.parseInt(u32, field, 10) catch 0;
        }
    }
    return values;
}

// spec `t010_help_parses`
test "t010_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{} };
    var clock = FakeClock{ .seconds = &.{} };
    const output = try runSniffStatsWith(&t.ctx, &.{"--help"}, &factory, &clock, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "device") != null);
}

// spec `t010_counts_arp_and_udp`：一帧 ARP 与一帧 UDP 后 count 列正确
test "t010_counts_arp_and_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const arp = try arpFrame(t.ctx.allocator);
    const udp = try udpFrame(t.ctx.allocator);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{ arp, udp } };
    // 跨秒刷新两次：最后一张表包含两个包。
    var clock = FakeClock{ .seconds = &.{ 1, 2 } };
    _ = try runSniffStatsWith(&t.ctx, &.{}, &factory, &clock, null);
    const values = countValues(t.stdoutText());
    try std.testing.expectEqual(@as(u32, 2), values[0]); // LINK
    try std.testing.expectEqual(@as(u32, 1), values[1]); // ARP
    try std.testing.expectEqual(@as(u32, 1), values[2]); // IP4
    try std.testing.expectEqual(@as(u32, 1), values[4]); // UDP
}

// spec `t010_refresh_once_per_sec`：同一秒不重复打表，跨秒再打
test "t010_refresh_once_per_sec" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const arp = try arpFrame(t.ctx.allocator);
    {
        var factory = sniff_common.FakeChannelFactory{ .frames = &.{ arp, arp } };
        var clock = FakeClock{ .seconds = &.{ 1, 1 } };
        _ = try runSniffStatsWith(&t.ctx, &.{}, &factory, &clock, null);
        try std.testing.expectEqual(@as(usize, 1), countRows(t.stdoutText()));
    }
    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{ arp, arp } };
    var clock = FakeClock{ .seconds = &.{ 1, 2 } };
    _ = try runSniffStatsWith(&t2.ctx, &.{}, &factory, &clock, null);
    try std.testing.expectEqual(@as(usize, 2), countRows(t2.stdoutText()));
}

// 空统计表的百分比分母为 0 时不崩溃（显式 0）
test "t010_zero_denominator_percent" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u32, 0), percent(0, 0));
    try std.testing.expectEqual(@as(u32, 100), percent(5, 5));
    const stats = NetStat{};
    try display(t.ctx.stdout, &stats);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "c%") != null);
}

fn ipv6UdpFrame(allocator: std.mem.Allocator) ![]u8 {
    const segment: [8]u8 = @splat(0);
    const packet = nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 1 }),
        .destination = nz_net.net.Ipv6Address.fromGroups(.{ 0x2001, 0x00db8, 0, 0, 0, 0, 0, 2 }),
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

// IPv6 按 next header 归入 UDP
test "t010_counts_ipv6_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv6UdpFrame(t.ctx.allocator);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    var clock = FakeClock{ .seconds = &.{1} };
    _ = try runSniffStatsWith(&t.ctx, &.{}, &factory, &clock, null);
    const values = countValues(t.stdoutText());
    try std.testing.expectEqual(@as(u32, 1), values[0]); // LINK
    try std.testing.expectEqual(@as(u32, 1), values[3]); // IP6
    try std.testing.expectEqual(@as(u32, 1), values[4]); // UDP
}

test "t010_counts_ipv6_extension_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const base = try ipv6UdpFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(base);
    const eth = try nz_net.pkt.EthernetFrame.decode(base);
    const decoded = try nz_net.pkt.Ipv6Packet.decode(eth.payload);
    var payload: [16]u8 = undefined;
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
    var clock = FakeClock{ .seconds = &.{1} };
    _ = try runSniffStatsWith(&t.ctx, &.{}, &factory, &clock, null);
    const values = countValues(t.stdoutText());
    try std.testing.expectEqual(@as(u32, 1), values[3]); // IP6
    try std.testing.expectEqual(@as(u32, 1), values[4]); // UDP
}
