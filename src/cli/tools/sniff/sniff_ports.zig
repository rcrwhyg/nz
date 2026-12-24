//! 工具 8：从流量抽端口（sniff-ports）。
//!
//! 对照 `spec/netwox/sniff/008.md` 与 `tools/000008.c`。实现走 IP 层：
//! 跳过以太网头解析 IPv4；UDP 打印**目的** IP/端口（不校验伪造）；
//! TCP 只认 SYN+ACK，打印**源** IP/端口（扫描类 SYN 忽略）。
//! 输出 `UDP\t{ip}\t{port}` / `TCP\t{ip}\t{port}`。
//!
//! v1 无 IP 重组：只处理首片（`fragment_offset == 0`），后续分片跳过。
//! 非空 `--filter` 走 BPF 子集编译器，不支持表达式显式返回 `Unsupported`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 8 失败。
pub const SniffPortsError = error{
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
pub fn runSniffPorts(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) SniffPortsError![]u8 {
    var factory = sniff_common.SystemChannelFactory{ .ctx = ctx };
    return runSniffPortsWith(ctx, tool_arguments, &factory, failure);
}

/// 注入通道运行（测试/回放）。
pub fn runSniffPortsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    failure: ?*Fail,
) SniffPortsError![]u8 {
    const schema = tool_schemas.tool8Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SniffPortsError.Parse,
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

            var buffer: [65536]u8 = undefined;
            while (true) {
                const received = channel.read(&buffer, 1000) catch break;
                const packet = received orelse {
                    if (channel.ended()) break;
                    continue;
                };
                analyze(ctx, packet) catch return SniffPortsError.Output;
            }
            // 输出已流式写出；返回空串避免外层再补换行。
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 单包分析：以太网 → IPv4 → UDP/TCP。
fn analyze(ctx: *RunCtx, packet: []const u8) error{ OutOfMemory, WriteFailed }!void {
    const decoded_eth = nz_net.pkt.EthernetFrame.decode(packet) catch return;
    if (!decoded_eth.frame.resolvedEtherType().eql(.ipv4)) return;
    const decoded_ip = nz_net.pkt.Ipv4Packet.decode(decoded_eth.payload) catch return;
    // v1 无重组：仅首片（分片后续片没有传输层头）。
    if (decoded_ip.packet.fragment_offset != 0) return;
    const protocol = decoded_ip.packet.resolvedProtocol();
    if (protocol.eql(.udp)) {
        if (decoded_ip.payload.len < 8) return;
        const destination_port = std.mem.readInt(u16, decoded_ip.payload[2..4], .big);
        try writeLine(ctx, "UDP", decoded_ip.packet.destination.octets, destination_port);
    } else if (protocol.eql(.tcp)) {
        const header = nz_net.pkt.TcpHeader.decode(decoded_ip.payload) catch return;
        if (header.syn and header.ack) {
            try writeLine(ctx, "TCP", decoded_ip.packet.source.octets, header.source_port);
        }
    }
}

fn writeLine(
    ctx: *RunCtx,
    kind: []const u8,
    address: [4]u8,
    port: u16,
) error{ OutOfMemory, WriteFailed }!void {
    try ctx.stdout.print("{s}\t{d}.{d}.{d}.{d}\t{d}\n", .{
        kind, address[0], address[1], address[2], address[3], port,
    });
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(8).?;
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

/// 构造 Ethernet + IPv4 + UDP 帧（载荷为空，仅 8 字节 UDP 头）。
fn ipv4UdpFrame(
    allocator: std.mem.Allocator,
    source: [4]u8,
    destination: [4]u8,
    source_port: u16,
    destination_port: u16,
) ![]u8 {
    var udp: [8]u8 = @splat(0);
    std.mem.writeInt(u16, udp[0..2], source_port, .big);
    std.mem.writeInt(u16, udp[2..4], destination_port, .big);
    std.mem.writeInt(u16, udp[4..6], 8, .big);
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = nz_net.net.Ipv4Address.fromBytes(source),
        .destination = nz_net.net.Ipv4Address.fromBytes(destination),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try packet.encodeWithPayload(allocator, &udp);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

/// 构造 Ethernet + IPv4 + TCP 帧（20 字节头、无载荷）。
fn ipv4TcpFrame(
    allocator: std.mem.Allocator,
    source: [4]u8,
    destination: [4]u8,
    source_port: u16,
    destination_port: u16,
    flags: u8,
) ![]u8 {
    var tcp: [20]u8 = @splat(0);
    std.mem.writeInt(u16, tcp[0..2], source_port, .big);
    std.mem.writeInt(u16, tcp[2..4], destination_port, .big);
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = nz_net.net.Ipv4Address.fromBytes(source),
        .destination = nz_net.net.Ipv4Address.fromBytes(destination),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ip_bytes = try packet.encodeWithPayload(allocator, &tcp);
    defer allocator.free(ip_bytes);
    return (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

/// 记录工厂转交给通道的过滤器文本。
const RecordingChannelFactory = struct {
    frames: []const []const u8,
    seen_filter: ?[]const u8 = null,

    pub fn open(
        self: *RecordingChannelFactory,
        device: ?[]const u8,
        filter: ?[]const u8,
    ) nz_net.err.Error!nz_net.net.sniff.FakeSniff {
        _ = device;
        self.seen_filter = filter;
        return nz_net.net.sniff.FakeSniff.fromFrames(self.frames);
    }
};

// 过滤器文本原样交给通道层（真正编译/挂接在 Sniff.open）
test "t008_filter_passed_to_channel" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = RecordingChannelFactory{ .frames = &.{} };
    _ = try runSniffPortsWith(&t.ctx, &.{ "-f", "udp port 53" }, &factory, null);
    try std.testing.expectEqualStrings("udp port 53", factory.seen_filter.?);
}

// spec `t008_help_parses`
test "t008_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{} };
    const output = try runSniffPortsWith(&t.ctx, &.{"--help"}, &factory, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "device") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "filter") != null);
}

// spec `t008_udp_dst`：UDP 到 1.2.3.4:53 打出 UDP 与该 IP/端口
test "t008_udp_dst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv4UdpFrame(t.ctx.allocator, .{ 5, 6, 7, 8 }, .{ 1, 2, 3, 4 }, 1234, 53);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffPortsWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings("UDP\t1.2.3.4\t53\n", t.stdoutText());
}

// spec `t008_tcp_synack_src`：SYN+ACK 打出 TCP 与**源** IP/端口
test "t008_tcp_synack_src" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv4TcpFrame(t.ctx.allocator, .{ 5, 6, 7, 8 }, .{ 1, 2, 3, 4 }, 443, 12345, 0x12);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffPortsWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqualStrings("TCP\t5.6.7.8\t443\n", t.stdoutText());
}

// spec `t008_tcp_syn_ignored`：仅 SYN 无输出行
test "t008_tcp_syn_ignored" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = try ipv4TcpFrame(t.ctx.allocator, .{ 5, 6, 7, 8 }, .{ 1, 2, 3, 4 }, 12345, 443, 0x02);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{frame} };
    _ = try runSniffPortsWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// 非 IPv4 / 截断帧忽略，不崩溃
test "t008_ignores_non_ipv4_and_truncated" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const arp_payload: [28]u8 = @splat(0);
    const arp_frame = try (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .ether_type = .arp,
    }).encodeWithPayload(t.ctx.allocator, &arp_payload);
    var factory = sniff_common.FakeChannelFactory{ .frames = &.{ arp_frame, &[_]u8{ 1, 2, 3 } } };
    _ = try runSniffPortsWith(&t.ctx, &.{}, &factory, null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}
