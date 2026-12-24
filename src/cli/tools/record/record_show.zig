//! 工具 15：显示 record 内容（record-show）。
//!
//! 对照 `spec/netwox/record/015.md` 与 `tools/000015.c`：逐包解码
//! Ethernet/ARP/IPv4/IPv6 以及 UDP/TCP 端口，按 `--hdrencode` 与
//! `--dataencode` 展示原始头/载荷。`--extended` 缺省开启；v1 展开
//! IPv4/UDP/TCP 的附加字段，应用层 DNS/DHCP 解码按 spec 后置。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const dlt_compat = @import("../common/dlt_compat.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EncodeFormat = nz_net.dat.EncodeFormat;
const RecordReader = nz_net.sys.RecordReader;

/// 工具 15 失败。
pub const RecordShowError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读取失败。
    Record,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

const DltKind = dlt_compat.DltKind;

const Options = struct {
    dlt_text: []const u8,
    dlt_kind: DltKind,
    header_encode: EncodeFormat,
    data_encode: EncodeFormat,
    extended: bool,
};

const Transport = union(enum) {
    udp,
    tcp,
    icmp,
    icmp6,
    other: u8,
};

/// 默认入口。
pub fn runRecordShow(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordShowError![]u8 {
    const schema = tool_schemas.tool15Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordShowError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const file_path = values.getString('f').?;
            const dlt_text = values.getString('t') orelse "ether";
            const dlt_kind = dlt_compat.parse(dlt_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{ .field = "dlt", .value = dlt_text },
                    };
                }
                return RecordShowError.Parse;
            };
            const header_text = values.getString('H') orelse "array";
            const header_encode = EncodeFormat.parse(header_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "hdrencode",
                            .value = header_text,
                        },
                    };
                }
                return RecordShowError.Parse;
            };
            const data_text = values.getString('D') orelse "dump";
            const data_encode = EncodeFormat.parse(data_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "dataencode",
                            .value = data_text,
                        },
                    };
                }
                return RecordShowError.Parse;
            };
            const options = Options{
                .dlt_text = dlt_text,
                .dlt_kind = dlt_kind,
                .header_encode = header_encode,
                .data_encode = data_encode,
                .extended = values.getBool('x') orelse true,
            };
            try showRecord(ctx, file_path, options, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn showRecord(
    ctx: *RunCtx,
    file_path: []const u8,
    options: Options,
    failure: ?*Fail,
) RecordShowError!void {
    var reader = RecordReader.open(ctx.io, ctx.allocator, file_path, .mixed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "record",
                        .path = file_path,
                    },
                };
            }
            return RecordShowError.Record;
        },
    };
    defer reader.close();

    var packet_number: u32 = 1;
    while (true) {
        const packet = reader.next() catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .read,
                            .subject = "record",
                            .path = file_path,
                        },
                    };
                }
                return RecordShowError.Record;
            },
        } orelse break;

        renderPacket(ctx, packet_number, packet, options) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WriteFailed => return RecordShowError.Output,
        };
        packet_number = std.math.add(u32, packet_number, 1) catch {
            if (failure) |f| f.* = .{ .overflow = "packet number" };
            return RecordShowError.Record;
        };
    }
}

fn renderPacket(
    ctx: *RunCtx,
    packet_number: u32,
    packet: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    try ctx.stdout.print("Packet {d}: len={d} dlt={s} extended={s}\n", .{
        packet_number,
        packet.len,
        options.dlt_text,
        if (options.extended) "on" else "off",
    });

    switch (options.dlt_kind) {
        .ether => try renderEthernet(ctx, packet, options),
        .raw => try renderRawIp(ctx, packet, options),
        .null, .loop, .ppp, .linux_sll, .opaque_link => try renderEncodedPart(ctx, "Data", packet, options.data_encode),
    }
}

fn renderEthernet(
    ctx: *RunCtx,
    packet: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const decoded = nz_net.pkt.EthernetFrame.decode(packet) catch {
        try ctx.stdout.print("  Ethernet: not decoded\n", .{});
        try renderEncodedPart(ctx, "Data", packet, options.data_encode);
        return;
    };
    const source_text = try decoded.frame.source.textAlloc(ctx.allocator);
    defer ctx.allocator.free(source_text);
    const destination_text = try decoded.frame.destination.textAlloc(ctx.allocator);
    defer ctx.allocator.free(destination_text);
    const ether_type = decoded.frame.ether_type.?;
    try ctx.stdout.print("  Ethernet: src={s} dst={s} type=0x{x:0>4}\n", .{
        source_text,
        destination_text,
        ether_type.asU16(),
    });

    switch (ether_type) {
        .ipv4 => try renderIpv4(ctx, packet, 14, decoded.payload, options),
        .ipv6 => try renderIpv6(ctx, packet, 14, decoded.payload, options),
        .arp => try renderArp(ctx, packet, decoded.payload, options),
        .other => |value| {
            try ctx.stdout.print("  EtherType: 0x{x:0>4} (not decoded)\n", .{value});
            try renderEncodedParts(ctx, packet[0..14], decoded.payload, options);
        },
    }
}

fn renderRawIp(
    ctx: *RunCtx,
    packet: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    if (packet.len == 0) {
        try ctx.stdout.print("  IP: <empty>\n", .{});
        return;
    }
    switch (packet[0] >> 4) {
        4 => try renderIpv4(ctx, packet, 0, packet, options),
        6 => try renderIpv6(ctx, packet, 0, packet, options),
        else => {
            try ctx.stdout.print("  IP: not decoded\n", .{});
            try renderEncodedPart(ctx, "Data", packet, options.data_encode);
        },
    }
}

fn renderIpv4(
    ctx: *RunCtx,
    packet: []const u8,
    link_header_len: usize,
    link_payload: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const decoded = nz_net.pkt.Ipv4Packet.decode(link_payload) catch {
        try ctx.stdout.print("  IPv4: not decoded\n", .{});
        try renderEncodedParts(ctx, packet[0..link_header_len], link_payload, options);
        return;
    };
    const source_text = try decoded.packet.source.textAlloc(ctx.allocator);
    defer ctx.allocator.free(source_text);
    const destination_text = try decoded.packet.destination.textAlloc(ctx.allocator);
    defer ctx.allocator.free(destination_text);
    const protocol = decoded.packet.resolvedProtocol();
    try ctx.stdout.print("  IPv4: src={s} dst={s} proto={s}\n", .{
        source_text,
        destination_text,
        ipv4ProtocolName(protocol),
    });
    if (options.extended) {
        try ctx.stdout.print(
            "  IPv4 fields: ttl={d} ihl={d} total_len={d} id=0x{x:0>4} df={s} mf={s} frag_offset={d}\n",
            .{
                decoded.packet.time_to_live,
                decoded.packet.internet_header_length orelse 5,
                decoded.packet.total_length orelse 0,
                decoded.packet.identification,
                if (decoded.packet.dont_fragment) "1" else "0",
                if (decoded.packet.more_fragments) "1" else "0",
                decoded.packet.fragment_offset,
            },
        );
    }
    const ip_header_len = @as(usize, decoded.packet.internet_header_length orelse 5) * 4;
    const network_header_end = link_header_len + ip_header_len;
    const transport: Transport = switch (protocol) {
        .udp => .udp,
        .tcp => .tcp,
        .icmp => .icmp,
        .other => |number| .{ .other = number },
    };
    try renderTransport(ctx, packet, network_header_end, decoded.payload, transport, options);
}

fn renderIpv6(
    ctx: *RunCtx,
    packet: []const u8,
    link_header_len: usize,
    link_payload: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const decoded = nz_net.pkt.Ipv6Packet.decode(link_payload) catch {
        try ctx.stdout.print("  IPv6: not decoded\n", .{});
        try renderEncodedParts(ctx, packet[0..link_header_len], link_payload, options);
        return;
    };
    const source_text = try decoded.packet.source.textAlloc(ctx.allocator);
    defer ctx.allocator.free(source_text);
    const destination_text = try decoded.packet.destination.textAlloc(ctx.allocator);
    defer ctx.allocator.free(destination_text);
    try ctx.stdout.print("  IPv6: src={s} dst={s} proto={d}\n", .{
        source_text,
        destination_text,
        decoded.packet.next_header,
    });
    if (options.extended) {
        try ctx.stdout.print(
            "  IPv6 fields: hop_limit={d} traffic_class={d} flow_label=0x{x:0>5} payload_len={d}\n",
            .{
                decoded.packet.hop_limit,
                decoded.packet.traffic_class,
                decoded.packet.flow_label,
                decoded.packet.payload_length orelse 0,
            },
        );
    }
    const transport: Transport = switch (decoded.packet.next_header) {
        17 => .udp,
        6 => .tcp,
        58 => .icmp6,
        else => |number| .{ .other = number },
    };
    try renderTransport(
        ctx,
        packet,
        link_header_len + nz_net.pkt.stack_ipv6.wire_len,
        decoded.payload,
        transport,
        options,
    );
}

fn renderArp(
    ctx: *RunCtx,
    packet: []const u8,
    link_payload: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const arp = nz_net.pkt.ArpPacket.decode(link_payload) catch {
        try ctx.stdout.print("  ARP: not decoded\n", .{});
        try renderEncodedParts(ctx, packet[0..14], link_payload, options);
        return;
    };
    const sender_mac = try arp.sender_hardware.textAlloc(ctx.allocator);
    defer ctx.allocator.free(sender_mac);
    const sender_ip = try arp.sender_protocol.textAlloc(ctx.allocator);
    defer ctx.allocator.free(sender_ip);
    const target_mac = try arp.target_hardware.textAlloc(ctx.allocator);
    defer ctx.allocator.free(target_mac);
    const target_ip = try arp.target_protocol.textAlloc(ctx.allocator);
    defer ctx.allocator.free(target_ip);
    const operation = switch (arp.operation) {
        .request => "request",
        .reply => "reply",
        .rarp_request => "rarp_request",
        .rarp_reply => "rarp_reply",
    };
    try ctx.stdout.print(
        "  ARP: op={s} sender_mac={s} sender_ip={s} target_mac={s} target_ip={s}\n",
        .{ operation, sender_mac, sender_ip, target_mac, target_ip },
    );
    const arp_wire_len = nz_net.pkt.stack_arp.wire_len;
    const arp_end = 14 + arp_wire_len;
    try renderEncodedParts(ctx, packet[0..arp_end], link_payload[arp_wire_len..], options);
}

fn renderTransport(
    ctx: *RunCtx,
    packet: []const u8,
    network_header_end: usize,
    transport_payload: []const u8,
    transport: Transport,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    switch (transport) {
        .udp => try renderUdp(ctx, packet, network_header_end, transport_payload, options),
        .tcp => try renderTcp(ctx, packet, network_header_end, transport_payload, options),
        .icmp => {
            try ctx.stdout.print("  ICMP: not decoded\n", .{});
            try renderEncodedParts(ctx, packet[0..network_header_end], transport_payload, options);
        },
        .icmp6 => {
            try ctx.stdout.print("  ICMPv6: not decoded\n", .{});
            try renderEncodedParts(ctx, packet[0..network_header_end], transport_payload, options);
        },
        .other => |number| {
            try ctx.stdout.print("  Protocol: {d} (not decoded)\n", .{number});
            try renderEncodedParts(ctx, packet[0..network_header_end], transport_payload, options);
        },
    }
}

fn renderUdp(
    ctx: *RunCtx,
    packet: []const u8,
    network_header_end: usize,
    transport_payload: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const udp = nz_net.pkt.UdpDatagram.decode(ctx.allocator, transport_payload) catch {
        try ctx.stdout.print("  UDP: not decoded\n", .{});
        try renderEncodedParts(ctx, packet[0..network_header_end], transport_payload, options);
        return;
    };
    defer ctx.allocator.free(@constCast(udp.payload));
    try ctx.stdout.print("  UDP: src={d} dst={d}\n", .{
        udp.source_port,
        udp.destination_port,
    });
    if (options.extended) {
        try ctx.stdout.print("  UDP fields: length={d} checksum=0x{x:0>4}\n", .{
            udp.length orelse 0,
            udp.checksum orelse 0,
        });
    }
    const udp_length: usize = if (udp.length) |length| length else transport_payload.len;
    try renderEncodedParts(
        ctx,
        packet[0 .. network_header_end + 8],
        transport_payload[8..udp_length],
        options,
    );
}

fn renderTcp(
    ctx: *RunCtx,
    packet: []const u8,
    network_header_end: usize,
    transport_payload: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    const tcp = nz_net.pkt.TcpHeader.decode(transport_payload) catch {
        try ctx.stdout.print("  TCP: not decoded\n", .{});
        try renderEncodedParts(ctx, packet[0..network_header_end], transport_payload, options);
        return;
    };
    try ctx.stdout.print("  TCP: src={d} dst={d}\n", .{
        tcp.source_port,
        tcp.destination_port,
    });
    if (options.extended) {
        try ctx.stdout.print(
            "  TCP fields: seq={d} ack={d} offset={d} syn={s} ack_flag={s} fin={s} rst={s} psh={s} urg={s} cwr={s} ece={s} window={d} checksum=0x{x:0>4}\n",
            .{
                tcp.sequence_number,
                tcp.acknowledgement_number,
                tcp.data_offset orelse 5,
                boolDigit(tcp.syn),
                boolDigit(tcp.ack),
                boolDigit(tcp.fin),
                boolDigit(tcp.rst),
                boolDigit(tcp.psh),
                boolDigit(tcp.urg),
                boolDigit(tcp.cwr),
                boolDigit(tcp.ece),
                tcp.window,
                tcp.checksum orelse 0,
            },
        );
    }
    const tcp_header_len = @as(usize, tcp.data_offset orelse 5) * 4;
    try renderEncodedParts(
        ctx,
        packet[0 .. network_header_end + tcp_header_len],
        transport_payload[tcp_header_len..],
        options,
    );
}

fn renderEncodedParts(
    ctx: *RunCtx,
    header: []const u8,
    data: []const u8,
    options: Options,
) error{ OutOfMemory, WriteFailed }!void {
    try renderEncodedPart(ctx, "Header", header, options.header_encode);
    try renderEncodedPart(ctx, "Data", data, options.data_encode);
}

fn renderEncodedPart(
    ctx: *RunCtx,
    label: []const u8,
    bytes: []const u8,
    format: EncodeFormat,
) error{ OutOfMemory, WriteFailed }!void {
    if (format == .nothing) return;
    const encoded = try nz_net.dat.encodeBytes(ctx.allocator, bytes, format);
    defer ctx.allocator.free(encoded);
    if (encoded.len == 0) return;
    if (std.mem.indexOfScalar(u8, encoded, '\n') != null) {
        try ctx.stdout.print("  {s}:\n{s}\n", .{ label, encoded });
    } else {
        try ctx.stdout.print("  {s}: {s}\n", .{ label, encoded });
    }
}

fn ipv4ProtocolName(protocol: nz_net.pkt.Ipv4Protocol) []const u8 {
    return switch (protocol) {
        .icmp => "icmp",
        .tcp => "tcp",
        .udp => "udp",
        .other => "other",
    };
}

fn boolDigit(value: bool) []const u8 {
    return if (value) "1" else "0";
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(15).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--file         read from record file (required)");
    try buf.writeAll("\n  -t|--dlt          dlt type of data stored in record (default: ether)");
    try buf.writeAll("\n  -H|--hdrencode    header encoding type (default: array)");
    try buf.writeAll("\n  -D|--dataencode   data encoding type (default: dump)");
    try buf.writeAll("\n  -x|--extended     display other protocols (default: on)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-show-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeSampleRecord(ctx: *RunCtx, path: []const u8, packet: []const u8) !void {
    var writer = try nz_net.sys.RecordWriter.open(ctx.io, ctx.allocator, path, .pcap, false);
    defer writer.close();
    try writer.write(packet);
}

fn sampleIpv4UdpPacket(allocator: std.mem.Allocator) ![]u8 {
    const packet = nz_net.pkt.EthernetIpv4Udp{
        .ethernet = .{
            .destination = nz_net.net.ethernet.EthernetAddress.fromBytes(.{
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            }),
            .source = nz_net.net.ethernet.EthernetAddress.fromBytes(.{
                0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
            }),
            .ether_type = .ipv4,
        },
        .ipv4 = .{
            .type_of_service = 0,
            .identification = 0x1234,
            .dont_fragment = true,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = .udp,
            .header_checksum = null,
            .source = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
            .destination = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        },
        .udp = .{
            .source_port = 12345,
            .destination_port = 53,
            .length = null,
            .checksum = null,
            .payload = "UNIQUE_TAG",
        },
    };
    return packet.encode(allocator);
}

// spec `t015_help_parses`
test "t015_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordShow(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-show") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "hdrencode") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dataencode") != null);
}

// spec `t015_shows_ipv4_udp_fields`
test "t015_shows_ipv4_udp_fields" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "ipv4udp");
    defer deleteQuietly(t.ctx.io, path);
    const packet = try sampleIpv4UdpPacket(t.ctx.allocator);
    try writeSampleRecord(&t.ctx, path, packet);

    _ = try runRecordShow(&t.ctx, &.{ "-f", path }, null);
    const output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, output, "src=192.168.1.10") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dst=192.168.1.20") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "UDP: src=12345 dst=53") != null);
}

// spec `t015_extended_default_on`
test "t015_extended_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "extended");
    defer deleteQuietly(t.ctx.io, path);
    const packet = try sampleIpv4UdpPacket(t.ctx.allocator);
    try writeSampleRecord(&t.ctx, path, packet);

    const help = try runRecordShow(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, help, "default: on") != null);

    _ = try runRecordShow(&t.ctx, &.{ "-f", path }, null);
    const default_output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, default_output, "extended=on") != null);
    try std.testing.expect(std.mem.indexOf(u8, default_output, "ttl=64") != null);
    const default_end = default_output.len;

    _ = try runRecordShow(&t.ctx, &.{ "-f", path, "+x" }, null);
    const short_output = t.stdoutText()[default_end..];
    try std.testing.expect(std.mem.indexOf(u8, short_output, "extended=off") != null);
    try std.testing.expect(std.mem.indexOf(u8, short_output, "ttl=") == null);
}

// spec `t015_nothing_hides_payload`
test "t015_nothing_hides_payload" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "nothing");
    defer deleteQuietly(t.ctx.io, path);
    const packet = try sampleIpv4UdpPacket(t.ctx.allocator);
    try writeSampleRecord(&t.ctx, path, packet);

    _ = try runRecordShow(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "UNIQUE_TAG") != null);
    const default_end = t.stdoutText().len;

    _ = try runRecordShow(&t.ctx, &.{ "-f", path, "-D", "nothing" }, null);
    const output = t.stdoutText()[default_end..];
    try std.testing.expect(std.mem.indexOf(u8, output, "UNIQUE_TAG") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, "  Data:") == null);
}

test "t015_raw_dlt_decodes_ipv4_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempPath(t.ctx.allocator, "raw");
    defer deleteQuietly(t.ctx.io, path);
    const ethernet_packet = try sampleIpv4UdpPacket(t.ctx.allocator);
    try writeSampleRecord(&t.ctx, path, ethernet_packet[14..]);

    _ = try runRecordShow(&t.ctx, &.{ "-f", path, "-t", "raw" }, null);
    const output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, output, "dlt=raw") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "src=192.168.1.10") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "UDP: src=12345 dst=53") != null);
}

test "t015_invalid_options_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordShowError.Parse,
        runRecordShow(&t.ctx, &.{ "-f", "unused", "-t", "bogus" }, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "bogus") != null);
    try std.testing.expectError(
        RecordShowError.Parse,
        runRecordShow(&t.ctx, &.{ "-f", "unused", "-H", "bogus" }, &failure),
    );
}
