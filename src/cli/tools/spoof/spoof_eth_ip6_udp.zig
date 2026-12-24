//! 工具 141：发送 Ethernet + IPv6 + UDP 报文（spoof-eth-ip6-udp）。
//!
//! 对照 `spec/netwox/spoof/141.md` 与 `tools/000141.c`：复用 IPv6 公共
//! 头参数；UDP 自动计算 IPv6 伪头校验和，存在扩展链时把末层 next
//! header 强制写为 UDP。任一高级字段显式出现后按字面重装。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");
const spoof_common = @import("../common/spoof_common.zig");
const ipv6_common = @import("spoof_ip6_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;

const default_udp_src: u16 = 1234;
const default_udp_dst: u16 = 80;

/// 工具 141 失败。
pub const SpoofEthIp6UdpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// Ethernet/IPv6/UDP 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    header: ipv6_common.HeaderOptions,
    udp_source_port: u16,
    udp_destination_port: u16,
    udp_data: []u8,
    udp_length_override: ?u16,
    udp_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.header.hasHeaderOverrides() or
            self.udp_length_override != null or
            self.udp_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const parse_keys = ipv6_common.ParseKeys{
    .device = 'd',
    .eth_src = 'a',
    .eth_dst = 'b',
    .eth_type = 'r',
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp6Udp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.udp_data);

            const device_name: []const u8 = options.header.device orelse blk: {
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
                            return SpoofEthIp6UdpError.Channel;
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
                        return SpoofEthIp6UdpError.Unsupported;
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
                        return SpoofEthIp6UdpError.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthIp6UdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp6UdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer options.header.deinit(ctx.allocator);
            defer ctx.allocator.free(options.udp_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6UdpError!ParseOutcome {
    const schema = tool_schemas.tool141Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp6UdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            var header = try ipv6_common.parseHeaderOptions(
                ctx,
                values,
                parse_keys,
                failure,
            );
            errdefer header.deinit(ctx.allocator);

            const udp_source_port = try parsePortOption(
                values,
                'o',
                "udp-src",
                default_udp_src,
                failure,
            );
            const udp_destination_port = try parsePortOption(
                values,
                'p',
                "udp-dst",
                default_udp_dst,
                failure,
            );
            const data_text = values.getString('q') orelse "";
            const udp_data = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "udp-data", data_text);
                    return SpoofEthIp6UdpError.Parse;
                },
            };
            errdefer ctx.allocator.free(udp_data);

            return .{ .options = .{
                .header = header,
                .udp_source_port = udp_source_port,
                .udp_destination_port = udp_destination_port,
                .udp_data = udp_data,
                .udp_length_override = try parseOptionalU16(
                    values,
                    's',
                    "udp-len",
                    failure,
                ),
                .udp_checksum_override = try parseOptionalU16(
                    values,
                    't',
                    "udp-checksum",
                    failure,
                ),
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
) SpoofEthIp6UdpError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SpoofEthIp6UdpError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalU16(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SpoofEthIp6UdpError!?u16 {
    if (!values.isset(key)) return null;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SpoofEthIp6UdpError.Parse;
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

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp6UdpError!void {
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
        return SpoofEthIp6UdpError.InvalidDlt;
    }

    const packet = try buildPacket(ctx, options, failure);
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
            return SpoofEthIp6UdpError.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SpoofEthIp6UdpError![]u8 {
    const initial_udp = UdpDatagram{
        .source_port = options.udp_source_port,
        .destination_port = options.udp_destination_port,
        .length = null,
        .checksum = null,
        .payload = options.udp_data,
    };
    const initial_udp_bytes = initial_udp.encodeWithIpv6Pseudo(
        ctx.allocator,
        options.header.source,
        options.header.destination,
        17,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    defer ctx.allocator.free(initial_udp_bytes);

    var mutable_header = options.header;
    const initial_packet = ipv6_common.encodeLinkPacket(
        ctx.allocator,
        &mutable_header,
        initial_udp_bytes,
        17,
        failure,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Encode => return SpoofEthIp6UdpError.Encode,
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_frame = EthernetFrame.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    const decoded_ip = Ipv6Packet.decode(decoded_frame.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    if (upper.next_protocol != 17) {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    }

    const decoded_udp = UdpDatagram.decode(
        ctx.allocator,
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    defer ctx.allocator.free(@constCast(decoded_udp.payload));

    var final_udp = decoded_udp;
    final_udp.payload = options.udp_data;
    if (options.udp_length_override) |value| final_udp.length = value;
    if (options.udp_checksum_override) |value| final_udp.checksum = value;
    const final_udp_bytes = final_udp.encodeWithIpv6Pseudo(
        ctx.allocator,
        decoded_ip.packet.source,
        decoded_ip.packet.destination,
        17,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    defer ctx.allocator.free(final_udp_bytes);

    const final_payload = ctx.allocator.alloc(
        u8,
        upper.payload_offset + final_udp_bytes.len,
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(final_payload);
    @memcpy(final_payload[0..upper.payload_offset], decoded_ip.payload[0..upper.payload_offset]);
    @memcpy(final_payload[upper.payload_offset..], final_udp_bytes);

    var final_ip = decoded_ip.packet;
    final_ip.payload = final_payload;
    if (options.header.payload_length_override) |value| {
        final_ip.payload_length = value;
    }
    const final_ip_bytes = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    defer ctx.allocator.free(final_ip_bytes);

    var final_frame = decoded_frame.frame;
    if (options.header.eth_type_override) |value| {
        final_frame.ether_type = EthernetType.fromU16(value);
    }
    const final_packet = final_frame.encodeWithPayload(
        ctx.allocator,
        final_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6UdpError.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp6UdpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6UdpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6UdpError.Output;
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
    const ether_type = frame.resolvedEtherType();
    try spoof_common.writeEthernetArray(
        allocator,
        output,
        frame.source,
        frame.destination,
        ether_type.asU16(),
    );
    if (!ether_type.eql(.ipv6)) {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
        return;
    }

    const decoded_ip = Ipv6Packet.decode(decoded_frame.payload) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_frame.payload);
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
    if (upper.next_protocol != 17) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }
    const udp = UdpDatagram.decode(
        allocator,
        decoded_ip.payload[upper.payload_offset..],
    ) catch {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    };
    defer allocator.free(@constCast(udp.payload));
    try spoof_common.writeUdpArray(allocator, output, .{
        .source_port = udp.source_port,
        .destination_port = udp.destination_port,
        .length = udp.length orelse 0,
        .checksum = udp.checksum orelse 0,
    });
    try spoof_common.writeRawDump(allocator, output, udp.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(141).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device          device for spoof");
    try buf.writeAll("\n  -a|--eth-src         Ethernet src");
    try buf.writeAll("\n  -b|--eth-dst         Ethernet dst");
    try buf.writeAll("\n  -c|--ip6-trafficclass IPv6 traffic class (default: 0)");
    try buf.writeAll("\n  -l|--ip6-flowlabel   IPv6 flow label (default: 0)");
    try buf.writeAll("\n  -f|--ip6-protocol    IPv6 next header (default: 0)");
    try buf.writeAll("\n  -g|--ip6-ttl         IPv6 hop limit (default: 0)");
    try buf.writeAll("\n  -h|--ip6-src         IPv6 source (default: ::)");
    try buf.writeAll("\n  -i|--ip6-dst         IPv6 destination (default: ::)");
    try buf.writeAll("\n  -j|--ip6-exts        extension protocol + bytes in mixed syntax");
    try buf.writeAll("\n  -o|--udp-src         UDP source port (default: 1234)");
    try buf.writeAll("\n  -p|--udp-dst         UDP destination port (default: 80)");
    try buf.writeAll("\n  -q|--udp-data        UDP payload in mixed syntax");
    try buf.writeAll("\n  -r|--eth-type        Ethernet type (advanced, example: 2048)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    try buf.writeAll("\n  -s|--udp-len         UDP length (advanced)");
    try buf.writeAll("\n  -t|--udp-checksum    UDP checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

// spec `t141_help_parses`
test "t141_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp6UdpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip6-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--udp-dst") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--udp-checksum") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t141_udp6`
test "t141_udp6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6UdpWith(
        &t.ctx,
        &.{
            "--ip6-src",  "2001:db8::10",
            "--ip6-dst",  "2001:db8::20",
            "--ip6-ttl",  "64",
            "--udp-src",  "12345",
            "--udp-dst",  "53",
            "--udp-data", "'hello'",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u16, 0x86DD), frame.frame.ether_type.?.asU16());
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 17), ip.packet.next_header);
    try std.testing.expectEqual(@as(u16, 13), ip.packet.payload_length.?);
    try std.testing.expectEqual(@as(u8, 64), ip.packet.hop_limit);

    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 12345), udp.source_port);
    try std.testing.expectEqual(@as(u16, 53), udp.destination_port);
    try std.testing.expectEqualStrings("hello", udp.payload);
    const expected_checksum = try nz_net.pkt.checksum.pseudoHeaderChecksumIpv6(
        t.ctx.allocator,
        ip.packet.source,
        ip.packet.destination,
        17,
        ip.payload,
        6,
    );
    try std.testing.expectEqual(expected_checksum, udp.checksum.?);
}

// spec `t141_literal_udp_checksum`
test "t141_literal_udp_checksum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6UdpWith(
        &t.ctx,
        &.{ "--udp-dst", "53", "--udp-checksum", "4660" },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv6Packet.decode(frame.payload);
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(?u16, 4660), udp.checksum);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t141_ipv6_extension_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6UdpWith(
        &t.ctx,
        &.{
            "--ip6-exts", "003b01000000000000",
            "--udp-dst",  "53",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.next_header);
    const upper = try nz_net.pkt.locateIpv6UpperLayer(
        ip.packet.next_header,
        ip.payload,
    );
    try std.testing.expectEqual(@as(u8, 17), upper.next_protocol);
    try std.testing.expectEqual(@as(usize, 8), upper.payload_offset);
    try std.testing.expectEqual(@as(u8, 17), ip.payload[0]);
    const udp = try UdpDatagram.decode(
        t.ctx.allocator,
        ip.payload[upper.payload_offset..],
    );
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 53), udp.destination_port);
    const expected_checksum = try nz_net.pkt.checksum.pseudoHeaderChecksumIpv6(
        t.ctx.allocator,
        ip.packet.source,
        ip.packet.destination,
        17,
        ip.payload[upper.payload_offset..],
        6,
    );
    try std.testing.expectEqual(expected_checksum, udp.checksum.?);
}

test "t141_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp6UdpWith(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp6UdpError.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t141_advanced_literals" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6UdpWith(
        &t.ctx,
        &.{
            "--eth-type",          "4660",
            "--ip6-payloadlength", "100",
            "--udp-len",           "20",
            "--udp-checksum",      "4660",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u16, 4660), std.mem.readInt(u16, packet[12..14], .big));
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[18..20], .big));
    const udp_offset = 14 + 40;
    try std.testing.expectEqual(@as(u16, 20), std.mem.readInt(u16, packet[udp_offset + 4 ..][0..2], .big));
    try std.testing.expectEqual(@as(u16, 4660), std.mem.readInt(u16, packet[udp_offset + 6 ..][0..2], .big));
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t141_invalid_fields_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofEthIp6UdpError.Parse,
        runSpoofEthIp6UdpWith(&t.ctx, &.{ "--udp-dst", "70000" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6UdpError.Encode,
        runSpoofEthIp6UdpWith(&t.ctx, &.{ "--ip6-exts", "003b01000000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
