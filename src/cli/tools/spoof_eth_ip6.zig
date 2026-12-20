//! 工具 140：发送 Ethernet + IPv6 报文（spoof-eth-ip6）。
//!
//! 对照 `spec/netwox/spoof/140.md` 与 `tools/000140.c`：DLT 必须为 ether；
//! 基础组包由 `EthernetFrame` 与 `Ipv6Packet` 完成，固定头自动填 IPv6
//! ethertype 与 payload length。`--ip6-exts` 的输入首字节为固定头
//! next header，其余字节作为不透明扩展载荷。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const sniff_common = @import("sniff_common.zig");
const spoof_common = @import("spoof_common.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;

/// 工具 140 失败。
pub const SpoofEthIp6Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    NotImplemented,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// IPv6/Ethernet 组帧或扩展载荷处理失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    eth_src: EthernetAddress,
    eth_dst: EthernetAddress,
    eth_type_override: ?u16,
    ipv6_traffic_class: u8,
    ipv6_flow_label: u20,
    ipv6_protocol: u8,
    ipv6_hop_limit: u8,
    ipv6_source: Ipv6Address,
    ipv6_destination: Ipv6Address,
    ipv6_exts_input: []u8,
    ipv6_exts_set: bool,
    ipv6_data: []u8,
    ipv6_payload_length_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.eth_type_override != null or
            self.ipv6_payload_length_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthIp6(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv6_exts_input);
            defer ctx.allocator.free(options.ipv6_data);

            const device_name: []const u8 = options.device orelse blk: {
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
                            return SpoofEthIp6Error.Channel;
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
                        return SpoofEthIp6Error.NotImplemented;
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
                        return SpoofEthIp6Error.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthIp6With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthIp6Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv6_exts_input);
            defer ctx.allocator.free(options.ipv6_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthIp6Error!ParseOutcome {
    const schema = tool_schemas.tool140Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthIp6Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const device = if (values.isset('d')) values.getString('d').? else null;
            const eth_src = try parseEthernetOption(
                values,
                'a',
                "eth-src",
                spoof_common.default_eth_src,
                failure,
            );
            const eth_dst = try parseEthernetOption(
                values,
                'b',
                "eth-dst",
                spoof_common.default_eth_dst,
                failure,
            );
            const eth_type_override = try parseOptionalU16(
                values,
                'm',
                "eth-type",
                failure,
            );
            const ipv6_traffic_class = try parseU8Default(
                values,
                'c',
                "ip6-trafficclass",
                0,
                failure,
            );
            const flow_label_raw = values.getU32('l') orelse 0;
            if (flow_label_raw > 0xFFFFF) {
                setInvalid(failure, "ip6-flowlabel", "expected 0-1048575");
                return SpoofEthIp6Error.Parse;
            }
            const ipv6_protocol = try parseU8Default(
                values,
                'f',
                "ip6-protocol",
                0,
                failure,
            );
            const ipv6_hop_limit = try parseU8Default(
                values,
                'g',
                "ip6-ttl",
                0,
                failure,
            );
            const ipv6_payload_length_override = try parseOptionalU16(
                values,
                'e',
                "ip6-payloadlength",
                failure,
            );
            const ipv6_source = try parseIpv6Option(
                values,
                'h',
                "ip6-src",
                Ipv6Address.zero(),
                failure,
            );
            const ipv6_destination = try parseIpv6Option(
                values,
                'i',
                "ip6-dst",
                Ipv6Address.zero(),
                failure,
            );

            const ipv6_exts_set = values.isset('j');
            const exts_text = values.getString('j') orelse "";
            const ipv6_exts_input = nz_net.dat.decodeInput(
                ctx.allocator,
                exts_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "ip6-exts", exts_text);
                    return SpoofEthIp6Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv6_exts_input);

            const data_text = values.getString('k') orelse "";
            const ipv6_data = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "ip6-data", data_text);
                    return SpoofEthIp6Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv6_data);

            return .{ .options = .{
                .device = device,
                .eth_src = eth_src,
                .eth_dst = eth_dst,
                .eth_type_override = eth_type_override,
                .ipv6_traffic_class = ipv6_traffic_class,
                .ipv6_flow_label = @intCast(flow_label_raw),
                .ipv6_protocol = ipv6_protocol,
                .ipv6_hop_limit = ipv6_hop_limit,
                .ipv6_source = ipv6_source,
                .ipv6_destination = ipv6_destination,
                .ipv6_exts_input = ipv6_exts_input,
                .ipv6_exts_set = ipv6_exts_set,
                .ipv6_data = ipv6_data,
                .ipv6_payload_length_override = ipv6_payload_length_override,
            } };
        },
    }
}

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) SpoofEthIp6Error!EthernetAddress {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SpoofEthIp6Error.Parse;
    };
}

fn parseIpv6Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv6Address,
    failure: ?*Fail,
) SpoofEthIp6Error!Ipv6Address {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return Ipv6Address.parse(text) catch {
        setInvalid(failure, field, text);
        return SpoofEthIp6Error.Parse;
    };
}

fn parseU8Default(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u8,
    failure: ?*Fail,
) SpoofEthIp6Error!u8 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u8)) {
        setInvalid(failure, field, "expected 0-255");
        return SpoofEthIp6Error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalU16(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SpoofEthIp6Error!?u16 {
    if (!values.isset(key)) return null;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SpoofEthIp6Error.Parse;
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
) SpoofEthIp6Error!void {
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
        return SpoofEthIp6Error.InvalidDlt;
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
            return SpoofEthIp6Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SpoofEthIp6Error![]u8 {
    const next_header = if (options.ipv6_exts_set) blk: {
        if (options.ipv6_exts_input.len == 0) {
            if (failure) |f| f.* = .{ .operation_failed = "ip6exts" };
            return SpoofEthIp6Error.Encode;
        }
        break :blk options.ipv6_exts_input[0];
    } else options.ipv6_protocol;
    const extension_bytes = if (options.ipv6_exts_set)
        options.ipv6_exts_input[1..]
    else
        &.{};
    if (extension_bytes.len % 4 != 0) {
        if (failure) |f| f.* = .{ .operation_failed = "ip6exts alignment" };
        return SpoofEthIp6Error.Encode;
    }

    const payload = ctx.allocator.alloc(
        u8,
        extension_bytes.len + options.ipv6_data.len,
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(payload);
    @memcpy(payload[0..extension_bytes.len], extension_bytes);
    @memcpy(payload[extension_bytes.len..], options.ipv6_data);

    const initial_ip = Ipv6Packet{
        .traffic_class = options.ipv6_traffic_class,
        .flow_label = options.ipv6_flow_label,
        .next_header = next_header,
        .hop_limit = options.ipv6_hop_limit,
        .source = options.ipv6_source,
        .destination = options.ipv6_destination,
        .payload = payload,
        .payload_length = null,
    };
    const initial_ip_bytes = initial_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };
    defer ctx.allocator.free(initial_ip_bytes);

    const initial_frame = EthernetFrame{
        .destination = options.eth_dst,
        .source = options.eth_src,
        .ether_type = .ipv6,
    };
    const initial_packet = initial_frame.encodeWithPayload(
        ctx.allocator,
        initial_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_packet;
    errdefer ctx.allocator.free(initial_packet);

    const decoded_frame = EthernetFrame.decode(initial_packet) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };
    const decoded_ip = Ipv6Packet.decode(decoded_frame.payload) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };

    var final_ip = decoded_ip.packet;
    if (options.ipv6_payload_length_override) |value| {
        final_ip.payload_length = value;
    }
    const final_ip_bytes = final_ip.encode(ctx.allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };
    defer ctx.allocator.free(final_ip_bytes);

    var final_frame = decoded_frame.frame;
    if (options.eth_type_override) |value| {
        final_frame.ether_type = EthernetType.fromU16(value);
    }
    const final_packet = final_frame.encodeWithPayload(
        ctx.allocator,
        final_ip_bytes,
    ) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthIp6Error.Encode;
    };
    ctx.allocator.free(initial_packet);
    return final_packet;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofEthIp6Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthIp6Error.Output;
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
    try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(140).?;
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
    try buf.writeAll("\n  -k|--ip6-data        payload in mixed syntax");
    try buf.writeAll("\n  -m|--eth-type        Ethernet type (advanced, example: 2048)");
    try buf.writeAll("\n  -e|--ip6-payloadlength IPv6 payload length (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");

// spec `t140_help_parses`
test "t140_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthIp6With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-ip6") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip6-data") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--eth-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip6-payloadlength") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t140_ipv6_ethertype`
test "t140_ipv6_ethertype" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6With(
        &t.ctx,
        &.{ "--ip6-dst", "2001:db8::1" },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u16, 0x86DD), frame.frame.ether_type.?.asU16());
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.next_header);
    try std.testing.expectEqual(@as(u8, 0), ip.packet.hop_limit);
    try std.testing.expect(ip.packet.source.eql(Ipv6Address.zero()));
    const destination_text = try ip.packet.destination.textAlloc(t.ctx.allocator);
    defer t.ctx.allocator.free(destination_text);
    try std.testing.expectEqualStrings("2001:db8::1", destination_text);
}

// spec `t140_non_ether_fails`
test "t140_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthIp6With(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthIp6Error.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t140_fields_data_and_extension_protocol" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6With(
        &t.ctx,
        &.{
            "--eth-src",          "2:3:4:5:6:7",
            "--eth-dst",          "8:9:a:b:c:d",
            "--ip6-trafficclass", "129",
            "--ip6-flowlabel",    "1234",
            "--ip6-protocol",     "17",
            "--ip6-ttl",          "65",
            "--ip6-src",          "2001:db8::10",
            "--ip6-dst",          "2001:db8::20",
            "--ip6-exts",         "2b06000000",
            "--ip6-data",         "'hello'",
        },
        &channel,
        null,
    );
    const frame = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 2, 3, 4, 5, 6, 7 },
        &frame.frame.source.octets,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 8, 9, 0x0a, 0x0b, 0x0c, 0x0d },
        &frame.frame.destination.octets,
    );
    const ip = try Ipv6Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 129), ip.packet.traffic_class);
    try std.testing.expectEqual(@as(u20, 1234), ip.packet.flow_label);
    try std.testing.expectEqual(@as(u8, 43), ip.packet.next_header);
    try std.testing.expectEqual(@as(u8, 65), ip.packet.hop_limit);
    try std.testing.expectEqual(@as(u16, 9), ip.packet.payload_length.?);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x06, 0, 0, 0, 'h', 'e', 'l', 'l', 'o' },
        ip.payload,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "source: 2001:db8::10") != null);
}

test "t140_advanced_literal_without_recompute" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthIp6With(
        &t.ctx,
        &.{
            "--eth-type",          "4660",
            "--ip6-payloadlength", "100",
            "--ip6-data",          "'abc'",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u16, 4660), std.mem.readInt(u16, packet[12..14], .big));
    try std.testing.expectEqual(@as(u16, 100), std.mem.readInt(u16, packet[18..20], .big));
    try std.testing.expectEqualStrings("abc", packet[14 + 40 ..]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t140_invalid_fields_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    try std.testing.expectError(
        SpoofEthIp6Error.Parse,
        runSpoofEthIp6With(&t.ctx, &.{ "--ip6-flowlabel", "1048576" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6Error.Parse,
        runSpoofEthIp6With(&t.ctx, &.{ "--ip6-trafficclass", "256" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6Error.Parse,
        runSpoofEthIp6With(&t.ctx, &.{ "--ip6-exts", "zz" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofEthIp6Error.Encode,
        runSpoofEthIp6With(&t.ctx, &.{ "--ip6-exts", "2b060000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
