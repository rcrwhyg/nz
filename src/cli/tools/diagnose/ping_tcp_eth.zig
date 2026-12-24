//! 工具 52：通过显式 Ethernet + IP 伪造探测 TCP 端口（ping-tcp-eth）。
//!
//! 对照 `spec/netwox/diagnose/052.md` 与 `modules/ping.c` 的
//! `TCP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/dst-eth/src-ip，
//! 发送 Ethernet 封装 TCP SYN；命中 SYN+ACK 后回送 RST+ACK，避免目标
//! 保留半开连接。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const ping_tcp = @import("ping_tcp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;

/// 工具 52 失败。
pub const PingTcpEthError = ping_icmp.PingError;

const Options = struct {
    destination: IpAddress,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    destination_port: u16,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP spoof + sniff 通道。
pub fn runPingTcpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingTcpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const filter = try ping_icmp.captureFilter(
                ctx.allocator,
                options.destination,
            );
            defer if (filter) |owned| ctx.allocator.free(owned);

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                filter,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return PingTcpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return PingTcpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateEtherDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingTcpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return PingTcpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateEtherDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannels(ctx, options, &sniff, &spoof, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道运行（测试/回放）。
pub fn runPingTcpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingTcpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var random = spoof_common.FixedRandom{};
            try validateEtherDlt(sniff.dlt(), "sniff dlt", failure);
            try runWithChannels(ctx, options, sniff, spoof, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runWithChannels(
    ctx: *RunCtx,
    options: Options,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingTcpEthError!void {
    var probe = ping_tcp.TcpProbe{
        .destination_port = options.destination_port,
        .send_rst_on_syn_ack = true,
    };
    const link_frame = EthernetFrame{
        .destination = options.destination_ethernet,
        .source = options.source_ethernet,
        .ether_type = null,
    };
    try ping_icmp.runLoopWithProbe(
        ping_tcp.TcpProbe,
        ctx,
        options.loop,
        .{
            .source = options.source_ip,
            .destination = options.destination,
            .link_frame = link_frame,
            .expected_destination_ethernet = options.source_ethernet,
        },
        &probe,
        sniff,
        spoof,
        random,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingTcpEthError!ParseOutcome {
    const schema = tool_schemas.tool52Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingTcpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingTcpEthError.Parse;
            };
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return PingTcpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return PingTcpEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return PingTcpEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return PingTcpEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return PingTcpEthError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                80,
                failure,
            );
            return .{ .options = .{
                .destination = destination,
                .device = device,
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .source_ip = source_ip,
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

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PingTcpEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return PingTcpEthError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) PingTcpEthError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return PingTcpEthError.Parse;
    }
    return @intCast(raw);
}

fn validateEtherDlt(
    dlt: nz_net.net.sniff.Dlt,
    label: []const u8,
    failure: ?*Fail,
) PingTcpEthError!void {
    if (dlt == .ether) return;
    if (failure) |f| {
        f.* = .{
            .mismatch = .{
                .left_label = label,
                .left_value = dlt.asText(),
                .right_label = "required dlt",
                .right_value = "ether",
            },
        };
    }
    return PingTcpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(52).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          IP src (required at runtime)");
    try buf.writeAll("\n  -p|--dst-port        TCP destination port (default: 80)");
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

fn setMissing(failure: ?*Fail, message: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = message };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .unsupported = .{
                .subject = subject,
                .platform = true,
            },
        };
    }
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: []const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

const harness = @import("../../test_harness.zig");

const test_src_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_dst_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });

fn buildReplyFrameV4(
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv4Address,
    destination: nz_net.net.ip.Ipv4Address,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = nz_net.pkt.TcpHeader{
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
    const ip = try (nz_net.pkt.Ipv4Packet{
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
    }).encodeWithPayload(allocator, segment);
    defer allocator.free(ip);
    const frame = EthernetFrame{
        .destination = test_src_eth,
        .source = test_dst_eth,
        .ether_type = .ipv4,
    };
    return frame.encodeWithPayload(allocator, ip);
}

fn buildReplyFrameV6(
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv6Address,
    destination: nz_net.net.ip.Ipv6Address,
) ![]u8 {
    const tcp = nz_net.pkt.TcpHeader{
        .source_port = 80,
        .destination_port = 1024,
        .sequence_number = 0,
        .acknowledgement_number = 1,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = true,
        .rst = false,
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
    const ip = try (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 128,
        .source = source,
        .destination = destination,
        .payload = segment,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip);
    const frame = EthernetFrame{
        .destination = test_src_eth,
        .source = test_dst_eth,
        .ether_type = .ipv6,
    };
    return frame.encodeWithPayload(allocator, ip);
}

// spec `t052_help_parses`
test "t052_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingTcpEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-tcp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t052_missing_device_fails`
test "t052_missing_device_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingTcpEthError.Parse,
        runPingTcpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "0:8:9:a:b:c",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t052_synack_sends_rst`
test "t052_synack_sends_rst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply = try buildReplyFrameV4(
        t.ctx.allocator,
        remote,
        local,
        true,
        false,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:8:9:a:b:c",
            "--src-ip",    "192.0.2.10",
            "--max-count", "1",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);

    const request = try EthernetFrame.decode(spoof.sent.items[0]);
    const request_ip = try nz_net.pkt.Ipv4Packet.decode(request.payload);
    const request_tcp = try nz_net.pkt.TcpHeader.decode(request_ip.payload);
    try std.testing.expect(request_tcp.syn and !request_tcp.ack);

    const rst = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(rst.frame.source.eql(test_src_eth));
    try std.testing.expect(rst.frame.destination.eql(test_dst_eth));
    const rst_ip = try nz_net.pkt.Ipv4Packet.decode(rst.payload);
    try std.testing.expect(rst_ip.packet.source.eql(local));
    try std.testing.expect(rst_ip.packet.destination.eql(remote));
    const rst_tcp = try nz_net.pkt.TcpHeader.decode(rst_ip.payload);
    try std.testing.expect(rst_tcp.rst and rst_tcp.ack);
    try std.testing.expectEqual(@as(u16, 1024), rst_tcp.source_port);
    try std.testing.expectEqual(@as(u16, 80), rst_tcp.destination_port);
    try std.testing.expectEqual(@as(u32, 1), rst_tcp.sequence_number);
    try std.testing.expectEqual(@as(u32, 1), rst_tcp.acknowledgement_number);
    try std.testing.expectEqual(@as(u16, 0), rst_tcp.window);
}

test "t052_rst_reply_no_extra_rst_and_ipv6_synack" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local4 = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote4 = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const rst_reply = try buildReplyFrameV4(
        t.ctx.allocator,
        remote4,
        local4,
        false,
        true,
    );
    defer t.ctx.allocator.free(rst_reply);
    var rst_frames = [_][]const u8{rst_reply};
    var rst_sniff = nz_net.net.sniff.FakeSniff.withDlt(&rst_frames, .ether);
    var rst_spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer rst_spoof.deinit();
    _ = try runPingTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:8:9:a:b:c",
            "--src-ip",    "192.0.2.10",
            "--max-count", "1",
        },
        &rst_sniff,
        &rst_spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), rst_spoof.sent.items.len);

    const local6 = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
    );
    const remote6 = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
    );
    const synack6 = try buildReplyFrameV6(t.ctx.allocator, remote6, local6);
    defer t.ctx.allocator.free(synack6);
    var v6_frames = [_][]const u8{synack6};
    var v6_sniff = nz_net.net.sniff.FakeSniff.withDlt(&v6_frames, .ether);
    var v6_spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer v6_spoof.deinit();
    _ = try runPingTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:8:9:a:b:c",
            "--src-ip",    "2001:db8::10",
            "--max-count", "1",
        },
        &v6_sniff,
        &v6_spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\nOk\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), v6_spoof.sent.items.len);
    const rst6_frame = try EthernetFrame.decode(v6_spoof.sent.items[1]);
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, rst6_frame.frame.ether_type.?);
    const rst6_ip = try nz_net.pkt.Ipv6Packet.decode(rst6_frame.payload);
    const rst6_tcp = try nz_net.pkt.TcpHeader.decode(rst6_ip.payload);
    try std.testing.expect(rst6_tcp.rst and rst6_tcp.ack);
}
