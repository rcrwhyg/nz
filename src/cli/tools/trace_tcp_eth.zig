//! 工具 60：通过显式 Ethernet/IP 字段执行 TCP Traceroute（trace-tcp-eth）。
//!
//! 对照 `spec/netwox/diagnose/060.md` 与 `modules/tracert.c` 的
//! `TCP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/dst-eth/src-ip，
//! 复用工具 59 的 `TcpProbe` 与工具 57 的 `runTraceLoopWithProbe`，发送
//! Ethernet 封装的逐 TTL TCP SYN；命中 SYN+ACK 后回送 RST+ACK。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_tcp = @import("trace_tcp.zig");
const spoof_common = @import("spoof_common.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 60 失败。
pub const TraceTcpEthError = trace_icmp.TraceIcmpError;

const Options = struct {
    destination: IpAddress,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    destination_port: u16,
    loop: trace_icmp.TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runTraceTcpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceTcpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const filter = try trace_icmp.ethCaptureFilter(
                ctx.allocator,
                options.source_ip,
            );
            defer ctx.allocator.free(filter);
            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                filter,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return TraceTcpEthError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return TraceTcpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return TraceTcpEthError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return TraceTcpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            var resolver = if (options.loop.resolve)
                try trace_icmp.HostsResolver.init(ctx.allocator, ctx.io)
            else
                trace_icmp.HostsResolver{};
            defer resolver.deinit(ctx.allocator);
            try runWithChannels(
                ctx,
                options,
                &sniff,
                &spoof,
                &random,
                &resolver,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceTcpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceTcpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runWithChannels(
                ctx,
                options,
                sniff,
                spoof,
                &random,
                resolver,
                failure,
            );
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
    resolver: anytype,
    failure: ?*Fail,
) TraceTcpEthError!void {
    var probe = trace_tcp.TcpProbe{
        .destination_port = options.destination_port,
        .send_rst_on_syn_ack = true,
    };
    const link_frame = EthernetFrame{
        .destination = options.destination_ethernet,
        .source = options.source_ethernet,
        .ether_type = null,
    };
    try trace_icmp.runTraceLoopWithProbe(
        trace_tcp.TcpProbe,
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
        resolver,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceTcpEthError!ParseOutcome {
    const schema = tool_schemas.tool60Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceTcpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination = try parseIpOption(values, 'i', "dst-ip", failure);
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return TraceTcpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return TraceTcpEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return TraceTcpEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return TraceTcpEthError.Parse;
            }
            const source_ip = try parseIpOption(values, 'I', "src-ip", failure);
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
                    .min_ttl = @truncate(values.getU32('T') orelse 1),
                    .max_ttl = @truncate(values.getU32('t') orelse 30),
                    .max_ms = values.getU32('m') orelse 1000,
                    .resolve = values.getBool('r') orelse false,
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
) TraceTcpEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TraceTcpEthError.Parse;
    };
}

fn parseIpOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TraceTcpEthError!IpAddress {
    const text = values.getString(key) orelse "";
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TraceTcpEthError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u16,
    failure: ?*Fail,
) TraceTcpEthError!u16 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TraceTcpEthError.Parse;
    }
    return @intCast(raw);
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) TraceTcpEthError!void {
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
    return TraceTcpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(60).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IP (required at runtime)");
    try buf.writeAll("\n  -p|--dst-port        TCP destination port (default: 80)");
    try buf.writeAll("\n  -T|--min-ttl         min TTL (default: 1)");
    try buf.writeAll("\n  -t|--max-ttl         max TTL (default: 30)");
    try buf.writeAll("\n  -m|--max-ms          max millisecond wait per hop (default: 1000)");
    try buf.writeAll("\n  -r|--resolve         resolve hostname (advanced)");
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

const harness = @import("../test_harness.zig");

const test_source_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_destination_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_router_eth_one = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
const test_router_eth_two = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 14 });
const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_destination_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_destination_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

const EmptyResolver = struct {
    pub fn resolveHostname(self: *const EmptyResolver, address: IpAddress) ?[]const u8 {
        _ = self;
        _ = address;
        return null;
    }
};

fn buildTimeExceededFrameV4(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    router_eth: EthernetAddress,
    router_ip: Ipv4Address,
    destination_port: u16,
) ![]u8 {
    var probe = trace_tcp.TcpProbe{ .destination_port = destination_port };
    var random = spoof_common.FixedRandom{};
    const inner = try probe.buildRequest(
        allocator,
        .{
            .source = .{ .v4 = test_source_v4 },
            .destination = .{ .v4 = test_destination_v4 },
        },
        1,
        0,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .time_exceeded,
        .code = 0,
        .checksum = null,
        .message = .{ .time_exceeded = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    const outer_ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = router_ip,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = router_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, outer_ip);
}

fn buildTcpReplyFrameV4(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    server_eth: EthernetAddress,
    server_ip: Ipv4Address,
    client_ip: Ipv4Address,
    server_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = server_port,
        .destination_port = client_port,
        .sequence_number = 0,
        .acknowledgement_number = acknowledgement_number,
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
        server_ip,
        client_ip,
        .tcp,
        &.{},
    );
    defer allocator.free(segment);
    const outer_ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = server_ip,
        .destination = client_ip,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, segment);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = server_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, outer_ip);
}

fn buildTcpReplyFrameV6(
    allocator: std.mem.Allocator,
    client_eth: EthernetAddress,
    server_eth: EthernetAddress,
    server_ip: Ipv6Address,
    client_ip: Ipv6Address,
    server_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = server_port,
        .destination_port = client_port,
        .sequence_number = 0,
        .acknowledgement_number = acknowledgement_number,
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
        server_ip,
        client_ip,
        6,
        &.{},
    );
    defer allocator.free(segment);
    const outer_ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 64,
        .source = server_ip,
        .destination = client_ip,
        .payload = segment,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = client_eth,
        .source = server_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, outer_ip);
}

// spec `t060_help_parses`
test "t060_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceTcpEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-tcp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t060_missing_src_eth_fails`
test "t060_missing_src_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    try std.testing.expectError(
        TraceTcpEthError.Parse,
        runTraceTcpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--dst-eth", "0:8:9:a:b:c",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            &resolver,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t060_syn_probes`：Ethernet 封装 SYN 按 TTL 1、2 发出
test "t060_syn_probes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router_one = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const router_two = Ipv4Address.fromBytes(.{ 192, 0, 2, 254 });
    const first = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth_one,
        router_one,
        443,
    );
    defer t.ctx.allocator.free(first);
    const second = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth_two,
        router_two,
        443,
    );
    defer t.ctx.allocator.free(second);
    var frames = [_][]const u8{ first, second };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--dst-port", "443",
            "--max-ttl",  "2",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first_frame = try EthernetFrame.decode(spoof.sent.items[0]);
    const second_frame = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(first_frame.frame.source.eql(test_source_eth));
    try std.testing.expect(first_frame.frame.destination.eql(test_destination_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, first_frame.frame.ether_type.?);
    const first_ip = try Ipv4Packet.decode(first_frame.payload);
    const second_ip = try Ipv4Packet.decode(second_frame.payload);
    try std.testing.expectEqual(@as(u8, 1), first_ip.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 2), second_ip.packet.time_to_live);
    const first_tcp = try TcpHeader.decode(first_ip.payload);
    try std.testing.expect(first_tcp.syn);
    try std.testing.expect(!first_tcp.ack);
    try std.testing.expectEqual(@as(u16, 443), first_tcp.destination_port);
    try std.testing.expectEqual(@as(u16, 1024), first_tcp.source_port);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.254\n",
        t.stdoutText(),
    );
}

test "t060_synack_sends_rst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_destination_eth,
        test_destination_v4,
        test_source_v4,
        443,
        1024,
        1,
        true,
        false,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--dst-port", "443",
            "--max-ttl",  "1",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1 : 192.0.2.20\n", t.stdoutText());
    const rst_frame = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(rst_frame.frame.destination.eql(test_destination_eth));
    try std.testing.expect(rst_frame.frame.source.eql(test_source_eth));
    const rst_ip = try Ipv4Packet.decode(rst_frame.payload);
    try std.testing.expect(rst_ip.packet.source.eql(test_source_v4));
    try std.testing.expect(rst_ip.packet.destination.eql(test_destination_v4));
    const rst_tcp = try TcpHeader.decode(rst_ip.payload);
    try std.testing.expect(rst_tcp.rst);
    try std.testing.expect(rst_tcp.ack);
    try std.testing.expectEqual(@as(u16, 1024), rst_tcp.source_port);
    try std.testing.expectEqual(@as(u16, 443), rst_tcp.destination_port);
    try std.testing.expectEqual(@as(u32, 1), rst_tcp.acknowledgement_number);
}

test "t060_wrong_destination_mac_not_matched" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const reply = try buildTimeExceededFrameV4(
        t.ctx.allocator,
        test_destination_eth,
        test_router_eth_one,
        router,
        80,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--dst-eth", "0:8:9:a:b:c",
            "--src-ip",  "192.0.2.10",
            "--max-ttl", "1",
            "--max-ms",  "0",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t060_ipv6_synack_sends_rst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyFrameV6(
        t.ctx.allocator,
        test_source_eth,
        test_destination_eth,
        test_destination_v6,
        test_source_v6,
        443,
        1024,
        1,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceTcpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "2001:db8::20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "2001:db8::10",
            "--dst-port", "443",
            "--max-ttl",  "1",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1 : 2001:db8::20\n", t.stdoutText());
    const rst_frame = try EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(rst_frame.frame.destination.eql(test_destination_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, rst_frame.frame.ether_type.?);
    const rst_ip = try Ipv6Packet.decode(rst_frame.payload);
    try std.testing.expectEqual(@as(u8, 6), rst_ip.packet.next_header);
    const rst_tcp = try TcpHeader.decode(rst_ip.payload);
    try std.testing.expect(rst_tcp.rst);
    try std.testing.expect(rst_tcp.ack);
}
