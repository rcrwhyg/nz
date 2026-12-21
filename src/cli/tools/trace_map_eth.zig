//! 工具 215：通过显式 Ethernet/IP 字段执行拓扑发现 traceroute。
//!
//! 对照 `spec/netwox/diagnose/215.md` 与 `modules/tracertdisc.c` + `tracert.c`
//! 的 EthIP 路径：复用工具 214 的图聚合/渲染和工具 57/59/61 的 Probe，
//! 但所有 TCP/UDP/ICMP 探针都封装显式 Ethernet 源/目的 MAC，并强制
//! device/src-eth/dst-eth/src-ip 四项运行时参数。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_map = @import("trace_map.zig");
const trace_udp = @import("trace_udp.zig");
const spoof_common = @import("spoof_common.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 215 失败。
pub const TraceMapEthError = trace_icmp.TraceIcmpError;

const Options = struct {
    addresses: IpAddressSet,
    tcp_ports: PortSet,
    udp_ports: PortSet,
    use_icmp: bool,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    loop: trace_icmp.TraceLoopOptions,
    verbose: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runTraceMapEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceMapEthError![]u8 {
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
                    return TraceMapEthError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return TraceMapEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return TraceMapEthError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return TraceMapEthError.Channel;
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
pub fn runTraceMapEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceMapEthError![]u8 {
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
) TraceMapEthError!void {
    var graph = trace_map.TraceGraph{};
    defer graph.deinit(ctx.allocator);
    const link = trace_map.EthLinkConfig{
        .source = options.source_ethernet,
        .destination = options.destination_ethernet,
    };

    var iterator = options.addresses.iterator();
    while (iterator.next()) |destination| {
        try trace_map.runTargetOnChannels(
            ctx,
            &options.tcp_ports,
            &options.udp_ports,
            options.use_icmp,
            options.loop,
            destination,
            options.source_ip,
            link,
            sniff,
            spoof,
            random,
            &graph,
            failure,
        );
        if (options.verbose) {
            try graph.render(
                ctx,
                ctx.allocator,
                resolver,
                "Intermediary report:",
                options.loop.resolve,
                failure,
            );
        }
    }
    try graph.render(
        ctx,
        ctx.allocator,
        resolver,
        "Final report:",
        options.loop.resolve,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceMapEthError!ParseOutcome {
    const schema = tool_schemas.tool215Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceMapEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            if (std.mem.trim(u8, ips_text, " \t").len == 0) {
                setInvalid(failure, "ips", ips_text);
                return TraceMapEthError.Parse;
            }
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return TraceMapEthError.Parse;
            };
            const tcp_text = values.getString('p') orelse trace_map.default_tcp_ports;
            const tcp_ports = PortSet.parse(ctx.allocator, tcp_text) catch {
                setInvalid(failure, "tcpports", tcp_text);
                return TraceMapEthError.Parse;
            };
            const udp_text = values.getString('P') orelse trace_map.default_udp_ports;
            const udp_ports = PortSet.parse(ctx.allocator, udp_text) catch {
                setInvalid(failure, "udpports", udp_text);
                return TraceMapEthError.Parse;
            };
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return TraceMapEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return TraceMapEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return TraceMapEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return TraceMapEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return TraceMapEthError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
                .tcp_ports = tcp_ports,
                .udp_ports = udp_ports,
                .use_icmp = values.getBool('c') orelse true,
                .device = device,
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .source_ip = source_ip,
                .loop = .{
                    .min_ttl = @truncate(values.getU32('T') orelse 1),
                    .max_ttl = @truncate(values.getU32('t') orelse 30),
                    .max_ms = values.getU32('m') orelse 1000,
                    .resolve = values.getBool('r') orelse false,
                },
                .verbose = values.getBool('v') orelse false,
            } };
        },
    }
}

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TraceMapEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TraceMapEthError.Parse;
    };
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) TraceMapEthError!void {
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
    return TraceMapEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(215).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
    try buf.writeAll("\n  -p|--tcpports       TCP ports considered open");
    try buf.writeAll("\n  -P|--udpports       UDP ports considered closed");
    try buf.writeAll("\n  -c|--icmp           also scan ICMP (default: yes)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IP (required at runtime)");
    try buf.writeAll("\n  -T|--min-ttl        min TTL (default: 1)");
    try buf.writeAll("\n  -t|--max-ttl        max TTL (default: 30)");
    try buf.writeAll("\n  -m|--max-ms         max wait per hop (default: 1000)");
    try buf.writeAll("\n  -r|--resolve        resolve hostname");
    try buf.writeAll("\n  -v|--verbose        display intermediary results");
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
const test_target_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_router_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_target_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_router_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });

const EmptyResolver = struct {
    pub fn resolveHostname(_: *const EmptyResolver, _: IpAddress) ?[]const u8 {
        return null;
    }
};

fn buildTimeExceededFrameV4(allocator: std.mem.Allocator) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v4 = test_source_v4 },
        .{ .v4 = test_target_v4 },
        1,
        1024,
        80,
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
    const ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = test_router_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = test_source_eth,
        .source = test_router_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip);
}

// spec `t215_help_parses`
test "t215_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceMapEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-map-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t215_missing_dst_eth_fails`
test "t215_missing_dst_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    try std.testing.expectError(
        TraceMapEthError.Parse,
        runTraceMapEthWith(
            &t.ctx,
            &.{
                "--ips",     "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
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

// spec `t215_icmp_default_on`
test "t215_icmp_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{
            "--ips",     "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--dst-eth", "0:8:9:a:b:c",
            "--src-ip",  "192.0.2.10",
        },
        null,
    );
    const options = switch (parsed) {
        .options => |value| value,
        .help => unreachable,
    };
    try std.testing.expect(options.use_icmp);
}

test "t215_graph_has_hop_eth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const hop = try buildTimeExceededFrameV4(t.ctx.allocator);
    defer t.ctx.allocator.free(hop);
    var frames = [_][]const u8{ hop, hop };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceMapEthWith(
        &t.ctx,
        &.{
            "--ips",       "192.0.2.20",
            "--tcpports",  "80",
            "--udpports",  "1",
            "--no-icmp",   "--device",
            "eth0",        "--src-eth",
            "0:2:3:4:5:6", "--dst-eth",
            "0:8:9:a:b:c", "--src-ip",
            "192.0.2.10",  "--min-ttl",
            "1",           "--max-ttl",
            "1",           "--max-ms",
            "0",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "192.0.2.1") != null);
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(first.frame.source.eql(test_source_eth));
    try std.testing.expect(first.frame.destination.eql(test_target_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, first.frame.ether_type.?);
}
