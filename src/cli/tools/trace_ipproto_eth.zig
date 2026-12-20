//! 工具 64：通过显式 Ethernet/IP 字段发送指定 IP 协议探针（trace-ipproto-eth）。
//!
//! 对照 `spec/netwox/diagnose/064.md` 与 `modules/tracert.c` 的
//! `PROTO_ETHIPSPOOF` 路径：运行时强制 device/src-eth/dst-eth/src-ip，
//! 复用工具 63 的 `IpprotoProbe` 与通用可中断逐跳循环，发送 Ethernet
//! 封装的自定义 IP 协议探针，并只接受目的 MAC 匹配的 ICMP 回复。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_ipproto = @import("trace_ipproto.zig");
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
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 64 失败。
pub const TraceIpprotoEthError = trace_icmp.TraceIcmpError;

const Options = struct {
    destination: IpAddress,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    protocol: u8,
    payload: []const u8,
    loop: trace_icmp.TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const NoInterrupt = struct {
    pub fn requested(_: *const NoInterrupt) bool {
        return false;
    }
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runTraceIpprotoEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceIpprotoEthError![]u8 {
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
                    return TraceIpprotoEthError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return TraceIpprotoEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return TraceIpprotoEthError.NotImplemented;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return TraceIpprotoEthError.Channel;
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
            const interrupt = NoInterrupt{};
            try runWithChannels(
                ctx,
                options,
                &sniff,
                &spoof,
                &random,
                &resolver,
                &interrupt,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceIpprotoEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceIpprotoEthError![]u8 {
    const interrupt = NoInterrupt{};
    return runTraceIpprotoEthWithInterrupt(
        ctx,
        tool_arguments,
        sniff,
        spoof,
        resolver,
        &interrupt,
        failure,
    );
}

/// 注入中断状态的测试入口。
pub fn runTraceIpprotoEthWithInterrupt(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    interrupt: anytype,
    failure: ?*Fail,
) TraceIpprotoEthError![]u8 {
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
                interrupt,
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
    interrupt: anytype,
    failure: ?*Fail,
) TraceIpprotoEthError!void {
    var probe = trace_ipproto.IpprotoProbe{
        .protocol = options.protocol,
        .payload = options.payload,
    };
    const link_frame = EthernetFrame{
        .destination = options.destination_ethernet,
        .source = options.source_ethernet,
        .ether_type = null,
    };
    try trace_icmp.runTraceLoopWithProbeInterruptible(
        trace_ipproto.IpprotoProbe,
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
        interrupt,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceIpprotoEthError!ParseOutcome {
    const schema = tool_schemas.tool64Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceIpprotoEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination = try parseIpOption(values, 'i', "dst-ip", failure);
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return TraceIpprotoEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return TraceIpprotoEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return TraceIpprotoEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return TraceIpprotoEthError.Parse;
            }
            const source_ip = try parseIpOption(values, 'I', "src-ip", failure);
            const data_text = values.getString('D') orelse "";
            const payload = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setInvalid(failure, "ip4-data", data_text);
                    return TraceIpprotoEthError.Parse;
                },
            };
            return .{ .options = .{
                .destination = destination,
                .device = device,
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .source_ip = source_ip,
                .protocol = @truncate(values.getU32('p') orelse 1),
                .payload = payload,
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
) TraceIpprotoEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TraceIpprotoEthError.Parse;
    };
}

fn parseIpOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TraceIpprotoEthError!IpAddress {
    const text = values.getString(key) orelse "";
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TraceIpprotoEthError.Parse;
    };
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) TraceIpprotoEthError!void {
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
    return TraceIpprotoEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(64).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IP (required at runtime)");
    try buf.writeAll("\n  -p|--protocol        IP protocol number (default: 1)");
    try buf.writeAll("\n  -D|--ip4-data        IP payload in mixed syntax");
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
const test_router_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_destination_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });

const EmptyResolver = struct {
    pub fn resolveHostname(self: *const EmptyResolver, address: IpAddress) ?[]const u8 {
        _ = self;
        _ = address;
        return null;
    }
};

const FakeInterrupt = struct {
    checks_before_stop: usize,
    checks: usize = 0,

    pub fn requested(self: *FakeInterrupt) bool {
        if (self.checks >= self.checks_before_stop) return true;
        self.checks += 1;
        return false;
    }
};

fn buildProtocolErrorFrameV4(
    allocator: std.mem.Allocator,
    destination_eth: EthernetAddress,
    reporter_eth: EthernetAddress,
    reporter_ip: Ipv4Address,
    protocol: u8,
    payload: []const u8,
) ![]u8 {
    var probe = trace_ipproto.IpprotoProbe{
        .protocol = protocol,
        .payload = payload,
    };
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
        .kind = .destination_unreachable,
        .code = 3,
        .checksum = null,
        .message = .{ .destination_unreachable = .{ .bad_ip_packet = inner } },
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
        .source = reporter_ip,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
    defer allocator.free(outer_ip);
    return (EthernetFrame{
        .destination = destination_eth,
        .source = reporter_eth,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, outer_ip);
}

// spec `t064_help_parses`
test "t064_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceIpprotoEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-ipproto-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--protocol") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4-data") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t064_interruptible`
test "t064_interruptible" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    var interrupt = FakeInterrupt{ .checks_before_stop = 1 };
    _ = try runTraceIpprotoEthWithInterrupt(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--dst-eth", "0:8:9:a:b:c",
            "--src-ip",  "192.0.2.10",
            "--max-ttl", "30",
            "--max-ms",  "0",
        },
        &sniff,
        &spoof,
        &resolver,
        &interrupt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

// spec `t064_missing_src_ip_fails`
test "t064_missing_src_ip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    try std.testing.expectError(
        TraceIpprotoEthError.Parse,
        runTraceIpprotoEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "0:8:9:a:b:c",
            },
            &sniff,
            &spoof,
            &resolver,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t064_custom_protocol_payload" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--protocol", "253",
            "--ip4-data", "'hello'",
            "--max-ttl",  "1",
            "--max-ms",   "0",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    const frame = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(frame.frame.source.eql(test_source_eth));
    try std.testing.expect(frame.frame.destination.eql(test_destination_eth));
    const ip = try Ipv4Packet.decode(frame.payload);
    try std.testing.expectEqual(@as(u8, 253), ip.packet.resolvedProtocol().asU8());
    try std.testing.expectEqualStrings("hello", ip.payload);
}

test "t064_icmp_error_stops" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const error_frame = try buildProtocolErrorFrameV4(
        t.ctx.allocator,
        test_source_eth,
        test_router_eth,
        router,
        253,
        "hello",
    );
    defer t.ctx.allocator.free(error_frame);
    var frames = [_][]const u8{error_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoEthWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--device",   "eth0",
            "--src-eth",  "0:2:3:4:5:6",
            "--dst-eth",  "0:8:9:a:b:c",
            "--src-ip",   "192.0.2.10",
            "--protocol", "253",
            "--ip4-data", "'hello'",
        },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings(
        "Note : 192.0.2.1 sent us an error : stop here\n1 : 192.0.2.1\n",
        t.stdoutText(),
    );
}

test "t064_wrong_destination_mac_not_matched" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const error_frame = try buildProtocolErrorFrameV4(
        t.ctx.allocator,
        test_destination_eth,
        test_router_eth,
        router,
        253,
        "hello",
    );
    defer t.ctx.allocator.free(error_frame);
    var frames = [_][]const u8{error_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceIpprotoEthWith(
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
