//! 工具 69：对 IP 列表与端口列表执行 UDP 扫描（scan-udp）。
//!
//! 对照 `spec/netwox/diagnose/069.md` 与 `modules/scan.c` 的 UDP 路径：
//! 最多 200 个并发目标槽位，按 `--min-ms` 发送空载荷 UDP 探针；ICMPv4/v6
//! 端口不可达记为 closed（非 useful 时输出），无回复记为
//! `timeout (perhaps open)`（即使 `--disp-useful` 也输出）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const scan_tcp = @import("scan_tcp.zig");
const trace_udp = @import("trace_udp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 69 失败。
pub const ScanUdpError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
    ports: PortSet,
    spoofip: IpSpoofStrategy,
    min_ms: u32,
    max_ms: u32,
    only_useful: bool,
    num_targets: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const ScanTarget = struct {
    in_use: bool,
    destination: IpAddress,
    destination_port: u16,
    source_port: u16,
    expire_at: std.Io.Clock.Timestamp,
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runScanUdp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var first_iterator = options.addresses.iterator();
            const first = first_iterator.next().?;
            const route = try ping_icmp.resolveRoute(ctx, first, failure);
            defer ctx.allocator.free(route.device_name);

            const filter = try ping_icmp.captureFilter(ctx.allocator, route.source);
            defer if (filter) |owned| ctx.allocator.free(owned);

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                route.device_name,
                filter,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return ScanUdpError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", route.device_name);
                    return ScanUdpError.Channel;
                },
            };
            defer sniff.close();

            var spoof = IpSpoof.open(
                ctx.io,
                ctx.allocator,
                options.spoofip,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOpenFailure(failure, "spoof IP channel", null);
                    return ScanUdpError.Channel;
                },
            };
            defer spoof.close();

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runScan(
                ctx,
                options,
                route.source,
                &sniff,
                &spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/发送通道运行（测试/回放）。
pub fn runScanUdpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanUdpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var random = spoof_common.FixedRandom{};
            try runScan(
                ctx,
                options,
                source,
                sniff,
                spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runScan(
    ctx: *RunCtx,
    options: Options,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) ScanUdpError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = scan_icmp.effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = scan_tcp.TargetIterator.init(&options.addresses, &options.ports);
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..target_limit]) |*slot| {
            if (!slot.in_use) continue;
            if (!now.compare(.gte, slot.expire_at)) continue;
            slot.in_use = false;
            try scan_tcp.printTargetStatus(
                ctx,
                slot.destination,
                slot.destination_port,
                "timeout (perhaps open)",
                failure,
            );
        }

        if (!last_target_tried) {
            var needs_expiry: [scan_icmp.max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            for (slots[0..target_limit], 0..) |*slot, index| {
                if (slot.in_use) continue;
                const pair = iterator.next() orelse {
                    last_target_tried = true;
                    break;
                };
                if (options.min_ms > 0) {
                    try waitForSendSlot(ctx, &next_allowed, failure);
                }
                const source_port = nextEphemeralPort(random);
                {
                    const request = try trace_udp.buildUdpRequest(
                        ctx.allocator,
                        source,
                        pair.address,
                        128,
                        source_port,
                        pair.port,
                        random,
                        failure,
                    );
                    defer ctx.allocator.free(request);
                    spoof.send(request) catch |send_error| switch (send_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.NotImplemented => {
                            setUnsupported(failure, "spoof IP is");
                            return ScanUdpError.Unsupported;
                        },
                        else => {
                            setOperationFailure(failure, "send scan request");
                            return ScanUdpError.Channel;
                        },
                    };
                }
                slot.* = .{
                    .in_use = true,
                    .destination = pair.address,
                    .destination_port = pair.port,
                    .source_port = source_port,
                    .expire_at = undefined,
                };
                needs_expiry[index] = true;
                filled_any = true;
                if (options.min_ms > 0) {
                    next_allowed = std.Io.Clock.Timestamp.now(
                        ctx.io,
                        .awake,
                    ).addDuration(.{
                        .clock = .awake,
                        .raw = std.Io.Duration.fromMilliseconds(
                            @intCast(options.min_ms),
                        ),
                    });
                }
            }
            if (filled_any) {
                const expire_at = std.Io.Clock.Timestamp.now(
                    ctx.io,
                    .awake,
                ).addDuration(.{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(
                        @intCast(options.max_ms),
                    ),
                });
                for (slots[0..target_limit], needs_expiry[0..target_limit]) |*slot, need| {
                    if (need) slot.expire_at = expire_at;
                }
            }
        }

        var earliest: ?std.Io.Clock.Timestamp = null;
        for (slots[0..target_limit]) |slot| {
            if (!slot.in_use) continue;
            if (earliest) |current| {
                if (slot.expire_at.compare(.lt, current)) earliest = slot.expire_at;
            } else {
                earliest = slot.expire_at;
            }
        }
        const deadline = earliest orelse break;
        var timeout_ms = remainingMilliseconds(ctx.io, deadline);
        while (true) {
            const captured = sniff.read(capture, timeout_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setOperationFailure(failure, "read scan reply");
                        return ScanUdpError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..target_limit],
                source,
                dlt,
                frame,
                options.only_useful,
                failure,
            );
            timeout_ms = 0;
        }
    }
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    source: IpAddress,
    dlt: Dlt,
    frame: []const u8,
    only_useful: bool,
    failure: ?*Fail,
) ScanUdpError!void {
    const ip_bytes = ping_icmp.extractIpBytes(frame, dlt, null) orelse return;
    const port_unreachable = trace_udp.decodePortUnreachableIp(
        source,
        ip_bytes,
    ) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(port_unreachable.destination)) continue;
        if (port_unreachable.source_port != slot.source_port) continue;
        if (port_unreachable.destination_port != slot.destination_port) continue;
        slot.in_use = false;
        if (!only_useful) {
            try scan_tcp.printTargetStatus(
                ctx,
                slot.destination,
                slot.destination_port,
                "closed",
                failure,
            );
        }
        return;
    }
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanUdpError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanUdpError.Channel;
    };
}

fn remainingMilliseconds(
    io: std.Io,
    deadline: std.Io.Clock.Timestamp,
) u32 {
    const now = std.Io.Clock.Timestamp.now(io, .awake);
    if (now.compare(.gte, deadline)) return 0;
    const duration = now.durationTo(deadline);
    const milliseconds = duration.raw.toMilliseconds();
    if (milliseconds <= 0) return 0;
    if (milliseconds >= std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(milliseconds);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanUdpError!ParseOutcome {
    const schema = tool_schemas.tool69Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanUdpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanUdpError.Parse;
            };
            var ip_check = addresses.iterator();
            if (ip_check.next() == null) {
                setInvalid(failure, "ips", ips_text);
                return ScanUdpError.Parse;
            }
            const ports_text = values.getString('p').?;
            const ports = PortSet.parse(ctx.allocator, ports_text) catch {
                setInvalid(failure, "ports", ports_text);
                return ScanUdpError.Parse;
            };
            var port_check = ports.iterator();
            if (port_check.next() == null) {
                setInvalid(failure, "ports", ports_text);
                return ScanUdpError.Parse;
            }
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return ScanUdpError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
                .ports = ports,
                .spoofip = spoofip,
                .min_ms = values.getU32('m') orelse 0,
                .max_ms = values.getU32('M') orelse 5000,
                .only_useful = values.getBool('u') orelse false,
                .num_targets = values.getU32('n') orelse 20,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(69).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
    try buf.writeAll("\n  -p|--ports          list/range of ports (required)");
    try buf.writeAll("\n  -s|--spoofip        raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -m|--min-ms         min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms         max wait for answers (default: 5000)");
    try buf.writeAll("\n  -u|--disp-useful    only display useful info");
    try buf.writeAll("\n  -n|--numtargets     simultaneous targets (default: 20, max: 200)");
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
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
    path: ?[]const u8,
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

const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_target_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

fn buildPortUnreachableV4(
    allocator: std.mem.Allocator,
    target_port: u16,
) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v4 = test_source_v4 },
        .{ .v4 = test_target_v4 },
        1,
        1024,
        target_port,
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
    return (nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = test_target_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildPortUnreachableV6(
    allocator: std.mem.Allocator,
    target_port: u16,
) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v6 = test_source_v6 },
        .{ .v6 = test_target_v6 },
        1,
        1024,
        target_port,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp6Packet{
        .kind = .destination_unreachable,
        .code = 4,
        .checksum = null,
        .message = .{ .destination_unreachable = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        test_target_v6,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    return (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = test_target_v6,
        .destination = test_source_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t069_help_parses`
test "t069_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runScanUdpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-udp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ports") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t069_timeout_perhaps_open`：无 ICMP 出现 timeout (perhaps open)
test "t069_timeout_perhaps_open" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanUdpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "53",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : timeout (perhaps open)\n",
        t.stdoutText(),
    );
}

// spec `t069_closed_on_unreach`：port unreachable -> closed
test "t069_closed_on_unreach" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableV4(t.ctx.allocator, 53);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanUdpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "53",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : closed\n",
        t.stdoutText(),
    );
}

test "t069_useful_hides_closed_but_keeps_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableV4(t.ctx.allocator, 53);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanUdpWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--ports",       "53",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanUdpWith(
        &t2.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--ports",       "53",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        .{ .v4 = test_source_v4 },
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 53 : timeout (perhaps open)\n",
        t2.stdoutText(),
    );
}

test "t069_ipv6_closed_on_unreach" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildPortUnreachableV6(t.ctx.allocator, 5353);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanUdpWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--ports",      "5353",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 - 5353 : closed\n",
        t.stdoutText(),
    );
}
