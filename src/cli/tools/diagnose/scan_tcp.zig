//! 工具 67：对 IP 列表与端口列表执行 TCP SYN 扫描（scan-tcp）。
//!
//! 对照 `spec/netwox/diagnose/067.md` 与 `modules/scan.c` 的 TCP 路径：
//! 最多 200 个并发目标槽位，按 `--min-ms` 发送 SYN，在 `--max-ms` 内
//! 匹配 SYN+ACK（open）或 RST+ACK（closed）；无回复记为 timeout。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const trace_tcp = @import("trace_tcp.zig");
const scan_icmp = @import("scan_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 67 失败。
pub const ScanTcpError = ping_icmp.PingError;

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

/// 一个 IP × 端口扫描目标。
pub const TargetPair = struct {
    /// 目标 IP。
    address: IpAddress,
    /// 目标端口。
    port: u16,
};

/// 按「每个 IP 依次遍历全部端口」展开目标。
pub const TargetIterator = struct {
    ips: nz_net.net.ip_set.IpAddressSetIterator,
    port_set: *const PortSet,
    ports: nz_net.net.port_set.PortSetIterator = undefined,
    current_ip: ?IpAddress = null,
    initialized: bool = false,

    /// 由 IP 集合与端口集合构造迭代器。
    pub fn init(addresses: *const IpAddressSet, ports: *const PortSet) TargetIterator {
        return .{ .ips = addresses.iterator(), .port_set = ports };
    }

    /// 下一个 IP×端口组合；耗尽返回 null。
    pub fn next(self: *TargetIterator) ?TargetPair {
        if (!self.initialized) {
            self.initialized = true;
            self.current_ip = self.ips.next() orelse return null;
            self.ports = self.port_set.iterator();
        } else if (self.ports.next()) |port| {
            return .{ .address = self.current_ip.?, .port = port };
        } else {
            self.current_ip = self.ips.next() orelse return null;
            self.ports = self.port_set.iterator();
        }
        const port = self.ports.next() orelse return null;
        return .{ .address = self.current_ip.?, .port = port };
    }
};

const ScanTarget = struct {
    in_use: bool,
    destination: IpAddress,
    destination_port: u16,
    id: u32,
    source_port: u16,
    expire_at: std.Io.Clock.Timestamp,
};

/// 解码后的 TCP 扫描回复。
pub const TcpReplyInfo = struct {
    /// 回复源 IP。
    source: IpAddress,
    /// 回复 TCP 头。
    tcp: TcpHeader,
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runScanTcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanTcpError![]u8 {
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
                    return ScanTcpError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", route.device_name);
                    return ScanTcpError.Channel;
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
                    return ScanTcpError.Channel;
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
pub fn runScanTcpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanTcpError![]u8 {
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
) ScanTcpError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = scan_icmp.effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = TargetIterator.init(&options.addresses, &options.ports);
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..target_limit]) |*slot| {
            if (!slot.in_use) continue;
            if (!now.compare(.gte, slot.expire_at)) continue;
            slot.in_use = false;
            if (!options.only_useful) {
                try printTargetStatus(
                    ctx,
                    slot.destination,
                    slot.destination_port,
                    "timeout",
                    failure,
                );
            }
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
                const id = random.nextU32();
                const source_port = nextEphemeralPort(random);
                {
                    const request = try trace_tcp.buildTcpRequest(
                        ctx.allocator,
                        source,
                        pair.address,
                        128,
                        id,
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
                            return ScanTcpError.Unsupported;
                        },
                        else => {
                            setOperationFailure(failure, "send scan request");
                            return ScanTcpError.Channel;
                        },
                    };
                }
                slot.* = .{
                    .in_use = true,
                    .destination = pair.address,
                    .destination_port = pair.port,
                    .id = id,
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
                        return ScanTcpError.Channel;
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
) ScanTcpError!void {
    const ip_bytes = ping_icmp.extractIpBytes(frame, dlt, null) orelse return;
    const reply = decodeTcpReply(source, ip_bytes) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.source)) continue;
        if (reply.tcp.source_port != slot.destination_port) continue;
        if (reply.tcp.destination_port != slot.source_port) continue;
        if (reply.tcp.acknowledgement_number != slot.id +% 1) continue;
        if (reply.tcp.syn and reply.tcp.ack) {
            slot.in_use = false;
            try printTargetStatus(
                ctx,
                slot.destination,
                slot.destination_port,
                "open",
                failure,
            );
            return;
        }
        if (reply.tcp.rst and reply.tcp.ack) {
            slot.in_use = false;
            if (!only_useful) {
                try printTargetStatus(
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
}

/// 从已解包的 IP 报文中解码发往本机源 IP 的 TCP 回复。
pub fn decodeTcpReply(source: IpAddress, ip_bytes: []const u8) ?TcpReplyInfo {
    if (ip_bytes.len == 0) return null;
    return switch (ip_bytes[0] >> 4) {
        4 => blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => break :blk null,
            };
            const ip = Ipv4Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.resolvedProtocol().eql(.tcp)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const tcp = TcpHeader.decode(ip.payload) catch break :blk null;
            break :blk .{
                .source = .{ .v4 = ip.packet.source },
                .tcp = tcp,
            };
        },
        6 => blk: {
            const src = switch (source) {
                .v4 => break :blk null,
                .v6 => |address| address,
            };
            const ip = Ipv6Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const upper = nz_net.pkt.locateIpv6UpperLayer(
                ip.packet.next_header,
                ip.payload,
            ) catch break :blk null;
            if (upper.next_protocol != 6) break :blk null;
            const tcp = TcpHeader.decode(
                ip.payload[upper.payload_offset..],
            ) catch break :blk null;
            break :blk .{
                .source = .{ .v6 = ip.packet.source },
                .tcp = tcp,
            };
        },
        else => null,
    };
}

fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanTcpError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanTcpError.Channel;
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

/// 输出 `{ip} - {port} : {status}` 单行并刷新。
pub fn printTargetStatus(
    ctx: *RunCtx,
    address: IpAddress,
    port: u16,
    status: []const u8,
    failure: ?*Fail,
) ScanTcpError!void {
    const text = address.textAlloc(ctx.allocator) catch return error.OutOfMemory;
    defer ctx.allocator.free(text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("{s} - {d} : {s}\n", .{ text, port, status });
    try writeOutput(ctx, line.slice(), failure);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanTcpError!ParseOutcome {
    const schema = tool_schemas.tool67Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanTcpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanTcpError.Parse;
            };
            var ip_check = addresses.iterator();
            if (ip_check.next() == null) {
                setInvalid(failure, "ips", ips_text);
                return ScanTcpError.Parse;
            }
            const ports_text = values.getString('p').?;
            const ports = PortSet.parse(ctx.allocator, ports_text) catch {
                setInvalid(failure, "ports", ports_text);
                return ScanTcpError.Parse;
            };
            var port_check = ports.iterator();
            if (port_check.next() == null) {
                setInvalid(failure, "ports", ports_text);
                return ScanTcpError.Parse;
            }
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return ScanTcpError.Parse;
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

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) ScanTcpError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return ScanTcpError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return ScanTcpError.Output;
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(67).?;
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

fn buildTcpReplyV4(
    allocator: std.mem.Allocator,
    target: Ipv4Address,
    target_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = target_port,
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
        target,
        test_source_v4,
        .tcp,
        &.{},
    );
    defer allocator.free(segment);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .tcp,
        .header_checksum = null,
        .source = target,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, segment);
}

fn buildTcpReplyV6(
    allocator: std.mem.Allocator,
    target: Ipv6Address,
    target_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = target_port,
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
        target,
        test_source_v6,
        6,
        &.{},
    );
    defer allocator.free(segment);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 128,
        .source = target,
        .destination = test_source_v6,
        .payload = segment,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t067_help_parses`
test "t067_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runScanTcpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ports") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t067_open_line`：SYN+ACK -> `{ip} - {port} : open`
test "t067_open_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_target_v4,
        80,
        1024,
        1,
        true,
        false,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanTcpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "80",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 80 : open\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 128), sent.packet.time_to_live);
    const tcp = try TcpHeader.decode(sent.payload);
    try std.testing.expect(tcp.syn);
    try std.testing.expect(!tcp.ack);
    try std.testing.expectEqual(@as(u16, 1024), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 80), tcp.destination_port);
}

// spec `t067_useful_hides_closed`：--disp-useful 时不打 closed
test "t067_useful_hides_closed" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_target_v4,
        80,
        1024,
        1,
        false,
        true,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanTcpWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--ports",       "80",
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
}

test "t067_closed_and_timeout_lines" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_target_v4,
        80,
        1024,
        1,
        false,
        true,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanTcpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "80",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 80 : closed\n",
        t.stdoutText(),
    );

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanTcpWith(
        &t2.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "80",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 80 : timeout\n",
        t2.stdoutText(),
    );
}

test "t067_multiple_ports_open" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const first_reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_target_v4,
        80,
        1024,
        1,
        true,
        false,
    );
    defer t.ctx.allocator.free(first_reply);
    const second_reply = try buildTcpReplyV4(
        t.ctx.allocator,
        test_target_v4,
        443,
        1024,
        1,
        true,
        false,
    );
    defer t.ctx.allocator.free(second_reply);
    var frames = [_][]const u8{ first_reply, second_reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanTcpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--ports",      "80,443",
            "--max-ms",     "0",
            "--numtargets", "2",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 - 80 : open\n192.0.2.20 - 443 : open\n",
        t.stdoutText(),
    );
}

test "t067_ipv6_open" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildTcpReplyV6(
        t.ctx.allocator,
        test_target_v6,
        443,
        1024,
        1,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanTcpWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--ports",      "443",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 - 443 : open\n",
        t.stdoutText(),
    );
}
