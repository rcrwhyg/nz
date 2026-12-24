//! 工具 65：向 IP 列表发送 ICMP Echo 扫描存活主机（scan-icmp）。
//!
//! 对照 `spec/netwox/diagnose/065.md` 与 `modules/scan.c` 的 PING 路径：
//! 使用最多 200 个并发目标槽位，按 `--min-ms` 节拍发 Echo Request，
//! 在 `--max-ms` 内匹配 Echo Reply；命中打印 `IP : reached`，超时默认打印
//! `IP : unreached`（`--disp-useful` 时隐藏超时）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 65 失败。
pub const ScanIcmpError = ping_icmp.PingError;

/// 并发目标槽位上限。
pub const max_simultaneous_targets: usize = 200;
const capture_buffer_len: usize = 65550;
const echo_payload: []const u8 = "abcdefghijkm";

const Options = struct {
    addresses: IpAddressSet,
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
    id: u32,
    expire_at: std.Io.Clock.Timestamp,
};

/// 解码后的 ICMP Echo Reply 关键字段。
pub const IcmpEchoReply = struct {
    /// 回复源 IP。
    source: IpAddress,
    /// Echo 标识符。
    id: u16,
    /// Echo sequence。
    sequence_number: u16,
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runScanIcmp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanIcmpError![]u8 {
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
                    return ScanIcmpError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", route.device_name);
                    return ScanIcmpError.Channel;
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
                    return ScanIcmpError.Channel;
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
pub fn runScanIcmpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanIcmpError![]u8 {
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
) ScanIcmpError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = options.addresses.iterator();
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
                try printStatus(ctx, slot.destination, "unreached", failure);
            }
        }

        if (!last_target_tried) {
            var needs_expiry: [max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            for (slots[0..target_limit], 0..) |*slot, index| {
                if (slot.in_use) continue;
                const destination = iterator.next() orelse {
                    last_target_tried = true;
                    break;
                };
                if (options.min_ms > 0) {
                    try waitForSendSlot(
                        ctx,
                        &next_allowed,
                        failure,
                    );
                }
                const id = random.nextU32();
                {
                    const request = try buildEchoRequest(
                        ctx.allocator,
                        source,
                        destination,
                        id,
                        random,
                        failure,
                    );
                    defer ctx.allocator.free(request);
                    spoof.send(request) catch |send_error| switch (send_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.NotImplemented => {
                            setUnsupported(failure, "spoof IP is");
                            return ScanIcmpError.Unsupported;
                        },
                        else => {
                            setOperationFailure(failure, "send scan request");
                            return ScanIcmpError.Channel;
                        },
                    };
                }
                slot.* = .{
                    .in_use = true,
                    .destination = destination,
                    .id = id,
                    .expire_at = undefined,
                };
                needs_expiry[index] = true;
                filled_any = true;
                if (options.min_ms > 0) {
                    next_allowed = nowTimestamp(ctx).addDuration(.{
                        .clock = .awake,
                        .raw = std.Io.Duration.fromMilliseconds(options.min_ms),
                    });
                }
            }
            if (filled_any) {
                const expire_at = nowTimestamp(ctx).addDuration(.{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(options.max_ms),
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
                        return ScanIcmpError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..target_limit],
                source,
                dlt,
                frame,
                failure,
            );
            timeout_ms = 0;
        }
    }
}

/// 将 `--numtargets` 钳到并发槽位上限。
pub fn effectiveTargetCount(requested: u32) usize {
    return @intCast(@min(requested, @as(u32, max_simultaneous_targets)));
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanIcmpError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanIcmpError.Channel;
    };
}

/// 构造一次 ICMPv4/v6 Echo Request（TTL/hop limit 128）。
pub fn buildEchoRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    random: anytype,
    failure: ?*Fail,
) ScanIcmpError![]u8 {
    const echo_id: u16 = @intCast(id & 0xFF);
    const sequence_number: u16 = @truncate(id >> 16);
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return ScanIcmpError.Encode;
                },
            };
            const icmp = Icmp4Packet{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = echo_id,
                    .sequence_number = sequence_number,
                    .data = echo_payload,
                } },
            };
            const payload = icmp.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return ScanIcmpError.Encode;
            };
            defer allocator.free(payload);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 128,
                .protocol = .icmp,
                .header_checksum = null,
                .source = src,
                .destination = dst,
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            };
            break :blk packet.encodeWithPayload(allocator, payload) catch {
                setOperationFailure(failure, "packet encode");
                return ScanIcmpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return ScanIcmpError.Encode;
                },
                .v6 => |address| address,
            };
            const icmp = Icmp6Packet{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = echo_id,
                    .sequence_number = sequence_number,
                    .data = echo_payload,
                } },
            };
            const payload = icmp.encodeWithIpv6Pseudo(allocator, src, dst) catch {
                setOperationFailure(failure, "packet encode");
                return ScanIcmpError.Encode;
            };
            defer allocator.free(payload);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 58,
                .hop_limit = 128,
                .source = src,
                .destination = dst,
                .payload = payload,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return ScanIcmpError.Encode;
            };
        },
    };
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    source: IpAddress,
    dlt: Dlt,
    frame: []const u8,
    failure: ?*Fail,
) ScanIcmpError!void {
    const ip_bytes = ping_icmp.extractIpBytes(frame, dlt, null) orelse return;
    const reply = decodeEchoReply(source, ip_bytes) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.source)) continue;
        if (reply.id != @as(u16, @intCast(slot.id & 0xFF))) continue;
        if (reply.sequence_number != @as(u16, @truncate(slot.id >> 16))) continue;
        slot.in_use = false;
        try printStatus(ctx, slot.destination, "reached", failure);
        return;
    }
}

/// 从已解包的 IP 报文中匹配目的为本机源 IP 的 Echo Reply。
pub fn decodeEchoReply(source: IpAddress, ip_bytes: []const u8) ?IcmpEchoReply {
    if (ip_bytes.len == 0) return null;
    return switch (ip_bytes[0] >> 4) {
        4 => blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => break :blk null,
            };
            const ip = Ipv4Packet.decode(ip_bytes) catch break :blk null;
            if (!ip.packet.resolvedProtocol().eql(.icmp)) break :blk null;
            if (!ip.packet.destination.eql(src)) break :blk null;
            const icmp = Icmp4Packet.decode(ip.payload) catch break :blk null;
            if (icmp.kind != .echo_reply or icmp.code != 0) break :blk null;
            const echo = switch (icmp.message) {
                .echo => |message| message,
                else => break :blk null,
            };
            break :blk .{
                .source = .{ .v4 = ip.packet.source },
                .id = echo.id,
                .sequence_number = echo.sequence_number,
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
            if (upper.next_protocol != 58) break :blk null;
            const icmp = Icmp6Packet.decode(
                ip.payload[upper.payload_offset..],
            ) catch break :blk null;
            if (icmp.kind != .echo_reply or icmp.code != 0) break :blk null;
            const echo = switch (icmp.message) {
                .echo => |message| message,
                else => break :blk null,
            };
            break :blk .{
                .source = .{ .v6 = ip.packet.source },
                .id = echo.id,
                .sequence_number = echo.sequence_number,
            };
        },
        else => null,
    };
}

/// 输出 `{ip} : {status}` 单行并刷新。
pub fn printStatus(
    ctx: *RunCtx,
    address: IpAddress,
    status: []const u8,
    failure: ?*Fail,
) ScanIcmpError!void {
    const text = address.textAlloc(ctx.allocator) catch return error.OutOfMemory;
    defer ctx.allocator.free(text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("{s} : {s}\n", .{ text, status });
    try writeOutput(ctx, line.slice(), failure);
}

fn nowTimestamp(ctx: *RunCtx) std.Io.Clock.Timestamp {
    return std.Io.Clock.Timestamp.now(ctx.io, .awake);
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
) ScanIcmpError!ParseOutcome {
    const schema = tool_schemas.tool65Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanIcmpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanIcmpError.Parse;
            };
            var check_iterator = addresses.iterator();
            if (check_iterator.next() == null) {
                setInvalid(failure, "ips", ips_text);
                return ScanIcmpError.Parse;
            }
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return ScanIcmpError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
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
    const meta = tool_schemas.textMetaForTool(65).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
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

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) ScanIcmpError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return ScanIcmpError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return ScanIcmpError.Output;
    };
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

fn buildEchoReplyV4(
    allocator: std.mem.Allocator,
    target: Ipv4Address,
    source: Ipv4Address,
    id: u16,
    sequence_number: u16,
) ![]u8 {
    const icmp = Icmp4Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = id,
            .sequence_number = sequence_number,
            .data = echo_payload,
        } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = target,
        .destination = source,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildEchoReplyV6(
    allocator: std.mem.Allocator,
    target: Ipv6Address,
    source: Ipv6Address,
    id: u16,
    sequence_number: u16,
) ![]u8 {
    const icmp = Icmp6Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = id,
            .sequence_number = sequence_number,
            .data = echo_payload,
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(allocator, target, source);
    defer allocator.free(icmp_bytes);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = target,
        .destination = source,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t065_help_parses`
test "t065_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runScanIcmpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-icmp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t065_reached_line`：注入 Reply 出现 reached
test "t065_reached_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildEchoReplyV4(
        t.ctx.allocator,
        test_target_v4,
        test_source_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanIcmpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("192.0.2.20 : reached\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const request = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 128), request.packet.time_to_live);
    const icmp = try Icmp4Packet.decode(request.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp4Type.echo_request, icmp.kind);
    try std.testing.expectEqualStrings(echo_payload, icmp.message.echo.data);
}

// spec `t065_numtargets_clamp`：--numtargets 500 钳到 200
test "t065_numtargets_clamp" {
    try std.testing.expectEqual(@as(usize, 200), effectiveTargetCount(500));
    try std.testing.expectEqual(@as(usize, 200), effectiveTargetCount(200));
    try std.testing.expectEqual(@as(usize, 20), effectiveTargetCount(20));
}

test "t065_unreached_respects_disp_useful" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanIcmpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("192.0.2.20 : unreached\n", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanIcmpWith(
        &t2.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        .{ .v4 = test_source_v4 },
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings("", t2.stdoutText());
}

test "t065_ipv6_reached_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildEchoReplyV6(
        t.ctx.allocator,
        test_target_v6,
        test_source_v6,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanIcmpWith(
        &t.ctx,
        &.{
            "--ips",        "2001:db8::20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("2001:db8::20 : reached\n", t.stdoutText());
    const request = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 128), request.packet.hop_limit);
    try std.testing.expectEqual(@as(u8, 58), request.packet.next_header);
}

test "t065_multiple_targets_reached" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const second_target = Ipv4Address.fromBytes(.{ 192, 0, 2, 21 });
    const first_reply = try buildEchoReplyV4(
        t.ctx.allocator,
        test_target_v4,
        test_source_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(first_reply);
    const second_reply = try buildEchoReplyV4(
        t.ctx.allocator,
        second_target,
        test_source_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(second_reply);
    var frames = [_][]const u8{ first_reply, second_reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanIcmpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20,192.0.2.21",
            "--max-ms",     "0",
            "--numtargets", "2",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualStrings(
        "192.0.2.20 : reached\n192.0.2.21 : reached\n",
        t.stdoutText(),
    );
}
