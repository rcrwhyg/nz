//! 工具 49：通过 sniff+spoof 探测 ICMP Echo（ping-icmp）。
//!
//! 对照 `spec/netwox/diagnose/049.md` 与 `modules/ping.c`：按本机路由
//! 选择源地址，发送 IPv4/IPv6 ICMP Echo Request，等待同 id/sequence 的
//! Echo Reply。测试注入假嗅探与假发送通道，不访问真实网络。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const Sniff = nz_net.net.sniff.Sniff;
const SniffDlt = nz_net.net.sniff.Dlt;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

/// netwib Ping 固定 Echo 载荷。
pub const ping_data: []const u8 = "abcdefghijkm";
const capture_buffer_len: usize = 65550;

/// 工具 49 失败。
pub const PingIcmpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 sniff/spoof 后端。
    Unsupported,
    /// 通道打开、读写或路由解析失败。
    Channel,
    /// Ether 路径收到的嗅探通道不是 Ethernet DLT。
    InvalidDlt,
    /// ICMP/IP 组帧或地址族不匹配。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

/// 共用 Ping 工具错误别名。
pub const PingError = PingIcmpError;

const Options = struct {
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    max_count: u32,
    max_ms: u32,
    beep: bool,
    display01: bool,
};

/// 共用 Ping 循环参数。
pub const LoopOptions = struct {
    /// 探测次数；0 表示无限。
    max_count: u32,
    /// 单次等待毫秒数。
    max_ms: u32,
    /// 是否在匹配时输出 BEL。
    beep: bool,
    /// 是否只输出最终 `0`/`1` 且强制只发一次。
    display01: bool,
};

/// 单次 Ping 循环的地址与链路配置。
pub const LoopConfig = struct {
    /// 请求源 IP，也是回复目的 IP。
    source: IpAddress,
    /// 请求目的 IP，也是回复源 IP。
    destination: IpAddress,
    /// 非 null 时在 IP 报文外封装该 Ethernet 模板（自动填 ethertype）。
    link_frame: ?EthernetFrame = null,
    /// 非 null 时只接受目的 MAC 等于该值的 Ethernet 回复。
    expected_destination_ethernet: ?EthernetAddress = null,
};

const IcmpProbe = struct {
    fn buildRequest(
        _: *IcmpProbe,
        allocator: std.mem.Allocator,
        config: LoopConfig,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) PingError![]u8 {
        return pingBuildRequest(
            allocator,
            config.source,
            config.destination,
            id,
            random,
            failure,
        );
    }

    fn matchesReply(
        _: *const IcmpProbe,
        config: LoopConfig,
        id: u32,
        dlt: SniffDlt,
        frame: []const u8,
    ) bool {
        return pingMatchesReply(
            config.source,
            config.destination,
            id,
            dlt,
            frame,
            config.expected_destination_ethernet,
        );
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 路由解析得到的目的地址与出接口。
pub const RouteTarget = struct {
    /// 本机优选源地址。
    source: IpAddress,
    /// 调用的 `allocator` 持有的接口名。
    device_name: []u8,
};

/// 默认入口：真实本机路由、嗅探与 spoof 通道。
pub fn runPingIcmp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingIcmpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = IcmpProbe{};
            try runRouted(
                ctx,
                options.destination,
                options.spoofip,
                loopOptions(options),
                IcmpProbe,
                &probe,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 按本机路由打开嗅探/IP spoof 通道并执行指定 Probe 的 Ping 循环。
pub fn runRouted(
    ctx: *RunCtx,
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    options: LoopOptions,
    comptime Probe: type,
    probe: *Probe,
    failure: ?*Fail,
) PingIcmpError!void {
    const route = try resolveRoute(ctx, destination, failure);
    defer ctx.allocator.free(route.device_name);

    const filter = try captureFilter(ctx.allocator, destination);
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
            return PingIcmpError.Unsupported;
        },
        else => {
            setOpenFailure(failure, "sniff channel", route.device_name);
            return PingIcmpError.Channel;
        },
    };
    defer sniff.close();

    var spoof = IpSpoof.open(ctx.io, ctx.allocator, spoofip) catch |open_error|
        switch (open_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setOpenFailure(failure, "spoof IP channel", null);
                return PingIcmpError.Channel;
            },
        };
    defer spoof.close();

    var random = spoof_common.SystemRandom{ .io = ctx.io };
    try runLoopWithProbe(
        Probe,
        ctx,
        options,
        .{ .source = route.source, .destination = destination },
        probe,
        &sniff,
        &spoof,
        &random,
        failure,
    );
}

/// 注入嗅探/发送通道运行（测试/回放）。
pub fn runPingIcmpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingIcmpError![]u8 {
    var random = spoof_common.FixedRandom{};
    return runPingIcmpWithRandom(
        ctx,
        tool_arguments,
        source,
        sniff,
        spoof,
        &random,
        failure,
    );
}

fn runPingIcmpWithRandom(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingIcmpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            if (!sameFamily(source, options.destination)) {
                setOperationFailure(failure, "source family");
                return PingIcmpError.Encode;
            }
            try runLoop(
                ctx,
                loopOptions(options),
                .{ .source = source, .destination = options.destination },
                sniff,
                spoof,
                random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn loopOptions(options: Options) LoopOptions {
    return .{
        .max_count = options.max_count,
        .max_ms = options.max_ms,
        .beep = options.beep,
        .display01 = options.display01,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingIcmpError!ParseOutcome {
    const schema = tool_schemas.tool49Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingIcmpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingIcmpError.Parse;
            };
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return PingIcmpError.Parse;
            };
            return .{ .options = .{
                .destination = destination,
                .spoofip = spoofip,
                .max_count = values.getU32('c') orelse std.math.maxInt(u32),
                .max_ms = values.getU32('m') orelse 1000,
                .beep = values.getBool('b') orelse false,
                .display01 = values.getBool('1') orelse false,
            } };
        },
    }
}

/// 按目的地址解析本机源地址与出接口名。
pub fn resolveRoute(
    ctx: *RunCtx,
    destination: IpAddress,
    failure: ?*Fail,
) PingIcmpError!RouteTarget {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch |query_error| switch (query_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "route reach");
            return PingIcmpError.Channel;
        },
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    const reach = snapshot.reach(destination) catch {
        setOperationFailure(failure, "route reach");
        return PingIcmpError.Channel;
    };
    if (reach.unresolved) {
        setOperationFailure(failure, "route reach");
        return PingIcmpError.Channel;
    }
    const source = reach.source_ip orelse {
        setOperationFailure(failure, "route source");
        return PingIcmpError.Channel;
    };
    if (!sameFamily(source, destination)) {
        setOperationFailure(failure, "route family");
        return PingIcmpError.Channel;
    }
    const device_number = reach.device_number orelse {
        setOperationFailure(failure, "route device");
        return PingIcmpError.Channel;
    };
    for (snapshot.devices) |device| {
        if (device.number != device_number) continue;
        const name = ctx.allocator.dupe(u8, device.real_name) catch
            return error.OutOfMemory;
        return .{ .source = source, .device_name = name };
    }
    setOperationFailure(failure, "route device");
    return PingIcmpError.Channel;
}

/// 为目的地址生成嗅探过滤器；IPv6 host 超出当前 BPF 子集时回退为无过滤。
pub fn captureFilter(
    allocator: std.mem.Allocator,
    destination: IpAddress,
) PingIcmpError!?[]u8 {
    return switch (destination) {
        .v4 => |address| blk: {
            const text = address.textAlloc(allocator) catch return error.OutOfMemory;
            defer allocator.free(text);
            break :blk std.fmt.allocPrint(allocator, "host {s}", .{text}) catch
                return error.OutOfMemory;
        },
        .v6 => null,
    };
}

/// 执行共用 Ping 循环：发请求、读回复、匹配 id/sequence 并按配置输出。
pub fn runLoop(
    ctx: *RunCtx,
    options: LoopOptions,
    config: LoopConfig,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingIcmpError!void {
    var probe = IcmpProbe{};
    return runLoopWithProbe(
        IcmpProbe,
        ctx,
        options,
        config,
        &probe,
        sniff,
        spoof,
        random,
        failure,
    );
}

/// 以自定义 Probe 执行共用 Ping 循环。
pub fn runLoopWithProbe(
    comptime Probe: type,
    ctx: *RunCtx,
    options: LoopOptions,
    config: LoopConfig,
    probe: *Probe,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingIcmpError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    var remaining_count: u32 = if (options.display01)
        1
    else if (options.max_count == 0)
        std.math.maxInt(u32)
    else
        options.max_count;
    var reached = false;

    while (remaining_count > 0) {
        const id = random.nextU32();
        {
            const request_ip = try probe.buildRequest(
                ctx.allocator,
                config,
                id,
                random,
                failure,
            );
            defer ctx.allocator.free(request_ip);
            var framed_request: ?[]u8 = null;
            defer if (framed_request) |owned| ctx.allocator.free(owned);
            const request = if (config.link_frame) |template| blk: {
                var frame = template;
                frame.ether_type = switch (config.destination) {
                    .v4 => .ipv4,
                    .v6 => .ipv6,
                };
                framed_request = frame.encodeWithPayload(
                    ctx.allocator,
                    request_ip,
                ) catch {
                    setOperationFailure(failure, "packet encode");
                    return PingIcmpError.Encode;
                };
                break :blk framed_request.?;
            } else request_ip;
            spoof.send(request) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "spoof IP is");
                    return PingIcmpError.Unsupported;
                },
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .send,
                                .subject = "ping request",
                            },
                        };
                    }
                    return PingIcmpError.Channel;
                },
            };
        }

        const start = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        const deadline = start.addDuration(.{
            .clock = .awake,
            .raw = std.Io.Duration.fromMilliseconds(@intCast(options.max_ms)),
        });
        var received_any = false;
        var matched = false;
        while (true) {
            const remaining_ms = remainingMilliseconds(ctx.io, deadline);
            const captured = sniff.read(capture, remaining_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .read,
                                    .subject = "ping reply",
                                },
                            };
                        }
                        return PingIcmpError.Channel;
                    },
                };
            const frame = captured orelse break;
            received_any = true;
            if (probe.matchesReply(config, id, sniff.dlt(), frame)) {
                if (@hasDecl(Probe, "onMatched")) {
                    try probe.onMatched(
                        ctx,
                        config,
                        sniff.dlt(),
                        frame,
                        spoof,
                        random,
                        failure,
                    );
                }
                matched = true;
                break;
            }
            const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
            if (now.compare(.gte, deadline)) break;
        }

        if (matched) {
            reached = true;
            if (options.beep) {
                try writeOutput(ctx, "\x07", failure);
            }
            if (!options.display01) {
                try writeOutput(ctx, "Ok\n", failure);
            }
        }

        remaining_count -= 1;
        if (remaining_count == 0) break;
        if (received_any) {
            try sleepUntil(ctx, deadline, failure);
        }
    }

    if (options.display01) {
        try writeOutput(ctx, if (reached) "1\n" else "0\n", failure);
    }
}

fn pingBuildRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    random: anytype,
    failure: ?*Fail,
) PingIcmpError![]u8 {
    if (!sameFamily(source, destination)) {
        setOperationFailure(failure, "source family");
        return PingIcmpError.Encode;
    }
    const echo_id: u16 = @intCast(id & 0xFF);
    const echo_sequence: u16 = @truncate(id >> 16);
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => unreachable,
            };
            const icmp = Icmp4Packet{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = echo_id,
                    .sequence_number = echo_sequence,
                    .data = ping_data,
                } },
            };
            const payload = icmp.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return PingIcmpError.Encode;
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
                return PingIcmpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => unreachable,
                .v6 => |value| value,
            };
            const icmp = Icmp6Packet{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = echo_id,
                    .sequence_number = echo_sequence,
                    .data = ping_data,
                } },
            };
            const payload = icmp.encodeWithIpv6Pseudo(allocator, src, dst) catch {
                setOperationFailure(failure, "packet encode");
                return PingIcmpError.Encode;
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
                return PingIcmpError.Encode;
            };
        },
    };
}

fn pingMatchesReply(
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    dlt: SniffDlt,
    frame: []const u8,
    expected_destination_ethernet: ?EthernetAddress,
) bool {
    const ip_bytes = extractIpBytes(
        frame,
        dlt,
        expected_destination_ethernet,
    ) orelse return false;
    const echo_id: u16 = @intCast(id & 0xFF);
    const echo_sequence: u16 = @truncate(id >> 16);
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |value| value,
                .v6 => break :blk false,
            };
            const ip = Ipv4Packet.decode(ip_bytes) catch break :blk false;
            if (!ip.packet.resolvedProtocol().eql(.icmp)) break :blk false;
            if (!ip.packet.source.eql(dst)) break :blk false;
            if (!ip.packet.destination.eql(src)) break :blk false;
            const icmp = Icmp4Packet.decode(ip.payload) catch break :blk false;
            if (icmp.kind != .echo_reply or icmp.code != 0) break :blk false;
            break :blk switch (icmp.message) {
                .echo => |echo| echo.id == echo_id and
                    echo.sequence_number == echo_sequence,
                else => false,
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => break :blk false,
                .v6 => |value| value,
            };
            const ip = Ipv6Packet.decode(ip_bytes) catch break :blk false;
            if (!ip.packet.source.eql(dst)) break :blk false;
            if (!ip.packet.destination.eql(src)) break :blk false;
            const upper = nz_net.pkt.locateIpv6UpperLayer(
                ip.packet.next_header,
                ip.payload,
            ) catch break :blk false;
            if (upper.next_protocol != 58) break :blk false;
            const icmp = Icmp6Packet.decode(
                ip.payload[upper.payload_offset..],
            ) catch break :blk false;
            if (icmp.kind != .echo_reply or icmp.code != 0) break :blk false;
            break :blk switch (icmp.message) {
                .echo => |echo| echo.id == echo_id and
                    echo.sequence_number == echo_sequence,
                else => false,
            };
        },
    };
}

/// 从嗅探帧中提取 IP 报文字节；Ethernet 路径可选校验目的 MAC。
pub fn extractIpBytes(
    frame: []const u8,
    dlt: SniffDlt,
    expected_destination_ethernet: ?EthernetAddress,
) ?[]const u8 {
    return switch (dlt) {
        .raw => frame,
        .ether => blk: {
            const decoded = EthernetFrame.decode(frame) catch break :blk null;
            if (expected_destination_ethernet) |expected| {
                if (!decoded.frame.destination.eql(expected)) {
                    break :blk null;
                }
            }
            const ether_type = decoded.frame.resolvedEtherType();
            if (!ether_type.eql(.ipv4) and !ether_type.eql(.ipv6)) {
                break :blk null;
            }
            break :blk decoded.payload;
        },
        .other => null,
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

fn sleepUntil(
    ctx: *RunCtx,
    deadline: std.Io.Clock.Timestamp,
    failure: ?*Fail,
) PingIcmpError!void {
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "ping interval");
        return PingIcmpError.Channel;
    };
}

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) PingIcmpError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return PingIcmpError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return PingIcmpError.Output;
    };
}

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(49).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -s|--spoofip         raw/link strategy (advanced, default: best)");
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

const harness = @import("../../test_harness.zig");

fn buildReplyV4(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    destination: Ipv4Address,
    id: u32,
) ![]u8 {
    const icmp = Icmp4Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = @intCast(id & 0xFF),
            .sequence_number = @truncate(id >> 16),
        } },
    };
    const payload = try icmp.encode(allocator);
    defer allocator.free(payload);
    const packet = Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return packet.encodeWithPayload(allocator, payload);
}

fn buildReplyV6(
    allocator: std.mem.Allocator,
    source: Ipv6Address,
    destination: Ipv6Address,
    id: u32,
) ![]u8 {
    const icmp = Icmp6Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = @intCast(id & 0xFF),
            .sequence_number = @truncate(id >> 16),
        } },
    };
    const payload = try icmp.encodeWithIpv6Pseudo(allocator, source, destination);
    defer allocator.free(payload);
    const packet = Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = source,
        .destination = destination,
        .payload = payload,
        .payload_length = null,
    };
    return packet.encode(allocator);
}

// spec `t049_help_parses`
test "t049_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingIcmpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-icmp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t049_echo_reply_ok`
test "t049_echo_reply_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply = try buildReplyV4(t.ctx.allocator, remote, local, 0);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--max-count", "1" },
        .{ .v4 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    const request = try Ipv4Packet.decode(spoof.sent.items[0]);
    try std.testing.expect(request.packet.resolvedProtocol().eql(.icmp));
    const icmp = try Icmp4Packet.decode(request.payload);
    try std.testing.expectEqual(.echo_request, icmp.kind);
    try std.testing.expectEqualStrings(ping_data, icmp.message.echo.data);
}

// spec `t049_display01_one_shot`
test "t049_display01_one_shot" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply = try buildReplyV4(t.ctx.allocator, remote, local, 0);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--max-count", "9",
            "--display01",
        },
        .{ .v4 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("1\n", t.stdoutText());

    var timeout_sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var timeout_spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer timeout_spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--display01" },
        .{ .v4 = local },
        &timeout_sniff,
        &timeout_spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), timeout_spoof.sent.items.len);
    try std.testing.expectEqualStrings("1\n0\n", t.stdoutText());
}

// spec `t049_timeout_no_ok`
test "t049_timeout_no_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20", "--max-count", "1" },
        .{ .v4 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

test "t049_echo_reply_ipv6_and_ether_dlt" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 });
    const remote = Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 });
    const reply = try buildReplyV6(t.ctx.allocator, remote, local, 0);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "2001:db8::20", "--max-count", "1" },
        .{ .v6 = local },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    const request = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 58), request.packet.next_header);
    const icmp = try Icmp6Packet.decode(request.payload);
    try std.testing.expectEqual(.echo_request, icmp.kind);

    const frame = try (EthernetFrame{
        .destination = nz_net.net.ethernet.EthernetAddress.fromBytes(
            .{ 0, 2, 3, 4, 5, 6 },
        ),
        .source = nz_net.net.ethernet.EthernetAddress.fromBytes(
            .{ 0, 8, 9, 10, 11, 12 },
        ),
        .ether_type = .ipv6,
    }).encodeWithPayload(t.ctx.allocator, reply);
    defer t.ctx.allocator.free(frame);
    var ether_frames = [_][]const u8{frame};
    var ether_sniff = nz_net.net.sniff.FakeSniff.withDlt(&ether_frames, .ether);
    var ether_spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer ether_spoof.deinit();
    _ = try runPingIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "2001:db8::20", "--max-count", "1" },
        .{ .v6 = local },
        &ether_sniff,
        &ether_spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\nOk\n", t.stdoutText());
}

test "t049_invalid_destination_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        PingIcmpError.Parse,
        runPingIcmpWith(
            &t.ctx,
            &.{ "--dst-ip", "not-an-ip" },
            .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
            &sniff,
            &spoof,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
