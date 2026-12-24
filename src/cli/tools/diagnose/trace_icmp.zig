//! 工具 57：通过逐跳 ICMP Echo 列出路径上路由器（trace-icmp）。
//!
//! 对照 `spec/netwox/diagnose/057.md` 与 `modules/tracert.c` 的 ICMP 路径：
//! TTL/hop limit 从 `--min-ttl` 增至 `--max-ttl`，收到内嵌原始请求匹配的
//! ICMP Time Exceeded 记为中间跳，收到匹配 id/sequence 的 Echo Reply 停在
//! 目标。输出格式为 `TTL : IP`，`--resolve` 追加主机名或 `unresolved`。

const std = @import("std");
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
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 57 失败。
pub const TraceIcmpError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

/// 单次 Traceroute 循环参数。
pub const TraceLoopOptions = struct {
    /// 起始 TTL / hop limit。
    min_ttl: u8,
    /// 最大 TTL / hop limit。
    max_ttl: u8,
    /// 每跳等待毫秒数。
    max_ms: u32,
    /// 是否反查并显示主机名。
    resolve: bool,
};

/// 单次 Traceroute 的地址与链路配置。
pub const TraceConfig = struct {
    /// 请求源 IP，也是回复目的 IP。
    source: IpAddress,
    /// 请求目的 IP。
    destination: IpAddress,
    /// 非 null 时在 IP 报文外封装 Ethernet 模板（自动填 ethertype）。
    link_frame: ?EthernetFrame = null,
    /// 非 null 时只接受目的 MAC 等于该值的 Ethernet 回复。
    expected_destination_ethernet: ?EthernetAddress = null,
};

/// 构造 EthIP Traceroute 的嗅探过滤器。
///
/// IPv4 使用 `arp or host <源 IP>`；IPv6 因当前 BPF 子集不支持 IPv6 host，
/// 使用 `icmp6` 覆盖所有所需回复。
pub fn ethCaptureFilter(
    allocator: std.mem.Allocator,
    source: IpAddress,
) TraceIcmpError![]u8 {
    switch (source) {
        .v4 => |address| {
            const text = address.textAlloc(allocator) catch return error.OutOfMemory;
            defer allocator.free(text);
            var filter = memfmt.Buf.init(allocator);
            defer filter.deinit();
            try filter.print("arp or host {s}", .{text});
            return filter.toOwned();
        },
        .v6 => return allocator.dupe(u8, "icmp6") catch return error.OutOfMemory,
    }
}

const Options = struct {
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    loop: TraceLoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 一条匹配的 Traceroute 回复。
pub const TraceMatch = struct {
    /// 本跳地址：中间路由器或最终目标。
    hop: IpAddress,
    /// 是否已到达最终目标。
    destination_reached: bool,
    /// TCP/UDP 目标的端口状态；非端口探测为 null。
    port_open: ?bool = null,
    /// 打印跳行前是否输出协议错误提示（工具 63 使用）。
    error_note: bool = false,
};

/// 一次 Traceroute 中记录的单跳结果。
pub const TraceHopRecord = struct {
    /// 本轮 TTL / hop limit。
    ttl: u16,
    /// 命中的跳地址。
    hop: IpAddress,
    /// 是否到达最终目标。
    destination_reached: bool,
    /// TCP/UDP 目标的端口状态；无端口语义为 null。
    port_open: ?bool = null,
    /// 达到 max-ttl 后补记的假终点。
    is_fake: bool = false,
};

const NeverInterrupt = struct {
    fn requested(_: *const NeverInterrupt) bool {
        return false;
    }
};

/// ICMP Echo Traceroute Probe 适配器。
pub const IcmpProbe = struct {
    /// 构造一次带指定 TTL 的 ICMP Echo Request。
    pub fn buildRequest(
        _: *IcmpProbe,
        allocator: std.mem.Allocator,
        config: TraceConfig,
        ttl: u8,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) TraceIcmpError![]u8 {
        return buildEchoRequest(
            allocator,
            config.source,
            config.destination,
            ttl,
            id,
            random,
            failure,
        );
    }

    /// 判定嗅探帧是否为本轮 Echo 请求的 Time Exceeded 或 Echo Reply。
    pub fn matchesReply(
        _: *const IcmpProbe,
        config: TraceConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) ?TraceMatch {
        const ip_bytes = ping_icmp.extractIpBytes(
            frame,
            dlt,
            config.expected_destination_ethernet,
        ) orelse return null;
        if (inspectTimeExceededIp(
            config.source,
            config.destination,
            ip_bytes,
        )) |match| return match;
        return inspectEchoReplyIp(
            config.source,
            config.destination,
            id,
            ip_bytes,
        );
    }
};

/// 读取 `/etc/hosts` 的本地反向主机名解析器。
///
/// DNS PTR 查询尚未进入当前库能力；未在 hosts 文件命中的地址返回 null，
/// Traceroute 按对照语义打印 `unresolved`。
pub const HostsResolver = struct {
    text: ?[]u8 = null,

    /// 读取 hosts 文件；不可读时按空表处理。
    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
    ) error{OutOfMemory}!HostsResolver {
        const text = std.Io.Dir.cwd().readFileAlloc(
            io,
            "/etc/hosts",
            allocator,
            .limited(1 << 20),
        ) catch |read_error| switch (read_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .text = null },
        };
        return .{ .text = text };
    }

    /// 释放 hosts 文件内容。
    pub fn deinit(self: *HostsResolver, allocator: std.mem.Allocator) void {
        if (self.text) |text| allocator.free(text);
        self.text = null;
    }

    /// 按地址查找 hosts 文件中的首个主机名。
    pub fn resolveHostname(self: *const HostsResolver, address: IpAddress) ?[]const u8 {
        const text = self.text orelse return null;
        return lookupHostsText(text, address);
    }
};

/// 系统反向解析器：hosts 未命中时继续查询系统 DNS PTR。
pub const SystemResolver = struct {
    allocator: std.mem.Allocator,
    resolver: nz_net.net.SystemHostResolver,
    last: ?nz_net.net.ReverseResolution = null,

    /// 由当前上下文初始化。
    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
    ) SystemResolver {
        return .{
            .allocator = allocator,
            .resolver = .{ .io = io },
        };
    }

    /// 释放缓存的上一次反向解析结果。
    pub fn deinit(self: *SystemResolver) void {
        if (self.last) |*last| last.deinit();
        self.last = null;
    }

    /// 返回首个 PTR/hosts 名称；无结果时返回 null。
    pub fn resolveHostname(
        self: *SystemResolver,
        address: IpAddress,
    ) ?[]const u8 {
        if (self.last) |*last| last.deinit();
        self.last = self.resolver.resolveNames(
            self.allocator,
            address,
        ) catch return null;
        const result = self.last.?;
        if (result.names.len == 0) return null;
        return result.names[0];
    }
};

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runTraceIcmp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceIcmpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var probe = IcmpProbe{};
            try runTraceRouted(
                IcmpProbe,
                ctx,
                options.destination,
                options.spoofip,
                options.loop,
                &probe,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 按本机路由打开嗅探/IP spoof 通道并运行指定 Trace Probe。
pub fn runTraceRouted(
    comptime Probe: type,
    ctx: *RunCtx,
    destination: IpAddress,
    spoofip: IpSpoofStrategy,
    options: TraceLoopOptions,
    probe: *Probe,
    failure: ?*Fail,
) TraceIcmpError!void {
    const route = try ping_icmp.resolveRoute(ctx, destination, failure);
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
            return TraceIcmpError.Unsupported;
        },
        else => {
            setOpenFailure(failure, "sniff channel", route.device_name);
            return TraceIcmpError.Channel;
        },
    };
    defer sniff.close();

    var spoof = IpSpoof.open(ctx.io, ctx.allocator, spoofip) catch |open_error|
        switch (open_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setOpenFailure(failure, "spoof IP channel", null);
                return TraceIcmpError.Channel;
            },
        };
    defer spoof.close();

    var random = spoof_common.SystemRandom{ .io = ctx.io };
    var resolver = SystemResolver.init(ctx.allocator, ctx.io);
    defer resolver.deinit();
    try runTraceLoopWithProbe(
        Probe,
        ctx,
        options,
        .{
            .source = route.source,
            .destination = destination,
        },
        probe,
        &sniff,
        &spoof,
        &random,
        &resolver,
        failure,
    );
}

/// 注入嗅探/发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceIcmpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceIcmpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var random = spoof_common.FixedRandom{};
            var probe = IcmpProbe{};
            try runTraceLoopWithProbe(
                IcmpProbe,
                ctx,
                options.loop,
                .{
                    .source = source,
                    .destination = options.destination,
                },
                &probe,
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

/// 执行 ICMP Echo 逐跳 Traceroute 循环。
pub fn runTraceLoop(
    ctx: *RunCtx,
    options: TraceLoopOptions,
    config: TraceConfig,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceIcmpError!void {
    var probe = IcmpProbe{};
    return runTraceLoopWithProbe(
        IcmpProbe,
        ctx,
        options,
        config,
        &probe,
        sniff,
        spoof,
        random,
        resolver,
        failure,
    );
}

/// 以自定义 Probe 执行逐跳 Traceroute 循环。
pub fn runTraceLoopWithProbe(
    comptime Probe: type,
    ctx: *RunCtx,
    options: TraceLoopOptions,
    config: TraceConfig,
    probe: *Probe,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceIcmpError!void {
    const never_interrupt = NeverInterrupt{};
    return runTraceLoopWithProbeInterruptible(
        Probe,
        ctx,
        options,
        config,
        probe,
        sniff,
        spoof,
        random,
        resolver,
        &never_interrupt,
        failure,
    );
}

/// 以自定义 Probe 执行逐跳循环，并在每个发送/读取检查点查询中断状态。
pub fn runTraceLoopWithProbeInterruptible(
    comptime Probe: type,
    ctx: *RunCtx,
    options: TraceLoopOptions,
    config: TraceConfig,
    probe: *Probe,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    interrupt: anytype,
    failure: ?*Fail,
) TraceIcmpError!void {
    return runTraceLoopInternal(
        Probe,
        ctx,
        options,
        config,
        probe,
        sniff,
        spoof,
        random,
        resolver,
        null,
        interrupt,
        failure,
    );
}

/// 执行逐跳循环并把每跳结果记录到调用方列表。
pub fn runTraceLoopWithProbeRecorded(
    comptime Probe: type,
    ctx: *RunCtx,
    options: TraceLoopOptions,
    config: TraceConfig,
    probe: *Probe,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    records: *std.ArrayList(TraceHopRecord),
    failure: ?*Fail,
) TraceIcmpError!void {
    const never_interrupt = NeverInterrupt{};
    return runTraceLoopInternal(
        Probe,
        ctx,
        options,
        config,
        probe,
        sniff,
        spoof,
        random,
        resolver,
        records,
        &never_interrupt,
        failure,
    );
}

fn runTraceLoopInternal(
    comptime Probe: type,
    ctx: *RunCtx,
    options: TraceLoopOptions,
    config: TraceConfig,
    probe: *Probe,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    resolver: anytype,
    records: ?*std.ArrayList(TraceHopRecord),
    interrupt: anytype,
    failure: ?*Fail,
) TraceIcmpError!void {
    if (!sameFamily(config.source, config.destination)) {
        setOperationFailure(failure, "source family");
        return TraceIcmpError.Encode;
    }
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const dlt = sniff.dlt();
    var ttl: u32 = options.min_ttl;
    while (true) {
        if (interrupt.requested()) return;
        const id = random.nextU32();
        {
            const request_ip = try probe.buildRequest(
                ctx.allocator,
                config,
                @intCast(ttl),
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
                    return TraceIcmpError.Encode;
                };
                break :blk framed_request.?;
            } else request_ip;
            spoof.send(request) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "spoof IP is");
                    return TraceIcmpError.Unsupported;
                },
                else => {
                    setOperationFailure(failure, "send trace request");
                    return TraceIcmpError.Channel;
                },
            };
        }

        const start = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        const deadline = start.addDuration(.{
            .clock = .awake,
            .raw = std.Io.Duration.fromMilliseconds(@intCast(options.max_ms)),
        });
        var matched: ?TraceMatch = null;
        while (true) {
            if (interrupt.requested()) return;
            const remaining_ms = remainingMilliseconds(ctx.io, deadline);
            const captured = sniff.read(capture, remaining_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setOperationFailure(failure, "read trace reply");
                        return TraceIcmpError.Channel;
                    },
                };
            const frame = captured orelse break;
            if (probe.matchesReply(config, id, dlt, frame)) |result| {
                if (@hasDecl(Probe, "onMatched")) {
                    try probe.onMatched(
                        ctx,
                        config,
                        dlt,
                        frame,
                        spoof,
                        random,
                        failure,
                    );
                }
                matched = result;
                break;
            }
            const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
            if (now.compare(.gte, deadline)) break;
        }

        if (matched) |result| {
            if (records) |record_list| {
                record_list.append(ctx.allocator, .{
                    .ttl = @intCast(ttl),
                    .hop = result.hop,
                    .destination_reached = result.destination_reached,
                    .port_open = result.port_open,
                }) catch return error.OutOfMemory;
            }
            if (result.error_note) {
                try printErrorNote(ctx, result.hop, failure);
            }
            try printHop(
                ctx,
                ttl,
                result.hop,
                options.resolve,
                resolver,
                failure,
            );
            if (result.destination_reached) break;
        }
        ttl += 1;
        if (ttl > options.max_ttl) {
            if (records) |record_list| {
                const reached = record_list.items.len > 0 and
                    record_list.items[record_list.items.len - 1].destination_reached;
                if (!reached) {
                    record_list.append(ctx.allocator, .{
                        .ttl = @intCast(ttl),
                        .hop = config.destination,
                        .destination_reached = false,
                        .is_fake = true,
                    }) catch return error.OutOfMemory;
                }
            }
            break;
        }
    }
}

fn buildEchoRequest(
    allocator: std.mem.Allocator,
    source: IpAddress,
    destination: IpAddress,
    ttl: u8,
    id: u32,
    random: anytype,
    failure: ?*Fail,
) TraceIcmpError![]u8 {
    const echo_id: u16 = @intCast(id & 0xFF);
    const sequence_number: u16 = @truncate(id >> 16);
    return switch (destination) {
        .v4 => |dst| blk: {
            const src = switch (source) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "source family");
                    return TraceIcmpError.Encode;
                },
            };
            const icmp = Icmp4Packet{
                .kind = .echo_request,
                .code = 0,
                .checksum = null,
                .message = .{ .echo = .{
                    .id = echo_id,
                    .sequence_number = sequence_number,
                    .data = ping_icmp.ping_data,
                } },
            };
            const payload = icmp.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return TraceIcmpError.Encode;
            };
            defer allocator.free(payload);
            const packet = Ipv4Packet{
                .type_of_service = 0,
                .identification = random.nextU16(),
                .dont_fragment = false,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = ttl,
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
                return TraceIcmpError.Encode;
            };
        },
        .v6 => |dst| blk: {
            const src = switch (source) {
                .v4 => {
                    setOperationFailure(failure, "source family");
                    return TraceIcmpError.Encode;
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
                    .data = ping_icmp.ping_data,
                } },
            };
            const payload = icmp.encodeWithIpv6Pseudo(allocator, src, dst) catch {
                setOperationFailure(failure, "packet encode");
                return TraceIcmpError.Encode;
            };
            defer allocator.free(payload);
            const packet = Ipv6Packet{
                .traffic_class = 0,
                .flow_label = 0,
                .next_header = 58,
                .hop_limit = ttl,
                .source = src,
                .destination = dst,
                .payload = payload,
                .payload_length = null,
            };
            break :blk packet.encode(allocator) catch {
                setOperationFailure(failure, "packet encode");
                return TraceIcmpError.Encode;
            };
        },
    };
}

/// 从已解包的 IP 报文中匹配通用 ICMP Time Exceeded 中间跳。
pub fn inspectTimeExceededIp(
    source: IpAddress,
    destination: IpAddress,
    ip_bytes: []const u8,
) ?TraceMatch {
    return switch (destination) {
        .v4 => |dst| inspectTimeExceededV4(source, dst, ip_bytes),
        .v6 => |dst| inspectTimeExceededV6(source, dst, ip_bytes),
    };
}

fn inspectTimeExceededV4(
    source: IpAddress,
    destination: Ipv4Address,
    ip_bytes: []const u8,
) ?TraceMatch {
    const src = switch (source) {
        .v4 => |address| address,
        .v6 => return null,
    };
    const outer = Ipv4Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    if (!outer.packet.resolvedProtocol().eql(.icmp)) return null;
    const icmp = Icmp4Packet.decode(outer.payload) catch return null;
    if (icmp.kind != .time_exceeded or icmp.code != 0) return null;
    const bad_ip = switch (icmp.message) {
        .time_exceeded => |message| message.bad_ip_packet,
        else => return null,
    };
    const inner = Ipv4Packet.decode(bad_ip) catch return null;
    if (!inner.packet.source.eql(src)) return null;
    if (!inner.packet.destination.eql(destination)) return null;
    return .{
        .hop = .{ .v4 = outer.packet.source },
        .destination_reached = false,
    };
}

fn inspectTimeExceededV6(
    source: IpAddress,
    destination: Ipv6Address,
    ip_bytes: []const u8,
) ?TraceMatch {
    const src = switch (source) {
        .v4 => return null,
        .v6 => |address| address,
    };
    const outer = Ipv6Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        outer.packet.next_header,
        outer.payload,
    ) catch return null;
    if (upper.next_protocol != 58) return null;
    const icmp = Icmp6Packet.decode(
        outer.payload[upper.payload_offset..],
    ) catch return null;
    if (icmp.kind != .time_exceeded or icmp.code != 0) return null;
    const bad_ip = switch (icmp.message) {
        .time_exceeded => |message| message.bad_ip_packet,
        else => return null,
    };
    const inner = Ipv6Packet.decode(bad_ip) catch return null;
    if (!inner.packet.source.eql(src)) return null;
    if (!inner.packet.destination.eql(destination)) return null;
    return .{
        .hop = .{ .v6 = outer.packet.source },
        .destination_reached = false,
    };
}

fn inspectEchoReplyIp(
    source: IpAddress,
    destination: IpAddress,
    id: u32,
    ip_bytes: []const u8,
) ?TraceMatch {
    return switch (destination) {
        .v4 => |dst| inspectEchoReplyV4(source, dst, id, ip_bytes),
        .v6 => |dst| inspectEchoReplyV6(source, dst, id, ip_bytes),
    };
}

fn inspectEchoReplyV4(
    source: IpAddress,
    destination: Ipv4Address,
    id: u32,
    ip_bytes: []const u8,
) ?TraceMatch {
    const src = switch (source) {
        .v4 => |address| address,
        .v6 => return null,
    };
    const outer = Ipv4Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    if (!outer.packet.resolvedProtocol().eql(.icmp)) return null;
    if (!outer.packet.source.eql(destination)) return null;
    const icmp = Icmp4Packet.decode(outer.payload) catch return null;
    if (icmp.kind != .echo_reply or icmp.code != 0) return null;
    const echo = switch (icmp.message) {
        .echo => |message| message,
        else => return null,
    };
    if (echo.id != @as(u16, @intCast(id & 0xFF)) or
        echo.sequence_number != @as(u16, @truncate(id >> 16)))
    {
        return null;
    }
    return .{
        .hop = .{ .v4 = outer.packet.source },
        .destination_reached = true,
    };
}

fn inspectEchoReplyV6(
    source: IpAddress,
    destination: Ipv6Address,
    id: u32,
    ip_bytes: []const u8,
) ?TraceMatch {
    const src = switch (source) {
        .v4 => return null,
        .v6 => |address| address,
    };
    const outer = Ipv6Packet.decode(ip_bytes) catch return null;
    if (!outer.packet.destination.eql(src)) return null;
    if (!outer.packet.source.eql(destination)) return null;
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        outer.packet.next_header,
        outer.payload,
    ) catch return null;
    if (upper.next_protocol != 58) return null;
    const icmp = Icmp6Packet.decode(
        outer.payload[upper.payload_offset..],
    ) catch return null;
    if (icmp.kind != .echo_reply or icmp.code != 0) return null;
    const echo = switch (icmp.message) {
        .echo => |message| message,
        else => return null,
    };
    if (echo.id != @as(u16, @intCast(id & 0xFF)) or
        echo.sequence_number != @as(u16, @truncate(id >> 16)))
    {
        return null;
    }
    return .{
        .hop = .{ .v6 = outer.packet.source },
        .destination_reached = true,
    };
}

fn printHop(
    ctx: *RunCtx,
    ttl: u32,
    hop: IpAddress,
    resolve: bool,
    resolver: anytype,
    failure: ?*Fail,
) TraceIcmpError!void {
    const hop_text = hop.textAlloc(ctx.allocator) catch return error.OutOfMemory;
    defer ctx.allocator.free(hop_text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("{d} : {s}", .{ ttl, hop_text });
    if (resolve) {
        const hostname = resolver.resolveHostname(hop) orelse "unresolved";
        try line.print(" ({s})", .{hostname});
    }
    try line.writeByte('\n');
    try writeOutput(ctx, line.slice(), failure);
}

fn printErrorNote(
    ctx: *RunCtx,
    hop: IpAddress,
    failure: ?*Fail,
) TraceIcmpError!void {
    const hop_text = hop.textAlloc(ctx.allocator) catch return error.OutOfMemory;
    defer ctx.allocator.free(hop_text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("Note : {s} sent us an error : stop here\n", .{hop_text});
    try writeOutput(ctx, line.slice(), failure);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceIcmpError!ParseOutcome {
    const schema = tool_schemas.tool57Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceIcmpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TraceIcmpError.Parse;
            };
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return TraceIcmpError.Parse;
            };
            return .{ .options = .{
                .destination = destination,
                .spoofip = spoofip,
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

fn lookupHostsText(text: []const u8, address: IpAddress) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = if (std.mem.indexOfScalar(u8, raw_line, '#')) |comment|
            raw_line[0..comment]
        else
            raw_line;
        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        const address_text = fields.next() orelse continue;
        const parsed = IpAddress.parse(address_text) catch continue;
        if (!parsed.eql(address)) continue;
        return fields.next();
    }
    return null;
}

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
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

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) TraceIcmpError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return TraceIcmpError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return TraceIcmpError.Output;
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(57).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -s|--spoofip         raw/link strategy (advanced, default: best)");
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

const HostMapping = struct {
    address: IpAddress,
    hostname: []const u8,
};

const FakeTraceHostResolver = struct {
    mappings: []const HostMapping = &.{},

    fn resolveHostname(self: *const FakeTraceHostResolver, address: IpAddress) ?[]const u8 {
        for (self.mappings) |mapping| {
            if (mapping.address.eql(address)) return mapping.hostname;
        }
        return null;
    }
};

const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_destination_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_destination_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

fn buildTimeExceededV4(
    allocator: std.mem.Allocator,
    router: Ipv4Address,
    source: Ipv4Address,
    destination: Ipv4Address,
) ![]u8 {
    const inner_icmp = Icmp4Packet{
        .kind = .echo_request,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = 0,
            .sequence_number = 0,
            .data = ping_icmp.ping_data,
        } },
    };
    const inner_icmp_bytes = try inner_icmp.encode(allocator);
    defer allocator.free(inner_icmp_bytes);
    const inner_ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 1,
        .protocol = .icmp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, inner_icmp_bytes);
    defer allocator.free(inner_ip);

    const icmp = Icmp4Packet{
        .kind = .time_exceeded,
        .code = 0,
        .checksum = null,
        .message = .{ .time_exceeded = .{
            .bad_ip_packet = inner_ip,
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
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = router,
        .destination = source,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildEchoReplyV4(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    destination: Ipv4Address,
    echo_id: u16,
    sequence_number: u16,
) ![]u8 {
    const icmp = Icmp4Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = echo_id,
            .sequence_number = sequence_number,
            .data = ping_icmp.ping_data,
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
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = destination,
        .destination = source,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildTimeExceededV6(
    allocator: std.mem.Allocator,
    router: Ipv6Address,
    source: Ipv6Address,
    destination: Ipv6Address,
) ![]u8 {
    const inner_icmp = Icmp6Packet{
        .kind = .echo_request,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = 0,
            .sequence_number = 0,
            .data = ping_icmp.ping_data,
        } },
    };
    const inner_icmp_bytes = try inner_icmp.encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
    );
    defer allocator.free(inner_icmp_bytes);
    const inner_ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 1,
        .source = source,
        .destination = destination,
        .payload = inner_icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(inner_ip);

    const icmp = Icmp6Packet{
        .kind = .time_exceeded,
        .code = 0,
        .checksum = null,
        .message = .{ .time_exceeded = .{
            .bad_ip_packet = inner_ip,
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(allocator, router, source);
    defer allocator.free(icmp_bytes);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 64,
        .source = router,
        .destination = source,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
}

// spec `t057_help_parses`
test "t057_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeTraceHostResolver{};
    const output = try runTraceIcmpWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-icmp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--min-ttl") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--max-ttl") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--resolve") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t057_ttl_increments`：按 TTL 1、2 依次发送探针
test "t057_ttl_increments" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router_one = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const router_two = Ipv4Address.fromBytes(.{ 192, 0, 2, 254 });
    const first = try buildTimeExceededV4(
        t.ctx.allocator,
        router_one,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(first);
    const second = try buildTimeExceededV4(
        t.ctx.allocator,
        router_two,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(second);
    var frames = [_][]const u8{ first, second };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeTraceHostResolver{};
    _ = try runTraceIcmpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--min-ttl", "1",
            "--max-ttl", "2",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first_request = try Ipv4Packet.decode(spoof.sent.items[0]);
    const second_request = try Ipv4Packet.decode(spoof.sent.items[1]);
    try std.testing.expectEqual(@as(u8, 1), first_request.packet.time_to_live);
    try std.testing.expectEqual(@as(u8, 2), second_request.packet.time_to_live);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.254\n",
        t.stdoutText(),
    );
}

// spec `t057_time_exceeded_is_hop`：Time Exceeded 记录为中间跳
test "t057_time_exceeded_is_hop" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const reply = try buildTimeExceededV4(
        t.ctx.allocator,
        router,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeTraceHostResolver{};
    _ = try runTraceIcmpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "1",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("1 : 192.0.2.1\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t057_echo_reply_stops_at_destination" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededV4(
        t.ctx.allocator,
        router,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(hop);
    const reply = try buildEchoReplyV4(
        t.ctx.allocator,
        test_source_v4,
        test_destination_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{ hop, reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeTraceHostResolver{};
    _ = try runTraceIcmpWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.20" },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1\n2 : 192.0.2.20\n",
        t.stdoutText(),
    );
}

test "t057_resolve_formats_hostname_and_unresolved" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const hop = try buildTimeExceededV4(
        t.ctx.allocator,
        router,
        test_source_v4,
        test_destination_v4,
    );
    defer t.ctx.allocator.free(hop);
    const reply = try buildEchoReplyV4(
        t.ctx.allocator,
        test_source_v4,
        test_destination_v4,
        0,
        0,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{ hop, reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]HostMapping{.{
        .address = .{ .v4 = router },
        .hostname = "router.example",
    }};
    const resolver = FakeTraceHostResolver{ .mappings = &mappings };
    _ = try runTraceIcmpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "192.0.2.20",
            "--max-ttl", "2",
            "--resolve",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings(
        "1 : 192.0.2.1 (router.example)\n2 : 192.0.2.20 (unresolved)\n",
        t.stdoutText(),
    );
}

test "t057_ipv6_time_exceeded" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const router = Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const reply = try buildTimeExceededV6(
        t.ctx.allocator,
        router,
        test_source_v6,
        test_destination_v6,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeTraceHostResolver{};
    _ = try runTraceIcmpWith(
        &t.ctx,
        &.{
            "--dst-ip",  "2001:db8::20",
            "--max-ttl", "1",
        },
        .{ .v6 = test_source_v6 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("1 : 2001:db8::1\n", t.stdoutText());
    const sent = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 1), sent.packet.hop_limit);
}

test "t057_hosts_resolver_parses_entries" {
    const text =
        \\# comment
        \\127.0.0.1 localhost local
        \\192.0.2.1 router.example router # trailing
        \\192.0.2.20 target.example
    ;
    const router = lookupHostsText(
        text,
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }) },
    );
    try std.testing.expectEqualStrings("router.example", router.?);
    const target = lookupHostsText(
        text,
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }) },
    );
    try std.testing.expectEqualStrings("target.example", target.?);
    try std.testing.expect(lookupHostsText(
        text,
        .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 99 }) },
    ) == null);
}
