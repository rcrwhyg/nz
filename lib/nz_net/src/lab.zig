//! M4 确定性网络实验室：固定种子场景、PCAPNG 分析、故障注入、过滤导出、
//! 时间轴回放与受控字段改写。
//!
//! 所有时间、随机与数据均来自调用参数或输入文件，不读取墙钟、不依赖真实
//! 网卡或系统随机源。同一输入、种子与限额参数在不同平台产生相同字节。

const std = @import("std");
const err = @import("err.zig");
const dat = @import("dat.zig");
const ip = @import("net/ip.zig");
const ethernet = @import("net/ethernet.zig");
const conv = @import("pkt/conv.zig");
const checksum = @import("pkt/checksum.zig");
const ethernet_pkt = @import("pkt/ethernet.zig");
const ipv4 = @import("pkt/ipv4.zig");
const ipv6 = @import("pkt/ipv6.zig");
const ipfrag = @import("pkt/ipfrag.zig");
const pcapng = @import("sys/pcapng.zig");
const reasm = @import("pkt/reasm.zig");
const tcp = @import("pkt/tcp.zig");
const udp_pkt = @import("pkt/udp.zig");
const dhcp6 = @import("pkt/dhcp6.zig");
const dhcp6_validation = @import("pkt/dhcp6_validation.zig");
const igmp = @import("pkt/igmp.zig");
const mld = @import("pkt/mld.zig");
const multicast_router = @import("pkt/multicast_router.zig");
const membership_pkt = @import("pkt/multicast_membership.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

/// 合成场景的固定基准时间（2023-11-14T22:13:20Z）。
pub const base_timestamp_ns: u64 = 1_700_000_000_000_000_000;

/// 实验室全部资源上限。
pub const Limits = struct {
    max_frames: usize = 1_000_000,
    max_frame_bytes: usize = 16 << 20,
    max_flows: usize = 1024,
    max_dhcp6_exchanges: usize = 1024,
    max_multicast_groups: usize = 4096,
    max_multicast_fingerprints: usize = 65_536,
    max_multicast_paths: usize = 4096,
    max_stream_bytes: usize = 4 << 20,
    max_ip_groups: usize = 4096,
    max_ip_fragments_per_group: usize = 128,
    max_ip_cache_bytes: usize = 16 << 20,
    max_total_bytes: usize = 64 << 20,
    max_options_bytes: usize = 1 << 20,
    max_sections: usize = 64,
    max_interfaces: usize = 256,

    /// 映射到 PCAPNG 层资源上限。
    pub fn pcapngLimits(self: Limits) pcapng.Limits {
        return .{
            .max_total_bytes = self.max_total_bytes,
            .max_sections = self.max_sections,
            .max_interfaces = self.max_interfaces,
            .max_packets = self.max_frames,
            .max_packet_bytes = self.max_frame_bytes,
            .max_options_bytes = self.max_options_bytes,
        };
    }

    /// 映射到 IP 分片重组缓存上限。
    pub fn reassemblyLimits(self: Limits) reasm.ReassemblyLimits {
        return .{
            .max_groups = self.max_ip_groups,
            .max_fragments_per_group = self.max_ip_fragments_per_group,
            .max_cached_bytes = self.max_ip_cache_bytes,
        };
    }
};

/// 生成场景的故障注入计数。
pub const FaultSummary = struct {
    dropped: u32 = 0,
    delayed: u32 = 0,
    duplicated: u32 = 0,
    reordered: u32 = 0,
    truncated: u32 = 0,
    retransmitted: u32 = 0,
};

/// 确定性场景参数。
pub const ScenarioOptions = struct {
    seed: u64 = 1,
    profile: ScenarioProfile = .tcp_http,
    drop: u32 = 1,
    delay_ms: u32 = 25,
    duplicate: u32 = 1,
    reorder: u32 = 1,
    truncate: u32 = 1,
    limits: Limits = .{},
};

/// 确定性场景类型。
pub const ScenarioProfile = enum {
    tcp_http,
    multicast,
    multicast_boundary,
    multicast_lmq,
};

/// 组播场景的固定参与者和组范围摘要。
pub const MulticastScenarioSummary = struct {
    ipv4_host: ip.Ipv4Address,
    ipv4_querier: ip.Ipv4Address,
    ipv6_host: ip.Ipv6Address,
    ipv6_querier: ip.Ipv6Address,
    igmp_groups: u32,
    mld_groups: u32,
    boundary_paths: u32 = 0,
    specific_queries: u32 = 0,
};

/// 生成结果；`bytes` 由调用方释放。
pub const Scenario = struct {
    bytes: []u8,
    sha256: [32]u8,
    seed: u64,
    profile: ScenarioProfile = .tcp_http,
    client_ip: ip.Ipv4Address,
    server_ip: ip.Ipv4Address,
    client_port: u16,
    server_port: u16,
    multicast: ?MulticastScenarioSummary = null,
    frames: u32,
    faults: FaultSummary,

    /// 释放 PCAPNG 字节。
    pub fn deinit(self: *Scenario, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

/// 结构化 HTTP 字段查询结果；切片引用 `Analysis` 内部缓冲。
pub const HttpQuery = struct {
    method: []const u8,
    path: []const u8,
    version: []const u8,
    host: ?[]const u8,
    request_body_bytes: u64,
    request_declared_body: ?u64,
    request_complete: bool,
    response_version: []const u8,
    status_code: u16,
    reason: []const u8,
    content_type: ?[]const u8,
    response_body_bytes: u64,
    response_declared_body: ?u64,
    response_complete: bool,
};

/// 单个双向 TCP 流的分析摘要。
pub const FlowSummary = struct {
    client_ip: ip.IpAddress,
    client_port: u16,
    server_ip: ip.IpAddress,
    server_port: u16,
    ip_packets: u32,
    tcp_segments: u32,
    retransmissions: u32,
    out_of_order_segments: u32,
    overlaps: u32,
    missing_bytes: u64,
    request_bytes: u64,
    response_bytes: u64,
    request_sha256: [32]u8,
    response_sha256: [32]u8,
    handshake_complete: bool,
    bidirectional: bool,
    http: ?HttpQuery,
};

/// 单帧摘要中的 DHCPv6 视图。
pub const Dhcp6FrameSummary = struct {
    message_type: u8,
    transaction_id: ?u32,
    valid: bool,
    error_count: u32,
    warning_count: u32,
};

/// 按 transaction-id 与客户端 IPv6 地址聚合的 DHCPv6 事务摘要。
pub const Dhcp6ExchangeSummary = struct {
    transaction_id: u32,
    client_ip: ip.Ipv6Address,
    server_ip: ?ip.Ipv6Address = null,
    request_type: ?u8 = null,
    last_response_type: ?u8 = null,
    messages: u32,
    valid_messages: u32,
    invalid_messages: u32,
    client_messages: u32,
    server_messages: u32,
    retransmissions: u32,
    saw_advertise: bool,
    saw_reply: bool,
    rapid_commit: bool,
    status_code: ?u16 = null,
    first_frame: usize,
    last_frame: usize,
    started_timestamp_ns: u64,
    last_timestamp_ns: u64,
};

/// M4 分析识别的组管理协议。
pub const MulticastProtocol = enum(u8) {
    igmp = 1,
    mld = 2,
};

/// 时间轴回放中的 IGMP/MLD 单帧摘要。
pub const MulticastFrameSummary = struct {
    protocol: MulticastProtocol,
    message_type: u8,
    version: ?u8,
    type_name: []const u8,
    query: bool,
    specific: bool = false,
    legacy: bool,
    checksum_valid: bool,
    group: ?ip.IpAddress,
    record_count: u16,
    source_count: u32,
    max_response_delay_ms: ?u64 = null,
    suppress_router_processing: bool = false,
};

/// 按协议与组播地址聚合的 IGMP/MLD 摘要。
pub const MulticastGroupSummary = struct {
    protocol: MulticastProtocol,
    group: ip.IpAddress,
    queries: u32 = 0,
    general_queries: u32 = 0,
    report_records: u32 = 0,
    legacy_messages: u32 = 0,
    current_state_records: u32 = 0,
    change_records: u32 = 0,
    source_records: u32 = 0,
    invalid_messages: u32 = 0,
    retransmissions: u32 = 0,
    saw_v1: bool = false,
    saw_v2: bool = false,
    saw_v3: bool = false,
    last_querier: ?ip.IpAddress = null,
    first_frame: usize = 0,
    last_frame: usize = 0,
    started_timestamp_ns: u64 = 0,
    last_timestamp_ns: u64 = 0,
};

/// 同一报文跨接口观测时的边界转移类型。
pub const MulticastPathTransitionKind = enum {
    routed,
    bridged,
    inconsistent,
};

/// 组播数据报文在一个抓包接口上的观测。
pub const MulticastPathHop = struct {
    interface_index: usize,
    interface_name: ?[]const u8,
    frame_index: usize,
    timestamp_ns: u64,
    ttl: u8,
    source_mac: ?ethernet.EthernetAddress,
    destination_mac: ?ethernet.EthernetAddress,
    membership_observed: bool,
};

/// 相邻观测之间的边界转移判定。
pub const MulticastPathTransition = struct {
    from_hop: usize,
    to_hop: usize,
    kind: MulticastPathTransitionKind,
    ttl_before: u8,
    ttl_after: u8,
    source_mac_changed: ?bool,
    timestamp_delta_ns: u64,
};

/// 同一组播数据报文跨接口观测形成的证据路径。
pub const MulticastPathSummary = struct {
    source: ip.IpAddress,
    group: ip.IpAddress,
    transport_protocol: u8,
    hops: []MulticastPathHop,
    transitions: []MulticastPathTransition,
    missing_membership_hops: u32,
};

/// 全捕获分析指标。
pub const Metrics = struct {
    total_frames: u64 = 0,
    truncated_frames: u64 = 0,
    unsupported_frames: u64 = 0,
    ip_fragments: u64 = 0,
    reassembled_ip_packets: u64 = 0,
    pending_ip_groups: u64 = 0,
    rejected_ip_fragments: u64 = 0,
    tcp_segments: u64 = 0,
    retransmissions: u64 = 0,
    out_of_order_segments: u64 = 0,
    missing_bytes: u64 = 0,
    timeline_disorder: u64 = 0,
    dhcp6_messages: u64 = 0,
    dhcp6_valid_messages: u64 = 0,
    dhcp6_invalid_messages: u64 = 0,
    dhcp6_relay_messages: u64 = 0,
    dhcp6_exchange_count: u64 = 0,
    dhcp6_retransmissions: u64 = 0,
    igmp_messages: u64 = 0,
    igmp_queries: u64 = 0,
    igmp_reports: u64 = 0,
    igmp_legacy_messages: u64 = 0,
    igmp_invalid_messages: u64 = 0,
    igmp_retransmissions: u64 = 0,
    mld_messages: u64 = 0,
    mld_queries: u64 = 0,
    mld_reports: u64 = 0,
    mld_legacy_messages: u64 = 0,
    mld_invalid_messages: u64 = 0,
    mld_retransmissions: u64 = 0,
    multicast_group_count: u64 = 0,
    multicast_path_count: u64 = 0,
    multicast_boundary_count: u64 = 0,
    multicast_routed_boundaries: u64 = 0,
    multicast_bridged_boundaries: u64 = 0,
    multicast_inconsistent_boundaries: u64 = 0,
    multicast_missing_membership_hops: u64 = 0,
};

/// PCAPNG 分析结果；`deinit` 释放全部内部内存。
pub const Analysis = struct {
    arena: std.heap.ArenaAllocator,
    capture: pcapng.Capture,
    flows: []FlowSummary,
    dhcp6_exchanges: []Dhcp6ExchangeSummary,
    multicast_groups: []MulticastGroupSummary,
    multicast_paths: []MulticastPathSummary,
    metrics: Metrics,

    /// 释放捕获与分析内存。
    pub fn deinit(self: *Analysis) void {
        self.capture.deinit();
        self.arena.deinit();
        self.* = undefined;
    }
};

/// 可选字段改写。
pub const RewriteOptions = struct {
    /// IPv4 TTL 或 IPv6 hop-limit 新值。
    ttl: ?u8 = null,
    /// TCP 窗口新值；仅允许完整、未分片的 IPv4/IPv6 TCP 报文。
    tcp_window: ?u16 = null,
};

/// 过滤和导出条件；所有提供条件取合取。
pub const FilterOptions = struct {
    limits: Limits = .{},
    host: ?[]const u8 = null,
    port: ?u16 = null,
    method: ?[]const u8 = null,
    status: ?u16 = null,
    multicast_protocol: ?MulticastProtocol = null,
    multicast_group: ?[]const u8 = null,
    rewrite: RewriteOptions = .{},
};

/// 过滤导出产物。
pub const FilterResult = struct {
    bytes: []u8,
    matched_flows: usize,
    matched_groups: usize,
    written_frames: usize,
    total_frames: usize,

    /// 释放导出的 PCAPNG 字节。
    pub fn deinit(self: *FilterResult, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

/// 时间轴回放的单帧摘要。
pub const FrameSummary = struct {
    index: usize,
    timestamp_ns: u64,
    captured_length: u32,
    original_length: u32,
    truncated: bool,
    interface_id: u32,
    link_type: pcapng.LinkType,
    ip_version: ?u8 = null,
    source_ip: ?ip.IpAddress = null,
    destination_ip: ?ip.IpAddress = null,
    protocol: ?u8 = null,
    source_port: ?u16 = null,
    destination_port: ?u16 = null,
    tcp_sequence: ?u32 = null,
    tcp_acknowledgement: ?u32 = null,
    tcp_flags: ?u8 = null,
    payload_length: ?usize = null,
    dhcp6: ?Dhcp6FrameSummary = null,
    multicast: ?MulticastFrameSummary = null,
};

/// 确定性 SplitMix64 PRNG。
pub const SplitMix64 = struct {
    state: u64,

    /// 以种子初始化。
    pub fn init(seed: u64) SplitMix64 {
        return .{ .state = seed };
    }

    /// 返回下一个 64 位值。
    pub fn next(self: *SplitMix64) u64 {
        self.state +%= 0x9E3779B97F4A7C15;
        var value = self.state;
        value = (value ^ (value >> 30)) *% 0xBF58476D1CE4E5B9;
        value = (value ^ (value >> 27)) *% 0x94D049BB133111EB;
        return value ^ (value >> 31);
    }
};

/// 生成指定 profile 的确定性 PCAPNG 场景。
pub fn generateScenario(
    allocator: std.mem.Allocator,
    options: ScenarioOptions,
) err.Error!Scenario {
    return switch (options.profile) {
        .tcp_http => generateTcpHttpScenario(allocator, options),
        .multicast => generateMulticastScenario(allocator, options),
        .multicast_boundary => generateMulticastBoundaryScenario(
            allocator,
            options,
        ),
        .multicast_lmq => generateMulticastLmqScenario(allocator, options),
    };
}

fn generateTcpHttpScenario(
    allocator: std.mem.Allocator,
    options: ScenarioOptions,
) err.Error!Scenario {
    if (options.limits.max_frames == 0) return err.Error.InvalidParameter;
    const max_frames_u64 = std.math.cast(u64, options.limits.max_frames) orelse
        std.math.maxInt(u64);
    if (@as(u64, options.truncate) > max_frames_u64 or
        @as(u64, options.duplicate) > max_frames_u64 or
        @as(u64, options.reorder) > max_frames_u64)
    {
        return err.Error.InvalidParameter;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rng = SplitMix64.init(options.seed);

    const client_port: u16 = @intCast(40_000 + (rng.next() % 10_000));
    const server_port: u16 = 8080;
    const client_addr = ip.Ipv4Address.fromBytes(.{ 10, 10, 0, 2 });
    const server_addr = ip.Ipv4Address.fromBytes(.{ 10, 10, 0, 1 });
    const client_mac = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x02 });
    const server_mac = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x01 });

    const client_isn: u32 = 0xFFFF_FFC0 +% @as(u32, @truncate(rng.next() % 0x20));
    const server_isn: u32 =
        0x2000_0000 +% @as(u32, @truncate(rng.next() & 0xFFFF));
    const client_base = client_isn +% 1;
    const server_base = server_isn +% 1;

    const request = try std.fmt.allocPrint(
        scratch,
        "GET /lab/items/42?view=full HTTP/1.1\r\n" ++
            "Host: 10.10.0.1:8080\r\n" ++
            "User-Agent: nz-lab/1\r\n" ++
            "Accept: application/json\r\n" ++
            "X-Lab-Seed: {d}\r\n" ++
            "Connection: close\r\n\r\n",
        .{options.seed},
    );
    const response_body = try std.fmt.allocPrint(
        scratch,
        "{{\"status\":\"ok\",\"seed\":{d},\"items\":[1,2,3]}}",
        .{options.seed},
    );
    const response = try std.fmt.allocPrint(
        scratch,
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Connection: close\r\n\r\n{s}",
        .{ response_body.len, response_body },
    );
    if (request.len < 100 or response.len < 100) return err.Error.InvalidParameter;

    const request_split = 64;
    const response_split = 64;
    const request_head = request[0..request_split];
    const request_tail = request[request_split..];
    const response_head = response[0..response_split];
    const response_tail = response[response_split..];
    const client_next = client_base +% @as(u32, @intCast(request.len));
    const server_next = server_base +% @as(u32, @intCast(response.len));

    var builder = ScenarioBuilder{
        .allocator = scratch,
        .client_addr = client_addr,
        .server_addr = server_addr,
        .client_mac = client_mac,
        .server_mac = server_mac,
        .client_port = client_port,
        .server_port = server_port,
    };

    const syn_frames = try builder.buildTcpFrames(
        .client,
        client_isn,
        0,
        .{ .syn = true },
        &.{},
        0,
    );
    try builder.appendEvents(syn_frames, 0, .handshake, null, false);
    const syn_ack_frames = try builder.buildTcpFrames(
        .server,
        server_isn,
        client_base,
        .{ .syn = true, .ack = true },
        &.{},
        0,
    );
    try builder.appendEvents(syn_ack_frames, 1_000_000, .handshake, null, false);
    const handshake_ack_frames = try builder.buildTcpFrames(
        .client,
        client_base,
        server_base,
        .{ .ack = true },
        &.{},
        0,
    );
    try builder.appendEvents(handshake_ack_frames, 2_000_000, .handshake, null, false);

    const request_tail_frames = try builder.buildTcpFrames(
        .client,
        client_base +% @as(u32, @intCast(request_split)),
        server_base,
        .{ .ack = true, .psh = true },
        request_tail,
        64,
    );
    try builder.appendEvents(request_tail_frames, 10_000_000, .data, null, false);

    const request_head_frames = try builder.buildTcpFrames(
        .client,
        client_base,
        server_base,
        .{ .ack = true, .psh = true },
        request_head,
        0,
    );
    try builder.appendEvents(request_head_frames, 12_000_000, .data, null, false);

    const retransmission_frames = try builder.buildTcpFrames(
        .client,
        client_base,
        server_base,
        .{ .ack = true, .psh = true },
        request_head,
        0,
    );
    try builder.appendEvents(
        retransmission_frames,
        18_000_000,
        .retransmission,
        "nz-lab:retransmission",
        false,
    );

    const server_ack_frames = try builder.buildTcpFrames(
        .server,
        server_base,
        client_next,
        .{ .ack = true },
        &.{},
        0,
    );
    try builder.appendEvents(server_ack_frames, 20_000_000, .ack, null, true);

    const response_head_frames = try builder.buildTcpFrames(
        .server,
        server_base,
        client_next,
        .{ .ack = true, .psh = true },
        response_head,
        0,
    );
    try builder.appendEvents(response_head_frames, 25_000_000, .data, null, false);

    const response_tail_frames = try builder.buildTcpFrames(
        .server,
        server_base +% @as(u32, @intCast(response_split)),
        client_next,
        .{ .ack = true, .psh = true },
        response_tail,
        64,
    );
    try builder.appendEvents(response_tail_frames, 27_000_000, .data, null, false);

    const client_ack_frames = try builder.buildTcpFrames(
        .client,
        client_next,
        server_next,
        .{ .ack = true },
        &.{},
        0,
    );
    try builder.appendEvents(client_ack_frames, 30_000_000, .ack, null, true);

    const server_fin_frames = try builder.buildTcpFrames(
        .server,
        server_next,
        client_next,
        .{ .ack = true, .fin = true },
        &.{},
        0,
    );
    try builder.appendEvents(server_fin_frames, 32_000_000, .ack, null, false);
    const client_fin_frames = try builder.buildTcpFrames(
        .client,
        client_next,
        server_next +% 1,
        .{ .ack = true, .fin = true },
        &.{},
        0,
    );
    try builder.appendEvents(client_fin_frames, 34_000_000, .ack, null, false);
    const final_ack_frames = try builder.buildTcpFrames(
        .server,
        server_next +% 1,
        client_next +% 1,
        .{ .ack = true },
        &.{},
        0,
    );
    try builder.appendEvents(final_ack_frames, 36_000_000, .ack, null, true);

    // 截断副本：插在完整段前，模拟抓包 snaplen 截断后由重传补齐。
    var truncated_applied: u32 = 0;
    for (0..options.truncate) |_| {
        const data_count = builder.candidateEventCount(true);
        if (data_count == 0) break;
        const src_index = builder.nthCandidateEventIndex(
            rng.next() % data_count,
            true,
        );
        const source = builder.events.items[src_index];
        const min_len = 16 + 20 + 20;
        if (source.captured_length <= min_len + 1) continue;
        const truncated_length = @max(min_len, source.captured_length / 2);
        if (truncated_length >= source.captured_length) continue;
        const inserted = Event{
            .frame = source.frame,
            .captured_length = truncated_length,
            .timestamp_ns = source.timestamp_ns -| 1_000_000,
            .original_length = @intCast(source.captured_length),
            .comment = "nz-lab:fault=truncate",
            .tag = .truncated_copy,
            .droppable = false,
            .can_truncate = false,
        };
        builder.events.insert(scratch, src_index, inserted) catch
            return err.Error.OutOfMemory;
        truncated_applied += 1;
        if (builder.events.items.len > options.limits.max_frames) {
            return err.Error.InvalidParameter;
        }
    }

    // 重复副本：追加在尾部，时间戳略晚于原包。
    var duplicated_applied: u32 = 0;
    if (options.duplicate > 0) {
        for (0..options.duplicate) |_| {
            const data_count = builder.candidateEventCount(true);
            if (data_count == 0) break;
            const src_index = builder.nthCandidateEventIndex(
                rng.next() % data_count,
                true,
            );
            const source = builder.events.items[src_index];
            builder.events.append(scratch, .{
                .frame = source.frame,
                .captured_length = source.captured_length,
                .timestamp_ns = source.timestamp_ns + 3_000_000,
                .original_length = source.original_length,
                .comment = "nz-lab:fault=duplicate",
                .tag = .duplicate,
                .droppable = false,
                .can_truncate = false,
            }) catch return err.Error.OutOfMemory;
            duplicated_applied += 1;
            if (builder.events.items.len > options.limits.max_frames) {
                return err.Error.InvalidParameter;
            }
        }
    }

    // 延迟：给选定数据帧增加时间轴延迟。
    var delayed_count: u32 = 0;
    if (options.delay_ms > 0 and builder.candidateEventCount(false) > 0) {
        const data_count = builder.candidateEventCount(false);
        const target_index = builder.nthCandidateEventIndex(
            rng.next() % data_count,
            false,
        );
        const delay_ns: u64 = @as(u64, options.delay_ms) * std.time.ns_per_ms;
        builder.events.items[target_index].timestamp_ns +|= delay_ns;
        if (builder.events.items[target_index].comment == null) {
            builder.events.items[target_index].comment = "nz-lab:fault=delay";
        }
        delayed_count = 1;
    }

    // 丢包：只丢弃可丢的纯 ACK，保证数据流可恢复。
    var dropped_count: u32 = 0;
    for (0..options.drop) |_| {
        var found: ?usize = null;
        var index = builder.events.items.len;
        while (index > 0) {
            index -= 1;
            if (builder.events.items[index].droppable) {
                found = index;
                break;
            }
        }
        const drop_index = found orelse return err.Error.InvalidParameter;
        _ = builder.events.orderedRemove(drop_index);
        dropped_count += 1;
    }

    // 文件顺序乱序：在握手之后交换时间戳不同的相邻帧。
    var reordered_count: u32 = 0;
    if (builder.events.items.len >= 6) {
        for (0..options.reorder) |_| {
            const span = builder.events.items.len - 5;
            const offset: usize = @intCast(rng.next() % span);
            var index = 3 + offset;
            var attempts: usize = 0;
            while (attempts + 2 < builder.events.items.len) : (attempts += 1) {
                const left = builder.events.items[index];
                const right = builder.events.items[index + 1];
                if (left.timestamp_ns != right.timestamp_ns) {
                    std.mem.swap(Event, &builder.events.items[index], &builder.events.items[index + 1]);
                    reordered_count += 1;
                    break;
                }
                index = 3 + ((index - 3 + 1) % span);
            }
        }
    }

    if (builder.events.items.len > options.limits.max_frames) {
        return err.Error.InvalidParameter;
    }

    const bytes = try writeScenarioCapture(
        allocator,
        options.limits,
        builder.events.items,
        "nz deterministic lab scenario",
    );
    errdefer allocator.free(bytes);
    return .{
        .bytes = bytes,
        .sha256 = sha256(bytes),
        .seed = options.seed,
        .client_ip = client_addr,
        .server_ip = server_addr,
        .client_port = client_port,
        .server_port = server_port,
        .frames = @intCast(builder.events.items.len),
        .faults = .{
            .dropped = dropped_count,
            .delayed = delayed_count,
            .duplicated = duplicated_applied,
            .reordered = reordered_count,
            .truncated = truncated_applied,
            .retransmitted = 1,
        },
    };
}

fn generateMulticastScenario(
    allocator: std.mem.Allocator,
    options: ScenarioOptions,
) err.Error!Scenario {
    if (options.limits.max_frames == 0) return err.Error.InvalidParameter;
    const max_frames_u64 = std.math.cast(u64, options.limits.max_frames) orelse
        std.math.maxInt(u64);
    if (@as(u64, options.truncate) > max_frames_u64 or
        @as(u64, options.duplicate) > max_frames_u64 or
        @as(u64, options.reorder) > max_frames_u64)
    {
        return err.Error.InvalidParameter;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rng = SplitMix64.init(options.seed);

    const ipv4_querier = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const ipv4_host = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const ipv4_legacy_host = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 11 });
    const ipv4_source_a = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const ipv4_source_b = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 21 });
    const ipv4_group_a = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const ipv4_group_b = ip.Ipv4Address.fromBytes(.{ 239, 2, 2, 2 });
    const ipv4_legacy_group = ip.Ipv4Address.fromBytes(.{ 239, 3, 3, 3 });
    const ipv6_querier = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const ipv6_host = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const ipv6_legacy_host = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 3 },
    );
    const ipv6_source = ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const ipv6_group = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    const ipv6_legacy_group = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x5678 },
    );
    const querier_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x01 },
    );
    const host_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x02 },
    );
    const legacy_host_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x03 },
    );

    const igmp_query = try igmp.encode(scratch, .{ .query_v3 = .{
        .max_response_code = 100,
        .group_address = ip.Ipv4Address.unspecified(),
        .control = .{ .qrv = 2 },
        .qqic = 125,
    } }, .{});
    const igmp_sources_a = [_]ip.Ipv4Address{ipv4_source_a};
    const igmp_sources_b = [_]ip.Ipv4Address{ipv4_source_b};
    const igmp_records = [_]igmp.GroupRecord{
        .{
            .record_type = .mode_is_include,
            .multicast_address = ipv4_group_a,
            .sources = &igmp_sources_a,
        },
        .{
            .record_type = .block_old_sources,
            .multicast_address = ipv4_group_b,
            .sources = &igmp_sources_b,
        },
    };
    const igmp_report = try igmp.encode(scratch, .{ .report_v3 = .{
        .records = &igmp_records,
    } }, .{});
    const igmp_v2_report = try igmp.encode(scratch, .{ .report_v2 = .{
        .group_address = ipv4_legacy_group,
    } }, .{});

    const mld_query = try mld.encodeWithIpv6Pseudo(
        scratch,
        .{ .query_v2 = .{
            .maximum_response_code = 1_000,
            .multicast_address = ip.Ipv6Address.zero(),
            .control = .{ .qrv = 2 },
            .qqic = 125,
        } },
        .{
            .source = ipv6_querier,
            .destination = mld.all_nodes,
        },
        .{},
    );
    const mld_sources = [_]ip.Ipv6Address{ipv6_source};
    const mld_records = [_]mld.AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ipv6_group,
        .sources = &mld_sources,
    }};
    const mld_report = try mld.encodeWithIpv6Pseudo(
        scratch,
        .{ .report_v2 = .{ .records = &mld_records } },
        .{
            .source = ipv6_host,
            .destination = mld.all_mldv2_routers,
        },
        .{},
    );
    const mld_v1_report = try mld.encodeWithIpv6Pseudo(
        scratch,
        .{ .report_v1 = .{ .multicast_address = ipv6_legacy_group } },
        .{
            .source = ipv6_legacy_host,
            .destination = ipv6_legacy_group,
        },
        .{},
    );

    var builder = MulticastScenarioBuilder{ .allocator = scratch };
    try builder.appendIgmp(
        0,
        ipv4_querier,
        igmp.all_systems,
        querier_mac,
        igmp_query,
        0,
        .query,
        "nz-lab:multicast=igmp-query",
        false,
    );
    try builder.appendIgmp(
        0,
        ipv4_host,
        igmp.all_igmpv3_routers,
        host_mac,
        igmp_report,
        10 * std.time.ns_per_ms,
        .report,
        "nz-lab:multicast=igmp-report",
        false,
    );
    try builder.appendIgmp(
        0,
        ipv4_host,
        igmp.all_igmpv3_routers,
        host_mac,
        igmp_report,
        12 * std.time.ns_per_ms,
        .retransmission,
        "nz-lab:multicast=igmp-retransmission",
        true,
    );
    try builder.appendIgmp(
        0,
        ipv4_legacy_host,
        ipv4_legacy_group,
        legacy_host_mac,
        igmp_v2_report,
        16 * std.time.ns_per_ms,
        .legacy,
        "nz-lab:multicast=igmp-v2-report",
        false,
    );
    try builder.appendMld(
        0,
        ipv6_querier,
        mld.all_nodes,
        querier_mac,
        mld_query,
        20 * std.time.ns_per_ms,
        .query,
        "nz-lab:multicast=mld-query",
        false,
    );
    try builder.appendMld(
        0,
        ipv6_host,
        mld.all_mldv2_routers,
        host_mac,
        mld_report,
        30 * std.time.ns_per_ms,
        .report,
        "nz-lab:multicast=mld-report",
        false,
    );
    try builder.appendMld(
        0,
        ipv6_host,
        mld.all_mldv2_routers,
        host_mac,
        mld_report,
        32 * std.time.ns_per_ms,
        .retransmission,
        "nz-lab:multicast=mld-retransmission",
        true,
    );
    try builder.appendMld(
        0,
        ipv6_legacy_host,
        ipv6_legacy_group,
        legacy_host_mac,
        mld_v1_report,
        36 * std.time.ns_per_ms,
        .legacy,
        "nz-lab:multicast=mld-v1-report",
        false,
    );

    const faults = try applyMulticastFaults(
        scratch,
        &builder.events,
        &rng,
        options,
        false,
        false,
    );

    const bytes = try writeScenarioCapture(
        allocator,
        options.limits,
        builder.events.items,
        "nz deterministic multicast lab scenario",
    );
    errdefer allocator.free(bytes);
    return .{
        .bytes = bytes,
        .sha256 = sha256(bytes),
        .seed = options.seed,
        .profile = .multicast,
        .client_ip = ipv4_host,
        .server_ip = ipv4_querier,
        .client_port = 0,
        .server_port = 0,
        .multicast = .{
            .ipv4_host = ipv4_host,
            .ipv4_querier = ipv4_querier,
            .ipv6_host = ipv6_host,
            .ipv6_querier = ipv6_querier,
            .igmp_groups = 3,
            .mld_groups = 2,
        },
        .frames = @intCast(builder.events.items.len),
        .faults = faults,
    };
}

fn generateMulticastBoundaryScenario(
    allocator: std.mem.Allocator,
    options: ScenarioOptions,
) err.Error!Scenario {
    if (options.limits.max_frames == 0) return err.Error.InvalidParameter;
    const max_frames_u64 = std.math.cast(u64, options.limits.max_frames) orelse
        std.math.maxInt(u64);
    if (@as(u64, options.truncate) > max_frames_u64 or
        @as(u64, options.duplicate) > max_frames_u64 or
        @as(u64, options.reorder) > max_frames_u64)
    {
        return err.Error.InvalidParameter;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rng = SplitMix64.init(options.seed);

    const ipv4_report_host = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const ipv4_egress_host = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const ipv4_source_a = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 2 });
    const ipv4_source_b = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 3 });
    const ipv4_source_c = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 4 });
    const ipv4_group_a = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const ipv4_group_b = ip.Ipv4Address.fromBytes(.{ 239, 2, 2, 2 });
    const ipv4_group_c = ip.Ipv4Address.fromBytes(.{ 239, 3, 3, 3 });
    const ipv6_host = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const ipv6_source = ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
    );
    const ipv6_group = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    const host_a_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x11 },
    );
    const host_b_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x12 },
    );
    const host_c_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x13 },
    );
    const host_d_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x14 },
    );
    const router_egress_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x99 },
    );

    const igmp_sources_a = [_]ip.Ipv4Address{ipv4_source_a};
    const igmp_records = [_]igmp.GroupRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ipv4_group_a,
        .sources = &igmp_sources_a,
    }};
    const igmp_report = try igmp.encode(scratch, .{ .report_v3 = .{
        .records = &igmp_records,
    } }, .{});
    const mld_sources = [_]ip.Ipv6Address{ipv6_source};
    const mld_records = [_]mld.AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ipv6_group,
        .sources = &mld_sources,
    }};
    const mld_report = try mld.encodeWithIpv6Pseudo(
        scratch,
        .{ .report_v2 = .{ .records = &mld_records } },
        .{
            .source = ipv6_host,
            .destination = mld.all_mldv2_routers,
        },
        .{},
    );

    var builder = MulticastScenarioBuilder{ .allocator = scratch };
    try builder.appendIgmp(
        0,
        ipv4_report_host,
        igmp.all_igmpv3_routers,
        host_a_mac,
        igmp_report,
        0,
        .report,
        "nz-lab:multicast=boundary-igmp-membership-ingress",
        false,
    );
    try builder.appendIgmp(
        1,
        ipv4_egress_host,
        igmp.all_igmpv3_routers,
        host_b_mac,
        igmp_report,
        2 * std.time.ns_per_ms,
        .report,
        "nz-lab:multicast=boundary-igmp-membership-egress",
        false,
    );

    try builder.appendIpv4Data(
        0,
        3_100,
        ipv4_source_a,
        ipv4_group_a,
        host_a_mac,
        ipv4MulticastMac(ipv4_group_a),
        16,
        5_000,
        5_380,
        "nz-boundary-ipv4-routed",
        10 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-ipv4-ingress",
        false,
    );
    try builder.appendIpv4Data(
        1,
        3_100,
        ipv4_source_a,
        ipv4_group_a,
        router_egress_mac,
        ipv4MulticastMac(ipv4_group_a),
        15,
        5_000,
        5_380,
        "nz-boundary-ipv4-routed",
        15 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-ipv4-egress",
        false,
    );
    try builder.appendIpv4Data(
        0,
        3_100,
        ipv4_source_a,
        ipv4_group_a,
        host_a_mac,
        ipv4MulticastMac(ipv4_group_a),
        16,
        5_000,
        5_380,
        "nz-boundary-ipv4-routed",
        16 * std.time.ns_per_ms,
        .retransmission,
        "nz-lab:multicast=boundary-capture-duplicate-ingress",
        true,
    );
    try builder.appendIpv4Data(
        1,
        3_100,
        ipv4_source_a,
        ipv4_group_a,
        router_egress_mac,
        ipv4MulticastMac(ipv4_group_a),
        15,
        5_000,
        5_380,
        "nz-boundary-ipv4-routed",
        17 * std.time.ns_per_ms,
        .retransmission,
        "nz-lab:multicast=boundary-capture-duplicate-egress",
        true,
    );

    try builder.appendMld(
        0,
        ipv6_host,
        mld.all_mldv2_routers,
        host_b_mac,
        mld_report,
        20 * std.time.ns_per_ms,
        .report,
        "nz-lab:multicast=boundary-mld-membership-ingress",
        false,
    );
    try builder.appendIpv6Data(
        0,
        ipv6_source,
        ipv6_group,
        host_b_mac,
        ipv6MulticastMac(ipv6_group),
        64,
        6_000,
        5_380,
        "nz-boundary-ipv6-routed",
        30 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-ipv6-ingress",
        false,
    );
    try builder.appendIpv6Data(
        1,
        ipv6_source,
        ipv6_group,
        router_egress_mac,
        ipv6MulticastMac(ipv6_group),
        63,
        6_000,
        5_380,
        "nz-boundary-ipv6-routed",
        35 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-ipv6-egress",
        false,
    );

    try builder.appendIpv4Data(
        0,
        3_101,
        ipv4_source_b,
        ipv4_group_b,
        host_c_mac,
        ipv4MulticastMac(ipv4_group_b),
        8,
        5_001,
        5_380,
        "nz-boundary-ipv4-bridged",
        40 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-bridged-ingress",
        false,
    );
    try builder.appendIpv4Data(
        1,
        3_101,
        ipv4_source_b,
        ipv4_group_b,
        host_c_mac,
        ipv4MulticastMac(ipv4_group_b),
        8,
        5_001,
        5_380,
        "nz-boundary-ipv4-bridged",
        44 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-bridged-egress",
        false,
    );
    try builder.appendIpv4Data(
        0,
        3_102,
        ipv4_source_c,
        ipv4_group_c,
        host_d_mac,
        ipv4MulticastMac(ipv4_group_c),
        4,
        5_002,
        5_380,
        "nz-boundary-ipv4-inconsistent",
        50 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-inconsistent-ingress",
        false,
    );
    try builder.appendIpv4Data(
        1,
        3_102,
        ipv4_source_c,
        ipv4_group_c,
        router_egress_mac,
        ipv4MulticastMac(ipv4_group_c),
        4,
        5_002,
        5_380,
        "nz-boundary-ipv4-inconsistent",
        54 * std.time.ns_per_ms,
        .data,
        "nz-lab:multicast=boundary-inconsistent-egress",
        false,
    );

    const faults = try applyMulticastFaults(
        scratch,
        &builder.events,
        &rng,
        options,
        true,
        false,
    );
    const bytes = try writeMulticastBoundaryCapture(
        allocator,
        options.limits,
        builder.events.items,
    );
    errdefer allocator.free(bytes);
    return .{
        .bytes = bytes,
        .sha256 = sha256(bytes),
        .seed = options.seed,
        .profile = .multicast_boundary,
        .client_ip = ipv4_report_host,
        .server_ip = ipv4_source_a,
        .client_port = 0,
        .server_port = 0,
        .multicast = .{
            .ipv4_host = ipv4_report_host,
            .ipv4_querier = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
            .ipv6_host = ipv6_host,
            .ipv6_querier = ip.Ipv6Address.fromGroups(
                .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
            ),
            .igmp_groups = 3,
            .mld_groups = 1,
            .boundary_paths = 4,
        },
        .frames = @intCast(builder.events.items.len),
        .faults = faults,
    };
}

fn generateMulticastLmqScenario(
    allocator: std.mem.Allocator,
    options: ScenarioOptions,
) err.Error!Scenario {
    if (options.limits.max_frames == 0) return err.Error.InvalidParameter;
    const max_frames_u64 = std.math.cast(u64, options.limits.max_frames) orelse
        std.math.maxInt(u64);
    if (@as(u64, options.truncate) > max_frames_u64 or
        @as(u64, options.duplicate) > max_frames_u64 or
        @as(u64, options.reorder) > max_frames_u64)
    {
        return err.Error.InvalidParameter;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rng = SplitMix64.init(options.seed);

    const ipv4_router = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const ipv4_host = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const ipv4_source_a = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const ipv4_source_b = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 21 });
    const ipv4_group_a = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const ipv4_group_b = ip.Ipv4Address.fromBytes(.{ 239, 2, 2, 2 });
    const ipv6_router = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const ipv6_host = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const ipv6_source_a = ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const ipv6_source_b = ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 },
    );
    const ipv6_group_a = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    const ipv6_group_b = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x5678 },
    );
    const router_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x01 },
    );
    const host_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 0x02 },
    );

    const config: multicast_router.Config = .{
        .robustness_variable = 2,
        .query_interval_ms = 100_000,
        .query_response_interval_ms = 1_000,
        .last_member_query_interval_ms = 1_000,
        .last_member_query_count = 2,
        .unsolicited_report_interval_ms = 1_000,
        .random_seed = options.seed,
    };
    var igmp_router = try multicast_router.IgmpRouter.init(
        scratch,
        ipv4_router,
        config,
        0,
    );
    var igmp_builder = MulticastScenarioBuilder{ .allocator = scratch };
    try appendIgmpRouterQueries(
        &igmp_builder,
        scratch,
        &igmp_router,
        router_mac,
        0,
        .query,
        "nz-lab:multicast=lmq-general-query",
        false,
    );
    const igmp_sources = [_]ip.Ipv4Address{ ipv4_source_a, ipv4_source_b };
    const igmp_group_a_records = [_]igmp.GroupRecord{.{
        .record_type = .mode_is_exclude,
        .multicast_address = ipv4_group_a,
        .sources = &.{},
    }};
    try appendIgmpLmqReport(
        &igmp_builder,
        scratch,
        &igmp_router,
        ipv4_host,
        host_mac,
        .{ .report_v3 = .{ .records = &igmp_group_a_records } },
        100,
        "nz-lab:multicast=lmq-igmp-join-a",
    );
    const igmp_group_b_records = [_]igmp.GroupRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ipv4_group_b,
        .sources = &igmp_sources,
    }};
    try appendIgmpLmqReport(
        &igmp_builder,
        scratch,
        &igmp_router,
        ipv4_host,
        host_mac,
        .{ .report_v3 = .{ .records = &igmp_group_b_records } },
        150,
        "nz-lab:multicast=lmq-igmp-join-b",
    );
    const igmp_leave_records = [_]igmp.GroupRecord{.{
        .record_type = .change_to_include_mode,
        .multicast_address = ipv4_group_a,
        .sources = &.{},
    }};
    try appendIgmpLmqReport(
        &igmp_builder,
        scratch,
        &igmp_router,
        ipv4_host,
        host_mac,
        .{ .report_v3 = .{ .records = &igmp_leave_records } },
        1_000,
        "nz-lab:multicast=lmq-igmp-leave-a",
    );
    try appendIgmpRouterQueries(
        &igmp_builder,
        scratch,
        &igmp_router,
        router_mac,
        1_000,
        .query,
        "nz-lab:multicast=lmq-igmp-group-query-1",
        false,
    );
    const igmp_block_source = [_]ip.Ipv4Address{ipv4_source_a};
    const igmp_block_records = [_]igmp.GroupRecord{.{
        .record_type = .block_old_sources,
        .multicast_address = ipv4_group_b,
        .sources = &igmp_block_source,
    }};
    try appendIgmpLmqReport(
        &igmp_builder,
        scratch,
        &igmp_router,
        ipv4_host,
        host_mac,
        .{ .report_v3 = .{ .records = &igmp_block_records } },
        1_500,
        "nz-lab:multicast=lmq-igmp-block-b",
    );
    try appendIgmpRouterQueries(
        &igmp_builder,
        scratch,
        &igmp_router,
        router_mac,
        1_500,
        .query,
        "nz-lab:multicast=lmq-igmp-source-query-1",
        false,
    );
    try appendIgmpRouterQueries(
        &igmp_builder,
        scratch,
        &igmp_router,
        router_mac,
        2_000,
        .retransmission,
        "nz-lab:multicast=lmq-igmp-group-query-2",
        true,
    );
    try appendIgmpRouterQueries(
        &igmp_builder,
        scratch,
        &igmp_router,
        router_mac,
        2_500,
        .retransmission,
        "nz-lab:multicast=lmq-igmp-source-query-2",
        true,
    );

    var mld_router = try multicast_router.MldRouter.init(
        scratch,
        ipv6_router,
        config,
        0,
    );
    var mld_builder = MulticastScenarioBuilder{ .allocator = scratch };
    try appendMldRouterQueries(
        &mld_builder,
        scratch,
        &mld_router,
        router_mac,
        0,
        .query,
        "nz-lab:multicast=lmq-mld-general-query",
        false,
    );
    const mld_sources = [_]ip.Ipv6Address{ ipv6_source_a, ipv6_source_b };
    const mld_group_a_records = [_]mld.AddressRecord{.{
        .record_type = .mode_is_exclude,
        .multicast_address = ipv6_group_a,
        .sources = &.{},
    }};
    try appendMldLmqReport(
        &mld_builder,
        scratch,
        &mld_router,
        ipv6_host,
        host_mac,
        .{ .report_v2 = .{ .records = &mld_group_a_records } },
        200,
        "nz-lab:multicast=lmq-mld-join-a",
    );
    const mld_group_b_records = [_]mld.AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ipv6_group_b,
        .sources = &mld_sources,
    }};
    try appendMldLmqReport(
        &mld_builder,
        scratch,
        &mld_router,
        ipv6_host,
        host_mac,
        .{ .report_v2 = .{ .records = &mld_group_b_records } },
        250,
        "nz-lab:multicast=lmq-mld-join-b",
    );
    const mld_leave_records = [_]mld.AddressRecord{.{
        .record_type = .change_to_include_mode,
        .multicast_address = ipv6_group_a,
        .sources = &.{},
    }};
    try appendMldLmqReport(
        &mld_builder,
        scratch,
        &mld_router,
        ipv6_host,
        host_mac,
        .{ .report_v2 = .{ .records = &mld_leave_records } },
        1_200,
        "nz-lab:multicast=lmq-mld-leave-a",
    );
    try appendMldRouterQueries(
        &mld_builder,
        scratch,
        &mld_router,
        router_mac,
        1_200,
        .query,
        "nz-lab:multicast=lmq-mld-group-query-1",
        false,
    );
    const mld_block_source = [_]ip.Ipv6Address{ipv6_source_a};
    const mld_block_records = [_]mld.AddressRecord{.{
        .record_type = .block_old_sources,
        .multicast_address = ipv6_group_b,
        .sources = &mld_block_source,
    }};
    try appendMldLmqReport(
        &mld_builder,
        scratch,
        &mld_router,
        ipv6_host,
        host_mac,
        .{ .report_v2 = .{ .records = &mld_block_records } },
        1_700,
        "nz-lab:multicast=lmq-mld-block-b",
    );
    try appendMldRouterQueries(
        &mld_builder,
        scratch,
        &mld_router,
        router_mac,
        1_700,
        .query,
        "nz-lab:multicast=lmq-mld-source-query-1",
        false,
    );
    try appendMldRouterQueries(
        &mld_builder,
        scratch,
        &mld_router,
        router_mac,
        2_200,
        .retransmission,
        "nz-lab:multicast=lmq-mld-group-query-2",
        true,
    );
    try appendMldRouterQueries(
        &mld_builder,
        scratch,
        &mld_router,
        router_mac,
        2_700,
        .retransmission,
        "nz-lab:multicast=lmq-mld-source-query-2",
        true,
    );
    igmp_router.deinit();
    mld_router.deinit();

    var events: std.ArrayList(Event) = .empty;
    events.appendSlice(scratch, igmp_builder.events.items) catch
        return err.Error.OutOfMemory;
    events.appendSlice(scratch, mld_builder.events.items) catch
        return err.Error.OutOfMemory;
    std.mem.sort(Event, events.items, {}, scenarioEventLessThan);
    const faults = try applyMulticastFaults(
        scratch,
        &events,
        &rng,
        options,
        false,
        true,
    );
    const bytes = try writeScenarioCapture(
        allocator,
        options.limits,
        events.items,
        "nz deterministic multicast LMQ lab scenario",
    );
    errdefer allocator.free(bytes);
    return .{
        .bytes = bytes,
        .sha256 = sha256(bytes),
        .seed = options.seed,
        .profile = .multicast_lmq,
        .client_ip = ipv4_host,
        .server_ip = ipv4_router,
        .client_port = 0,
        .server_port = 0,
        .multicast = .{
            .ipv4_host = ipv4_host,
            .ipv4_querier = ipv4_router,
            .ipv6_host = ipv6_host,
            .ipv6_querier = ipv6_router,
            .igmp_groups = 2,
            .mld_groups = 2,
            .specific_queries = 8,
        },
        .frames = @intCast(events.items.len),
        .faults = faults,
    };
}

fn scenarioEventLessThan(_: void, left: Event, right: Event) bool {
    if (left.timestamp_ns != right.timestamp_ns) {
        return left.timestamp_ns < right.timestamp_ns;
    }
    return left.sequence < right.sequence;
}

const MulticastScenarioBuilder = struct {
    allocator: std.mem.Allocator,
    next_ipv4_id: u16 = 2_000,
    next_sequence: u64 = 0,
    events: std.ArrayList(Event) = .empty,

    fn appendIgmp(
        self: *@This(),
        interface_id: u32,
        source: ip.Ipv4Address,
        destination: ip.Ipv4Address,
        source_mac: ethernet.EthernetAddress,
        payload: []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: []const u8,
        droppable: bool,
    ) err.Error!void {
        const ip_bytes = try (ipv4.Ipv4Packet{
            .type_of_service = 0,
            .identification = self.next_ipv4_id,
            .dont_fragment = true,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 1,
            .protocol = .{ .other = 2 },
            .header_checksum = null,
            .source = source,
            .destination = destination,
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        }).encodeWithPayload(self.allocator, payload);
        self.next_ipv4_id +%= 1;
        const frame = try (ethernet_pkt.EthernetFrame{
            .destination = ipv4MulticastMac(destination),
            .source = source_mac,
            .ether_type = .ipv4,
        }).encodeWithPayload(self.allocator, ip_bytes);
        try self.append(
            interface_id,
            frame,
            timestamp_ns,
            tag,
            comment,
            droppable,
        );
    }

    fn appendMld(
        self: *@This(),
        interface_id: u32,
        source: ip.Ipv6Address,
        destination: ip.Ipv6Address,
        source_mac: ethernet.EthernetAddress,
        payload: []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: []const u8,
        droppable: bool,
    ) err.Error!void {
        const ip_bytes = try (ipv6.Ipv6Packet{
            .traffic_class = 0,
            .flow_label = 0,
            .next_header = 58,
            .hop_limit = 1,
            .source = source,
            .destination = destination,
            .payload = payload,
        }).encode(self.allocator);
        const frame = try (ethernet_pkt.EthernetFrame{
            .destination = ipv6MulticastMac(destination),
            .source = source_mac,
            .ether_type = .ipv6,
        }).encodeWithPayload(self.allocator, ip_bytes);
        try self.append(
            interface_id,
            frame,
            timestamp_ns,
            tag,
            comment,
            droppable,
        );
    }

    fn appendIpv4Data(
        self: *@This(),
        interface_id: u32,
        identification: u16,
        source: ip.Ipv4Address,
        destination: ip.Ipv4Address,
        source_mac: ethernet.EthernetAddress,
        destination_mac: ethernet.EthernetAddress,
        ttl: u8,
        source_port: u16,
        destination_port: u16,
        payload: []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: []const u8,
        droppable: bool,
    ) err.Error!void {
        const udp_bytes = try (udp_pkt.UdpDatagram{
            .source_port = source_port,
            .destination_port = destination_port,
            .length = null,
            .checksum = null,
            .payload = payload,
        }).encodeWithIpv4Pseudo(
            self.allocator,
            source,
            destination,
            .udp,
        );
        const ip_bytes = try (ipv4.Ipv4Packet{
            .type_of_service = 0,
            .identification = identification,
            .dont_fragment = true,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = ttl,
            .protocol = .udp,
            .header_checksum = null,
            .source = source,
            .destination = destination,
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        }).encodeWithPayload(self.allocator, udp_bytes);
        const frame = try (ethernet_pkt.EthernetFrame{
            .destination = destination_mac,
            .source = source_mac,
            .ether_type = .ipv4,
        }).encodeWithPayload(self.allocator, ip_bytes);
        try self.append(
            interface_id,
            frame,
            timestamp_ns,
            tag,
            comment,
            droppable,
        );
    }

    fn appendIpv6Data(
        self: *@This(),
        interface_id: u32,
        source: ip.Ipv6Address,
        destination: ip.Ipv6Address,
        source_mac: ethernet.EthernetAddress,
        destination_mac: ethernet.EthernetAddress,
        hop_limit: u8,
        source_port: u16,
        destination_port: u16,
        payload: []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: []const u8,
        droppable: bool,
    ) err.Error!void {
        const udp_bytes = try (udp_pkt.UdpDatagram{
            .source_port = source_port,
            .destination_port = destination_port,
            .length = null,
            .checksum = null,
            .payload = payload,
        }).encodeWithIpv6Pseudo(
            self.allocator,
            source,
            destination,
            17,
        );
        const ip_bytes = try (ipv6.Ipv6Packet{
            .traffic_class = 0,
            .flow_label = 0,
            .next_header = 17,
            .hop_limit = hop_limit,
            .source = source,
            .destination = destination,
            .payload = udp_bytes,
        }).encode(self.allocator);
        const frame = try (ethernet_pkt.EthernetFrame{
            .destination = destination_mac,
            .source = source_mac,
            .ether_type = .ipv6,
        }).encodeWithPayload(self.allocator, ip_bytes);
        try self.append(
            interface_id,
            frame,
            timestamp_ns,
            tag,
            comment,
            droppable,
        );
    }

    fn append(
        self: *@This(),
        interface_id: u32,
        frame: []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: []const u8,
        droppable: bool,
    ) err.Error!void {
        self.events.append(self.allocator, .{
            .frame = frame,
            .captured_length = frame.len,
            .timestamp_ns = timestamp_ns,
            .interface_id = interface_id,
            .sequence = self.next_sequence,
            .comment = comment,
            .tag = tag,
            .droppable = droppable,
            .can_truncate = tag == .report or
                tag == .retransmission or
                tag == .data,
        }) catch return err.Error.OutOfMemory;
        self.next_sequence +%= 1;
    }
};

fn multicastCandidateCount(
    events: []const Event,
    truncatable_only: bool,
    include_data: bool,
    include_queries: bool,
) usize {
    var count: usize = 0;
    for (events) |event| {
        if (!isMulticastFaultCandidate(
            event,
            include_data,
            include_queries,
        )) continue;
        if (truncatable_only and !event.can_truncate) continue;
        count += 1;
    }
    return count;
}

fn multicastCandidateIndex(
    events: []const Event,
    wanted: usize,
    truncatable_only: bool,
    include_data: bool,
    include_queries: bool,
) usize {
    var seen: usize = 0;
    for (events, 0..) |event, index| {
        if (!isMulticastFaultCandidate(
            event,
            include_data,
            include_queries,
        )) continue;
        if (truncatable_only and !event.can_truncate) continue;
        if (seen == wanted) return index;
        seen += 1;
    }
    return 0;
}

fn isMulticastFaultCandidate(
    event: Event,
    include_data: bool,
    include_queries: bool,
) bool {
    return event.tag == .report or
        event.tag == .retransmission or
        (include_data and event.tag == .data) or
        (include_queries and event.tag == .query);
}

fn applyMulticastFaults(
    allocator: std.mem.Allocator,
    events: *std.ArrayList(Event),
    rng: *SplitMix64,
    options: ScenarioOptions,
    include_data: bool,
    include_queries: bool,
) err.Error!FaultSummary {
    var truncated_applied: u32 = 0;
    for (0..options.truncate) |_| {
        const candidate_count = multicastCandidateCount(
            events.items,
            true,
            include_data,
            include_queries,
        );
        if (candidate_count == 0) break;
        const source_index = multicastCandidateIndex(
            events.items,
            @intCast(rng.next() % candidate_count),
            true,
            include_data,
            include_queries,
        );
        const source = events.items[source_index];
        if (source.captured_length <= 16) continue;
        const truncated_length = @max(@as(usize, 14), source.captured_length / 2);
        if (truncated_length >= source.captured_length) continue;
        const inserted = Event{
            .frame = source.frame,
            .captured_length = truncated_length,
            .timestamp_ns = source.timestamp_ns -| 1_000_000,
            .interface_id = source.interface_id,
            .original_length = @intCast(source.captured_length),
            .comment = "nz-lab:fault=truncate",
            .tag = .truncated_copy,
            .droppable = false,
            .can_truncate = false,
        };
        events.insert(allocator, source_index, inserted) catch
            return err.Error.OutOfMemory;
        truncated_applied += 1;
        if (events.items.len > options.limits.max_frames) {
            return err.Error.InvalidParameter;
        }
    }

    var duplicated_applied: u32 = 0;
    for (0..options.duplicate) |_| {
        const candidate_count = multicastCandidateCount(
            events.items,
            false,
            include_data,
            include_queries,
        );
        if (candidate_count == 0) break;
        const source_index = multicastCandidateIndex(
            events.items,
            @intCast(rng.next() % candidate_count),
            false,
            include_data,
            include_queries,
        );
        const source = events.items[source_index];
        events.append(allocator, .{
            .frame = source.frame,
            .captured_length = source.captured_length,
            .timestamp_ns = source.timestamp_ns + 3_000_000,
            .interface_id = source.interface_id,
            .original_length = source.original_length,
            .comment = "nz-lab:fault=duplicate",
            .tag = .duplicate,
            .droppable = false,
            .can_truncate = false,
        }) catch return err.Error.OutOfMemory;
        duplicated_applied += 1;
        if (events.items.len > options.limits.max_frames) {
            return err.Error.InvalidParameter;
        }
    }

    var delayed_count: u32 = 0;
    const delay_candidates = multicastCandidateCount(
        events.items,
        false,
        include_data,
        include_queries,
    );
    if (options.delay_ms > 0 and delay_candidates > 0) {
        const target_index = multicastCandidateIndex(
            events.items,
            @intCast(rng.next() % delay_candidates),
            false,
            include_data,
            include_queries,
        );
        const delay_ns: u64 = @as(u64, options.delay_ms) * std.time.ns_per_ms;
        events.items[target_index].timestamp_ns +|= delay_ns;
        if (events.items[target_index].comment == null) {
            events.items[target_index].comment = "nz-lab:fault=delay";
        }
        delayed_count = 1;
    }

    var dropped_count: u32 = 0;
    for (0..options.drop) |_| {
        var found: ?usize = null;
        var index = events.items.len;
        while (index > 0) {
            index -= 1;
            if (events.items[index].droppable) {
                found = index;
                break;
            }
        }
        const drop_index = found orelse return err.Error.InvalidParameter;
        _ = events.orderedRemove(drop_index);
        dropped_count += 1;
    }

    var reordered_count: u32 = 0;
    if (events.items.len >= 3) {
        for (0..options.reorder) |_| {
            const span = events.items.len - 2;
            const offset: usize = @intCast(rng.next() % span);
            var index = 1 + offset;
            var attempts: usize = 0;
            while (attempts < span) : (attempts += 1) {
                const left = events.items[index];
                const right = events.items[index + 1];
                if (left.timestamp_ns != right.timestamp_ns) {
                    std.mem.swap(
                        Event,
                        &events.items[index],
                        &events.items[index + 1],
                    );
                    reordered_count += 1;
                    break;
                }
                index = 1 + ((index - 1 + 1) % span);
            }
        }
    }

    if (events.items.len > options.limits.max_frames) {
        return err.Error.InvalidParameter;
    }
    var retransmitted: u32 = 0;
    for (events.items) |event| {
        if (event.tag == .retransmission) retransmitted += 1;
    }
    return .{
        .dropped = dropped_count,
        .delayed = delayed_count,
        .duplicated = duplicated_applied,
        .reordered = reordered_count,
        .truncated = truncated_applied,
        .retransmitted = retransmitted,
    };
}

fn ipv4MulticastMac(address: ip.Ipv4Address) ethernet.EthernetAddress {
    return ethernet.EthernetAddress.fromBytes(.{
        0x01,
        0x00,
        0x5E,
        address.octets[1] & 0x7F,
        address.octets[2],
        address.octets[3],
    });
}

fn ipv6MulticastMac(address: ip.Ipv6Address) ethernet.EthernetAddress {
    return ethernet.EthernetAddress.fromBytes(.{
        0x33,
        0x33,
        address.octets[12],
        address.octets[13],
        address.octets[14],
        address.octets[15],
    });
}

fn appendIgmpLmqReport(
    builder: *MulticastScenarioBuilder,
    allocator: std.mem.Allocator,
    router: *multicast_router.IgmpRouter,
    host: ip.Ipv4Address,
    host_mac: ethernet.EthernetAddress,
    message: igmp.Message,
    now_ms: u64,
    comment: []const u8,
) err.Error!void {
    try router.onReport(message, now_ms);
    const wire = try igmp.encode(allocator, message, .{});
    try builder.appendIgmp(
        0,
        host,
        igmp.all_igmpv3_routers,
        host_mac,
        wire,
        now_ms * std.time.ns_per_ms,
        .report,
        comment,
        false,
    );
}

fn appendMldLmqReport(
    builder: *MulticastScenarioBuilder,
    allocator: std.mem.Allocator,
    router: *multicast_router.MldRouter,
    host: ip.Ipv6Address,
    host_mac: ethernet.EthernetAddress,
    message: mld.Message,
    now_ms: u64,
    comment: []const u8,
) err.Error!void {
    try router.onReport(message, now_ms);
    const wire = try mld.encodeWithIpv6Pseudo(
        allocator,
        message,
        .{
            .source = host,
            .destination = mld.all_mldv2_routers,
        },
        .{},
    );
    try builder.appendMld(
        0,
        host,
        mld.all_mldv2_routers,
        host_mac,
        wire,
        now_ms * std.time.ns_per_ms,
        .report,
        comment,
        false,
    );
}

fn appendIgmpRouterQueries(
    builder: *MulticastScenarioBuilder,
    allocator: std.mem.Allocator,
    router: *multicast_router.IgmpRouter,
    router_mac: ethernet.EthernetAddress,
    now_ms: u64,
    tag: EventTag,
    comment: []const u8,
    droppable: bool,
) err.Error!void {
    while (try router.advance(now_ms)) |action| {
        var owned = action;
        defer owned.deinit(allocator);
        var decoded = igmp.decode(allocator, owned.message, .{}) catch
            return err.Error.InvalidParameter;
        defer decoded.deinit(allocator);
        const group = switch (decoded) {
            .query_v1 => |query| query.group_address,
            .query_v2 => |query| query.group_address,
            .query_v3 => |query| query.group_address,
            else => return err.Error.InvalidParameter,
        };
        const destination = if (group.eql(ip.Ipv4Address.unspecified()))
            igmp.all_systems
        else
            group;
        try builder.appendIgmp(
            0,
            router.localAddress(),
            destination,
            router_mac,
            owned.message,
            now_ms * std.time.ns_per_ms,
            tag,
            comment,
            droppable,
        );
    }
}

fn appendMldRouterQueries(
    builder: *MulticastScenarioBuilder,
    allocator: std.mem.Allocator,
    router: *multicast_router.MldRouter,
    router_mac: ethernet.EthernetAddress,
    now_ms: u64,
    tag: EventTag,
    comment: []const u8,
    droppable: bool,
) err.Error!void {
    while (try router.advance(now_ms)) |action| {
        var owned = action;
        defer owned.deinit(allocator);
        var decoded = mld.decode(allocator, owned.message, .{}) catch
            return err.Error.InvalidParameter;
        defer decoded.deinit(allocator);
        const group = switch (decoded) {
            .query_v1 => |query| query.multicast_address,
            .query_v2 => |query| query.multicast_address,
            else => return err.Error.InvalidParameter,
        };
        const destination = if (group.eql(ip.Ipv6Address.zero()))
            mld.all_nodes
        else
            group;
        try builder.appendMld(
            0,
            router.localAddress(),
            destination,
            router_mac,
            owned.message,
            now_ms * std.time.ns_per_ms,
            tag,
            comment,
            droppable,
        );
    }
}

const Side = enum { client, server };

const EventTag = enum {
    handshake,
    data,
    ack,
    query,
    report,
    legacy,
    retransmission,
    truncated_copy,
    duplicate,
};

const Event = struct {
    frame: []const u8,
    captured_length: usize,
    timestamp_ns: u64,
    interface_id: u32 = 0,
    sequence: u64 = 0,
    original_length: ?u32 = null,
    comment: ?[]const u8 = null,
    tag: EventTag,
    droppable: bool = false,
    can_truncate: bool = false,
};

const TcpFlags = struct {
    cwr: bool = false,
    ece: bool = false,
    urg: bool = false,
    ack: bool = false,
    psh: bool = false,
    rst: bool = false,
    syn: bool = false,
    fin: bool = false,
};

const ScenarioBuilder = struct {
    allocator: std.mem.Allocator,
    client_addr: ip.Ipv4Address,
    server_addr: ip.Ipv4Address,
    client_mac: ethernet.EthernetAddress,
    server_mac: ethernet.EthernetAddress,
    client_port: u16,
    server_port: u16,
    next_ip_id: u16 = 1000,
    events: std.ArrayList(Event) = .empty,

    fn buildTcpFrames(
        self: *ScenarioBuilder,
        side: Side,
        sequence: u32,
        acknowledgement: u32,
        flags: TcpFlags,
        payload: []const u8,
        fragment_payload_limit: u32,
    ) err.Error![]const []const u8 {
        const source_addr = if (side == .client) self.client_addr else self.server_addr;
        const destination_addr = if (side == .client) self.server_addr else self.client_addr;
        const source_port = if (side == .client) self.client_port else self.server_port;
        const destination_port = if (side == .client) self.server_port else self.client_port;
        const source_mac = if (side == .client) self.client_mac else self.server_mac;
        const destination_mac = if (side == .client) self.server_mac else self.client_mac;

        const tcp_bytes = try (tcp.TcpHeader{
            .source_port = source_port,
            .destination_port = destination_port,
            .sequence_number = sequence,
            .acknowledgement_number = acknowledgement,
            .data_offset = null,
            .cwr = flags.cwr,
            .ece = flags.ece,
            .fin = flags.fin,
            .syn = flags.syn,
            .rst = flags.rst,
            .psh = flags.psh,
            .ack = flags.ack,
            .urg = flags.urg,
            .window = 64_240,
            .checksum = null,
            .urgent_pointer = 0,
            .options = &.{},
        }).encodeWithIpv4Pseudo(
            self.allocator,
            source_addr,
            destination_addr,
            .tcp,
            payload,
        );

        const identification = self.next_ip_id;
        self.next_ip_id +%= 1;
        const ip_bytes = try (ipv4.Ipv4Packet{
            .type_of_service = 0,
            .identification = identification,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = .tcp,
            .header_checksum = null,
            .source = source_addr,
            .destination = destination_addr,
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        }).encodeWithPayload(self.allocator, tcp_bytes);

        const fragments: []const []u8 = if (fragment_payload_limit == 0)
            try singleFragment(self.allocator, ip_bytes)
        else
            try ipfrag.split(self.allocator, ip_bytes, fragment_payload_limit, 0);

        const frames = self.allocator.alloc([]const u8, fragments.len) catch
            return err.Error.OutOfMemory;
        for (fragments, 0..) |fragment, index| {
            frames[index] = try (ethernet_pkt.EthernetFrame{
                .destination = destination_mac,
                .source = source_mac,
                .ether_type = .ipv4,
            }).encodeWithPayload(self.allocator, fragment);
        }
        return frames;
    }

    fn appendEvents(
        self: *ScenarioBuilder,
        frames: []const []const u8,
        timestamp_ns: u64,
        tag: EventTag,
        comment: ?[]const u8,
        droppable: bool,
    ) err.Error!void {
        for (frames) |frame| {
            self.events.append(self.allocator, .{
                .frame = frame,
                .captured_length = frame.len,
                .timestamp_ns = timestamp_ns,
                .comment = comment,
                .tag = tag,
                .droppable = droppable,
                .can_truncate = !isIpFragmentFrame(.ether, frame),
            }) catch return err.Error.OutOfMemory;
        }
    }

    fn candidateEventCount(self: *const ScenarioBuilder, truncatable_only: bool) usize {
        var count: usize = 0;
        for (self.events.items) |event| {
            if (event.tag != .data and event.tag != .retransmission) continue;
            if (truncatable_only and !event.can_truncate) continue;
            count += 1;
        }
        return count;
    }

    fn nthCandidateEventIndex(
        self: *const ScenarioBuilder,
        wanted: usize,
        truncatable_only: bool,
    ) usize {
        var seen: usize = 0;
        for (self.events.items, 0..) |event, index| {
            if (event.tag != .data and event.tag != .retransmission) continue;
            if (truncatable_only and !event.can_truncate) continue;
            if (seen == wanted) return index;
            seen += 1;
        }
        return 0;
    }
};

fn singleFragment(
    allocator: std.mem.Allocator,
    packet: []const u8,
) err.Error![]const []u8 {
    const fragments = allocator.alloc([]u8, 1) catch return err.Error.OutOfMemory;
    fragments[0] = allocator.dupe(u8, packet) catch return err.Error.OutOfMemory;
    return fragments;
}

fn writeScenarioCapture(
    allocator: std.mem.Allocator,
    limits: Limits,
    events: []const Event,
    section_comment: []const u8,
) err.Error![]u8 {
    var capture_builder = pcapng.Builder.init(allocator, limits.pcapngLimits());
    defer capture_builder.deinit();
    _ = try capture_builder.writeSection(.{
        .comment = section_comment,
        .hardware = "nz deterministic lab",
        .os = "portable",
        .user_application = "nz lab",
    });
    _ = try capture_builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65535,
        .name = "nz-lab0",
        .description = "deterministic synthetic link",
        .os = "nz-lab",
        .timestamp_resolution = .nanoseconds(),
    });
    for (events) |event| {
        try capture_builder.writePacket(.{
            .interface_id = event.interface_id,
            .timestamp = base_timestamp_ns + event.timestamp_ns,
            .data = event.frame[0..event.captured_length],
            .original_length = event.original_length,
            .comment = event.comment,
        });
    }
    return capture_builder.finish();
}

fn writeMulticastBoundaryCapture(
    allocator: std.mem.Allocator,
    limits: Limits,
    events: []const Event,
) err.Error![]u8 {
    var capture_builder = pcapng.Builder.init(allocator, limits.pcapngLimits());
    defer capture_builder.deinit();
    _ = try capture_builder.writeSection(.{
        .comment = "nz deterministic multicast boundary lab scenario",
        .hardware = "nz deterministic lab",
        .os = "portable",
        .user_application = "nz lab",
    });
    _ = try capture_builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65535,
        .name = "lan0",
        .description = "boundary ingress synthetic link",
        .os = "nz-lab",
        .timestamp_resolution = .nanoseconds(),
    });
    _ = try capture_builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65535,
        .name = "wan0",
        .description = "boundary egress synthetic link",
        .os = "nz-lab",
        .timestamp_resolution = .nanoseconds(),
    });
    for (events) |event| {
        try capture_builder.writePacket(.{
            .interface_id = event.interface_id,
            .timestamp = base_timestamp_ns + event.timestamp_ns,
            .data = event.frame[0..event.captured_length],
            .original_length = event.original_length,
            .comment = event.comment,
        });
    }
    return capture_builder.finish();
}

fn sha256(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

/// 解码并分析 PCAPNG 字节；`bytes` 仍归调用方所有。
pub fn analyze(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!Analysis {
    const capture = try decodeCapture(allocator, bytes, limits);
    return analyzeOwnedCapture(allocator, capture, limits);
}

/// 从文件解码并分析 PCAPNG。
pub fn analyzeFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    limits: Limits,
) err.Error!Analysis {
    const capture = try readCaptureFile(io, allocator, path, limits);
    return analyzeOwnedCapture(allocator, capture, limits);
}

/// 从 PCAPNG 或经典 PCAP 文件读取抓包，统一返回 PCAPNG 内存模型。
pub fn readCaptureFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    limits: Limits,
) err.Error!pcapng.Capture {
    const data = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(limits.max_total_bytes),
    ) catch |read_error| {
        if (read_error == error.OutOfMemory) return err.Error.OutOfMemory;
        if (read_error == error.StreamTooLong) return err.Error.InvalidParameter;
        return err.Error.System;
    };
    if (isClassicPcap(data)) {
        const converted = pcapToPcapng(allocator, data, limits) catch |convert_error| {
            allocator.free(data);
            return convert_error;
        };
        allocator.free(data);
        return pcapng.decodeOwned(allocator, converted, limits.pcapngLimits());
    }
    return pcapng.decodeOwned(allocator, data, limits.pcapngLimits());
}

fn decodeCapture(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!pcapng.Capture {
    if (bytes.len > limits.max_total_bytes) return err.Error.InvalidParameter;
    if (isClassicPcap(bytes)) {
        const converted = try pcapToPcapng(allocator, bytes, limits);
        return pcapng.decodeOwned(allocator, converted, limits.pcapngLimits());
    }
    return pcapng.decode(allocator, bytes, limits.pcapngLimits());
}

fn analyzeOwnedCapture(
    allocator: std.mem.Allocator,
    capture: pcapng.Capture,
    limits: Limits,
) err.Error!Analysis {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var owned_capture = capture;
    errdefer owned_capture.deinit();
    const data = try analyzeCapture(arena.allocator(), &owned_capture, limits);
    return .{
        .arena = arena,
        .capture = owned_capture,
        .flows = data.flows,
        .dhcp6_exchanges = data.dhcp6_exchanges,
        .multicast_groups = data.multicast_groups,
        .multicast_paths = data.multicast_paths,
        .metrics = data.metrics,
    };
}

const AnalysisData = struct {
    flows: []FlowSummary,
    dhcp6_exchanges: []Dhcp6ExchangeSummary,
    multicast_groups: []MulticastGroupSummary,
    multicast_paths: []MulticastPathSummary,
    metrics: Metrics,
};

const Dhcp6ExchangeKey = struct {
    transaction_id: u32,
    client_octets: [16]u8,
};

const Dhcp6ExchangeBuild = struct {
    key: Dhcp6ExchangeKey,
    server_ip: ?ip.Ipv6Address = null,
    request_type: ?u8 = null,
    last_response_type: ?u8 = null,
    messages: u32 = 0,
    invalid_messages: u32 = 0,
    client_messages: u32 = 0,
    server_messages: u32 = 0,
    client_seen_mask: u16 = 0,
    retransmissions: u32 = 0,
    client_included_id: ?bool = null,
    saw_advertise: bool = false,
    saw_reply: bool = false,
    rapid_commit: bool = false,
    status_code: ?u16 = null,
    first_frame: usize = 0,
    last_frame: usize = 0,
    started_timestamp_ns: u64 = 0,
    last_timestamp_ns: u64 = 0,
};

const Dhcp6Direction = enum {
    client_request,
    server_response,
    relay,
    unknown,
};

const MulticastGroupKey = struct {
    protocol_tag: u8,
    family: u8,
    address: [16]u8,

    fn fromIpAddress(
        protocol_kind: MulticastProtocol,
        address: ip.IpAddress,
    ) MulticastGroupKey {
        var bytes: [16]u8 = @splat(0);
        switch (address) {
            .v4 => |value| {
                @memcpy(bytes[0..4], &value.octets);
                return .{
                    .protocol_tag = @backingInt(protocol_kind),
                    .family = 4,
                    .address = bytes,
                };
            },
            .v6 => |value| {
                return .{
                    .protocol_tag = @backingInt(protocol_kind),
                    .family = 6,
                    .address = value.octets,
                };
            },
        }
    }

    fn protocol(self: MulticastGroupKey) MulticastProtocol {
        return @fromBackingInt(self.protocol_tag);
    }

    fn ipAddress(self: MulticastGroupKey) ip.IpAddress {
        if (self.family == 4) {
            return .{ .v4 = ip.Ipv4Address.fromBytes(self.address[0..4].*) };
        }
        return .{ .v6 = ip.Ipv6Address.fromBytes(self.address) };
    }
};

const MulticastGroupBuild = struct {
    key: MulticastGroupKey,
    queries: u32 = 0,
    general_queries: u32 = 0,
    report_records: u32 = 0,
    legacy_messages: u32 = 0,
    current_state_records: u32 = 0,
    change_records: u32 = 0,
    source_records: u32 = 0,
    invalid_messages: u32 = 0,
    retransmissions: u32 = 0,
    saw_v1: bool = false,
    saw_v2: bool = false,
    saw_v3: bool = false,
    last_querier: ?ip.IpAddress = null,
    first_frame: usize = 0,
    last_frame: usize = 0,
    started_timestamp_ns: u64 = 0,
    last_timestamp_ns: u64 = 0,
};

const MulticastFingerprintKey = struct {
    digest: [32]u8,
    interface_index: usize,
};

const MulticastMembershipKey = struct {
    interface_index: usize,
    group: MulticastGroupKey,
};

const MulticastPathKey = struct {
    digest: [32]u8,
};

const MulticastPathHopBuild = struct {
    interface_index: usize,
    interface_name: ?[]const u8,
    frame_index: usize,
    timestamp_ns: u64,
    ttl: u8,
    source_mac: ?ethernet.EthernetAddress,
    destination_mac: ?ethernet.EthernetAddress,
};

const MulticastPathBuild = struct {
    source: ip.IpAddress,
    group: ip.IpAddress,
    transport_protocol: u8,
    hops: std.ArrayList(MulticastPathHopBuild) = .empty,
};

const Endpoint = struct {
    family: u8,
    address: [16]u8 = @splat(0),
    port: u16,

    fn fromIpv4(address: ip.Ipv4Address, port: u16) Endpoint {
        var bytes: [16]u8 = @splat(0);
        @memcpy(bytes[0..4], &address.octets);
        return .{ .family = 4, .address = bytes, .port = port };
    }

    fn fromIpv6(address: ip.Ipv6Address, port: u16) Endpoint {
        return .{ .family = 6, .address = address.octets, .port = port };
    }

    fn eql(self: Endpoint, other: Endpoint) bool {
        return self.family == other.family and
            self.port == other.port and
            std.mem.eql(u8, &self.address, &other.address);
    }

    fn toIpAddress(self: Endpoint) ip.IpAddress {
        if (self.family == 4) {
            var octets: [4]u8 = undefined;
            @memcpy(&octets, self.address[0..4]);
            return .{ .v4 = ip.Ipv4Address.fromBytes(octets) };
        }
        return .{ .v6 = ip.Ipv6Address.fromBytes(self.address) };
    }

    fn compare(self: Endpoint, other: Endpoint) std.math.Order {
        if (self.family != other.family) {
            return std.math.order(self.family, other.family);
        }
        const address_order = std.mem.order(u8, &self.address, &other.address);
        if (address_order != .eq) return address_order;
        return std.math.order(self.port, other.port);
    }
};

const FlowKey = struct {
    first: Endpoint,
    second: Endpoint,
};

fn makeFlowKey(source: Endpoint, destination: Endpoint) FlowKey {
    if (source.compare(destination) == .gt) {
        return .{ .first = destination, .second = source };
    }
    return .{ .first = source, .second = destination };
}

const Segment = struct {
    source: Endpoint,
    destination: Endpoint,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    window: u16,
    payload: []const u8,
};

const FlowBuild = struct {
    key: FlowKey,
    segments: std.ArrayList(Segment) = .empty,
    ip_packets: u32 = 0,
};

const UdpView = struct {
    source_port: u16,
    destination_port: u16,
    payload: []const u8,
};

fn parseUdpView(bytes: []const u8) ?UdpView {
    if (bytes.len < 8) return null;
    const length: usize = std.mem.readInt(u16, bytes[4..6], .big);
    if (length < 8 or length > bytes.len) return null;
    return .{
        .source_port = std.mem.readInt(u16, bytes[0..2], .big),
        .destination_port = std.mem.readInt(u16, bytes[2..4], .big),
        .payload = bytes[8..length],
    };
}

fn dhcp6Direction(message_type: u8) Dhcp6Direction {
    return switch (message_type) {
        1, 3, 4, 5, 6, 8, 9, 11 => .client_request,
        2, 7, 10 => .server_response,
        12, 13 => .relay,
        else => .unknown,
    };
}

fn dhcp6PortPair(udp: UdpView) bool {
    return udp.source_port == 546 or udp.source_port == 547 or
        udp.destination_port == 546 or udp.destination_port == 547;
}

const AnalysisContext = struct {
    allocator: std.mem.Allocator,
    limits: Limits,
    flows: *std.ArrayList(FlowBuild),
    flow_map: *std.AutoHashMapUnmanaged(FlowKey, usize),
    dhcp6_exchanges: *std.ArrayList(Dhcp6ExchangeBuild),
    dhcp6_map: *std.AutoHashMapUnmanaged(Dhcp6ExchangeKey, usize),
    multicast_groups: *std.ArrayList(MulticastGroupBuild),
    multicast_map: *std.AutoHashMapUnmanaged(MulticastGroupKey, usize),
    multicast_fingerprints: *std.AutoHashMapUnmanaged(
        MulticastFingerprintKey,
        void,
    ),
    multicast_membership: *std.AutoHashMapUnmanaged(
        MulticastMembershipKey,
        void,
    ),
    multicast_paths: *std.ArrayList(MulticastPathBuild),
    multicast_path_map: *std.AutoHashMapUnmanaged(MulticastPathKey, usize),
    metrics: *Metrics,

    fn ingestPacket(
        self: *AnalysisContext,
        frame: []const u8,
        dlt: conv.Dlt,
    ) err.Error!void {
        const ip_bytes = extractIpBytes(dlt, frame) orelse return;
        if (ip_bytes.len == 0) return;
        const version = ip_bytes[0] >> 4;
        var source: Endpoint = undefined;
        var destination: Endpoint = undefined;
        var tcp_bytes: []const u8 = undefined;

        if (version == 4) {
            const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return;
            if (!decoded.packet.resolvedProtocol().eql(.tcp)) return;
            source = Endpoint.fromIpv4(decoded.packet.source, 0);
            destination = Endpoint.fromIpv4(decoded.packet.destination, 0);
            tcp_bytes = decoded.payload;
        } else if (version == 6) {
            const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return;
            const scan = ipv6.scanExtensions(
                decoded.packet.next_header,
                decoded.packet.payload,
            ) catch return;
            if (scan.has_fragment_header or scan.next_protocol != 6) return;
            source = Endpoint.fromIpv6(decoded.packet.source, 0);
            destination = Endpoint.fromIpv6(decoded.packet.destination, 0);
            tcp_bytes = decoded.packet.payload[scan.payload_offset..];
        } else {
            return;
        }

        const header = tcp.TcpHeader.decode(tcp_bytes) catch return;
        const header_len = @as(usize, header.data_offset orelse 5) * 4;
        if (header_len < 20 or header_len > tcp_bytes.len) return;
        source.port = header.source_port;
        destination.port = header.destination_port;

        const key = makeFlowKey(source, destination);
        const gop = self.flow_map.getOrPut(self.allocator, key) catch
            return err.Error.OutOfMemory;
        if (!gop.found_existing) {
            if (self.flows.items.len >= self.limits.max_flows) {
                return err.Error.InvalidParameter;
            }
            const flow_index = self.flows.items.len;
            self.flows.append(self.allocator, .{ .key = key }) catch
                return err.Error.OutOfMemory;
            gop.value_ptr.* = flow_index;
        }
        const flow = &self.flows.items[gop.value_ptr.*];
        const payload = self.allocator.dupe(u8, tcp_bytes[header_len..]) catch
            return err.Error.OutOfMemory;
        flow.segments.append(self.allocator, .{
            .source = source,
            .destination = destination,
            .sequence = header.sequence_number,
            .acknowledgement = header.acknowledgement_number,
            .flags = tcpFlagsByte(header),
            .window = header.window,
            .payload = payload,
        }) catch return err.Error.OutOfMemory;
        flow.ip_packets += 1;
        self.metrics.tcp_segments += 1;
    }

    fn ingestMulticastPacket(
        self: *AnalysisContext,
        frame: []const u8,
        dlt: conv.Dlt,
        timestamp_ns: u64,
        frame_index: usize,
        interface_index: usize,
    ) err.Error!void {
        const ip_bytes = extractIpBytes(dlt, frame) orelse return;
        if (ip_bytes.len == 0) return;
        const version = ip_bytes[0] >> 4;
        if (version == 4) {
            const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return;
            if (decoded.packet.resolvedProtocol().asU8() != 2) return;
            try self.ingestIgmp(
                decoded.payload,
                .{ .v4 = decoded.packet.source },
                timestamp_ns,
                frame_index,
                interface_index,
            );
        } else if (version == 6) {
            const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return;
            const scan = ipv6.scanExtensions(
                decoded.packet.next_header,
                decoded.packet.payload,
            ) catch return;
            if (scan.has_fragment_header or scan.next_protocol != 58) return;
            const upper = decoded.packet.payload[scan.payload_offset..];
            if (upper.len == 0) return;
            switch (upper[0]) {
                130, 131, 132, 143 => {},
                else => return,
            }
            try self.ingestMld(
                upper,
                decoded.packet.source,
                decoded.packet.destination,
                timestamp_ns,
                frame_index,
                interface_index,
            );
        }
    }

    fn ingestMulticastPathPacket(
        self: *AnalysisContext,
        frame: []const u8,
        dlt: conv.Dlt,
        timestamp_ns: u64,
        frame_index: usize,
        interface_index: usize,
        interface_name: ?[]const u8,
    ) err.Error!void {
        const ip_bytes = extractIpBytes(dlt, frame) orelse return;
        if (ip_bytes.len == 0) return;
        const version = ip_bytes[0] >> 4;
        var source: ip.IpAddress = undefined;
        var group: ip.IpAddress = undefined;
        var transport_protocol: u8 = undefined;
        var ttl: u8 = undefined;
        var upper_payload: []const u8 = undefined;

        if (version == 4) {
            const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return;
            if (!isIpv4Multicast(decoded.packet.destination)) return;
            const protocol = decoded.packet.resolvedProtocol().asU8();
            if (protocol == 2) return;
            source = .{ .v4 = decoded.packet.source };
            group = .{ .v4 = decoded.packet.destination };
            transport_protocol = protocol;
            ttl = decoded.packet.time_to_live;
            upper_payload = decoded.payload;
        } else if (version == 6) {
            const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return;
            if (!isIpv6Multicast(decoded.packet.destination)) return;
            const scan = ipv6.scanExtensions(
                decoded.packet.next_header,
                decoded.packet.payload,
            ) catch return;
            if (scan.has_fragment_header or scan.next_protocol == 58) return;
            source = .{ .v6 = decoded.packet.source };
            group = .{ .v6 = decoded.packet.destination };
            transport_protocol = scan.next_protocol;
            ttl = decoded.packet.hop_limit;
            upper_payload = decoded.packet.payload[scan.payload_offset..];
        } else {
            return;
        }

        const digest = multicastPathDigest(
            version,
            transport_protocol,
            source,
            group,
            upper_payload,
        );
        const key: MulticastPathKey = .{ .digest = digest };
        const gop = self.multicast_path_map.getOrPut(
            self.allocator,
            key,
        ) catch return err.Error.OutOfMemory;
        if (!gop.found_existing) {
            if (self.multicast_paths.items.len >=
                self.limits.max_multicast_paths)
            {
                _ = self.multicast_path_map.remove(key);
                return err.Error.InvalidParameter;
            }
            const index = self.multicast_paths.items.len;
            self.multicast_paths.append(self.allocator, .{
                .source = source,
                .group = group,
                .transport_protocol = transport_protocol,
            }) catch return err.Error.OutOfMemory;
            gop.value_ptr.* = index;
        }
        const path = &self.multicast_paths.items[gop.value_ptr.*];
        for (path.hops.items) |hop| {
            if (hop.interface_index == interface_index) return;
        }
        const macs = extractEthernetMacs(dlt, frame);
        path.hops.append(self.allocator, .{
            .interface_index = interface_index,
            .interface_name = interface_name,
            .frame_index = frame_index,
            .timestamp_ns = timestamp_ns,
            .ttl = ttl,
            .source_mac = if (macs) |value| value.source else null,
            .destination_mac = if (macs) |value| value.destination else null,
        }) catch return err.Error.OutOfMemory;
    }

    fn ingestIgmp(
        self: *AnalysisContext,
        payload: []const u8,
        source: ip.IpAddress,
        timestamp_ns: u64,
        frame_index: usize,
        interface_index: usize,
    ) err.Error!void {
        self.metrics.igmp_messages += 1;
        var packet = igmp.decode(self.allocator, payload, .{}) catch {
            self.metrics.igmp_invalid_messages += 1;
            return;
        };
        defer packet.deinit(self.allocator);

        const checksum_valid = igmp.checksumValid(payload);
        if (!checksum_valid) self.metrics.igmp_invalid_messages += 1;

        const version = packet.version();
        const legacy = version != null and version.? < 3;
        if (legacy) self.metrics.igmp_legacy_messages += 1;
        const retransmission = if (checksum_valid)
            try self.markMulticastFingerprint(
                .igmp,
                source,
                payload,
                interface_index,
            )
        else
            false;
        if (retransmission) self.metrics.igmp_retransmissions += 1;

        switch (packet) {
            .query_v1, .query_v2 => |query| {
                self.metrics.igmp_queries += 1;
                const is_general = query.group_address.eql(
                    ip.Ipv4Address.unspecified(),
                );
                const bucket = if (is_general)
                    ip.IpAddress{ .v4 = igmp.all_systems }
                else
                    ip.IpAddress{ .v4 = query.group_address };
                try self.recordMulticastQuery(
                    .igmp,
                    bucket,
                    source,
                    version,
                    timestamp_ns,
                    frame_index,
                    is_general,
                    checksum_valid,
                    retransmission,
                );
            },
            .query_v3 => |query| {
                self.metrics.igmp_queries += 1;
                const is_general = query.group_address.eql(
                    ip.Ipv4Address.unspecified(),
                );
                const bucket = if (is_general)
                    ip.IpAddress{ .v4 = igmp.all_systems }
                else
                    ip.IpAddress{ .v4 = query.group_address };
                try self.recordMulticastQuery(
                    .igmp,
                    bucket,
                    source,
                    version,
                    timestamp_ns,
                    frame_index,
                    is_general,
                    checksum_valid,
                    retransmission,
                );
            },
            .report_v1, .report_v2, .leave_v2 => |report| {
                self.metrics.igmp_reports += 1;
                try self.recordLegacyMulticastReport(
                    .igmp,
                    .{ .v4 = report.group_address },
                    version,
                    timestamp_ns,
                    frame_index,
                    interface_index,
                    std.meta.activeTag(packet) == .leave_v2,
                    checksum_valid,
                    retransmission,
                );
            },
            .report_v3 => |report| {
                self.metrics.igmp_reports += 1;
                for (report.records) |record| {
                    const group = try self.touchMulticastGroup(
                        .igmp,
                        .{ .v4 = record.multicast_address },
                        version,
                        timestamp_ns,
                        frame_index,
                    );
                    group.report_records += 1;
                    group.source_records +|= @intCast(record.sources.len);
                    if (record.record_type.isCurrentState()) {
                        group.current_state_records += 1;
                    } else if (record.record_type.isModeChange() or
                        record.record_type.isSourceListChange())
                    {
                        group.change_records += 1;
                    }
                    if (checksum_valid and
                        recordTypeProvidesMembership(
                            record.record_type,
                            record.sources.len,
                        ))
                    {
                        try self.markMulticastMembership(
                            interface_index,
                            .igmp,
                            .{ .v4 = record.multicast_address },
                        );
                    }
                    if (!checksum_valid) group.invalid_messages += 1;
                    if (retransmission) group.retransmissions += 1;
                }
            },
            .other => {},
        }
    }

    fn ingestMld(
        self: *AnalysisContext,
        payload: []const u8,
        source: ip.Ipv6Address,
        destination: ip.Ipv6Address,
        timestamp_ns: u64,
        frame_index: usize,
        interface_index: usize,
    ) err.Error!void {
        self.metrics.mld_messages += 1;
        var packet = mld.decode(self.allocator, payload, .{}) catch {
            self.metrics.mld_invalid_messages += 1;
            return;
        };
        defer packet.deinit(self.allocator);

        const checksum_valid = try mld.checksumValid(
            self.allocator,
            payload,
            .{ .source = source, .destination = destination },
        );
        if (!checksum_valid) self.metrics.mld_invalid_messages += 1;

        const version = packet.version();
        const legacy = version != null and version.? < 2;
        if (legacy) self.metrics.mld_legacy_messages += 1;
        const retransmission = if (checksum_valid)
            try self.markMulticastFingerprint(
                .mld,
                .{ .v6 = source },
                payload,
                interface_index,
            )
        else
            false;
        if (retransmission) self.metrics.mld_retransmissions += 1;

        switch (packet) {
            .query_v1 => |query| {
                self.metrics.mld_queries += 1;
                const is_general = query.multicast_address.eql(
                    ip.Ipv6Address.zero(),
                );
                const bucket = if (is_general)
                    ip.IpAddress{ .v6 = mld.all_nodes }
                else
                    ip.IpAddress{ .v6 = query.multicast_address };
                try self.recordMulticastQuery(
                    .mld,
                    bucket,
                    .{ .v6 = source },
                    version,
                    timestamp_ns,
                    frame_index,
                    is_general,
                    checksum_valid,
                    retransmission,
                );
            },
            .query_v2 => |query| {
                self.metrics.mld_queries += 1;
                const is_general = query.multicast_address.eql(
                    ip.Ipv6Address.zero(),
                );
                const bucket = if (is_general)
                    ip.IpAddress{ .v6 = mld.all_nodes }
                else
                    ip.IpAddress{ .v6 = query.multicast_address };
                try self.recordMulticastQuery(
                    .mld,
                    bucket,
                    .{ .v6 = source },
                    version,
                    timestamp_ns,
                    frame_index,
                    is_general,
                    checksum_valid,
                    retransmission,
                );
            },
            .report_v1, .done_v1 => |report| {
                self.metrics.mld_reports += 1;
                try self.recordLegacyMulticastReport(
                    .mld,
                    .{ .v6 = report.multicast_address },
                    version,
                    timestamp_ns,
                    frame_index,
                    interface_index,
                    std.meta.activeTag(packet) == .done_v1,
                    checksum_valid,
                    retransmission,
                );
            },
            .report_v2 => |report| {
                self.metrics.mld_reports += 1;
                for (report.records) |record| {
                    const group = try self.touchMulticastGroup(
                        .mld,
                        .{ .v6 = record.multicast_address },
                        version,
                        timestamp_ns,
                        frame_index,
                    );
                    group.report_records += 1;
                    group.source_records +|= @intCast(record.sources.len);
                    if (record.record_type.isCurrentState()) {
                        group.current_state_records += 1;
                    } else if (record.record_type.isModeChange() or
                        record.record_type.isSourceListChange())
                    {
                        group.change_records += 1;
                    }
                    if (checksum_valid and
                        recordTypeProvidesMembership(
                            record.record_type,
                            record.sources.len,
                        ))
                    {
                        try self.markMulticastMembership(
                            interface_index,
                            .mld,
                            .{ .v6 = record.multicast_address },
                        );
                    }
                    if (!checksum_valid) group.invalid_messages += 1;
                    if (retransmission) group.retransmissions += 1;
                }
            },
            .other => {},
        }
    }

    fn touchMulticastGroup(
        self: *AnalysisContext,
        protocol: MulticastProtocol,
        address: ip.IpAddress,
        version: ?u8,
        timestamp_ns: u64,
        frame_index: usize,
    ) err.Error!*MulticastGroupBuild {
        const key = MulticastGroupKey.fromIpAddress(protocol, address);
        const gop = self.multicast_map.getOrPut(
            self.allocator,
            key,
        ) catch return err.Error.OutOfMemory;
        if (!gop.found_existing) {
            if (self.multicast_groups.items.len >=
                self.limits.max_multicast_groups)
            {
                _ = self.multicast_map.remove(key);
                return err.Error.InvalidParameter;
            }
            const index = self.multicast_groups.items.len;
            self.multicast_groups.append(self.allocator, .{
                .key = key,
                .first_frame = frame_index,
                .last_frame = frame_index,
                .started_timestamp_ns = timestamp_ns,
                .last_timestamp_ns = timestamp_ns,
            }) catch return err.Error.OutOfMemory;
            gop.value_ptr.* = index;
        }
        const group = &self.multicast_groups.items[gop.value_ptr.*];
        if (timestamp_ns < group.started_timestamp_ns) {
            group.started_timestamp_ns = timestamp_ns;
        }
        if (timestamp_ns > group.last_timestamp_ns) {
            group.last_timestamp_ns = timestamp_ns;
        }
        if (frame_index < group.first_frame) group.first_frame = frame_index;
        if (frame_index > group.last_frame) group.last_frame = frame_index;
        if (version) |value| {
            switch (value) {
                1 => group.saw_v1 = true,
                2 => group.saw_v2 = true,
                3 => group.saw_v3 = true,
                else => {},
            }
        }
        return group;
    }

    fn markMulticastFingerprint(
        self: *AnalysisContext,
        protocol: MulticastProtocol,
        source: ip.IpAddress,
        payload: []const u8,
        interface_index: usize,
    ) err.Error!bool {
        var hasher = Sha256.init(.{});
        const protocol_tag = [_]u8{
            if (protocol == .igmp) 1 else 2,
        };
        hasher.update(&protocol_tag);
        switch (source) {
            .v4 => |value| hasher.update(&value.octets),
            .v6 => |value| hasher.update(&value.octets),
        }
        hasher.update(payload);
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        const key: MulticastFingerprintKey = .{
            .digest = digest,
            .interface_index = interface_index,
        };
        if (self.multicast_fingerprints.contains(key)) return true;
        if (self.multicast_fingerprints.count() >=
            self.limits.max_multicast_fingerprints)
        {
            return err.Error.InvalidParameter;
        }
        self.multicast_fingerprints.put(
            self.allocator,
            key,
            {},
        ) catch return err.Error.OutOfMemory;
        return false;
    }

    fn markMulticastMembership(
        self: *AnalysisContext,
        interface_index: usize,
        protocol: MulticastProtocol,
        address: ip.IpAddress,
    ) err.Error!void {
        self.multicast_membership.put(
            self.allocator,
            .{
                .interface_index = interface_index,
                .group = MulticastGroupKey.fromIpAddress(protocol, address),
            },
            {},
        ) catch return err.Error.OutOfMemory;
    }

    fn recordMulticastQuery(
        self: *AnalysisContext,
        protocol: MulticastProtocol,
        bucket: ip.IpAddress,
        source: ip.IpAddress,
        version: ?u8,
        timestamp_ns: u64,
        frame_index: usize,
        is_general: bool,
        checksum_valid: bool,
        retransmission: bool,
    ) err.Error!void {
        const group = try self.touchMulticastGroup(
            protocol,
            bucket,
            version,
            timestamp_ns,
            frame_index,
        );
        group.queries += 1;
        if (is_general) group.general_queries += 1;
        group.last_querier = source;
        if (!checksum_valid) group.invalid_messages += 1;
        if (retransmission) group.retransmissions += 1;
    }

    fn recordLegacyMulticastReport(
        self: *AnalysisContext,
        protocol: MulticastProtocol,
        address: ip.IpAddress,
        version: ?u8,
        timestamp_ns: u64,
        frame_index: usize,
        interface_index: usize,
        leave: bool,
        checksum_valid: bool,
        retransmission: bool,
    ) err.Error!void {
        const group = try self.touchMulticastGroup(
            protocol,
            address,
            version,
            timestamp_ns,
            frame_index,
        );
        group.report_records += 1;
        group.legacy_messages += 1;
        if (leave) {
            group.change_records += 1;
        } else {
            group.current_state_records += 1;
            if (checksum_valid) {
                try self.markMulticastMembership(
                    interface_index,
                    protocol,
                    address,
                );
            }
        }
        if (!checksum_valid) group.invalid_messages += 1;
        if (retransmission) group.retransmissions += 1;
    }

    fn ingestDhcp6Packet(
        self: *AnalysisContext,
        frame: []const u8,
        dlt: conv.Dlt,
        timestamp_ns: u64,
        frame_index: usize,
    ) err.Error!void {
        const ip_bytes = extractIpBytes(dlt, frame) orelse return;
        if (ip_bytes.len == 0 or (ip_bytes[0] >> 4) != 6) return;
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return;
        const scan = ipv6.scanExtensions(
            decoded.packet.next_header,
            decoded.packet.payload,
        ) catch return;
        if (scan.has_fragment_header or scan.next_protocol != 17) return;
        const udp = parseUdpView(decoded.packet.payload[scan.payload_offset..]) orelse
            return;
        if (!dhcp6PortPair(udp)) return;

        self.metrics.dhcp6_messages += 1;
        var packet = dhcp6.decode(self.allocator, udp.payload, .{}) catch {
            self.metrics.dhcp6_invalid_messages += 1;
            return;
        };
        defer packet.deinit();

        const direction = dhcp6Direction(packet.message_type.asU8());
        if (direction == .relay) {
            self.metrics.dhcp6_relay_messages += 1;
            var result = try dhcp6_validation.validate(
                self.allocator,
                &packet,
                .relay,
                .{},
            );
            defer result.deinit();
            if (result.valid()) {
                self.metrics.dhcp6_valid_messages += 1;
            } else {
                self.metrics.dhcp6_invalid_messages += 1;
            }
            return;
        }
        if (direction == .unknown) {
            self.metrics.dhcp6_invalid_messages += 1;
            return;
        }

        const client_address = if (direction == .client_request)
            decoded.packet.source
        else
            decoded.packet.destination;
        const key = Dhcp6ExchangeKey{
            .transaction_id = packet.transaction_id,
            .client_octets = client_address.octets,
        };
        const gop = self.dhcp6_map.getOrPut(self.allocator, key) catch
            return err.Error.OutOfMemory;
        if (!gop.found_existing) {
            if (self.dhcp6_exchanges.items.len >=
                self.limits.max_dhcp6_exchanges)
            {
                return err.Error.InvalidParameter;
            }
            const exchange_index = self.dhcp6_exchanges.items.len;
            self.dhcp6_exchanges.append(self.allocator, .{
                .key = key,
                .first_frame = frame_index,
                .last_frame = frame_index,
                .started_timestamp_ns = timestamp_ns,
                .last_timestamp_ns = timestamp_ns,
            }) catch return err.Error.OutOfMemory;
            gop.value_ptr.* = exchange_index;
        }
        const exchange = &self.dhcp6_exchanges.items[gop.value_ptr.*];
        if (timestamp_ns < exchange.started_timestamp_ns) {
            exchange.started_timestamp_ns = timestamp_ns;
        }
        if (timestamp_ns > exchange.last_timestamp_ns) {
            exchange.last_timestamp_ns = timestamp_ns;
        }
        if (frame_index < exchange.first_frame) exchange.first_frame = frame_index;
        if (frame_index > exchange.last_frame) exchange.last_frame = frame_index;
        exchange.messages += 1;

        if (direction == .client_request) {
            exchange.client_messages += 1;
            if (exchange.request_type == null) {
                exchange.request_type = packet.message_type.asU8();
            }
            if (exchange.client_included_id == null) {
                exchange.client_included_id = packet.hasOption(
                    dhcp6.option_code.client_id,
                );
            }
            const code = packet.message_type.asU8();
            if (code >= 1 and code <= 11) {
                const shift: u4 = @intCast(code - 1);
                const bit: u16 = @as(u16, 1) << shift;
                if ((exchange.client_seen_mask & bit) != 0) {
                    exchange.retransmissions += 1;
                } else {
                    exchange.client_seen_mask |= bit;
                }
            }
        } else {
            exchange.server_messages += 1;
            exchange.server_ip = decoded.packet.source;
            exchange.last_response_type = packet.message_type.asU8();
            if (packet.message_type.asU8() == 2) exchange.saw_advertise = true;
            if (packet.message_type.asU8() == 7) {
                exchange.saw_reply = true;
                if (packet.hasOption(dhcp6.option_code.rapid_commit)) {
                    exchange.rapid_commit = true;
                }
                if (packet.findOption(dhcp6.option_code.status_code)) |data| {
                    if (dhcp6.decodeStatus(data)) |status| {
                        exchange.status_code = status.code;
                    } else |_| {}
                }
            }
        }

        const client_id_expected: ?bool =
            if (direction == .server_response and
            packet.message_type.asU8() == 7)
                exchange.client_included_id
            else
                null;
        var result = try dhcp6_validation.validate(
            self.allocator,
            &packet,
            if (direction == .client_request) .server else .client,
            .{ .client_id_expected = client_id_expected },
        );
        defer result.deinit();
        if (result.valid()) {
            self.metrics.dhcp6_valid_messages += 1;
        } else {
            self.metrics.dhcp6_invalid_messages += 1;
            exchange.invalid_messages += 1;
        }
    }
};

fn analyzeCapture(
    allocator: std.mem.Allocator,
    capture: *const pcapng.Capture,
    limits: Limits,
) err.Error!AnalysisData {
    if (capture.packets.len > limits.max_frames) return err.Error.InvalidParameter;
    var metrics = Metrics{ .total_frames = @intCast(capture.packets.len) };

    var previous_timestamp: ?u64 = null;
    for (capture.packets) |packet| {
        const timestamp = capture.timestampNanoseconds(packet) orelse std.math.maxInt(u64);
        if (previous_timestamp) |previous| {
            if (timestamp < previous) metrics.timeline_disorder += 1;
        }
        previous_timestamp = timestamp;
    }

    const reassemblers = allocator.alloc(?reasm.IpReassembler, capture.interfaces.len) catch
        return err.Error.OutOfMemory;
    @memset(reassemblers, null);
    defer {
        for (reassemblers) |*maybe_reassembler| {
            if (maybe_reassembler.*) |*reassembler| {
                metrics.pending_ip_groups += reassembler.pendingGroupCount();
                reassembler.deinit();
            }
        }
    }

    var flows: std.ArrayList(FlowBuild) = .empty;
    var flow_map: std.AutoHashMapUnmanaged(FlowKey, usize) = .empty;
    defer flow_map.deinit(allocator);
    var dhcp6_exchange_builds: std.ArrayList(Dhcp6ExchangeBuild) = .empty;
    var dhcp6_exchange_map: std.AutoHashMapUnmanaged(
        Dhcp6ExchangeKey,
        usize,
    ) = .empty;
    defer dhcp6_exchange_map.deinit(allocator);
    var multicast_group_builds: std.ArrayList(MulticastGroupBuild) = .empty;
    var multicast_group_map: std.AutoHashMapUnmanaged(
        MulticastGroupKey,
        usize,
    ) = .empty;
    defer multicast_group_map.deinit(allocator);
    var multicast_fingerprints: std.AutoHashMapUnmanaged(
        MulticastFingerprintKey,
        void,
    ) = .empty;
    defer multicast_fingerprints.deinit(allocator);
    var multicast_membership: std.AutoHashMapUnmanaged(
        MulticastMembershipKey,
        void,
    ) = .empty;
    defer multicast_membership.deinit(allocator);
    var multicast_path_builds: std.ArrayList(MulticastPathBuild) = .empty;
    var multicast_path_map: std.AutoHashMapUnmanaged(
        MulticastPathKey,
        usize,
    ) = .empty;
    defer multicast_path_map.deinit(allocator);
    var context = AnalysisContext{
        .allocator = allocator,
        .limits = limits,
        .flows = &flows,
        .flow_map = &flow_map,
        .dhcp6_exchanges = &dhcp6_exchange_builds,
        .dhcp6_map = &dhcp6_exchange_map,
        .multicast_groups = &multicast_group_builds,
        .multicast_map = &multicast_group_map,
        .multicast_fingerprints = &multicast_fingerprints,
        .multicast_membership = &multicast_membership,
        .multicast_paths = &multicast_path_builds,
        .multicast_path_map = &multicast_path_map,
        .metrics = &metrics,
    };

    for (capture.packets, 0..) |packet, packet_index| {
        if (packet.data.len > limits.max_frame_bytes) return err.Error.InvalidParameter;
        const truncated = packet.original_length > packet.data.len;
        if (truncated) metrics.truncated_frames += 1;
        const timestamp = capture.timestampNanoseconds(packet) orelse
            std.math.maxInt(u64);
        const interface = capture.interfaceForPacket(packet);
        const dlt = mapLinkType(interface.link_type) orelse {
            metrics.unsupported_frames += 1;
            continue;
        };
        if (isIpFragmentFrame(dlt, packet.data)) metrics.ip_fragments += 1;
        const reassembler = &reassemblers[packet.interface_index];
        if (reassembler.* == null) {
            reassembler.* = reasm.IpReassembler.initWithLimits(
                allocator,
                dlt,
                limits.reassemblyLimits(),
            );
        }
        const feed = try reassembler.*.?.push(packet.data);
        switch (feed) {
            .passthrough => {
                try context.ingestPacket(packet.data, dlt);
                try context.ingestDhcp6Packet(
                    packet.data,
                    dlt,
                    timestamp,
                    packet_index,
                );
                try context.ingestMulticastPacket(
                    packet.data,
                    dlt,
                    timestamp,
                    packet_index,
                    packet.interface_index,
                );
                if (!truncated) {
                    try context.ingestMulticastPathPacket(
                        packet.data,
                        dlt,
                        timestamp,
                        packet_index,
                        packet.interface_index,
                        interface.name,
                    );
                }
            },
            .packet => |assembled| {
                metrics.reassembled_ip_packets += 1;
                try context.ingestPacket(assembled, dlt);
                try context.ingestDhcp6Packet(
                    assembled,
                    dlt,
                    timestamp,
                    packet_index,
                );
                try context.ingestMulticastPacket(
                    assembled,
                    dlt,
                    timestamp,
                    packet_index,
                    packet.interface_index,
                );
                if (!truncated) {
                    try context.ingestMulticastPathPacket(
                        assembled,
                        dlt,
                        timestamp,
                        packet_index,
                        packet.interface_index,
                        interface.name,
                    );
                }
            },
            .pending => {},
            .rejected => metrics.rejected_ip_fragments += 1,
        }
    }

    var summaries = allocator.alloc(FlowSummary, flows.items.len) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(summaries);
    for (flows.items, 0..) |*flow, index| {
        summaries[index] = try buildFlowSummary(allocator, flow, limits);
        metrics.retransmissions += summaries[index].retransmissions;
        metrics.out_of_order_segments += summaries[index].out_of_order_segments;
        metrics.missing_bytes += summaries[index].missing_bytes;
    }

    const dhcp6_summaries = allocator.alloc(
        Dhcp6ExchangeSummary,
        dhcp6_exchange_builds.items.len,
    ) catch return err.Error.OutOfMemory;
    for (dhcp6_exchange_builds.items, 0..) |build, index| {
        dhcp6_summaries[index] = .{
            .transaction_id = build.key.transaction_id,
            .client_ip = ip.Ipv6Address.fromBytes(build.key.client_octets),
            .server_ip = build.server_ip,
            .request_type = build.request_type,
            .last_response_type = build.last_response_type,
            .messages = build.messages,
            .valid_messages = build.messages - build.invalid_messages,
            .invalid_messages = build.invalid_messages,
            .client_messages = build.client_messages,
            .server_messages = build.server_messages,
            .retransmissions = build.retransmissions,
            .saw_advertise = build.saw_advertise,
            .saw_reply = build.saw_reply,
            .rapid_commit = build.rapid_commit,
            .status_code = build.status_code,
            .first_frame = build.first_frame,
            .last_frame = build.last_frame,
            .started_timestamp_ns = build.started_timestamp_ns,
            .last_timestamp_ns = build.last_timestamp_ns,
        };
        metrics.dhcp6_retransmissions += build.retransmissions;
    }
    metrics.dhcp6_exchange_count = @intCast(dhcp6_summaries.len);
    const multicast_summaries = allocator.alloc(
        MulticastGroupSummary,
        multicast_group_builds.items.len,
    ) catch return err.Error.OutOfMemory;
    for (multicast_group_builds.items, 0..) |build, index| {
        multicast_summaries[index] = .{
            .protocol = build.key.protocol(),
            .group = build.key.ipAddress(),
            .queries = build.queries,
            .general_queries = build.general_queries,
            .report_records = build.report_records,
            .legacy_messages = build.legacy_messages,
            .current_state_records = build.current_state_records,
            .change_records = build.change_records,
            .source_records = build.source_records,
            .invalid_messages = build.invalid_messages,
            .retransmissions = build.retransmissions,
            .saw_v1 = build.saw_v1,
            .saw_v2 = build.saw_v2,
            .saw_v3 = build.saw_v3,
            .last_querier = build.last_querier,
            .first_frame = build.first_frame,
            .last_frame = build.last_frame,
            .started_timestamp_ns = build.started_timestamp_ns,
            .last_timestamp_ns = build.last_timestamp_ns,
        };
    }
    metrics.multicast_group_count = @intCast(multicast_summaries.len);

    var multicast_path_count: usize = 0;
    for (multicast_path_builds.items) |*build| {
        if (build.hops.items.len >= 2) multicast_path_count += 1;
    }
    const multicast_path_summaries = allocator.alloc(
        MulticastPathSummary,
        multicast_path_count,
    ) catch return err.Error.OutOfMemory;
    var summary_index: usize = 0;
    for (multicast_path_builds.items) |*build| {
        if (build.hops.items.len < 2) continue;
        std.mem.sort(
            MulticastPathHopBuild,
            build.hops.items,
            {},
            multicastPathHopLessThan,
        );
        const membership_protocol: MulticastProtocol = switch (build.group) {
            .v4 => .igmp,
            .v6 => .mld,
        };
        const membership_group = MulticastGroupKey.fromIpAddress(
            membership_protocol,
            build.group,
        );
        const hops = allocator.alloc(
            MulticastPathHop,
            build.hops.items.len,
        ) catch return err.Error.OutOfMemory;
        var missing_membership_hops: u32 = 0;
        for (build.hops.items, 0..) |hop, hop_index| {
            const membership_observed = multicast_membership.contains(.{
                .interface_index = hop.interface_index,
                .group = membership_group,
            });
            if (!membership_observed) {
                missing_membership_hops += 1;
                metrics.multicast_missing_membership_hops += 1;
            }
            hops[hop_index] = .{
                .interface_index = hop.interface_index,
                .interface_name = hop.interface_name,
                .frame_index = hop.frame_index,
                .timestamp_ns = hop.timestamp_ns,
                .ttl = hop.ttl,
                .source_mac = hop.source_mac,
                .destination_mac = hop.destination_mac,
                .membership_observed = membership_observed,
            };
        }
        const transition_count = build.hops.items.len - 1;
        const transitions = allocator.alloc(
            MulticastPathTransition,
            transition_count,
        ) catch return err.Error.OutOfMemory;
        for (0..transition_count) |transition_index| {
            const before = build.hops.items[transition_index];
            const after = build.hops.items[transition_index + 1];
            const source_mac_changed = optionalMacChanged(
                before.source_mac,
                after.source_mac,
            );
            const kind = classifyMulticastBoundary(
                before.ttl,
                after.ttl,
                source_mac_changed,
            );
            transitions[transition_index] = .{
                .from_hop = transition_index,
                .to_hop = transition_index + 1,
                .kind = kind,
                .ttl_before = before.ttl,
                .ttl_after = after.ttl,
                .source_mac_changed = source_mac_changed,
                .timestamp_delta_ns = after.timestamp_ns -| before.timestamp_ns,
            };
            metrics.multicast_boundary_count += 1;
            switch (kind) {
                .routed => metrics.multicast_routed_boundaries += 1,
                .bridged => metrics.multicast_bridged_boundaries += 1,
                .inconsistent => metrics.multicast_inconsistent_boundaries += 1,
            }
        }
        multicast_path_summaries[summary_index] = .{
            .source = build.source,
            .group = build.group,
            .transport_protocol = build.transport_protocol,
            .hops = hops,
            .transitions = transitions,
            .missing_membership_hops = missing_membership_hops,
        };
        summary_index += 1;
    }
    metrics.multicast_path_count = @intCast(multicast_path_summaries.len);
    return .{
        .flows = summaries,
        .dhcp6_exchanges = dhcp6_summaries,
        .multicast_groups = multicast_summaries,
        .multicast_paths = multicast_path_summaries,
        .metrics = metrics,
    };
}

fn multicastPathHopLessThan(
    _: void,
    left: MulticastPathHopBuild,
    right: MulticastPathHopBuild,
) bool {
    if (left.timestamp_ns != right.timestamp_ns) {
        return left.timestamp_ns < right.timestamp_ns;
    }
    return left.frame_index < right.frame_index;
}

fn optionalMacChanged(
    before: ?ethernet.EthernetAddress,
    after: ?ethernet.EthernetAddress,
) ?bool {
    if (before == null or after == null) return null;
    return !before.?.eql(after.?);
}

fn classifyMulticastBoundary(
    before_ttl: u8,
    after_ttl: u8,
    source_mac_changed: ?bool,
) MulticastPathTransitionKind {
    if (before_ttl > 0 and after_ttl == before_ttl - 1) {
        if (source_mac_changed) |changed| {
            if (changed) return .routed;
        } else {
            return .routed;
        }
    }
    if (after_ttl == before_ttl) {
        if (source_mac_changed) |changed| {
            if (!changed) return .bridged;
        } else {
            return .bridged;
        }
    }
    return .inconsistent;
}

const BuiltStream = struct {
    bytes: []const u8,
    retransmissions: u32 = 0,
    out_of_order: u32 = 0,
    overlaps: u32 = 0,
    missing_bytes: u64 = 0,
    saw_syn: bool = false,
    saw_syn_ack: bool = false,
    saw_ack: bool = false,
};

const Interval = struct {
    start: usize,
    end: usize,
};

fn buildFlowSummary(
    allocator: std.mem.Allocator,
    flow: *const FlowBuild,
    limits: Limits,
) err.Error!FlowSummary {
    var client = flow.key.first;
    var server = flow.key.second;
    for (flow.segments.items) |segment| {
        if ((segment.flags & tcp_flag_syn) != 0 and
            (segment.flags & tcp_flag_ack) == 0)
        {
            client = segment.source;
            server = segment.destination;
            break;
        }
    }

    const request_stream = try buildStream(
        allocator,
        flow.segments.items,
        client,
        server,
        limits,
    );
    const response_stream = try buildStream(
        allocator,
        flow.segments.items,
        server,
        client,
        limits,
    );
    const http = if (request_stream.missing_bytes == 0 and
        response_stream.missing_bytes == 0)
        parseHttp(request_stream.bytes, response_stream.bytes)
    else
        null;

    return .{
        .client_ip = client.toIpAddress(),
        .client_port = client.port,
        .server_ip = server.toIpAddress(),
        .server_port = server.port,
        .ip_packets = flow.ip_packets,
        .tcp_segments = @intCast(flow.segments.items.len),
        .retransmissions = request_stream.retransmissions + response_stream.retransmissions,
        .out_of_order_segments = request_stream.out_of_order + response_stream.out_of_order,
        .overlaps = request_stream.overlaps + response_stream.overlaps,
        .missing_bytes = request_stream.missing_bytes + response_stream.missing_bytes,
        .request_bytes = request_stream.bytes.len,
        .response_bytes = response_stream.bytes.len,
        .request_sha256 = sha256(request_stream.bytes),
        .response_sha256 = sha256(response_stream.bytes),
        .handshake_complete = request_stream.saw_syn and response_stream.saw_syn_ack,
        .bidirectional = request_stream.bytes.len > 0 and response_stream.bytes.len > 0,
        .http = http,
    };
}

fn buildStream(
    allocator: std.mem.Allocator,
    segments: []const Segment,
    source: Endpoint,
    destination: Endpoint,
    limits: Limits,
) err.Error!BuiltStream {
    var result = BuiltStream{ .bytes = &.{} };
    var saw_syn_sequence: ?u32 = null;
    var first_data_sequence: ?u32 = null;
    var minimum_delta: i32 = 0;

    for (segments) |segment| {
        if (!segment.source.eql(source) or !segment.destination.eql(destination)) continue;
        const flags_ack = (segment.flags & tcp_flag_ack) != 0;
        const flags_syn = (segment.flags & tcp_flag_syn) != 0;
        if (flags_ack) result.saw_ack = true;
        if (flags_syn) {
            if (flags_ack) {
                result.saw_syn_ack = true;
            } else {
                result.saw_syn = true;
            }
            if (saw_syn_sequence == null) saw_syn_sequence = segment.sequence;
        }
        if (segment.payload.len > 0) {
            if (first_data_sequence == null) {
                first_data_sequence = segment.sequence;
            } else {
                const delta: i32 = @bitCast(segment.sequence -% first_data_sequence.?);
                if (delta < minimum_delta) minimum_delta = delta;
            }
        }
    }

    var base_sequence: u32 = 0;
    if (saw_syn_sequence) |sequence| {
        base_sequence = sequence +% 1;
    } else if (first_data_sequence) |sequence| {
        base_sequence = sequence +% @as(u32, @bitCast(minimum_delta));
    } else {
        return result;
    }

    var bytes: std.ArrayList(u8) = .empty;
    var intervals: std.ArrayList(Interval) = .empty;
    var highest_end: usize = 0;

    for (segments) |segment| {
        if (!segment.source.eql(source) or !segment.destination.eql(destination)) continue;
        if (segment.payload.len == 0) continue;

        var payload = segment.payload;
        const delta: i32 = @bitCast(segment.sequence -% base_sequence);
        var offset: usize = 0;
        if (delta < 0) {
            const skip_i64: i64 = -@as(i64, delta);
            const skip: usize = @intCast(skip_i64);
            if (skip >= payload.len) {
                result.retransmissions += 1;
                continue;
            }
            payload = payload[skip..];
            offset = 0;
        } else {
            offset = @intCast(delta);
        }
        if (offset > limits.max_stream_bytes or
            payload.len > limits.max_stream_bytes - offset)
        {
            return err.Error.InvalidParameter;
        }
        const end = offset + payload.len;
        const already_covered = coveredBytes(intervals.items, offset, end);
        const new_bytes = payload.len - already_covered;

        if (bytes.items.len < end) {
            bytes.appendNTimes(allocator, 0, end - bytes.items.len) catch
                return err.Error.OutOfMemory;
        }
        var cursor = offset;
        for (intervals.items) |interval| {
            if (interval.end <= cursor) continue;
            if (interval.start >= end) break;
            if (interval.start > cursor) {
                const gap_end = @min(interval.start, end);
                @memcpy(
                    bytes.items[cursor..gap_end],
                    payload[cursor - offset .. gap_end - offset],
                );
                cursor = gap_end;
            }
            if (interval.end > cursor) cursor = interval.end;
        }
        if (cursor < end) {
            @memcpy(
                bytes.items[cursor..end],
                payload[cursor - offset .. end - offset],
            );
        }

        intervals.append(allocator, .{ .start = offset, .end = end }) catch
            return err.Error.OutOfMemory;
        std.mem.sort(Interval, intervals.items, {}, intervalLessThan);
        var write_index: usize = 0;
        for (intervals.items) |interval| {
            if (write_index == 0 or interval.start > intervals.items[write_index - 1].end) {
                intervals.items[write_index] = interval;
                write_index += 1;
            } else if (interval.end > intervals.items[write_index - 1].end) {
                intervals.items[write_index - 1].end = interval.end;
            }
        }
        intervals.items.len = write_index;

        if (new_bytes == 0) {
            result.retransmissions += 1;
        } else {
            if (already_covered > 0) result.overlaps += 1;
            if (offset != highest_end) result.out_of_order += 1;
        }
        if (end > highest_end) highest_end = end;
    }

    const total_length = bytes.items.len;
    const covered = coveredBytes(intervals.items, 0, total_length);
    result.bytes = bytes.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
    result.missing_bytes = total_length - covered;
    return result;
}

fn coveredBytes(intervals: []const Interval, start: usize, end: usize) usize {
    var covered: usize = 0;
    for (intervals) |interval| {
        if (interval.end <= start) continue;
        if (interval.start >= end) break;
        const overlap_start = @max(interval.start, start);
        const overlap_end = @min(interval.end, end);
        if (overlap_end > overlap_start) covered += overlap_end - overlap_start;
    }
    return covered;
}

fn intervalLessThan(_: void, left: Interval, right: Interval) bool {
    return left.start < right.start;
}

const tcp_flag_fin: u8 = 0x01;
const tcp_flag_syn: u8 = 0x02;
const tcp_flag_rst: u8 = 0x04;
const tcp_flag_psh: u8 = 0x08;
const tcp_flag_ack: u8 = 0x10;
const tcp_flag_urg: u8 = 0x20;
const tcp_flag_ece: u8 = 0x40;
const tcp_flag_cwr: u8 = 0x80;

fn tcpFlagsByte(header: tcp.TcpHeader) u8 {
    var flags: u8 = 0;
    if (header.fin) flags |= tcp_flag_fin;
    if (header.syn) flags |= tcp_flag_syn;
    if (header.rst) flags |= tcp_flag_rst;
    if (header.psh) flags |= tcp_flag_psh;
    if (header.ack) flags |= tcp_flag_ack;
    if (header.urg) flags |= tcp_flag_urg;
    if (header.ece) flags |= tcp_flag_ece;
    if (header.cwr) flags |= tcp_flag_cwr;
    return flags;
}

fn parseHttp(request: []const u8, response: []const u8) ?HttpQuery {
    const request_separator = std.mem.indexOf(u8, request, "\r\n\r\n") orelse return null;
    const response_separator = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return null;
    const request_head = request[0..request_separator];
    const response_head = response[0..response_separator];
    const request_body = request[request_separator + 4 ..];
    const response_body = response[response_separator + 4 ..];

    const request_line_end = std.mem.indexOf(u8, request_head, "\r\n") orelse
        return null;
    const request_line = request_head[0..request_line_end];
    var request_tokens = std.mem.splitScalar(u8, request_line, ' ');
    const method = request_tokens.next() orelse return null;
    const path = request_tokens.next() orelse return null;
    const version = request_tokens.next() orelse return null;
    if (request_tokens.next() != null or method.len == 0 or path.len == 0) return null;
    if (path[0] != '/') return null;
    if (!std.mem.startsWith(u8, version, "HTTP/")) return null;

    const response_line_end = std.mem.indexOf(u8, response_head, "\r\n") orelse
        return null;
    const response_line = response_head[0..response_line_end];
    const first_space = std.mem.indexOfScalar(u8, response_line, ' ') orelse
        return null;
    const response_version = response_line[0..first_space];
    if (!std.mem.startsWith(u8, response_version, "HTTP/")) return null;
    const after_version = response_line[first_space + 1 ..];
    const status_end = std.mem.indexOfScalar(u8, after_version, ' ') orelse
        after_version.len;
    const status_text = after_version[0..status_end];
    const reason = if (status_end < after_version.len)
        after_version[status_end + 1 ..]
    else
        "";
    const status_code = std.fmt.parseInt(u16, status_text, 10) catch return null;

    var host: ?[]const u8 = null;
    var request_declared: ?u64 = null;
    if (!parseHeaders(request_head[request_line_end + 2 ..], .request, &host, &request_declared))
        return null;

    var content_type: ?[]const u8 = null;
    var response_declared: ?u64 = null;
    if (!parseHeaders(response_head[response_line_end + 2 ..], .response, &content_type, &response_declared))
        return null;

    return .{
        .method = method,
        .path = path,
        .version = version,
        .host = host,
        .request_body_bytes = request_body.len,
        .request_declared_body = request_declared,
        .request_complete = request_declared == null or
            request_declared.? == request_body.len,
        .response_version = response_version,
        .status_code = status_code,
        .reason = reason,
        .content_type = content_type,
        .response_body_bytes = response_body.len,
        .response_declared_body = response_declared,
        .response_complete = response_declared == null or
            response_declared.? == response_body.len,
    };
}

const HeaderKind = enum { request, response };

fn parseHeaders(
    block: []const u8,
    kind: HeaderKind,
    first_target: *?[]const u8,
    length_target: *?u64,
) bool {
    var lines = std.mem.splitScalar(u8, block, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return false;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            length_target.* = std.fmt.parseInt(u64, value, 10) catch return false;
        } else if (kind == .request and std.ascii.eqlIgnoreCase(name, "host")) {
            first_target.* = value;
        } else if (kind == .response and std.ascii.eqlIgnoreCase(name, "content-type")) {
            first_target.* = value;
        }
    }
    return true;
}

fn mapLinkType(link_type: pcapng.LinkType) ?conv.Dlt {
    return switch (link_type) {
        .ethernet => .ether,
        .raw => .raw,
        .raw4 => .raw4,
        .raw6 => .raw6,
        .ppp => .ppp,
        else => null,
    };
}

fn extractIpBytes(dlt: conv.Dlt, frame: []const u8) ?[]const u8 {
    return switch (dlt) {
        .ether => blk: {
            const decoded = ethernet_pkt.EthernetFrame.decode(frame) catch break :blk null;
            const ether_type = decoded.frame.resolvedEtherType();
            if (!ether_type.eql(.ipv4) and !ether_type.eql(.ipv6)) break :blk null;
            break :blk decoded.payload;
        },
        .raw, .raw4, .raw6 => frame,
        .ppp => blk: {
            if (frame.len < 4) break :blk null;
            const protocol = std.mem.readInt(u16, frame[2..4], .big);
            if (protocol != 0x0021 and protocol != 0x0057) break :blk null;
            break :blk frame[4..];
        },
        else => null,
    };
}

const EthernetMacs = struct {
    source: ethernet.EthernetAddress,
    destination: ethernet.EthernetAddress,
};

fn extractEthernetMacs(dlt: conv.Dlt, frame: []const u8) ?EthernetMacs {
    if (dlt != .ether) return null;
    const decoded = ethernet_pkt.EthernetFrame.decode(frame) catch return null;
    return .{
        .source = decoded.frame.source,
        .destination = decoded.frame.destination,
    };
}

fn isIpv4Multicast(address: ip.Ipv4Address) bool {
    return (address.octets[0] & 0xF0) == 0xE0;
}

fn isIpv6Multicast(address: ip.Ipv6Address) bool {
    return address.octets[0] == 0xFF;
}

fn recordTypeProvidesMembership(
    record_type: membership_pkt.RecordType,
    source_count: usize,
) bool {
    return switch (record_type) {
        .mode_is_include,
        .allow_new_sources,
        .change_to_include_mode,
        => source_count != 0,
        .mode_is_exclude, .change_to_exclude_mode => true,
        .block_old_sources, .other => false,
    };
}

fn multicastPathDigest(
    version: u8,
    protocol: u8,
    source: ip.IpAddress,
    group: ip.IpAddress,
    payload: []const u8,
) [32]u8 {
    var hasher = Sha256.init(.{});
    const prefix = [_]u8{ version, protocol };
    hasher.update(&prefix);
    switch (source) {
        .v4 => |value| hasher.update(&value.octets),
        .v6 => |value| hasher.update(&value.octets),
    }
    switch (group) {
        .v4 => |value| hasher.update(&value.octets),
        .v6 => |value| hasher.update(&value.octets),
    }
    hasher.update(payload);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return digest;
}

fn isIpFragmentFrame(dlt: conv.Dlt, frame: []const u8) bool {
    const ip_bytes = extractIpBytes(dlt, frame) orelse return false;
    if (ip_bytes.len == 0) return false;
    if (ip_bytes[0] >> 4 == 4) {
        const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return false;
        return decoded.packet.fragment_offset != 0 or decoded.packet.more_fragments;
    }
    if (ip_bytes[0] >> 4 == 6) {
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return false;
        const scan = ipv6.scanExtensions(
            decoded.packet.next_header,
            decoded.packet.payload,
        ) catch return false;
        return scan.has_fragment_header;
    }
    return false;
}

const EndpointPair = struct {
    client: Endpoint,
    server: Endpoint,
};

fn endpointFromIpAddress(address: ip.IpAddress, port: u16) Endpoint {
    return switch (address) {
        .v4 => |value| Endpoint.fromIpv4(value, port),
        .v6 => |value| Endpoint.fromIpv6(value, port),
    };
}

/// 过滤并导出 PCAPNG；只保留满足全部条件的流，保留 section/interface 元数据。
pub fn filter(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: FilterOptions,
) err.Error!FilterResult {
    var capture = try decodeCapture(allocator, input, options.limits);
    defer capture.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const analysis = try analyzeCapture(arena.allocator(), &capture, options.limits);

    const multicast_mode = options.multicast_protocol != null or
        options.multicast_group != null;
    if (multicast_mode and
        (options.host != null or options.port != null or
            options.method != null or options.status != null))
    {
        return err.Error.InvalidParameter;
    }
    if (multicast_mode and options.rewrite.tcp_window != null) {
        return err.Error.InvalidParameter;
    }
    const multicast_group_filter = if (options.multicast_group) |group_text|
        try ip.IpAddress.parse(group_text)
    else
        null;
    if (options.multicast_protocol) |protocol| {
        if (multicast_group_filter) |group| {
            if (protocol == .igmp and std.meta.activeTag(group) != .v4) {
                return err.Error.InvalidParameter;
            }
            if (protocol == .mld and std.meta.activeTag(group) != .v6) {
                return err.Error.InvalidParameter;
            }
        }
    }

    const host_filter = if (options.host) |host_text|
        try ip.IpAddress.parse(host_text)
    else
        null;

    var selected_count: usize = 0;
    var selected_pairs: std.ArrayList(EndpointPair) = .empty;
    var matched_groups: usize = 0;
    if (multicast_mode) {
        for (analysis.multicast_groups) |group| {
            if (options.multicast_protocol) |protocol| {
                if (group.protocol != protocol) continue;
            }
            if (multicast_group_filter) |address| {
                if (!group.group.eql(address)) continue;
            }
            matched_groups += 1;
        }
    } else {
        for (analysis.flows) |flow| {
            if (!flowMatches(flow, options, host_filter)) continue;
            selected_count += 1;
            selected_pairs.append(arena.allocator(), .{
                .client = endpointFromIpAddress(flow.client_ip, flow.client_port),
                .server = endpointFromIpAddress(flow.server_ip, flow.server_port),
            }) catch return err.Error.OutOfMemory;
        }
    }

    var fragment_map: std.AutoHashMapUnmanaged(FragmentKey, bool) = .empty;
    if (!multicast_mode) {
        try buildPacketSelector(
            arena.allocator(),
            &capture,
            selected_pairs.items,
            &fragment_map,
        );
    }
    const selector = PacketSelector{
        .pairs = selected_pairs.items,
        .fragment_map = &fragment_map,
    };

    var builder = pcapng.Builder.init(allocator, options.limits.pcapngLimits());
    defer builder.deinit();
    var written_frames: usize = 0;
    for (capture.sections, 0..) |section, section_index| {
        _ = try builder.writeSection(section.metadata);
        const interfaces = capture.interfaces[section.first_interface .. section.first_interface + section.interface_count];
        for (interfaces) |interface| {
            const local_id = try builder.writeInterface(.{
                .link_type = interface.link_type,
                .snap_length = interface.snap_length,
                .comment = interface.comment,
                .name = interface.name,
                .description = interface.description,
                .os = interface.os,
                .timestamp_resolution = interface.timestamp_resolution,
            });
            if (local_id != interface.local_id) return err.Error.InvalidParameter;
        }
        for (capture.packets) |packet| {
            const interface = capture.interfaceForPacket(packet);
            if (interface.section_index != section_index) continue;
            const selected = if (multicast_mode)
                try multicastFrameMatches(
                    arena.allocator(),
                    interface.link_type,
                    packet.data,
                    options.multicast_protocol,
                    multicast_group_filter,
                )
            else
                selector.matches(
                    interface.link_type,
                    packet.data,
                    packet.original_length > packet.data.len,
                );
            if (!selected) continue;

            var rewritten: ?[]u8 = null;
            defer if (rewritten) |owned| allocator.free(owned);
            const data = if (options.rewrite.ttl != null or options.rewrite.tcp_window != null) blk: {
                rewritten = try rewriteFrame(
                    allocator,
                    interface.link_type,
                    packet.data,
                    options.rewrite,
                );
                break :blk rewritten.?;
            } else packet.data;

            try builder.writePacket(.{
                .interface_id = interface.local_id,
                .timestamp = packet.timestamp,
                .data = data,
                .original_length = packet.original_length,
                .comment = packet.comment,
            });
            written_frames += 1;
        }
    }

    const bytes = try builder.finish();
    return .{
        .bytes = bytes,
        .matched_flows = selected_count,
        .matched_groups = matched_groups,
        .written_frames = written_frames,
        .total_frames = capture.packets.len,
    };
}

fn multicastFrameMatches(
    allocator: std.mem.Allocator,
    link_type: pcapng.LinkType,
    frame: []const u8,
    protocol_filter: ?MulticastProtocol,
    group_filter: ?ip.IpAddress,
) err.Error!bool {
    const dlt = mapLinkType(link_type) orelse return false;
    const ip_bytes = extractIpBytes(dlt, frame) orelse return false;
    if (ip_bytes.len == 0) return false;
    const version = ip_bytes[0] >> 4;
    if (version == 4) {
        const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return false;
        if (decoded.packet.resolvedProtocol().asU8() != 2) return false;
        if (protocol_filter) |protocol| {
            if (protocol != .igmp) return false;
        }
        if (group_filter == null) return true;
        var packet = igmp.decode(allocator, decoded.payload, .{}) catch return false;
        defer packet.deinit(allocator);
        return switch (packet) {
            .query_v1, .query_v2 => |query| igmpQueryGroupMatches(
                query.group_address,
                group_filter.?,
            ),
            .query_v3 => |query| igmpQueryGroupMatches(
                query.group_address,
                group_filter.?,
            ),
            .report_v1, .report_v2, .leave_v2 => |report| group_filter.?.eql(
                .{ .v4 = report.group_address },
            ),
            .report_v3 => |report| blk: {
                for (report.records) |record| {
                    if (group_filter.?.eql(.{
                        .v4 = record.multicast_address,
                    })) break :blk true;
                }
                break :blk false;
            },
            .other => false,
        };
    }
    if (version == 6) {
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return false;
        const scan = ipv6.scanExtensions(
            decoded.packet.next_header,
            decoded.packet.payload,
        ) catch return false;
        if (scan.has_fragment_header or scan.next_protocol != 58) return false;
        const upper = decoded.packet.payload[scan.payload_offset..];
        if (upper.len == 0 or !isMldMessageType(upper[0])) return false;
        if (protocol_filter) |protocol| {
            if (protocol != .mld) return false;
        }
        if (group_filter == null) return true;
        var packet = mld.decode(allocator, upper, .{}) catch return false;
        defer packet.deinit(allocator);
        return switch (packet) {
            .query_v1 => |query| mldQueryGroupMatches(
                query.multicast_address,
                group_filter.?,
            ),
            .query_v2 => |query| mldQueryGroupMatches(
                query.multicast_address,
                group_filter.?,
            ),
            .report_v1, .done_v1 => |report| group_filter.?.eql(
                .{ .v6 = report.multicast_address },
            ),
            .report_v2 => |report| blk: {
                for (report.records) |record| {
                    if (group_filter.?.eql(.{
                        .v6 = record.multicast_address,
                    })) break :blk true;
                }
                break :blk false;
            },
            .other => false,
        };
    }
    return false;
}

fn igmpQueryGroupMatches(
    group: ip.Ipv4Address,
    group_filter: ip.IpAddress,
) bool {
    const bucket = if (group.eql(ip.Ipv4Address.unspecified()))
        ip.IpAddress{ .v4 = igmp.all_systems }
    else
        ip.IpAddress{ .v4 = group };
    return group_filter.eql(bucket);
}

fn mldQueryGroupMatches(
    group: ip.Ipv6Address,
    group_filter: ip.IpAddress,
) bool {
    const bucket = if (group.eql(ip.Ipv6Address.zero()))
        ip.IpAddress{ .v6 = mld.all_nodes }
    else
        ip.IpAddress{ .v6 = group };
    return group_filter.eql(bucket);
}

/// 从文件读取 PCAPNG、过滤并返回新抓包字节。
pub fn filterFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    input_path: []const u8,
    options: FilterOptions,
) err.Error!FilterResult {
    const data = std.Io.Dir.cwd().readFileAlloc(
        io,
        input_path,
        allocator,
        .limited(options.limits.max_total_bytes),
    ) catch |read_error| {
        if (read_error == error.OutOfMemory) return err.Error.OutOfMemory;
        if (read_error == error.StreamTooLong) return err.Error.InvalidParameter;
        return err.Error.System;
    };
    defer allocator.free(data);
    return filter(allocator, data, options);
}

fn flowMatches(
    flow: FlowSummary,
    options: FilterOptions,
    host_filter: ?ip.IpAddress,
) bool {
    if (host_filter) |host| {
        if (!flow.client_ip.eql(host) and !flow.server_ip.eql(host)) return false;
    }
    if (options.port) |port| {
        if (flow.client_port != port and flow.server_port != port) return false;
    }
    if (options.method) |method| {
        const http = flow.http orelse return false;
        if (!std.mem.eql(u8, http.method, method)) return false;
    }
    if (options.status) |status| {
        const http = flow.http orelse return false;
        if (http.status_code != status) return false;
    }
    return true;
}

const FragmentKey = struct {
    family: u8,
    source: [16]u8,
    destination: [16]u8,
    protocol: u8,
    identification: u32,
};

const ParsedIpTcp = struct {
    version: u8,
    source: [16]u8,
    destination: [16]u8,
    fragment_key: ?FragmentKey = null,
    first_fragment: bool = true,
    tcp_payload: ?[]const u8 = null,
};

const PacketSelector = struct {
    pairs: []const EndpointPair,
    fragment_map: *const std.AutoHashMapUnmanaged(FragmentKey, bool),

    fn matches(
        self: PacketSelector,
        link_type: pcapng.LinkType,
        frame: []const u8,
        truncated: bool,
    ) bool {
        const dlt = mapLinkType(link_type) orelse return false;
        const ip_bytes = extractIpBytes(dlt, frame) orelse return false;
        if (parseIpTcp(ip_bytes)) |parsed| {
            if (parsed.fragment_key) |key| {
                if (!parsed.first_fragment) {
                    if (self.fragment_map.get(key)) |selected| return selected;
                    return self.ipPairMatches(
                        parsed.version,
                        parsed.source,
                        parsed.destination,
                    );
                }
                if (parsed.tcp_payload) |tcp_bytes| {
                    if (tcp.TcpHeader.decode(tcp_bytes)) |header| {
                        const header_len = @as(usize, header.data_offset orelse 5) * 4;
                        if (header_len >= 20 and header_len <= tcp_bytes.len) {
                            return self.endpointsMatch(
                                parsed.version,
                                parsed.source,
                                parsed.destination,
                                header.source_port,
                                header.destination_port,
                            );
                        }
                    } else |_| {}
                }
                if (self.fragment_map.get(key)) |selected| return selected;
                if (truncated) {
                    return self.ipPairMatches(
                        parsed.version,
                        parsed.source,
                        parsed.destination,
                    );
                }
                return false;
            }
            if (parsed.tcp_payload) |tcp_bytes| {
                if (tcp.TcpHeader.decode(tcp_bytes)) |header| {
                    const header_len = @as(usize, header.data_offset orelse 5) * 4;
                    if (header_len >= 20 and header_len <= tcp_bytes.len) {
                        return self.endpointsMatch(
                            parsed.version,
                            parsed.source,
                            parsed.destination,
                            header.source_port,
                            header.destination_port,
                        );
                    }
                } else |_| {}
            }
            if (truncated) {
                return self.ipPairMatches(
                    parsed.version,
                    parsed.source,
                    parsed.destination,
                );
            }
            return false;
        }
        if (truncated) {
            if (rawIpPair(ip_bytes)) |pair| {
                return self.ipPairMatches(pair.version, pair.source, pair.destination);
            }
        }
        return false;
    }

    fn endpointsMatch(
        self: PacketSelector,
        version: u8,
        source: [16]u8,
        destination: [16]u8,
        source_port: u16,
        destination_port: u16,
    ) bool {
        const source_endpoint = Endpoint{
            .family = version,
            .address = source,
            .port = source_port,
        };
        const destination_endpoint = Endpoint{
            .family = version,
            .address = destination,
            .port = destination_port,
        };
        for (self.pairs) |pair| {
            if ((source_endpoint.eql(pair.client) and destination_endpoint.eql(pair.server)) or
                (source_endpoint.eql(pair.server) and destination_endpoint.eql(pair.client)))
            {
                return true;
            }
        }
        return false;
    }

    fn ipPairMatches(
        self: PacketSelector,
        version: u8,
        source: [16]u8,
        destination: [16]u8,
    ) bool {
        for (self.pairs) |pair| {
            if (pair.client.family != version) continue;
            const client_matches = std.mem.eql(u8, &pair.client.address, &source);
            const server_matches = std.mem.eql(u8, &pair.server.address, &destination);
            if (client_matches and server_matches) return true;
            const reverse_client = std.mem.eql(u8, &pair.client.address, &destination);
            const reverse_server = std.mem.eql(u8, &pair.server.address, &source);
            if (reverse_client and reverse_server) return true;
        }
        return false;
    }
};

fn buildPacketSelector(
    allocator: std.mem.Allocator,
    capture: *const pcapng.Capture,
    pairs: []const EndpointPair,
    fragment_map: *std.AutoHashMapUnmanaged(FragmentKey, bool),
) err.Error!void {
    for (capture.packets) |packet| {
        const interface = capture.interfaceForPacket(packet);
        const dlt = mapLinkType(interface.link_type) orelse continue;
        const ip_bytes = extractIpBytes(dlt, packet.data) orelse continue;
        const parsed = parseIpTcp(ip_bytes) orelse continue;
        const key = parsed.fragment_key orelse continue;
        if (!parsed.first_fragment) continue;
        const tcp_bytes = parsed.tcp_payload orelse continue;
        const header = tcp.TcpHeader.decode(tcp_bytes) catch continue;
        const header_len = @as(usize, header.data_offset orelse 5) * 4;
        if (header_len < 20 or header_len > tcp_bytes.len) continue;
        const selected = pairMatchesEndpoints(
            pairs,
            parsed.version,
            parsed.source,
            parsed.destination,
            header.source_port,
            header.destination_port,
        );
        fragment_map.put(allocator, key, selected) catch return err.Error.OutOfMemory;
    }
}

fn pairMatchesEndpoints(
    pairs: []const EndpointPair,
    version: u8,
    source: [16]u8,
    destination: [16]u8,
    source_port: u16,
    destination_port: u16,
) bool {
    const source_endpoint = Endpoint{
        .family = version,
        .address = source,
        .port = source_port,
    };
    const destination_endpoint = Endpoint{
        .family = version,
        .address = destination,
        .port = destination_port,
    };
    for (pairs) |pair| {
        if ((source_endpoint.eql(pair.client) and destination_endpoint.eql(pair.server)) or
            (source_endpoint.eql(pair.server) and destination_endpoint.eql(pair.client)))
        {
            return true;
        }
    }
    return false;
}

fn parseIpTcp(ip_bytes: []const u8) ?ParsedIpTcp {
    if (ip_bytes.len == 0) return null;
    const version = ip_bytes[0] >> 4;
    if (version == 4) {
        const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return null;
        if (!decoded.packet.resolvedProtocol().eql(.tcp)) return null;
        var source: [16]u8 = @splat(0);
        var destination: [16]u8 = @splat(0);
        @memcpy(source[0..4], &decoded.packet.source.octets);
        @memcpy(destination[0..4], &decoded.packet.destination.octets);
        const fragmented = decoded.packet.fragment_offset != 0 or
            decoded.packet.more_fragments;
        const first_fragment = decoded.packet.fragment_offset == 0;
        return .{
            .version = 4,
            .source = source,
            .destination = destination,
            .fragment_key = if (fragmented) .{
                .family = 4,
                .source = source,
                .destination = destination,
                .protocol = 6,
                .identification = decoded.packet.identification,
            } else null,
            .first_fragment = first_fragment,
            .tcp_payload = if (first_fragment) decoded.payload else null,
        };
    }
    if (version == 6) {
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return null;
        const scan = ipv6.scanExtensions(
            decoded.packet.next_header,
            decoded.packet.payload,
        ) catch return null;
        if (scan.has_fragment_header) {
            const fragment_header = findIpv6FragmentHeader(
                decoded.packet.next_header,
                decoded.packet.payload,
            ) orelse return null;
            const identification = std.mem.readInt(
                u32,
                decoded.packet.payload[fragment_header.offset + 4 ..][0..4],
                .big,
            );
            return .{
                .version = 6,
                .source = decoded.packet.source.octets,
                .destination = decoded.packet.destination.octets,
                .fragment_key = .{
                    .family = 6,
                    .source = decoded.packet.source.octets,
                    .destination = decoded.packet.destination.octets,
                    .protocol = fragment_header.next_protocol,
                    .identification = identification,
                },
                .first_fragment = fragment_header.offset_units == 0,
                .tcp_payload = if (fragment_header.offset_units == 0 and
                    scan.next_protocol == 6)
                    decoded.packet.payload[scan.payload_offset..]
                else
                    null,
            };
        }
        if (scan.next_protocol != 6) return null;
        return .{
            .version = 6,
            .source = decoded.packet.source.octets,
            .destination = decoded.packet.destination.octets,
            .tcp_payload = decoded.packet.payload[scan.payload_offset..],
        };
    }
    return null;
}

const Ipv6FragmentHeader = struct {
    offset: usize,
    next_protocol: u8,
    offset_units: u13,
};

fn findIpv6FragmentHeader(
    first_next_header: u8,
    payload: []const u8,
) ?Ipv6FragmentHeader {
    var protocol = first_next_header;
    var offset: usize = 0;
    while (ipv6.isExtensionHeader(protocol)) {
        const header_len = ipv6.extensionHeaderLength(protocol, payload[offset..]) catch
            return null;
        if (protocol == 44) {
            if (offset + 8 > payload.len) return null;
            const flags_offset = std.mem.readInt(
                u16,
                payload[offset + 2 ..][0..2],
                .big,
            );
            return .{
                .offset = offset,
                .next_protocol = payload[offset],
                .offset_units = @truncate(flags_offset >> 3),
            };
        }
        if (offset + header_len > payload.len) return null;
        protocol = payload[offset];
        offset += header_len;
    }
    return null;
}

const RawIpPair = struct {
    version: u8,
    source: [16]u8,
    destination: [16]u8,
};

fn rawIpPair(ip_bytes: []const u8) ?RawIpPair {
    if (ip_bytes.len < 20) return null;
    const version = ip_bytes[0] >> 4;
    var source: [16]u8 = @splat(0);
    var destination: [16]u8 = @splat(0);
    if (version == 4) {
        @memcpy(source[0..4], ip_bytes[12..16]);
        @memcpy(destination[0..4], ip_bytes[16..20]);
        return .{ .version = 4, .source = source, .destination = destination };
    }
    if (version == 6 and ip_bytes.len >= 40) {
        @memcpy(&source, ip_bytes[8..24]);
        @memcpy(&destination, ip_bytes[24..40]);
        return .{ .version = 6, .source = source, .destination = destination };
    }
    return null;
}

/// 改写单个报文中的 TTL/hop-limit 或 TCP window，并同步重算校验和。
///
/// TCP window 改写要求报文未被 IP 分片且完整捕获；无法安全重算校验和时
/// 返回 `InvalidParameter`，不产生半改写结果。
pub fn rewriteFrame(
    allocator: std.mem.Allocator,
    link_type: pcapng.LinkType,
    frame: []const u8,
    options: RewriteOptions,
) err.Error![]u8 {
    if (options.ttl == null and options.tcp_window == null) {
        return allocator.dupe(u8, frame) catch return err.Error.OutOfMemory;
    }

    const working = allocator.dupe(u8, frame) catch return err.Error.OutOfMemory;
    errdefer allocator.free(working);
    const ip_offset: usize = switch (link_type) {
        .ethernet => blk: {
            const decoded = ethernet_pkt.EthernetFrame.decode(frame) catch
                return err.Error.InvalidParameter;
            const ether_type = decoded.frame.resolvedEtherType();
            if (!ether_type.eql(.ipv4) and !ether_type.eql(.ipv6)) {
                return err.Error.InvalidParameter;
            }
            break :blk 14;
        },
        .raw, .raw4, .raw6 => 0,
        else => return err.Error.InvalidParameter,
    };
    if (working.len <= ip_offset + 20) return err.Error.InvalidParameter;
    const version = working[ip_offset] >> 4;
    if (link_type == .raw4 and version != 4) return err.Error.InvalidParameter;
    if (link_type == .raw6 and version != 6) return err.Error.InvalidParameter;

    if (version == 4) {
        const ip_bytes = working[ip_offset..];
        const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch
            return err.Error.InvalidParameter;
        const total_length_value = decoded.packet.total_length orelse
            return err.Error.InvalidParameter;
        const total_length: usize = total_length_value;
        const header_len =
            @as(usize, decoded.packet.internet_header_length orelse 5) * 4;
        if (header_len < 20 or header_len > ip_bytes.len or
            total_length < header_len)
        {
            return err.Error.InvalidParameter;
        }
        if (options.ttl) |ttl| {
            working[ip_offset + 8] = ttl;
            std.mem.writeInt(u16, working[ip_offset + 10 ..][0..2], 0, .big);
            const header_checksum = dat.checksumBytes(
                working[ip_offset .. ip_offset + header_len],
            );
            std.mem.writeInt(
                u16,
                working[ip_offset + 10 ..][0..2],
                header_checksum,
                .big,
            );
        }
        if (options.tcp_window) |window| {
            if (decoded.packet.fragment_offset != 0 or decoded.packet.more_fragments) {
                return err.Error.InvalidParameter;
            }
            if (total_length > ip_bytes.len) return err.Error.InvalidParameter;
            if (!decoded.packet.resolvedProtocol().eql(.tcp)) {
                return err.Error.InvalidParameter;
            }
            const segment = working[ip_offset + header_len .. ip_offset + total_length];
            if (segment.len < 20) return err.Error.InvalidParameter;
            const tcp_header = tcp.TcpHeader.decode(segment) catch
                return err.Error.InvalidParameter;
            const tcp_header_len = @as(usize, tcp_header.data_offset orelse 5) * 4;
            if (tcp_header_len < 20 or tcp_header_len > segment.len) {
                return err.Error.InvalidParameter;
            }
            std.mem.writeInt(u16, segment[14..16], window, .big);
            const tcp_checksum = try checksum.pseudoHeaderChecksumIpv4(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                6,
                segment,
                16,
            );
            std.mem.writeInt(u16, segment[16..18], tcp_checksum, .big);
        }
        return working;
    }

    if (version == 6) {
        const ip_bytes = working[ip_offset..];
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch
            return err.Error.InvalidParameter;
        if (options.ttl) |ttl| working[ip_offset + 7] = ttl;
        if (options.tcp_window) |window| {
            const scan = ipv6.scanExtensions(
                decoded.packet.next_header,
                decoded.packet.payload,
            ) catch return err.Error.InvalidParameter;
            if (scan.has_fragment_header or scan.next_protocol != 6) {
                return err.Error.InvalidParameter;
            }
            const segment = working[ip_offset + ipv6.wire_len + scan.payload_offset .. ip_offset + ipv6.wire_len + decoded.packet.payload.len];
            if (segment.len < 20) return err.Error.InvalidParameter;
            const tcp_header = tcp.TcpHeader.decode(segment) catch
                return err.Error.InvalidParameter;
            const tcp_header_len = @as(usize, tcp_header.data_offset orelse 5) * 4;
            if (tcp_header_len < 20 or tcp_header_len > segment.len) {
                return err.Error.InvalidParameter;
            }
            std.mem.writeInt(u16, segment[14..16], window, .big);
            const tcp_checksum = try checksum.pseudoHeaderChecksumIpv6(
                allocator,
                decoded.packet.source,
                decoded.packet.destination,
                6,
                segment,
                16,
            );
            std.mem.writeInt(u16, segment[16..18], tcp_checksum, .big);
        }
        return working;
    }
    return err.Error.InvalidParameter;
}

/// 按时间戳稳定排序生成回放摘要；同一时间戳按原始索引排序。
pub fn timeline(
    allocator: std.mem.Allocator,
    capture: *const pcapng.Capture,
    limits: Limits,
) err.Error![]FrameSummary {
    if (capture.packets.len > limits.max_frames) return err.Error.InvalidParameter;
    const summaries = allocator.alloc(FrameSummary, capture.packets.len) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(summaries);
    for (capture.packets, 0..) |packet, index| {
        const interface = capture.interfaceForPacket(packet);
        if (packet.data.len > limits.max_frame_bytes) return err.Error.InvalidParameter;
        var summary = FrameSummary{
            .index = index,
            .timestamp_ns = capture.timestampNanoseconds(packet) orelse
                std.math.maxInt(u64),
            .captured_length = @intCast(packet.data.len),
            .original_length = packet.original_length,
            .truncated = packet.original_length > packet.data.len,
            .interface_id = interface.local_id,
            .link_type = interface.link_type,
        };
        try fillFrameSummary(allocator, &summary, interface.link_type, packet.data);
        summaries[index] = summary;
    }
    std.mem.sort(FrameSummary, summaries, {}, timelineLessThan);
    return summaries;
}

fn timelineLessThan(_: void, left: FrameSummary, right: FrameSummary) bool {
    if (left.timestamp_ns != right.timestamp_ns) {
        return left.timestamp_ns < right.timestamp_ns;
    }
    return left.index < right.index;
}

fn fillFrameSummary(
    allocator: std.mem.Allocator,
    summary: *FrameSummary,
    link_type: pcapng.LinkType,
    frame: []const u8,
) err.Error!void {
    const dlt = mapLinkType(link_type) orelse return;
    const ip_bytes = extractIpBytes(dlt, frame) orelse return;
    if (ip_bytes.len == 0) return;
    const version = ip_bytes[0] >> 4;
    summary.ip_version = version;
    if (version == 4) {
        const decoded = ipv4.Ipv4Packet.decode(ip_bytes) catch return;
        summary.source_ip = .{ .v4 = decoded.packet.source };
        summary.destination_ip = .{ .v4 = decoded.packet.destination };
        const protocol = decoded.packet.resolvedProtocol().asU8();
        summary.protocol = protocol;
        summary.payload_length = decoded.payload.len;
        if (protocol == 6 and decoded.payload.len >= 20) {
            fillTcpSummary(summary, decoded.payload);
        } else if (protocol == 2) {
            try fillIgmpFrameSummary(allocator, summary, decoded.payload);
        } else if (protocol == 17) {
            try fillUdpSummary(allocator, summary, decoded.payload, false);
        }
    } else if (version == 6) {
        const decoded = ipv6.Ipv6Packet.decode(ip_bytes) catch return;
        summary.source_ip = .{ .v6 = decoded.packet.source };
        summary.destination_ip = .{ .v6 = decoded.packet.destination };
        const scan = ipv6.scanExtensions(
            decoded.packet.next_header,
            decoded.packet.payload,
        ) catch {
            summary.protocol = decoded.packet.next_header;
            return;
        };
        summary.protocol = scan.next_protocol;
        if (scan.has_fragment_header) return;
        const upper = decoded.packet.payload[scan.payload_offset..];
        summary.payload_length = upper.len;
        if (scan.next_protocol == 6 and upper.len >= 20) {
            fillTcpSummary(summary, upper);
        } else if (scan.next_protocol == 58 and
            upper.len > 0 and isMldMessageType(upper[0]))
        {
            try fillMldFrameSummary(
                allocator,
                summary,
                upper,
                decoded.packet.source,
                decoded.packet.destination,
            );
        } else if (scan.next_protocol == 17) {
            try fillUdpSummary(allocator, summary, upper, true);
        }
    }
}

fn isMldMessageType(message_type: u8) bool {
    return switch (message_type) {
        130, 131, 132, 143 => true,
        else => false,
    };
}

fn fillIgmpFrameSummary(
    allocator: std.mem.Allocator,
    summary: *FrameSummary,
    payload: []const u8,
) err.Error!void {
    if (payload.len == 0) return;
    var packet = igmp.decode(allocator, payload, .{}) catch {
        summary.multicast = .{
            .protocol = .igmp,
            .message_type = payload[0],
            .version = null,
            .type_name = "invalid",
            .query = false,
            .legacy = false,
            .checksum_valid = false,
            .group = null,
            .record_count = 0,
            .source_count = 0,
        };
        return;
    };
    defer packet.deinit(allocator);

    const checksum_valid = igmp.checksumValid(payload);
    const version = packet.version();
    const legacy = version != null and version.? < 3;
    var query = false;
    var specific = false;
    var group: ?ip.IpAddress = null;
    var record_count: u16 = 0;
    var source_count: u32 = 0;
    var max_response_delay_ms: ?u64 = null;
    var suppress_router_processing = false;
    switch (packet) {
        .query_v1 => |value| {
            query = true;
            specific = !value.group_address.eql(ip.Ipv4Address.unspecified());
            max_response_delay_ms = 10_000;
            group = .{ .v4 = value.group_address };
        },
        .query_v2 => |value| {
            query = true;
            specific = !value.group_address.eql(ip.Ipv4Address.unspecified());
            max_response_delay_ms = @as(u64, value.code) * 100;
            group = .{ .v4 = value.group_address };
        },
        .query_v3 => |value| {
            query = true;
            specific = !value.group_address.eql(ip.Ipv4Address.unspecified());
            max_response_delay_ms = @as(
                u64,
                membership_pkt.decodeCode8(@intCast(value.max_response_code)),
            ) * 100;
            suppress_router_processing = value.control.suppress_router_processing;
            group = .{ .v4 = value.group_address };
        },
        .report_v1, .report_v2, .leave_v2 => |value| {
            group = .{ .v4 = value.group_address };
            record_count = 1;
        },
        .report_v3 => |report| {
            record_count = @intCast(report.records.len);
            if (report.records.len == 1) {
                group = .{ .v4 = report.records[0].multicast_address };
            }
            for (report.records) |record| {
                source_count +|= @intCast(record.sources.len);
            }
        },
        .other => {},
    }
    summary.multicast = .{
        .protocol = .igmp,
        .message_type = packet.wireType(),
        .version = version,
        .type_name = packet.typeName(),
        .query = query,
        .specific = specific,
        .legacy = legacy,
        .checksum_valid = checksum_valid,
        .group = group,
        .record_count = record_count,
        .source_count = source_count,
        .max_response_delay_ms = max_response_delay_ms,
        .suppress_router_processing = suppress_router_processing,
    };
}

fn fillMldFrameSummary(
    allocator: std.mem.Allocator,
    summary: *FrameSummary,
    payload: []const u8,
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
) err.Error!void {
    if (payload.len == 0) return;
    var packet = mld.decode(allocator, payload, .{}) catch {
        summary.multicast = .{
            .protocol = .mld,
            .message_type = payload[0],
            .version = null,
            .type_name = "invalid",
            .query = false,
            .legacy = false,
            .checksum_valid = false,
            .group = null,
            .record_count = 0,
            .source_count = 0,
        };
        return;
    };
    defer packet.deinit(allocator);

    const checksum_valid = try mld.checksumValid(
        allocator,
        payload,
        .{ .source = source, .destination = destination },
    );
    const version = packet.version();
    const legacy = version != null and version.? < 2;
    var query = false;
    var specific = false;
    var group: ?ip.IpAddress = null;
    var record_count: u16 = 0;
    var source_count: u32 = 0;
    var max_response_delay_ms: ?u64 = null;
    var suppress_router_processing = false;
    switch (packet) {
        .query_v1 => |value| {
            query = true;
            specific = !value.multicast_address.eql(ip.Ipv6Address.zero());
            max_response_delay_ms = @as(u64, value.maximum_response_delay);
            group = .{ .v6 = value.multicast_address };
        },
        .query_v2 => |value| {
            query = true;
            specific = !value.multicast_address.eql(ip.Ipv6Address.zero());
            max_response_delay_ms = @as(
                u64,
                membership_pkt.decodeCode16(value.maximum_response_code),
            );
            suppress_router_processing = value.control.suppress_router_processing;
            group = .{ .v6 = value.multicast_address };
        },
        .report_v1, .done_v1 => |value| {
            group = .{ .v6 = value.multicast_address };
            record_count = 1;
        },
        .report_v2 => |report| {
            record_count = @intCast(report.records.len);
            if (report.records.len == 1) {
                group = .{ .v6 = report.records[0].multicast_address };
            }
            for (report.records) |record| {
                source_count +|= @intCast(record.sources.len);
            }
        },
        .other => {},
    }
    summary.multicast = .{
        .protocol = .mld,
        .message_type = packet.wireType(),
        .version = version,
        .type_name = packet.typeName(),
        .query = query,
        .specific = specific,
        .legacy = legacy,
        .checksum_valid = checksum_valid,
        .group = group,
        .record_count = record_count,
        .source_count = source_count,
        .max_response_delay_ms = max_response_delay_ms,
        .suppress_router_processing = suppress_router_processing,
    };
}

fn fillTcpSummary(summary: *FrameSummary, tcp_bytes: []const u8) void {
    const header = tcp.TcpHeader.decode(tcp_bytes) catch return;
    const header_len = @as(usize, header.data_offset orelse 5) * 4;
    if (header_len < 20 or header_len > tcp_bytes.len) return;
    summary.source_port = header.source_port;
    summary.destination_port = header.destination_port;
    summary.tcp_sequence = header.sequence_number;
    summary.tcp_acknowledgement = header.acknowledgement_number;
    summary.tcp_flags = tcpFlagsByte(header);
    summary.payload_length = tcp_bytes.len - header_len;
}

fn fillUdpSummary(
    allocator: std.mem.Allocator,
    summary: *FrameSummary,
    udp_bytes: []const u8,
    allow_dhcp6: bool,
) err.Error!void {
    const udp = parseUdpView(udp_bytes) orelse return;
    summary.source_port = udp.source_port;
    summary.destination_port = udp.destination_port;
    summary.payload_length = udp.payload.len;
    if (!allow_dhcp6 or !dhcp6PortPair(udp)) return;

    var packet = dhcp6.decode(allocator, udp.payload, .{}) catch {
        summary.dhcp6 = .{
            .message_type = if (udp.payload.len > 0) udp.payload[0] else 0,
            .transaction_id = if (udp.payload.len >= 4)
                (@as(u32, udp.payload[1]) << 16) |
                    (@as(u32, udp.payload[2]) << 8) |
                    @as(u32, udp.payload[3])
            else
                null,
            .valid = false,
            .error_count = 1,
            .warning_count = 0,
        };
        return;
    };
    defer packet.deinit();

    const direction = dhcp6Direction(packet.message_type.asU8());
    if (direction == .unknown) {
        summary.dhcp6 = .{
            .message_type = packet.message_type.asU8(),
            .transaction_id = if (packet.kind == .relay)
                null
            else
                packet.transaction_id,
            .valid = false,
            .error_count = 1,
            .warning_count = 0,
        };
        return;
    }
    const role: dhcp6_validation.Role = switch (direction) {
        .client_request => .server,
        .server_response => .client,
        .relay => .relay,
        .unknown => return,
    };
    var result = try dhcp6_validation.validate(
        allocator,
        &packet,
        role,
        .{},
    );
    defer result.deinit();
    summary.dhcp6 = .{
        .message_type = packet.message_type.asU8(),
        .transaction_id = if (packet.kind == .relay)
            null
        else
            packet.transaction_id,
        .valid = result.valid(),
        .error_count = @intCast(result.error_count),
        .warning_count = @intCast(result.warning_count),
    };
}

const ClassicPcapMagic = struct {
    byte_order: std.builtin.Endian,
    nanosecond: bool,
};

fn classicPcapMagic(bytes: []const u8) ?ClassicPcapMagic {
    if (bytes.len < 4) return null;
    const number = std.mem.readInt(u32, bytes[0..4], .big);
    return switch (number) {
        0xA1B2C3D4 => .{ .byte_order = .big, .nanosecond = false },
        0xD4C3B2A1 => .{ .byte_order = .little, .nanosecond = false },
        0xA1B2CD34 => .{ .byte_order = .big, .nanosecond = true },
        0x34CDB2A1 => .{ .byte_order = .little, .nanosecond = true },
        else => null,
    };
}

fn isClassicPcap(bytes: []const u8) bool {
    return classicPcapMagic(bytes) != null;
}

fn pcapToPcapng(
    allocator: std.mem.Allocator,
    input: []const u8,
    limits: Limits,
) err.Error![]u8 {
    if (input.len > limits.max_total_bytes) return err.Error.InvalidParameter;
    const magic = classicPcapMagic(input) orelse return err.Error.InvalidParameter;
    if (input.len < 24) return err.Error.InvalidParameter;
    const order = magic.byte_order;
    const version_major = std.mem.readInt(u16, input[4..6], order);
    if (version_major != 2) return err.Error.InvalidParameter;
    const snap_length = std.mem.readInt(u32, input[16..20], order);
    const network = std.mem.readInt(u32, input[20..24], order);
    if (network > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const resolution: pcapng.TimestampResolution = if (magic.nanosecond)
        .nanoseconds()
    else
        .microseconds();
    const units_per_second: u64 = if (magic.nanosecond) 1_000_000_000 else 1_000_000;

    var builder = pcapng.Builder.init(allocator, limits.pcapngLimits());
    defer builder.deinit();
    _ = try builder.writeSection(.{
        .comment = "converted from classic pcap",
        .user_application = "nz lab pcap import",
    });
    _ = try builder.writeInterface(.{
        .link_type = pcapng.LinkType.fromCode(@intCast(network)),
        .snap_length = snap_length,
        .name = "pcap0",
        .description = "classic pcap import",
        .timestamp_resolution = resolution,
    });

    var offset: usize = 24;
    while (offset < input.len) {
        if (input.len - offset < 16) return err.Error.InvalidParameter;
        const header = input[offset..][0..16];
        const seconds = std.mem.readInt(u32, header[0..4], order);
        const fraction = std.mem.readInt(u32, header[4..8], order);
        const captured_length = std.mem.readInt(u32, header[8..12], order);
        const original_length = std.mem.readInt(u32, header[12..16], order);
        if (@as(u64, fraction) >= units_per_second) return err.Error.InvalidParameter;
        if (captured_length > original_length) return err.Error.InvalidParameter;
        const captured: usize = std.math.cast(usize, captured_length) orelse
            return err.Error.InvalidParameter;
        if (captured > limits.max_frame_bytes) return err.Error.InvalidParameter;
        if (captured > input.len - offset - 16) return err.Error.InvalidParameter;
        const seconds_units = std.math.mul(
            u64,
            @as(u64, seconds),
            units_per_second,
        ) catch return err.Error.InvalidParameter;
        const timestamp = std.math.add(
            u64,
            seconds_units,
            @as(u64, fraction),
        ) catch return err.Error.InvalidParameter;
        try builder.writePacket(.{
            .interface_id = 0,
            .timestamp = timestamp,
            .data = input[offset + 16 ..][0..captured],
            .original_length = original_length,
        });
        offset += 16 + captured;
    }
    return builder.finish();
}

test "m4_scenario_deterministic_and_bidirectional_analysis" {
    const allocator = std.testing.allocator;
    var first = try generateScenario(allocator, .{ .seed = 42 });
    defer first.deinit(allocator);
    var second = try generateScenario(allocator, .{ .seed = 42 });
    defer second.deinit(allocator);
    try std.testing.expectEqualSlices(u8, first.bytes, second.bytes);
    try std.testing.expectEqualSlices(u8, &first.sha256, &second.sha256);
    const golden_hex = std.fmt.bytesToHex(first.sha256, .lower);
    try std.testing.expectEqualStrings(
        "1654d4ae06cc39543e3d9550d2ed01466cfd808616a2bd47ac5a5c8546a8c9ca",
        &golden_hex,
    );

    var other = try generateScenario(allocator, .{ .seed = 43 });
    defer other.deinit(allocator);
    try std.testing.expect(!std.mem.eql(u8, first.bytes, other.bytes));

    try std.testing.expectEqual(@as(u32, 1), first.faults.dropped);
    try std.testing.expectEqual(@as(u32, 1), first.faults.delayed);
    try std.testing.expectEqual(@as(u32, 1), first.faults.duplicated);
    try std.testing.expectEqual(@as(u32, 1), first.faults.reordered);
    try std.testing.expectEqual(@as(u32, 1), first.faults.truncated);
    try std.testing.expectEqual(@as(u32, 1), first.faults.retransmitted);

    var analysis = try analyze(allocator, first.bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(u64, first.frames), analysis.metrics.total_frames);
    try std.testing.expect(analysis.metrics.truncated_frames >= 1);
    try std.testing.expect(analysis.metrics.ip_fragments >= 4);
    try std.testing.expect(analysis.metrics.reassembled_ip_packets >= 2);
    try std.testing.expect(analysis.metrics.timeline_disorder >= 1);
    try std.testing.expectEqual(@as(usize, 1), analysis.flows.len);

    const flow = analysis.flows[0];
    try std.testing.expect(flow.handshake_complete);
    try std.testing.expect(flow.bidirectional);
    try std.testing.expectEqual(@as(u64, 0), flow.missing_bytes);
    try std.testing.expect(flow.retransmissions >= 1);
    try std.testing.expect(flow.out_of_order_segments >= 1);
    try std.testing.expectEqual(first.client_port, flow.client_port);
    try std.testing.expectEqual(@as(u16, 8080), flow.server_port);

    const http = flow.http orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("GET", http.method);
    try std.testing.expectEqualStrings("/lab/items/42?view=full", http.path);
    try std.testing.expectEqualStrings("HTTP/1.1", http.version);
    try std.testing.expectEqualStrings("HTTP/1.1", http.response_version);
    try std.testing.expectEqual(@as(u16, 200), http.status_code);
    try std.testing.expectEqualStrings("OK", http.reason);
    try std.testing.expectEqualStrings("application/json", http.content_type.?);
    try std.testing.expect(http.request_complete);
    try std.testing.expect(http.response_complete);
    try std.testing.expect(http.response_body_bytes > 0);
    try std.testing.expectEqual(@as(u64, 0), http.request_body_bytes);
}

test "m5_multicast_scenario_deterministic_faults_and_analysis" {
    const allocator = std.testing.allocator;
    const baseline_options: ScenarioOptions = .{
        .seed = 42,
        .profile = .multicast,
        .drop = 0,
        .delay_ms = 0,
        .duplicate = 0,
        .reorder = 0,
        .truncate = 0,
    };
    var baseline = try generateScenario(allocator, baseline_options);
    defer baseline.deinit(allocator);
    try std.testing.expectEqual(ScenarioProfile.multicast, baseline.profile);
    try std.testing.expectEqual(@as(u32, 8), baseline.frames);
    try std.testing.expectEqual(@as(u32, 0), baseline.faults.dropped);
    try std.testing.expectEqual(@as(u32, 0), baseline.faults.delayed);
    try std.testing.expectEqual(@as(u32, 0), baseline.faults.duplicated);
    try std.testing.expectEqual(@as(u32, 0), baseline.faults.reordered);
    try std.testing.expectEqual(@as(u32, 0), baseline.faults.truncated);
    try std.testing.expectEqual(@as(u32, 2), baseline.faults.retransmitted);
    const summary = baseline.multicast.?;
    try std.testing.expectEqual(@as(u32, 3), summary.igmp_groups);
    try std.testing.expectEqual(@as(u32, 2), summary.mld_groups);

    var baseline_analysis = try analyze(allocator, baseline.bytes, .{});
    defer baseline_analysis.deinit();
    try std.testing.expectEqual(@as(u64, 8), baseline_analysis.metrics.total_frames);
    try std.testing.expectEqual(@as(usize, 0), baseline_analysis.flows.len);
    try std.testing.expectEqual(@as(usize, 7), baseline_analysis.multicast_groups.len);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.igmp_messages);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.igmp_queries);
    try std.testing.expectEqual(@as(u64, 3), baseline_analysis.metrics.igmp_reports);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.igmp_legacy_messages);
    try std.testing.expectEqual(@as(u64, 0), baseline_analysis.metrics.igmp_invalid_messages);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.igmp_retransmissions);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.mld_messages);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.mld_queries);
    try std.testing.expectEqual(@as(u64, 3), baseline_analysis.metrics.mld_reports);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.mld_legacy_messages);
    try std.testing.expectEqual(@as(u64, 0), baseline_analysis.metrics.mld_invalid_messages);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.mld_retransmissions);

    var first = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast,
    });
    defer first.deinit(allocator);
    var second = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast,
    });
    defer second.deinit(allocator);
    var other = try generateScenario(allocator, .{
        .seed = 43,
        .profile = .multicast,
    });
    defer other.deinit(allocator);
    try std.testing.expectEqualSlices(u8, first.bytes, second.bytes);
    try std.testing.expect(!std.mem.eql(u8, first.bytes, other.bytes));
    const golden_hex = std.fmt.bytesToHex(first.sha256, .lower);
    try std.testing.expectEqualStrings(
        "90bc1c92cb16211c9aea87a8d59b41b37d012875d1fb179a68a0573e7a704b58",
        &golden_hex,
    );
    try std.testing.expectEqual(@as(usize, 1460), first.bytes.len);
    try std.testing.expectEqual(@as(u32, 9), first.frames);
    try std.testing.expectEqual(@as(u32, 1), first.faults.dropped);
    try std.testing.expectEqual(@as(u32, 1), first.faults.delayed);
    try std.testing.expectEqual(@as(u32, 1), first.faults.duplicated);
    try std.testing.expectEqual(@as(u32, 1), first.faults.reordered);
    try std.testing.expectEqual(@as(u32, 1), first.faults.truncated);
    try std.testing.expectEqual(@as(u32, 1), first.faults.retransmitted);

    var fault_analysis = try analyze(allocator, first.bytes, .{});
    defer fault_analysis.deinit();
    try std.testing.expectEqual(@as(u64, 9), fault_analysis.metrics.total_frames);
    try std.testing.expect(fault_analysis.metrics.truncated_frames >= 1);
    try std.testing.expectEqual(@as(usize, 7), fault_analysis.multicast_groups.len);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        generateScenario(allocator, .{
            .profile = .multicast,
            .drop = 3,
            .delay_ms = 0,
            .duplicate = 0,
            .reorder = 0,
            .truncate = 0,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        generateScenario(allocator, .{
            .profile = .multicast,
            .drop = 0,
            .delay_ms = 0,
            .duplicate = 0,
            .reorder = 0,
            .truncate = 0,
            .limits = .{ .max_frames = 7 },
        }),
    );
}

test "m5_multicast_boundary_paths_and_scenario" {
    const allocator = std.testing.allocator;
    const baseline_options: ScenarioOptions = .{
        .seed = 42,
        .profile = .multicast_boundary,
        .drop = 0,
        .delay_ms = 0,
        .duplicate = 0,
        .reorder = 0,
        .truncate = 0,
    };
    var baseline = try generateScenario(allocator, baseline_options);
    defer baseline.deinit(allocator);
    try std.testing.expectEqual(
        ScenarioProfile.multicast_boundary,
        baseline.profile,
    );
    try std.testing.expectEqual(@as(u32, 13), baseline.frames);
    try std.testing.expectEqual(@as(u32, 4), baseline.multicast.?.boundary_paths);

    var baseline_analysis = try analyze(allocator, baseline.bytes, .{});
    defer baseline_analysis.deinit();
    try std.testing.expectEqual(@as(usize, 4), baseline_analysis.multicast_paths.len);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.multicast_path_count);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.multicast_boundary_count);
    try std.testing.expectEqual(@as(u64, 2), baseline_analysis.metrics.multicast_routed_boundaries);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.multicast_bridged_boundaries);
    try std.testing.expectEqual(@as(u64, 1), baseline_analysis.metrics.multicast_inconsistent_boundaries);
    try std.testing.expectEqual(@as(u64, 5), baseline_analysis.metrics.multicast_missing_membership_hops);

    var routed_v4_found = false;
    var routed_v6_found = false;
    var bridged_found = false;
    var inconsistent_found = false;
    for (baseline_analysis.multicast_paths) |path| {
        try std.testing.expectEqual(@as(usize, 2), path.hops.len);
        try std.testing.expectEqual(@as(usize, 1), path.transitions.len);
        try std.testing.expectEqual(@as(usize, 0), path.hops[0].interface_index);
        try std.testing.expectEqual(@as(usize, 1), path.hops[1].interface_index);
        try std.testing.expectEqualStrings("lan0", path.hops[0].interface_name.?);
        try std.testing.expectEqualStrings("wan0", path.hops[1].interface_name.?);
        const transition = path.transitions[0];
        if (path.group.eql(.{
            .v4 = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        })) {
            routed_v4_found = true;
            try std.testing.expectEqual(
                MulticastPathTransitionKind.routed,
                transition.kind,
            );
            try std.testing.expectEqual(@as(u8, 16), transition.ttl_before);
            try std.testing.expectEqual(@as(u8, 15), transition.ttl_after);
            try std.testing.expectEqual(@as(?bool, true), transition.source_mac_changed);
            try std.testing.expect(path.hops[0].membership_observed);
            try std.testing.expect(path.hops[1].membership_observed);
            try std.testing.expectEqual(@as(u32, 0), path.missing_membership_hops);
        } else if (path.group.eql(.{
            .v6 = ip.Ipv6Address.fromGroups(
                .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
            ),
        })) {
            routed_v6_found = true;
            try std.testing.expectEqual(
                MulticastPathTransitionKind.routed,
                transition.kind,
            );
            try std.testing.expect(path.hops[0].membership_observed);
            try std.testing.expect(!path.hops[1].membership_observed);
            try std.testing.expectEqual(@as(u32, 1), path.missing_membership_hops);
        } else if (path.group.eql(.{
            .v4 = ip.Ipv4Address.fromBytes(.{ 239, 2, 2, 2 }),
        })) {
            bridged_found = true;
            try std.testing.expectEqual(
                MulticastPathTransitionKind.bridged,
                transition.kind,
            );
            try std.testing.expectEqual(@as(?bool, false), transition.source_mac_changed);
            try std.testing.expectEqual(@as(u8, 8), transition.ttl_before);
            try std.testing.expectEqual(@as(u8, 8), transition.ttl_after);
        } else if (path.group.eql(.{
            .v4 = ip.Ipv4Address.fromBytes(.{ 239, 3, 3, 3 }),
        })) {
            inconsistent_found = true;
            try std.testing.expectEqual(
                MulticastPathTransitionKind.inconsistent,
                transition.kind,
            );
            try std.testing.expectEqual(@as(?bool, true), transition.source_mac_changed);
            try std.testing.expectEqual(@as(u8, 4), transition.ttl_before);
            try std.testing.expectEqual(@as(u8, 4), transition.ttl_after);
        }
    }
    try std.testing.expect(routed_v4_found);
    try std.testing.expect(routed_v6_found);
    try std.testing.expect(bridged_found);
    try std.testing.expect(inconsistent_found);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, baseline.bytes, .{ .max_multicast_paths = 1 }),
    );

    var first = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast_boundary,
    });
    defer first.deinit(allocator);
    var second = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast_boundary,
    });
    defer second.deinit(allocator);
    var other = try generateScenario(allocator, .{
        .seed = 43,
        .profile = .multicast_boundary,
    });
    defer other.deinit(allocator);
    try std.testing.expectEqualSlices(u8, first.bytes, second.bytes);
    try std.testing.expect(!std.mem.eql(u8, first.bytes, other.bytes));
    const golden_hex = std.fmt.bytesToHex(first.sha256, .lower);
    try std.testing.expectEqualStrings(
        "5942835545bdbb10d34b2f00814615b5dbf380b6fd943653bef95a886c055a9e",
        &golden_hex,
    );
    try std.testing.expectEqual(@as(usize, 2420), first.bytes.len);
    try std.testing.expectEqual(@as(u32, 14), first.frames);
    try std.testing.expectEqual(@as(u32, 1), first.faults.retransmitted);

    var fault_analysis = try analyze(allocator, first.bytes, .{});
    defer fault_analysis.deinit();
    try std.testing.expect(fault_analysis.metrics.truncated_frames >= 1);
    try std.testing.expectEqual(@as(usize, 4), fault_analysis.multicast_paths.len);
    try std.testing.expectEqual(@as(u64, 2), fault_analysis.metrics.multicast_routed_boundaries);
    try std.testing.expectEqual(@as(u64, 1), fault_analysis.metrics.multicast_bridged_boundaries);
    try std.testing.expectEqual(@as(u64, 1), fault_analysis.metrics.multicast_inconsistent_boundaries);
}

test "m5_multicast_lmq_scenario_deterministic_and_replay" {
    const allocator = std.testing.allocator;
    const baseline_options: ScenarioOptions = .{
        .seed = 42,
        .profile = .multicast_lmq,
        .drop = 0,
        .delay_ms = 0,
        .duplicate = 0,
        .reorder = 0,
        .truncate = 0,
    };
    var baseline = try generateScenario(allocator, baseline_options);
    defer baseline.deinit(allocator);
    try std.testing.expectEqual(ScenarioProfile.multicast_lmq, baseline.profile);
    try std.testing.expectEqual(@as(u32, 18), baseline.frames);
    try std.testing.expectEqual(@as(u32, 4), baseline.faults.retransmitted);
    const summary = baseline.multicast.?;
    try std.testing.expectEqual(@as(u32, 8), summary.specific_queries);
    try std.testing.expectEqual(@as(u32, 2), summary.igmp_groups);
    try std.testing.expectEqual(@as(u32, 2), summary.mld_groups);

    var baseline_analysis = try analyze(allocator, baseline.bytes, .{});
    defer baseline_analysis.deinit();
    try std.testing.expectEqual(@as(u64, 18), baseline_analysis.metrics.total_frames);
    try std.testing.expectEqual(@as(usize, 6), baseline_analysis.multicast_groups.len);
    try std.testing.expectEqual(@as(usize, 0), baseline_analysis.flows.len);
    try std.testing.expectEqual(@as(usize, 0), baseline_analysis.multicast_paths.len);
    try std.testing.expectEqual(@as(u64, 9), baseline_analysis.metrics.igmp_messages);
    try std.testing.expectEqual(@as(u64, 5), baseline_analysis.metrics.igmp_queries);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.igmp_reports);
    try std.testing.expectEqual(@as(u64, 2), baseline_analysis.metrics.igmp_retransmissions);
    try std.testing.expectEqual(@as(u64, 0), baseline_analysis.metrics.igmp_invalid_messages);
    try std.testing.expectEqual(@as(u64, 9), baseline_analysis.metrics.mld_messages);
    try std.testing.expectEqual(@as(u64, 5), baseline_analysis.metrics.mld_queries);
    try std.testing.expectEqual(@as(u64, 4), baseline_analysis.metrics.mld_reports);
    try std.testing.expectEqual(@as(u64, 2), baseline_analysis.metrics.mld_retransmissions);
    try std.testing.expectEqual(@as(u64, 0), baseline_analysis.metrics.mld_invalid_messages);

    const frames = try timeline(allocator, &baseline_analysis.capture, .{});
    defer allocator.free(frames);
    var query_count: usize = 0;
    var specific_count: usize = 0;
    for (frames) |frame| {
        const multicast = frame.multicast orelse continue;
        if (!multicast.query) continue;
        query_count += 1;
        if (multicast.specific) specific_count += 1;
        try std.testing.expectEqual(@as(?u64, 1_000), multicast.max_response_delay_ms);
        try std.testing.expect(!multicast.suppress_router_processing);
    }
    try std.testing.expectEqual(@as(usize, 10), query_count);
    try std.testing.expectEqual(@as(usize, 8), specific_count);

    var first = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast_lmq,
    });
    defer first.deinit(allocator);
    var second = try generateScenario(allocator, .{
        .seed = 42,
        .profile = .multicast_lmq,
    });
    defer second.deinit(allocator);
    var other = try generateScenario(allocator, .{
        .seed = 43,
        .profile = .multicast_lmq,
    });
    defer other.deinit(allocator);
    try std.testing.expectEqualSlices(u8, first.bytes, second.bytes);
    try std.testing.expect(!std.mem.eql(u8, first.bytes, other.bytes));
    const golden_hex = std.fmt.bytesToHex(first.sha256, .lower);
    try std.testing.expectEqualStrings(
        "b1cdd722de41bb31930b53603a112f09b36e551c1bbd1b478ec007bcc0b3aa9e",
        &golden_hex,
    );
    try std.testing.expectEqual(@as(usize, 2_964), first.bytes.len);
    try std.testing.expectEqual(@as(u32, 19), first.frames);
    try std.testing.expectEqual(@as(u32, 1), first.faults.dropped);
    try std.testing.expectEqual(@as(u32, 1), first.faults.truncated);
    try std.testing.expectEqual(@as(u32, 3), first.faults.retransmitted);

    var fault_analysis = try analyze(allocator, first.bytes, .{});
    defer fault_analysis.deinit();
    try std.testing.expectEqual(@as(u64, 19), fault_analysis.metrics.total_frames);
    try std.testing.expect(fault_analysis.metrics.truncated_frames >= 1);
    try std.testing.expectEqual(@as(usize, 6), fault_analysis.multicast_groups.len);
    try std.testing.expectEqual(@as(u64, 9), fault_analysis.metrics.igmp_messages);
    try std.testing.expectEqual(@as(u64, 9), fault_analysis.metrics.mld_messages);
    try std.testing.expectEqual(@as(u64, 2), fault_analysis.metrics.igmp_retransmissions);
    try std.testing.expectEqual(@as(u64, 2), fault_analysis.metrics.mld_retransmissions);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        generateScenario(allocator, .{
            .profile = .multicast_lmq,
            .drop = 5,
            .delay_ms = 0,
            .duplicate = 0,
            .reorder = 0,
            .truncate = 0,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        generateScenario(allocator, .{
            .profile = .multicast_lmq,
            .drop = 0,
            .delay_ms = 0,
            .duplicate = 0,
            .reorder = 0,
            .truncate = 0,
            .limits = .{ .max_frames = 17 },
        }),
    );
}

test "m4_filter_export_rewrite_and_resource_limits" {
    const allocator = std.testing.allocator;
    var scenario = try generateScenario(allocator, .{ .seed = 7 });
    defer scenario.deinit(allocator);

    var filtered = try filter(allocator, scenario.bytes, .{
        .host = "10.10.0.2",
        .port = 8080,
        .method = "GET",
        .status = 200,
    });
    defer filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), filtered.matched_flows);
    try std.testing.expectEqual(scenario.frames, filtered.written_frames);
    try std.testing.expectEqualSlices(u8, scenario.bytes, filtered.bytes);

    var none = try filter(allocator, scenario.bytes, .{ .status = 404 });
    defer none.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), none.matched_flows);
    try std.testing.expectEqual(@as(usize, 0), none.written_frames);
    var empty_capture = try pcapng.decode(allocator, none.bytes, .{});
    defer empty_capture.deinit();
    try std.testing.expectEqual(@as(usize, 1), empty_capture.sections.len);
    try std.testing.expectEqual(@as(usize, 1), empty_capture.interfaces.len);
    try std.testing.expectEqual(@as(usize, 0), empty_capture.packets.len);

    var ttl_filtered = try filter(allocator, scenario.bytes, .{
        .rewrite = .{ .ttl = 17 },
    });
    defer ttl_filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), ttl_filtered.matched_flows);
    var ttl_capture = try pcapng.decode(allocator, ttl_filtered.bytes, .{});
    defer ttl_capture.deinit();
    try std.testing.expect(ttl_capture.packets.len > 0);
    for (ttl_capture.packets) |packet| {
        const ethernet_decoded = try ethernet_pkt.EthernetFrame.decode(packet.data);
        try std.testing.expect(ethernet_decoded.frame.resolvedEtherType().eql(.ipv4));
        const decoded = try ipv4.Ipv4Packet.decode(ethernet_decoded.payload);
        try std.testing.expectEqual(@as(u8, 17), decoded.packet.time_to_live);
        const header_len =
            @as(usize, decoded.packet.internet_header_length orelse 5) * 4;
        try std.testing.expectEqual(
            @as(u16, 0),
            dat.checksumBytes(ethernet_decoded.payload[0..header_len]),
        );
    }

    try std.testing.expectError(
        err.Error.InvalidParameter,
        filter(allocator, scenario.bytes, .{ .rewrite = .{ .tcp_window = 4096 } }),
    );

    const simple_frame = try testTcpFrame(allocator, 64, 64_240);
    defer allocator.free(simple_frame);
    const simple_capture = try testSingleFrameCapture(allocator, simple_frame);
    defer allocator.free(simple_capture);
    var rewritten_result = try filter(allocator, simple_capture, .{
        .rewrite = .{ .ttl = 33, .tcp_window = 4096 },
    });
    defer rewritten_result.deinit(allocator);
    var rewritten_capture = try pcapng.decode(allocator, rewritten_result.bytes, .{});
    defer rewritten_capture.deinit();
    try std.testing.expectEqual(@as(usize, 1), rewritten_capture.packets.len);
    const rewritten_ethernet = try ethernet_pkt.EthernetFrame.decode(
        rewritten_capture.packets[0].data,
    );
    const rewritten_ip = try ipv4.Ipv4Packet.decode(rewritten_ethernet.payload);
    try std.testing.expectEqual(@as(u8, 33), rewritten_ip.packet.time_to_live);
    const rewritten_tcp = try tcp.TcpHeader.decode(rewritten_ip.payload);
    try std.testing.expectEqual(@as(u16, 4096), rewritten_tcp.window);
    const tcp_header_len = @as(usize, rewritten_tcp.data_offset orelse 5) * 4;
    const stored_tcp_checksum = rewritten_tcp.checksum.?;
    const expected_tcp_checksum = try checksum.pseudoHeaderChecksumIpv4(
        allocator,
        rewritten_ip.packet.source,
        rewritten_ip.packet.destination,
        6,
        rewritten_ip.payload,
        16,
    );
    try std.testing.expectEqual(expected_tcp_checksum, stored_tcp_checksum);
    try std.testing.expect(tcp_header_len >= 20);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_frames = 1 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_total_bytes = scenario.bytes.len - 1 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_flows = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_stream_bytes = 32 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_ip_groups = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, scenario.bytes, .{ .max_ip_cache_bytes = 64 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        generateScenario(allocator, .{ .limits = .{ .max_frames = 10 } }),
    );
}

test "m4_multisection_filter_preserves_sections" {
    const allocator = std.testing.allocator;
    var first = try generateScenario(allocator, .{ .seed = 101 });
    defer first.deinit(allocator);
    var second = try generateScenario(allocator, .{ .seed = 202 });
    defer second.deinit(allocator);

    const combined = allocator.alloc(u8, first.bytes.len + second.bytes.len) catch
        return err.Error.OutOfMemory;
    defer allocator.free(combined);
    @memcpy(combined[0..first.bytes.len], first.bytes);
    @memcpy(combined[first.bytes.len..], second.bytes);

    var filtered = try filter(allocator, combined, .{});
    defer filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), filtered.matched_flows);
    try std.testing.expectEqual(first.frames + second.frames, filtered.written_frames);
    try std.testing.expectEqualSlices(u8, combined, filtered.bytes);

    var capture = try pcapng.decode(allocator, filtered.bytes, .{});
    defer capture.deinit();
    try std.testing.expectEqual(@as(usize, 2), capture.sections.len);
    try std.testing.expectEqual(@as(usize, 2), capture.interfaces.len);
}

test "m4_timeline_replay_monotonic_and_protocol_queries" {
    const allocator = std.testing.allocator;
    var scenario = try generateScenario(allocator, .{ .seed = 99 });
    defer scenario.deinit(allocator);
    var capture = try pcapng.decode(allocator, scenario.bytes, .{});
    defer capture.deinit();
    const frames = try timeline(allocator, &capture, .{});
    defer allocator.free(frames);
    try std.testing.expectEqual(capture.packets.len, frames.len);

    var saw_tcp = false;
    var saw_truncated = false;
    for (frames, 0..) |frame, index| {
        if (index > 0) {
            try std.testing.expect(frame.timestamp_ns >= frames[index - 1].timestamp_ns);
        }
        if (frame.source_port != null and frame.destination_port != null) saw_tcp = true;
        if (frame.truncated) saw_truncated = true;
        try std.testing.expectEqual(@as(?u8, 4), frame.ip_version);
        try std.testing.expect(frame.source_ip != null);
        try std.testing.expect(frame.destination_ip != null);
    }
    try std.testing.expect(saw_tcp);
    try std.testing.expect(saw_truncated);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        timeline(allocator, &capture, .{ .max_frames = 1 }),
    );
}

test "m4_ipv6_fragmented_tcp_stream_analysis" {
    const allocator = std.testing.allocator;
    const client_address = try ip.Ipv6Address.parse("2001:db8::2");
    const server_address = try ip.Ipv6Address.parse("2001:db8::1");
    const request = "GET /ipv6 HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var builder = pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{ .user_application = "nz test" });
    _ = try builder.writeInterface(.{
        .link_type = .ethernet,
        .timestamp_resolution = .nanoseconds(),
    });

    const syn = try buildIpv6TcpFrames(
        scratch,
        client_address,
        server_address,
        41_000,
        8080,
        1000,
        0,
        .{ .syn = true },
        &.{},
        0,
    );
    for (syn) |frame| try builder.writePacket(.{ .timestamp = 1, .data = frame });
    const syn_ack = try buildIpv6TcpFrames(
        scratch,
        server_address,
        client_address,
        8080,
        41_000,
        5000,
        1001,
        .{ .syn = true, .ack = true },
        &.{},
        0,
    );
    for (syn_ack) |frame| try builder.writePacket(.{ .timestamp = 2, .data = frame });
    const data = try buildIpv6TcpFrames(
        scratch,
        client_address,
        server_address,
        41_000,
        8080,
        1001,
        5001,
        .{ .ack = true, .psh = true },
        request,
        64,
    );
    try std.testing.expect(data.len >= 2);
    for (data, 0..) |frame, index| {
        try builder.writePacket(.{
            .timestamp = 10 + index,
            .data = frame,
        });
    }
    const capture_bytes = try builder.finish();
    defer allocator.free(capture_bytes);

    var analysis = try analyze(allocator, capture_bytes, .{});
    defer analysis.deinit();
    try std.testing.expect(analysis.metrics.ip_fragments >= 2);
    try std.testing.expect(analysis.metrics.reassembled_ip_packets >= 1);
    try std.testing.expectEqual(@as(usize, 1), analysis.flows.len);
    const flow = analysis.flows[0];
    try std.testing.expect(flow.client_ip.eql(.{ .v6 = client_address }));
    try std.testing.expect(flow.server_ip.eql(.{ .v6 = server_address }));
    try std.testing.expect(flow.handshake_complete);
    try std.testing.expect(!flow.bidirectional);
    try std.testing.expectEqual(@as(u64, 0), flow.missing_bytes);
    try std.testing.expectEqual(@as(u64, request.len), flow.request_bytes);
    try std.testing.expectEqualSlices(u8, &sha256(request), &flow.request_sha256);
}

test "m4_classic_pcap_input_analysis_filter_and_replay_reader" {
    const allocator = std.testing.allocator;
    const frame = try testTcpFrame(allocator, 64, 64_240);
    defer allocator.free(frame);

    const big_endian_micro = try testClassicPcap(
        allocator,
        frame,
        .big,
        false,
        1_700_000_000,
        123_456,
    );
    defer allocator.free(big_endian_micro);

    var analysis = try analyze(allocator, big_endian_micro, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(usize, 1), analysis.flows.len);
    try std.testing.expectEqual(@as(u64, 5), analysis.flows[0].request_bytes);
    try std.testing.expectEqual(@as(u8, 6), analysis.capture.interfaces[0].timestamp_resolution.code);
    const frames = try timeline(allocator, &analysis.capture, .{});
    defer allocator.free(frames);
    try std.testing.expectEqual(@as(usize, 1), frames.len);
    try std.testing.expectEqual(
        @as(u64, 1_700_000_000) * 1_000_000_000 + 123_456_000,
        frames[0].timestamp_ns,
    );

    var filtered = try filter(allocator, big_endian_micro, .{});
    defer filtered.deinit(allocator);
    var normalized = try pcapng.decode(allocator, filtered.bytes, .{});
    defer normalized.deinit();
    try std.testing.expectEqual(@as(usize, 1), normalized.packets.len);
    try std.testing.expectEqualSlices(u8, frame, normalized.packets[0].data);
    try std.testing.expectEqual(
        @as(u64, 1_700_000_000_123_456),
        normalized.packets[0].timestamp,
    );

    const little_endian_nano = try testClassicPcap(
        allocator,
        frame,
        .little,
        true,
        1_700_000_000,
        987_654_321,
    );
    defer allocator.free(little_endian_nano);
    var nano_analysis = try analyze(allocator, little_endian_nano, .{});
    defer nano_analysis.deinit();
    try std.testing.expectEqual(
        @as(u8, 9),
        nano_analysis.capture.interfaces[0].timestamp_resolution.code,
    );
    try std.testing.expectEqual(
        @as(u64, 1_700_000_000) * 1_000_000_000 + 987_654_321,
        nano_analysis.capture.timestampNanoseconds(
            nano_analysis.capture.packets[0],
        ).?,
    );

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "classic.pcap" },
    );
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = big_endian_micro,
    });
    var file_capture = try readCaptureFile(std.testing.io, allocator, path, .{});
    defer file_capture.deinit();
    try std.testing.expectEqual(@as(usize, 1), file_capture.packets.len);
}

test "m4_dhcp6_analysis_exchanges_retransmissions_and_replay_fields" {
    const allocator = std.testing.allocator;
    const capture_bytes = try testDhcp6Capture(allocator);
    defer allocator.free(capture_bytes);

    var analysis = try analyze(allocator, capture_bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(usize, 0), analysis.flows.len);
    try std.testing.expectEqual(@as(usize, 3), analysis.dhcp6_exchanges.len);
    try std.testing.expectEqual(@as(u64, 7), analysis.metrics.dhcp6_messages);
    try std.testing.expectEqual(@as(u64, 6), analysis.metrics.dhcp6_valid_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.dhcp6_invalid_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.dhcp6_relay_messages);
    try std.testing.expectEqual(@as(u64, 3), analysis.metrics.dhcp6_exchange_count);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.dhcp6_retransmissions);

    const first = analysis.dhcp6_exchanges[0];
    try std.testing.expectEqual(@as(u32, 0x123456), first.transaction_id);
    try std.testing.expectEqual(@as(?u8, 1), first.request_type);
    try std.testing.expectEqual(@as(?u8, 2), first.last_response_type);
    try std.testing.expectEqual(@as(u32, 3), first.messages);
    try std.testing.expectEqual(@as(u32, 2), first.client_messages);
    try std.testing.expectEqual(@as(u32, 1), first.server_messages);
    try std.testing.expectEqual(@as(u32, 1), first.retransmissions);
    try std.testing.expect(first.saw_advertise);
    try std.testing.expect(!first.saw_reply);
    try std.testing.expectEqual(@as(u32, 0), first.invalid_messages);

    const second = analysis.dhcp6_exchanges[1];
    try std.testing.expectEqual(@as(u32, 0x654321), second.transaction_id);
    try std.testing.expectEqual(@as(?u8, 3), second.request_type);
    try std.testing.expectEqual(@as(?u8, 7), second.last_response_type);
    try std.testing.expectEqual(@as(u32, 2), second.messages);
    try std.testing.expectEqual(@as(u32, 0), second.retransmissions);
    try std.testing.expect(second.saw_reply);

    const third = analysis.dhcp6_exchanges[2];
    try std.testing.expectEqual(@as(u32, 0x777777), third.transaction_id);
    try std.testing.expectEqual(@as(?u8, null), third.request_type);
    try std.testing.expectEqual(@as(?u8, 7), third.last_response_type);
    try std.testing.expectEqual(@as(u32, 1), third.messages);
    try std.testing.expectEqual(@as(u32, 1), third.invalid_messages);
    try std.testing.expectEqual(@as(u32, 0), third.valid_messages);

    const frames = try timeline(allocator, &analysis.capture, .{});
    defer allocator.free(frames);
    try std.testing.expectEqual(@as(usize, 7), frames.len);
    try std.testing.expect(frames[0].dhcp6 != null);
    try std.testing.expectEqual(@as(u8, 1), frames[0].dhcp6.?.message_type);
    try std.testing.expectEqual(@as(?u32, 0x123456), frames[0].dhcp6.?.transaction_id);
    try std.testing.expect(frames[0].dhcp6.?.valid);
    try std.testing.expectEqual(@as(?u16, 546), frames[0].source_port);
    try std.testing.expectEqual(@as(?u16, 547), frames[0].destination_port);
    try std.testing.expect(!frames[5].dhcp6.?.valid);
    try std.testing.expectEqual(@as(?u8, 12), frames[6].dhcp6.?.message_type);
    try std.testing.expectEqual(@as(?u32, null), frames[6].dhcp6.?.transaction_id);
    try std.testing.expect(frames[6].dhcp6.?.valid);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, capture_bytes, .{ .max_dhcp6_exchanges = 2 }),
    );
}

test "m4_multicast_analysis_replay_and_filter" {
    const allocator = std.testing.allocator;
    const capture_bytes = try testMulticastCapture(allocator);
    defer allocator.free(capture_bytes);

    var analysis = try analyze(allocator, capture_bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(usize, 0), analysis.flows.len);
    try std.testing.expectEqual(@as(usize, 7), analysis.multicast_groups.len);
    try std.testing.expectEqual(@as(u64, 9), analysis.metrics.total_frames);
    try std.testing.expectEqual(@as(u64, 5), analysis.metrics.igmp_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.igmp_queries);
    try std.testing.expectEqual(@as(u64, 4), analysis.metrics.igmp_reports);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.igmp_legacy_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.igmp_invalid_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.igmp_retransmissions);
    try std.testing.expectEqual(@as(u64, 4), analysis.metrics.mld_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.mld_queries);
    try std.testing.expectEqual(@as(u64, 3), analysis.metrics.mld_reports);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.mld_legacy_messages);
    try std.testing.expectEqual(@as(u64, 0), analysis.metrics.mld_invalid_messages);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.mld_retransmissions);
    try std.testing.expectEqual(@as(u64, 7), analysis.metrics.multicast_group_count);

    var igmp_group: ?MulticastGroupSummary = null;
    var mld_group: ?MulticastGroupSummary = null;
    var igmp_general: ?MulticastGroupSummary = null;
    for (analysis.multicast_groups) |group| {
        if (group.protocol == .igmp and
            group.group.eql(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }) }))
        {
            igmp_group = group;
        }
        if (group.protocol == .mld and
            group.group.eql(.{ .v6 = ip.Ipv6Address.fromGroups(
                .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
            ) }))
        {
            mld_group = group;
        }
        if (group.protocol == .igmp and
            group.group.eql(.{ .v4 = igmp.all_systems }))
        {
            igmp_general = group;
        }
    }
    try std.testing.expect(igmp_group != null);
    try std.testing.expect(mld_group != null);
    try std.testing.expect(igmp_general != null);
    try std.testing.expectEqual(@as(u32, 3), igmp_group.?.report_records);
    try std.testing.expectEqual(@as(u32, 3), igmp_group.?.current_state_records);
    try std.testing.expectEqual(@as(u32, 1), igmp_group.?.legacy_messages);
    try std.testing.expectEqual(@as(u32, 2), igmp_group.?.source_records);
    try std.testing.expectEqual(@as(u32, 1), igmp_group.?.retransmissions);
    try std.testing.expect(igmp_group.?.saw_v2);
    try std.testing.expect(igmp_group.?.saw_v3);
    try std.testing.expectEqual(@as(u32, 1), igmp_general.?.queries);
    try std.testing.expectEqual(@as(u32, 1), igmp_general.?.general_queries);
    try std.testing.expectEqual(
        @as(u32, 2),
        mld_group.?.report_records,
    );
    try std.testing.expectEqual(@as(u32, 2), mld_group.?.current_state_records);
    try std.testing.expectEqual(@as(u32, 2), mld_group.?.source_records);
    try std.testing.expectEqual(@as(u32, 1), mld_group.?.retransmissions);
    try std.testing.expect(mld_group.?.saw_v2);

    const frames = try timeline(allocator, &analysis.capture, .{});
    defer allocator.free(frames);
    try std.testing.expectEqual(@as(usize, 9), frames.len);
    try std.testing.expectEqual(
        MulticastProtocol.igmp,
        frames[0].multicast.?.protocol,
    );
    try std.testing.expect(frames[0].multicast.?.query);
    try std.testing.expectEqual(@as(?u8, 3), frames[0].multicast.?.version);
    try std.testing.expect(frames[0].multicast.?.checksum_valid);
    try std.testing.expectEqual(@as(u16, 2), frames[1].multicast.?.record_count);
    try std.testing.expectEqual(@as(u32, 1), frames[1].multicast.?.source_count);
    try std.testing.expect(!frames[4].multicast.?.checksum_valid);
    try std.testing.expectEqual(
        MulticastProtocol.mld,
        frames[5].multicast.?.protocol,
    );
    try std.testing.expect(frames[5].multicast.?.query);
    try std.testing.expect(frames[6].multicast.?.checksum_valid);
    try std.testing.expectEqual(@as(?u8, 1), frames[8].multicast.?.version);
    try std.testing.expect(frames[8].multicast.?.legacy);

    var filtered = try filter(allocator, capture_bytes, .{
        .multicast_protocol = .igmp,
    });
    defer filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), filtered.matched_flows);
    try std.testing.expectEqual(@as(usize, 4), filtered.matched_groups);
    try std.testing.expectEqual(@as(usize, 5), filtered.written_frames);

    var group_filtered = try filter(allocator, capture_bytes, .{
        .multicast_protocol = .igmp,
        .multicast_group = "239.1.1.1",
    });
    defer group_filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), group_filtered.matched_groups);
    try std.testing.expectEqual(@as(usize, 3), group_filtered.written_frames);

    var mld_filtered = try filter(allocator, capture_bytes, .{
        .multicast_protocol = .mld,
        .multicast_group = "ff3e::1234",
    });
    defer mld_filtered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), mld_filtered.matched_groups);
    try std.testing.expectEqual(@as(usize, 2), mld_filtered.written_frames);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        filter(allocator, capture_bytes, .{
            .multicast_protocol = .igmp,
            .host = "192.0.2.1",
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        filter(allocator, capture_bytes, .{
            .multicast_protocol = .igmp,
            .multicast_group = "ff3e::1234",
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, capture_bytes, .{ .max_multicast_groups = 1 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        analyze(allocator, capture_bytes, .{ .max_multicast_fingerprints = 1 }),
    );
}

fn testDhcp6Capture(allocator: std.mem.Allocator) ![]u8 {
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const elapsed_zero = [_]u8{ 0, 0 };
    const elapsed_later = [_]u8{ 0, 100 };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const solicit_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.elapsed_time, .data = &elapsed_zero },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const solicit = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x123456,
        .options = &solicit_options,
    } });
    defer allocator.free(solicit);
    const solicit_retry_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.elapsed_time, .data = &elapsed_later },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const solicit_retry = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x123456,
        .options = &solicit_retry_options,
    } });
    defer allocator.free(solicit_retry);
    const advertise_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.preference, .data = &[_]u8{10} },
    };
    const advertise = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .advertise,
        .transaction_id = 0x123456,
        .options = &advertise_options,
    } });
    defer allocator.free(advertise);
    const request_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.elapsed_time, .data = &elapsed_zero },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const request = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .request,
        .transaction_id = 0x654321,
        .options = &request_options,
    } });
    defer allocator.free(request);
    const reply_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
    };
    const reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x654321,
        .options = &reply_options,
    } });
    defer allocator.free(reply);
    const invalid_reply_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.client_id,
        .data = &client_duid,
    }};
    const invalid_reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x777777,
        .options = &invalid_reply_options,
    } });
    defer allocator.free(invalid_reply);

    const client = try ip.Ipv6Address.parse("fe80::1");
    const server = try ip.Ipv6Address.parse("fe80::2");
    const relay_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.relay_msg,
        .data = solicit,
    }};
    const relay = try dhcp6.encode(allocator, .{ .relay = .{
        .message_type = .relay_forw,
        .hop_count = 1,
        .link_address = server,
        .peer_address = client,
        .options = &relay_options,
    } });
    defer allocator.free(relay);

    var builder = pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{
        .os = "portable",
        .user_application = "nz lab dhcp6 test",
    });
    _ = try builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65_535,
        .timestamp_resolution = pcapng.TimestampResolution.nanoseconds(),
    });
    const client_eth = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01 },
    );
    const server_eth = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0x00, 0x5e, 0x10, 0x00, 0x02 },
    );
    const multicast_eth = ethernet.EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0x00, 0x01, 0x00, 0x02 },
    );

    try testWriteDhcp6Frame(
        &builder,
        allocator,
        client,
        dhcp6.all_relay_agents_and_servers,
        546,
        547,
        client_eth,
        multicast_eth,
        solicit,
        base_timestamp_ns,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        server,
        client,
        547,
        546,
        server_eth,
        client_eth,
        advertise,
        base_timestamp_ns + 1_000_000,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        client,
        dhcp6.all_relay_agents_and_servers,
        546,
        547,
        client_eth,
        multicast_eth,
        solicit_retry,
        base_timestamp_ns + 2_000_000,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        client,
        server,
        546,
        547,
        client_eth,
        server_eth,
        request,
        base_timestamp_ns + 3_000_000,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        server,
        client,
        547,
        546,
        server_eth,
        client_eth,
        reply,
        base_timestamp_ns + 4_000_000,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        server,
        client,
        547,
        546,
        server_eth,
        client_eth,
        invalid_reply,
        base_timestamp_ns + 5_000_000,
    );
    try testWriteDhcp6Frame(
        &builder,
        allocator,
        server,
        server,
        547,
        547,
        server_eth,
        server_eth,
        relay,
        base_timestamp_ns + 6_000_000,
    );
    return builder.finish();
}

fn testWriteDhcp6Frame(
    builder: *pcapng.Builder,
    allocator: std.mem.Allocator,
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
    source_port: u16,
    destination_port: u16,
    source_eth: ethernet.EthernetAddress,
    destination_eth: ethernet.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const udp_bytes = try (udp_pkt.UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = payload,
    }).encodeWithIpv6Pseudo(allocator, source, destination, 17);
    defer allocator.free(udp_bytes);
    const ip_bytes = try (ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = udp_bytes,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    const frame = try (ethernet_pkt.EthernetFrame{
        .destination = destination_eth,
        .source = source_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

fn testMulticastCapture(allocator: std.mem.Allocator) ![]u8 {
    const igmp_query_payload = try igmp.encode(allocator, .{ .query_v3 = .{
        .max_response_code = 100,
        .group_address = ip.Ipv4Address.unspecified(),
        .control = .{ .qrv = 2 },
        .qqic = 125,
    } }, .{});
    defer allocator.free(igmp_query_payload);

    const report_source = [_]ip.Ipv4Address{
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 }),
    };
    const igmp_records = [_]igmp.GroupRecord{
        .{
            .record_type = .mode_is_include,
            .multicast_address = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
            .sources = &report_source,
        },
        .{
            .record_type = .block_old_sources,
            .multicast_address = ip.Ipv4Address.fromBytes(.{ 239, 2, 2, 2 }),
        },
    };
    const igmp_report_payload = try igmp.encode(allocator, .{ .report_v3 = .{
        .records = &igmp_records,
    } }, .{});
    defer allocator.free(igmp_report_payload);

    const igmp_v2_report_payload = try igmp.encode(allocator, .{ .report_v2 = .{
        .group_address = ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
    } }, .{});
    defer allocator.free(igmp_v2_report_payload);

    const invalid_records = [_]igmp.GroupRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ip.Ipv4Address.fromBytes(.{ 239, 3, 3, 3 }),
    }};
    var invalid_igmp_report = try igmp.encode(allocator, .{ .report_v3 = .{
        .records = &invalid_records,
    } }, .{});
    defer allocator.free(invalid_igmp_report);
    invalid_igmp_report[2] ^= 0x01;

    const mld_query_source = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const mld_report_source = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const mld_legacy_source = ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 3 },
    );
    const mld_query_payload = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .query_v2 = .{
            .maximum_response_code = 1_000,
            .multicast_address = ip.Ipv6Address.zero(),
            .control = .{ .qrv = 2 },
            .qqic = 125,
        } },
        .{
            .source = mld_query_source,
            .destination = mld.all_nodes,
        },
        .{},
    );
    defer allocator.free(mld_query_payload);

    const mld_source = [_]ip.Ipv6Address{
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
    };
    const mld_records = [_]mld.AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = ip.Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
        ),
        .sources = &mld_source,
    }};
    const mld_report_payload = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v2 = .{ .records = &mld_records } },
        .{
            .source = mld_report_source,
            .destination = mld.all_mldv2_routers,
        },
        .{},
    );
    defer allocator.free(mld_report_payload);

    const legacy_group = ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x5678 },
    );
    const mld_v1_report_payload = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v1 = .{ .multicast_address = legacy_group } },
        .{
            .source = mld_legacy_source,
            .destination = legacy_group,
        },
        .{},
    );
    defer allocator.free(mld_v1_report_payload);

    var builder = pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{
        .os = "portable",
        .user_application = "nz lab multicast test",
    });
    _ = try builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65_535,
        .timestamp_resolution = pcapng.TimestampResolution.nanoseconds(),
    });
    const source_mac = ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 1 },
    );
    const dest_mac_v4 = ethernet.EthernetAddress.fromBytes(
        .{ 0x01, 0x00, 0x5e, 0, 0, 0x16 },
    );
    const dest_mac_v6 = ethernet.EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0, 0, 0, 0x16 },
    );

    try testWriteIgmpFrame(
        &builder,
        allocator,
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        igmp.all_systems,
        source_mac,
        dest_mac_v4,
        igmp_query_payload,
        base_timestamp_ns,
    );
    try testWriteIgmpFrame(
        &builder,
        allocator,
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        igmp.all_igmpv3_routers,
        source_mac,
        dest_mac_v4,
        igmp_report_payload,
        base_timestamp_ns + 1_000_000,
    );
    try testWriteIgmpFrame(
        &builder,
        allocator,
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        igmp.all_igmpv3_routers,
        source_mac,
        dest_mac_v4,
        igmp_report_payload,
        base_timestamp_ns + 2_000_000,
    );
    try testWriteIgmpFrame(
        &builder,
        allocator,
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 11 }),
        ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        source_mac,
        dest_mac_v4,
        igmp_v2_report_payload,
        base_timestamp_ns + 3_000_000,
    );
    try testWriteIgmpFrame(
        &builder,
        allocator,
        ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 12 }),
        igmp.all_igmpv3_routers,
        source_mac,
        dest_mac_v4,
        invalid_igmp_report,
        base_timestamp_ns + 4_000_000,
    );
    try testWriteMldFrame(
        &builder,
        allocator,
        mld_query_source,
        mld.all_nodes,
        source_mac,
        dest_mac_v6,
        mld_query_payload,
        base_timestamp_ns + 5_000_000,
    );
    try testWriteMldFrame(
        &builder,
        allocator,
        mld_report_source,
        mld.all_mldv2_routers,
        source_mac,
        dest_mac_v6,
        mld_report_payload,
        base_timestamp_ns + 6_000_000,
    );
    try testWriteMldFrame(
        &builder,
        allocator,
        mld_report_source,
        mld.all_mldv2_routers,
        source_mac,
        dest_mac_v6,
        mld_report_payload,
        base_timestamp_ns + 7_000_000,
    );
    try testWriteMldFrame(
        &builder,
        allocator,
        mld_legacy_source,
        legacy_group,
        source_mac,
        dest_mac_v6,
        mld_v1_report_payload,
        base_timestamp_ns + 8_000_000,
    );
    return builder.finish();
}

fn testWriteIgmpFrame(
    builder: *pcapng.Builder,
    allocator: std.mem.Allocator,
    source: ip.Ipv4Address,
    destination: ip.Ipv4Address,
    source_mac: ethernet.EthernetAddress,
    destination_mac: ethernet.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const ip_bytes = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x3301,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 1,
        .protocol = ipv4.Ipv4Protocol.fromU8(2),
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, payload);
    defer allocator.free(ip_bytes);
    const frame = try (ethernet_pkt.EthernetFrame{
        .destination = destination_mac,
        .source = source_mac,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

fn testWriteMldFrame(
    builder: *pcapng.Builder,
    allocator: std.mem.Allocator,
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
    source_mac: ethernet.EthernetAddress,
    destination_mac: ethernet.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const ip_bytes = try (ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 1,
        .source = source,
        .destination = destination,
        .payload = payload,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    const frame = try (ethernet_pkt.EthernetFrame{
        .destination = destination_mac,
        .source = source_mac,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

fn testTcpFrame(
    allocator: std.mem.Allocator,
    ttl: u8,
    window: u16,
) err.Error![]u8 {
    const client_address = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const server_address = ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const tcp_bytes = try (tcp.TcpHeader{
        .source_port = 40_000,
        .destination_port = 8080,
        .sequence_number = 1234,
        .acknowledgement_number = 5678,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = false,
        .rst = false,
        .psh = true,
        .ack = true,
        .urg = false,
        .window = window,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    }).encodeWithIpv4Pseudo(
        allocator,
        client_address,
        server_address,
        .tcp,
        "hello",
    );
    defer allocator.free(tcp_bytes);
    const ip_bytes = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 77,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = ttl,
        .protocol = .tcp,
        .header_checksum = null,
        .source = client_address,
        .destination = server_address,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, tcp_bytes);
    defer allocator.free(ip_bytes);
    return (ethernet_pkt.EthernetFrame{
        .destination = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .source = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 2 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
}

fn testSingleFrameCapture(
    allocator: std.mem.Allocator,
    frame: []const u8,
) err.Error![]u8 {
    var builder = pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{ .user_application = "nz test" });
    _ = try builder.writeInterface(.{ .timestamp_resolution = .nanoseconds() });
    try builder.writePacket(.{ .interface_id = 0, .timestamp = 1000, .data = frame });
    return builder.finish();
}

fn buildIpv6TcpFrames(
    allocator: std.mem.Allocator,
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: TcpFlags,
    payload: []const u8,
    fragment_payload_limit: u32,
) err.Error![]const []const u8 {
    const tcp_bytes = try (tcp.TcpHeader{
        .source_port = source_port,
        .destination_port = destination_port,
        .sequence_number = sequence,
        .acknowledgement_number = acknowledgement,
        .data_offset = null,
        .cwr = flags.cwr,
        .ece = flags.ece,
        .fin = flags.fin,
        .syn = flags.syn,
        .rst = flags.rst,
        .psh = flags.psh,
        .ack = flags.ack,
        .urg = flags.urg,
        .window = 64_240,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    }).encodeWithIpv6Pseudo(
        allocator,
        source,
        destination,
        6,
        payload,
    );
    const ip_bytes = try (ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 6,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = tcp_bytes,
    }).encode(allocator);
    const fragments: []const []u8 = if (fragment_payload_limit == 0)
        try singleFragment(allocator, ip_bytes)
    else
        try ipfrag.split(allocator, ip_bytes, fragment_payload_limit, 0);
    const frames = allocator.alloc([]const u8, fragments.len) catch
        return err.Error.OutOfMemory;
    for (fragments, 0..) |fragment, index| {
        frames[index] = try (ethernet_pkt.EthernetFrame{
            .destination = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
            .source = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 2 }),
            .ether_type = .ipv6,
        }).encodeWithPayload(allocator, fragment);
    }
    return frames;
}

fn testClassicPcap(
    allocator: std.mem.Allocator,
    frame: []const u8,
    byte_order: std.builtin.Endian,
    nanosecond: bool,
    seconds: u32,
    fraction: u32,
) err.Error![]u8 {
    const total = 24 + 16 + frame.len;
    const bytes = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    @memset(bytes, 0);
    const magic: u32 = if (nanosecond) 0xA1B2CD34 else 0xA1B2C3D4;
    std.mem.writeInt(u32, bytes[0..4], magic, byte_order);
    std.mem.writeInt(u16, bytes[4..6], 2, byte_order);
    std.mem.writeInt(u16, bytes[6..8], 4, byte_order);
    std.mem.writeInt(u32, bytes[16..20], 65_535, byte_order);
    std.mem.writeInt(u32, bytes[20..24], 1, byte_order); // LINKTYPE_ETHERNET
    std.mem.writeInt(u32, bytes[24..28], seconds, byte_order);
    std.mem.writeInt(u32, bytes[28..32], fraction, byte_order);
    std.mem.writeInt(u32, bytes[32..36], @intCast(frame.len), byte_order);
    std.mem.writeInt(u32, bytes[36..40], @intCast(frame.len), byte_order);
    @memcpy(bytes[40..], frame);
    return bytes;
}
