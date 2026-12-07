//! 零依赖基准骨架 + 现有热点基线（`zig build bench`）。
//!
//! 方法：预热 1 批 → N 批 × M 次 → 取最速批推 ns/op（min 比均值抗噪声），
//! 同时给出均值供参考。数字随机器变化：**不进 CI 硬门**；用途是
//! 回归对比与 netwox 5.39 同机对照（基线记录在 `doc/perf-baselines.md`）。
//! 新的热点路径（编码器、解析器）落地时在此登记一组基准。
//!
//! 包生成基准包含分配开销（arena 每批重置复用容量）——这是真实
//! 工具路径的形态，属有意测量。

const std = @import("std");
const nz_net = @import("nz_net");

/// 单条基准的测量结果。
pub const Result = struct {
    name: []const u8,
    ops_per_batch: usize,
    /// 最速批折算的每操作纳秒（主指标）。
    min_ns_per_op: u64,
    /// 全部批均摊的每操作纳秒（参考）。
    mean_ns_per_op: u64,

    /// 每秒操作数（按最速批折算）。
    pub fn opsPerSecond(self: *const Result) u64 {
        if (self.min_ns_per_op == 0) return 0;
        return @intCast(@divTrunc(@as(u128, std.time.ns_per_s), self.min_ns_per_op));
    }
};

/// 预热后测量 `context` 上重复执行 `op` 的耗时。
///
/// `context` 按值传入（基准上下文应为轻量句柄）；`op` 必须无副作用
/// 依赖（重复执行结果一致），内部用 `std.mem.doNotOptimizeAway`
/// 防止编译器折叠。
pub fn measure(
    name: []const u8,
    ops_per_batch: usize,
    batches: usize,
    io: std.Io,
    context: anytype,
    comptime op: fn (@TypeOf(context)) void,
) Result {
    var warmup: usize = 0;
    while (warmup < ops_per_batch) : (warmup += 1) op(context);

    var best: u64 = std.math.maxInt(u64);
    var total_ns: u128 = 0;
    var batch: usize = 0;
    while (batch < batches) : (batch += 1) {
        const start = std.Io.Timestamp.now(io, .awake);
        var i: usize = 0;
        while (i < ops_per_batch) : (i += 1) op(context);
        const end = std.Io.Timestamp.now(io, .awake);
        const elapsed_ns: u64 = @intCast(end.nanoseconds - start.nanoseconds);
        total_ns += elapsed_ns;
        if (elapsed_ns < best) best = elapsed_ns;
    }

    return .{
        .name = name,
        .ops_per_batch = ops_per_batch,
        .min_ns_per_op = best / @max(ops_per_batch, 1),
        .mean_ns_per_op = @intCast(total_ns / @max(batches, 1) / @max(ops_per_batch, 1)),
    };
}

/// 校验和基准上下文：固定伪随机缓冲（LCG，确定性）。
const ChecksumContext = struct {
    data: []const u8,

    fn fill(data: []u8) void {
        var state: u32 = 0x1234_5678;
        for (data) |*byte| {
            state = state *% 1664525 +% 1013904223;
            byte.* = @truncate(state >> 24);
        }
    }
};

fn checksumOp(context: ChecksumContext) void {
    std.mem.doNotOptimizeAway(nz_net.dat.checksumBytes(context.data));
}

/// 包生成基准上下文：eth + IPv4 + UDP（1458 字节载荷）整链编码。
const UDP_PAYLOAD_LEN: usize = 1458; // 1500 − 14(eth) − 20(ipv4) − 8(udp)

/// 固定伪随机载荷（LCG，comptime 填充；模块级保证切片生命周期）。
const udp_payload: [UDP_PAYLOAD_LEN]u8 = blk: {
    @setEvalBranchQuota(10_000);
    var data: [UDP_PAYLOAD_LEN]u8 = undefined;
    var state: u32 = 0x1234_5678;
    for (&data) |*byte| {
        state = state *% 1664525 +% 1013904223;
        byte.* = @truncate(state >> 24);
    }
    break :blk data;
};

const PacketContext = struct {
    arena: *std.heap.ArenaAllocator,
    frame: nz_net.pkt.EthernetFrame,
    packet: nz_net.pkt.Ipv4Packet,
    datagram: nz_net.pkt.UdpDatagram,

    /// 构造固定模板并验证一次完整编码（基准内的
    /// `catch unreachable` 由此保证不会触发）。
    fn init(allocator: std.mem.Allocator) !PacketContext {
        const context = PacketContext{
            .arena = undefined,
            .frame = .{
                .destination = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
                .source = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
                .ether_type = .ipv4,
            },
            .packet = .{
                .type_of_service = 0,
                .identification = 0x1234,
                .dont_fragment = true,
                .more_fragments = false,
                .fragment_offset = 0,
                .time_to_live = 64,
                .protocol = .udp,
                .header_checksum = null,
                .source = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
                .destination = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 1 }),
                .options = &.{},
                .total_length = null,
                .internet_header_length = null,
            },
            .datagram = .{
                .source_port = 68,
                .destination_port = 67,
                .length = null,
                .checksum = null,
                .payload = &udp_payload,
            },
        };

        // 用临时 arena 验证编码链可用（错误挡在计时之外）。
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        var probe = context;
        probe.arena = &scratch;
        packetOp(&probe);

        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        errdefer allocator.destroy(arena);
        var context_owned = context;
        context_owned.arena = arena;
        return context_owned;
    }

    fn deinit(self: *PacketContext) void {
        const backing = self.arena.child_allocator;
        self.arena.deinit();
        backing.destroy(self.arena);
    }
};

fn packetOp(context: *PacketContext) void {
    _ = context.arena.reset(.retain_capacity);
    const allocator = context.arena.allocator();
    const udp_bytes = context.datagram.encodeWithIpv4Pseudo(
        allocator,
        context.packet.source,
        context.packet.destination,
        .udp,
    ) catch unreachable;
    const ipv4_bytes = context.packet.encodeWithPayload(allocator, udp_bytes) catch unreachable;
    allocator.free(udp_bytes);
    const frame_bytes = context.frame.encodeWithPayload(allocator, ipv4_bytes) catch unreachable;
    allocator.free(ipv4_bytes);
    std.mem.doNotOptimizeAway(frame_bytes.len);
}

/// 登记表：一条基准 = 名称 + 批次参数 + 上下文构造。
const ChecksumSpec = struct {
    name: []const u8,
    size: usize,
    ops_per_batch: usize,
};

const checksum_specs = [_]ChecksumSpec{
    .{ .name = "checksum/64B", .size = 64, .ops_per_batch = 200_000 },
    .{ .name = "checksum/1500B", .size = 1500, .ops_per_batch = 20_000 },
    .{ .name = "checksum/9000B", .size = 9000, .ops_per_batch = 5_000 },
};

const packet_spec = .{ .name = "packetgen/eth+ipv4+udp/1500B", .ops_per_batch = 5_000 };

const batch_count: usize = 30;

fn runAll(allocator: std.mem.Allocator, io: std.Io, out: *std.Io.Writer) !void {
    try out.print("{s:<34} {s:>12} {s:>12} {s:>14}\n", .{ "benchmark", "min ns/op", "mean ns/op", "ops/s (min)" });
    for (checksum_specs) |spec| {
        const data = try allocator.alloc(u8, spec.size);
        defer allocator.free(data);
        ChecksumContext.fill(data);
        const result = measure(spec.name, spec.ops_per_batch, batch_count, io, ChecksumContext{ .data = data }, checksumOp);
        try printResult(out, &result);
    }

    var packet_ctx = try PacketContext.init(allocator);
    defer packet_ctx.deinit();
    const packet_result = measure(packet_spec.name, packet_spec.ops_per_batch, batch_count, io, &packet_ctx, packetOp);
    try printResult(out, &packet_result);
}

fn printResult(out: *std.Io.Writer, result: *const Result) !void {
    try out.print("{s:<34} {d:>12} {d:>12} {d:>14}\n", .{
        result.name,
        result.min_ns_per_op,
        result.mean_ns_per_op,
        result.opsPerSecond(),
    });
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();

    var stdout_buffer: [8192]u8 = undefined;
    var stdout_writer = std.Io.File.Writer.init(.stdout(), init.io, &stdout_buffer);
    defer stdout_writer.interface.flush() catch {};

    try runAll(arena.allocator(), init.io, &stdout_writer.interface);
}

test "measure_results_are_sane" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const Counter = struct {
        total: usize = 0,
        fn op(self: *@This()) void {
            self.total +%= 1;
        }
    };
    var counter = Counter{};
    const result = measure("trivial", 1_000, 5, threaded.io(), &counter, Counter.op);
    try std.testing.expectEqual(@as(usize, 6_000), counter.total); // 预热 1000 + 5×1000
    // 极轻操作一批可能落在时钟粒度内测得 0ns；只验证计数与不变式。
    try std.testing.expect(result.min_ns_per_op <= result.mean_ns_per_op);
    try std.testing.expectEqualStrings("trivial", result.name);
}

test "packet_fixture_encodes_valid_chain" {
    const allocator = std.testing.allocator;
    var packet_ctx = try PacketContext.init(allocator);
    defer packet_ctx.deinit();
    // 不走 packetOp 的 unreachable 路径，显式验证编码链各步尺寸。
    _ = packet_ctx.arena.reset(.retain_capacity);
    const a = packet_ctx.arena.allocator();
    const udp_bytes = try packet_ctx.datagram.encodeWithIpv4Pseudo(a, packet_ctx.packet.source, packet_ctx.packet.destination, .udp);
    try std.testing.expectEqual(@as(usize, 8 + 1458), udp_bytes.len);
    const ipv4_bytes = try packet_ctx.packet.encodeWithPayload(a, udp_bytes);
    try std.testing.expectEqual(@as(usize, 20 + 8 + 1458), ipv4_bytes.len);
    const frame_bytes = try packet_ctx.frame.encodeWithPayload(a, ipv4_bytes);
    try std.testing.expectEqual(@as(usize, 14 + 20 + 8 + 1458), frame_bytes.len);
}
