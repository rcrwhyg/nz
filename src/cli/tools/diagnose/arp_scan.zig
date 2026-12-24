//! 工具 5：对 IP 列表逐个解析 Ethernet 地址（arp-scan）。
//!
//! 对照 `spec/netwox/info/005.md` 与 `tools/000005.c`。
//!
//! 解析后端按决策协议（方案 C，2026-12-08）分层：工具壳 + 注入式解析器。
//! 生产路径优先**主动** ARP 探测（pkt ARP 编解码 + AF_PACKET 原始通道，
//! IPv4 ARP；IPv6 走 NS/NA）：每个目标发 request、限时收 reply。
//! 原始通道不可用（无权限、平台后端未交付）时回落**被动**系统 ARP 表
//! 快照；系统查询失败按「表为空」处理，不落假数据——与工具 1 的差异：
//! 避免把假 ARP 结果当真输出误导。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const Ipv4Address = nz_net.net.Ipv4Address;
const Ipv6Address = nz_net.net.Ipv6Address;
const EthernetAddress = nz_net.net.EthernetAddress;
const ArpPacket = nz_net.pkt.ArpPacket;
const ArpOperation = nz_net.pkt.ArpOperation;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const EthernetType = nz_net.pkt.EthernetType;
const scan_nsolic = @import("scan_nsolic.zig");

/// 工具 5 失败。
pub const ArpScanError = error{
    /// 参数或 IP 列表解析失败。
    Parse,
} || error{OutOfMemory};

/// IP → Ethernet 解析后端（假表，测试注入用）。
pub const FakeArpResolver = struct {
    /// ARP 表来源（只读 `arp_entries` 字段）。
    arp_table: nz_net.net.conf.FakeLocalConfiguration,

    /// 使用样例 ARP 表。
    pub fn sample() FakeArpResolver {
        return .{ .arp_table = nz_net.net.conf.FakeLocalConfiguration.sample() };
    }

    /// 由 IP 查 Ethernet。
    pub fn resolveEthernet(self: *const FakeArpResolver, ip: IpAddress) ?EthernetAddress {
        for (self.arp_table.arp_entries) |entry| {
            if (entry.ip.eql(ip)) return entry.ethernet_address;
        }
        return null;
    }
};

/// 生产后端：真实系统 ARP 表快照（被动）。
pub const SystemArpResolver = struct {
    snapshot: *nz_net.net.system_inventory.SystemLocalConfiguration,

    /// 由 IP 查 Ethernet。
    pub fn resolveEthernet(self: *const SystemArpResolver, ip: IpAddress) ?EthernetAddress {
        for (self.snapshot.arp_entries) |entry| {
            if (entry.ip.eql(ip)) return entry.ethernet_address;
        }
        return null;
    }
};

/// 空后端：系统查询失败时按「表为空」处理（见模块注释，不落假数据）。
pub const EmptyArpResolver = struct {
    /// 恒未解析。
    pub fn resolveEthernet(self: *const EmptyArpResolver, ip: IpAddress) ?EthernetAddress {
        _ = self;
        _ = ip;
        return null;
    }
};

/// 主动 ARP / IPv6 Neighbor Discovery 探测后端。
///
/// 每个目标发一个 ARP request，在 `timeout_ms` 内收 reply。发送/接收
/// 失败一律按未解析处理：扫描语义下单个目标不可达不应中断整轮。
pub fn ActiveArpResolver(comptime Sender: type, comptime Receiver: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        sender: *Sender,
        receiver: *Receiver,
        local_mac: EthernetAddress,
        local_ip: Ipv4Address,
        local_ipv6: ?Ipv6Address = null,
        /// 每目标等待上限；对齐 netwib `eth_init_ip` 的 300 ms。
        timeout_ms: u32 = 300,

        /// 由 IP 查 Ethernet；超时或通道失败返回 null。
        pub fn resolveEthernet(self: *@This(), ip: IpAddress) ?EthernetAddress {
            return switch (ip) {
                .v4 => |target| self.resolveIpv4(target),
                .v6 => |target| self.resolveIpv6(target),
            };
        }

        fn resolveIpv4(self: *@This(), target: Ipv4Address) ?EthernetAddress {
            if (isUnspecifiedIpv4(self.local_ip)) return null;
            const request = ArpPacket{
                .operation = .request,
                .sender_hardware = self.local_mac,
                .sender_protocol = self.local_ip,
                .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
                .target_protocol = target,
            };
            const payload = request.encode(self.allocator) catch return null;
            defer self.allocator.free(payload);
            const frame = (EthernetFrame{
                .destination = EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
                .source = self.local_mac,
                .ether_type = .arp,
            }).encodeWithPayload(self.allocator, payload) catch return null;
            defer self.allocator.free(frame);
            self.sender.send(frame) catch return null;

            var buffer: [2048]u8 = undefined;
            const deadline_ns = std.Io.Timestamp.now(self.io, .awake).nanoseconds +
                @as(i96, self.timeout_ms) * std.time.ns_per_ms;
            while (true) {
                const remaining_ns = deadline_ns - std.Io.Timestamp.now(self.io, .awake).nanoseconds;
                if (remaining_ns <= 0) return null;
                const remaining_ms: u32 = @intCast(@min(
                    @divTrunc(remaining_ns, std.time.ns_per_ms) + 1,
                    @as(i96, std.math.maxInt(u32)),
                ));
                const received = self.receiver.read(&buffer, remaining_ms) catch return null;
                const bytes = received orelse return null;
                if (bytes.len < 14 + nz_net.pkt.stack_arp.wire_len) continue;
                const ether_type = EthernetType.fromU16(std.mem.readInt(u16, bytes[12..14], .big));
                if (!ether_type.eql(.{ .arp = {} })) continue;
                const reply = ArpPacket.decode(bytes[14..]) catch continue;
                if (reply.operation != .reply) continue;
                if (!reply.sender_protocol.eql(target)) continue;
                return reply.sender_hardware;
            }
        }

        fn resolveIpv6(self: *@This(), target: Ipv6Address) ?EthernetAddress {
            const local_ip = self.local_ipv6 orelse return null;
            const frame = scan_nsolic.buildNeighborSolicitation(
                self.allocator,
                local_ip,
                self.local_mac,
                target,
                null,
            ) catch return null;
            defer self.allocator.free(frame);
            self.sender.send(frame) catch return null;

            var buffer: [2048]u8 = undefined;
            const deadline_ns = std.Io.Timestamp.now(self.io, .awake).nanoseconds +
                @as(i96, self.timeout_ms) * std.time.ns_per_ms;
            while (true) {
                const remaining_ns = deadline_ns - std.Io.Timestamp.now(self.io, .awake).nanoseconds;
                if (remaining_ns <= 0) return null;
                const remaining_ms: u32 = @intCast(@min(
                    @divTrunc(remaining_ns, std.time.ns_per_ms) + 1,
                    @as(i96, std.math.maxInt(u32)),
                ));
                const received = self.receiver.read(&buffer, remaining_ms) catch return null;
                const bytes = received orelse return null;
                const reply = scan_nsolic.decodeNeighborAdvertisement(
                    self.receiver.dlt(),
                    bytes,
                ) orelse continue;
                if (!reply.target.eql(target)) continue;
                return reply.target_link_layer;
            }
        }
    };
}

fn isUnspecifiedIpv4(address: Ipv4Address) bool {
    return address.toU32() == 0;
}

/// 主动探测所需的出接口端点。
pub const ActiveEndpoint = struct {
    device: nz_net.net.Device,
    local_mac: EthernetAddress,
    local_ip: Ipv4Address,
    local_ipv6: ?Ipv6Address,
};

/// 优先选第一块「以太网 + MAC + IPv4」网卡，否则选 IPv6 端点。
fn pickActiveEndpoint(
    devices: []const nz_net.net.Device,
    ip_addresses: []const nz_net.net.IpOnDevice,
) ?ActiveEndpoint {
    for (devices) |device_entry| {
        if (device_entry.hardware_type != .ethernet) continue;
        const local_mac = device_entry.ethernet_address orelse continue;
        var local_ip: ?Ipv4Address = null;
        var local_ipv6: ?Ipv6Address = null;
        for (ip_addresses) |ip_entry| {
            if (ip_entry.device_number != device_entry.number) continue;
            switch (ip_entry.address) {
                .v4 => |address| {
                    if (local_ip == null) local_ip = address;
                },
                .v6 => |address| {
                    if (local_ipv6 == null) local_ipv6 = address;
                },
            }
        }
        if (local_ip) |address| {
            return .{
                .device = device_entry,
                .local_mac = local_mac,
                .local_ip = address,
                .local_ipv6 = local_ipv6,
            };
        }
    }
    for (devices) |device_entry| {
        if (device_entry.hardware_type != .ethernet) continue;
        const local_mac = device_entry.ethernet_address orelse continue;
        for (ip_addresses) |ip_entry| {
            if (ip_entry.device_number != device_entry.number) continue;
            switch (ip_entry.address) {
                .v4 => {},
                .v6 => |local_ipv6| {
                    return .{
                        .device = device_entry,
                        .local_mac = local_mac,
                        .local_ip = Ipv4Address.fromBytes(.{ 0, 0, 0, 0 }),
                        .local_ipv6 = local_ipv6,
                    };
                },
            }
        }
    }
    return null;
}

/// 默认入口：主动 ARP 优先；原始通道不可用时回落被动系统表；
/// 系统查询失败按空表处理。
pub fn runArpScan(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) ArpScanError![]u8 {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io) catch {
        var empty = EmptyArpResolver{};
        return runArpScanWith(ctx, tool_arguments, &empty, failure);
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    if (pickActiveEndpoint(snapshot.devices, snapshot.ip_addresses)) |endpoint| {
        return runArpScanActive(ctx, snapshot, endpoint, tool_arguments, failure);
    }
    var passive = SystemArpResolver{ .snapshot = snapshot };
    return runArpScanWith(ctx, tool_arguments, &passive, failure);
}

/// 主动通道打开成功则主动探测，否则回落被动快照。
fn runArpScanActive(
    ctx: *RunCtx,
    snapshot: *nz_net.net.system_inventory.SystemLocalConfiguration,
    endpoint: ActiveEndpoint,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ArpScanError![]u8 {
    var sender = nz_net.net.spoof.LinkSpoof.open(ctx.io, endpoint.device.real_name) catch {
        var passive = SystemArpResolver{ .snapshot = snapshot };
        return runArpScanWith(ctx, tool_arguments, &passive, failure);
    };
    defer sender.close();
    var receiver = nz_net.net.sniff.Sniff.open(ctx.io, ctx.allocator, endpoint.device.real_name, null) catch {
        var passive = SystemArpResolver{ .snapshot = snapshot };
        return runArpScanWith(ctx, tool_arguments, &passive, failure);
    };
    defer receiver.close();
    var resolver = ActiveArpResolver(nz_net.net.spoof.LinkSpoof, nz_net.net.sniff.Sniff){
        .allocator = ctx.allocator,
        .io = ctx.io,
        .sender = &sender,
        .receiver = &receiver,
        .local_mac = endpoint.local_mac,
        .local_ip = endpoint.local_ip,
        .local_ipv6 = endpoint.local_ipv6,
    };
    return runArpScanWith(ctx, tool_arguments, &resolver, failure);
}

/// 注入解析后端（测试与未来的主动探测后端都走这里）。
pub fn runArpScanWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    failure: ?*Fail,
) ArpScanError![]u8 {
    const schema = tool_schemas.tool5Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ArpScanError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            // required 由 schema 在 parse 内校验；未设不可能走到这里。
            const ips_text = values.getString('i').?;
            var address_set = nz_net.net.ip_set.IpAddressSet.parse(ctx.allocator, ips_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "ips",
                            .value = ips_text,
                        },
                    };
                }
                return ArpScanError.Parse;
            };
            defer address_set.deinit(ctx.allocator);
            const display_unresolved = values.getBool('u') == true;
            return renderLines(ctx.allocator, &address_set, display_unresolved, resolver);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(5).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips         list/range of IPs (required, e.g. 192.168.1.0/24)");
    try buf.writeAll("\n  -u|--unresolved  display unresolved items");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

/// 逐 IP 渲染：命中 `ip\teth`；未命中按开关跳过或 `ip\tunresolved`。
fn renderLines(
    allocator: std.mem.Allocator,
    address_set: *const nz_net.net.ip_set.IpAddressSet,
    display_unresolved: bool,
    resolver: anytype,
) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    var iterator = address_set.iterator();
    while (iterator.next()) |ip| {
        const ip_text = try ip.textAlloc(allocator);
        defer allocator.free(ip_text);
        if (resolver.resolveEthernet(ip)) |ethernet| {
            const eth_text = try ethernet.textAlloc(allocator);
            defer allocator.free(eth_text);
            try buf.print("{s}\t{s}\n", .{ ip_text, eth_text });
        } else if (display_unresolved) {
            try buf.print("{s}\tunresolved\n", .{ip_text});
        }
    }
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn backend() FakeArpResolver {
    return FakeArpResolver.sample();
}

// spec `t005_help_parses`
test "t005_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runArpScanWith(&t.ctx, &.{"--help"}, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "unresolved") != null);
}

// spec `t005_missing_ips_fails`（必填 `--ips`）
test "t005_missing_ips_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const b = backend();
    const result = runArpScanWith(&t.ctx, &.{}, &b, &failure);
    try std.testing.expectError(ArpScanError.Parse, result);
    const missing_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, missing_message, "ips") != null);
}

// spec `t005_resolved_line`：假表命中时 `ip\teth`
test "t005_resolved_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runArpScanWith(&t.ctx, &.{ "-i", "192.168.1.10" }, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.168.1.10\t") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "aa:bb:cc:dd:ee:01") != null);
}

// spec `t005_hides_unresolved_by_default`：未命中且未 `-u` 则无 unresolved 行
test "t005_hides_unresolved_by_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runArpScanWith(&t.ctx, &.{ "-i", "10.9.9.9" }, &b, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}

// spec `t005_shows_unresolved_with_flag`：`-u` 时有 `unresolved`
test "t005_shows_unresolved_with_flag" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runArpScanWith(&t.ctx, &.{ "-u", "-i", "10.9.9.9" }, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "10.9.9.9\tunresolved") != null);
}

// spec 行为节：IPS_U 不排序且去重——重复项只出一行
test "t005_ips_dedup" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runArpScanWith(
        &t.ctx,
        &.{ "-u", "-i", "192.168.1.10,192.168.1.10,10.9.9.9" },
        &b,
        null,
    );
    // 命中一行 + unresolved 一行 = 恰两行（重复 IP 已去重）。
    var line_count: usize = 0;
    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, output, "\n"), '\n');
    while (lines.next()) |line| {
        if (line.len > 0) line_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), line_count);
    // 命中项恰好出现一次。
    var occurrence_count: usize = 0;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, output, cursor, "192.168.1.10\t")) |position| {
        occurrence_count += 1;
        cursor = position + 1;
    }
    try std.testing.expectEqual(@as(usize, 1), occurrence_count);
}

// 无效 IP 列表报参数错误且带上下文
test "t005_invalid_ips_fails_with_context" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const b = backend();
    const result = runArpScanWith(&t.ctx, &.{ "-i", "not-an-ip" }, &b, &failure);
    try std.testing.expectError(ArpScanError.Parse, result);
    const invalid_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, invalid_message, "not-an-ip") != null);
}

// 真实路径：查询失败按空表处理（全部 unresolved），不落假数据
test "t005_real_path_failure_yields_unresolved_not_fake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    // EmptyArpResolver 模拟真实查询失败的产物：样例表里的 IP 也必须 unresolved。
    var empty = EmptyArpResolver{};
    const output = try runArpScanWith(&t.ctx, &.{ "-u", "-i", "192.168.1.10" }, &empty, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.168.1.10\tunresolved") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "aa:bb:cc:dd:ee:01") == null);
}

const FakeSpoof = nz_net.net.spoof.FakeSpoof;
const FakeSniff = nz_net.net.sniff.FakeSniff;

const test_local_mac = EthernetAddress.fromBytes(.{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 });
const test_local_ip = Ipv4Address.fromBytes(.{ 192, 168, 1, 10 });

/// 构造一帧 ARP reply（测试收包）。
fn arpReplyFrame(
    allocator: std.mem.Allocator,
    reply_mac: EthernetAddress,
    reply_ip: Ipv4Address,
) ![]u8 {
    const payload = try (ArpPacket{
        .operation = .reply,
        .sender_hardware = reply_mac,
        .sender_protocol = reply_ip,
        .target_hardware = test_local_mac,
        .target_protocol = test_local_ip,
    }).encode(allocator);
    defer allocator.free(payload);
    return (EthernetFrame{
        .destination = test_local_mac,
        .source = reply_mac,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

fn makeActiveResolver(
    sender: *FakeSpoof,
    receiver: *FakeSniff,
) ActiveArpResolver(FakeSpoof, FakeSniff) {
    return .{
        .allocator = std.testing.allocator,
        .io = std.testing.io,
        .sender = sender,
        .receiver = receiver,
        .local_mac = test_local_mac,
        .local_ip = test_local_ip,
        .timeout_ms = 300,
    };
}

// spec `t005_active_resolves_reply`：发 request、收匹配 reply → 返回对端 MAC
test "t005_active_resolves_reply" {
    const allocator = std.testing.allocator;
    const target = Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const reply_mac = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20 });
    const reply = try arpReplyFrame(allocator, reply_mac, target);
    defer allocator.free(reply);

    var fake_sender = FakeSpoof.init(allocator);
    defer fake_sender.deinit();
    var fake_receiver = FakeSniff.fromFrames(&.{reply});
    var resolver = makeActiveResolver(&fake_sender, &fake_receiver);

    const resolved = resolver.resolveEthernet(.{ .v4 = target });
    try std.testing.expect(resolved != null);
    try std.testing.expect(resolved.?.eql(reply_mac));

    // 发出的 request 帧：广播目的 + ARP 类型 + request + 目标 IP。
    try std.testing.expectEqual(@as(usize, 1), fake_sender.sent.items.len);
    const sent = fake_sender.sent.items[0];
    const broadcast: [6]u8 = @splat(0xff);
    try std.testing.expectEqualSlices(u8, &broadcast, sent[0..6]);
    try std.testing.expectEqual((EthernetType{ .arp = {} }).asU16(), std.mem.readInt(u16, sent[12..14], .big));
    const sent_arp = try ArpPacket.decode(sent[14..]);
    try std.testing.expectEqual(ArpOperation.request, sent_arp.operation);
    try std.testing.expect(sent_arp.sender_protocol.eql(test_local_ip));
    try std.testing.expect(sent_arp.target_protocol.eql(target));
}

// spec `t005_active_skips_unrelated_frames`：非 ARP、他人 reply、request 都跳过
test "t005_active_skips_unrelated_frames" {
    const allocator = std.testing.allocator;
    const target = Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const reply_mac = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20 });

    const zeros: [46]u8 = @splat(0);
    const ipv4_frame = try (EthernetFrame{
        .destination = test_local_mac,
        .source = reply_mac,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, &zeros);
    defer allocator.free(ipv4_frame);
    const foreign = try arpReplyFrame(
        allocator,
        EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x99 }),
        Ipv4Address.fromBytes(.{ 192, 168, 1, 99 }),
    );
    defer allocator.free(foreign);
    const matching = try arpReplyFrame(allocator, reply_mac, target);
    defer allocator.free(matching);

    var fake_sender = FakeSpoof.init(allocator);
    defer fake_sender.deinit();
    var fake_receiver = FakeSniff.fromFrames(&.{ ipv4_frame, foreign, matching });
    var resolver = makeActiveResolver(&fake_sender, &fake_receiver);

    const resolved = resolver.resolveEthernet(.{ .v4 = target });
    try std.testing.expect(resolved != null);
    try std.testing.expect(resolved.?.eql(reply_mac));
}

// spec `t005_active_timeout_unresolved`：限时内无匹配 → null（不报错、不中断）
test "t005_active_timeout_unresolved" {
    var fake_sender = FakeSpoof.init(std.testing.allocator);
    defer fake_sender.deinit();
    var fake_receiver = FakeSniff.fromFrames(&.{});
    var resolver = makeActiveResolver(&fake_sender, &fake_receiver);

    const resolved = resolver.resolveEthernet(.{ .v4 = Ipv4Address.fromBytes(.{ 10, 9, 9, 9 }) });
    try std.testing.expectEqual(@as(?EthernetAddress, null), resolved);
}

// IPv6 主动 ND：发 NS 并按 NA target link-layer 选项解析
test "t005_active_v6_nd_resolves" {
    var fake_sender = FakeSpoof.init(std.testing.allocator);
    defer fake_sender.deinit();
    const local_v6 = Ipv6Address.fromGroups(.{
        0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10,
    });
    const target_v6 = Ipv6Address.fromGroups(.{
        0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x20,
    });
    const reply_mac = EthernetAddress.fromBytes(.{
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20,
    });
    var option = [_]u8{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(option[2..8], &reply_mac.octets);
    const advertisement = nz_net.pkt.Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .solicited = true,
            .override = true,
            .target = target_v6,
            .options = &option,
        } },
    };
    const icmp_bytes = try advertisement.encodeWithIpv6Pseudo(
        std.testing.allocator,
        target_v6,
        local_v6,
    );
    defer std.testing.allocator.free(icmp_bytes);
    const ip_bytes = try (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = target_v6,
        .destination = local_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(std.testing.allocator);
    defer std.testing.allocator.free(ip_bytes);
    const reply = try (EthernetFrame{
        .destination = test_local_mac,
        .source = reply_mac,
        .ether_type = .ipv6,
    }).encodeWithPayload(std.testing.allocator, ip_bytes);
    defer std.testing.allocator.free(reply);
    var fake_receiver = FakeSniff.fromFrames(&.{reply});
    var resolver = makeActiveResolver(&fake_sender, &fake_receiver);
    resolver.local_ipv6 = local_v6;

    const resolved = resolver.resolveEthernet(.{ .v6 = target_v6 });
    try std.testing.expect(resolved != null);
    try std.testing.expect(resolved.?.eql(reply_mac));
    try std.testing.expectEqual(@as(usize, 1), fake_sender.sent.items.len);
    const sent = fake_sender.sent.items[0];
    const sent_eth = try EthernetFrame.decode(sent);
    try std.testing.expect(sent_eth.frame.resolvedEtherType().eql(.ipv6));
    const sent_ip = try nz_net.pkt.Ipv6Packet.decode(sent_eth.payload);
    const sent_icmp = try nz_net.pkt.Icmp6Packet.decode(sent_ip.payload);
    try std.testing.expectEqual(
        nz_net.pkt.Icmp6Type.neighbor_solicitation,
        sent_icmp.kind,
    );
    try std.testing.expect(sent_icmp.message.neighbor_solicitation.target.eql(
        target_v6,
    ));
}

// 端到端：工具壳 + 主动后端 → `ip\teth` 行（resolver 注入路径不变）
test "t005_active_end_to_end_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const allocator = t.ctx.allocator;
    const target = Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const reply_mac = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20 });
    const reply = try arpReplyFrame(allocator, reply_mac, target);

    var fake_sender = FakeSpoof.init(allocator);
    var fake_receiver = FakeSniff.fromFrames(&.{reply});
    var resolver = ActiveArpResolver(FakeSpoof, FakeSniff){
        .allocator = allocator,
        .io = t.ctx.io,
        .sender = &fake_sender,
        .receiver = &fake_receiver,
        .local_mac = test_local_mac,
        .local_ip = test_local_ip,
    };
    const output = try runArpScanWith(&t.ctx, &.{ "-i", "192.168.1.20" }, &resolver, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.168.1.20\taa:bb:cc:dd:ee:20") != null);
}

// 端点选择：样例配置选 Eth0/192.168.1.10；纯环回配置返回 null
test "t005_pick_active_endpoint" {
    const sample = nz_net.net.conf.FakeLocalConfiguration.sample();
    const endpoint = pickActiveEndpoint(sample.devices.devices, sample.ip_addresses).?;
    try std.testing.expectEqualStrings("en0", endpoint.device.real_name);
    try std.testing.expect(endpoint.local_mac.eql(EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 })));
    try std.testing.expect(endpoint.local_ip.eql(Ipv4Address.fromBytes(.{ 192, 168, 1, 10 })));

    const loopback_devices = [_]nz_net.net.Device{.{
        .number = 1,
        .easy_name = "Lo0",
        .real_name = "lo0",
        .hardware_type = .loopback,
        .mtu = 65536,
        .ethernet_address = null,
    }};
    try std.testing.expectEqual(
        @as(?ActiveEndpoint, null),
        pickActiveEndpoint(&loopback_devices, sample.ip_addresses),
    );
}
