//! 工具 5：对 IP 列表逐个解析 Ethernet 地址（arp-scan）。
//!
//! 对照 `spec/netwox/info/005.md` 与 `tools/000005.c`。
//!
//! 解析后端按决策协议（方案 C，2026-12-08）分层：本任务交付工具壳与
//! 注入式解析器，生产 resolver v1 为**被动**查询系统 ARP 表
//! （Linux `/proc/net/arp`）；主动 ARP 请求/ND 探测依赖库能力
//! （pkt ARP 编解码 + 原始套接字收发层），已立项为独立库任务，
//! 落地前真机冷表项会显示 unresolved——此差距记入 spec 非目标与
//! doc/gaps。与工具 1 的差异：查询失败按「表为空」处理而非回落
//! 假表，避免把假 ARP 结果当真输出误导。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const EthernetAddress = nz_net.net.EthernetAddress;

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

/// 默认入口：真系统 ARP 表优先，查询失败按空表处理。
pub fn runArpScan(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) ArpScanError![]u8 {
    if (nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io)) |snapshot| {
        var resolver = SystemArpResolver{ .snapshot = snapshot };
        defer {
            snapshot.deinit();
            ctx.allocator.destroy(snapshot);
        }
        return runArpScanWith(ctx, tool_arguments, &resolver, failure);
    } else |_| {
        var empty = EmptyArpResolver{};
        return runArpScanWith(ctx, tool_arguments, &empty, failure);
    }
}

/// 注入解析后端（测试与未来的主动探测后端都走这里）。
pub fn runArpScanWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    failure: ?*Fail,
) ArpScanError![]u8 {
    const schema = tool_schemas.tool5Schema();
    const outcome = nz_arg.parse(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ArpScanError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            // required 由 schema 在 parse 内校验；未设不可能走到这里。
            const ips_text = values.getString('i').?;
            var address_set = nz_net.net.ip_set.IpAddressSet.parse(ctx.allocator, ips_text) catch {
                if (failure) |f| f.setText("invalid ips: {s}", .{ips_text});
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

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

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
    var failure: cli_mod.Fail = .{};
    const b = backend();
    const result = runArpScanWith(&t.ctx, &.{}, &b, &failure);
    try std.testing.expectError(ArpScanError.Parse, result);
    try std.testing.expect(std.mem.indexOf(u8, failure.message(), "ips") != null);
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
    var failure: cli_mod.Fail = .{};
    const b = backend();
    const result = runArpScanWith(&t.ctx, &.{ "-i", "not-an-ip" }, &b, &failure);
    try std.testing.expectError(ArpScanError.Parse, result);
    try std.testing.expect(std.mem.indexOf(u8, failure.message(), "not-an-ip") != null);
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
