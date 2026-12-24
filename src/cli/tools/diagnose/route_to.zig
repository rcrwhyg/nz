//! 工具 6：显示到达某 IP 的路径信息（route-to）。
//!
//! 对照 `spec/netwox/info/006.md` 与 `tools/000006.c`：
//! 五段输出（设备 / 源 IP / 目的 IP / 源 Eth / 目的 Eth）；六者与
//! `--title` 全关则全开（标题也开）。缺字段打印 `unresolved`。
//!
//! 生产后端为本机路由/地址/ARP 表快照（被动，`conf.computeReach`）；
//! 系统查询失败或到达计算失败按「无路由」处理（输出 unresolved），
//! 不落假数据。目的 Eth 的主动 ARP 探测待续（与工具 5 同一库层）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const Reachability = nz_net.net.conf.Reachability;

/// 工具 6 失败。
pub const RouteToError = error{
    /// 参数或目的 IP 解析失败。
    Parse,
} || error{OutOfMemory};

/// 假路由后端：`FakeLocalConfiguration`（测试注入）。
pub const FakeReachProvider = struct {
    /// 配置来源（设备 / IP / ARP / 路由四表）。
    configuration: nz_net.net.conf.FakeLocalConfiguration,

    /// 使用样例配置。
    pub fn sample() FakeReachProvider {
        return .{ .configuration = nz_net.net.conf.FakeLocalConfiguration.sample() };
    }

    /// 计算到达 `destination` 的字段。
    pub fn reach(self: *const FakeReachProvider, destination: IpAddress) nz_net.err.Error!Reachability {
        return self.configuration.reach(destination);
    }

    /// 设备编号 → 易记名（对齐 netwib `deviceeasy`）。
    pub fn deviceName(self: *const FakeReachProvider, number: u32) ?[]const u8 {
        for (self.configuration.devices.devices) |dev| {
            if (dev.number == number) return dev.easy_name;
        }
        return null;
    }
};

/// 系统路由后端（被动快照）。
pub const SystemReachProvider = struct {
    /// 系统配置快照（调用方持有生命周期）。
    snapshot: *nz_net.net.system_inventory.SystemLocalConfiguration,

    /// 计算到达 `destination` 的字段。
    pub fn reach(self: *const SystemReachProvider, destination: IpAddress) nz_net.err.Error!Reachability {
        return self.snapshot.reach(destination);
    }

    /// 设备编号 → 易记名。
    pub fn deviceName(self: *const SystemReachProvider, number: u32) ?[]const u8 {
        for (self.snapshot.devices) |dev| {
            if (dev.number == number) return dev.easy_name;
        }
        return null;
    }
};

/// 系统查询失败时的空后端：恒「无路由」（不落假数据）。
pub const EmptyReachProvider = struct {
    /// 恒未解析。
    pub fn reach(self: *const EmptyReachProvider, destination: IpAddress) nz_net.err.Error!Reachability {
        _ = self;
        _ = destination;
        return Reachability.makeUnresolved();
    }

    /// 恒未找到。
    pub fn deviceName(self: *const EmptyReachProvider, number: u32) ?[]const u8 {
        _ = self;
        _ = number;
        return null;
    }
};

/// 显示开关（解析后；全关表示全开）。
const DisplayFlags = struct {
    title: bool,
    device: bool,
    source_ip: bool,
    destination_ip: bool,
    source_ethernet: bool,
    destination_ethernet: bool,

    fn fromParsed(values: *const nz_arg.ParsedArgs) DisplayFlags {
        return .{
            .title = values.getBool('t') == true,
            .device = values.getBool('d') == true,
            .source_ip = values.getBool('i') == true,
            .destination_ip = values.getBool('I') == true,
            .source_ethernet = values.getBool('e') == true,
            .destination_ethernet = values.getBool('E') == true,
        };
    }

    /// 六者全关则全开（含标题，对齐原版）。
    fn effective(self: DisplayFlags) DisplayFlags {
        if (self.title or self.device or self.source_ip or self.destination_ip or
            self.source_ethernet or self.destination_ethernet)
        {
            return self;
        }
        return .{
            .title = true,
            .device = true,
            .source_ip = true,
            .destination_ip = true,
            .source_ethernet = true,
            .destination_ethernet = true,
        };
    }
};

/// 默认入口：系统配置快照；查询失败按「无路由」处理。
pub fn runRouteTo(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) RouteToError![]u8 {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io) catch {
        var empty = EmptyReachProvider{};
        return runRouteToWith(ctx, tool_arguments, &empty, failure);
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    var provider = SystemReachProvider{ .snapshot = snapshot };
    return runRouteToWith(ctx, tool_arguments, &provider, failure);
}

/// 注入路由后端运行（测试与未来的主动探测后端都走这里）。
pub fn runRouteToWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    provider: anytype,
    failure: ?*Fail,
) RouteToError![]u8 {
    const schema = tool_schemas.tool6Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RouteToError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const ip_text = values.getString('q').?;
            const destination = IpAddress.parse(ip_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{ .field = "ip", .value = ip_text },
                    };
                }
                return RouteToError.Parse;
            };
            const flags = DisplayFlags.fromParsed(values).effective();
            // 到达计算失败与「无路由」同义：输出 unresolved（对齐原版）。
            const reach = provider.reach(destination) catch Reachability.makeUnresolved();
            return renderLines(ctx.allocator, flags, destination, reach, provider);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(6).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -q|--ip          destination IP (required)");
    try buf.writeAll("\n  -t|--title       display titles");
    try buf.writeAll("\n  -d|--device      obtain device");
    try buf.writeAll("\n  -i|--src-ip      obtain source IP");
    try buf.writeAll("\n  -I|--dst-ip      display destination IP");
    try buf.writeAll("\n  -e|--src-eth     obtain source Eth");
    try buf.writeAll("\n  -E|--dst-eth     obtain destination Eth");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

/// 按开关逐行渲染；标题列宽对齐原版（值从第 19 列起）。
fn renderLines(
    allocator: std.mem.Allocator,
    flags: DisplayFlags,
    destination: IpAddress,
    reach: Reachability,
    provider: anytype,
) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();

    // 本机路由对齐 netwib `ROUTELOCALDEV`：只报设备，源字段与 Eth 不报。
    const source_ip = if (reach.local_device) null else reach.source_ip;
    const source_ethernet = if (reach.local_device) null else reach.source_ethernet;
    const destination_ethernet = if (reach.local_device) null else reach.destination_ethernet;

    if (flags.device) {
        if (flags.title) try buf.writeAll("Device:           ");
        const name = if (reach.device_number) |number|
            provider.deviceName(number)
        else
            null;
        if (name) |text| {
            try buf.print("{s}\n", .{text});
        } else {
            try buf.writeAll("unresolved\n");
        }
    }
    if (flags.source_ip) {
        if (flags.title) try buf.writeAll("Source IP:        ");
        try writeIpLine(allocator, &buf, source_ip);
    }
    if (flags.destination_ip) {
        if (flags.title) try buf.writeAll("Destination IP:   ");
        try writeIpLine(allocator, &buf, destination);
    }
    if (flags.source_ethernet) {
        if (flags.title) try buf.writeAll("Source Eth:       ");
        try writeEthernetLine(allocator, &buf, source_ethernet);
    }
    if (flags.destination_ethernet) {
        if (flags.title) try buf.writeAll("Destination Eth:  ");
        try writeEthernetLine(allocator, &buf, destination_ethernet);
    }
    return buf.toOwned();
}

fn writeIpLine(allocator: std.mem.Allocator, buf: *memfmt.Buf, address: ?IpAddress) !void {
    if (address) |value| {
        const text = try value.textAlloc(allocator);
        defer allocator.free(text);
        try buf.print("{s}\n", .{text});
    } else {
        try buf.writeAll("unresolved\n");
    }
}

fn writeEthernetLine(
    allocator: std.mem.Allocator,
    buf: *memfmt.Buf,
    address: ?nz_net.net.EthernetAddress,
) !void {
    if (address) |value| {
        const text = try value.textAlloc(allocator);
        defer allocator.free(text);
        try buf.print("{s}\n", .{text});
    } else {
        try buf.writeAll("unresolved\n");
    }
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn backend() FakeReachProvider {
    return FakeReachProvider.sample();
}

// spec `t006_help_parses`：必填目的 IP
test "t006_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runRouteToWith(&t.ctx, &.{"--help"}, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "title") != null);
}

// spec `t006_all_off_prints_all`：只给 `-q` 时含全部标题与值
test "t006_all_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runRouteToWith(&t.ctx, &.{ "-q", "192.168.1.20" }, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Device:           Eth0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Source IP:        192.168.1.10\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Destination IP:   192.168.1.20\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Source Eth:       aa:bb:cc:dd:ee:01\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Destination Eth:  11:22:33:44:55:20\n") != null);
}

// spec `t006_dst_ip_always_if_requested`：`--dst-ip` 打出查询地址
test "t006_dst_ip_always_if_requested" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runRouteToWith(&t.ctx, &.{ "-I", "-q", "192.168.1.20" }, &b, null);
    try std.testing.expectEqualStrings("192.168.1.20\n", output);
    try std.testing.expect(std.mem.indexOf(u8, output, "Device") == null);
}

// spec `t006_unresolved_when_no_route`：假表无路由时设备/源为 unresolved
test "t006_unresolved_when_no_route" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const empty_routes = [_]nz_net.net.conf.Route{};
    const empty_arp = [_]nz_net.net.conf.ArpEntry{};
    const empty_ips = [_]nz_net.net.conf.IpOnDevice{};
    var provider = FakeReachProvider{ .configuration = .{
        .devices = nz_net.net.FakeDeviceInventory.sample(),
        .ip_addresses = &empty_ips,
        .arp_entries = &empty_arp,
        .routes = &empty_routes,
    } };
    const output = try runRouteToWith(&t.ctx, &.{ "-q", "10.9.9.9" }, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Device:           unresolved\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Source IP:        unresolved\n") != null);
    // 目的 IP 恒有值。
    try std.testing.expect(std.mem.indexOf(u8, output, "Destination IP:   10.9.9.9\n") != null);
}

// 无效目的 IP 报参数错误且带上下文
test "t006_invalid_ip_fails_with_context" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const b = backend();
    const result = runRouteToWith(&t.ctx, &.{ "-q", "not-an-ip" }, &b, &failure);
    try std.testing.expectError(RouteToError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "not-an-ip") != null);
}

// 本机路由对齐 `ROUTELOCALDEV`：只报设备（原版同款）
test "t006_local_device_shows_device_only" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local_ips = [_]nz_net.net.conf.IpOnDevice{.{
        .device_number = 2,
        .address = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) },
        .netmask = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 255, 0, 0, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    }};
    const local_routes = [_]nz_net.net.conf.Route{.{
        .device_number = 2,
        .destination = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) },
        .netmask = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 255, 255, 255, 255 }) },
        .source = .local,
        .gateway = null,
        .metric = 0,
    }};
    const empty_arp = [_]nz_net.net.conf.ArpEntry{};
    var provider = FakeReachProvider{ .configuration = .{
        .devices = nz_net.net.FakeDeviceInventory.sample(),
        .ip_addresses = &local_ips,
        .arp_entries = &empty_arp,
        .routes = &local_routes,
    } };
    const output = try runRouteToWith(&t.ctx, &.{ "-q", "127.0.0.1" }, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Device:           Lo0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Source IP:        unresolved\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Destination IP:   127.0.0.1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Source Eth:       unresolved\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Destination Eth:  unresolved\n") != null);
}
