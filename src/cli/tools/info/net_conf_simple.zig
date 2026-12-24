//! 工具 169：易解析的本机网络配置（net-conf-simple）。
//!
//! 对照 `spec/netwox/info/169.md` 与 `tools/000169.c`：每个本机 IP 一行、
//! 三列——易记设备名、IP、Ethernet；非以太（或以太网卡无 MAC）第三列
//! 为字面 `notether`。无 ARP/路由块。系统查询失败按空输出处理，
//! 不落假数据（本工具面向脚本解析，假行会被当真）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Device = nz_net.net.Device;

/// 工具 169 失败。
pub const NetConfSimpleError = error{
    /// 参数解析失败。
    Parse,
    /// 配置读取失败。
    Query,
} || error{OutOfMemory};

/// 系统查询失败时的空配置：零行输出。
pub const EmptyLocalConfiguration = struct {
    /// 空设备表。
    pub fn listDevices(self: *const EmptyLocalConfiguration, allocator: std.mem.Allocator) ![]const Device {
        _ = self;
        _ = allocator;
        return &[_]Device{};
    }

    /// 空 IP 表。
    pub fn listIpAddresses(
        self: *const EmptyLocalConfiguration,
        allocator: std.mem.Allocator,
    ) ![]const nz_net.net.conf.IpOnDevice {
        _ = self;
        _ = allocator;
        return &[_]nz_net.net.conf.IpOnDevice{};
    }
};

/// 默认入口：系统配置快照；查询失败按空输出处理。
pub fn runNetConfSimple(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) NetConfSimpleError![]u8 {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io) catch {
        var empty = EmptyLocalConfiguration{};
        return runNetConfSimpleWith(ctx, tool_arguments, &empty, failure);
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    return runNetConfSimpleWith(ctx, tool_arguments, snapshot, failure);
}

/// 注入配置后端运行（测试走假表）。
pub fn runNetConfSimpleWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    configuration: anytype,
    failure: ?*Fail,
) NetConfSimpleError![]u8 {
    const schema = tool_schemas.tool169Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return NetConfSimpleError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => return renderLines(ctx.allocator, configuration),
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(169).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n(no options)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

/// 按设备顺序逐 IP 输出 `<easy> <ip> <eth|notether>`。
fn renderLines(allocator: std.mem.Allocator, configuration: anytype) NetConfSimpleError![]u8 {
    const devices = configuration.listDevices(allocator) catch {
        return NetConfSimpleError.Query;
    };
    const ip_addresses = configuration.listIpAddresses(allocator) catch {
        return NetConfSimpleError.Query;
    };
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    for (devices) |dev| {
        for (ip_addresses) |entry| {
            if (entry.device_number != dev.number) continue;
            const ip_text = try entry.address.textAlloc(allocator);
            defer allocator.free(ip_text);
            if (dev.hardware_type == .ethernet) {
                if (dev.ethernet_address) |mac| {
                    const mac_text = try mac.textAlloc(allocator);
                    defer allocator.free(mac_text);
                    try buf.print("{s} {s} {s}\n", .{ dev.easy_name, ip_text, mac_text });
                    continue;
                }
            }
            try buf.print("{s} {s} notether\n", .{ dev.easy_name, ip_text });
        }
    }
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn backend() nz_net.net.conf.FakeLocalConfiguration {
    return nz_net.net.conf.FakeLocalConfiguration.sample();
}

// spec `t169_help_parses`
test "t169_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runNetConfSimpleWith(&t.ctx, &.{"--help"}, &b, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "nz 169") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "no options") != null);
}

// spec `t169_ether_line_three_fields`：能拆出设备名、IP、MAC
test "t169_ether_line_three_fields" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backend();
    const output = try runNetConfSimpleWith(&t.ctx, &.{}, &b, null);
    try std.testing.expectEqualStrings("Eth0 192.168.1.10 aa:bb:cc:dd:ee:01\n", output);
}

// spec `t169_non_ether_literal`：非以太网卡第三列为 `notether`
test "t169_non_ether_literal" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const loopback_ips = [_]nz_net.net.conf.IpOnDevice{.{
        .device_number = 2,
        .address = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) },
        .netmask = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 255, 0, 0, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    }};
    var b = nz_net.net.conf.FakeLocalConfiguration{
        .devices = nz_net.net.FakeDeviceInventory.sample(),
        .ip_addresses = &loopback_ips,
        .arp_entries = &[_]nz_net.net.conf.ArpEntry{},
        .routes = &[_]nz_net.net.conf.Route{},
    };
    const output = try runNetConfSimpleWith(&t.ctx, &.{}, &b, null);
    try std.testing.expectEqualStrings("Lo0 127.0.0.1 notether\n", output);
}

// 以太网卡缺 MAC（如 utun 类接口被标 ether）按 notether 处理
test "t169_ether_without_mac_is_notether" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const macless_devices = [_]nz_net.net.Device{.{
        .number = 1,
        .easy_name = "Eth0",
        .real_name = "utun0",
        .hardware_type = .ethernet,
        .mtu = 1500,
        .ethernet_address = null,
    }};
    const ips = [_]nz_net.net.conf.IpOnDevice{.{
        .device_number = 1,
        .address = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) },
        .netmask = .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    }};
    var b = nz_net.net.conf.FakeLocalConfiguration{
        .devices = .{ .devices = &macless_devices },
        .ip_addresses = &ips,
        .arp_entries = &[_]nz_net.net.conf.ArpEntry{},
        .routes = &[_]nz_net.net.conf.Route{},
    };
    const output = try runNetConfSimpleWith(&t.ctx, &.{}, &b, null);
    try std.testing.expectEqualStrings("Eth0 192.168.1.10 notether\n", output);
}

// 系统查询失败路径：空配置 → 零行输出
test "t169_empty_configuration_zero_lines" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var empty = EmptyLocalConfiguration{};
    const output = try runNetConfSimpleWith(&t.ctx, &.{}, &empty, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}
