//! 本机网络配置：IP / ARP / 路由 / 到达。
//!
//! 对照 `spec/netwib/net-conf.md` 与 netwib `net/{conf,confip,confarp,confrout}.h`。
//! 默认测试走 [`FakeLocalConfiguration`]；真读取见 [`system_inventory`]。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("ethernet.zig");
const device = @import("device.zig");
const ip = @import("ip.zig");

pub const EthernetAddress = ethernet.EthernetAddress;
pub const IpAddress = ip.IpAddress;
pub const Device = device.Device;

/// 网卡上的一条 IP 配置。
pub const IpOnDevice = struct {
    /// 所属网卡编号。
    device_number: u32,
    /// 地址。
    address: IpAddress,
    /// 掩码（IPv4 为点分掩码语义；IPv6 用前缀长度编码进同字段时由调用方约定）。
    netmask: IpAddress,
    /// 是否 PPP。
    is_ppp: bool,
    /// PPP 对端；非 PPP 时为 null。
    ppp_peer: ?IpAddress,
};

/// ARP / neighbor 表项（IPv4 与 IPv6 同一表）。
pub const ArpEntry = struct {
    /// 网卡编号。
    device_number: u32,
    /// Ethernet 地址。
    ethernet_address: EthernetAddress,
    /// IP。
    ip: IpAddress,
};

/// 路由源：具体地址或本机（`local`）。
pub const RouteSource = union(enum) {
    /// 源地址为 `local`（对照工具 1 展示）。
    local,
    /// 显式源 IP。
    address: IpAddress,
};

/// 一条路由。
pub const Route = struct {
    /// 出接口编号。
    device_number: u32,
    /// 目的网络。
    destination: IpAddress,
    /// 掩码。
    netmask: IpAddress,
    /// 源。
    source: RouteSource,
    /// 网关；直连为本机网段时为 null。
    gateway: ?IpAddress,
    /// 度量。
    metric: u32,
};

/// 到达解析结果（工具 6 / 工具 0 `--conf` 字段）。
pub const Reachability = struct {
    /// 出接口编号；未解析时为 null。
    device_number: ?u32,
    /// 源 IP；未解析时为 null。
    source_ip: ?IpAddress,
    /// 源 MAC；非以太或未解析时为 null。
    source_ethernet: ?EthernetAddress,
    /// 目的 MAC（本网段为对端；跨网段为网关）；未解析时为 null。
    destination_ethernet: ?EthernetAddress,
    /// 无匹配路由或字段缺失时为 `true`（不崩溃）。
    unresolved: bool,
    /// 匹配到本机路由（源未指定且无网关）；对齐 netwib
    /// `ROUTELOCALDEV`：工具 6 仅报设备，不报源字段。
    local_device: bool = false,

    /// 构造「未解析」结果。
    pub fn makeUnresolved() Reachability {
        return .{
            .device_number = null,
            .source_ip = null,
            .source_ethernet = null,
            .destination_ethernet = null,
            .unresolved = true,
        };
    }

    /// 字段级相等（对照 Rust derive PartialEq）。
    pub fn eql(self: Reachability, other: Reachability) bool {
        if (self.unresolved != other.unresolved) return false;
        if (!optionalU32Eql(self.device_number, other.device_number)) return false;
        if (!optionalAddressEql(self.source_ip, other.source_ip)) return false;
        if (!optionalEthernetEql(self.source_ethernet, other.source_ethernet)) return false;
        if (!optionalEthernetEql(self.destination_ethernet, other.destination_ethernet)) return false;
        return true;
    }
};

fn optionalU32Eql(left: ?u32, right: ?u32) bool {
    if (left == null and right == null) return true;
    if (left == null or right == null) return false;
    return left.? == right.?;
}

fn optionalAddressEql(left: ?IpAddress, right: ?IpAddress) bool {
    if (left == null and right == null) return true;
    if (left == null or right == null) return false;
    return left.?.eql(right.?);
}

fn optionalEthernetEql(left: ?EthernetAddress, right: ?EthernetAddress) bool {
    if (left == null and right == null) return true;
    if (left == null or right == null) return false;
    return left.?.eql(right.?);
}

/// 测试用假配置表（四表齐全）。
pub const FakeLocalConfiguration = struct {
    devices: device.FakeDeviceInventory,
    ip_addresses: []const IpOnDevice,
    arp_entries: []const ArpEntry,
    routes: []const Route,

    /// 样例四表齐全（spec `conf_fake_lists_four_tables`）。
    pub fn sample() FakeLocalConfiguration {
        return .{
            .devices = device.FakeDeviceInventory.sample(),
            .ip_addresses = &sample_ip_addresses,
            .arp_entries = &sample_arp_entries,
            .routes = &sample_routes,
        };
    }

    /// 列出本机网卡。
    pub fn listDevices(self: *const FakeLocalConfiguration, allocator: std.mem.Allocator) ![]const Device {
        return self.devices.listDevices(allocator);
    }

    /// 列出 IP 配置。
    pub fn listIpAddresses(self: *const FakeLocalConfiguration, allocator: std.mem.Allocator) ![]const IpOnDevice {
        return allocator.dupe(IpOnDevice, self.ip_addresses);
    }

    /// 列出 ARP / neighbor。
    pub fn listArpEntries(self: *const FakeLocalConfiguration, allocator: std.mem.Allocator) ![]const ArpEntry {
        return allocator.dupe(ArpEntry, self.arp_entries);
    }

    /// 列出路由。
    pub fn listRoutes(self: *const FakeLocalConfiguration, allocator: std.mem.Allocator) ![]const Route {
        return allocator.dupe(Route, self.routes);
    }

    /// 计算到达 `destination` 的出接口与地址字段；无路由时返回未解析结果。
    pub fn reach(self: *const FakeLocalConfiguration, destination: IpAddress) !Reachability {
        return computeReach(
            self.devices.devices,
            self.ip_addresses,
            self.arp_entries,
            self.routes,
            destination,
        );
    }
};

/// 样例表：容器级常量（comptime 求值，静态存储），切片可安全跨函数返回。
const sample_ip_addresses = [_]IpOnDevice{
    .{
        .device_number = 1,
        .address = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) },
        .netmask = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    },
};

const sample_arp_entries = [_]ArpEntry{
    .{
        .device_number = 1,
        .ethernet_address = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }),
        .ip = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) },
    },
    .{
        .device_number = 1,
        .ethernet_address = EthernetAddress.fromBytes(.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 }),
        .ip = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 1 }) },
    },
    .{
        .device_number = 1,
        .ethernet_address = EthernetAddress.fromBytes(.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x20 }),
        .ip = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }) },
    },
};

const sample_routes = [_]Route{
    .{
        .device_number = 1,
        .destination = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 0 }) },
        .netmask = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
        .source = .{ .address = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) } },
        .gateway = null,
        .metric = 0,
    },
    .{
        .device_number = 1,
        .destination = IpAddress{ .v4 = ip.Ipv4Address.unspecified() },
        .netmask = IpAddress{ .v4 = ip.Ipv4Address.unspecified() },
        .source = .{ .address = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) } },
        .gateway = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 1 }) },
        .metric = 1,
    },
};

/// 通用到达计算：设备表 + IP/ARP/路由表 → Reachability（fake 与 system 后端共用）。
pub fn computeReach(
    devices: []const Device,
    ip_addresses: []const IpOnDevice,
    arp_entries: []const ArpEntry,
    routes: []const Route,
    destination: IpAddress,
) !Reachability {
    const route = selectRoute(routes, destination) orelse return Reachability.makeUnresolved();

    var source_ip: ?IpAddress = null;
    switch (route.source) {
        .address => |address| source_ip = address,
        .local => {
            for (ip_addresses) |entry| {
                if (entry.device_number == route.device_number) {
                    source_ip = entry.address;
                    break;
                }
            }
        },
    }

    var source_ethernet: ?EthernetAddress = null;
    for (devices) |dev| {
        if (dev.number == route.device_number) {
            source_ethernet = dev.ethernet_address;
            break;
        }
    }

    const arp_target = route.gateway orelse destination;
    const destination_ethernet = lookupArp(arp_entries, route.device_number, arp_target);

    const unresolved = source_ip == null;
    const local_device = switch (route.source) {
        .local => route.gateway == null,
        .address => false,
    };
    return .{
        .device_number = route.device_number,
        .source_ip = source_ip,
        .source_ethernet = source_ethernet,
        .destination_ethernet = destination_ethernet,
        .unresolved = unresolved,
        .local_device = local_device,
    };
}

/// 按最长前缀匹配选择路由。
pub fn selectRoute(routes: []const Route, destination: IpAddress) ?*const Route {
    var best: ?*const Route = null;
    var best_prefix: u32 = 0;
    for (routes) |*route| {
        if (!routeMatches(route, destination)) continue;
        const prefix = prefixLength(route.netmask);
        if (best == null or prefix > best_prefix) {
            best = route;
            best_prefix = prefix;
        }
    }
    return best;
}

fn routeMatches(route: *const Route, destination: IpAddress) bool {
    if (route.destination == .v4 and route.netmask == .v4 and destination == .v4) {
        const network_bits = route.destination.v4.toU32();
        const mask_bits = route.netmask.v4.toU32();
        const target_bits = destination.v4.toU32();
        return (target_bits & mask_bits) == (network_bits & mask_bits);
    }
    if (route.destination == .v6 and route.netmask == .v6 and destination == .v6) {
        const network_bits = route.destination.v6.toU128();
        const mask_bits = route.netmask.v6.toU128();
        const target_bits = destination.v6.toU128();
        return (target_bits & mask_bits) == (network_bits & mask_bits);
    }
    return false;
}

fn prefixLength(netmask: IpAddress) u32 {
    return switch (netmask) {
        .v4 => |mask| @popCount(mask.toU32()),
        .v6 => |mask| @popCount(mask.toU128()),
    };
}

/// 在 ARP 表中查找 `device_number` + `ip` 对应的 Ethernet 地址。
pub fn lookupArp(entries: []const ArpEntry, device_number: u32, address: IpAddress) ?EthernetAddress {
    for (entries) |entry| {
        if (entry.device_number == device_number and entry.ip.eql(address)) {
            return entry.ethernet_address;
        }
    }
    return null;
}

test "conf_fake_lists_four_tables" {
    const allocator = std.testing.allocator;
    const configuration = FakeLocalConfiguration.sample();
    const devices = try configuration.listDevices(allocator);
    defer allocator.free(devices);
    const ips = try configuration.listIpAddresses(allocator);
    defer allocator.free(ips);
    const arp = try configuration.listArpEntries(allocator);
    defer allocator.free(arp);
    const routes = try configuration.listRoutes(allocator);
    defer allocator.free(routes);

    var has_ethernet = false;
    for (devices) |dev| {
        if (dev.hardware_type == .ethernet) has_ethernet = true;
    }
    try std.testing.expect(has_ethernet);
    try std.testing.expect(ips.len > 0);
    try std.testing.expect(arp.len > 0);
    try std.testing.expect(routes.len > 0);
    try std.testing.expect(ips[0].address.isV4());
    try std.testing.expect(routes[0].device_number == 1);
}

test "conf_reach_local_subnet" {
    const configuration = FakeLocalConfiguration.sample();
    const reach = try configuration.reach(
        .{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }) },
    );
    try std.testing.expect(!reach.unresolved);
    try std.testing.expectEqual(@as(?u32, 1), reach.device_number);
    try std.testing.expect(reach.source_ip.?.eql(
        .{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) },
    ));

    const expected_dst = EthernetAddress.fromBytes(.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x20 });
    try std.testing.expect(reach.destination_ethernet.?.eql(expected_dst));
}

test "conf_reach_via_gw_sets_dst_eth" {
    const configuration = FakeLocalConfiguration.sample();
    const reach = try configuration.reach(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 8, 8, 8, 8 }) });
    try std.testing.expect(!reach.unresolved);
    const expected_dst = EthernetAddress.fromBytes(.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 });
    try std.testing.expect(reach.destination_ethernet.?.eql(expected_dst));
}

test "conf_reach_missing_is_unresolved" {
    const configuration = FakeLocalConfiguration{
        .devices = device.FakeDeviceInventory.empty(),
        .ip_addresses = &[_]IpOnDevice{},
        .arp_entries = &[_]ArpEntry{},
        .routes = &[_]Route{},
    };
    const reach = try configuration.reach(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) });
    try std.testing.expect(reach.eql(Reachability.makeUnresolved()));
    try std.testing.expect(reach.unresolved);
}

test "conf_real_ignored_in_ci" {
    const configuration = FakeLocalConfiguration.sample();
    const routes = try configuration.listRoutes(std.testing.allocator);
    defer std.testing.allocator.free(routes);
}
