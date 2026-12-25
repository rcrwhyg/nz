//! 真系统本机配置。
//!
//! 对照 `spec/netwib/net-conf.md`：接口与 IP 枚举在 Linux 走
//! **netlink 裸 syscall**（`netlink_inventory.zig`，零 libc），macOS 走
//! libc `getifaddrs`（Apple 不保证裸 syscall ABI，libc 仅此处保留，
//! 见 `doc/syscall-surface.md`）；Linux 再读 `/proc/net/{arp,route}`，
//! 其它平台从接口前缀推导直连路由。不依赖 root；失败返回
//! `err.Error.System`。
//! Zig 0.17 移除了 `@cImport`，故 `struct ifaddrs` / sockaddr 布局手写声明：
//! 地址字节按固定偏移读取（sin_addr @4、sin6_addr @8，BSD 与 Linux 一致），
//! sa_family 宽度差异（BSD 1 字节带 sa_len 前缀、Linux 2 字节）按平台分支。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const ethernet = @import("ethernet.zig");
const device = @import("device.zig");
const ip = @import("ip.zig");
const conf = @import("conf.zig");
const netlink = @import("netlink_inventory.zig");

comptime {
    // 锚定引用：socket 枚举仅在 Linux 分支被引用，macOS 上文件本不会
    // 被分析、其纯解析测试也不会进测试集（CI 实证 87 vs 93）。此引用
    // 保证 netlink_inventory 的解析测试在全平台收集执行。
    _ = netlink;
}

pub const EthernetAddress = ethernet.EthernetAddress;
pub const IpAddress = ip.IpAddress;
pub const Device = device.Device;
pub const HardwareType = device.HardwareType;
pub const IpOnDevice = conf.IpOnDevice;
pub const ArpEntry = conf.ArpEntry;
pub const Route = conf.Route;
pub const RouteSource = conf.RouteSource;
pub const Reachability = conf.Reachability;

/// libc `struct ifaddrs`（ifaddrs(3)：7 字段 C 布局）。
const Ifaddrs = extern struct {
    ifa_next: ?*Ifaddrs,
    ifa_name: ?[*:0]u8,
    ifa_flags: c_uint,
    ifa_addr: ?*const anyopaque,
    ifa_netmask: ?*const anyopaque,
    ifa_ifu: ?*const anyopaque,
    ifa_data: ?*anyopaque,
};

extern "c" fn getifaddrs(ifap: *?*Ifaddrs) c_int;
extern "c" fn freeifaddrs(ifa: ?*Ifaddrs) void;

const AF_INET: u32 = 2;
const AF_INET6: u32 = if (builtin.target.os.tag == .linux) 10 else 30;
const AF_LINK: u32 = 18;
const IFT_ETHER: u8 = 0x6;
const IFT_PPP: u8 = 0x17;
const IFT_LOOP: u8 = 0x18;
const IFF_LOOPBACK: c_uint = 0x8;

fn isBsdLayout() bool {
    // BSD 系 sockaddr 以 1 字节 sa_len 开头，family 在第 2 字节。
    return builtin.target.os.tag != .linux;
}

fn sockaddrFamily(sa: *const anyopaque) u32 {
    const bytes: [*]const u8 = @ptrCast(sa);
    if (comptime isBsdLayout()) return bytes[1];
    return @as(u32, bytes[0]) | (@as(u32, bytes[1]) << 8);
}

fn ipv4AddressBytes(sa: *const anyopaque) [4]u8 {
    const bytes: [*]const u8 = @ptrCast(sa);
    return bytes[4..8].*;
}

fn ipv6AddressBytes(sa: *const anyopaque) [16]u8 {
    const bytes: [*]const u8 = @ptrCast(sa);
    return bytes[8..24].*;
}

/// 一次查询得到的本机四表快照（字段由本结构持有，用 `deinit` 释放）。
pub const SystemLocalConfiguration = struct {
    arena: std.heap.ArenaAllocator,
    devices: []const Device,
    ip_addresses: []const IpOnDevice,
    arp_entries: []const ArpEntry,
    routes: []const Route,

    /// 释放快照内存。
    pub fn deinit(self: *SystemLocalConfiguration) void {
        self.arena.deinit();
    }

    /// 读取本机网卡、IP、ARP、路由。
    ///
    /// 枚举接口失败，或平台路由/ARP 解析失败时返回 `err.Error.System`。
    pub fn query(gpa: std.mem.Allocator, io: std.Io) err.Error!*SystemLocalConfiguration {
        const snapshot = gpa.create(SystemLocalConfiguration) catch return err.Error.System;
        errdefer gpa.destroy(snapshot);
        snapshot.arena = std.heap.ArenaAllocator.init(gpa);
        errdefer snapshot.arena.deinit();
        const allocator = snapshot.arena.allocator();

        // 接口与 IP：Linux 走 netlink 裸 syscall（零 libc）；macOS 走 libc
        // getifaddrs。两路统一产出：names（字典序）→ devices（按序编号）、
        // ip_addresses（含掩码）。
        var names: std.ArrayList([]const u8) = .empty;
        var devices_list: std.ArrayList(Device) = .empty;
        var ip_addresses: std.ArrayList(IpOnDevice) = .empty;

        if (comptime builtin.target.os.tag == .linux) {
            const inventory = netlink.enumerate(allocator) catch return err.Error.System;
            // 按名字字典序编号，与 getifaddrs 路径的编号规则一致。
            std.mem.sort(netlink.Link, inventory.links, {}, struct {
                fn lessThan(_: void, left: netlink.Link, right: netlink.Link) bool {
                    return std.mem.order(u8, left.name, right.name) == .lt;
                }
            }.lessThan);
            for (inventory.links) |link| {
                const hardware_type: HardwareType = if (link.is_loopback) .loopback else .ethernet;
                names.append(allocator, link.name) catch return err.Error.System;
                devices_list.append(allocator, .{
                    .number = @intCast(devices_list.items.len + 1),
                    .easy_name = easyNameFor(allocator, link.name, hardware_type) catch return err.Error.System,
                    .real_name = link.name,
                    .hardware_type = hardware_type,
                    .mtu = link.mtu orelse if (link.is_loopback) 65536 else 1500,
                    .ethernet_address = if (link.mac) |mac_bytes| ethernet.EthernetAddress.fromBytes(mac_bytes) else null,
                }) catch return err.Error.System;
            }
            for (inventory.addresses) |entry| {
                const device_number = linkIndexToDeviceNumber(inventory.links, entry.index) orelse continue;
                const netmask = netlink.prefixlenToNetmask(entry.address, entry.prefixlen) orelse continue;
                ip_addresses.append(allocator, .{
                    .device_number = device_number,
                    .address = entry.address,
                    .netmask = netmask,
                    .is_ppp = false,
                    .ppp_peer = null,
                }) catch return err.Error.System;
            }
        } else if (comptime builtin.target.os.tag == .macos) {
            var ifap: ?*Ifaddrs = null;
            if (getifaddrs(&ifap) != 0) return err.Error.System;
            defer freeifaddrs(ifap);

            // 第一遍：唯一接口名（排序去重），编号按字典序从 1 起。
            var iterator: ?*Ifaddrs = ifap;
            while (iterator) |ifaddrs_entry| : (iterator = ifaddrs_entry.ifa_next) {
                const name = ifaddrs_entry.ifa_name orelse continue;
                const name_text = std.mem.span(name);
                var exists = false;
                for (names.items) |existing| {
                    if (std.mem.eql(u8, existing, name_text)) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    const owned = allocator.dupe(u8, name_text) catch return err.Error.System;
                    names.append(allocator, owned) catch return err.Error.System;
                }
            }
            std.mem.sort([]const u8, names.items, {}, struct {
                fn lessThan(_: void, left: []const u8, right: []const u8) bool {
                    return std.mem.order(u8, left, right) == .lt;
                }
            }.lessThan);

            for (names.items) |name| {
                const is_loopback = anyInterfaceLoopback(ifap.?, name);
                const link_info = macInterfaceInfo(ifap, name, is_loopback);
                devices_list.append(allocator, .{
                    .number = @intCast(devices_list.items.len + 1),
                    .easy_name = easyNameFor(allocator, name, link_info.hardware_type) catch return err.Error.System,
                    .real_name = name,
                    .hardware_type = link_info.hardware_type,
                    .mtu = if (is_loopback) 65536 else 1500,
                    .ethernet_address = link_info.ethernet_address,
                }) catch return err.Error.System;
            }

            // 第二遍：IP 配置。
            iterator = ifap;
            while (iterator) |ifaddrs_entry| : (iterator = ifaddrs_entry.ifa_next) {
                const name = ifaddrs_entry.ifa_name orelse continue;
                const sa = ifaddrs_entry.ifa_addr orelse continue;
                const address = sockaddrToIpAddress(sa) orelse continue;
                const netmask = sockaddrToIpAddress(ifaddrs_entry.ifa_netmask) orelse continue;
                const device_number = deviceNumberFor(names.items, std.mem.span(name)) orelse continue;
                ip_addresses.append(allocator, .{
                    .device_number = device_number,
                    .address = address,
                    .netmask = netmask,
                    .is_ppp = false,
                    .ppp_peer = null,
                }) catch return err.Error.System;
            }
        } else {
            @compileError("system_inventory: unsupported platform for interface enumeration");
        }
        snapshot.devices = devices_list.toOwnedSlice(allocator) catch return err.Error.System;
        snapshot.ip_addresses = ip_addresses.toOwnedSlice(allocator) catch return err.Error.System;

        // ARP / 路由：Linux 读 /proc；其它平台从接口网段推导直连路由。
        if (comptime builtin.target.os.tag == .linux) {
            snapshot.arp_entries = parseProcArp(allocator, io, names.items) catch return err.Error.System;
            snapshot.routes = parseProcRoute(allocator, io, names.items, snapshot.ip_addresses) catch return err.Error.System;
        } else {
            snapshot.arp_entries = allocator.alloc(ArpEntry, 0) catch return err.Error.System;
            snapshot.routes = derivedOnLinkRoutes(allocator, snapshot.ip_addresses) catch return err.Error.System;
        }

        return snapshot;
    }

    /// 列出本机网卡。
    pub fn listDevices(self: *const SystemLocalConfiguration, allocator: std.mem.Allocator) ![]const Device {
        return allocator.dupe(Device, self.devices);
    }

    /// 列出 IP 配置。
    pub fn listIpAddresses(self: *const SystemLocalConfiguration, allocator: std.mem.Allocator) ![]const IpOnDevice {
        return allocator.dupe(IpOnDevice, self.ip_addresses);
    }

    /// 列出 ARP / neighbor。
    pub fn listArpEntries(self: *const SystemLocalConfiguration, allocator: std.mem.Allocator) ![]const ArpEntry {
        return allocator.dupe(ArpEntry, self.arp_entries);
    }

    /// 列出路由。
    pub fn listRoutes(self: *const SystemLocalConfiguration, allocator: std.mem.Allocator) ![]const Route {
        return allocator.dupe(Route, self.routes);
    }

    /// 计算到达 `destination` 的出接口与地址字段。
    pub fn reach(self: *const SystemLocalConfiguration, destination: IpAddress) !Reachability {
        return conf.computeReach(
            self.devices,
            self.ip_addresses,
            self.arp_entries,
            self.routes,
            destination,
        );
    }
};

fn anyInterfaceLoopback(ifap: *Ifaddrs, name: []const u8) bool {
    var iterator: ?*Ifaddrs = ifap;
    while (iterator) |entry| : (iterator = entry.ifa_next) {
        const entry_name = entry.ifa_name orelse continue;
        if (!std.mem.eql(u8, std.mem.span(entry_name), name)) continue;
        if (entry.ifa_flags & IFF_LOOPBACK != 0) return true;
    }
    return false;
}

fn deviceNumberFor(names: []const []const u8, name: []const u8) ?u32 {
    for (names, 0..) |existing, index| {
        if (std.mem.eql(u8, existing, name)) return @intCast(index + 1);
    }
    return null;
}

/// netlink 路径：链路索引 → 设备编号（= 字典序位置 + 1）。
fn linkIndexToDeviceNumber(links: []const netlink.Link, index: u32) ?u32 {
    for (links, 0..) |link, position| {
        if (link.index == index) return @intCast(position + 1);
    }
    return null;
}

fn sockaddrToIpAddress(sa: ?*const anyopaque) ?IpAddress {
    const address = sa orelse return null;
    const family = sockaddrFamily(address);
    if (family == AF_INET) {
        return .{ .v4 = ip.Ipv4Address.fromBytes(ipv4AddressBytes(address)) };
    }
    if (family == AF_INET6) {
        return .{ .v6 = ip.Ipv6Address.fromBytes(ipv6AddressBytes(address)) };
    }
    return null;
}

const MacLinkInfo = struct {
    hardware_type: HardwareType,
    ethernet_address: ?EthernetAddress = null,
};

/// 解析 Darwin `sockaddr_dl`：`sdl_data` 先放接口名（nlen），再放链路地址。
fn parseMacLinkAddress(bytes: [*]const u8) MacLinkInfo {
    const total_length: usize = bytes[0];
    if (total_length < 8) return .{ .hardware_type = .unknown };
    const link_type = bytes[4];
    const name_length: usize = bytes[5];
    const address_length: usize = bytes[6];
    const hardware_type: HardwareType = switch (link_type) {
        IFT_ETHER => .ethernet,
        IFT_PPP => .ppp,
        IFT_LOOP => .loopback,
        else => .unknown,
    };
    var info = MacLinkInfo{ .hardware_type = hardware_type };
    if (link_type != IFT_ETHER or address_length < 6) return info;
    const address_offset = 8 + name_length;
    if (address_offset > total_length or
        address_length > total_length - address_offset)
    {
        return info;
    }
    info.ethernet_address = EthernetAddress.fromBytes(
        bytes[address_offset..][0..6].*,
    );
    return info;
}

fn macInterfaceInfo(
    ifap: ?*Ifaddrs,
    name: []const u8,
    is_loopback: bool,
) MacLinkInfo {
    if (is_loopback) return .{ .hardware_type = .loopback };
    var iterator = ifap;
    while (iterator) |entry| : (iterator = entry.ifa_next) {
        const entry_name = entry.ifa_name orelse continue;
        if (!std.mem.eql(u8, std.mem.span(entry_name), name)) continue;
        const address = entry.ifa_addr orelse continue;
        if (sockaddrFamily(address) != AF_LINK) continue;
        const bytes: [*]const u8 = @ptrCast(address);
        return parseMacLinkAddress(bytes);
    }
    return .{ .hardware_type = .unknown };
}

/// 对照原 `easy_name_for`：环回 `Lo0`；以太网取尾部数字为 `Eth<n>`，无数字 `Eth-<name>`。
pub fn easyNameFor(allocator: std.mem.Allocator, real_name: []const u8, hardware_type: HardwareType) ![]const u8 {
    switch (hardware_type) {
        .loopback => return allocator.dupe(u8, "Lo0"),
        .ethernet => {
            var digit_count: usize = 0;
            while (digit_count < real_name.len and
                std.ascii.isDigit(real_name[real_name.len - 1 - digit_count])) : (digit_count += 1)
            {}
            if (digit_count == 0) {
                return std.fmt.allocPrint(allocator, "Eth-{s}", .{real_name});
            }
            const digits = real_name[real_name.len - digit_count ..];
            return std.fmt.allocPrint(allocator, "Eth{s}", .{digits});
        },
        else => return allocator.dupe(u8, real_name),
    }
}

/// 其它 Unix：接口网段推导直连路由（无网关，metric 0）。
pub fn derivedOnLinkRoutes(allocator: std.mem.Allocator, ip_addresses: []const IpOnDevice) ![]Route {
    var routes: std.ArrayList(Route) = .empty;
    for (ip_addresses) |entry| {
        const destination = networkAddress(entry.address, entry.netmask) orelse continue;
        try routes.append(allocator, .{
            .device_number = entry.device_number,
            .destination = destination,
            .netmask = entry.netmask,
            .source = .{ .address = entry.address },
            .gateway = null,
            .metric = 0,
        });
    }
    return routes.toOwnedSlice(allocator);
}

/// 同族地址按掩码取网络号；跨族返回 null。
pub fn networkAddress(address: IpAddress, netmask: IpAddress) ?IpAddress {
    if (address == .v4 and netmask == .v4) {
        return .{ .v4 = ip.Ipv4Address.fromU32(address.v4.toU32() & netmask.v4.toU32()) };
    }
    if (address == .v6 and netmask == .v6) {
        return .{ .v6 = ip.Ipv6Address.fromU128(address.v6.toU128() & netmask.v6.toU128()) };
    }
    return null;
}

/// 顺序读 procfs 小文件到 EOF。
///
/// `/proc/net/*` 是 seq_file：不支持 pread（按偏移读恒返回 0 字节），
/// 而 `Dir.readFileAlloc` / `File.Reader` 底层走的都是
/// `fileReadPositional` 槽（Threaded 实现为 `pread64`），读这类文件
/// 会静默得到空流。故用 `File.readStreaming`——它走
/// `file_read_streaming` 槽（Threaded 实现为顺序 `readv`），对
/// seq_file 正确，且保留 `Io` 抽象的取消语义。
fn readProcFileAlloc(allocator: std.mem.Allocator, io: std.Io, path: []const u8) err.Error![]u8 {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return err.Error.System;
    defer file.close(io);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = file.readStreaming(io, &.{&buf}) catch |e| switch (e) {
            error.EndOfStream => break,
            // InputOutput/SystemResources 等真实 IO 故障统一归并为 System
            //（与本文件 getifaddrs 等平台调用的错误口径一致）。
            else => return err.Error.System,
        };
        // Threaded 的 posix 实现将 0 字节读转为 EndOfStream；此处防其他
        // 实现按文档允许返回 0 导致死循环。
        if (n == 0) break;
        if (list.items.len + n > 1 << 20) return err.Error.System;
        list.appendSlice(allocator, buf[0..n]) catch return err.Error.System;
    }
    return list.toOwnedSlice(allocator) catch err.Error.System;
}

fn parseProcArp(allocator: std.mem.Allocator, io: std.Io, names: []const []const u8) err.Error![]ArpEntry {
    const text = readProcFileAlloc(allocator, io, "/proc/net/arp") catch |e| return e;
    defer allocator.free(text);
    var entries: std.ArrayList(ArpEntry) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    _ = lines.next(); // 跳过表头
    while (lines.next()) |line| {
        var columns: std.ArrayList([]const u8) = .empty;
        defer columns.deinit(allocator);
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        while (fields.next()) |field| {
            columns.append(allocator, field) catch return err.Error.System;
        }
        if (columns.items.len < 6) continue;
        const address = IpAddress.parse(columns.items[0]) catch continue;
        const parsed_mac = parseMacOrContinue(columns.items[3]) orelse continue;
        const device_number = deviceNumberFor(names, columns.items[5]) orelse continue;
        entries.append(allocator, .{
            .device_number = device_number,
            .ethernet_address = parsed_mac,
            .ip = address,
        }) catch return err.Error.System;
    }
    return entries.toOwnedSlice(allocator) catch err.Error.System;
}

fn parseMacOrContinue(text: []const u8) ?EthernetAddress {
    return ethernet.parseEthernetAddress(text) catch null;
}

fn parseProcRoute(
    allocator: std.mem.Allocator,
    io: std.Io,
    names: []const []const u8,
    ip_addresses: []const IpOnDevice,
) err.Error![]Route {
    const text = readProcFileAlloc(allocator, io, "/proc/net/route") catch |e| return e;
    defer allocator.free(text);
    var routes: std.ArrayList(Route) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    _ = lines.next(); // 跳过表头
    while (lines.next()) |line| {
        var columns: std.ArrayList([]const u8) = .empty;
        defer columns.deinit(allocator);
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        while (fields.next()) |field| {
            columns.append(allocator, field) catch return err.Error.System;
        }
        if (columns.items.len < 8) continue;
        const device_number = deviceNumberFor(names, columns.items[0]) orelse continue;
        const destination_bits = std.fmt.parseInt(u32, columns.items[1], 16) catch continue;
        const gateway_bits = std.fmt.parseInt(u32, columns.items[2], 16) catch continue;
        const mask_bits = std.fmt.parseInt(u32, columns.items[7], 16) catch continue;
        const metric = std.fmt.parseInt(u32, columns.items[6], 10) catch 0;
        const destination = IpAddress{ .v4 = ip.Ipv4Address.fromU32(@byteSwap(destination_bits)) };
        const netmask = IpAddress{ .v4 = ip.Ipv4Address.fromU32(@byteSwap(mask_bits)) };
        const gateway: ?IpAddress = if (gateway_bits == 0)
            null
        else
            IpAddress{ .v4 = ip.Ipv4Address.fromU32(@byteSwap(gateway_bits)) };
        var source: RouteSource = .local;
        for (ip_addresses) |entry| {
            if (entry.device_number == device_number and entry.address == .v4) {
                source = .{ .address = entry.address };
                break;
            }
        }
        routes.append(allocator, .{
            .device_number = device_number,
            .destination = destination,
            .netmask = netmask,
            .source = source,
            .gateway = gateway,
            .metric = metric,
        }) catch return err.Error.System;
    }
    return routes.toOwnedSlice(allocator) catch err.Error.System;
}

// spec `device_list_real_ignored_in_ci`：支持的平台无 root 实跑；其它平台跳过。
test "device_list_real_ignored_in_ci" {
    if (comptime builtin.target.os.tag != .linux and builtin.target.os.tag != .macos) {
        return error.SkipZigTest;
    }
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const configuration = try SystemLocalConfiguration.query(allocator, threaded.io());
    defer {
        configuration.deinit();
        allocator.destroy(configuration);
    }
    const devices = try configuration.listDevices(allocator);
    defer allocator.free(devices);
    const ips = try configuration.listIpAddresses(allocator);
    defer allocator.free(ips);
    try std.testing.expect(devices.len > 0); // CI 主机至少有 loopback
    try std.testing.expect(ips.len > 0);
    const routes = try configuration.listRoutes(allocator);
    defer allocator.free(routes);
    try std.testing.expect(routes.len > 0);

    var has_loopback_named = false;
    for (devices) |dev| {
        if (dev.hardware_type == .loopback and std.mem.eql(u8, dev.easy_name, "Lo0")) {
            has_loopback_named = true;
        }
    }
    try std.testing.expect(has_loopback_named);
    if (comptime builtin.target.os.tag == .macos) {
        var has_ethernet_mac = false;
        for (devices) |dev| {
            if (dev.hardware_type == .ethernet and dev.ethernet_address != null) {
                has_ethernet_mac = true;
            }
        }
        try std.testing.expect(has_ethernet_mac);
    }
}

test "mac_af_link_parser_maps_type_and_mac" {
    var ethernet_address_dl: [64]u8 = @splat(0);
    ethernet_address_dl[0] = 8 + 3 + 6;
    ethernet_address_dl[4] = IFT_ETHER;
    ethernet_address_dl[5] = 3;
    ethernet_address_dl[6] = 6;
    @memcpy(ethernet_address_dl[8..11], "en0");
    @memcpy(
        ethernet_address_dl[11..17],
        &[_]u8{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 },
    );
    const ethernet_info = parseMacLinkAddress(&ethernet_address_dl);
    try std.testing.expectEqual(HardwareType.ethernet, ethernet_info.hardware_type);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 },
        &ethernet_info.ethernet_address.?.octets,
    );

    var ppp: [8]u8 = @splat(0);
    ppp[0] = 8;
    ppp[4] = IFT_PPP;
    try std.testing.expectEqual(
        HardwareType.ppp,
        parseMacLinkAddress(&ppp).hardware_type,
    );

    var loop: [8]u8 = @splat(0);
    loop[0] = 8;
    loop[4] = IFT_LOOP;
    try std.testing.expectEqual(
        HardwareType.loopback,
        parseMacLinkAddress(&loop).hardware_type,
    );

    var malformed: [12]u8 = @splat(0);
    malformed[0] = 12;
    malformed[4] = IFT_ETHER;
    malformed[5] = 3;
    malformed[6] = 6;
    const malformed_info = parseMacLinkAddress(&malformed);
    try std.testing.expectEqual(HardwareType.ethernet, malformed_info.hardware_type);
    try std.testing.expect(malformed_info.ethernet_address == null);
}

test "easy_name_and_network_helpers" {
    const allocator = std.testing.allocator;
    const lo = try easyNameFor(allocator, "lo0", .loopback);
    defer allocator.free(lo);
    try std.testing.expectEqualStrings("Lo0", lo);
    const en0 = try easyNameFor(allocator, "en0", .ethernet);
    defer allocator.free(en0);
    try std.testing.expectEqualStrings("Eth0", en0);
    const bridge = try easyNameFor(allocator, "bridge", .ethernet);
    defer allocator.free(bridge);
    try std.testing.expectEqualStrings("Eth-bridge", bridge);
    const ppp0 = try easyNameFor(allocator, "ppp0", .ppp);
    defer allocator.free(ppp0);
    try std.testing.expectEqualStrings("ppp0", ppp0);

    const v4 = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }) };
    const mask_v4 = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) };
    const network = networkAddress(v4, mask_v4).?;
    try std.testing.expect(network.eql(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 0 }) }));

    const v6 = IpAddress{ .v6 = ip.Ipv6Address.localhost() };
    const mask_v6 = IpAddress{ .v6 = ip.Ipv6Address.fromU128(@as(u128, 0xffff_ffff_ffff_ffff) << 64) };
    try std.testing.expect(networkAddress(v6, mask_v6) != null);
    try std.testing.expect(networkAddress(v4, mask_v6) == null);

    const routes = try derivedOnLinkRoutes(allocator, &[_]IpOnDevice{.{
        .device_number = 1,
        .address = v4,
        .netmask = mask_v4,
        .is_ppp = false,
        .ppp_peer = null,
    }});
    defer allocator.free(routes);
    try std.testing.expectEqual(@as(usize, 1), routes.len);
    try std.testing.expect(routes[0].destination.eql(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 0 }) }));
}

test "system_reach_covers_gateway_and_local_source" {
    const allocator = std.testing.allocator;
    const configuration = SystemLocalConfiguration{
        .arena = std.heap.ArenaAllocator.init(allocator),
        .devices = &[_]Device{.{
            .number = 1,
            .easy_name = "Eth0",
            .real_name = "en0",
            .hardware_type = .ethernet,
            .mtu = 1500,
            .ethernet_address = EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        }},
        .ip_addresses = &[_]IpOnDevice{.{
            .device_number = 1,
            .address = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) },
            .netmask = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
            .is_ppp = false,
            .ppp_peer = null,
        }},
        .arp_entries = &[_]ArpEntry{.{
            .device_number = 1,
            .ethernet_address = EthernetAddress.fromBytes(.{ 9, 9, 9, 9, 9, 1 }),
            .ip = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
        }},
        .routes = &[_]Route{
            .{
                .device_number = 1,
                .destination = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 0 }) },
                .netmask = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
                .source = .local,
                .gateway = null,
                .metric = 0,
            },
            .{
                .device_number = 1,
                .destination = IpAddress{ .v4 = ip.Ipv4Address.unspecified() },
                .netmask = IpAddress{ .v4 = ip.Ipv4Address.unspecified() },
                .source = .{ .address = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) } },
                .gateway = IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
                .metric = 1,
            },
        },
    };
    defer configuration.arena.deinit();

    const local = try configuration.reach(IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 9 }) });
    try std.testing.expectEqual(@as(?u32, 1), local.device_number);
    try std.testing.expect(local.source_ip.?.eql(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) }));
    try std.testing.expect(!local.unresolved);

    const via_gw = try configuration.reach(IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) });
    const expected_gw_mac = EthernetAddress.fromBytes(.{ 9, 9, 9, 9, 9, 1 });
    try std.testing.expect(via_gw.destination_ethernet.?.eql(expected_gw_mac));

    const missing = try configuration.reach(IpAddress{ .v6 = ip.Ipv6Address.localhost() });
    try std.testing.expect(missing.unresolved);
}
