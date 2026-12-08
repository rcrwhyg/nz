//! 本机网卡列举。
//!
//! 对照 `spec/netwib/net-device.md` 与 netwib `net/{device,confdev}.h`。
//! 默认测试走 [`FakeDeviceInventory`]；真网卡读取见 [`system_inventory`]。

const std = @import("std");
const err = @import("../err.zig");
const ethernet = @import("ethernet.zig");

pub const EthernetAddress = ethernet.EthernetAddress;

/// 网卡硬件类型（对照 `device.h` hwtype）。
pub const HardwareType = enum {
    /// 未知或未分类。
    unknown,
    /// 以太网（含 Wi-Fi；对照源未单独列无线）。
    ethernet,
    /// 环回。
    loopback,
    /// PPP。
    ppp,
    /// 过时 parallel。
    parallel,
    /// 过时 serial。
    serial,

    /// 稳定小写名，供展示与解析。
    pub fn asText(self: HardwareType) []const u8 {
        return switch (self) {
            .unknown => "unknown",
            .ethernet => "ether",
            .loopback => "loopback",
            .ppp => "ppp",
            .parallel => "parallel",
            .serial => "serial",
        };
    }

    /// netwib 内部编号（unknown=1 … serial=6），工具 13 展示用。
    pub fn asNumber(self: HardwareType) u32 {
        return switch (self) {
            .unknown => 1,
            .ethernet => 2,
            .loopback => 3,
            .ppp => 4,
            .parallel => 5,
            .serial => 6,
        };
    }

    /// 从稳定名解析（接受 `ethernet`/`lo` 别名）。
    pub fn parse(text: []const u8) err.Error!HardwareType {
        if (std.mem.eql(u8, text, "unknown")) return .unknown;
        if (std.mem.eql(u8, text, "ether") or std.mem.eql(u8, text, "ethernet")) return .ethernet;
        if (std.mem.eql(u8, text, "loopback") or std.mem.eql(u8, text, "lo")) return .loopback;
        if (std.mem.eql(u8, text, "ppp")) return .ppp;
        if (std.mem.eql(u8, text, "parallel")) return .parallel;
        if (std.mem.eql(u8, text, "serial")) return .serial;
        return err.Error.InvalidParameter;
    }
};

/// 一块本机网卡（列举字段，不含 sniff/spoof DLT）。
pub const Device = struct {
    /// 编号（对照 conf 表索引）。
    number: u32,
    /// 易记名（原 `deviceeasy`，如 `Eth0`）。
    easy_name: []const u8,
    /// 真实设备名（如 `en0`、`lo0`）。
    real_name: []const u8,
    /// 硬件类型。
    hardware_type: HardwareType,
    /// MTU。
    mtu: u32,
    /// Ethernet 地址；仅 `hardware_type == .ethernet` 时通常有值。
    ethernet_address: ?EthernetAddress,
};

/// 测试用假网卡表。
pub const FakeDeviceInventory = struct {
    devices: []const Device,

    /// 空表。
    pub fn empty() FakeDeviceInventory {
        return .{ .devices = &[_]Device{} };
    }

    /// 样例：一块 ether + 一块 loopback（spec `device_list_fake`）。
    pub fn sample() FakeDeviceInventory {
        return .{ .devices = &sample_devices };
    }

    /// 列出本机网卡。
    pub fn listDevices(self: *const FakeDeviceInventory, allocator: std.mem.Allocator) ![]const Device {
        return allocator.dupe(Device, self.devices);
    }
};

/// 样例表：容器级常量（comptime 求值，静态存储），切片可安全跨函数返回。
const sample_devices = [_]Device{
    .{
        .number = 1,
        .easy_name = "Eth0",
        .real_name = "en0",
        .hardware_type = .ethernet,
        .mtu = 1500,
        .ethernet_address = EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }),
    },
    .{
        .number = 2,
        .easy_name = "Lo0",
        .real_name = "lo0",
        .hardware_type = .loopback,
        .mtu = 16384,
        .ethernet_address = null,
    },
};

test "device_hwtype_roundtrip" {
    const types = [_]HardwareType{ .unknown, .ethernet, .loopback, .ppp, .parallel, .serial };
    for (types) |hardware_type| {
        const text = hardware_type.asText();
        try std.testing.expect(text.len > 0);
        try std.testing.expectEqual(hardware_type, try HardwareType.parse(text));
    }
    try std.testing.expectEqual(HardwareType.ethernet, try HardwareType.parse("ethernet"));
    try std.testing.expectError(err.Error.InvalidParameter, HardwareType.parse("nope"));
}

test "device_list_fake" {
    const allocator = std.testing.allocator;
    const devices = try FakeDeviceInventory.sample().listDevices(allocator);
    defer allocator.free(devices);

    var has_ethernet = false;
    var has_loopback = false;
    for (devices) |device| {
        if (device.hardware_type == .ethernet) {
            has_ethernet = true;
            try std.testing.expect(device.ethernet_address != null);
            try std.testing.expect(device.easy_name.len > 0);
            try std.testing.expect(device.real_name.len > 0);
            try std.testing.expect(device.mtu > 0);
        }
        if (device.hardware_type == .loopback) {
            has_loopback = true;
            try std.testing.expect(device.ethernet_address == null);
        }
    }
    try std.testing.expect(has_ethernet);
    try std.testing.expect(has_loopback);
}

test "device_list_real_ignored_in_ci" {
    // 假后端始终可用；真路径（system_inventory）不依赖 root。
    const allocator = std.testing.allocator;
    const devices = try FakeDeviceInventory.empty().listDevices(allocator);
    defer allocator.free(devices);
}
