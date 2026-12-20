//! spoof 族共用的默认地址与 array 显示辅助。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const memfmt = @import("../memfmt.zig");

const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Device = nz_net.net.Device;
const IpOnDevice = nz_net.net.IpOnDevice;

/// 对照 toolarg 在无本机网卡时的源 MAC 回退值。
pub const default_eth_src = EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });
/// 对照 toolarg 的目的 MAC 缺省值。
pub const default_eth_dst = EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });
/// 对照 toolarg 在没有可用网卡地址时的源 IPv4 回退值。
pub const fallback_ipv4_source = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 });

/// IPv4 array 显示所需的线上字段。
pub const Ipv4Display = struct {
    /// 头部显示字段。
    internet_header_length: u8,
    type_of_service: u8,
    total_length: u16,
    identification: u16,
    reserved: bool,
    dont_fragment: bool,
    more_fragments: bool,
    fragment_offset: u16,
    time_to_live: u8,
    protocol: u8,
    checksum: u16,
    source: Ipv4Address,
    destination: Ipv4Address,
    options: []const u8,
};

/// 从本机设备/地址表选择 toolarg 偏好的源 IPv4。
///
/// 偏好顺序与对照源一致：Ethernet > PPP > loopback；同级取先出现的设备。
pub fn selectDefaultIpv4Source(
    devices: []const Device,
    addresses: []const IpOnDevice,
) ?Ipv4Address {
    var selected: ?Ipv4Address = null;
    var selected_points: u8 = 0;
    for (devices) |device| {
        const points: u8 = switch (device.hardware_type) {
            .loopback => 1,
            .ppp => 2,
            .ethernet => 3,
            else => 0,
        };
        if (points <= selected_points) continue;
        var candidate: ?Ipv4Address = null;
        for (addresses) |entry| {
            if (entry.device_number != device.number) continue;
            switch (entry.address) {
                .v4 => |address| {
                    candidate = address;
                    break;
                },
                .v6 => {},
            }
        }
        if (candidate) |address| {
            selected = address;
            selected_points = points;
        }
    }
    return selected;
}

/// 读取本机配置并选择默认源 IPv4；无可用地址时使用 toolarg 回退值。
pub fn defaultIpv4Source(ctx: *cli_mod.RunCtx) Ipv4Address {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch return fallback_ipv4_source;
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    return selectDefaultIpv4Source(snapshot.devices, snapshot.ip_addresses) orelse
        fallback_ipv4_source;
}

/// 写入一个数组显示标题框头。
pub fn writeArrayHead(
    output: *memfmt.Buf,
    title: []const u8,
) error{OutOfMemory}!void {
    try output.writeAll(title);
    var width: usize = title.len;
    while (width < 64) : (width += 1) try output.writeByte('_');
    try output.writeAll(".\n");
}

/// 写入数组显示中的一行（63 列内容区）。
pub fn writeArrayLine(
    output: *memfmt.Buf,
    detail: []const u8,
) error{OutOfMemory}!void {
    try output.writeByte('|');
    try output.writeAll(detail);
    var width: usize = detail.len;
    while (width < 63) : (width += 1) try output.writeByte(' ');
    try output.writeAll("|\n");
}

/// 写入数组显示底边。
pub fn writeArrayTail(output: *memfmt.Buf) error{OutOfMemory}!void {
    try output.writeAll("|_______________________________________________________________|\n");
}

fn writeFormattedArrayLine(
    output: *memfmt.Buf,
    allocator: std.mem.Allocator,
    comptime format: []const u8,
    args: anytype,
) error{OutOfMemory}!void {
    var line = memfmt.Buf.init(allocator);
    defer line.deinit();
    try line.print(format, args);
    try writeArrayLine(output, line.slice());
}

/// 写入 Ethernet 头的 array 显示。
pub fn writeEthernetArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    source: EthernetAddress,
    destination: EthernetAddress,
    ether_type: u16,
) error{OutOfMemory}!void {
    try writeArrayHead(output, "Ethernet");
    const source_text = try source.textAlloc(allocator);
    defer allocator.free(source_text);
    const destination_text = try destination.textAlloc(allocator);
    defer allocator.free(destination_text);
    var detail = memfmt.Buf.init(allocator);
    defer detail.deinit();
    try detail.print(
        " {s}->{s} type:0x{x:0>4}",
        .{ source_text, destination_text, ether_type },
    );
    try writeArrayLine(output, detail.slice());
    try writeArrayTail(output);
}

/// 写入 IPv4 头的 array 显示。
pub fn writeIpv4Array(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    header: Ipv4Display,
) error{OutOfMemory}!void {
    const source_text = try header.source.textAlloc(allocator);
    defer allocator.free(source_text);
    const destination_text = try header.destination.textAlloc(allocator);
    defer allocator.free(destination_text);

    try writeArrayHead(output, "IP");
    try writeFormattedArrayLine(
        output,
        allocator,
        " version:4 ihl:{d} tos:0x{x:0>2} totlen:0x{x:0>4}",
        .{ header.internet_header_length, header.type_of_service, header.total_length },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " id:0x{x:0>4} r:{d} D:{d} M:{d} offsetfrag:0x{x:0>4}",
        .{
            header.identification,
            @intFromBool(header.reserved),
            @intFromBool(header.dont_fragment),
            @intFromBool(header.more_fragments),
            header.fragment_offset,
        },
    );
    try writeFormattedArrayLine(
        output,
        allocator,
        " ttl:0x{x:0>2} protocol:0x{x:0>2} checksum:0x{x:0>4}",
        .{ header.time_to_live, header.protocol, header.checksum },
    );
    try writeFormattedArrayLine(output, allocator, " source: {s}", .{source_text});
    try writeFormattedArrayLine(output, allocator, " destination: {s}", .{destination_text});

    var offset: usize = 0;
    while (offset < header.options.len) : (offset += 16) {
        {
            const chunk = header.options[offset..@min(offset + 16, header.options.len)];
            const hex = try nz_net.dat.encodeBytes(allocator, chunk, .hexa);
            defer allocator.free(hex);
            try writeFormattedArrayLine(output, allocator, " options: {s}", .{hex});
        }
    }
    try writeArrayTail(output);
}

/// 追加原始字节 dump；空数据不产生额外空行。
pub fn writeRawDump(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    bytes: []const u8,
) error{OutOfMemory}!void {
    if (bytes.len == 0) return;
    const dump = try nz_net.dat.encodeBytes(allocator, bytes, .dump);
    defer allocator.free(dump);
    try output.writeAll(dump);
    try output.writeByte('\n');
}

/// 追加高级字段覆盖时的非法包警告与原始字节 dump。
pub fn writeAdvancedOverrideWarning(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    try output.writeAll("Those options generate an invalid packet. Do not trust sniffer display.\n");
    try output.writeAll("Raw packet display (correct):\n");
    try writeRawDump(allocator, output, packet);
    try output.writeAll("Nice packet display (don't trust it):\n");
}

const sample_devices = [_]Device{
    .{
        .number = 1,
        .easy_name = "Lo0",
        .real_name = "lo0",
        .hardware_type = .loopback,
        .mtu = 65536,
        .ethernet_address = null,
    },
    .{
        .number = 2,
        .easy_name = "Eth0",
        .real_name = "en0",
        .hardware_type = .ethernet,
        .mtu = 1500,
        .ethernet_address = null,
    },
};

const sample_addresses = [_]IpOnDevice{
    .{
        .device_number = 1,
        .address = .{ .v4 = Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) },
        .netmask = .{ .v4 = Ipv4Address.fromBytes(.{ 255, 0, 0, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    },
    .{
        .device_number = 2,
        .address = .{ .v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }) },
        .netmask = .{ .v4 = Ipv4Address.fromBytes(.{ 255, 255, 255, 0 }) },
        .is_ppp = false,
        .ppp_peer = null,
    },
};

test "spoof_common_selects_preferred_ipv4" {
    const selected = selectDefaultIpv4Source(&sample_devices, &sample_addresses).?;
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, &selected.octets);
}
