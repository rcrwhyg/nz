//! spoof 族共用的默认地址与 array 显示辅助。

const std = @import("std");
const nz_net = @import("nz_net");
const memfmt = @import("../memfmt.zig");

const EthernetAddress = nz_net.net.ethernet.EthernetAddress;

/// 对照 toolarg 在无本机网卡时的源 MAC 回退值。
pub const default_eth_src = EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });
/// 对照 toolarg 的目的 MAC 缺省值。
pub const default_eth_dst = EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });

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
