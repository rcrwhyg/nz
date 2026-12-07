//! Linux netlink 接口枚举——`getifaddrs` 的零 libc 替代。
//!
//! 对照 glibc `getifaddrs` 自身的实现路线：`AF_NETLINK` 原始套接字上
//! dump `RTM_GETLINK` / `RTM_GETADDR`（见 netlink(7)、rtnetlink(7)）。
//! socket 收发走 `std.os.linux` 裸 syscall（**不经 libc**）；报文解析为
//! 纯函数（字节缓冲进出），任何平台都可单测。
//!
//! 见 `doc/syscall-surface.md`：本模块是消除 libc 触点、Linux 关
//! `link_libc` 的前置件。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const ip = @import("ip.zig");

// ---- 线上格式（netlink(7)：4 字节对齐、主机字节序）----

const NlMsgHeader = extern struct {
    len: u32,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
};

/// ifinfomsg（RTM_GETLINK dump 请求与 RTM_NEWLINK 载荷头）。
const IfInfoMsg = extern struct {
    family: u8,
    pad: u8,
    link_type: u16,
    index: i32,
    flags: u32,
    change: u32,
};

/// ifaddrmsg（RTM_GETADDR dump 请求与 RTM_NEWADDR 载荷头）。
const IfAddrMsg = extern struct {
    family: u8,
    prefixlen: u8,
    flags: u8,
    scope: u8,
    index: u32,
};

const AF_NETLINK: u64 = 16;
const SOCK_RAW: u64 = 3;
const SOCK_CLOEXEC: u64 = 0x80000;
const NETLINK_ROUTE: u64 = 0;

const RTM_GETLINK: u16 = 18;
const RTM_GETADDR: u16 = 22;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;

const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;

const IFF_LOOPBACK: u32 = 0x8;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const NativeEndian = builtin.cpu.arch.endian();

// ---- 枚举产物 ----

/// 一条链路（`RTM_GETLINK` dump 单条）。
pub const Link = struct {
    index: u32,
    name: []const u8,
    is_loopback: bool,
    /// 链路层地址（以太网为 MAC）；环回等无链路层地址时为 null。
    mac: ?[6]u8,
    mtu: ?u32,
};

/// 一条接口地址（`RTM_GETADDR` dump 单条）。
pub const LinkAddress = struct {
    index: u32,
    address: ip.IpAddress,
    prefixlen: u8,
};

/// 一次完整枚举的产物（字段由调用方 allocator 持有）。
pub const Inventory = struct {
    links: []Link,
    addresses: []LinkAddress,
};

// ---- 纯解析（跨平台可测）----

/// `RTM_NEWLINK` 解析产物；`name` 切片指向输入缓冲。
pub const ParsedLink = struct {
    index: u32,
    flags: u32,
    name: ?[]const u8 = null,
    mac: ?[6]u8 = null,
    mtu: ?u32 = null,
};

/// `RTM_NEWADDR` 解析产物。
pub const ParsedAddress = struct {
    index: u32,
    prefixlen: u8,
    address: ?ip.IpAddress = null,
};

fn readU16(bytes: []const u8) u16 {
    return std.mem.readInt(u16, bytes[0..2], NativeEndian);
}

fn readU32(bytes: []const u8) u32 {
    return std.mem.readInt(u32, bytes[0..4], NativeEndian);
}

/// 遍历 rtattr 流（rtnetlink(3)：len/type 头 + 对齐到 4 的载荷）。
fn forEachAttr(
    payload: []const u8,
    context: anytype,
    comptime collect: fn (@TypeOf(context), u16, []const u8) void,
) void {
    var offset: usize = 0;
    while (offset + 4 <= payload.len) {
        const attr_len = readU16(payload[offset..]);
        const attr_type = readU16(payload[offset + 2 ..]);
        // len 含 4 字节头；截断或畸变立即停止（防御性，畸形表不致命）。
        if (attr_len < 4 or offset + attr_len > payload.len) break;
        collect(context, attr_type, payload[offset + 4 .. offset + attr_len]);
        offset += std.mem.alignForward(usize, attr_len, 4);
    }
}

fn collectLinkAttr(context: *ParsedLink, attr_type: u16, value: []const u8) void {
    switch (attr_type) {
        IFLA_IFNAME => {
            // NUL 结尾字符串；去掉尾部 '\0'。
            var end = value.len;
            while (end > 0 and value[end - 1] == 0) end -= 1;
            context.name = value[0..end];
        },
        IFLA_ADDRESS => {
            if (value.len == 6) {
                context.mac = value[0..6].*;
            }
        },
        IFLA_MTU => {
            if (value.len == 4) {
                context.mtu = readU32(value);
            }
        },
        else => {},
    }
}

fn collectAddressAttr(context: *ParsedAddress, attr_type: u16, value: []const u8) void {
    switch (attr_type) {
        // 本地地址优先；IFA_ADDRESS 在点对点时是对端，仅作兜底。
        IFA_LOCAL, IFA_ADDRESS => {
            const address: ?ip.IpAddress = switch (value.len) {
                4 => ip.IpAddress{ .v4 = ip.Ipv4Address.fromBytes(value[0..4].*) },
                16 => ip.IpAddress{ .v6 = ip.Ipv6Address.fromBytes(value[0..16].*) },
                else => null,
            };
            if (address != null and (attr_type == IFA_LOCAL or context.address == null)) {
                context.address = address;
            }
        },
        else => {},
    }
}

/// 从缓冲头部读 nlmsghdr（偏移按 4 字节对齐推进，保证安全转换）。
fn headerAt(bytes: []const u8, offset: usize) ?*const NlMsgHeader {
    if (offset + @sizeOf(NlMsgHeader) > bytes.len) return null;
    return @ptrCast(@alignCast(bytes[offset..].ptr));
}

/// 遍历消息：对每条 `want_type` 的消息调 `handle`。
///
/// 只做解析，不处理流终止语义（NLMSG_DONE/NLMSG_ERROR 的流控由
/// `recvDump` 的扫描负责）；遇到 DONE/其他类型一律跳过继续——
/// 解析器面对任意排布的消息序列都应提取出所有目标消息。
fn forEachMessage(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    comptime want_type: u16,
    context: anytype,
    comptime handle: fn (std.mem.Allocator, @TypeOf(context), *const NlMsgHeader, []const u8) err.Error!void,
) err.Error!void {
    var offset: usize = 0;
    while (headerAt(bytes, offset)) |header| {
        if (header.len < @sizeOf(NlMsgHeader) or offset + header.len > bytes.len) break;
        if (header.msg_type == want_type and
            header.len >= @sizeOf(NlMsgHeader) + 8) // 最小载荷 8 字节（ifinfomsg/ifaddrmsg）
        {
            const payload = bytes[offset + @sizeOf(NlMsgHeader) .. offset + header.len];
            try handle(allocator, context, header, payload);
        }
        offset += std.mem.alignForward(usize, header.len, 4);
    }
}

/// 解析一个 recv 缓冲里的全部 `RTM_NEWLINK`（跳过其他类型）。
///
/// 返回切片由 `allocator` 持有；`ParsedLink.name` 指向 `bytes`，
/// 调用方需在缓冲失效前取走。
pub fn parseLinkMessages(allocator: std.mem.Allocator, bytes: []const u8) err.Error![]ParsedLink {
    var list: std.ArrayList(ParsedLink) = .empty;
    errdefer list.deinit(allocator);
    try forEachMessage(allocator, bytes, RTM_NEWLINK, &list, collectOneLink);
    return list.toOwnedSlice(allocator) catch err.Error.System;
}

fn collectOneLink(allocator: std.mem.Allocator, list: *std.ArrayList(ParsedLink), header: *const NlMsgHeader, payload: []const u8) err.Error!void {
    _ = header;
    if (payload.len < @sizeOf(IfInfoMsg)) return;
    const info: *const IfInfoMsg = @ptrCast(@alignCast(payload.ptr));
    var parsed = ParsedLink{ .index = @intCast(info.index), .flags = info.flags };
    forEachAttr(payload[@sizeOf(IfInfoMsg)..], &parsed, collectLinkAttr);
    list.append(allocator, parsed) catch return err.Error.System;
}

/// 解析一个 recv 缓冲里的全部 `RTM_NEWADDR`（跳过其他类型）。
pub fn parseAddressMessages(allocator: std.mem.Allocator, bytes: []const u8) err.Error![]ParsedAddress {
    var list: std.ArrayList(ParsedAddress) = .empty;
    errdefer list.deinit(allocator);
    try forEachMessage(allocator, bytes, RTM_NEWADDR, &list, collectOneAddress);
    return list.toOwnedSlice(allocator) catch err.Error.System;
}

fn collectOneAddress(allocator: std.mem.Allocator, list: *std.ArrayList(ParsedAddress), header: *const NlMsgHeader, payload: []const u8) err.Error!void {
    _ = header;
    if (payload.len < @sizeOf(IfAddrMsg)) return;
    const info: *const IfAddrMsg = @ptrCast(@alignCast(payload.ptr));
    var parsed = ParsedAddress{ .index = info.index, .prefixlen = info.prefixlen };
    forEachAttr(payload[@sizeOf(IfAddrMsg)..], &parsed, collectAddressAttr);
    list.append(allocator, parsed) catch return err.Error.System;
}

/// 前缀长度 → 掩码地址（与族同型；超界截到族宽）。
pub fn prefixlenToNetmask(address: ip.IpAddress, prefixlen: u8) ?ip.IpAddress {
    switch (address) {
        .v4 => {
            const prefix = @min(prefixlen, 32);
            const bits: u32 = if (prefix == 0)
                0
            else
                (~@as(u32, 0)) << @intCast(32 - prefix);
            return .{ .v4 = ip.Ipv4Address.fromU32(bits) };
        },
        .v6 => {
            const prefix = @min(prefixlen, 128);
            const bits: u128 = if (prefix == 0)
                0
            else
                (~@as(u128, 0)) << @intCast(128 - prefix);
            return .{ .v6 = ip.Ipv6Address.fromU128(bits) };
        },
    }
}

// ---- socket 枚举（仅 Linux；其他平台不引用即不分析）----

const SockaddrNl = extern struct {
    family: u16 = AF_NETLINK,
    pad: u16 = 0,
    portid: u32 = 0,
    groups: u32 = 0,
};

const LinkDumpRequest = extern struct {
    header: NlMsgHeader,
    info: IfInfoMsg,
};

const AddressDumpRequest = extern struct {
    header: NlMsgHeader,
    info: IfAddrMsg,
};

const RECV_BUFFER_SIZE: usize = 8192;

fn syscallOk(result: u64) bool {
    return std.os.linux.errno(result) == .SUCCESS;
}

/// 打开并绑定 netlink 路由套接字（裸 syscall，不经 libc）。
fn openNetlinkSocket() err.Error!i32 {
    const open_result = std.os.linux.syscall3(.socket, AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (!syscallOk(open_result)) return err.Error.System;
    const fd: i32 = @intCast(open_result);
    const address = SockaddrNl{};
    const bind_result = std.os.linux.syscall3(
        .bind,
        @intCast(fd),
        @intFromPtr(&address),
        @sizeOf(SockaddrNl),
    );
    if (!syscallOk(bind_result)) {
        _ = std.os.linux.close(fd);
        return err.Error.System;
    }
    return fd;
}

fn sendAll(fd: i32, request_bytes: []const u8) err.Error!void {
    const send_result = std.os.linux.syscall6(
        .sendto,
        @intCast(fd),
        @intFromPtr(request_bytes.ptr),
        request_bytes.len,
        0,
        0,
        0,
    );
    if (!syscallOk(send_result)) return err.Error.System;
}

/// 收完整 dump：recv → 解析本缓冲 → 查 DONE/ERROR → 循环。
fn recvDump(
    allocator: std.mem.Allocator,
    fd: i32,
    context: anytype,
    comptime collectFn: fn (std.mem.Allocator, @TypeOf(context), []const u8) err.Error!void,
) err.Error!void {
    var buffer: [RECV_BUFFER_SIZE]u8 = undefined;
    while (true) {
        const recv_result = std.os.linux.syscall6(
            .recvfrom,
            @intCast(fd),
            @intFromPtr(&buffer),
            buffer.len,
            0,
            0,
            0,
        );
        if (!syscallOk(recv_result)) return err.Error.System;
        const received: usize = @intCast(recv_result);
        if (received == 0) return err.Error.System;
        // 解析在拷贝 name 之前进行，缓冲须在此调用期间有效。
        try collectFn(allocator, context, buffer[0..received]);
        // 消息级遍历只用来判结束（DONE / 非 0 错误码）。
        var offset: usize = 0;
        while (headerAt(buffer[0..received], offset)) |header| {
            if (header.len < @sizeOf(NlMsgHeader) or offset + header.len > received) break;
            switch (header.msg_type) {
                NLMSG_DONE => return,
                NLMSG_ERROR => {
                    if (header.len >= @sizeOf(NlMsgHeader) + 4) {
                        const code = readU32(buffer[offset + @sizeOf(NlMsgHeader) ..]);
                        if (code != 0) return err.Error.System;
                    }
                },
                else => {},
            }
            offset += std.mem.alignForward(usize, header.len, 4);
        }
    }
}

const LinkSink = struct {
    allocator: std.mem.Allocator,
    list: *std.ArrayList(Link),
};
const AddressSink = struct {
    allocator: std.mem.Allocator,
    list: *std.ArrayList(LinkAddress),
};

fn collectLinksChunk(allocator: std.mem.Allocator, sink: LinkSink, bytes: []const u8) err.Error!void {
    const parsed = try parseLinkMessages(allocator, bytes);
    defer allocator.free(parsed);
    for (parsed) |item| {
        const name = item.name orelse continue;
        const owned = sink.allocator.dupe(u8, name) catch return err.Error.System;
        sink.list.append(sink.allocator, .{
            .index = item.index,
            .name = owned,
            .is_loopback = item.flags & IFF_LOOPBACK != 0,
            .mac = item.mac,
            .mtu = item.mtu,
        }) catch return err.Error.System;
    }
}

fn collectAddressesChunk(allocator: std.mem.Allocator, sink: AddressSink, bytes: []const u8) err.Error!void {
    const parsed = try parseAddressMessages(allocator, bytes);
    defer allocator.free(parsed);
    for (parsed) |item| {
        const address = item.address orelse continue;
        sink.list.append(sink.allocator, .{
            .index = item.index,
            .address = address,
            .prefixlen = item.prefixlen,
        }) catch return err.Error.System;
    }
}

/// 枚举本机链路与地址（Linux；零 libc）。
pub fn enumerate(allocator: std.mem.Allocator) err.Error!Inventory {
    const fd = try openNetlinkSocket();
    defer _ = std.os.linux.close(fd);

    var links: std.ArrayList(Link) = .empty;
    var addresses: std.ArrayList(LinkAddress) = .empty;

    var link_request = LinkDumpRequest{
        .header = .{
            .len = @sizeOf(LinkDumpRequest),
            .msg_type = RTM_GETLINK,
            .flags = NLM_F_REQUEST | NLM_F_DUMP,
            .seq = 1,
            .pid = 0,
        },
        .info = std.mem.zeroes(IfInfoMsg),
    };
    try sendAll(fd, std.mem.asBytes(&link_request));
    try recvDump(allocator, fd, LinkSink{ .allocator = allocator, .list = &links }, collectLinksChunk);

    var address_request = AddressDumpRequest{
        .header = .{
            .len = @sizeOf(AddressDumpRequest),
            .msg_type = RTM_GETADDR,
            .flags = NLM_F_REQUEST | NLM_F_DUMP,
            .seq = 2,
            .pid = 0,
        },
        .info = std.mem.zeroes(IfAddrMsg),
    };
    try sendAll(fd, std.mem.asBytes(&address_request));
    try recvDump(allocator, fd, AddressSink{ .allocator = allocator, .list = &addresses }, collectAddressesChunk);

    return .{
        .links = links.toOwnedSlice(allocator) catch return err.Error.System,
        .addresses = addresses.toOwnedSlice(allocator) catch return err.Error.System,
    };
}

// ---- 测试（纯解析，跨平台跑）----

/// 逐字节拼装测试缓冲。头长度必须与随后拼装的净荷严格一致。
const TestBuffer = struct {
    bytes: std.ArrayList(u8) = .empty,

    fn deinit(self: *TestBuffer, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
    }

    fn header(self: *TestBuffer, allocator: std.mem.Allocator, msg_type: u16, total_len: usize) void {
        const raw_header: NlMsgHeader = .{
            .len = @intCast(total_len),
            .msg_type = msg_type,
            .flags = 2, // NLM_F_MULTI
            .seq = 7,
            .pid = 0,
        };
        self.bytes.appendSlice(allocator, std.mem.asBytes(&raw_header)) catch unreachable;
    }

    fn raw(self: *TestBuffer, allocator: std.mem.Allocator, data: []const u8) void {
        self.bytes.appendSlice(allocator, data) catch unreachable;
    }

    /// rtattr：4 字节头 + 载荷 + 对齐填充。
    fn attr(self: *TestBuffer, allocator: std.mem.Allocator, attr_type: u16, value: []const u8) void {
        const total: u16 = @intCast(4 + value.len);
        var head: [4]u8 = undefined;
        std.mem.writeInt(u16, head[0..2], total, .little);
        std.mem.writeInt(u16, head[2..4], attr_type, .little);
        self.raw(allocator, &head);
        self.raw(allocator, value);
        const padded = std.mem.alignForward(usize, total, 4);
        const padding = [_]u8{ 0xaa, 0xaa, 0xaa };
        self.raw(allocator, padding[0 .. padded - total]);
    }
};

fn attrWireLen(value_len: usize) usize {
    return std.mem.alignForward(usize, 4 + value_len, 4);
}

test "parse_links_extracts_name_mtu_and_loopback" {
    const allocator = std.testing.allocator;
    var buffer = TestBuffer{};
    defer buffer.deinit(allocator);

    const payload_len = @sizeOf(IfInfoMsg) + attrWireLen(4) + attrWireLen(7) + attrWireLen(4);
    buffer.header(allocator, RTM_NEWLINK, @sizeOf(NlMsgHeader) + payload_len);
    const info = IfInfoMsg{ .family = 0, .pad = 0, .link_type = 1, .index = 2, .flags = IFF_LOOPBACK, .change = 0 };
    buffer.raw(allocator, std.mem.asBytes(&info));
    buffer.attr(allocator, IFLA_IFNAME, "lo0\x00");
    buffer.attr(allocator, IFLA_ADDRESS, &[_]u8{ 0, 0, 0, 0, 0, 0, 0 }); // 非 MAC 长度：忽略
    buffer.attr(allocator, IFLA_MTU, &std.mem.toBytes(@as(u32, 16384))); // 主机序，同解析器

    const parsed = try parseLinkMessages(allocator, buffer.bytes.items);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 1), parsed.len);
    try std.testing.expectEqual(@as(u32, 2), parsed[0].index);
    try std.testing.expect(parsed[0].flags & IFF_LOOPBACK != 0);
    try std.testing.expectEqualStrings("lo0", parsed[0].name.?);
    try std.testing.expectEqual(@as(?u32, 16384), parsed[0].mtu);
    try std.testing.expectEqual(@as(?[6]u8, null), parsed[0].mac);
}

test "parse_links_recovers_mac_and_skips_foreign_messages" {
    const allocator = std.testing.allocator;
    var buffer = TestBuffer{};
    defer buffer.deinit(allocator);

    // 先放一条 DONE，再放一条带 MAC 的链路：解析器只取 NEWLINK。
    buffer.header(allocator, NLMSG_DONE, @sizeOf(NlMsgHeader));
    const payload_len = @sizeOf(IfInfoMsg) + attrWireLen(7) + attrWireLen(6);
    buffer.header(allocator, RTM_NEWLINK, @sizeOf(NlMsgHeader) + payload_len);
    const info = IfInfoMsg{ .family = 0, .pad = 0, .link_type = 1, .index = 5, .flags = 0, .change = 0 };
    buffer.raw(allocator, std.mem.asBytes(&info));
    buffer.attr(allocator, IFLA_IFNAME, "enp3s0\x00");
    buffer.attr(allocator, IFLA_ADDRESS, &[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 });

    const parsed = try parseLinkMessages(allocator, buffer.bytes.items);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 1), parsed.len);
    try std.testing.expectEqualStrings("enp3s0", parsed[0].name.?);
    try std.testing.expectEqual(@as(?[6]u8, .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }), parsed[0].mac);
}

test "parse_addresses_prefers_local_and_handles_both_families" {
    const allocator = std.testing.allocator;
    var buffer = TestBuffer{};
    defer buffer.deinit(allocator);

    // v4：IFA_ADDRESS + IFA_LOCAL（应取 LOCAL）。
    buffer.header(allocator, RTM_NEWADDR, @sizeOf(NlMsgHeader) + @sizeOf(IfAddrMsg) + attrWireLen(4) * 2);
    const info = IfAddrMsg{ .family = 2, .prefixlen = 24, .flags = 0, .scope = 0, .index = 2 };
    buffer.raw(allocator, std.mem.asBytes(&info));
    buffer.attr(allocator, IFA_ADDRESS, &[_]u8{ 10, 0, 0, 255 });
    buffer.attr(allocator, IFA_LOCAL, &[_]u8{ 10, 0, 0, 2 });

    const parsed = try parseAddressMessages(allocator, buffer.bytes.items);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 1), parsed.len);
    try std.testing.expectEqual(@as(u8, 24), parsed[0].prefixlen);
    try std.testing.expect(parsed[0].address.?.eql(.{ .v4 = ip.Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) }));
}

test "parse_addresses_handles_ipv6" {
    const allocator = std.testing.allocator;
    var buffer = TestBuffer{};
    defer buffer.deinit(allocator);

    buffer.header(allocator, RTM_NEWADDR, @sizeOf(NlMsgHeader) + @sizeOf(IfAddrMsg) + attrWireLen(16));
    const info = IfAddrMsg{ .family = 10, .prefixlen = 64, .flags = 0, .scope = 0, .index = 1 };
    buffer.raw(allocator, std.mem.asBytes(&info));
    buffer.attr(allocator, IFA_ADDRESS, &[_]u8{
        0xfe, 0x80, 0, 0, 0, 0, 0, 0,
        0,    0,    0, 0, 0, 0, 0, 1,
    });

    const parsed = try parseAddressMessages(allocator, buffer.bytes.items);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 1), parsed.len);
    try std.testing.expect(parsed[0].address.?.eql(
        .{ .v6 = ip.Ipv6Address.fromBytes(.{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }) },
    ));
}

test "prefixlen_to_netmask_boundaries" {
    const v4 = ip.IpAddress{ .v4 = ip.Ipv4Address.fromBytes(.{ 0, 0, 0, 0 }) };
    try std.testing.expect(prefixlenToNetmask(v4, 0).?.v4.eql(ip.Ipv4Address.fromBytes(.{ 0, 0, 0, 0 })));
    try std.testing.expect(prefixlenToNetmask(v4, 24).?.v4.eql(ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 0 })));
    try std.testing.expect(prefixlenToNetmask(v4, 32).?.v4.eql(ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 255 })));
    try std.testing.expect(prefixlenToNetmask(v4, 200).?.v4.eql(ip.Ipv4Address.fromBytes(.{ 255, 255, 255, 255 })));

    const v6 = ip.IpAddress{ .v6 = ip.Ipv6Address.fromU128(0) };
    const mask64 = prefixlenToNetmask(v6, 64).?;
    try std.testing.expectEqual(@as(u128, (@as(u128, 0xffff_ffff_ffff_ffff) << 64)), mask64.v6.toU128());
    try std.testing.expectEqual(@as(u128, std.math.maxInt(u128)), prefixlenToNetmask(v6, 200).?.v6.toU128());
}

test "truncated_attr_stops_parse_without_hang" {
    const allocator = std.testing.allocator;
    // 声明长度越界的 rtattr：解析器应截断该属性而不越界。
    var buffer = TestBuffer{};
    defer buffer.deinit(allocator);
    buffer.header(allocator, RTM_NEWLINK, @sizeOf(NlMsgHeader) + @sizeOf(IfInfoMsg) + 4);
    const info = IfInfoMsg{ .family = 0, .pad = 0, .link_type = 1, .index = 9, .flags = 0, .change = 0 };
    buffer.raw(allocator, std.mem.asBytes(&info));
    var head: [4]u8 = undefined;
    std.mem.writeInt(u16, head[0..2], 500, .little); // 声明 500 字节但缓冲只剩 4
    std.mem.writeInt(u16, head[2..4], IFLA_IFNAME, .little);
    buffer.raw(allocator, &head);

    const parsed = try parseLinkMessages(allocator, buffer.bytes.items);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 1), parsed.len);
    try std.testing.expectEqual(@as(?[]const u8, null), parsed[0].name);
}
