//! Linux AF_PACKET 裸 syscall 底层（sniff/spoof 共用；不经 libc）。
//!
//! 见 `doc/syscall-surface.md`：本模块与 netlink 同款纪律——socket/bind/
//! sendto/recvfrom/ioctl/poll 全部直接发系统调用。仅 Linux 引用；
//! 其他平台由上层（sniff/spoof）返回 NotImplemented，本文件函数不被分析。

const std = @import("std");
const err = @import("../err.zig");
const bpf_filter = @import("bpf_filter.zig");

pub const AF_PACKET: u64 = 17;
pub const SOCK_RAW: u64 = 3;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_CLOEXEC: u64 = 0x80000;
pub const AF_INET: u64 = 2;

/// 线上（网络序）`ETH_P_ALL`（按平台字节序折算，内存字节恒为 00 03）。
pub const ETH_P_ALL_BE: u16 = std.mem.nativeToBig(u16, 0x0003);
pub const SIOCGIFINDEX: u64 = 0x8933;
pub const SOL_SOCKET: u64 = 1;
pub const SO_ATTACH_FILTER: u64 = 26;

/// `struct sockaddr_ll`（packet(7)）。
pub const SockaddrLl = extern struct {
    family: u16 = AF_PACKET,
    /// 网络序协议（bind 用 `ETH_P_ALL_BE`，发送用帧的 ethertype）。
    protocol: u16 = 0,
    ifindex: i32,
    hatype: u16 = 0,
    pkttype: u8 = 0,
    halen: u8 = 0,
    address: [8]u8 = @splat(0),
};

/// `struct ifreq` 的 name+ifindex 布局（ioctl 只用这两段）。
const ifreq_name_len: usize = 16;
const IfReq = extern struct {
    name: [ifreq_name_len]u8,
    ifindex: i32,
};

fn syscallOk(result: u64) bool {
    return std.os.linux.errno(result) == .SUCCESS;
}

/// 打开 AF_PACKET 套接字；`protocol_be` 为网络序协议（0 = 只发不收）。
pub fn openSocket(protocol_be: u16) err.Error!i32 {
    const result = std.os.linux.syscall3(.socket, AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, protocol_be);
    if (!syscallOk(result)) return err.Error.System;
    return @intCast(result);
}

/// 设备名 → 接口索引（ioctl `SIOCGIFINDEX`）。
pub fn ifIndex(device: []const u8) err.Error!u32 {
    if (device.len == 0 or device.len >= ifreq_name_len) return err.Error.InvalidParameter;
    const fd_result = std.os.linux.syscall3(.socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (!syscallOk(fd_result)) return err.Error.System;
    const fd: i32 = @intCast(fd_result);
    defer _ = std.os.linux.close(fd);

    var request: IfReq = .{ .name = @splat(0), .ifindex = 0 };
    @memcpy(request.name[0..device.len], device);
    const ioctl_result = std.os.linux.syscall3(.ioctl, @intCast(fd), SIOCGIFINDEX, @intFromPtr(&request));
    if (!syscallOk(ioctl_result)) return err.Error.NotAvailable; // 设备不存在
    if (request.ifindex <= 0) return err.Error.NotAvailable;
    return @intCast(request.ifindex);
}

/// 绑定套接字到接口（嗅探必须；发送可不绑）。
pub fn bindToInterface(fd: i32, ifindex: u32, protocol_be: u16) err.Error!void {
    var address = SockaddrLl{
        .protocol = protocol_be,
        .ifindex = @intCast(ifindex),
    };
    const result = std.os.linux.syscall3(.bind, @intCast(fd), @intFromPtr(&address), @sizeOf(SockaddrLl));
    if (!syscallOk(result)) return err.Error.System;
}

/// 发送一帧（目标 MAC 与 ethertype 取自帧本身）。
pub fn sendFrame(fd: i32, ifindex: u32, frame: []const u8) err.Error!void {
    if (frame.len < 14) return err.Error.InvalidParameter;
    const ether_type_host = std.mem.readInt(u16, frame[12..14], .big);
    var address = SockaddrLl{
        .protocol = std.mem.nativeToBig(u16, ether_type_host),
        .ifindex = @intCast(ifindex),
        .halen = 6,
    };
    @memcpy(address.address[0..6], frame[0..6]);
    const result = std.os.linux.syscall6(
        .sendto,
        @intCast(fd),
        @intFromPtr(frame.ptr),
        frame.len,
        0,
        @intFromPtr(&address),
        @sizeOf(SockaddrLl),
    );
    if (!syscallOk(result)) return err.Error.System;
}

/// 等可读；`timeout_ms` 内无数据返回 false。
pub fn waitReadable(fd: i32, timeout_ms: u32) err.Error!bool {
    var poll_fds = [_]std.os.linux.pollfd{.{
        .fd = fd,
        .events = std.os.linux.POLL.IN,
        .revents = 0,
    }};
    const result = std.os.linux.poll(&poll_fds, 1, @intCast(timeout_ms));
    if (!syscallOk(result)) return err.Error.System;
    return result > 0;
}

/// 收一帧（须先 `waitReadable`）；返回收到长度。
pub fn receiveFrame(fd: i32, buffer: []u8) err.Error!usize {
    const result = std.os.linux.syscall6(
        .recvfrom,
        @intCast(fd),
        @intFromPtr(buffer.ptr),
        buffer.len,
        0,
        0,
        0,
    );
    if (!syscallOk(result)) return err.Error.System;
    return @intCast(result);
}

/// 挂接经典 BPF 过滤器（`SO_ATTACH_FILTER`；内核复制指令）。
pub fn attachFilter(fd: i32, insns: []const bpf_filter.Insn) err.Error!void {
    if (insns.len == 0 or insns.len > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const SockFprog = extern struct {
        len: u16,
        filter: [*]const bpf_filter.Insn,
    };
    var program = SockFprog{ .len = @intCast(insns.len), .filter = insns.ptr };
    const result = std.os.linux.syscall5(
        .setsockopt,
        @intCast(fd),
        SOL_SOCKET,
        SO_ATTACH_FILTER,
        @intFromPtr(&program),
        @sizeOf(SockFprog),
    );
    if (!syscallOk(result)) return err.Error.System;
}

/// 关闭套接字。
pub fn closeSocket(fd: i32) void {
    _ = std.os.linux.close(fd);
}
