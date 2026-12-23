//! macOS BPF 捕获与链路写后端（/dev/bpf；不经 libpcap）。
//!
//! 常量取自 macOS `net/bpf.h`（_IOC 编码与 bpf_hdr 布局）。仅 macOS 分支
//! 引用；`FrameIterator` 为纯函数，全平台可测（CI 用合成缓冲）。
//! 读路径：BIOCSBLEN → BIOCSETIF → BIOCIMMEDIATE → BIOCGDLT，随后
//! poll + read；写路径以 O_RDWR 打开并设置 BIOCSHDRCMPLT 后 write 完整帧。
//! 一读可能含多帧，由 `FrameIterator` 逐帧切出。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const bpf_filter = @import("bpf_filter.zig");

pub const buffer_size: usize = 65536;

// ioctl 编码（sys/ioccom.h 的 _IOC：inout | len<<16 | group<<8 | num）。
pub const ioctl_biocsblen: c_ulong = 0xc0044266; // _IOWR('B',102,u_int)
pub const ioctl_biocsetif: c_ulong = 0x8020426c; // _IOW('B',108,struct ifreq)
pub const ioctl_biocimmediate: c_ulong = 0x80044270; // _IOW('B',112,u_int)
pub const ioctl_biocgdlt: c_ulong = 0x4004426a; // _IOR('B',106,u_int)
pub const ioctl_biocsetf: c_ulong = 0x80104267; // _IOW('B',103,struct bpf_program)
pub const ioctl_biocshdrcmplt: c_ulong = 0x80044275; // _IOW('B',117,u_int)

pub const dlt_en10mb: u32 = 1;
pub const dlt_raw: u32 = 12;

const o_rdonly: c_int = 0;
const o_rdwr: c_int = 2;
const o_nonblock: c_int = 0x4;
const o_cloexec: c_int = 0x01000000;

extern "c" fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) c_int;
extern "c" fn read(fd: c_int, buf: [*]u8, count: usize) isize;
extern "c" fn write(fd: c_int, buf: [*]const u8, count: usize) isize;
extern "c" fn close(fd: c_int) c_int;

/// 打开的 BPF 通道。
pub const Opened = struct {
    fd: c_int,
    /// DLT 原始编号（DLT_EN10MB=1，DLT_RAW=12）。
    dlt: u32,
};

/// 打开第一个可用的 `/dev/bpfN` 并绑定设备。
///
/// 设备名长度须 < 16；全部 BPF 设备不可用（权限/占用）时返回 `NotAvailable`。
pub fn openDevice(allocator: std.mem.Allocator, device: []const u8) err.Error!Opened {
    if (device.len == 0 or device.len >= 16) return err.Error.InvalidParameter;
    var index: u32 = 0;
    while (index < 256) : (index += 1) {
        const path = allocator.printSentinel("/dev/bpf{d}", .{index}, 0) catch
            return err.Error.OutOfMemory;
        defer allocator.free(path);
        const fd = open(path.ptr, o_rdonly | o_nonblock | o_cloexec);
        if (fd < 0) continue;
        errdefer _ = close(fd);

        var size: c_uint = @intCast(buffer_size);
        if (ioctl(fd, ioctl_biocsblen, &size) != 0) {
            _ = close(fd);
            continue;
        }
        var ifreq: [32]u8 = @splat(0);
        @memcpy(ifreq[0..device.len], device);
        if (ioctl(fd, ioctl_biocsetif, &ifreq) != 0) {
            // 典型 EBUSY：该 bpfN 已被占用，换下一个。
            _ = close(fd);
            continue;
        }
        var immediate: c_uint = 1;
        _ = ioctl(fd, ioctl_biocimmediate, &immediate);
        var dlt: c_uint = 0;
        if (ioctl(fd, ioctl_biocgdlt, &dlt) != 0) {
            _ = close(fd);
            continue;
        }
        return .{ .fd = fd, .dlt = dlt };
    }
    return err.Error.NotAvailable;
}

/// 以可写方式打开 BPF 通道并绑定 Ethernet 接口。
///
/// 设置 `BIOCSHDRCMPLT=1`，允许链路层伪造调用方提供的完整 Ethernet 帧。
pub fn openWriteDevice(device: []const u8) err.Error!Opened {
    if (device.len == 0 or device.len >= 16) return err.Error.InvalidParameter;
    var path_buffer: [32]u8 = undefined;
    var index: u32 = 0;
    while (index < 256) : (index += 1) {
        const path = std.fmt.bufPrintSentinel(
            &path_buffer,
            "/dev/bpf{d}",
            .{index},
            0,
        ) catch return err.Error.System;
        const fd = open(path.ptr, o_rdwr | o_cloexec);
        if (fd < 0) continue;
        errdefer _ = close(fd);

        var size: c_uint = @intCast(buffer_size);
        if (ioctl(fd, ioctl_biocsblen, &size) != 0) {
            _ = close(fd);
            continue;
        }
        var ifreq: [32]u8 = @splat(0);
        @memcpy(ifreq[0..device.len], device);
        if (ioctl(fd, ioctl_biocsetif, &ifreq) != 0) {
            _ = close(fd);
            continue;
        }
        var copy_source: c_uint = 1;
        if (ioctl(fd, ioctl_biocshdrcmplt, &copy_source) != 0) {
            _ = close(fd);
            continue;
        }
        var dlt: c_uint = 0;
        if (ioctl(fd, ioctl_biocgdlt, &dlt) != 0) {
            _ = close(fd);
            continue;
        }
        return .{ .fd = fd, .dlt = dlt };
    }
    return err.Error.NotAvailable;
}

/// 挂接经典 BPF 过滤器（`BIOCSETF`；内核复制指令）。
pub fn attachFilter(fd: c_int, insns: []const bpf_filter.Insn) err.Error!void {
    if (insns.len == 0) return err.Error.InvalidParameter;
    const BpfProgram = extern struct {
        len: c_uint,
        insns: [*]const bpf_filter.Insn,
    };
    var program = BpfProgram{ .len = @intCast(insns.len), .insns = insns.ptr };
    if (ioctl(fd, ioctl_biocsetf, &program) != 0) return err.Error.System;
}

/// 等可读；`timeout_ms` 内无事件返回 false。
pub fn waitReadable(fd: c_int, timeout_ms: u32) err.Error!bool {
    var poll_fds = [_]std.posix.pollfd{.{
        .fd = fd,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const ready = std.posix.poll(&poll_fds, @intCast(timeout_ms)) catch return err.Error.System;
    return ready > 0;
}

/// 读一块 BPF 缓冲（可能含多帧）；无数据或可忽略错误返回 0。
pub fn readChunk(fd: c_int, buffer: []u8) err.Error!usize {
    const count = read(fd, buffer.ptr, buffer.len);
    if (count <= 0) return 0;
    return @intCast(count);
}

/// 通过可写 BPF 通道发出一帧完整 Ethernet 报文。
pub fn writeFrame(fd: c_int, frame: []const u8) err.Error!void {
    if (frame.len == 0) return err.Error.InvalidParameter;
    const written = write(fd, frame.ptr, frame.len);
    if (written < 0 or @as(usize, @intCast(written)) != frame.len) {
        return err.Error.System;
    }
}

/// 关闭通道。
pub fn closeHandle(fd: c_int) void {
    _ = close(fd);
}

/// 逐帧切出 BPF 缓冲中的记录。
///
/// `bpf_hdr`（macOS）：`BPF_TIMEVAL=timeval32`（4+4），caplen@8、
/// datalen@12、hdrlen@16（u16），结构 20 字节；数据从 `hdrlen` 起，
/// 下一帧按 4 字节对齐（经 SDK 头文件 C 探针核对）。
pub const FrameIterator = struct {
    buffer: []const u8,
    offset: usize = 0,

    const caplen_offset = 8;
    const hdrlen_offset = 16;
    const minimum_header = 18;

    /// 下一帧；缓冲耗尽或截断返回 null。
    pub fn next(self: *FrameIterator) ?[]const u8 {
        while (self.offset + minimum_header <= self.buffer.len) {
            const caplen = std.mem.readInt(u32, self.buffer[self.offset + caplen_offset ..][0..4], .native);
            const hdrlen = std.mem.readInt(u16, self.buffer[self.offset + hdrlen_offset ..][0..2], .native);
            if (hdrlen < minimum_header) return null;
            const data_start = self.offset + hdrlen;
            const data_end = data_start + caplen;
            if (data_start > self.buffer.len or data_end > self.buffer.len) return null;
            const frame = self.buffer[data_start..data_end];
            self.offset = std.mem.alignForward(usize, data_end, 4);
            return frame;
        }
        return null;
    }
};

test "bpf_frame_iterator_splits_records" {
    // 两条记录：hdrlen=20，帧 "abc"（对齐到 4）与帧 "de"。
    var buffer: [52]u8 = @splat(0);
    std.mem.writeInt(u16, buffer[16..18], 20, .native);
    std.mem.writeInt(u32, buffer[8..12], 3, .native);
    buffer[20] = 'a';
    buffer[21] = 'b';
    buffer[22] = 'c';
    const second = 20 + 4; // 第一帧按 4 对齐后
    std.mem.writeInt(u16, buffer[second + 16 ..][0..2], 20, .native);
    std.mem.writeInt(u32, buffer[second + 8 ..][0..4], 2, .native);
    buffer[second + 20] = 'd';
    buffer[second + 21] = 'e';

    var iterator = FrameIterator{ .buffer = &buffer };
    try std.testing.expectEqualStrings("abc", iterator.next().?);
    try std.testing.expectEqualStrings("de", iterator.next().?);
    try std.testing.expectEqual(@as(?[]const u8, null), iterator.next());
}

test "bpf_frame_iterator_drops_truncated" {
    var buffer: [30]u8 = @splat(0);
    std.mem.writeInt(u16, buffer[16..18], 20, .native);
    std.mem.writeInt(u32, buffer[8..12], 100, .native); // caplen 超出缓冲
    var iterator = FrameIterator{ .buffer = &buffer };
    try std.testing.expectEqual(@as(?[]const u8, null), iterator.next());
}
