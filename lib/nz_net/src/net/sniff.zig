//! 嗅探通道（对照 `spec/netwib/net-sniff.md`；首期切片）。
//!
//! 已实现：以太网链路路径 `openSniff(device, null)` + `dlt()` + 带超时
//! `read()`，Linux AF_PACKET 裸 syscall；假后端（预置帧）供测试注入。
//! 待续（见 spec）：真后端过滤器（BPF 编译，v1 显式拒绝）、rawip DLT、
//! 重组/重排读过滤器、macOS BPF 后端、`--losepriv` 降权。
//!
//! 真路径需 CAP_NET_RAW/root；CI 全走假后端。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const af_packet = @import("af_packet.zig");

/// 通道链路层类型。
pub const Dlt = enum {
    /// 以太网帧。
    ether,
    /// 从 IP 头起（rawip）。
    raw,
    /// 其它。
    other,

    /// 稳定小写名（工具 13 展示用；对齐工具 12 参数值名）。
    pub fn asText(self: Dlt) []const u8 {
        return switch (self) {
            .ether => "ether",
            .raw => "raw",
            .other => "unknown",
        };
    }
};

/// 真嗅探通道（Linux；其他平台后端待交付）。
pub const Sniff = struct {
    fd: i32,

    /// 打开设备上的嗅探通道。
    ///
    /// `filter` 非 null 时返回 `NotImplemented`（真后端过滤器待续；
    /// 显式拒绝而非静默忽略）。
    pub fn open(io: std.Io, device: []const u8, filter: ?[]const u8) err.Error!Sniff {
        _ = io;
        if (comptime builtin.target.os.tag == .linux) return openLinux(device, filter);
        return err.Error.NotImplemented; // macOS BPF 后端（net-sniff 1b）
    }

    fn openLinux(device: []const u8, filter: ?[]const u8) err.Error!Sniff {
        if (filter != null) return err.Error.NotImplemented;
        const fd = try af_packet.openSocket(af_packet.ETH_P_ALL_BE);
        errdefer af_packet.closeSocket(fd);
        const index = try af_packet.ifIndex(device);
        try af_packet.bindToInterface(fd, index, af_packet.ETH_P_ALL_BE);
        return .{ .fd = fd };
    }

    /// 通道 DLT（v1 恒为以太网）。
    pub fn dlt(self: *const Sniff) Dlt {
        _ = self;
        return .ether;
    }

    /// 真通道恒未读尽（`read` 的 null 表示超时，应继续读）。
    pub fn ended(self: *const Sniff) bool {
        _ = self;
        return false;
    }

    /// 读下一帧；`timeout_ms` 内无帧返回 null。返回切片指向 `buffer`。
    pub fn read(self: *Sniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        if (!try af_packet.waitReadable(self.fd, timeout_ms)) return null;
        const received = try af_packet.receiveFrame(self.fd, buffer);
        return buffer[0..received];
    }

    /// 关闭通道。
    pub fn close(self: *Sniff) void {
        af_packet.closeSocket(self.fd);
    }
};

/// 假嗅探通道：按序交出预置帧（测试注入）。
pub const FakeSniff = struct {
    frames: []const []const u8,
    next_index: usize = 0,
    /// 通道 DLT（缺省以太网；`withDlt` 可改为 raw/other）。
    dlt_type: Dlt = .ether,

    /// 由预置帧构造（DLT 以太网）。
    pub fn fromFrames(frames: []const []const u8) FakeSniff {
        return .{ .frames = frames };
    }

    /// 由预置帧与指定 DLT 构造。
    pub fn withDlt(frames: []const []const u8, dlt_type: Dlt) FakeSniff {
        return .{ .frames = frames, .dlt_type = dlt_type };
    }

    /// 通道 DLT。
    pub fn dlt(self: *const FakeSniff) Dlt {
        return self.dlt_type;
    }

    /// 读下一帧；耗尽返回 null（`timeout_ms` 对假通道无意义）。
    ///
    /// 返回类型与真通道一致（错误联合），便于同一段调用代码注入两种后端。
    pub fn read(self: *FakeSniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        _ = timeout_ms;
        if (self.next_index >= self.frames.len) return null;
        const frame = self.frames[self.next_index];
        self.next_index += 1;
        if (frame.len > buffer.len) return null;
        @memcpy(buffer[0..frame.len], frame);
        return buffer[0..frame.len];
    }

    /// 假通道是否已读尽（`null` 且 `ended()` 为 true 表示回放结束）。
    pub fn ended(self: *const FakeSniff) bool {
        return self.next_index >= self.frames.len;
    }

    /// 假通道无需关闭（与真通道接口对齐）。
    pub fn close(self: *FakeSniff) void {
        _ = self;
    }
};

test "sniff_fake_yields_injected" {
    const frame_a: [60]u8 = @splat(0x01);
    const frame_b: [60]u8 = @splat(0x02);
    var fake = FakeSniff.fromFrames(&.{ &frame_a, &frame_b });
    try std.testing.expectEqual(Dlt.ether, fake.dlt());
    var buffer: [128]u8 = undefined;
    const first = (try fake.read(&buffer, 0)).?;
    try std.testing.expectEqualSlices(u8, &frame_a, first);
    const second = (try fake.read(&buffer, 0)).?;
    try std.testing.expectEqualSlices(u8, &frame_b, second);
    try std.testing.expectEqual(@as(?[]u8, null), try fake.read(&buffer, 0));
}

test "sniff_fake_dlt_ether" {
    var fake = FakeSniff.fromFrames(&.{});
    try std.testing.expectEqual(Dlt.ether, fake.dlt());
}

test "sniff_real_filter_not_implemented" {
    // 真后端过滤器显式拒绝（待续项，不静默忽略）。
    try std.testing.expectError(err.Error.NotImplemented, Sniff.open(undefined, "lo", "host 1.2.3.4"));
}
