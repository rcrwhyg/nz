//! 伪造发送通道（对照 `spec/netwib/net-spoof.md`；首期切片）。
//!
//! 已实现：链路路径 `openSpoofLink(device)` + `send(frame)`，Linux
//! AF_PACKET 裸 syscall；假后端（记录发出的帧）供测试。待续（见 spec）：
//! IP 路径与 `--spoofip` 策略、macOS BPF 后端、Windows。
//!
//! 真路径需 CAP_NET_RAW/root；CI 全走假后端。仅本机/实验室/书面授权目标。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const af_packet = @import("af_packet.zig");
const sniff = @import("sniff.zig");

/// 真链路发送通道（Linux；其他平台后端待交付）。
pub const LinkSpoof = struct {
    fd: i32,
    ifindex: u32,

    /// 按设备打开链路发送通道。
    pub fn open(io: std.Io, device: []const u8) err.Error!LinkSpoof {
        _ = io;
        if (comptime builtin.target.os.tag == .linux) return openLinux(device);
        return err.Error.NotImplemented; // macOS BPF 后端（net-spoof 1b）
    }

    fn openLinux(device: []const u8) err.Error!LinkSpoof {
        // protocol 0：只发不收；ethertype 由 send 时帧内容决定。
        const fd = try af_packet.openSocket(0);
        errdefer af_packet.closeSocket(fd);
        const index = try af_packet.ifIndex(device);
        return .{ .fd = fd, .ifindex = index };
    }

    /// 发出一帧完整以太网帧（目标 MAC/ethertype 取自帧本身）。
    pub fn send(self: *LinkSpoof, frame: []const u8) err.Error!void {
        try af_packet.sendFrame(self.fd, self.ifindex, frame);
    }

    /// 链路通道的 DLT（当前仅以太网）。
    pub fn dlt(self: *const LinkSpoof) sniff.Dlt {
        _ = self;
        return .ether;
    }

    /// 关闭通道。
    pub fn close(self: *LinkSpoof) void {
        af_packet.closeSocket(self.fd);
    }
};

/// 假发送通道：记录发出的帧（测试注入）。
pub const FakeSpoof = struct {
    allocator: std.mem.Allocator,
    sent: std.ArrayList([]u8) = .empty,
    dlt_type: sniff.Dlt = .ether,

    /// 由分配器构造。
    pub fn init(allocator: std.mem.Allocator) FakeSpoof {
        return .{ .allocator = allocator };
    }

    /// 释放已记录的帧。
    pub fn deinit(self: *FakeSpoof) void {
        for (self.sent.items) |frame| self.allocator.free(frame);
        self.sent.deinit(self.allocator);
    }

    /// 记录一帧。
    pub fn send(self: *FakeSpoof, frame: []const u8) err.Error!void {
        const copy = self.allocator.dupe(u8, frame) catch return err.Error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
    }

    /// 假通道的 DLT；测试可改字段模拟不匹配。
    pub fn dlt(self: *const FakeSpoof) sniff.Dlt {
        return self.dlt_type;
    }
};

test "spoof_link_fake_records_frame" {
    const allocator = std.testing.allocator;
    var fake = FakeSpoof.init(allocator);
    defer fake.deinit();
    const frame: [42]u8 = @splat(0xab);
    try fake.send(&frame);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualSlices(u8, &frame, fake.sent.items[0]);
}
