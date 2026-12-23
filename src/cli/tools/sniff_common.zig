//! sniff 族共用：通道工厂与缺省设备选择（工具 7–11）。
//!
//! 生产走真 `Sniff` 通道；CI 用 `FakeChannelFactory` 注入帧。
//! 缺省设备取第一块以太网卡（不要求 MAC，兼容 macOS 现状）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");

/// 假通道工厂（测试注入）。
pub const FakeChannelFactory = struct {
    /// 预置帧。
    frames: []const []const u8,
    /// 通道 DLT（缺省以太网）。
    dlt_type: nz_net.net.sniff.Dlt = .ether,
    /// 注入的降权调用次数。
    privilege_drop_calls: u32 = 0,
    /// 为 true 时模拟降权失败。
    privilege_drop_fails: bool = false,

    /// 忽略设备/过滤参数，返回按序交出帧的假通道。
    pub fn open(
        self: *FakeChannelFactory,
        device: ?[]const u8,
        filter: ?[]const u8,
    ) nz_net.err.Error!nz_net.net.sniff.FakeSniff {
        _ = device;
        _ = filter;
        return nz_net.net.sniff.FakeSniff.withDlt(self.frames, self.dlt_type);
    }

    /// 记录降权调用，不修改测试进程凭据。
    pub fn dropPrivileges(self: *FakeChannelFactory) nz_net.err.Error!void {
        self.privilege_drop_calls += 1;
        if (self.privilege_drop_fails) return nz_net.err.Error.System;
    }
};

/// 生产通道工厂：真 AF_PACKET 通道。
pub const SystemChannelFactory = struct {
    ctx: *cli_mod.RunCtx,

    /// 打开真通道；未给设备时取第一块以太网卡。
    pub fn open(
        self: *SystemChannelFactory,
        device: ?[]const u8,
        filter: ?[]const u8,
    ) nz_net.err.Error!nz_net.net.sniff.Sniff {
        const name = device orelse try defaultDevice(self.ctx);
        return nz_net.net.sniff.Sniff.open(self.ctx.io, self.ctx.allocator, name, filter);
    }

    /// 打开通道后降到 Linux `nobody`。
    pub fn dropPrivileges(self: *SystemChannelFactory) nz_net.err.Error!void {
        return nz_net.net.sniff.dropPrivilegesToNobody(
            self.ctx.io,
            self.ctx.allocator,
        );
    }
};

/// 选择第一块以太网卡（sniff/spoof 缺省设备）。
pub fn defaultDevice(ctx: *cli_mod.RunCtx) nz_net.err.Error![]const u8 {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io) catch
        return nz_net.err.Error.System;
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    for (snapshot.devices) |dev| {
        if (dev.hardware_type == .ethernet) {
            return ctx.allocator.dupe(u8, dev.real_name) catch nz_net.err.Error.OutOfMemory;
        }
    }
    return nz_net.err.Error.NotAvailable;
}

test "sniff_common_fake_channel_yields_frames" {
    var factory = FakeChannelFactory{ .frames = &.{&[_]u8{ 1, 2, 3 }} };
    var channel = try factory.open(null, null);
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, (try channel.read(&buffer, 0)).?);
    try std.testing.expectEqual(@as(?[]u8, null), try channel.read(&buffer, 0));
    try std.testing.expect(channel.ended());
}
