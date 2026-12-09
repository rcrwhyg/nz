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
        const name = device orelse try self.pickDefaultDevice();
        return nz_net.net.sniff.Sniff.open(self.ctx.io, self.ctx.allocator, name, filter);
    }

    fn pickDefaultDevice(self: *SystemChannelFactory) nz_net.err.Error![]const u8 {
        const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(self.ctx.allocator, self.ctx.io) catch
            return nz_net.err.Error.System;
        defer {
            snapshot.deinit();
            self.ctx.allocator.destroy(snapshot);
        }
        for (snapshot.devices) |dev| {
            if (dev.hardware_type == .ethernet) {
                return self.ctx.allocator.dupe(u8, dev.real_name) catch nz_net.err.Error.OutOfMemory;
            }
        }
        return nz_net.err.Error.NotAvailable;
    }
};

test "sniff_common_fake_channel_yields_frames" {
    var factory = FakeChannelFactory{ .frames = &.{&[_]u8{ 1, 2, 3 }} };
    var channel = try factory.open(null, null);
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, (try channel.read(&buffer, 0)).?);
    try std.testing.expectEqual(@as(?[]u8, null), try channel.read(&buffer, 0));
    try std.testing.expect(channel.ended());
}
