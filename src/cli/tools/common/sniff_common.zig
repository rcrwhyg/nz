//! sniff 族共用：通道工厂与缺省设备选择（工具 7–11）。
//!
//! 生产走真 `Sniff` 通道；CI 用 `FakeChannelFactory` 注入帧。
//! 缺省设备取第一块以太网卡（不要求 MAC，兼容 macOS 现状）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");

/// 将任意嗅探通道适配为 raw-IP + IP 重组 + TCP 重排读取层。
///
/// 底层通道只负责交付原始帧；`raw_ip` 打开时在此按 DLT 剥掉链路头。
/// 包装器保存原通道指针用于唯一一次 `close()`，副本只用于读取。
pub fn FilteredChannel(comptime Channel: type) type {
    const RawIp = struct {
        channel: Channel,
        raw_ip: bool,

        pub fn read(
            self: *@This(),
            buffer: []u8,
            timeout_ms: u32,
        ) nz_net.err.Error!?[]u8 {
            while (true) {
                const frame = (try self.channel.read(buffer, timeout_ms)) orelse
                    return null;
                if (!self.raw_ip) return frame;
                switch (self.channel.dlt()) {
                    .raw => return frame,
                    .ether => {
                        const decoded = nz_net.pkt.EthernetFrame.decode(
                            frame,
                        ) catch continue;
                        const ether_type = decoded.frame.resolvedEtherType();
                        if (!ether_type.eql(.{ .ipv4 = {} }) and
                            !ether_type.eql(.{ .ipv6 = {} }))
                        {
                            continue;
                        }
                        std.mem.copyForwards(
                            u8,
                            buffer[0..decoded.payload.len],
                            decoded.payload,
                        );
                        return buffer[0..decoded.payload.len];
                    },
                    .other => return null,
                }
            }
        }

        pub fn dlt(self: *const @This()) nz_net.net.sniff.Dlt {
            if (self.raw_ip) return .raw;
            return self.channel.dlt();
        }

        pub fn ended(self: *const @This()) bool {
            return self.channel.ended();
        }
    };

    return struct {
        const Self = @This();

        raw: RawIp,
        filters: nz_net.net.sniff.ReadFilters(RawIp),
        owner: *Channel,

        /// 初始化包装读取层。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            owner: *Channel,
            raw_ip: bool,
            ip_reassembly: bool,
            tcp_reorder: bool,
        ) Self {
            const raw = RawIp{ .channel = owner.*, .raw_ip = raw_ip };
            return .{
                .raw = raw,
                .filters = nz_net.net.sniff.ReadFilters(RawIp).init(
                    allocator,
                    io,
                    raw,
                    .{
                        .ip_reassembly = ip_reassembly,
                        .tcp_reorder = tcp_reorder,
                    },
                ),
                .owner = owner,
            };
        }

        /// 释放过滤器缓存。
        pub fn deinit(self: *Self) void {
            self.filters.deinit();
        }

        /// 读取下一帧。
        pub fn read(
            self: *Self,
            buffer: []u8,
            timeout_ms: u32,
        ) nz_net.err.Error!?[]u8 {
            return self.filters.read(buffer, timeout_ms);
        }

        /// 当前读取层 DLT。
        pub fn dlt(self: *const Self) nz_net.net.sniff.Dlt {
            return self.filters.dlt();
        }

        /// 假通道或底层源是否读尽。
        pub fn ended(self: *const Self) bool {
            return self.filters.ended();
        }

        /// 关闭底层通道（包装器自身不重复关闭）。
        pub fn close(self: *Self) void {
            self.owner.close();
        }
    };
}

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
