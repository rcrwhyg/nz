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
const ethernet = @import("ethernet.zig");
const ip = @import("ip.zig");
const sniff = @import("sniff.zig");
const system_inventory = @import("system_inventory.zig");

const EthernetAddress = ethernet.EthernetAddress;
const Ipv4Address = ip.Ipv4Address;
const IpAddress = ip.IpAddress;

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

/// IP 级发送的尝试顺序。
pub const IpSendPath = enum {
    /// 通过系统 raw IP 套接字发送。
    raw,
    /// 通过链路 spoof 发送。
    link,
};

/// 链路封装时源 MAC 的填充策略。
pub const LinkSourceMode = enum {
    /// 必须填出源 MAC。
    fill,
    /// 源 MAC 留空。
    blank,
    /// 能填则填，否则留空。
    fill_blank,
};

/// `--spoofip` 策略执行计划。
pub const IpSpoofPlan = struct {
    /// 首选发送路径。
    first: IpSendPath,
    /// 首选失败后的回退路径。
    fallback: ?IpSendPath,
    /// link 路径的源 MAC 模式。
    link_source: LinkSourceMode,
};

/// netwox `spoofip` 策略（含全部别名）。
pub const IpSpoofStrategy = enum {
    /// 仅 raw。
    raw,
    /// 仅链路，强制填源 MAC。
    link_fill,
    /// 仅链路，源 MAC 留空。
    link_blank,
    /// 仅链路，能填则填。
    link_fill_blank,
    /// 先 raw，失败则链路填源 MAC。
    raw_then_link_fill,
    /// 先 raw，失败则链路空源 MAC。
    raw_then_link_blank,
    /// 先 raw，失败则链路能填则填。
    raw_then_link_fill_blank,
    /// 先链路填源 MAC，失败则 raw。
    link_fill_then_raw,
    /// 先链路空源 MAC，失败则 raw。
    link_blank_then_raw,
    /// 先链路能填则填，失败则 raw。
    link_fill_blank_then_raw,

    /// 解析 `--spoofip` 名称或别名。
    pub fn parse(text: []const u8) ?IpSpoofStrategy {
        return if (std.mem.eql(u8, text, "raw"))
            .raw
        else if (std.mem.eql(u8, text, "linkf"))
            .link_fill
        else if (std.mem.eql(u8, text, "linkb"))
            .link_blank
        else if (std.mem.eql(u8, text, "linkfb") or std.mem.eql(u8, text, "link"))
            .link_fill_blank
        else if (std.mem.eql(u8, text, "rawlinkf"))
            .raw_then_link_fill
        else if (std.mem.eql(u8, text, "rawlinkb"))
            .raw_then_link_blank
        else if (std.mem.eql(u8, text, "rawlinkfb") or std.mem.eql(u8, text, "rawlink"))
            .raw_then_link_fill_blank
        else if (std.mem.eql(u8, text, "linkfraw"))
            .link_fill_then_raw
        else if (std.mem.eql(u8, text, "linkbraw"))
            .link_blank_then_raw
        else if (std.mem.eql(u8, text, "linkfbraw") or
            std.mem.eql(u8, text, "linkraw") or
            std.mem.eql(u8, text, "best"))
            .link_fill_blank_then_raw
        else
            null;
    }

    /// 转为策略执行计划。
    pub fn plan(self: IpSpoofStrategy) IpSpoofPlan {
        return switch (self) {
            .raw => .{ .first = .raw, .fallback = null, .link_source = .fill_blank },
            .link_fill => .{ .first = .link, .fallback = null, .link_source = .fill },
            .link_blank => .{ .first = .link, .fallback = null, .link_source = .blank },
            .link_fill_blank => .{ .first = .link, .fallback = null, .link_source = .fill_blank },
            .raw_then_link_fill => .{ .first = .raw, .fallback = .link, .link_source = .fill },
            .raw_then_link_blank => .{ .first = .raw, .fallback = .link, .link_source = .blank },
            .raw_then_link_fill_blank => .{
                .first = .raw,
                .fallback = .link,
                .link_source = .fill_blank,
            },
            .link_fill_then_raw => .{ .first = .link, .fallback = .raw, .link_source = .fill },
            .link_blank_then_raw => .{ .first = .link, .fallback = .raw, .link_source = .blank },
            .link_fill_blank_then_raw => .{
                .first = .link,
                .fallback = .raw,
                .link_source = .fill_blank,
            },
        };
    }
};

/// Linux raw IPv4 发送通道（其他平台返回 NotImplemented）。
pub const RawIpSpoof = struct {
    fd: i32,

    /// 打开 raw IPv4 套接字。
    pub fn open(io: std.Io) err.Error!RawIpSpoof {
        _ = io;
        if (comptime builtin.target.os.tag == .linux) return openLinux();
        return err.Error.NotImplemented;
    }

    fn openLinux() err.Error!RawIpSpoof {
        const result = std.os.linux.syscall3(
            .socket,
            af_packet.AF_INET,
            af_packet.SOCK_RAW | af_packet.SOCK_CLOEXEC,
            IPPROTO_RAW,
        );
        if (std.os.linux.errno(result) != .SUCCESS) return err.Error.System;
        const fd: i32 = @intCast(result);
        errdefer _ = std.os.linux.close(fd);

        var enabled: c_int = 1;
        const set_result = std.os.linux.syscall5(
            .setsockopt,
            @intCast(fd),
            IPPROTO_IP,
            IP_HDRINCL,
            @intFromPtr(&enabled),
            @sizeOf(c_int),
        );
        if (std.os.linux.errno(set_result) != .SUCCESS) return err.Error.System;
        return .{ .fd = fd };
    }

    /// 发送一条从 IPv4 头开始的报文。
    pub fn send(self: *RawIpSpoof, packet: []const u8) err.Error!void {
        if (comptime builtin.target.os.tag != .linux) return err.Error.NotImplemented;
        return self.sendLinux(packet);
    }

    fn sendLinux(self: *RawIpSpoof, packet: []const u8) err.Error!void {
        if (packet.len < 20 or packet[0] >> 4 != 4) return err.Error.InvalidParameter;
        var address = SockaddrIn{
            .family = @intCast(af_packet.AF_INET),
            .port = 0,
            .address = packet[16..20].*,
            .zero = @splat(0),
        };
        const result = std.os.linux.syscall6(
            .sendto,
            @intCast(self.fd),
            @intFromPtr(packet.ptr),
            packet.len,
            0,
            @intFromPtr(&address),
            @sizeOf(SockaddrIn),
        );
        if (std.os.linux.errno(result) != .SUCCESS) return err.Error.System;
    }

    /// 关闭套接字。
    pub fn close(self: *RawIpSpoof) void {
        if (comptime builtin.target.os.tag == .linux) {
            _ = std.os.linux.close(self.fd);
        }
    }
};

const IPPROTO_IP: u64 = 0;
const IP_HDRINCL: u64 = 3;
const IPPROTO_RAW: u64 = 255;

const SockaddrIn = extern struct {
    family: u16,
    port: u16,
    address: [4]u8,
    zero: [8]u8,
};

/// IPv4 级伪造发送通道：按 `--spoofip` 策略在 raw 与链路封装间选择。
pub const IpSpoof = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    strategy: IpSpoofStrategy,
    raw_backend: ?RawIpSpoof = null,

    /// 按策略打开逻辑 IP 通道；真实后端在首次发送时惰性初始化。
    pub fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        strategy: IpSpoofStrategy,
    ) err.Error!IpSpoof {
        return .{ .io = io, .allocator = allocator, .strategy = strategy };
    }

    /// 发送一条从 IPv4 头开始的报文。
    pub fn send(self: *IpSpoof, packet: []const u8) err.Error!void {
        const plan = self.strategy.plan();
        return self.attempt(plan.first, packet, plan.link_source) catch |first_error| {
            const fallback = plan.fallback orelse return first_error;
            return self.attempt(fallback, packet, plan.link_source);
        };
    }

    fn attempt(
        self: *IpSpoof,
        path: IpSendPath,
        packet: []const u8,
        link_source: LinkSourceMode,
    ) err.Error!void {
        return switch (path) {
            .raw => self.sendRaw(packet),
            .link => self.sendLink(packet, link_source),
        };
    }

    fn sendRaw(self: *IpSpoof, packet: []const u8) err.Error!void {
        if (self.raw_backend == null) self.raw_backend = try RawIpSpoof.open(self.io);
        return self.raw_backend.?.send(packet);
    }

    fn sendLink(self: *IpSpoof, packet: []const u8, mode: LinkSourceMode) err.Error!void {
        if (packet.len < 20 or packet[0] >> 4 != 4) return err.Error.InvalidParameter;
        const destination = Ipv4Address.fromBytes(packet[16..20].*);
        const snapshot = try system_inventory.SystemLocalConfiguration.query(
            self.allocator,
            self.io,
        );
        defer {
            snapshot.deinit();
            self.allocator.destroy(snapshot);
        }
        const reach = snapshot.reach(.{ .v4 = destination }) catch
            return err.Error.NotAvailable;
        if (reach.unresolved) return err.Error.NotAvailable;
        const device_number = reach.device_number orelse return err.Error.NotAvailable;
        const destination_mac = reach.destination_ethernet orelse return err.Error.NotAvailable;
        var source_mac = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });
        switch (mode) {
            .fill => source_mac = reach.source_ethernet orelse return err.Error.NotAvailable,
            .blank => {},
            .fill_blank => {
                if (reach.source_ethernet) |address| source_mac = address;
            },
        }
        var device_name: ?[]const u8 = null;
        for (snapshot.devices) |device| {
            if (device.number == device_number) {
                device_name = device.real_name;
                break;
            }
        }
        const name = device_name orelse return err.Error.NotAvailable;
        var channel = try LinkSpoof.open(self.io, name);
        defer channel.close();

        const frame = self.allocator.alloc(u8, 14 + packet.len) catch
            return err.Error.OutOfMemory;
        defer self.allocator.free(frame);
        @memcpy(frame[0..6], &destination_mac.octets);
        @memcpy(frame[6..12], &source_mac.octets);
        std.mem.writeInt(u16, frame[12..14], 0x0800, .big);
        @memcpy(frame[14..], packet);
        try channel.send(frame);
    }

    /// 逻辑 IP 通道的 DLT 为 raw。
    pub fn dlt(self: *const IpSpoof) sniff.Dlt {
        _ = self;
        return .raw;
    }

    /// 关闭惰性初始化的 raw 后端。
    pub fn close(self: *IpSpoof) void {
        if (self.raw_backend) |*raw| raw.close();
        self.raw_backend = null;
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

test "spoof_ip_strategy_parses_all_names" {
    const cases = [_]struct { text: []const u8, expected: IpSpoofStrategy }{
        .{ .text = "raw", .expected = .raw },
        .{ .text = "linkf", .expected = .link_fill },
        .{ .text = "linkb", .expected = .link_blank },
        .{ .text = "linkfb", .expected = .link_fill_blank },
        .{ .text = "rawlinkf", .expected = .raw_then_link_fill },
        .{ .text = "rawlinkb", .expected = .raw_then_link_blank },
        .{ .text = "rawlinkfb", .expected = .raw_then_link_fill_blank },
        .{ .text = "linkfraw", .expected = .link_fill_then_raw },
        .{ .text = "linkbraw", .expected = .link_blank_then_raw },
        .{ .text = "linkfbraw", .expected = .link_fill_blank_then_raw },
        .{ .text = "link", .expected = .link_fill_blank },
        .{ .text = "rawlink", .expected = .raw_then_link_fill_blank },
        .{ .text = "linkraw", .expected = .link_fill_blank_then_raw },
        .{ .text = "best", .expected = .link_fill_blank_then_raw },
    };
    for (cases) |case| {
        try std.testing.expectEqual(case.expected, IpSpoofStrategy.parse(case.text).?);
    }
    try std.testing.expect(IpSpoofStrategy.parse("unknown") == null);
}

test "spoof_ip_best_is_link_then_raw" {
    const plan = IpSpoofStrategy.parse("best").?.plan();
    try std.testing.expectEqual(IpSendPath.link, plan.first);
    try std.testing.expectEqual(@as(?IpSendPath, .raw), plan.fallback);
    try std.testing.expectEqual(LinkSourceMode.fill_blank, plan.link_source);
}
