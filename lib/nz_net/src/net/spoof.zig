//! 伪造发送通道（对照 `spec/netwib/net-spoof.md`）。
//!
//! Linux 支持 AF_PACKET 链路与 raw IPv4/IPv6；macOS 支持 BPF 链路与 raw
//! IPv4。Darwin 内核在 raw IPv6 发送时始终自行构造 IPv6 头，无法伪造源地址，
//! 因此 macOS raw IPv6 返回 `NotAvailable`，`best`/link 策略继续走 BPF。
//!
//! 真路径需 CAP_NET_RAW/root；GitHub Actions 以 sudo 运行打开/关闭探针且
//! `require-privileged-tests` 禁止跳过。仅本机/实验室/书面授权目标。

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const err = @import("../err.zig");
const af_packet = @import("af_packet.zig");
const bpf = @import("bpf.zig");
const ethernet = @import("ethernet.zig");
const ip = @import("ip.zig");
const ipfrag = @import("../pkt/ipfrag.zig");
const pkt_ipv4 = @import("../pkt/ipv4.zig");
const pkt_ipv6 = @import("../pkt/ipv6.zig");
const pkt_reasm = @import("../pkt/reasm.zig");
const sniff = @import("sniff.zig");
const system_inventory = @import("system_inventory.zig");

const EthernetAddress = ethernet.EthernetAddress;
const Ipv4Address = ip.Ipv4Address;
const IpAddress = ip.IpAddress;

const IpFamily = enum {
    ipv4,
    ipv6,
};

const ipv4_min_mtu: u32 = 576;
const ipv6_min_mtu: u32 = 1280;

fn familyForPacket(packet: []const u8) ?IpFamily {
    if (packet.len == 0) return null;
    return switch (packet[0] >> 4) {
        4 => .ipv4,
        6 => .ipv6,
        else => null,
    };
}

fn minimumPacketLength(family: IpFamily) usize {
    return switch (family) {
        .ipv4 => 20,
        .ipv6 => 40,
    };
}

/// 当前平台是否支持 raw IPv6 伪造。
///
/// Darwin 的 raw IPv6 socket 由内核强制构造 IPv6 头，不能指定源地址；
/// Windows 不在本仓库零依赖平台范围，因此只有 Linux 返回 true。
pub fn supportsRawIpv6() bool {
    return builtin.target.os.tag == .linux;
}

/// 真链路发送通道（Linux AF_PACKET / macOS BPF）。
pub const LinkSpoof = struct {
    fd: i32,
    ifindex: u32,

    /// 按设备打开链路发送通道。
    pub fn open(io: std.Io, device: []const u8) err.Error!LinkSpoof {
        _ = io;
        if (comptime builtin.target.os.tag == .linux) return openLinux(device);
        if (comptime builtin.target.os.tag == .macos) return openMac(device);
        return err.Error.NotAvailable;
    }

    fn openLinux(device: []const u8) err.Error!LinkSpoof {
        // protocol 0：只发不收；ethertype 由 send 时帧内容决定。
        const fd = try af_packet.openSocket(0);
        errdefer af_packet.closeSocket(fd);
        const index = try af_packet.ifIndex(device);
        return .{ .fd = fd, .ifindex = index };
    }

    fn openMac(device: []const u8) err.Error!LinkSpoof {
        const opened = try bpf.openWriteDevice(device);
        if (opened.dlt != bpf.dlt_en10mb) {
            bpf.closeHandle(opened.fd);
            // The BPF write backend exists; this interface simply does not
            // expose an Ethernet link. Keep the unsupported-interface error
            // distinct from a missing platform implementation.
            return err.Error.NotAvailable;
        }
        return .{ .fd = opened.fd, .ifindex = 0 };
    }

    /// 发出一帧完整以太网帧（目标 MAC/ethertype 取自帧本身）。
    pub fn send(self: *LinkSpoof, frame: []const u8) err.Error!void {
        if (comptime builtin.target.os.tag == .linux) {
            try af_packet.sendFrame(self.fd, self.ifindex, frame);
            return;
        }
        if (comptime builtin.target.os.tag == .macos) {
            return bpf.writeFrame(self.fd, frame);
        }
        return err.Error.NotAvailable;
    }

    /// 链路通道的 DLT（当前仅以太网）。
    pub fn dlt(self: *const LinkSpoof) sniff.Dlt {
        _ = self;
        return .ether;
    }

    /// 关闭通道。
    pub fn close(self: *LinkSpoof) void {
        if (comptime builtin.target.os.tag == .linux) {
            af_packet.closeSocket(self.fd);
        } else if (comptime builtin.target.os.tag == .macos) {
            bpf.closeHandle(self.fd);
        }
    }
};

/// 通过链路通道发送一帧；通道 DLT 必须为 Ethernet。
pub fn sendLinkFrame(channel: anytype, frame: []const u8) err.Error!void {
    if (channel.dlt() != .ether) return err.Error.InvalidParameter;
    return channel.send(frame);
}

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

/// Linux raw IPv4/IPv6、macOS raw IPv4 发送通道。
pub const RawIpSpoof = struct {
    fd: i32,
    family: IpFamily,

    /// 打开 raw IPv4 套接字（兼容入口；IPv6 由 `IpSpoof` 按版本打开）。
    pub fn open(io: std.Io) err.Error!RawIpSpoof {
        return openForFamily(io, .ipv4);
    }

    /// 打开 raw IPv4 套接字；供通道探测复用。
    pub fn openIpv4(io: std.Io) err.Error!RawIpSpoof {
        return openForFamily(io, .ipv4);
    }

    /// 打开 raw IPv6 套接字；平台不支持时返回 `NotAvailable`。
    pub fn openIpv6(io: std.Io) err.Error!RawIpSpoof {
        return openForFamily(io, .ipv6);
    }

    fn openForFamily(io: std.Io, family: IpFamily) err.Error!RawIpSpoof {
        _ = io;
        if (comptime builtin.target.os.tag == .linux) {
            return openForFamilyLinux(family);
        }
        if (comptime builtin.target.os.tag == .macos) {
            return openForFamilyMac(family);
        }
        return err.Error.NotAvailable;
    }

    fn openForFamilyMac(family: IpFamily) err.Error!RawIpSpoof {
        if (family != .ipv4) return err.Error.NotAvailable;
        const fd = mac_socket(mac_af_inet, mac_sock_raw, mac_ipproto_raw);
        if (fd < 0) return err.Error.System;
        errdefer _ = mac_close(fd);
        var enabled: c_int = 1;
        if (mac_setsockopt(
            fd,
            mac_ipproto_ip,
            mac_ip_hdrincl,
            &enabled,
            @sizeOf(c_int),
        ) != 0) {
            return err.Error.System;
        }
        return .{ .fd = fd, .family = family };
    }

    fn openForFamilyLinux(family: IpFamily) err.Error!RawIpSpoof {
        const address_family: u64 = switch (family) {
            .ipv4 => af_packet.AF_INET,
            .ipv6 => AF_INET6,
        };
        const result = std.os.linux.syscall3(
            .socket,
            address_family,
            af_packet.SOCK_RAW | af_packet.SOCK_CLOEXEC,
            IPPROTO_RAW,
        );
        if (std.os.linux.errno(result) != .SUCCESS) return err.Error.System;
        const fd: i32 = @intCast(result);
        errdefer _ = std.os.linux.close(fd);

        var enabled: c_int = 1;
        const option_level: u64 = switch (family) {
            .ipv4 => IPPROTO_IP,
            .ipv6 => IPPROTO_IPV6,
        };
        const option_name: u64 = switch (family) {
            .ipv4 => IP_HDRINCL,
            .ipv6 => IPV6_HDRINCL,
        };
        const set_result = std.os.linux.syscall5(
            .setsockopt,
            @intCast(fd),
            option_level,
            option_name,
            @intFromPtr(&enabled),
            @sizeOf(c_int),
        );
        if (std.os.linux.errno(set_result) != .SUCCESS) return err.Error.System;
        return .{ .fd = fd, .family = family };
    }

    /// 发送一条从 IPv4 或 IPv6 头开始的报文。
    pub fn send(self: *RawIpSpoof, packet: []const u8) err.Error!void {
        if (comptime builtin.target.os.tag == .linux) {
            return self.sendLinux(packet);
        }
        if (comptime builtin.target.os.tag == .macos) {
            return self.sendMac(packet);
        }
        return err.Error.NotAvailable;
    }

    fn sendMac(self: *RawIpSpoof, packet: []const u8) err.Error!void {
        if (self.family != .ipv4) return err.Error.NotAvailable;
        const packet_family = familyForPacket(packet) orelse
            return err.Error.InvalidParameter;
        if (packet_family != .ipv4 or packet.len < minimumPacketLength(.ipv4)) {
            return err.Error.InvalidParameter;
        }
        var address = MacSockaddrIn{
            .len = @sizeOf(MacSockaddrIn),
            .family = @intCast(mac_af_inet),
            .port = 0,
            .address = packet[16..20].*,
            .zero = @splat(0),
        };
        const result = mac_sendto(
            self.fd,
            packet.ptr,
            packet.len,
            0,
            &address,
            @sizeOf(MacSockaddrIn),
        );
        if (result < 0 or @as(usize, @intCast(result)) != packet.len) {
            return err.Error.System;
        }
    }

    fn sendLinux(self: *RawIpSpoof, packet: []const u8) err.Error!void {
        const packet_family = familyForPacket(packet) orelse
            return err.Error.InvalidParameter;
        if (packet_family != self.family) return err.Error.InvalidParameter;
        if (packet.len < minimumPacketLength(packet_family)) {
            return err.Error.InvalidParameter;
        }

        const result = switch (self.family) {
            .ipv4 => blk: {
                var address = SockaddrIn{
                    .family = @intCast(af_packet.AF_INET),
                    .port = 0,
                    .address = packet[16..20].*,
                    .zero = @splat(0),
                };
                break :blk std.os.linux.syscall6(
                    .sendto,
                    @intCast(self.fd),
                    @intFromPtr(packet.ptr),
                    packet.len,
                    0,
                    @intFromPtr(&address),
                    @sizeOf(SockaddrIn),
                );
            },
            .ipv6 => blk: {
                var address = SockaddrIn6{
                    .family = @intCast(AF_INET6),
                    .port = 0,
                    .flowinfo = 0,
                    .address = packet[24..40].*,
                    .scope_id = 0,
                };
                break :blk std.os.linux.syscall6(
                    .sendto,
                    @intCast(self.fd),
                    @intFromPtr(packet.ptr),
                    packet.len,
                    0,
                    @intFromPtr(&address),
                    @sizeOf(SockaddrIn6),
                );
            },
        };
        if (std.os.linux.errno(result) != .SUCCESS) return err.Error.System;
    }

    /// 关闭套接字。
    pub fn close(self: *RawIpSpoof) void {
        if (comptime builtin.target.os.tag == .linux) {
            _ = std.os.linux.close(self.fd);
        } else if (comptime builtin.target.os.tag == .macos) {
            _ = mac_close(self.fd);
        }
    }
};

const AF_INET6: u64 = 10;
const IPPROTO_IP: u64 = 0;
const IPPROTO_IPV6: u64 = 41;
const IP_HDRINCL: u64 = 3;
const IPV6_HDRINCL: u64 = 36;
const IPPROTO_RAW: u64 = 255;
const mac_af_inet: c_int = 2;
const mac_sock_raw: c_int = 3;
const mac_ipproto_raw: c_int = 255;
const mac_ipproto_ip: c_int = 0;
const mac_ip_hdrincl: c_int = 2;

extern "c" fn socket(domain: c_int, socket_type: c_int, protocol: c_int) c_int;
extern "c" fn setsockopt(
    fd: c_int,
    level: c_int,
    option_name: c_int,
    option_value: *const anyopaque,
    option_len: u32,
) c_int;
extern "c" fn sendto(
    fd: c_int,
    buffer: [*]const u8,
    length: usize,
    flags: c_int,
    destination: *const anyopaque,
    destination_len: u32,
) isize;
extern "c" fn close(fd: c_int) c_int;

const mac_socket = socket;
const mac_setsockopt = setsockopt;
const mac_sendto = sendto;
const mac_close = close;

const SockaddrIn = extern struct {
    family: u16,
    port: u16,
    address: [4]u8,
    zero: [8]u8,
};

const MacSockaddrIn = extern struct {
    len: u8,
    family: u8,
    port: u16,
    address: [4]u8,
    zero: [8]u8,
};

const SockaddrIn6 = extern struct {
    family: u16,
    port: u16,
    flowinfo: u32,
    address: [16]u8,
    scope_id: u32,
};

/// IPv4/IPv6 级伪造发送通道：按 `--spoofip` 策略在 raw 与链路封装间选择。
pub const IpSpoof = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    strategy: IpSpoofStrategy,
    raw_ipv4_backend: ?RawIpSpoof = null,
    raw_ipv6_backend: ?RawIpSpoof = null,

    /// 按策略打开逻辑 IP 通道；真实后端在首次发送时惰性初始化。
    pub fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        strategy: IpSpoofStrategy,
    ) err.Error!IpSpoof {
        return .{ .io = io, .allocator = allocator, .strategy = strategy };
    }

    /// 发送一条从 IPv4 或 IPv6 头开始的报文。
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
        const family = familyForPacket(packet) orelse
            return err.Error.InvalidParameter;
        if (packet.len < minimumPacketLength(family)) {
            return err.Error.InvalidParameter;
        }
        switch (family) {
            .ipv4 => {
                if (self.raw_ipv4_backend == null) {
                    self.raw_ipv4_backend = try RawIpSpoof.openForFamily(self.io, .ipv4);
                }
                return self.raw_ipv4_backend.?.send(packet);
            },
            .ipv6 => {
                if (self.raw_ipv6_backend == null) {
                    self.raw_ipv6_backend = try RawIpSpoof.openForFamily(self.io, .ipv6);
                }
                return self.raw_ipv6_backend.?.send(packet);
            },
        }
    }

    fn sendLink(self: *IpSpoof, packet: []const u8, mode: LinkSourceMode) err.Error!void {
        const target = linkTarget(packet) orelse return err.Error.InvalidParameter;
        const snapshot = try system_inventory.SystemLocalConfiguration.query(
            self.allocator,
            self.io,
        );
        defer {
            snapshot.deinit();
            self.allocator.destroy(snapshot);
        }
        const reach = snapshot.reach(target.destination) catch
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

        const mtu = minimumLinkMtu(packet) orelse return err.Error.InvalidParameter;
        _ = try sendLinkPacket(
            self.allocator,
            &channel,
            destination_mac,
            source_mac,
            target.ether_type,
            packet,
            mtu,
        );
    }

    /// 逻辑 IP 通道的 DLT 为 raw。
    pub fn dlt(self: *const IpSpoof) sniff.Dlt {
        _ = self;
        return .raw;
    }

    /// 关闭惰性初始化的 raw 后端。
    pub fn close(self: *IpSpoof) void {
        if (self.raw_ipv4_backend) |*raw| raw.close();
        if (self.raw_ipv6_backend) |*raw| raw.close();
        self.raw_ipv4_backend = null;
        self.raw_ipv6_backend = null;
    }
};

const LinkTarget = struct {
    destination: IpAddress,
    ether_type: u16,
};

fn linkTarget(packet: []const u8) ?LinkTarget {
    const family = familyForPacket(packet) orelse return null;
    if (packet.len < minimumPacketLength(family)) return null;
    return switch (family) {
        .ipv4 => .{
            .destination = .{ .v4 = Ipv4Address.fromBytes(packet[16..20].*) },
            .ether_type = 0x0800,
        },
        .ipv6 => .{
            .destination = .{ .v6 = ip.Ipv6Address.fromBytes(packet[24..40].*) },
            .ether_type = 0x86DD,
        },
    };
}

fn minimumLinkMtu(packet: []const u8) ?u32 {
    const family = familyForPacket(packet) orelse return null;
    if (packet.len < minimumPacketLength(family)) return null;
    return switch (family) {
        .ipv4 => ipv4_min_mtu,
        .ipv6 => ipv6_min_mtu,
    };
}

fn sendLinkPacket(
    allocator: std.mem.Allocator,
    channel: anytype,
    destination: EthernetAddress,
    source: EthernetAddress,
    ether_type: u16,
    packet: []const u8,
    max_packet_bytes: u32,
) err.Error!usize {
    if (packet.len <= max_packet_bytes) {
        const frame = try encodeEthernetFrame(
            allocator,
            destination,
            source,
            ether_type,
            packet,
        );
        defer allocator.free(frame);
        try sendLinkFrame(channel, frame);
        return 1;
    }

    const fragments = try ipfrag.split(
        allocator,
        packet,
        0,
        max_packet_bytes,
    );
    defer ipfrag.freeFragments(allocator, fragments);
    for (fragments) |fragment| {
        const frame = try encodeEthernetFrame(
            allocator,
            destination,
            source,
            ether_type,
            fragment,
        );
        sendLinkFrame(channel, frame) catch |send_error| {
            allocator.free(frame);
            return send_error;
        };
        allocator.free(frame);
    }
    return fragments.len;
}

fn encodeEthernetFrame(
    allocator: std.mem.Allocator,
    destination: EthernetAddress,
    source: EthernetAddress,
    ether_type: u16,
    packet: []const u8,
) err.Error![]u8 {
    const frame_length = std.math.add(usize, 14, packet.len) catch
        return err.Error.InvalidParameter;
    const frame = allocator.alloc(u8, frame_length) catch
        return err.Error.OutOfMemory;
    @memcpy(frame[0..6], &destination.octets);
    @memcpy(frame[6..12], &source.octets);
    std.mem.writeInt(u16, frame[12..14], ether_type, .big);
    @memcpy(frame[14..], packet);
    return frame;
}

test "spoof_link_fake_records_frame" {
    const allocator = std.testing.allocator;
    var fake = FakeSpoof.init(allocator);
    defer fake.deinit();
    const frame: [42]u8 = @splat(0xab);
    try fake.send(&frame);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualSlices(u8, &frame, fake.sent.items[0]);
}

// spec `spoof_link_rejects_non_ether`
test "spoof_link_rejects_non_ether" {
    const allocator = std.testing.allocator;
    var fake = FakeSpoof.init(allocator);
    defer fake.deinit();
    fake.dlt_type = .raw;
    const frame: [42]u8 = @splat(0xcd);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        sendLinkFrame(&fake, &frame),
    );
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);

    fake.dlt_type = .ether;
    try sendLinkFrame(&fake, &frame);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualSlices(u8, &frame, fake.sent.items[0]);
}

// spec `spoof_real_privileged_probe`
test "spoof_real_privileged_probe" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var link_available = false;
    var raw_ipv4_available = false;
    var raw_ipv6_available = true;
    var last_error: ?err.Error = null;

    const snapshot = system_inventory.SystemLocalConfiguration.query(
        std.testing.allocator,
        io,
    ) catch |query_error| {
        if (build_options.require_privileged_tests) return query_error;
        return error.SkipZigTest;
    };
    defer {
        snapshot.deinit();
        std.testing.allocator.destroy(snapshot);
    }

    var preferred_pass: usize = 0;
    while (preferred_pass < 2 and !link_available) : (preferred_pass += 1) {
        for (snapshot.devices) |device| {
            if (device.hardware_type != .ethernet) continue;
            const preferred = std.mem.startsWith(u8, device.real_name, "en");
            if ((preferred_pass == 0) != preferred) continue;
            if (LinkSpoof.open(io, device.real_name)) |link_value| {
                var link = link_value;
                link.close();
                link_available = true;
                break;
            } else |open_error| switch (open_error) {
                error.NotAvailable,
                error.NotImplemented,
                error.System,
                => last_error = open_error,
                else => return open_error,
            }
        }
    }

    if (RawIpSpoof.open(io)) |raw_value| {
        var raw = raw_value;
        raw.close();
        raw_ipv4_available = true;
    } else |open_error| switch (open_error) {
        error.NotAvailable,
        error.NotImplemented,
        error.System,
        => last_error = open_error,
        else => return open_error,
    }
    if (comptime builtin.target.os.tag == .linux) {
        raw_ipv6_available = false;
        if (RawIpSpoof.openForFamily(io, .ipv6)) |raw_value| {
            var raw = raw_value;
            raw.close();
            raw_ipv6_available = true;
        } else |open_error| switch (open_error) {
            error.NotAvailable,
            error.NotImplemented,
            error.System,
            => {
                if (build_options.require_privileged_tests) {
                    return open_error;
                }
                last_error = open_error;
            },
            else => return open_error,
        }
    }

    if (link_available and raw_ipv4_available and raw_ipv6_available) return;
    if (build_options.require_privileged_tests) {
        return last_error orelse err.Error.NotAvailable;
    }
    return error.SkipZigTest;
}

test "spoof_raw_ipv6_platform_matrix" {
    try std.testing.expectEqual(
        builtin.target.os.tag == .linux,
        supportsRawIpv6(),
    );
    if (comptime builtin.target.os.tag == .macos) {
        try std.testing.expectError(
            err.Error.NotAvailable,
            RawIpSpoof.openForFamilyMac(.ipv6),
        );
    }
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

test "spoof_ip_packet_family_and_link_targets" {
    var ipv4: [20]u8 = @splat(0);
    ipv4[0] = 0x45;
    ipv4[16..20].* = .{ 192, 0, 2, 20 };
    try std.testing.expectEqual(IpFamily.ipv4, familyForPacket(&ipv4).?);
    const target4 = linkTarget(&ipv4).?;
    try std.testing.expectEqual(@as(u16, 0x0800), target4.ether_type);
    switch (target4.destination) {
        .v4 => |address| try std.testing.expectEqualSlices(
            u8,
            &.{ 192, 0, 2, 20 },
            &address.octets,
        ),
        .v6 => unreachable,
    }

    const destination6 = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20,
    });
    var ipv6: [40]u8 = @splat(0);
    ipv6[0] = 0x60;
    @memcpy(ipv6[24..40], &destination6.octets);
    try std.testing.expectEqual(IpFamily.ipv6, familyForPacket(&ipv6).?);
    const target6 = linkTarget(&ipv6).?;
    try std.testing.expectEqual(@as(u16, 0x86DD), target6.ether_type);
    switch (target6.destination) {
        .v4 => unreachable,
        .v6 => |address| try std.testing.expect(address.eql(destination6)),
    }

    const unknown = [_]u8{0x50};
    try std.testing.expect(familyForPacket(&unknown) == null);
    try std.testing.expect(linkTarget(ipv6[0..39]) == null);
}

test "spoof_ip_link_frame_ipv6" {
    const allocator = std.testing.allocator;
    const destination =
        EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });
    const source =
        EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });
    var packet: [40]u8 = @splat(0);
    packet[0] = 0x60;
    const frame = try encodeEthernetFrame(
        allocator,
        destination,
        source,
        0x86DD,
        &packet,
    );
    defer allocator.free(frame);
    try std.testing.expectEqual(@as(usize, 54), frame.len);
    try std.testing.expectEqualSlices(u8, &destination.octets, frame[0..6]);
    try std.testing.expectEqualSlices(u8, &source.octets, frame[6..12]);
    try std.testing.expectEqual(@as(u16, 0x86DD), std.mem.readInt(u16, frame[12..14], .big));
    try std.testing.expectEqualSlices(u8, &packet, frame[14..]);
}

test "spoof_link_fragments_at_minimum_mtu" {
    const allocator = std.testing.allocator;
    const destination =
        EthernetAddress.fromBytes(.{ 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c });
    const source =
        EthernetAddress.fromBytes(.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 });

    const small: [40]u8 = @splat(0x60);
    var small_fake = FakeSpoof.init(allocator);
    defer small_fake.deinit();
    try std.testing.expectEqual(
        @as(usize, 1),
        try sendLinkPacket(
            allocator,
            &small_fake,
            destination,
            source,
            0x86DD,
            &small,
            ipv6_min_mtu,
        ),
    );
    try std.testing.expectEqual(@as(usize, 1), small_fake.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &small,
        small_fake.sent.items[0][14..],
    );

    const ipv4_payload = try allocator.alloc(u8, 600);
    defer allocator.free(ipv4_payload);
    for (ipv4_payload, 0..) |*byte, index| byte.* = @intCast(index % 251);
    var ipv4_header = pkt_ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = pkt_ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        .destination = pkt_ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const ipv4_packet = try ipv4_header.encodeWithPayload(
        allocator,
        ipv4_payload,
    );
    defer allocator.free(ipv4_packet);

    var ipv4_fake = FakeSpoof.init(allocator);
    defer ipv4_fake.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        try sendLinkPacket(
            allocator,
            &ipv4_fake,
            destination,
            source,
            0x0800,
            ipv4_packet,
            ipv4_min_mtu,
        ),
    );
    try std.testing.expectEqual(@as(usize, 2), ipv4_fake.sent.items.len);
    for (ipv4_fake.sent.items) |frame| {
        try std.testing.expectEqual(@as(u16, 0x0800), std.mem.readInt(u16, frame[12..14], .big));
        try std.testing.expect(frame.len <= 14 + ipv4_min_mtu);
    }
    {
        var reassembler = pkt_reasm.IpReassembler.init(allocator, .raw);
        defer reassembler.deinit();
        try std.testing.expect((try reassembler.push(ipv4_fake.sent.items[0][14..])) == .pending);
        const result = try reassembler.push(ipv4_fake.sent.items[1][14..]);
        try std.testing.expect(result == .packet);
        defer allocator.free(result.packet);
        try std.testing.expectEqualSlices(u8, ipv4_packet, result.packet);
    }

    const ipv6_payload = try allocator.alloc(u8, 1300);
    defer allocator.free(ipv6_payload);
    for (ipv6_payload, 0..) |*byte, index| byte.* = @intCast((index * 3) % 251);
    var ipv6_header = pkt_ipv6.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = pkt_ipv6.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
        .destination = pkt_ipv6.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
        .payload = ipv6_payload,
    };
    const ipv6_packet = try ipv6_header.encode(allocator);
    defer allocator.free(ipv6_packet);

    var ipv6_fake = FakeSpoof.init(allocator);
    defer ipv6_fake.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        try sendLinkPacket(
            allocator,
            &ipv6_fake,
            destination,
            source,
            0x86DD,
            ipv6_packet,
            ipv6_min_mtu,
        ),
    );
    try std.testing.expectEqual(@as(usize, 2), ipv6_fake.sent.items.len);
    for (ipv6_fake.sent.items) |frame| {
        try std.testing.expectEqual(@as(u16, 0x86DD), std.mem.readInt(u16, frame[12..14], .big));
        try std.testing.expect(frame.len <= 14 + ipv6_min_mtu);
    }
    {
        var reassembler = pkt_reasm.IpReassembler.init(allocator, .raw);
        defer reassembler.deinit();
        try std.testing.expect((try reassembler.push(ipv6_fake.sent.items[0][14..])) == .pending);
        const result = try reassembler.push(ipv6_fake.sent.items[1][14..]);
        try std.testing.expect(result == .packet);
        defer allocator.free(result.packet);
        try std.testing.expectEqualSlices(u8, ipv6_packet, result.packet);
    }
}
