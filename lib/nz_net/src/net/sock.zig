//! 套接字能力（首期切片：UDP 客户端 REAL 路径与假通道）。
//!
//! 对照 `spec/netwib/net-sock.md` 与 netwox `modules/sock.c`：当前交付
//! `UdpClient.open`（系统 UDP 套接字）、`send`、带超时的 `receive`、`close`
//! 以及 `FakeUdpClient` 测试替身。虚拟套接字、TCP、服务端/多客户服务与
//! IPv4/IPv6 选项注入留在后续切片。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("ip.zig");
const ethernet = @import("ethernet.zig");

pub const IpAddress = ip.IpAddress;
pub const Ipv4Address = ip.Ipv4Address;
pub const Ipv6Address = ip.Ipv6Address;
pub const EthernetAddress = ethernet.EthernetAddress;

/// netwox 套接字类型。
pub const SocketType = enum {
    /// UDP 客户端。
    udp_client,
    /// TCP 客户端。
    tcp_client,
    /// UDP 单客户服务端。
    udp_server,
    /// TCP 单客户服务端。
    tcp_server,
    /// UDP 多客户服务端。
    udp_mulser,
    /// TCP 多客户服务端。
    tcp_mulser,
};

/// 套接字初始化路径。
pub const InitMode = enum {
    /// 系统套接字 + 显式本地地址/选项。
    real,
    /// 系统套接字 + 由系统/地址族自动选择本地地址。
    real_easy,
    /// sniff/spoof 虚拟套接字。
    virt,
};

/// 套接字配置。
pub const SockInfo = struct {
    /// 套接字类型。
    socket_type: SocketType = .udp_client,
    /// 初始化路径。
    init_mode: InitMode = .real,
    /// 本地地址；null 时绑定同地址族的未指定地址。
    local_ip: ?IpAddress = null,
    /// 本地端口；0 由系统分配。
    local_port: u16 = 0,
    /// 远端地址；客户端必填。
    remote_ip: ?IpAddress = null,
    /// 远端端口；客户端必填且非零。
    remote_port: u16 = 0,
    /// 虚拟套接字网卡名。
    device: ?[]const u8 = null,
    /// 虚拟套接字源 MAC。
    source_ethernet: ?EthernetAddress = null,
    /// 虚拟套接字目的 MAC。
    destination_ethernet: ?EthernetAddress = null,
    /// IPv4 选项（后续切片）。
    ip4_options: []const u8 = &.{},
    /// IPv6 扩展头（后续切片）。
    ip6_extensions: []const u8 = &.{},
};

/// 收到的 UDP 数据报；`data` 借用调用方提供的接收缓冲。
pub const ReceivedDatagram = struct {
    /// 数据报内容。
    data: []u8,
    /// 源地址。
    source: IpAddress,
    /// 源端口。
    source_port: u16,
    /// 数据报是否因接收缓冲不足被截断。
    truncated: bool,
};

/// 系统 UDP 客户端通道。
pub const UdpClient = struct {
    io: std.Io,
    socket: std.Io.net.Socket,
    remote_address: std.Io.net.IpAddress,
    info: SockInfo,
    closed: bool = false,

    /// 打开 UDP 客户端；当前仅支持非虚拟 REAL/REALEASY 路径。
    pub fn open(io: std.Io, info: SockInfo) err.Error!UdpClient {
        if (info.socket_type != .udp_client) return err.Error.NotImplemented;
        if (info.init_mode == .virt) return err.Error.NotImplemented;
        if (info.ip4_options.len != 0 or info.ip6_extensions.len != 0) {
            return err.Error.NotImplemented;
        }
        const remote_ip = info.remote_ip orelse return err.Error.InvalidParameter;
        if (info.remote_port == 0) return err.Error.InvalidParameter;

        const local_ip: IpAddress = info.local_ip orelse switch (remote_ip) {
            .v4 => IpAddress{ .v4 = Ipv4Address.unspecified() },
            .v6 => IpAddress{ .v6 = Ipv6Address.zero() },
        };
        if (!sameFamily(local_ip, remote_ip)) return err.Error.InvalidParameter;

        const bind_address = toStdAddress(local_ip, info.local_port);
        const socket = bind_address.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
            .allow_broadcast = false,
        }) catch |bind_error| return mapBindError(bind_error);
        return .{
            .io = io,
            .socket = socket,
            .remote_address = toStdAddress(remote_ip, info.remote_port),
            .info = info,
        };
    }

    /// 发送一个 UDP 数据报。
    pub fn send(self: *UdpClient, payload: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        self.socket.send(self.io, &self.remote_address, payload) catch |send_error|
            return mapSendError(send_error);
    }

    /// 等待并接收一个 UDP 数据报；超时返回 null。
    pub fn receive(
        self: *UdpClient,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        const timeout: std.Io.Timeout = .{
            .duration = .{
                .clock = .awake,
                .raw = std.Io.Duration.fromMilliseconds(@intCast(timeout_ms)),
            },
        };
        const incoming = self.socket.receiveTimeout(
            self.io,
            buffer,
            timeout,
        ) catch |receive_error| {
            if (mapReceiveTimeoutError(receive_error)) |mapped| return mapped;
            return null;
        };
        return .{
            .data = incoming.data,
            .source = fromStdAddress(incoming.from),
            .source_port = incoming.from.getPort(),
            .truncated = incoming.flags.trunc,
        };
    }

    /// 关闭套接字；重复调用安全。
    pub fn close(self: *UdpClient) void {
        if (self.closed) return;
        self.socket.close(self.io);
        self.closed = true;
    }

    /// 系统实际绑定的本地端口（便于 `--src-port 0` 查询）。
    pub fn localPort(self: *const UdpClient) u16 {
        return self.socket.address.getPort();
    }
};

/// 打开 UDP 客户端（库入口别名）。
pub fn openUdpClient(io: std.Io, info: SockInfo) err.Error!UdpClient {
    return UdpClient.open(io, info);
}

/// 按对照 `netwox_sockinfo_init_arg` 选择客户端初始化路径。
pub fn clientInitMode(
    device_set: bool,
    source_ethernet_set: bool,
    destination_ethernet_set: bool,
) InitMode {
    if (device_set or source_ethernet_set or destination_ethernet_set) {
        return .virt;
    }
    return .real;
}

/// 按对照 `netwox_sockinfo_init_arg` 选择服务端初始化路径。
pub fn serverInitMode(
    device_set: bool,
    source_ethernet_set: bool,
    source_ip_set: bool,
    ip4_options_set: bool,
) InitMode {
    if (device_set or source_ethernet_set) return .virt;
    if (source_ip_set or ip4_options_set) return .real;
    return .real_easy;
}

/// 假 UDP 响应。
pub const FakeResponse = struct {
    /// 源地址。
    source: IpAddress,
    /// 源端口。
    source_port: u16,
    /// 响应字节。
    payload: []const u8,
};

/// 假 UDP 客户端：记录发送/超时请求并按序返回预置响应。
pub const FakeUdpClient = struct {
    allocator: std.mem.Allocator,
    responses: []const FakeResponse = &.{},
    sent: std.ArrayList([]u8) = .empty,
    timeout_requests: std.ArrayList(u32) = .empty,
    response_index: usize = 0,
    closed: bool = false,

    /// 构造假客户端；响应切片由调用方持有。
    pub fn init(
        allocator: std.mem.Allocator,
        responses: []const FakeResponse,
    ) FakeUdpClient {
        return .{ .allocator = allocator, .responses = responses };
    }

    /// 释放记录的发送内容。
    pub fn deinit(self: *FakeUdpClient) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
    }

    /// 记录一个发送数据报。
    pub fn send(self: *FakeUdpClient, payload: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (payload.len > 65507) return err.Error.InvalidParameter;
        const copy = self.allocator.dupe(u8, payload) catch
            return err.Error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
    }

    /// 记录超时值并返回下一条预置响应；响应耗尽时返回 null。
    pub fn receive(
        self: *FakeUdpClient,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        self.timeout_requests.append(self.allocator, timeout_ms) catch
            return err.Error.OutOfMemory;
        if (self.response_index >= self.responses.len) return null;
        const response = self.responses[self.response_index];
        self.response_index += 1;
        const length = @min(buffer.len, response.payload.len);
        @memcpy(buffer[0..length], response.payload[0..length]);
        return .{
            .data = buffer[0..length],
            .source = response.source,
            .source_port = response.source_port,
            .truncated = response.payload.len > buffer.len,
        };
    }

    /// 标记关闭。
    pub fn close(self: *FakeUdpClient) void {
        self.closed = true;
    }
};

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn toStdAddress(address: IpAddress, port: u16) std.Io.net.IpAddress {
    return switch (address) {
        .v4 => |value| .{ .ip4 = .{
            .bytes = value.octets,
            .port = port,
        } },
        .v6 => |value| .{ .ip6 = .{
            .bytes = value.octets,
            .port = port,
            .interface = .none,
        } },
    };
}

fn fromStdAddress(address: std.Io.net.IpAddress) IpAddress {
    return switch (address) {
        .ip4 => |value| .{ .v4 = Ipv4Address.fromBytes(value.bytes) },
        .ip6 => |value| .{ .v6 = Ipv6Address.fromBytes(value.bytes) },
    };
}

fn mapBindError(value: anyerror) err.Error {
    return switch (value) {
        error.AddressFamilyUnsupported,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        error.SocketModeUnsupported,
        error.OptionUnsupported,
        => error.InvalidParameter,
        error.NetworkDown,
        error.AddressUnavailable,
        error.AddressInUse,
        => error.NotAvailable,
        else => error.System,
    };
}

fn mapSendError(value: anyerror) err.Error {
    return switch (value) {
        error.MessageOversize => error.InvalidParameter,
        error.NetworkDown,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.ConnectionRefused,
        error.AccessDenied,
        => error.NotAvailable,
        else => error.System,
    };
}

fn mapReceiveTimeoutError(value: anyerror) ?err.Error {
    return switch (value) {
        error.Timeout => null,
        error.MessageOversize => error.InvalidParameter,
        error.NetworkDown,
        error.PortUnreachable,
        error.ConnectionTimedOut,
        => error.NotAvailable,
        else => error.System,
    };
}

test "sock_udp_init_mode_routing" {
    try std.testing.expectEqual(
        InitMode.virt,
        clientInitMode(true, false, false),
    );
    try std.testing.expectEqual(
        InitMode.virt,
        clientInitMode(false, false, true),
    );
    try std.testing.expectEqual(
        InitMode.real,
        clientInitMode(false, false, false),
    );
    try std.testing.expectEqual(
        InitMode.real_easy,
        serverInitMode(false, false, false, false),
    );
    try std.testing.expectEqual(
        InitMode.real,
        serverInitMode(false, false, true, false),
    );
    try std.testing.expectEqual(
        InitMode.virt,
        serverInitMode(false, true, true, false),
    );
}

test "sock_udp_client_rejects_virt_options_and_family_mismatch" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ipv4 = try IpAddress.parse("192.0.2.10");
    const ipv6 = try IpAddress.parse("2001:db8::10");

    try std.testing.expectError(
        err.Error.NotImplemented,
        UdpClient.open(io, .{
            .init_mode = .virt,
            .remote_ip = ipv4,
            .remote_port = 123,
        }),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        UdpClient.open(io, .{
            .remote_ip = ipv4,
            .remote_port = 123,
            .ip4_options = &.{ 1, 2, 3, 4 },
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpClient.open(io, .{
            .local_ip = ipv4,
            .remote_ip = ipv6,
            .remote_port = 123,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpClient.open(io, .{
            .remote_ip = ipv4,
            .remote_port = 0,
        }),
    );
}

test "sock_fake_udp_records_send_and_replies" {
    const allocator = std.testing.allocator;
    const source = try IpAddress.parse("192.0.2.123");
    const responses = [_]FakeResponse{.{
        .source = source,
        .source_port = 123,
        .payload = "reply",
    }};
    var fake = FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();

    try fake.send("request");
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("request", fake.sent.items[0]);

    var buffer: [16]u8 = undefined;
    const received = (try fake.receive(&buffer, 2000)).?;
    try std.testing.expectEqualStrings("reply", received.data);
    try std.testing.expect(received.source.eql(source));
    try std.testing.expectEqual(@as(u16, 123), received.source_port);
    try std.testing.expectEqual(@as(u32, 2000), fake.timeout_requests.items[0]);
    try std.testing.expect((try fake.receive(&buffer, 0)) == null);

    fake.close();
    try std.testing.expectError(err.Error.InvalidParameter, fake.send("late"));
}

test "sock_std_address_mapping_preserves_family_and_port" {
    const ipv4 = try IpAddress.parse("192.0.2.10");
    const mapped4 = toStdAddress(ipv4, 123);
    try std.testing.expectEqual(@as(u16, 123), mapped4.getPort());
    try std.testing.expect(fromStdAddress(mapped4).eql(ipv4));

    const ipv6 = try IpAddress.parse("2001:db8::10");
    const mapped6 = toStdAddress(ipv6, 456);
    try std.testing.expectEqual(@as(u16, 456), mapped6.getPort());
    try std.testing.expect(fromStdAddress(mapped6).eql(ipv6));
}
