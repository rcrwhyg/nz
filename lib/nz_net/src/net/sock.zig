//! 套接字能力（系统套接字、假通道与实时虚拟链路）。
//!
//! 对照 `spec/netwib/net-sock.md` 与 netwox `modules/sock.c`：交付
//! UDP/TCP 客户与单/多客户服务端、带超时的接收、IPv4 options 注入、
//! TCP 客户端本地绑定、VIRT 链路通道与对应假后端。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const ip = @import("ip.zig");
const ethernet = @import("ethernet.zig");
const sock_virt = @import("sock_virt.zig");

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

/// 未显式给本地 IP 时服务端使用的地址族（对照 `--iptype`）。
pub const AddressFamily = enum {
    /// IPv4。
    ip4,
    /// IPv6。
    ip6,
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
    /// 未设置 `local_ip` 时服务端绑定的地址族。
    address_family: AddressFamily = .ip4,
    /// 虚拟套接字网卡名。
    device: ?[]const u8 = null,
    /// 虚拟套接字源 MAC。
    source_ethernet: ?EthernetAddress = null,
    /// 虚拟套接字目的 MAC。
    destination_ethernet: ?EthernetAddress = null,
    /// IPv4 选项；REAL 路径在 Unix 通过 `IP_OPTIONS` 注入，VIRT 路径写入报文。
    ip4_options: []const u8 = &.{},
    /// IPv6 扩展头；对照 netwib，当前仅保存字段，不注入系统套接字。
    ip6_extensions: []const u8 = &.{},
    /// VIRT 内部定时缓冲与报文分配器；默认页分配器。
    allocator: std.mem.Allocator = std.heap.page_allocator,
};

/// 假客户端的系统临时端口分配器（1024–65535）。
pub const FakePortAllocator = struct {
    /// 下一次分配的端口。
    next: u16 = 40000,

    /// 分配一个端口并推进游标；到 65535 后回到 1024。
    pub fn allocate(self: *FakePortAllocator) u16 {
        const port = self.next;
        self.next = if (self.next == std.math.maxInt(u16))
            1024
        else
            self.next + 1;
        return port;
    }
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
    virtual_client: ?sock_virt.UdpClient = null,
    closed: bool = false,

    /// 打开 UDP 客户端；当前仅支持非虚拟 REAL/REALEASY 路径。
    pub fn open(io: std.Io, info: SockInfo) err.Error!UdpClient {
        if (info.socket_type != .udp_client) return err.Error.NotImplemented;
        if (effectiveClientInitMode(info) == .virt) {
            return .{
                .io = io,
                .socket = undefined,
                .remote_address = undefined,
                .info = info,
                .virtual_client = try sock_virt.UdpClient.open(
                    io,
                    try virtualConfig(info, .udp_client),
                ),
            };
        }
        const remote_ip = info.remote_ip orelse return err.Error.InvalidParameter;
        if (info.remote_port == 0) return err.Error.InvalidParameter;

        const local_ip: IpAddress = info.local_ip orelse switch (remote_ip) {
            .v4 => IpAddress{ .v4 = Ipv4Address.unspecified() },
            .v6 => IpAddress{ .v6 = Ipv6Address.zero() },
        };
        if (!sameFamily(local_ip, remote_ip)) return err.Error.InvalidParameter;
        try validateIp4Options(local_ip, info.ip4_options);

        const bind_address = toStdAddress(local_ip, info.local_port);
        const socket = bind_address.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
            .allow_broadcast = false,
        }) catch |bind_error| return mapBindError(bind_error);
        errdefer socket.close(io);
        try applyIp4Options(socket.handle, local_ip, info.ip4_options);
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
        if (self.virtual_client) |*client| return client.send(payload);
        return sendFromSocket(
            self.io,
            &self.socket,
            &self.remote_address,
            payload,
        );
    }

    /// 向同一地址族的新端点发送一个 UDP 数据报（TFTP 服务端 TID 切换）。
    pub fn sendTo(
        self: *UdpClient,
        destination_ip: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_client) |*client| {
            return client.sendTo(destination_ip, destination_port, payload);
        }
        if (destination_port == 0) return err.Error.InvalidParameter;
        const same_family = switch (self.remote_address) {
            .ip4 => destination_ip == .v4,
            .ip6 => destination_ip == .v6,
        };
        if (!same_family) return err.Error.InvalidParameter;
        const destination = toStdAddress(destination_ip, destination_port);
        return sendFromSocket(
            self.io,
            &self.socket,
            &destination,
            payload,
        );
    }

    /// 等待并接收一个 UDP 数据报；超时返回 null。
    pub fn receive(
        self: *UdpClient,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_client) |*client| {
            return mapVirtualDatagram(client.receive(buffer, timeout_ms) catch |e|
                return e);
        }
        return receiveFromSocket(
            self.io,
            &self.socket,
            buffer,
            timeout_ms,
        );
    }

    /// 关闭套接字；重复调用安全。
    pub fn close(self: *UdpClient) void {
        if (self.closed) return;
        if (self.virtual_client) |*client| {
            client.close();
            self.virtual_client = null;
            self.closed = true;
            return;
        }
        self.socket.close(self.io);
        self.closed = true;
    }

    /// 系统实际绑定的本地端口（便于 `--src-port 0` 查询）。
    pub fn localPort(self: *const UdpClient) u16 {
        if (self.virtual_client) |client| return client.localPort();
        return self.socket.address.getPort();
    }
};

/// 打开 UDP 客户端（库入口别名）。
pub fn openUdpClient(io: std.Io, info: SockInfo) err.Error!UdpClient {
    return UdpClient.open(io, info);
}

/// 系统 UDP 服务端/多客户通道。
pub const UdpServer = struct {
    io: std.Io,
    socket: std.Io.net.Socket,
    info: SockInfo,
    virtual_server: ?sock_virt.UdpServer = null,
    closed: bool = false,

    /// 打开 UDP 服务端；当前仅支持非虚拟 REAL/REALEASY 路径。
    pub fn open(io: std.Io, info: SockInfo) err.Error!UdpServer {
        if (info.socket_type != .udp_server and info.socket_type != .udp_mulser) {
            return err.Error.InvalidParameter;
        }
        if (info.init_mode == .virt) {
            return .{
                .io = io,
                .socket = undefined,
                .info = info,
                .virtual_server = try sock_virt.UdpServer.open(
                    io,
                    try virtualConfig(
                        info,
                        if (info.socket_type == .udp_mulser)
                            .udp_mulser
                        else
                            .udp_server,
                    ),
                ),
            };
        }

        const local_ip = serverLocalIp(info);
        try validateIp4Options(local_ip, info.ip4_options);
        const bind_address = toStdAddress(local_ip, info.local_port);
        const socket = bind_address.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
            .allow_broadcast = false,
        }) catch |bind_error| return mapBindError(bind_error);
        errdefer socket.close(io);
        try applyIp4Options(socket.handle, local_ip, info.ip4_options);
        return .{
            .io = io,
            .socket = socket,
            .info = info,
        };
    }

    /// 等待并接收一个 UDP 数据报；超时返回 null。
    pub fn receive(
        self: *UdpServer,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_server) |*server| {
            return mapVirtualDatagram(server.receive(buffer, timeout_ms) catch |e|
                return e);
        }
        return receiveFromSocket(
            self.io,
            &self.socket,
            buffer,
            timeout_ms,
        );
    }

    /// 向一个客户端端点发送 UDP 数据报（对照 UDP mulser 回写）。
    pub fn sendTo(
        self: *UdpServer,
        destination: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_server) |*server| {
            return server.sendTo(destination, destination_port, payload);
        }
        if (destination_port == 0) return err.Error.InvalidParameter;
        const destination_address = toStdAddress(destination, destination_port);
        return sendFromSocket(
            self.io,
            &self.socket,
            &destination_address,
            payload,
        );
    }

    /// 关闭套接字；重复调用安全。
    pub fn close(self: *UdpServer) void {
        if (self.closed) return;
        if (self.virtual_server) |*server| {
            server.close();
            self.virtual_server = null;
            self.closed = true;
            return;
        }
        self.socket.close(self.io);
        self.closed = true;
    }

    /// 系统实际绑定的本地端口。
    pub fn localPort(self: *const UdpServer) u16 {
        if (self.virtual_server) |server| return server.localPort();
        return self.socket.address.getPort();
    }

    /// 真服务端恒未结束；假服务端用此接口结束回放。
    pub fn ended(self: *const UdpServer) bool {
        if (self.virtual_server) |server| return server.ended();
        return false;
    }
};

/// 打开 UDP 服务端/多客户通道（库入口别名）。
pub fn openUdpServer(io: std.Io, info: SockInfo) err.Error!UdpServer {
    return UdpServer.open(io, info);
}

/// TCP 读取结果。
pub const TcpReadResult = union(enum) {
    /// 读到一段数据（借用调用方缓冲）。
    data: []u8,
    /// 对端关闭（EOF）。
    ended,
    /// 等待超时。
    timeout,
};

/// TCP 文本行读取结果。
pub const LineReadResult = union(enum) {
    /// 已移除行尾 CR/LF 的一行；切片在下一次读取或释放前有效。
    line: []const u8,
    /// 对端在新行前关闭。
    ended,
    /// 在总时限内未得到完整行。
    timeout,
};

/// 通用 TCP 文本行读取器。
///
/// 对照 netwib `NETWIB_IO_INIT_DATA_TYPE_LINE`：识别 LF、CRLF 与裸 CR，
/// 跨底层分片保留未消费数据，并在 EOF 时交付非空尾行。`Reader` 是拥有
/// `read(buffer, ?u32) err.Error!TcpReadResult` 方法的指针类型。
pub fn TcpLineReader(comptime Reader: type) type {
    return struct {
        allocator: std.mem.Allocator,
        reader: Reader,
        buffer: std.ArrayList(u8) = .empty,
        start: usize = 0,
        end_reached: bool = false,

        /// 构造行读取器；缓冲由 allocator 管理。
        pub fn init(allocator: std.mem.Allocator, reader: Reader) @This() {
            return .{
                .allocator = allocator,
                .reader = reader,
            };
        }

        /// 释放内部读取缓冲。
        pub fn deinit(self: *@This()) void {
            self.buffer.deinit(self.allocator);
        }

        /// 读取一行；`timeout_ms == null` 表示无限等待，否则整次调用共享
        /// 同一 deadline。
        pub fn readLine(
            self: *@This(),
            io: std.Io,
            timeout_ms: ?u32,
        ) err.Error!LineReadResult {
            const deadline: ?std.Io.Clock.Timestamp = if (timeout_ms) |milliseconds|
                std.Io.Clock.Timestamp.fromNow(io, .{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(
                        @intCast(milliseconds),
                    ),
                })
            else
                null;
            var first_read = true;

            while (true) {
                const data = self.buffer.items[self.start..];
                if (findLineBoundary(data)) |boundary| {
                    self.start += boundary.next_offset;
                    return .{ .line = data[0..boundary.line_end] };
                }
                if (self.end_reached) {
                    if (data.len == 0) return .ended;
                    var end = data.len;
                    while (end > 0) {
                        if (data[end - 1] != '\r') break;
                        end -= 1;
                    }
                    self.start += data.len;
                    return .{ .line = data[0..end] };
                }

                self.compact();
                const wait_ms: ?u32 = if (timeout_ms) |milliseconds| blk: {
                    if (first_read) {
                        if (milliseconds == 0) return .timeout;
                        break :blk milliseconds;
                    }
                    const remaining = deadline.?.durationFromNow(io);
                    if (remaining.raw.nanoseconds <= 0) return .timeout;
                    const value = @divCeil(
                        remaining.raw.nanoseconds,
                        std.time.ns_per_ms,
                    );
                    break :blk @intCast(@min(
                        value,
                        @as(i96, std.math.maxInt(u32)),
                    ));
                } else null;
                first_read = false;

                var chunk: [4096]u8 = undefined;
                const result = self.reader.read(
                    &chunk,
                    wait_ms,
                ) catch |read_error| return read_error;
                switch (result) {
                    .data => |bytes| {
                        self.buffer.appendSlice(
                            self.allocator,
                            bytes,
                        ) catch return err.Error.OutOfMemory;
                    },
                    .ended => self.end_reached = true,
                    .timeout => return .timeout,
                }
            }
        }

        /// 在行解析结束后继续读取原始字节，先交付行缓冲中已预读的剩余内容。
        pub fn read(
            self: *@This(),
            buffer: []u8,
            timeout_ms: ?u32,
        ) err.Error!TcpReadResult {
            if (buffer.len == 0) return err.Error.InvalidParameter;
            const available = self.buffer.items[self.start..];
            if (available.len != 0) {
                const length = @min(buffer.len, available.len);
                @memcpy(buffer[0..length], available[0..length]);
                self.start += length;
                if (self.start == self.buffer.items.len) {
                    self.buffer.clearRetainingCapacity();
                    self.start = 0;
                }
                return .{ .data = buffer[0..length] };
            }
            if (self.end_reached) return .ended;
            return self.reader.read(buffer, timeout_ms);
        }

        fn compact(self: *@This()) void {
            if (self.start == 0) return;
            const remaining = self.buffer.items[self.start..];
            if (remaining.len == 0) {
                self.buffer.clearRetainingCapacity();
                self.start = 0;
                return;
            }
            std.mem.copyForwards(
                u8,
                self.buffer.items[0..remaining.len],
                remaining,
            );
            self.buffer.shrinkRetainingCapacity(remaining.len);
            self.start = 0;
        }
    };
}

const LineBoundary = struct {
    line_end: usize,
    next_offset: usize,
};

fn findLineBoundary(data: []const u8) ?LineBoundary {
    var cr_index: ?usize = null;
    for (data, 0..) |byte, index| {
        if (byte == '\n') {
            return .{
                .line_end = cr_index orelse index,
                .next_offset = index + 1,
            };
        }
        if (byte == '\r') {
            if (cr_index == null) cr_index = index;
            continue;
        }
        if (cr_index) |position| {
            return .{
                .line_end = position,
                .next_offset = index,
            };
        }
    }
    return null;
}

/// 系统 TCP 客户端通道。
pub const TcpClient = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    info: SockInfo,
    virtual_client: ?sock_virt.TcpClient = null,
    local_ip: ?IpAddress = null,
    local_port: u16,
    closed: bool = false,

    /// 打开 TCP 客户端；当前仅支持非虚拟远端连接，未支持本地绑定与
    /// IP 选项。
    pub fn open(io: std.Io, info: SockInfo) err.Error!TcpClient {
        if (info.socket_type != .tcp_client) return err.Error.InvalidParameter;
        if (effectiveClientInitMode(info) == .virt) {
            var client = try sock_virt.TcpClient.open(
                io,
                try virtualConfig(info, .tcp_client),
            );
            return .{
                .io = io,
                .stream = undefined,
                .info = info,
                .virtual_client = client,
                .local_ip = client.localIp(),
                .local_port = client.localPort(),
            };
        }
        const remote_ip = info.remote_ip orelse return err.Error.InvalidParameter;
        if (info.remote_port == 0) return err.Error.InvalidParameter;
        const local_ip = info.local_ip orelse switch (remote_ip) {
            .v4 => IpAddress{ .v4 = Ipv4Address.unspecified() },
            .v6 => IpAddress{ .v6 = Ipv6Address.zero() },
        };
        if (!sameFamily(local_ip, remote_ip)) return err.Error.InvalidParameter;
        try validateIp4Options(local_ip, info.ip4_options);

        if (info.local_ip != null or info.local_port != 0 or
            info.ip4_options.len != 0)
        {
            if (builtin.target.os.tag == .windows) return err.Error.NotImplemented;
            const local_address = toStdAddress(local_ip, info.local_port);
            const bound = local_address.bind(io, .{
                .mode = .stream,
                .protocol = .tcp,
            }) catch |bind_error| return mapBindError(bind_error);
            var connected = false;
            errdefer if (!connected) bound.close(io);
            try applyIp4Options(bound.handle, local_ip, info.ip4_options);
            try connectBoundSocket(bound.handle, remote_ip, info.remote_port);
            connected = true;
            const local_endpoint = acceptedSocketLocalAddress(bound) orelse local_ip;
            const local_port = if (acceptedSocketPort(bound)) |port|
                port
            else
                info.local_port;
            return .{
                .io = io,
                .stream = .{ .socket = .{
                    .handle = bound.handle,
                    .address = toStdAddress(local_endpoint, local_port),
                } },
                .info = info,
                .local_ip = local_endpoint,
                .local_port = local_port,
            };
        }

        const remote_address = toStdAddress(remote_ip, info.remote_port);
        const stream = remote_address.connect(io, .{
            .mode = .stream,
            .protocol = .tcp,
            .timeout = .none,
        }) catch |connect_error| return mapConnectError(connect_error);
        return .{
            .io = io,
            .stream = stream,
            .info = info,
            .local_ip = fromStdAddress(stream.socket.address),
            .local_port = stream.socket.address.getPort(),
        };
    }

    /// 写入全部字节并刷新流缓冲。
    pub fn write(self: *TcpClient, data: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_client) |*client| return client.write(data);
        var buffer: [4096]u8 = undefined;
        var writer = self.stream.writer(self.io, &buffer);
        writer.interface.writeAll(data) catch
            return mapStreamWriteError(writer.err orelse error.Unexpected);
        writer.interface.flush() catch
            return mapStreamWriteError(writer.err orelse error.Unexpected);
    }

    /// 等待可读并读取一段数据；`timeout_ms == null` 表示无限等待。
    pub fn read(
        self: *TcpClient,
        buffer: []u8,
        timeout_ms: ?u32,
    ) err.Error!TcpReadResult {
        if (self.closed) return err.Error.InvalidParameter;
        if (buffer.len == 0) return err.Error.InvalidParameter;
        if (self.virtual_client) |*client| {
            return mapVirtualTcpRead(client.read(buffer, timeout_ms) catch |e|
                return e);
        }
        if (builtin.target.os.tag == .windows) return err.Error.NotImplemented;
        const poll_timeout: i32 = if (timeout_ms) |timeout|
            @intCast(@min(timeout, @as(u32, std.math.maxInt(i32))))
        else
            -1;
        var poll_fds = [_]std.posix.pollfd{.{
            .fd = self.stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&poll_fds, poll_timeout) catch
            return err.Error.System;
        if (ready == 0) return .timeout;
        if ((poll_fds[0].revents & std.posix.POLL.NVAL) != 0) {
            return err.Error.InvalidParameter;
        }
        var slices = [_][]u8{buffer};
        const count = self.stream.read(self.io, &slices) catch |read_error|
            return mapStreamReadError(read_error);
        if (count == 0) return .ended;
        return .{ .data = buffer[0..count] };
    }

    /// 系统实际绑定的本地端口（便于 IDENT 探测查询会话端点）。
    pub fn localPort(self: *const TcpClient) u16 {
        return self.local_port;
    }

    /// 系统绑定的本地 IP。
    pub fn localIp(self: *const TcpClient) ?IpAddress {
        if (self.closed) return null;
        if (self.virtual_client) |client| return client.localIp();
        return self.local_ip;
    }

    /// 目标或已接受对端的 IP；缺少对端地址时为 null。
    pub fn remoteIp(self: *const TcpClient) ?IpAddress {
        if (self.virtual_client) |client| return client.remoteIp();
        return self.info.remote_ip;
    }

    /// 目标或已接受对端的端口。
    pub fn remotePort(self: *const TcpClient) u16 {
        if (self.virtual_client) |client| return client.remotePort();
        return self.info.remote_port;
    }

    /// 关闭连接；重复调用安全。
    pub fn close(self: *TcpClient) void {
        if (self.closed) return;
        if (self.virtual_client) |*client| {
            client.close();
            self.virtual_client = null;
            self.closed = true;
            return;
        }
        self.stream.close(self.io);
        self.closed = true;
    }
};

/// 打开 TCP 客户端（库入口别名）。
pub fn openTcpClient(io: std.Io, info: SockInfo) err.Error!TcpClient {
    return TcpClient.open(io, info);
}

/// 系统 TCP 服务端/多客户监听通道。
pub const TcpServer = struct {
    io: std.Io,
    listener: std.Io.net.Server,
    info: SockInfo,
    virtual_server: ?sock_virt.TcpServer = null,
    closed: bool = false,

    /// 打开 TCP 监听；当前支持非虚拟 REAL/REALEASY 路径。
    pub fn open(io: std.Io, info: SockInfo) err.Error!TcpServer {
        if (info.socket_type != .tcp_server and
            info.socket_type != .tcp_mulser)
        {
            return err.Error.InvalidParameter;
        }
        if (info.init_mode == .virt) {
            return .{
                .io = io,
                .listener = undefined,
                .info = info,
                .virtual_server = try sock_virt.TcpServer.open(
                    io,
                    try virtualConfig(
                        info,
                        if (info.socket_type == .tcp_mulser)
                            .tcp_mulser
                        else
                            .tcp_server,
                    ),
                ),
            };
        }

        const local_ip = serverLocalIp(info);
        try validateIp4Options(local_ip, info.ip4_options);
        const listen_address = toStdAddress(local_ip, info.local_port);
        var listener = listen_address.listen(io, .{
            .kernel_backlog = 16,
            .reuse_address = true,
            .mode = .stream,
            .protocol = .tcp,
        }) catch |listen_error| return mapListenError(listen_error);
        errdefer listener.deinit(io);
        try applyIp4Options(listener.socket.handle, local_ip, info.ip4_options);
        return .{
            .io = io,
            .listener = listener,
            .info = info,
        };
    }

    /// 阻塞等待一个客户端并返回已连接通道。
    pub fn accept(self: *TcpServer) err.Error!TcpClient {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.virtual_server) |*server| {
            var connection = try server.accept();
            return .{
                .io = self.io,
                .stream = undefined,
                .info = .{
                    .socket_type = .tcp_client,
                    .init_mode = .virt,
                    .remote_ip = connection.remoteIp(),
                    .remote_port = connection.remotePort(),
                },
                .virtual_client = connection,
                .local_ip = connection.localIp(),
                .local_port = connection.localPort(),
            };
        }
        const stream = self.listener.accept(self.io) catch |accept_error|
            return mapAcceptError(accept_error);
        const remote_address = stream.socket.address;
        const remote_ip = fromStdAddress(remote_address);
        return .{
            .io = self.io,
            .stream = stream,
            .info = .{
                .socket_type = .tcp_client,
                .init_mode = .real_easy,
                .remote_ip = remote_ip,
                .remote_port = remote_address.getPort(),
            },
            .local_ip = self.info.local_ip orelse
                acceptedSocketLocalAddress(stream.socket),
            .local_port = self.localPort(),
        };
    }

    /// 系统实际监听的本地端口。
    pub fn localPort(self: *const TcpServer) u16 {
        if (self.virtual_server) |server| return server.localPort();
        return self.listener.socket.address.getPort();
    }

    /// 关闭监听；重复调用安全。
    pub fn close(self: *TcpServer) void {
        if (self.closed) return;
        if (self.virtual_server) |*server| {
            server.close();
            self.virtual_server = null;
            self.closed = true;
            return;
        }
        self.listener.deinit(self.io);
        self.closed = true;
    }
};

/// 打开 TCP 服务端/多客户监听（库入口别名）。
pub fn openTcpServer(io: std.Io, info: SockInfo) err.Error!TcpServer {
    return TcpServer.open(io, info);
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

fn effectiveClientInitMode(info: SockInfo) InitMode {
    if (clientInitMode(
        info.device != null,
        info.source_ethernet != null,
        info.destination_ethernet != null,
    ) == .virt) {
        return .virt;
    }
    return info.init_mode;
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

/// 服务端未显式给本地 IP 时，按地址族选择未指定绑定地址。
fn serverLocalIp(info: SockInfo) IpAddress {
    return info.local_ip orelse switch (info.address_family) {
        .ip4 => .{ .v4 = Ipv4Address.unspecified() },
        .ip6 => .{ .v6 = Ipv6Address.zero() },
    };
}

fn virtualConfig(info: SockInfo, kind: sock_virt.Kind) err.Error!sock_virt.Config {
    const device = info.device orelse return err.Error.InvalidParameter;
    const source_ethernet = info.source_ethernet orelse
        return err.Error.InvalidParameter;
    const local_ip = switch (kind) {
        .udp_client, .tcp_client => info.local_ip orelse
            return err.Error.InvalidParameter,
        else => serverLocalIp(info),
    };
    return .{
        .allocator = info.allocator,
        .kind = kind,
        .device = device,
        .local_ip = local_ip,
        .local_port = info.local_port,
        .remote_ip = info.remote_ip,
        .remote_port = info.remote_port,
        .local_mac = source_ethernet,
        .remote_mac = info.destination_ethernet,
        .ip4_options = info.ip4_options,
    };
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
    last_send_ip: ?IpAddress = null,
    last_send_port: u16 = 0,
    local_port: u16 = 0,
    response_index: usize = 0,
    closed: bool = false,

    /// 构造假客户端；响应切片由调用方持有。
    pub fn init(
        allocator: std.mem.Allocator,
        responses: []const FakeResponse,
    ) FakeUdpClient {
        return .{ .allocator = allocator, .responses = responses };
    }

    /// 按 REAL 客户端配置构造假客户端；`local_port == 0` 由假端口分配器
    /// 模拟系统临时端口分配。
    pub fn initWithInfo(
        allocator: std.mem.Allocator,
        responses: []const FakeResponse,
        info: SockInfo,
        ports: *FakePortAllocator,
    ) err.Error!FakeUdpClient {
        if (info.socket_type != .udp_client) return err.Error.InvalidParameter;
        if (effectiveClientInitMode(info) == .virt) return err.Error.NotImplemented;
        if (info.remote_ip == null or info.remote_port == 0) {
            return err.Error.InvalidParameter;
        }
        var fake = FakeUdpClient.init(allocator, responses);
        fake.local_port = if (info.local_port == 0)
            ports.allocate()
        else
            info.local_port;
        return fake;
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

    /// 记录向任意端点发送的数据报。
    pub fn sendTo(
        self: *FakeUdpClient,
        destination_ip: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (destination_port == 0) return err.Error.InvalidParameter;
        try self.send(payload);
        self.last_send_ip = destination_ip;
        self.last_send_port = destination_port;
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

    /// 返回 REAL 客户端实际使用的本地端口。
    pub fn localPort(self: *const FakeUdpClient) u16 {
        return self.local_port;
    }

    /// 标记关闭。
    pub fn close(self: *FakeUdpClient) void {
        self.closed = true;
    }
};

/// 假 UDP 服务端收到的数据报。
pub const FakeIncomingDatagram = struct {
    /// 源地址。
    source: IpAddress,
    /// 源端口。
    source_port: u16,
    /// 数据报字节。
    payload: []const u8,
};

/// 假 UDP 服务端记录的一次发送。
pub const FakeSentDatagram = struct {
    /// 目的地址。
    destination: IpAddress,
    /// 目的端口。
    destination_port: u16,
    /// 发送内容（由假服务端拥有）。
    payload: []u8,
};

/// 假 UDP 服务端：按序返回预置请求并记录每次回写。
pub const FakeUdpServer = struct {
    allocator: std.mem.Allocator,
    incoming: []const FakeIncomingDatagram = &.{},
    sent: std.ArrayList(FakeSentDatagram) = .empty,
    timeout_requests: std.ArrayList(u32) = .empty,
    incoming_index: usize = 0,
    closed: bool = false,

    /// 构造假服务端；请求切片由调用方持有。
    pub fn init(
        allocator: std.mem.Allocator,
        incoming: []const FakeIncomingDatagram,
    ) FakeUdpServer {
        return .{ .allocator = allocator, .incoming = incoming };
    }

    /// 释放记录的发送内容。
    pub fn deinit(self: *FakeUdpServer) void {
        for (self.sent.items) |datagram| self.allocator.free(datagram.payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
    }

    /// 记录超时值并返回下一条预置请求；请求耗尽时返回 null。
    pub fn receive(
        self: *FakeUdpServer,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        self.timeout_requests.append(self.allocator, timeout_ms) catch
            return err.Error.OutOfMemory;
        if (self.incoming_index >= self.incoming.len) return null;
        const incoming = self.incoming[self.incoming_index];
        self.incoming_index += 1;
        const length = @min(buffer.len, incoming.payload.len);
        @memcpy(buffer[0..length], incoming.payload[0..length]);
        return .{
            .data = buffer[0..length],
            .source = incoming.source,
            .source_port = incoming.source_port,
            .truncated = incoming.payload.len > buffer.len,
        };
    }

    /// 记录一次回写。
    pub fn sendTo(
        self: *FakeUdpServer,
        destination: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (destination_port == 0) return err.Error.InvalidParameter;
        if (payload.len > 65507) return err.Error.InvalidParameter;
        const copy = self.allocator.dupe(u8, payload) catch
            return err.Error.OutOfMemory;
        self.sent.append(self.allocator, .{
            .destination = destination,
            .destination_port = destination_port,
            .payload = copy,
        }) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
    }

    /// 标记关闭。
    pub fn close(self: *FakeUdpServer) void {
        self.closed = true;
    }

    /// 预置请求是否已全部交出。
    pub fn ended(self: *const FakeUdpServer) bool {
        return self.incoming_index >= self.incoming.len;
    }
};

/// 假 TCP 响应事件。
pub const FakeTcpEvent = union(enum) {
    /// 返回一段数据。
    data: []const u8,
    /// 对端关闭。
    ended,
    /// 读取超时。
    timeout,
};

/// 假 TCP 客户端：记录发送字节并按脚本返回读事件。
pub const FakeTcpClient = struct {
    allocator: std.mem.Allocator,
    events: []const FakeTcpEvent = &.{},
    sent: std.ArrayList([]u8) = .empty,
    timeout_requests: std.ArrayList(?u32) = .empty,
    pending: []const u8 = &.{},
    event_index: usize = 0,
    local_port: u16 = 0,
    local_ip: ?IpAddress = null,
    peer_ip: ?IpAddress = null,
    closed: bool = false,

    /// 构造假客户端；事件切片由调用方持有。
    pub fn init(
        allocator: std.mem.Allocator,
        events: []const FakeTcpEvent,
    ) FakeTcpClient {
        return .{ .allocator = allocator, .events = events };
    }

    /// 按 REAL 客户端配置构造假 TCP 客户端；`local_port == 0` 由假端口
    /// 分配器模拟系统临时端口分配。
    pub fn initWithInfo(
        allocator: std.mem.Allocator,
        events: []const FakeTcpEvent,
        info: SockInfo,
        ports: *FakePortAllocator,
    ) err.Error!FakeTcpClient {
        if (info.socket_type != .tcp_client) return err.Error.InvalidParameter;
        if (effectiveClientInitMode(info) == .virt) return err.Error.NotImplemented;
        if (info.remote_ip == null or info.remote_port == 0) {
            return err.Error.InvalidParameter;
        }
        var fake = FakeTcpClient.init(allocator, events);
        fake.local_ip = info.local_ip;
        fake.local_port = if (info.local_port == 0)
            ports.allocate()
        else
            info.local_port;
        return fake;
    }

    /// 释放记录的发送内容。
    pub fn deinit(self: *FakeTcpClient) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
    }

    /// 记录发送内容。
    pub fn write(self: *FakeTcpClient, data: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        const copy = self.allocator.dupe(u8, data) catch
            return err.Error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
    }

    /// 记录超时请求并返回下一脚本事件；事件耗尽视为 EOF。
    pub fn read(
        self: *FakeTcpClient,
        buffer: []u8,
        timeout_ms: ?u32,
    ) err.Error!TcpReadResult {
        if (self.closed) return err.Error.InvalidParameter;
        if (buffer.len == 0) return err.Error.InvalidParameter;
        self.timeout_requests.append(self.allocator, timeout_ms) catch
            return err.Error.OutOfMemory;
        if (self.pending.len == 0) {
            if (self.event_index >= self.events.len) return .ended;
            const event = self.events[self.event_index];
            self.event_index += 1;
            switch (event) {
                .data => |payload| self.pending = payload,
                .ended => return .ended,
                .timeout => return .timeout,
            }
        }
        const length = @min(buffer.len, self.pending.len);
        @memcpy(buffer[0..length], self.pending[0..length]);
        self.pending = self.pending[length..];
        return .{ .data = buffer[0..length] };
    }

    /// 返回测试预置的本地端口。
    pub fn localPort(self: *const FakeTcpClient) u16 {
        return self.local_port;
    }

    /// 返回测试预置的本地 IP。
    pub fn localIp(self: *const FakeTcpClient) ?IpAddress {
        return self.local_ip;
    }

    /// 返回测试预置的对端 IP。
    pub fn remoteIp(self: *const FakeTcpClient) ?IpAddress {
        return self.peer_ip;
    }

    /// 标记关闭。
    pub fn close(self: *FakeTcpClient) void {
        self.closed = true;
    }
};

/// 假 TCP 服务端接受的连接值；委托到预置假客户端。
pub const FakeTcpConnection = struct {
    state: *FakeTcpClient,

    /// 记录写出内容。
    pub fn write(self: *FakeTcpConnection, data: []const u8) err.Error!void {
        return self.state.write(data);
    }

    /// 按脚本返回读取事件。
    pub fn read(
        self: *FakeTcpConnection,
        buffer: []u8,
        timeout_ms: ?u32,
    ) err.Error!TcpReadResult {
        return self.state.read(buffer, timeout_ms);
    }

    /// 返回预置对端 IP。
    pub fn remoteIp(self: *const FakeTcpConnection) ?IpAddress {
        return self.state.remoteIp();
    }

    /// 返回预置本地端口。
    pub fn localPort(self: *const FakeTcpConnection) u16 {
        return self.state.localPort();
    }

    /// 返回预置本地 IP。
    pub fn localIp(self: *const FakeTcpConnection) ?IpAddress {
        return self.state.localIp();
    }

    /// 标记连接关闭。
    pub fn close(self: *FakeTcpConnection) void {
        self.state.close();
    }
};

/// 假 TCP 服务端：按序交付预置连接，耗尽后返回 `DataEnded`。
pub const FakeTcpServer = struct {
    connections: []const *FakeTcpClient,
    index: usize = 0,
    closed: bool = false,

    /// 构造假服务端；连接切片由调用方持有。
    pub fn init(connections: []const *FakeTcpClient) FakeTcpServer {
        return .{ .connections = connections };
    }

    /// 返回下一条预置连接；脚本耗尽时返回 `DataEnded`。
    pub fn accept(self: *FakeTcpServer) err.Error!FakeTcpConnection {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.index >= self.connections.len) return err.Error.DataEnded;
        const state = self.connections[self.index];
        self.index += 1;
        return .{ .state = state };
    }

    /// 标记服务端关闭。
    pub fn close(self: *FakeTcpServer) void {
        self.closed = true;
    }
};

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn mapVirtualDatagram(
    value: ?sock_virt.ReceivedDatagram,
) ?ReceivedDatagram {
    const datagram = value orelse return null;
    return .{
        .data = datagram.data,
        .source = datagram.source,
        .source_port = datagram.source_port,
        .truncated = datagram.truncated,
    };
}

fn mapVirtualTcpRead(value: sock_virt.TcpReadResult) TcpReadResult {
    return switch (value) {
        .data => |data| .{ .data = data },
        .ended => .ended,
        .timeout => .timeout,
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

fn acceptedSocketLocalAddress(socket: std.Io.net.Socket) ?IpAddress {
    const endpoint = acceptedSocketLocalEndpoint(socket) orelse return null;
    return endpoint.ip;
}

const LocalSocketEndpoint = struct {
    ip: IpAddress,
    port: u16,
};

fn acceptedSocketLocalEndpoint(socket: std.Io.net.Socket) ?LocalSocketEndpoint {
    if (builtin.target.os.tag == .windows) return null;
    const posix = std.posix;
    var storage: posix.sockaddr.storage = undefined;
    var length: posix.socklen_t = @sizeOf(@TypeOf(storage));
    const result = posix.system.getsockname(
        socket.handle,
        @ptrCast(&storage),
        &length,
    );
    if (posix.errno(result) != .SUCCESS) return null;
    if (storage.family == posix.AF.INET) {
        const address: *const posix.sockaddr.in = @ptrCast(&storage);
        const bytes: *const [4]u8 = @ptrCast(&address.addr);
        return .{
            .ip = .{ .v4 = Ipv4Address.fromBytes(bytes.*) },
            .port = std.mem.bigToNative(u16, address.port),
        };
    }
    if (storage.family == posix.AF.INET6) {
        const address: *const posix.sockaddr.in6 = @ptrCast(&storage);
        return .{
            .ip = .{ .v6 = Ipv6Address.fromBytes(address.addr) },
            .port = std.mem.bigToNative(u16, address.port),
        };
    }
    return null;
}

fn acceptedSocketPort(socket: std.Io.net.Socket) ?u16 {
    const endpoint = acceptedSocketLocalEndpoint(socket) orelse return null;
    return endpoint.port;
}

fn validateIp4Options(local_ip: IpAddress, options: []const u8) err.Error!void {
    if (options.len == 0) return;
    if (local_ip != .v4) return err.Error.InvalidParameter;
    if (options.len > 40 or options.len % 4 != 0) {
        return err.Error.InvalidParameter;
    }
}

fn applyIp4Options(
    fd: std.Io.net.Socket.Handle,
    local_ip: IpAddress,
    options: []const u8,
) err.Error!void {
    if (options.len == 0) return;
    try validateIp4Options(local_ip, options);
    if (comptime builtin.target.os.tag == .windows) {
        return err.Error.NotImplemented;
    }
    if (comptime builtin.target.os.tag != .linux and
        builtin.target.os.tag != .macos)
    {
        return err.Error.NotImplemented;
    }
    const result = std.posix.system.setsockopt(
        fd,
        std.posix.IPPROTO.IP,
        std.posix.IP.OPTIONS,
        options.ptr,
        @intCast(options.len),
    );
    switch (std.posix.errno(result)) {
        .SUCCESS => {},
        .INVAL => return err.Error.InvalidParameter,
        .ACCES, .PERM => return err.Error.NotAvailable,
        else => return err.Error.System,
    }
}

fn readIp4Options(
    fd: std.Io.net.Socket.Handle,
    buffer: []u8,
) err.Error!usize {
    if (comptime builtin.target.os.tag == .windows) {
        return err.Error.NotImplemented;
    }
    if (buffer.len > std.math.maxInt(std.posix.socklen_t)) {
        return err.Error.InvalidParameter;
    }
    var length: std.posix.socklen_t = @intCast(buffer.len);
    const result = std.posix.system.getsockopt(
        fd,
        std.posix.IPPROTO.IP,
        std.posix.IP.OPTIONS,
        buffer.ptr,
        &length,
    );
    if (std.posix.errno(result) != .SUCCESS) return err.Error.System;
    return @intCast(length);
}

const PosixAddress = if (builtin.target.os.tag == .windows)
    void
else
    extern union {
        any: std.posix.sockaddr,
        in: std.posix.sockaddr.in,
        in6: std.posix.sockaddr.in6,
    };

fn connectBoundSocket(
    fd: std.Io.net.Socket.Handle,
    remote_ip: IpAddress,
    remote_port: u16,
) err.Error!void {
    if (comptime builtin.target.os.tag == .windows) {
        return err.Error.NotImplemented;
    }
    if (comptime builtin.target.os.tag != .linux and
        builtin.target.os.tag != .macos)
    {
        return err.Error.NotImplemented;
    }
    var storage: PosixAddress = undefined;
    const length: std.posix.socklen_t = switch (remote_ip) {
        .v4 => |address| blk: {
            const raw: *align(1) const u32 = @ptrCast(&address.octets);
            storage.in = .{
                .port = std.mem.nativeToBig(u16, remote_port),
                .addr = raw.*,
            };
            break :blk @sizeOf(std.posix.sockaddr.in);
        },
        .v6 => |address| blk: {
            storage.in6 = .{
                .port = std.mem.nativeToBig(u16, remote_port),
                .flowinfo = 0,
                .addr = address.octets,
                .scope_id = 0,
            };
            break :blk @sizeOf(std.posix.sockaddr.in6);
        },
    };
    const result = std.posix.system.connect(fd, &storage.any, length);
    switch (std.posix.errno(result)) {
        .SUCCESS => {},
        .ACCES, .PERM => return err.Error.NotAvailable,
        .ADDRNOTAVAIL,
        .CONNREFUSED,
        .CONNRESET,
        .HOSTUNREACH,
        .NETUNREACH,
        .NETDOWN,
        .TIMEDOUT,
        => return err.Error.NotAvailable,
        .AFNOSUPPORT => return err.Error.InvalidParameter,
        else => return err.Error.System,
    }
}

fn sendFromSocket(
    io: std.Io,
    socket: *const std.Io.net.Socket,
    destination: *const std.Io.net.IpAddress,
    payload: []const u8,
) err.Error!void {
    socket.send(io, destination, payload) catch |send_error|
        return mapSendError(send_error);
}

fn receiveFromSocket(
    io: std.Io,
    socket: *const std.Io.net.Socket,
    buffer: []u8,
    timeout_ms: u32,
) err.Error!?ReceivedDatagram {
    const timeout: std.Io.Timeout = .{
        .duration = .{
            .clock = .awake,
            .raw = std.Io.Duration.fromMilliseconds(@intCast(timeout_ms)),
        },
    };
    const incoming = socket.receiveTimeout(io, buffer, timeout) catch |receive_error|
        {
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

fn mapListenError(value: anyerror) err.Error {
    return switch (value) {
        error.AddressFamilyUnsupported,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        error.SocketModeUnsupported,
        error.OptionUnsupported,
        => error.InvalidParameter,
        error.AddressInUse,
        error.AddressUnavailable,
        error.AccessDenied,
        error.NetworkDown,
        error.SystemResources,
        error.ProcessFdQuotaExceeded,
        error.SystemFdQuotaExceeded,
        => error.NotAvailable,
        else => error.System,
    };
}

fn mapAcceptError(value: anyerror) err.Error {
    return switch (value) {
        error.ConnectionAborted,
        error.WouldBlock,
        error.BlockedByFirewall,
        => error.NotAvailable,
        error.SocketNotListening,
        error.ProtocolFailure,
        => error.InvalidParameter,
        else => error.System,
    };
}

fn mapConnectError(value: anyerror) err.Error {
    return switch (value) {
        error.AddressFamilyUnsupported,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        error.SocketModeUnsupported,
        error.OptionUnsupported,
        => error.InvalidParameter,
        error.AddressUnavailable,
        error.ConnectionRefused,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.NetworkDown,
        error.AccessDenied,
        error.ConnectionTimedOut,
        error.Timeout,
        => error.NotAvailable,
        else => error.System,
    };
}

fn mapStreamWriteError(value: anyerror) err.Error {
    return switch (value) {
        error.MessageOversize => error.InvalidParameter,
        error.NetworkDown,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.AccessDenied,
        => error.NotAvailable,
        else => error.System,
    };
}

fn mapStreamReadError(value: anyerror) err.Error {
    return switch (value) {
        error.NetworkDown,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.AccessDenied,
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

// spec `sock_virt_when_device_set`
test "sock_virt_when_device_set" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const destination = try IpAddress.parse("192.0.2.43");

    try std.testing.expectEqual(
        InitMode.virt,
        clientInitMode(true, false, false),
    );
    const derived = SockInfo{
        .socket_type = .udp_client,
        .device = "lo0",
        .remote_ip = destination,
        .remote_port = 53,
    };
    try std.testing.expectEqual(InitMode.real, derived.init_mode);
    try std.testing.expectEqual(
        InitMode.virt,
        effectiveClientInitMode(derived),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpClient.open(io, derived),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .tcp_client,
            .device = "lo0",
            .remote_ip = destination,
            .remote_port = 53,
        }),
    );
}

test "sock_udp_client_virt_family_and_ip_options" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ipv4 = try IpAddress.parse("192.0.2.10");
    const ipv6 = try IpAddress.parse("2001:db8::10");
    const loopback = try IpAddress.parse("127.0.0.1");

    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpClient.open(io, .{
            .init_mode = .virt,
            .remote_ip = ipv4,
            .remote_port = 123,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpClient.open(io, .{
            .remote_ip = loopback,
            .remote_port = 9,
            .ip4_options = &.{ 1, 2, 3 },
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

    const options = [_]u8{ 1, 1, 1, 0 };
    var client = try UdpClient.open(io, .{
        .remote_ip = loopback,
        .remote_port = 9,
        .ip4_options = &options,
        .ip6_extensions = &.{ 17, 0 },
    });
    defer client.close();
    var actual: [40]u8 = undefined;
    const actual_len = try readIp4Options(client.socket.handle, &actual);
    try std.testing.expect(actual_len >= options.len);
    try std.testing.expectEqualSlices(
        u8,
        &options,
        actual[actual_len - options.len .. actual_len],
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
    const peer = try IpAddress.parse("192.0.2.10");
    try fake.sendTo(peer, 4321, "ack");
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqualStrings("ack", fake.sent.items[1]);
    try std.testing.expect(fake.last_send_ip.?.eql(peer));
    try std.testing.expectEqual(@as(u16, 4321), fake.last_send_port);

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

test "sock_udp_server_virt_ip_options_and_wrong_type" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = try IpAddress.parse("127.0.0.1");

    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpServer.open(io, .{
            .socket_type = .udp_client,
            .local_port = 123,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpServer.open(io, .{
            .socket_type = .udp_mulser,
            .init_mode = .virt,
            .local_port = 123,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        UdpServer.open(io, .{
            .socket_type = .udp_mulser,
            .local_ip = loopback,
            .local_port = 0,
            .ip4_options = &.{ 1, 2, 3 },
        }),
    );

    const options = [_]u8{ 1, 1, 1, 0 };
    var server = try UdpServer.open(io, .{
        .socket_type = .udp_mulser,
        .local_ip = loopback,
        .local_port = 0,
        .ip4_options = &options,
        .ip6_extensions = &.{ 17, 0 },
    });
    defer server.close();
    try std.testing.expectEqualSlices(
        u8,
        &.{ 17, 0 },
        server.info.ip6_extensions,
    );
    var actual: [40]u8 = undefined;
    const actual_len = try readIp4Options(server.socket.handle, &actual);
    try std.testing.expect(actual_len >= options.len);
    try std.testing.expectEqualSlices(
        u8,
        &options,
        actual[actual_len - options.len .. actual_len],
    );
}

// spec `sock_server_realeasy_ip4`
test "sock_server_realeasy_ip4" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const mode = serverInitMode(false, false, false, false);
    try std.testing.expectEqual(InitMode.real_easy, mode);
    const info = SockInfo{
        .socket_type = .udp_server,
        .init_mode = mode,
        .local_port = 0,
    };
    try std.testing.expectEqual(AddressFamily.ip4, info.address_family);
    try std.testing.expect(
        serverLocalIp(info).eql(.{
            .v4 = Ipv4Address.unspecified(),
        }),
    );

    var server = try UdpServer.open(io, info);
    defer server.close();
    try std.testing.expect(server.localPort() != 0);
    try std.testing.expect(fromStdAddress(server.socket.address) == .v4);

    const loopback = try IpAddress.parse("127.0.0.1");
    var client = try UdpClient.open(io, .{
        .socket_type = .udp_client,
        .remote_ip = loopback,
        .remote_port = server.localPort(),
    });
    defer client.close();

    try client.send("ping");
    var buffer: [16]u8 = undefined;
    const request = (try server.receive(&buffer, 2000)).?;
    try std.testing.expectEqualStrings("ping", request.data);
    try server.sendTo(request.source, request.source_port, "pong");
    const reply = (try client.receive(&buffer, 2000)).?;
    try std.testing.expectEqualStrings("pong", reply.data);
}

// spec `sock_src_port_zero_system`
test "sock_src_port_zero_system" {
    const allocator = std.testing.allocator;
    const remote = try IpAddress.parse("192.0.2.10");
    var ports = FakePortAllocator{ .next = 40000 };

    var udp = try FakeUdpClient.initWithInfo(
        allocator,
        &.{},
        .{
            .socket_type = .udp_client,
            .init_mode = .real,
            .local_port = 0,
            .remote_ip = remote,
            .remote_port = 53,
        },
        &ports,
    );
    defer udp.deinit();
    try std.testing.expectEqual(@as(u16, 40000), udp.localPort());

    var tcp = try FakeTcpClient.initWithInfo(
        allocator,
        &.{},
        .{
            .socket_type = .tcp_client,
            .init_mode = .real,
            .local_port = 0,
            .remote_ip = remote,
            .remote_port = 80,
        },
        &ports,
    );
    defer tcp.deinit();
    try std.testing.expectEqual(@as(u16, 40001), tcp.localPort());

    var explicit_udp = try FakeUdpClient.initWithInfo(
        allocator,
        &.{},
        .{
            .socket_type = .udp_client,
            .init_mode = .real,
            .local_port = 12345,
            .remote_ip = remote,
            .remote_port = 53,
        },
        &ports,
    );
    defer explicit_udp.deinit();
    try std.testing.expectEqual(@as(u16, 12345), explicit_udp.localPort());
    try std.testing.expectEqual(@as(u16, 40002), ports.next);

    var bound_tcp = try FakeTcpClient.initWithInfo(
        allocator,
        &.{},
        .{
            .socket_type = .tcp_client,
            .init_mode = .real,
            .local_ip = remote,
            .local_port = 12345,
            .remote_ip = remote,
            .remote_port = 80,
        },
        &ports,
    );
    defer bound_tcp.deinit();
    try std.testing.expectEqual(@as(u16, 12345), bound_tcp.localPort());
    try std.testing.expect(bound_tcp.localIp().?.eql(remote));
    try std.testing.expectEqual(@as(u16, 40002), ports.next);
}

// spec `sock_real_ignored_in_ci`
test "sock_real_ignored_in_ci" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = try IpAddress.parse("127.0.0.1");

    var client = UdpClient.open(io, .{
        .socket_type = .udp_client,
        .init_mode = .real,
        .local_port = 0,
        .remote_ip = loopback,
        .remote_port = 9,
    }) catch |open_error| switch (open_error) {
        error.NotAvailable,
        error.NotImplemented,
        => return error.SkipZigTest,
        else => return open_error,
    };
    defer client.close();
    try std.testing.expect(client.localPort() != 0);
}

test "sock_fake_udp_server_records_reply_to_requester" {
    const allocator = std.testing.allocator;
    const client = try IpAddress.parse("192.0.2.10");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = client,
        .source_port = 40000,
        .payload = "request",
    }};
    var fake = FakeUdpServer.init(allocator, &incoming);
    defer fake.deinit();

    var buffer: [16]u8 = undefined;
    const received = (try fake.receive(&buffer, 1000)).?;
    try std.testing.expectEqualStrings("request", received.data);
    try fake.sendTo(received.source, received.source_port, "reply");

    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    const sent = fake.sent.items[0];
    try std.testing.expect(sent.destination.eql(client));
    try std.testing.expectEqual(@as(u16, 40000), sent.destination_port);
    try std.testing.expectEqualStrings("reply", sent.payload);
    try std.testing.expectEqual(@as(u32, 1000), fake.timeout_requests.items[0]);

    try std.testing.expect((try fake.receive(&buffer, 0)) == null);
    fake.close();
    try std.testing.expectError(
        err.Error.InvalidParameter,
        fake.sendTo(client, 40000, "late"),
    );
}

test "sock_tcp_client_rejects_virt_and_supports_local_bind_options" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const destination = try IpAddress.parse("192.0.2.43");
    const loopback = try IpAddress.parse("127.0.0.1");

    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .udp_client,
            .remote_ip = destination,
            .remote_port = 43,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .tcp_client,
            .init_mode = .virt,
            .remote_ip = destination,
            .remote_port = 43,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .tcp_client,
            .remote_port = 43,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .tcp_client,
            .remote_ip = destination,
            .remote_port = 0,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpClient.open(io, .{
            .socket_type = .tcp_client,
            .remote_ip = loopback,
            .remote_port = 43,
            .ip4_options = &.{1},
        }),
    );

    var server = try TcpServer.open(io, .{
        .socket_type = .tcp_server,
        .local_ip = loopback,
        .local_port = 0,
    });
    defer server.close();
    const options = [_]u8{ 1, 1, 1, 0 };
    var client = try TcpClient.open(io, .{
        .socket_type = .tcp_client,
        .local_ip = loopback,
        .local_port = 0,
        .remote_ip = loopback,
        .remote_port = server.localPort(),
        .ip4_options = &options,
        .ip6_extensions = &.{ 17, 0 },
    });
    defer client.close();
    try std.testing.expect(client.localPort() != 0);
    try std.testing.expect(client.localIp().?.eql(loopback));
    var actual: [40]u8 = undefined;
    const actual_len = try readIp4Options(
        client.stream.socket.handle,
        &actual,
    );
    try std.testing.expect(actual_len >= options.len);
    try std.testing.expectEqualSlices(
        u8,
        &options,
        actual[actual_len - options.len .. actual_len],
    );

    var accepted = try server.accept();
    defer accepted.close();
    try client.write("hello");
    var buffer: [8]u8 = undefined;
    const read_result = try accepted.read(&buffer, 2000);
    switch (read_result) {
        .data => |data| try std.testing.expectEqualStrings("hello", data),
        else => return error.TestUnexpectedResult,
    }
}

test "sock_tcp_server_virt_ip_options_and_wrong_type" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = try IpAddress.parse("127.0.0.1");

    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpServer.open(io, .{
            .socket_type = .udp_server,
            .local_port = 0,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpServer.open(io, .{
            .socket_type = .tcp_mulser,
            .init_mode = .virt,
            .local_port = 0,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TcpServer.open(io, .{
            .socket_type = .tcp_mulser,
            .local_port = 0,
            .ip4_options = &.{1},
        }),
    );

    const options = [_]u8{ 1, 1, 1, 0 };
    var server = try TcpServer.open(io, .{
        .socket_type = .tcp_mulser,
        .local_ip = loopback,
        .local_port = 0,
        .ip4_options = &options,
        .ip6_extensions = &.{ 17, 0 },
    });
    defer server.close();
    var actual: [40]u8 = undefined;
    const actual_len = try readIp4Options(
        server.listener.socket.handle,
        &actual,
    );
    try std.testing.expect(actual_len >= options.len);
    try std.testing.expectEqualSlices(
        u8,
        &options,
        actual[actual_len - options.len .. actual_len],
    );
}

test "sock_tcp_server_loopback_accept_roundtrip" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = try IpAddress.parse("127.0.0.1");

    var server = try TcpServer.open(io, .{
        .socket_type = .tcp_mulser,
        .local_ip = loopback,
        .local_port = 0,
        .address_family = .ip4,
    });
    defer server.close();
    const server_port = server.localPort();
    try std.testing.expect(server_port != 0);

    var client = try TcpClient.open(io, .{
        .socket_type = .tcp_client,
        .remote_ip = loopback,
        .remote_port = server_port,
    });
    defer client.close();
    var accepted = try server.accept();
    defer accepted.close();

    try std.testing.expect(accepted.remoteIp().?.eql(loopback));
    try std.testing.expect(accepted.localIp().?.eql(loopback));
    try std.testing.expectEqual(server_port, accepted.localPort());
    try std.testing.expect(client.localIp().?.eql(loopback));
    try client.write("ping");
    var buffer: [16]u8 = undefined;
    const ping = try accepted.read(&buffer, 2000);
    switch (ping) {
        .data => |bytes| try std.testing.expectEqualStrings("ping", bytes),
        else => return error.TestUnexpectedResult,
    }
    try accepted.write("pong");
    const pong = try client.read(&buffer, 2000);
    switch (pong) {
        .data => |bytes| try std.testing.expectEqualStrings("pong", bytes),
        else => return error.TestUnexpectedResult,
    }
}

test "sock_tcp_server_accepted_local_address_on_wildcard_bind" {
    if (builtin.target.os.tag == .windows) return;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = try IpAddress.parse("127.0.0.1");

    var server = try TcpServer.open(io, .{
        .socket_type = .tcp_mulser,
        .local_port = 0,
        .address_family = .ip4,
    });
    defer server.close();
    var client = try TcpClient.open(io, .{
        .socket_type = .tcp_client,
        .remote_ip = loopback,
        .remote_port = server.localPort(),
    });
    defer client.close();
    var accepted = try server.accept();
    defer accepted.close();

    try std.testing.expect(accepted.remoteIp().?.eql(loopback));
    try std.testing.expect(accepted.localIp().?.eql(loopback));
}

test "sock_fake_tcp_records_query_and_streams_replies" {
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{
        .{ .data = "abcdef" },
        .timeout,
        .ended,
    };
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    fake.local_port = 40000;
    fake.local_ip = try IpAddress.parse("192.0.2.10");

    try fake.write("query\r\n");
    try std.testing.expectEqual(@as(u16, 40000), fake.localPort());
    try std.testing.expect(fake.localIp().?.eql(
        try IpAddress.parse("192.0.2.10"),
    ));
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("query\r\n", fake.sent.items[0]);

    var buffer: [3]u8 = undefined;
    const first = try fake.read(&buffer, 60000);
    try std.testing.expectEqualStrings("abc", first.data);
    const second = try fake.read(&buffer, 59000);
    try std.testing.expectEqualStrings("def", second.data);
    try std.testing.expectEqual(@as(usize, 2), fake.timeout_requests.items.len);
    try std.testing.expectEqual(@as(?u32, 60000), fake.timeout_requests.items[0]);
    try std.testing.expectEqual(@as(?u32, 59000), fake.timeout_requests.items[1]);
    try std.testing.expect((try fake.read(&buffer, null)) == .timeout);
    try std.testing.expect((try fake.read(&buffer, 0)) == .ended);
    try std.testing.expect((try fake.read(&buffer, 0)) == .ended);

    fake.close();
    try std.testing.expectError(
        err.Error.InvalidParameter,
        fake.write("late"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        fake.read(&buffer, 0),
    );
}

test "sock_fake_tcp_server_yields_scripted_clients" {
    const allocator = std.testing.allocator;
    const peer = try IpAddress.parse("192.0.2.10");
    const events = [_]FakeTcpEvent{.{ .data = "hello\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    fake.peer_ip = peer;
    fake.local_port = 113;
    var connection_list = [_]*FakeTcpClient{&fake};
    var server = FakeTcpServer.init(connection_list[0..]);

    var connection = try server.accept();
    try std.testing.expect(connection.remoteIp().?.eql(peer));
    try std.testing.expectEqual(@as(u16, 113), connection.localPort());
    try connection.write("reply");
    try std.testing.expectEqualStrings("reply", fake.sent.items[0]);
    var buffer: [16]u8 = undefined;
    const read_result = try connection.read(&buffer, 1000);
    try std.testing.expectEqualStrings("hello\n", read_result.data);
    connection.close();
    try std.testing.expect(fake.closed);

    try std.testing.expectError(err.Error.DataEnded, server.accept());
    server.close();
    try std.testing.expectError(err.Error.InvalidParameter, server.accept());
}

fn expectLine(result: LineReadResult, expected: []const u8) !void {
    switch (result) {
        .line => |line| try std.testing.expectEqualStrings(expected, line),
        else => return error.TestUnexpectedResult,
    }
}

test "sock_tcp_line_reader_handles_lf_crlf_bare_cr_and_fragments" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{
        .{ .data = "alpha\r" },
        .{ .data = "\nbeta\rgamma\n" },
        .ended,
    };
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var reader = TcpLineReader(*FakeTcpClient).init(allocator, &fake);
    defer reader.deinit();

    try expectLine(try reader.readLine(io, 60000), "alpha");
    try expectLine(try reader.readLine(io, 60000), "beta");
    try expectLine(try reader.readLine(io, 60000), "gamma");
    try std.testing.expect((try reader.readLine(io, 60000)) == .ended);
    try std.testing.expect((try reader.readLine(io, 60000)) == .ended);
    try std.testing.expectEqual(@as(?u32, 60000), fake.timeout_requests.items[0]);
}

test "sock_tcp_line_reader_strips_trailing_cr_at_eof" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{
        .{ .data = "last\r\r" },
        .ended,
    };
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var reader = TcpLineReader(*FakeTcpClient).init(allocator, &fake);
    defer reader.deinit();

    try expectLine(try reader.readLine(io, null), "last");
    try std.testing.expect((try reader.readLine(io, null)) == .ended);
}

test "sock_tcp_line_reader_timeout_zero_expires_immediately" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const allocator = std.testing.allocator;

    const idle_events = [_]FakeTcpEvent{.{ .data = "unused\n" }};
    var idle_fake = FakeTcpClient.init(allocator, &idle_events);
    defer idle_fake.deinit();
    var idle_reader = TcpLineReader(*FakeTcpClient).init(
        allocator,
        &idle_fake,
    );
    defer idle_reader.deinit();
    try std.testing.expect((try idle_reader.readLine(io, 0)) == .timeout);
    try std.testing.expectEqual(@as(usize, 0), idle_fake.timeout_requests.items.len);

    const ready_events = [_]FakeTcpEvent{.{ .data = "one\ntwo\n" }};
    var ready_fake = FakeTcpClient.init(allocator, &ready_events);
    defer ready_fake.deinit();
    var ready_reader = TcpLineReader(*FakeTcpClient).init(allocator, &ready_fake);
    defer ready_reader.deinit();
    try expectLine(try ready_reader.readLine(io, 60000), "one");
    try expectLine(try ready_reader.readLine(io, 0), "two");
}

test "sock_tcp_line_reader_raw_read_drains_buffered_body" {
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = "head\r\n\r\nbody" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var reader = TcpLineReader(*FakeTcpClient).init(allocator, &fake);
    defer reader.deinit();

    try expectLine(try reader.readLine(std.testing.io, 1000), "head");
    try expectLine(try reader.readLine(std.testing.io, 1000), "");
    var buffer: [16]u8 = undefined;
    const body = try reader.read(&buffer, 1000);
    try std.testing.expectEqualStrings("body", body.data);
    try std.testing.expect((try reader.read(&buffer, 1000)) == .ended);
}
