//! UDP TFTP 服务端会话与多请求处理。
//!
//! 对照 `spec/netwib/proto-tftp.md`、`modules/tftp/tftppkt.c` 与
//! `tools/000167.c`：主监听通道接收 RRQ/WRQ，为每个请求创建独立
//! 临时端口（服务器 TID），在约束到 `--rootdir` 的路径上提供 GET/PUT。

const std = @import("std");
const builtin = @import("builtin");
const ip = @import("ip.zig");
const ip_set = @import("ip_set.zig");
const sock = @import("sock.zig");
const tftp = @import("tftp.zig");

const IpAddress = ip.IpAddress;
const IpAddressSet = ip_set.IpAddressSet;

/// TFTP 服务端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 主监听或传输通道失败。
    Channel,
};

/// TFTP 服务端配置。
pub const Config = struct {
    /// 文件根目录，缺省 `.`。
    rootdir: []const u8 = ".",
    /// 可选允许客户端集合；null 表示全部允许。
    allowed_clients: ?*const IpAddressSet = null,
    /// 是否允许 RRQ。
    allow_get: bool = true,
    /// 是否允许 WRQ。
    allow_put: bool = true,
    /// 每次等待毫秒数。
    timeout_ms: u32 = tftp.default_timeout_ms,
    /// 重试次数。
    retry: u32 = tftp.default_retry,
    /// 可选远程 ERROR 跟踪输出。
    trace: ?*std.Io.Writer = null,
};

/// 真实 UDP 传输端口后端。
pub const RealBackend = struct {
    /// 每次请求使用的临时端口通道。
    pub const Transfer = sock.UdpServer;

    io: std.Io,
    bind_ip: ?IpAddress,
    transfer: sock.UdpServer = undefined,

    /// 绑定 I/O 与可选服务端源 IP。
    pub fn init(io: std.Io, bind_ip: ?IpAddress) RealBackend {
        return .{
            .io = io,
            .bind_ip = bind_ip,
        };
    }

    /// 为单个客户端打开新的临时端口（服务器 TID）。
    pub fn openTransfer(
        self: *RealBackend,
        peer_ip: IpAddress,
    ) Error!*sock.UdpServer {
        const local_ip = if (self.bind_ip) |configured|
            if (sameFamily(configured, peer_ip))
                configured
            else
                unspecified(peer_ip)
        else
            unspecified(peer_ip);
        self.transfer = sock.openUdpServer(self.io, .{
            .socket_type = .udp_server,
            .init_mode = .real_easy,
            .local_ip = local_ip,
            .local_port = 0,
            .address_family = addressFamily(local_ip),
        }) catch |open_error| return mapSockError(open_error);
        return &self.transfer;
    }
};

/// TFTP 服务端实例。
pub const Server = struct {
    allocator: std.mem.Allocator,
    config: Config,

    /// 构造服务端。
    pub fn init(allocator: std.mem.Allocator, config: Config) Server {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    /// 在真实/假 UDP 多客户通道上循环处理请求。
    pub fn serve(
        self: *Server,
        io: std.Io,
        listener: anytype,
        backend: anytype,
    ) Error!void {
        var packet_buffer: [2048]u8 = undefined;
        while (true) {
            if (listener.ended()) break;
            const maybe_datagram = listener.receive(
                &packet_buffer,
                1000,
            ) catch |receive_error| return mapSockError(receive_error);
            const datagram = maybe_datagram orelse continue;
            if (datagram.truncated) continue;
            const packet = tftp.decodePacket(datagram.data) catch continue;
            const direction: tftp.Opcode = switch (packet) {
                .rrq => .rrq,
                .wrq => .wrq,
                else => continue,
            };
            const request = switch (packet) {
                .rrq => |value| value,
                .wrq => |value| value,
                else => unreachable,
            };
            self.handleRequest(
                io,
                listener,
                backend,
                datagram.source,
                datagram.source_port,
                direction,
                request,
            ) catch |session_error| switch (session_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Channel => continue,
            };
        }
    }

    fn handleRequest(
        self: *Server,
        io: std.Io,
        listener: anytype,
        backend: anytype,
        peer_ip: IpAddress,
        peer_port: u16,
        direction: tftp.Opcode,
        request: tftp.Request,
    ) Error!void {
        io.sleep(.fromMilliseconds(10), .awake) catch
            return error.Channel;

        if (self.config.allowed_clients) |allowed| {
            if (!allowed.contains(peer_ip)) {
                try self.sendMainError(
                    listener,
                    peer_ip,
                    peer_port,
                    2,
                    "IP not allowed",
                );
                return;
            }
        }
        if ((direction == .rrq and !self.config.allow_get) or
            (direction == .wrq and !self.config.allow_put))
        {
            try self.sendMainError(
                listener,
                peer_ip,
                peer_port,
                4,
                "This operation is not supported",
            );
            return;
        }

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const arena_allocator = arena.allocator();
        const path = self.resolvePath(
            io,
            arena_allocator,
            request.filename,
        ) catch |path_error| switch (path_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try self.sendMainError(
                    listener,
                    peer_ip,
                    peer_port,
                    1,
                    "Cannot open this file",
                );
                return;
            },
        };

        var file = if (direction == .rrq)
            std.Io.Dir.cwd().openFile(io, path, .{}) catch {
                try self.sendMainError(
                    listener,
                    peer_ip,
                    peer_port,
                    1,
                    "Cannot open this file",
                );
                return;
            }
        else
            std.Io.Dir.cwd().createFile(
                io,
                path,
                .{ .truncate = true },
            ) catch {
                try self.sendMainError(
                    listener,
                    peer_ip,
                    peer_port,
                    1,
                    "Cannot open this file",
                );
                return;
            };
        defer file.close(io);

        const transfer = backend.openTransfer(peer_ip) catch |open_error|
            switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Channel => return,
            };
        defer transfer.close();

        if (direction == .rrq) {
            self.sendFile(
                io,
                transfer,
                peer_ip,
                peer_port,
                file,
            ) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
        } else {
            self.receiveFile(
                io,
                transfer,
                peer_ip,
                peer_port,
                file,
            ) catch |receive_error| switch (receive_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
        }
    }

    fn sendMainError(
        self: *Server,
        listener: anytype,
        peer_ip: IpAddress,
        peer_port: u16,
        code: u16,
        message: []const u8,
    ) Error!void {
        const packet = tftp.encodeError(
            self.allocator,
            code,
            message,
        ) catch return error.OutOfMemory;
        defer self.allocator.free(packet);
        listener.sendTo(peer_ip, peer_port, packet) catch |send_error|
            return mapSockError(send_error);
    }

    fn sendFile(
        self: *Server,
        io: std.Io,
        transfer: anytype,
        peer_ip: IpAddress,
        peer_port: u16,
        file: std.Io.File,
    ) tftp.Error!void {
        const retry_limit = if (self.config.retry == 0)
            @as(u32, 1)
        else
            self.config.retry;
        var retries: u32 = 0;
        var block: u16 = 1;
        var offset: u64 = 0;
        var pending: ?[]u8 = null;
        defer if (pending) |packet| self.allocator.free(packet);
        var pending_len: usize = 0;
        var have_pending = false;
        var payload: [tftp.block_size]u8 = undefined;
        var packet_buffer: [2048]u8 = undefined;

        while (true) {
            if (!have_pending) {
                const count = file.readPositionalAll(
                    io,
                    &payload,
                    offset,
                ) catch return error.FileIo;
                offset += count;
                if (pending) |previous| {
                    self.allocator.free(previous);
                    pending = null;
                }
                pending = try tftp.encodeData(
                    self.allocator,
                    block,
                    payload[0..count],
                );
                pending_len = count;
                have_pending = true;
                retries = 0;
                transfer.sendTo(
                    peer_ip,
                    peer_port,
                    pending.?,
                ) catch |send_error| return mapTftpSockError(send_error);
            }

            const maybe_datagram = transfer.receive(
                &packet_buffer,
                self.config.timeout_ms,
            ) catch |receive_error| return mapTftpSockError(receive_error);
            const datagram = maybe_datagram orelse {
                if (retries >= retry_limit) return error.Timeout;
                retries += 1;
                transfer.sendTo(
                    peer_ip,
                    peer_port,
                    pending.?,
                ) catch |send_error| return mapTftpSockError(send_error);
                continue;
            };
            if (datagram.truncated or
                !datagram.source.eql(peer_ip) or
                datagram.source_port != peer_port)
            {
                continue;
            }
            const packet = tftp.decodePacket(datagram.data) catch continue;
            switch (packet) {
                .error_packet => |remote_error| {
                    try self.reportRemoteError(remote_error);
                    return error.RemoteError;
                },
                .ack => |ack_block| {
                    if (ack_block != block) continue;
                    if (pending_len < tftp.block_size) return;
                    have_pending = false;
                    block +%= 1;
                    retries = 0;
                },
                else => return error.Protocol,
            }
        }
    }

    fn receiveFile(
        self: *Server,
        io: std.Io,
        transfer: anytype,
        peer_ip: IpAddress,
        peer_port: u16,
        file: std.Io.File,
    ) tftp.Error!void {
        const retry_limit = if (self.config.retry == 0)
            @as(u32, 1)
        else
            self.config.retry;
        var retries: u32 = 0;
        var expected_block: u16 = 1;
        var last_ack = tftp.encodeAck(0);
        var packet_buffer: [2048]u8 = undefined;
        transfer.sendTo(
            peer_ip,
            peer_port,
            &last_ack,
        ) catch |send_error| return mapTftpSockError(send_error);

        while (true) {
            const maybe_datagram = transfer.receive(
                &packet_buffer,
                self.config.timeout_ms,
            ) catch |receive_error| return mapTftpSockError(receive_error);
            const datagram = maybe_datagram orelse {
                if (retries >= retry_limit) return error.Timeout;
                retries += 1;
                transfer.sendTo(
                    peer_ip,
                    peer_port,
                    &last_ack,
                ) catch |send_error| return mapTftpSockError(send_error);
                continue;
            };
            if (datagram.truncated or
                !datagram.source.eql(peer_ip) or
                datagram.source_port != peer_port)
            {
                continue;
            }
            const packet = tftp.decodePacket(datagram.data) catch continue;
            switch (packet) {
                .error_packet => |remote_error| {
                    try self.reportRemoteError(remote_error);
                    return error.RemoteError;
                },
                .data => |data_packet| {
                    if (data_packet.block != expected_block) continue;
                    file.writeStreamingAll(
                        io,
                        data_packet.data,
                    ) catch return error.FileIo;
                    last_ack = tftp.encodeAck(expected_block);
                    transfer.sendTo(
                        peer_ip,
                        peer_port,
                        &last_ack,
                    ) catch |send_error| return mapTftpSockError(send_error);
                    retries = 0;
                    if (data_packet.data.len < tftp.block_size) return;
                    expected_block +%= 1;
                },
                else => return error.Protocol,
            }
        }
    }

    fn reportRemoteError(
        self: *Server,
        remote_error: tftp.ErrorPacket,
    ) tftp.Error!void {
        const writer = self.config.trace orelse return;
        writer.print(
            "Received error {d}: {s}\n",
            .{ remote_error.code, remote_error.message },
        ) catch return error.Channel;
    }

    fn resolvePath(
        self: *Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        filename: []const u8,
    ) Failure![]u8 {
        if (filename.len == 0) return error.BadPath;
        var segments: std.ArrayList([]const u8) = .empty;
        defer segments.deinit(allocator);
        var parts = std.mem.splitScalar(u8, filename, '/');
        while (parts.next()) |segment| {
            if (segment.len == 0 or std.mem.eql(u8, segment, ".")) {
                continue;
            }
            if (std.mem.eql(u8, segment, "..")) {
                if (segments.items.len == 0) return error.BadPath;
                _ = segments.pop();
                continue;
            }
            if (std.mem.indexOfScalar(u8, segment, 0) != null or
                std.mem.indexOfScalar(u8, segment, '\\') != null)
            {
                return error.AccessDenied;
            }
            if (builtin.target.os.tag == .windows and
                std.mem.indexOfScalar(u8, segment, ':') != null)
            {
                return error.AccessDenied;
            }
            segments.append(allocator, segment) catch
                return error.OutOfMemory;
        }

        try self.ensureNoSymlinkTraversal(
            io,
            allocator,
            segments.items,
        );
        if (segments.items.len == 0) {
            return allocator.dupe(u8, self.config.rootdir) catch
                return error.OutOfMemory;
        }
        var relative: std.ArrayList(u8) = .empty;
        defer relative.deinit(allocator);
        for (segments.items, 0..) |segment, index| {
            if (index != 0) {
                relative.append(allocator, '/') catch
                    return error.OutOfMemory;
            }
            relative.appendSlice(allocator, segment) catch
                return error.OutOfMemory;
        }
        return std.fs.path.join(
            allocator,
            &.{ self.config.rootdir, relative.items },
        ) catch return error.OutOfMemory;
    }

    fn ensureNoSymlinkTraversal(
        self: *Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        segments: []const []const u8,
    ) Failure!void {
        var current: std.ArrayList(u8) = .empty;
        defer current.deinit(allocator);
        current.appendSlice(allocator, self.config.rootdir) catch
            return error.OutOfMemory;
        for (segments) |segment| {
            if (current.items.len != 0 and
                current.items[current.items.len - 1] != std.fs.path.sep)
            {
                current.append(allocator, std.fs.path.sep) catch
                    return error.OutOfMemory;
            }
            current.appendSlice(allocator, segment) catch
                return error.OutOfMemory;
            const stat = std.Io.Dir.cwd().statFile(
                io,
                current.items,
                .{ .follow_symlinks = false },
            ) catch |stat_error| switch (stat_error) {
                error.FileNotFound, error.NotDir => break,
                else => return error.AccessDenied,
            };
            if (stat.kind == .sym_link) return error.AccessDenied;
        }
    }
};

const Failure = error{
    OutOfMemory,
    BadPath,
    AccessDenied,
};

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn addressFamily(address: IpAddress) sock.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}

fn unspecified(peer_ip: IpAddress) IpAddress {
    return switch (peer_ip) {
        .v4 => .{ .v4 = .{ .octets = @splat(0) } },
        .v6 => .{ .v6 = .{ .octets = @splat(0) } },
    };
}

fn mapSockError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

fn mapTftpSockError(value: anyerror) tftp.Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

test "tftp_server_allow_get_put_default_on" {
    const config = Config{};
    try std.testing.expect(config.allow_get);
    try std.testing.expect(config.allow_put);
    try std.testing.expectEqual(@as(u32, 10_000), config.timeout_ms);
    try std.testing.expectEqual(@as(u32, 3), config.retry);
    try std.testing.expectEqualStrings(".", config.rootdir);
}

const TestBackend = struct {
    pub const Transfer = sock.FakeUdpServer;

    transfers: []const *sock.FakeUdpServer = &.{},
    index: usize = 0,

    fn openTransfer(
        self: *TestBackend,
        peer_ip: IpAddress,
    ) Error!*sock.FakeUdpServer {
        _ = peer_ip;
        if (self.index >= self.transfers.len) return error.Channel;
        const transfer = self.transfers[self.index];
        self.index += 1;
        return transfer;
    }
};

test "tftp_server_get_and_put_fake" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    defer allocator.free(root);
    try std.Io.Dir.cwd().createDir(std.testing.io, root, .default_dir);
    const hello_path = try std.fs.path.join(
        allocator,
        &.{ root, "hello.txt" },
    );
    defer allocator.free(hello_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = hello_path,
        .data = "hello",
    });

    const client_get = try IpAddress.parse("192.0.2.20");
    const client_put = try IpAddress.parse("192.0.2.21");
    const rrq = try tftp.encodeRequest(
        allocator,
        .rrq,
        "hello.txt",
        tftp.Mode.octet.name,
    );
    defer allocator.free(rrq);
    const wrq = try tftp.encodeRequest(
        allocator,
        .wrq,
        "uploaded.txt",
        tftp.Mode.octet.name,
    );
    defer allocator.free(wrq);
    const main_incoming = [_]sock.FakeIncomingDatagram{
        .{
            .source = client_get,
            .source_port = 50_000,
            .payload = rrq,
        },
        .{
            .source = client_put,
            .source_port = 50_001,
            .payload = wrq,
        },
    };
    var listener = sock.FakeUdpServer.init(allocator, &main_incoming);
    defer listener.deinit();

    const ack1 = tftp.encodeAck(1);
    const get_ack = [_]sock.FakeIncomingDatagram{.{
        .source = client_get,
        .source_port = 50_000,
        .payload = &ack1,
    }};
    const upload = try tftp.encodeData(allocator, 1, "uploaded");
    defer allocator.free(upload);
    const put_data = [_]sock.FakeIncomingDatagram{.{
        .source = client_put,
        .source_port = 50_001,
        .payload = upload,
    }};
    var get_transfer = sock.FakeUdpServer.init(allocator, &get_ack);
    defer get_transfer.deinit();
    var put_transfer = sock.FakeUdpServer.init(allocator, &put_data);
    defer put_transfer.deinit();
    const transfers = [_]*sock.FakeUdpServer{
        &get_transfer,
        &put_transfer,
    };
    var backend = TestBackend{ .transfers = transfers[0..] };
    var server = Server.init(allocator, .{
        .rootdir = root,
        .timeout_ms = 1000,
    });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 0), listener.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), get_transfer.sent.items.len);
    const data_packet = try tftp.decodePacket(get_transfer.sent.items[0].payload);
    try std.testing.expectEqual(@as(u16, 1), data_packet.data.block);
    try std.testing.expectEqualStrings("hello", data_packet.data.data);
    try std.testing.expectEqual(@as(usize, 2), put_transfer.sent.items.len);
    try std.testing.expectEqual(
        @as(u16, 0),
        (try tftp.decodePacket(put_transfer.sent.items[0].payload)).ack,
    );
    try std.testing.expectEqual(
        @as(u16, 1),
        (try tftp.decodePacket(put_transfer.sent.items[1].payload)).ack,
    );

    const uploaded_path = try std.fs.path.join(
        allocator,
        &.{ root, "uploaded.txt" },
    );
    defer allocator.free(uploaded_path);
    const uploaded = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        uploaded_path,
        allocator,
        .limited(32),
    );
    defer allocator.free(uploaded);
    try std.testing.expectEqualStrings("uploaded", uploaded);
}

test "tftp_server_rejects_forbidden_and_disabled" {
    const allocator = std.testing.allocator;
    var allowed = try IpAddressSet.parse(allocator, "192.0.2.11");
    defer allowed.deinit(allocator);
    const denied = try IpAddress.parse("192.0.2.10");
    const accepted = try IpAddress.parse("192.0.2.11");
    const rrq = try tftp.encodeRequest(
        allocator,
        .rrq,
        "file",
        tftp.Mode.octet.name,
    );
    defer allocator.free(rrq);
    const wrq = try tftp.encodeRequest(
        allocator,
        .wrq,
        "file",
        tftp.Mode.octet.name,
    );
    defer allocator.free(wrq);
    const incoming = [_]sock.FakeIncomingDatagram{
        .{
            .source = denied,
            .source_port = 50_000,
            .payload = rrq,
        },
        .{
            .source = accepted,
            .source_port = 50_001,
            .payload = rrq,
        },
        .{
            .source = accepted,
            .source_port = 50_002,
            .payload = wrq,
        },
    };
    var listener = sock.FakeUdpServer.init(allocator, &incoming);
    defer listener.deinit();
    var backend = TestBackend{};
    var server = Server.init(allocator, .{
        .allowed_clients = &allowed,
        .allow_get = false,
        .allow_put = false,
        .timeout_ms = 1000,
    });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 3), listener.sent.items.len);
    const first = try tftp.decodePacket(listener.sent.items[0].payload);
    try std.testing.expectEqual(@as(u16, 2), first.error_packet.code);
    try std.testing.expectEqualStrings(
        "IP not allowed",
        first.error_packet.message,
    );
    const second = try tftp.decodePacket(listener.sent.items[1].payload);
    try std.testing.expectEqual(@as(u16, 4), second.error_packet.code);
    try std.testing.expectEqualStrings(
        "This operation is not supported",
        second.error_packet.message,
    );
    const third = try tftp.decodePacket(listener.sent.items[2].payload);
    try std.testing.expectEqual(@as(u16, 4), third.error_packet.code);
}

test "tftp_server_rejects_path_escape" {
    const allocator = std.testing.allocator;
    const client = try IpAddress.parse("192.0.2.20");
    const rrq = try tftp.encodeRequest(
        allocator,
        .rrq,
        "../secret",
        tftp.Mode.octet.name,
    );
    defer allocator.free(rrq);
    const incoming = [_]sock.FakeIncomingDatagram{.{
        .source = client,
        .source_port = 50_000,
        .payload = rrq,
    }};
    var listener = sock.FakeUdpServer.init(allocator, &incoming);
    defer listener.deinit();
    var backend = TestBackend{};
    var server = Server.init(allocator, .{ .timeout_ms = 1000 });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 1), listener.sent.items.len);
    const error_packet = try tftp.decodePacket(
        listener.sent.items[0].payload,
    );
    try std.testing.expectEqual(@as(u16, 1), error_packet.error_packet.code);
    try std.testing.expectEqualStrings(
        "Cannot open this file",
        error_packet.error_packet.message,
    );
}
