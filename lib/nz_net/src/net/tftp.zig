//! UDP TFTP（RFC 1350 子集）客户端协议与会话。
//!
//! 对照 `spec/netwib/proto-tftp.md`、`modules/tftp/` 与 `tools/000165.c`：
//! 发送 RRQ 后锁定服务器返回的临时端口（TID），按块接收 DATA 并以 ACK
//! 确认。传输通道保持 comptime 接口，测试注入假 UDP 客户端。

const std = @import("std");
const hash = @import("../dat/hash.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;

/// TFTP 缺省服务器端口。
pub const default_port: u16 = 69;
/// TFTP 缺省等待毫秒数。
pub const default_timeout_ms: u32 = 10_000;
/// TFTP 缺省重试次数。
pub const default_retry: u32 = 3;
/// TFTP DATA 块最大载荷。
pub const block_size: usize = 512;

/// TFTP 传输模式。
pub const Mode = struct {
    /// RRQ/WRQ 中发送的模式字符串。
    name: []const u8,

    /// 二进制模式。
    pub const octet: Mode = .{ .name = "octet" };
    /// 文本模式。
    pub const netascii: Mode = .{ .name = "netascii" };
};

/// TFTP 操作码。
pub const Opcode = enum(u16) {
    rrq = 1,
    wrq = 2,
    data = 3,
    ack = 4,
    error_packet = 5,
};

/// TFTP 客户端配置。
pub const Config = struct {
    /// 初始服务器地址。
    destination_ip: IpAddress,
    /// 初始服务器端口，缺省 69。
    destination_port: u16 = default_port,
    /// 每次等待毫秒数。
    timeout_ms: u32 = default_timeout_ms,
    /// 重试次数；0 按 1 处理。
    retry: u32 = default_retry,
};

/// TFTP 协议层错误。
pub const Error = error{
    /// 参数或编码数据非法。
    InvalidParameter,
    /// UDP 通道失败。
    Channel,
    /// 等待数据包超时。
    Timeout,
    /// 收到无法解析或不符合当前状态的应答。
    Protocol,
    /// 服务器返回 ERROR 包。
    RemoteError,
    /// 本地文件读写失败。
    FileIo,
    /// 内存不足。
    OutOfMemory,
};

const FileSink = struct {
    io: std.Io,
    file: std.Io.File,

    fn writeChunk(self: *FileSink, bytes: []const u8) Error!void {
        self.file.writeStreamingAll(self.io, bytes) catch
            return error.FileIo;
    }
};

const Md5Sink = struct {
    hasher: hash.Hasher,

    fn writeChunk(self: *Md5Sink, bytes: []const u8) Error!void {
        self.hasher.update(bytes);
    }
};

/// RRQ/WRQ 载荷。
pub const Request = struct {
    /// 远端文件名。
    filename: []const u8,
    /// 传输模式文本。
    mode: []const u8,
};

/// DATA 载荷。
pub const DataPacket = struct {
    /// 16 位块号。
    block: u16,
    /// 0–512 字节数据。
    data: []const u8,
};

/// ERROR 载荷。
pub const ErrorPacket = struct {
    /// 16 位错误码。
    code: u16,
    /// 以 NUL 结尾的错误文本（解码后不含 NUL）。
    message: []const u8,
};

/// 已解码的 TFTP 数据包；切片借用输入缓冲。
pub const Packet = union(Opcode) {
    rrq: Request,
    wrq: Request,
    data: DataPacket,
    ack: u16,
    error_packet: ErrorPacket,
};

/// 编码 RRQ/WRQ。
pub fn encodeRequest(
    allocator: std.mem.Allocator,
    opcode: Opcode,
    filename: []const u8,
    mode: []const u8,
) Error![]u8 {
    if (opcode != .rrq and opcode != .wrq) return error.InvalidParameter;
    if (std.mem.indexOfScalar(u8, filename, 0) != null or
        std.mem.indexOfScalar(u8, mode, 0) != null)
    {
        return error.InvalidParameter;
    }
    const length = 2 + filename.len + 1 + mode.len + 1;
    const packet = allocator.alloc(u8, length) catch
        return error.OutOfMemory;
    errdefer allocator.free(packet);
    std.mem.writeInt(u16, packet[0..2], @backingInt(opcode), .big);
    var cursor: usize = 2;
    @memcpy(packet[cursor .. cursor + filename.len], filename);
    cursor += filename.len;
    packet[cursor] = 0;
    cursor += 1;
    @memcpy(packet[cursor .. cursor + mode.len], mode);
    cursor += mode.len;
    packet[cursor] = 0;
    return packet;
}

/// 编码四字节 ACK。
pub fn encodeAck(block: u16) [4]u8 {
    var packet: [4]u8 = undefined;
    std.mem.writeInt(u16, packet[0..2], @backingInt(Opcode.ack), .big);
    std.mem.writeInt(u16, packet[2..4], block, .big);
    return packet;
}

/// 编码 DATA；载荷不得超过 512 字节。
pub fn encodeData(
    allocator: std.mem.Allocator,
    block: u16,
    data: []const u8,
) Error![]u8 {
    if (data.len > block_size) return error.InvalidParameter;
    const packet = allocator.alloc(u8, 4 + data.len) catch
        return error.OutOfMemory;
    errdefer allocator.free(packet);
    std.mem.writeInt(u16, packet[0..2], @backingInt(Opcode.data), .big);
    std.mem.writeInt(u16, packet[2..4], block, .big);
    @memcpy(packet[4..], data);
    return packet;
}

/// 编码 ERROR。
pub fn encodeError(
    allocator: std.mem.Allocator,
    code: u16,
    message: []const u8,
) Error![]u8 {
    if (std.mem.indexOfScalar(u8, message, 0) != null) {
        return error.InvalidParameter;
    }
    const packet = allocator.alloc(u8, 4 + message.len + 1) catch
        return error.OutOfMemory;
    errdefer allocator.free(packet);
    std.mem.writeInt(u16, packet[0..2], @backingInt(Opcode.error_packet), .big);
    std.mem.writeInt(u16, packet[2..4], code, .big);
    @memcpy(packet[4 .. 4 + message.len], message);
    packet[4 + message.len] = 0;
    return packet;
}

/// 解码一个 TFTP 数据包；结果切片借用 `packet`。
pub fn decodePacket(packet: []const u8) Error!Packet {
    if (packet.len < 2) return error.Protocol;
    const raw_opcode = std.mem.readInt(u16, packet[0..2], .big);
    const opcode: Opcode = switch (raw_opcode) {
        1 => .rrq,
        2 => .wrq,
        3 => .data,
        4 => .ack,
        5 => .error_packet,
        else => return error.Protocol,
    };
    const payload = packet[2..];
    switch (opcode) {
        .rrq, .wrq => {
            const filename_end = std.mem.indexOfScalar(
                u8,
                payload,
                0,
            ) orelse return error.Protocol;
            const mode_start = filename_end + 1;
            const mode_end_rel = std.mem.indexOfScalar(
                u8,
                payload[mode_start..],
                0,
            ) orelse return error.Protocol;
            const mode_end = mode_start + mode_end_rel;
            const request = Request{
                .filename = payload[0..filename_end],
                .mode = payload[mode_start..mode_end],
            };
            return if (opcode == .rrq)
                .{ .rrq = request }
            else
                .{ .wrq = request };
        },
        .data => {
            if (payload.len < 2) return error.Protocol;
            const block = std.mem.readInt(u16, payload[0..2], .big);
            const data = payload[2..];
            if (data.len > block_size) return error.Protocol;
            return .{ .data = .{ .block = block, .data = data } };
        },
        .ack => {
            if (payload.len < 2) return error.Protocol;
            return .{ .ack = std.mem.readInt(u16, payload[0..2], .big) };
        },
        .error_packet => {
            if (payload.len < 3) return error.Protocol;
            const code = std.mem.readInt(u16, payload[0..2], .big);
            const message_end = std.mem.indexOfScalar(
                u8,
                payload[2..],
                0,
            ) orelse return error.Protocol;
            return .{ .error_packet = .{
                .code = code,
                .message = payload[2 .. 2 + message_end],
            } };
        },
    }
}

/// TFTP 客户端会话。
pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    trace: ?*std.Io.Writer,

    /// 构造客户端会话；不发起网络 I/O。
    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        trace: ?*std.Io.Writer,
    ) Client {
        return .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .trace = trace,
        };
    }

    /// 通过 RRQ 下载文件到本地路径。
    pub fn getFile(
        self: *Client,
        transport: anytype,
        local_file: []const u8,
        remote_file: []const u8,
        mode: Mode,
    ) Error!void {
        const request = try encodeRequest(
            self.allocator,
            .rrq,
            remote_file,
            mode.name,
        );
        defer self.allocator.free(request);
        transport.send(request) catch |send_error|
            return mapTransportError(send_error);

        var file = std.Io.Dir.cwd().createFile(
            self.io,
            local_file,
            .{ .truncate = true },
        ) catch return error.FileIo;
        defer file.close(self.io);

        var sink = FileSink{
            .io = self.io,
            .file = file,
        };
        try self.downloadToSink(transport, request, &sink);
    }

    /// 通过 RRQ 下载远端文件并流式计算 MD5。
    pub fn getFileMd5(
        self: *Client,
        transport: anytype,
        remote_file: []const u8,
        mode: Mode,
    ) Error!hash.Digest {
        const request = try encodeRequest(
            self.allocator,
            .rrq,
            remote_file,
            mode.name,
        );
        defer self.allocator.free(request);
        transport.send(request) catch |send_error|
            return mapTransportError(send_error);

        var sink = Md5Sink{
            .hasher = hash.Hasher.init(.md5),
        };
        try self.downloadToSink(transport, request, &sink);
        return sink.hasher.final();
    }

    fn downloadToSink(
        self: *Client,
        transport: anytype,
        request: []const u8,
        sink: anytype,
    ) Error!void {
        const retry_limit = if (self.config.retry == 0)
            @as(u32, 1)
        else
            self.config.retry;
        var retries: u32 = 0;
        var peer: ?Endpoint = null;
        var expected_block: u16 = 1;
        var have_ack = false;
        var last_ack: [4]u8 = undefined;
        var packet_buffer: [2048]u8 = undefined;

        while (true) {
            const maybe_datagram = transport.receive(
                &packet_buffer,
                self.config.timeout_ms,
            ) catch |receive_error|
                return mapTransportError(receive_error);
            const datagram = maybe_datagram orelse {
                if (retries >= retry_limit) return error.Timeout;
                retries += 1;
                if (have_ack) {
                    const known_peer = peer orelse return error.Protocol;
                    transport.sendTo(
                        known_peer.ip,
                        known_peer.port,
                        &last_ack,
                    ) catch |send_error|
                        return mapTransportError(send_error);
                } else {
                    transport.send(request) catch |send_error|
                        return mapTransportError(send_error);
                }
                continue;
            };
            if (datagram.truncated) continue;

            const packet = decodePacket(datagram.data) catch continue;
            switch (packet) {
                .error_packet => |remote_error| {
                    try self.printRemoteError(remote_error);
                    return error.RemoteError;
                },
                .data => |data_packet| {
                    const endpoint = Endpoint{
                        .ip = datagram.source,
                        .port = datagram.source_port,
                    };
                    if (peer) |known_peer| {
                        if (!known_peer.eql(endpoint)) continue;
                    } else {
                        peer = endpoint;
                    }
                    if (data_packet.block != expected_block) continue;

                    try sink.writeChunk(data_packet.data);
                    last_ack = encodeAck(expected_block);
                    transport.sendTo(
                        datagram.source,
                        datagram.source_port,
                        &last_ack,
                    ) catch |send_error|
                        return mapTransportError(send_error);
                    have_ack = true;
                    retries = 0;
                    if (data_packet.data.len < block_size) return;
                    expected_block +%= 1;
                },
                else => return error.Protocol,
            }
        }
    }

    /// 通过 WRQ 上传本地文件到远端路径。
    pub fn putFile(
        self: *Client,
        transport: anytype,
        local_file: []const u8,
        remote_file: []const u8,
        mode: Mode,
    ) Error!void {
        const request = try encodeRequest(
            self.allocator,
            .wrq,
            remote_file,
            mode.name,
        );
        defer self.allocator.free(request);
        transport.send(request) catch |send_error|
            return mapTransportError(send_error);

        var file = std.Io.Dir.cwd().openFile(
            self.io,
            local_file,
            .{},
        ) catch return error.FileIo;
        defer file.close(self.io);

        const retry_limit = if (self.config.retry == 0)
            @as(u32, 1)
        else
            self.config.retry;
        var retries: u32 = 0;
        var peer: ?Endpoint = null;
        var expected_ack: u16 = 0;
        var have_pending = false;
        var pending_len: usize = 0;
        var pending: ?[]u8 = null;
        defer if (pending) |packet| self.allocator.free(packet);
        var payload: [block_size]u8 = undefined;
        var offset: u64 = 0;
        var packet_buffer: [2048]u8 = undefined;

        while (true) {
            const maybe_datagram = transport.receive(
                &packet_buffer,
                self.config.timeout_ms,
            ) catch |receive_error|
                return mapTransportError(receive_error);
            const datagram = maybe_datagram orelse {
                if (retries >= retry_limit) return error.Timeout;
                retries += 1;
                if (have_pending) {
                    const known_peer = peer orelse return error.Protocol;
                    transport.sendTo(
                        known_peer.ip,
                        known_peer.port,
                        pending.?,
                    ) catch |send_error|
                        return mapTransportError(send_error);
                } else {
                    transport.send(request) catch |send_error|
                        return mapTransportError(send_error);
                }
                continue;
            };
            if (datagram.truncated) continue;

            const packet = decodePacket(datagram.data) catch continue;
            switch (packet) {
                .error_packet => |remote_error| {
                    try self.printRemoteError(remote_error);
                    return error.RemoteError;
                },
                .ack => |ack_block| {
                    const endpoint = Endpoint{
                        .ip = datagram.source,
                        .port = datagram.source_port,
                    };
                    if (peer) |known_peer| {
                        if (!known_peer.eql(endpoint)) continue;
                    } else {
                        peer = endpoint;
                    }
                    if (ack_block != expected_ack) continue;
                    if (have_pending and pending_len < block_size) return;

                    const count = file.readPositionalAll(
                        self.io,
                        &payload,
                        offset,
                    ) catch return error.FileIo;
                    offset += count;
                    if (pending) |previous| {
                        self.allocator.free(previous);
                        pending = null;
                    }
                    const next_block = expected_ack +% 1;
                    pending = try encodeData(
                        self.allocator,
                        next_block,
                        payload[0..count],
                    );
                    pending_len = count;
                    expected_ack = next_block;
                    have_pending = true;
                    retries = 0;
                    transport.sendTo(
                        endpoint.ip,
                        endpoint.port,
                        pending.?,
                    ) catch |send_error|
                        return mapTransportError(send_error);
                },
                else => return error.Protocol,
            }
        }
    }

    fn printRemoteError(
        self: *Client,
        remote_error: ErrorPacket,
    ) Error!void {
        const writer = self.trace orelse return;
        writer.print(
            "Received error {d}: {s}\n",
            .{ remote_error.code, remote_error.message },
        ) catch return error.Channel;
    }
};

const Endpoint = struct {
    ip: IpAddress,
    port: u16,

    fn eql(self: Endpoint, other: Endpoint) bool {
        return self.port == other.port and self.ip.eql(other.ip);
    }
};

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.InvalidParameter) return error.InvalidParameter;
    return error.Channel;
}

test "tftp_packet_encoding_and_decoding" {
    const allocator = std.testing.allocator;
    const request = try encodeRequest(
        allocator,
        .rrq,
        "/boot/image.bin",
        Mode.octet.name,
    );
    defer allocator.free(request);
    const decoded_request = try decodePacket(request);
    try std.testing.expectEqual(Opcode.rrq, std.meta.activeTag(decoded_request));
    try std.testing.expectEqualStrings(
        "/boot/image.bin",
        decoded_request.rrq.filename,
    );
    try std.testing.expectEqualStrings(
        "octet",
        decoded_request.rrq.mode,
    );

    const data = try encodeData(allocator, 7, "payload");
    defer allocator.free(data);
    const decoded_data = try decodePacket(data);
    try std.testing.expectEqual(@as(u16, 7), decoded_data.data.block);
    try std.testing.expectEqualStrings(
        "payload",
        decoded_data.data.data,
    );

    const ack = encodeAck(7);
    const decoded_ack = try decodePacket(&ack);
    try std.testing.expectEqual(@as(u16, 7), decoded_ack.ack);

    const error_packet = try encodeError(allocator, 1, "File not found");
    defer allocator.free(error_packet);
    const decoded_error = try decodePacket(error_packet);
    try std.testing.expectEqual(@as(u16, 1), decoded_error.error_packet.code);
    try std.testing.expectEqualStrings(
        "File not found",
        decoded_error.error_packet.message,
    );

    try std.testing.expectError(
        error.Protocol,
        decodePacket(&.{ 0, 99 }),
    );
}

test "tftp_get_roundtrip_fake" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    const first_payload: [block_size]u8 = @splat('A');
    const first = try encodeData(allocator, 1, &first_payload);
    defer allocator.free(first);
    const second = try encodeData(allocator, 2, "xyz");
    defer allocator.free(second);
    const responses = [_]sock.FakeResponse{
        .{
            .source = server_ip,
            .source_port = 50_796,
            .payload = first,
        },
        .{
            .source = server_ip,
            .source_port = 50_796,
            .payload = second,
        },
    };
    var fake = sock.FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "download.bin" },
    );
    defer allocator.free(local_path);

    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip },
        null,
    );
    try client.getFile(
        &fake,
        local_path,
        "/boot/image.bin",
        Mode.octet,
    );

    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    const request = try decodePacket(fake.sent.items[0]);
    try std.testing.expectEqualStrings(
        "/boot/image.bin",
        request.rrq.filename,
    );
    try std.testing.expectEqualStrings("octet", request.rrq.mode);
    try std.testing.expectEqual(
        @as(u16, 1),
        (try decodePacket(fake.sent.items[1])).ack,
    );
    try std.testing.expectEqual(
        @as(u16, 2),
        (try decodePacket(fake.sent.items[2])).ack,
    );
    try std.testing.expect(fake.last_send_ip.?.eql(server_ip));
    try std.testing.expectEqual(@as(u16, 50_796), fake.last_send_port);

    const downloaded = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        local_path,
        allocator,
        .limited(1024),
    );
    defer allocator.free(downloaded);
    try std.testing.expectEqual(@as(usize, block_size + 3), downloaded.len);
    try std.testing.expectEqualSlices(u8, &first_payload, downloaded[0..block_size]);
    try std.testing.expectEqualStrings("xyz", downloaded[block_size..]);
}

test "tftp_get_md5_fake" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    const packet = try encodeData(allocator, 1, "hello");
    defer allocator.free(packet);
    const responses = [_]sock.FakeResponse{.{
        .source = server_ip,
        .source_port = 50_799,
        .payload = packet,
    }};
    var fake = sock.FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();
    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip, .timeout_ms = 60_000 },
        null,
    );

    const digest = try client.getFileMd5(
        &fake,
        "/hello.txt",
        Mode.octet,
    );
    const expected = [_]u8{
        0x5d, 0x41, 0x40, 0x2a, 0xbc, 0x4b, 0x2a, 0x76,
        0xb9, 0x71, 0x9d, 0x91, 0x10, 0x17, 0xc5, 0x92,
    };
    try std.testing.expectEqualSlices(u8, &expected, digest.slice());
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqual(
        @as(u16, 1),
        (try decodePacket(fake.sent.items[1])).ack,
    );
    try std.testing.expectEqual(@as(u16, 50_799), fake.last_send_port);
    try std.testing.expectEqual(
        @as(u32, 60_000),
        fake.timeout_requests.items[0],
    );
}

test "tftp_octet_mode_default" {
    try std.testing.expectEqualStrings("octet", Mode.octet.name);
    try std.testing.expectEqual(@as(u16, 69), default_port);
    try std.testing.expectEqual(@as(u32, 10_000), default_timeout_ms);
}

test "tftp_retry_default_3" {
    const server_ip = try IpAddress.parse("192.0.2.10");
    const config = Config{ .destination_ip = server_ip };
    try std.testing.expectEqual(@as(u16, 69), config.destination_port);
    try std.testing.expectEqual(@as(u32, 10_000), config.timeout_ms);
    try std.testing.expectEqual(@as(u32, 3), config.retry);
}

test "tftp_put_roundtrip_fake" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "upload.bin" },
    );
    defer allocator.free(local_path);
    const payload: [block_size + 3]u8 = blk: {
        var value: [block_size + 3]u8 = @splat('B');
        value[block_size] = 'x';
        value[block_size + 1] = 'y';
        value[block_size + 2] = 'z';
        break :blk value;
    };
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = local_path,
        .data = &payload,
    });

    const ack0 = encodeAck(0);
    const ack1 = encodeAck(1);
    const ack2 = encodeAck(2);
    const responses = [_]sock.FakeResponse{
        .{
            .source = server_ip,
            .source_port = 50_797,
            .payload = &ack0,
        },
        .{
            .source = server_ip,
            .source_port = 50_797,
            .payload = &ack1,
        },
        .{
            .source = server_ip,
            .source_port = 50_797,
            .payload = &ack2,
        },
    };
    var fake = sock.FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();
    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip },
        null,
    );

    try client.putFile(
        &fake,
        local_path,
        "/upload/image.bin",
        Mode.octet,
    );

    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    const request = try decodePacket(fake.sent.items[0]);
    try std.testing.expectEqual(Opcode.wrq, std.meta.activeTag(request));
    try std.testing.expectEqualStrings(
        "/upload/image.bin",
        request.wrq.filename,
    );
    try std.testing.expectEqualStrings("octet", request.wrq.mode);

    const first = try decodePacket(fake.sent.items[1]);
    try std.testing.expectEqual(@as(u16, 1), first.data.block);
    try std.testing.expectEqual(@as(usize, block_size), first.data.data.len);
    try std.testing.expectEqualSlices(
        u8,
        payload[0..block_size],
        first.data.data,
    );
    const second = try decodePacket(fake.sent.items[2]);
    try std.testing.expectEqual(@as(u16, 2), second.data.block);
    try std.testing.expectEqualStrings("xyz", second.data.data);
    try std.testing.expect(fake.last_send_ip.?.eql(server_ip));
    try std.testing.expectEqual(@as(u16, 50_797), fake.last_send_port);
}

test "tftp_put_exact_block_sends_empty_final" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "exact.bin" },
    );
    defer allocator.free(local_path);
    const payload: [block_size]u8 = @splat('Z');
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = local_path,
        .data = &payload,
    });
    const ack0 = encodeAck(0);
    const ack1 = encodeAck(1);
    const ack2 = encodeAck(2);
    const responses = [_]sock.FakeResponse{
        .{ .source = server_ip, .source_port = 50_798, .payload = &ack0 },
        .{ .source = server_ip, .source_port = 50_798, .payload = &ack1 },
        .{ .source = server_ip, .source_port = 50_798, .payload = &ack2 },
    };
    var fake = sock.FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();
    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip },
        null,
    );

    try client.putFile(&fake, local_path, "/exact.bin", Mode.octet);

    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, block_size),
        (try decodePacket(fake.sent.items[1])).data.data.len,
    );
    const final = try decodePacket(fake.sent.items[2]);
    try std.testing.expectEqual(@as(u16, 2), final.data.block);
    try std.testing.expectEqual(@as(usize, 0), final.data.data.len);
}

test "tftp_retry_timeout_fake" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    var fake = sock.FakeUdpClient.init(allocator, &.{});
    defer fake.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "timeout.bin" },
    );
    defer allocator.free(local_path);

    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip, .retry = 2 },
        null,
    );
    try std.testing.expectError(
        error.Timeout,
        client.getFile(
            &fake,
            local_path,
            "/missing",
            Mode.octet,
        ),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqual(@as(usize, 3), fake.timeout_requests.items.len);
}

test "tftp_put_retry_timeout_fake" {
    const allocator = std.testing.allocator;
    const server_ip = try IpAddress.parse("192.0.2.10");
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "upload.bin" },
    );
    defer allocator.free(local_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = local_path,
        .data = "abc",
    });
    var fake = sock.FakeUdpClient.init(allocator, &.{});
    defer fake.deinit();
    var client = Client.init(
        allocator,
        std.testing.io,
        .{ .destination_ip = server_ip, .retry = 2 },
        null,
    );
    try std.testing.expectError(
        error.Timeout,
        client.putFile(
            &fake,
            local_path,
            "/upload",
            Mode.octet,
        ),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqual(@as(usize, 3), fake.timeout_requests.items.len);
}
