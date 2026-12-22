//! DHCPv4 客户端 DISCOVER/REQUEST/续租/RELEASE 会话。
//!
//! 对照 `spec/netwib/pkt-dhcp.md`、`tools/000171.c` 与
//! `modules/dhcp4/`：在 Ethernet/UDP 上发送 DHCP 广播，接受首个匹配 OFFER，
//! 完成 REQUEST/ACK 租约获取、周期续租和按 `q` 发送 RELEASE。

const std = @import("std");
const err = @import("../err.zig");
const pkt = @import("../pkt.zig");
const dhcp = @import("../pkt/dhcp.zig");
const ethernet = @import("ethernet.zig");
const ip = @import("ip.zig");
const sniff = @import("sniff.zig");
const spoof = @import("spoof.zig");

const EthernetAddress = ethernet.EthernetAddress;
const Ipv4Address = ip.Ipv4Address;

/// 工具 171 缺省等待 OFFER/ACK 的毫秒数。
pub const default_timeout_ms: u32 = 30_000;

/// DHCP 客户端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 参数或组包非法。
    InvalidParameter,
    /// 嗅探/发送通道失败。
    Channel,
    /// 在期限内未收到匹配 OFFER/ACK。
    Timeout,
    /// 输出失败。
    Output,
    /// 键盘/按键源失败。
    KeyInput,
};

/// 按键源返回值。
pub const KeyResult = enum {
    /// 等待期间无按键，应执行租约续期。
    timeout,
    /// 用户按下 q/Q，应释放租约。
    quit,
    /// 用户按下其他键，继续等待。
    other_key,
};

/// 客户端会话配置。
pub const Config = struct {
    /// 客户端 Ethernet 地址。
    client_ethernet: EthernetAddress,
    /// OFFER/ACK 总等待时间（毫秒）。
    timeout_ms: u32 = default_timeout_ms,
    /// 可选输出 writer。
    trace: ?*std.Io.Writer = null,
    /// 可选固定事务 ID 种子；null 时随机生成，非 null 时每次递增。
    xid_seed: ?u32 = null,
};

/// 已获取的 DHCP 租约。
pub const Lease = struct {
    /// 客户端 Ethernet 地址。
    client_ethernet: EthernetAddress,
    /// 服务端 Ethernet 地址。
    server_ethernet: EthernetAddress,
    /// 分配到的客户端 IPv4 地址。
    client_ip: Ipv4Address,
    /// DHCP 服务端 IPv4 地址（siaddr）。
    server_ip: Ipv4Address,
    /// ACK 中 option 51 的原始租约时间。
    lease_time_seconds: ?u32,
    /// 续租间隔（秒）：租约/3，无 option 51 时缺省 30。
    extend_interval_seconds: u32,

    /// 续租间隔换算为毫秒，溢出时饱和到 u32 最大值。
    pub fn extensionIntervalMs(self: Lease) u32 {
        return std.math.mul(
            u32,
            self.extend_interval_seconds,
            1000,
        ) catch std.math.maxInt(u32);
    }
};

/// 真实嗅探+链路发送通道。
pub const RealTransport = struct {
    sniff_channel: sniff.Sniff,
    spoof_channel: spoof.LinkSpoof,

    /// 打开设备嗅探与链路发送通道。
    pub fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        device: []const u8,
        filter: ?[]const u8,
    ) err.Error!RealTransport {
        var sniff_channel = try sniff.Sniff.open(
            io,
            allocator,
            device,
            filter,
        );
        errdefer sniff_channel.close();
        const spoof_channel = try spoof.LinkSpoof.open(io, device);
        return .{
            .sniff_channel = sniff_channel,
            .spoof_channel = spoof_channel,
        };
    }

    /// 发出一条完整以太网帧。
    pub fn send(self: *RealTransport, frame: []const u8) err.Error!void {
        return self.spoof_channel.send(frame);
    }

    /// 读取下一帧；超时返回 null。
    pub fn receive(
        self: *RealTransport,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?[]u8 {
        return self.sniff_channel.read(buffer, timeout_ms);
    }

    /// 关闭嗅探和发送通道。
    pub fn close(self: *RealTransport) void {
        self.spoof_channel.close();
        self.sniff_channel.close();
    }
};

/// 测试/回放用假通道。
pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    incoming: []const []const u8,
    sent: std.ArrayList([]u8) = .empty,
    next_index: usize = 0,

    /// 由预置接收帧构造。
    pub fn init(
        allocator: std.mem.Allocator,
        incoming: []const []const u8,
    ) FakeTransport {
        return .{
            .allocator = allocator,
            .incoming = incoming,
        };
    }

    /// 释放发送记录。
    pub fn deinit(self: *FakeTransport) void {
        for (self.sent.items) |frame| self.allocator.free(frame);
        self.sent.deinit(self.allocator);
    }

    /// 记录发出的帧。
    pub fn send(self: *FakeTransport, frame: []const u8) err.Error!void {
        const copy = self.allocator.dupe(u8, frame) catch
            return err.Error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
    }

    /// 按序交出一帧；耗尽后返回 null（模拟等待超时）。
    pub fn receive(
        self: *FakeTransport,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?[]u8 {
        _ = timeout_ms;
        if (self.next_index >= self.incoming.len) return null;
        const frame = self.incoming[self.next_index];
        self.next_index += 1;
        if (frame.len > buffer.len) return err.Error.InvalidParameter;
        @memcpy(buffer[0..frame.len], frame);
        return buffer[0..frame.len];
    }
};

/// 基于注入传输通道的 DHCP 客户端会话。
pub fn Session(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        config: Config,
        xid_sequence: u32 = 0,

        /// 构造会话。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
            config: Config,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
                .config = config,
            };
        }

        /// DISCOVER → 首个 OFFER → REQUEST → ACK，返回租约。
        pub fn discover(self: *@This()) Error!Lease {
            const xid = self.nextXid();
            const discover_frame = try encodeDiscover(
                self.allocator,
                self.config.client_ethernet,
                xid,
            );
            defer self.allocator.free(discover_frame);
            try self.sendFrame("I send a DISCOVER:\n", discover_frame);

            const deadline = makeDeadline(self.io, self.config.timeout_ms);
            var buffer: [65536]u8 = undefined;
            var lease: ?Lease = null;
            while (true) {
                var decoded = try self.readDecodedFrame(
                    &buffer,
                    deadline,
                );
                defer decoded.deinit();
                if (decoded.packet.header.xid != xid) continue;
                const message_type = decoded.packet.messageType() orelse
                    continue;
                if (!message_type.eql(.offer)) continue;

                try self.traceDecoded(
                    "\nServer sent us this OFFER:\n",
                    &decoded,
                );
                try self.traceServerLine(
                    "proposes address",
                    decoded.packet.header.server_ip,
                    decoded.ethernet_source,
                    decoded.packet.header.your_ip,
                );
                lease = .{
                    .client_ethernet = self.config.client_ethernet,
                    .server_ethernet = decoded.ethernet_source,
                    .client_ip = decoded.packet.header.your_ip,
                    .server_ip = decoded.packet.header.server_ip,
                    .lease_time_seconds = null,
                    .extend_interval_seconds = dhcp.default_extend_seconds,
                };
                break;
            }

            const accepted = lease.?;
            const request = try encodeRequestAccept(
                self.allocator,
                accepted.client_ethernet,
                xid,
                accepted.client_ip,
                accepted.server_ip,
            );
            defer self.allocator.free(request);
            try self.sendFrame("\nI accept previous OFFER:\n", request);

            return self.waitAck(
                &buffer,
                deadline,
                accepted,
                xid,
            );
        }

        /// 发送续租 REQUEST 并等待匹配 ACK。
        pub fn extendLease(self: *@This(), lease: Lease) Error!Lease {
            const xid = self.nextXid();
            const request = try encodeRequestExtend(
                self.allocator,
                lease.client_ethernet,
                lease.server_ethernet,
                xid,
                lease.client_ip,
                lease.server_ip,
            );
            defer self.allocator.free(request);
            try self.sendFrame("\nI REQUEST a lease extension:\n", request);

            const deadline = makeDeadline(self.io, self.config.timeout_ms);
            var buffer: [65536]u8 = undefined;
            return self.waitAck(&buffer, deadline, lease, xid);
        }

        /// 发送一次 INFORM，等待匹配 ACK；不重发、不进入续租循环。
        pub fn inform(
            self: *@This(),
            client_ip: Ipv4Address,
        ) Error!void {
            if (client_ip.toU32() == 0) return error.InvalidParameter;
            const xid = self.nextXid();
            const frame = try encodeInform(
                self.allocator,
                self.config.client_ethernet,
                client_ip,
                xid,
            );
            defer self.allocator.free(frame);
            try self.sendFrame("I send a INFORM:\n", frame);

            const deadline = makeDeadline(self.io, self.config.timeout_ms);
            var buffer: [65536]u8 = undefined;
            while (true) {
                var decoded = try self.readDecodedFrame(
                    &buffer,
                    deadline,
                );
                defer decoded.deinit();
                if (decoded.packet.header.xid != xid) continue;
                const message_type = decoded.packet.messageType() orelse
                    continue;
                if (!message_type.eql(.ack)) continue;
                try self.traceDecoded(
                    "\nServer sent us this ACK:\n",
                    &decoded,
                );
                return;
            }
        }

        /// 发送 RELEASE；不等待应答。
        pub fn release(self: *@This(), lease: Lease) Error!void {
            const xid = self.nextXid();
            const frame = try encodeRelease(
                self.allocator,
                lease.client_ethernet,
                lease.server_ethernet,
                xid,
                lease.client_ip,
                lease.server_ip,
            );
            defer self.allocator.free(frame);
            try self.sendFrame("\nI RELEASE the address:\n", frame);
        }

        fn waitAck(
            self: *@This(),
            buffer: *[65536]u8,
            deadline: Deadline,
            lease: Lease,
            xid: u32,
        ) Error!Lease {
            while (true) {
                var decoded = try self.readDecodedFrame(buffer, deadline);
                defer decoded.deinit();
                if (!decoded.ethernet_source.eql(lease.server_ethernet)) {
                    continue;
                }
                if (!decoded.ip_source.eql(lease.server_ip)) continue;
                if (decoded.packet.header.xid != xid) continue;
                const message_type = decoded.packet.messageType() orelse
                    continue;
                if (!message_type.eql(.ack)) continue;

                try self.traceDecoded(
                    "\nServer sent us this ACK:\n",
                    &decoded,
                );
                try self.traceServerLine(
                    "gave address",
                    lease.server_ip,
                    lease.server_ethernet,
                    lease.client_ip,
                );
                const lease_time = decoded.packet.leaseTimeSeconds();
                var updated = lease;
                updated.lease_time_seconds = lease_time;
                updated.extend_interval_seconds =
                    if (lease_time) |seconds|
                        seconds / 3
                    else
                        dhcp.default_extend_seconds;
                return updated;
            }
        }

        fn readDecodedFrame(
            self: *@This(),
            buffer: *[65536]u8,
            deadline: Deadline,
        ) Error!DecodedFrame {
            while (true) {
                const remaining = remainingTimeout(
                    self.io,
                    deadline,
                ) orelse return error.Timeout;
                const maybe_frame = self.transport.receive(
                    buffer,
                    remaining,
                ) catch |receive_error| return mapTransportError(
                    receive_error,
                );
                const frame = maybe_frame orelse return error.Timeout;
                const decoded = (try decodeReplyFrame(
                    self.allocator,
                    frame,
                )) orelse continue;
                return decoded;
            }
        }

        fn sendFrame(
            self: *@This(),
            label: []const u8,
            frame: []const u8,
        ) Error!void {
            if (self.config.trace) |writer| {
                writer.writeAll(label) catch return error.Output;
                const dhcp_offset =
                    pkt_header_len_without_options;
                if (frame.len >= dhcp_offset) {
                    const text = dhcp.formatPacket(
                        self.allocator,
                        frame[dhcp_offset..],
                    ) catch |format_error| switch (format_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.InvalidParameter,
                    };
                    defer self.allocator.free(text);
                    writer.writeAll(text) catch return error.Output;
                }
                writer.flush() catch return error.Output;
            }
            self.transport.send(frame) catch |send_error|
                return mapTransportError(send_error);
        }

        fn traceDecoded(
            self: *@This(),
            label: []const u8,
            decoded: *const DecodedFrame,
        ) Error!void {
            const writer = self.config.trace orelse return;
            writer.writeAll(label) catch return error.Output;
            const text = dhcp.formatPacket(
                self.allocator,
                decoded.payload,
            ) catch |format_error| switch (format_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidParameter,
            };
            defer self.allocator.free(text);
            writer.writeAll(text) catch return error.Output;
            writer.flush() catch return error.Output;
        }

        fn traceServerLine(
            self: *@This(),
            action: []const u8,
            server_ip: Ipv4Address,
            server_ethernet: EthernetAddress,
            client_ip: Ipv4Address,
        ) Error!void {
            const writer = self.config.trace orelse return;
            const server_ip_text = server_ip.textAlloc(
                self.allocator,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(server_ip_text);
            const mac_text = server_ethernet.textAlloc(
                self.allocator,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(mac_text);
            const client_ip_text = client_ip.textAlloc(
                self.allocator,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(client_ip_text);
            writer.print(
                "Server {s}({s}) {s} {s}\n",
                .{ server_ip_text, mac_text, action, client_ip_text },
            ) catch return error.Output;
            writer.flush() catch return error.Output;
        }

        fn nextXid(self: *@This()) u32 {
            if (self.config.xid_seed) |seed| {
                const value = seed +% self.xid_sequence;
                self.xid_sequence +%= 1;
                return value;
            }
            var bytes: [4]u8 = undefined;
            self.io.random(&bytes);
            return std.mem.readInt(u32, &bytes, .big);
        }
    };
}

const Deadline = std.Io.Clock.Timestamp;
const pkt_header_len_without_options: usize = 14 + 20 + 8;

const DecodedFrame = struct {
    allocator: std.mem.Allocator,
    payload: []u8,
    packet: dhcp.DecodedPacket,
    ethernet_source: EthernetAddress,
    ip_source: Ipv4Address,

    fn deinit(self: *DecodedFrame) void {
        self.packet.deinit();
        self.allocator.free(self.payload);
        self.payload = &.{};
    }
};

/// 运行工具 171 的客户端主循环：获取租约，等待 q/续租，最后 RELEASE。
pub fn runDiscoverClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    config: Config,
    keys: anytype,
) Error!Lease {
    var session = Session(@TypeOf(transport)).init(
        allocator,
        io,
        transport,
        config,
    );
    var lease = try session.discover();
    try tracePrompt(config, "Press q to quit.\n");
    while (true) {
        const key_result = keys.wait(
            lease.extensionIntervalMs(),
        ) catch |key_error| switch (key_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.KeyInput,
        };
        switch (key_result) {
            .quit => break,
            .other_key => try tracePrompt(config, "Press q to quit.\n"),
            .timeout => lease = try session.extendLease(lease),
        }
    }
    try session.release(lease);
    return lease;
}

/// 运行工具 179：发送一次 INFORM 并等待 ACK。
pub fn runInformClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    config: Config,
    client_ip: Ipv4Address,
) Error!void {
    var session = Session(@TypeOf(transport)).init(
        allocator,
        io,
        transport,
        config,
    );
    return session.inform(client_ip);
}

fn tracePrompt(config: Config, text: []const u8) Error!void {
    const writer = config.trace orelse return;
    writer.writeAll(text) catch return error.Output;
    writer.flush() catch return error.Output;
}

/// 构造广播 DISCOVER 完整 Ethernet 帧。
pub fn encodeDiscover(
    allocator: std.mem.Allocator,
    client_ethernet: EthernetAddress,
    xid: u32,
) Error![]u8 {
    const discover_type: dhcp.MessageType = .discover;
    const message_type = [_]u8{discover_type.asU8()};
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_ethernet.octets);
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 61, .data = &client_id },
        .{ .code = 55, .data = &dhcp.parameter_request_list },
    };
    const dhcp_bytes = dhcp.encode(allocator, .{
        .xid = xid,
        .client_ethernet = client_ethernet,
    }, &options) catch |encode_error| return mapEncodeError(
        encode_error,
    );
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        broadcastEthernet(),
        client_ethernet,
        Ipv4Address.unspecified(),
        broadcastIpv4(),
        dhcp.client_port,
        dhcp.server_port,
        dhcp_bytes,
    );
}

/// 构造接受 OFFER 的 REQUEST 完整 Ethernet 帧。
pub fn encodeRequestAccept(
    allocator: std.mem.Allocator,
    client_ethernet: EthernetAddress,
    xid: u32,
    client_ip: Ipv4Address,
    server_ip: Ipv4Address,
) Error![]u8 {
    const request_type: dhcp.MessageType = .request;
    const message_type = [_]u8{request_type.asU8()};
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_ethernet.octets);
    const requested_ip = client_ip.octets;
    const server_id = server_ip.octets;
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 61, .data = &client_id },
        .{ .code = 50, .data = &requested_ip },
        .{ .code = 54, .data = &server_id },
        .{ .code = 55, .data = &dhcp.parameter_request_list },
    };
    const dhcp_bytes = dhcp.encode(allocator, .{
        .xid = xid,
        .client_ethernet = client_ethernet,
    }, &options) catch |encode_error| return mapEncodeError(
        encode_error,
    );
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        broadcastEthernet(),
        client_ethernet,
        Ipv4Address.unspecified(),
        broadcastIpv4(),
        dhcp.client_port,
        dhcp.server_port,
        dhcp_bytes,
    );
}

/// 构造带已有客户端 IP 的 INFORM 广播帧。
pub fn encodeInform(
    allocator: std.mem.Allocator,
    client_ethernet: EthernetAddress,
    client_ip: Ipv4Address,
    xid: u32,
) Error![]u8 {
    if (client_ip.toU32() == 0) return error.InvalidParameter;
    const inform_type: dhcp.MessageType = .inform;
    const message_type = [_]u8{inform_type.asU8()};
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_ethernet.octets);
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 61, .data = &client_id },
        .{ .code = 55, .data = &dhcp.parameter_request_list },
    };
    const dhcp_bytes = dhcp.encode(allocator, .{
        .xid = xid,
        .client_ip = client_ip,
        .client_ethernet = client_ethernet,
    }, &options) catch |encode_error| return mapEncodeError(
        encode_error,
    );
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        broadcastEthernet(),
        client_ethernet,
        client_ip,
        broadcastIpv4(),
        dhcp.client_port,
        dhcp.server_port,
        dhcp_bytes,
    );
}

/// 构造续租 REQUEST 完整 Ethernet 帧。
pub fn encodeRequestExtend(
    allocator: std.mem.Allocator,
    client_ethernet: EthernetAddress,
    server_ethernet: EthernetAddress,
    xid: u32,
    client_ip: Ipv4Address,
    server_ip: Ipv4Address,
) Error![]u8 {
    const request_type: dhcp.MessageType = .request;
    const message_type = [_]u8{request_type.asU8()};
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_ethernet.octets);
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 61, .data = &client_id },
        .{ .code = 55, .data = &dhcp.parameter_request_list },
    };
    const dhcp_bytes = dhcp.encode(allocator, .{
        .xid = xid,
        .client_ip = client_ip,
        .client_ethernet = client_ethernet,
    }, &options) catch |encode_error| return mapEncodeError(
        encode_error,
    );
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        server_ethernet,
        client_ethernet,
        client_ip,
        server_ip,
        dhcp.client_port,
        dhcp.server_port,
        dhcp_bytes,
    );
}

/// 构造 RELEASE 完整 Ethernet 帧。
pub fn encodeRelease(
    allocator: std.mem.Allocator,
    client_ethernet: EthernetAddress,
    server_ethernet: EthernetAddress,
    xid: u32,
    client_ip: Ipv4Address,
    server_ip: Ipv4Address,
) Error![]u8 {
    const release_type: dhcp.MessageType = .release;
    const message_type = [_]u8{release_type.asU8()};
    const server_id = server_ip.octets;
    var client_id: [7]u8 = undefined;
    client_id[0] = 1;
    @memcpy(client_id[1..], &client_ethernet.octets);
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 54, .data = &server_id },
        .{ .code = 61, .data = &client_id },
    };
    const dhcp_bytes = dhcp.encode(allocator, .{
        .xid = xid,
        .client_ip = client_ip,
        .client_ethernet = client_ethernet,
    }, &options) catch |encode_error| return mapEncodeError(
        encode_error,
    );
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        server_ethernet,
        client_ethernet,
        client_ip,
        server_ip,
        dhcp.client_port,
        dhcp.server_port,
        dhcp_bytes,
    );
}

fn wrapUdpFrame(
    allocator: std.mem.Allocator,
    ethernet_destination: EthernetAddress,
    ethernet_source: EthernetAddress,
    ip_source: Ipv4Address,
    ip_destination: Ipv4Address,
    source_port: u16,
    destination_port: u16,
    dhcp_bytes: []const u8,
) Error![]u8 {
    const stack = pkt.EthernetIpv4Udp{
        .ethernet = .{
            .destination = ethernet_destination,
            .source = ethernet_source,
            .ether_type = .ipv4,
        },
        .ipv4 = .{
            .type_of_service = 0,
            .identification = 0,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 128,
            .protocol = .udp,
            .header_checksum = null,
            .source = ip_source,
            .destination = ip_destination,
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        },
        .udp = .{
            .source_port = source_port,
            .destination_port = destination_port,
            .length = null,
            .checksum = null,
            .payload = dhcp_bytes,
        },
    };
    return stack.encode(allocator) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidParameter,
    };
}

fn decodeReplyFrame(
    allocator: std.mem.Allocator,
    frame: []const u8,
) Error!?DecodedFrame {
    const decoded_stack = pkt.EthernetIpv4Udp.decode(
        allocator,
        frame,
    ) catch |decode_error| switch (decode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const udp = decoded_stack.stack.udp;
    if (udp.source_port != dhcp.server_port or
        udp.destination_port != dhcp.client_port)
    {
        allocator.free(@constCast(udp.payload));
        return null;
    }
    const payload = @constCast(udp.payload);
    const packet = dhcp.decode(allocator, payload) catch |decode_error| {
        allocator.free(payload);
        return switch (decode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
    };
    return .{
        .allocator = allocator,
        .payload = payload,
        .packet = packet,
        .ethernet_source = decoded_stack.stack.ethernet.source,
        .ip_source = decoded_stack.stack.ipv4.source,
    };
}

fn makeDeadline(io: std.Io, timeout_ms: u32) Deadline {
    return Deadline.fromNow(io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(
            @intCast(timeout_ms),
        ),
    });
}

fn remainingTimeout(io: std.Io, deadline: Deadline) ?u32 {
    const remaining = deadline.durationFromNow(io);
    if (remaining.raw.nanoseconds <= 0) return null;
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(
        milliseconds,
        @as(i96, std.math.maxInt(u32)),
    ));
}

fn mapEncodeError(value: err.Error) Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidParameter,
    };
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

fn broadcastEthernet() EthernetAddress {
    return EthernetAddress.fromBytes(.{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    });
}

fn broadcastIpv4() Ipv4Address {
    return Ipv4Address.fromBytes(.{ 255, 255, 255, 255 });
}

test "dhcp4_discover_encode_broadcast" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const frame = try encodeDiscover(allocator, client_mac, 0x12345678);
    defer allocator.free(frame);
    var decoded = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    defer allocator.free(@constCast(decoded.stack.udp.payload));

    try std.testing.expect(decoded.stack.ethernet.destination.eql(
        broadcastEthernet(),
    ));
    try std.testing.expect(decoded.stack.ethernet.source.eql(client_mac));
    try std.testing.expect(decoded.stack.ethernet.resolvedEtherType().eql(.ipv4));
    try std.testing.expect(decoded.stack.ipv4.source.eql(
        Ipv4Address.unspecified(),
    ));
    try std.testing.expect(decoded.stack.ipv4.destination.eql(
        broadcastIpv4(),
    ));
    try std.testing.expectEqual(@as(u16, 68), decoded.stack.udp.source_port);
    try std.testing.expectEqual(@as(u16, 67), decoded.stack.udp.destination_port);

    var packet = try dhcp.decode(allocator, decoded.stack.udp.payload);
    defer packet.deinit();
    try std.testing.expectEqual(dhcp.Opcode.request, packet.header.opcode);
    try std.testing.expectEqual(@as(u32, 0x12345678), packet.header.xid);
    try std.testing.expect(packet.header.client_ethernet.eql(client_mac));
    try std.testing.expect(packet.messageType().?.eql(.discover));
    const client_id = packet.findOption(61).?;
    try std.testing.expectEqual(@as(u8, 1), client_id[0]);
    try std.testing.expectEqualSlices(u8, &client_mac.octets, client_id[1..]);
    try std.testing.expectEqualSlices(
        u8,
        &dhcp.parameter_request_list,
        packet.findOption(55).?,
    );
}

test "dhcp4_first_offer_accepted" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server1_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server2_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
    const server1_ip = try Ipv4Address.parse("192.0.2.1");
    const server2_ip = try Ipv4Address.parse("192.0.2.2");
    const client1_ip = try Ipv4Address.parse("192.0.2.10");
    const client2_ip = try Ipv4Address.parse("192.0.2.20");
    const offer1 = try makeReplyFrame(
        allocator,
        0x1000,
        server1_mac,
        server1_ip,
        client1_ip,
        .offer,
        120,
        client_mac,
    );
    defer allocator.free(offer1);
    const offer2 = try makeReplyFrame(
        allocator,
        0x1000,
        server2_mac,
        server2_ip,
        client2_ip,
        .offer,
        60,
        client_mac,
    );
    defer allocator.free(offer2);
    const ack1 = try makeReplyFrame(
        allocator,
        0x1000,
        server1_mac,
        server1_ip,
        client1_ip,
        .ack,
        120,
        client_mac,
    );
    defer allocator.free(ack1);
    const incoming = [_][]const u8{ offer1, offer2, ack1 };
    var transport = FakeTransport.init(allocator, &incoming);
    defer transport.deinit();
    var session = Session(*FakeTransport).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .client_ethernet = client_mac,
            .xid_seed = 0x1000,
        },
    );
    const lease = try session.discover();
    try std.testing.expect(lease.client_ip.eql(client1_ip));
    try std.testing.expect(lease.server_ip.eql(server1_ip));
    try std.testing.expect(lease.server_ethernet.eql(server1_mac));
    try std.testing.expectEqual(@as(?u32, 120), lease.lease_time_seconds);
    try std.testing.expectEqual(@as(u32, 40), lease.extend_interval_seconds);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);

    var request = try pktForFrame(allocator, transport.sent.items[1]);
    defer request.deinit();
    try std.testing.expectEqual(@as(u32, 0x1000), request.packet.header.xid);
    try std.testing.expect(request.packet.messageType().?.eql(.request));
    try std.testing.expectEqualSlices(
        u8,
        &client1_ip.octets,
        request.packet.findOption(50).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        &server1_ip.octets,
        request.packet.findOption(54).?,
    );
}

test "dhcp4_extend_lease_third_of_leasetime" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const offer = try makeReplyFrame(
        allocator,
        0x1000,
        server_mac,
        server_ip,
        client_ip,
        .offer,
        60,
        client_mac,
    );
    defer allocator.free(offer);
    const ack = try makeReplyFrame(
        allocator,
        0x1000,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        120,
        client_mac,
    );
    defer allocator.free(ack);
    const renew_ack = try makeReplyFrame(
        allocator,
        0x1001,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        90,
        client_mac,
    );
    defer allocator.free(renew_ack);
    const incoming = [_][]const u8{ offer, ack, renew_ack };
    var transport = FakeTransport.init(allocator, &incoming);
    defer transport.deinit();
    var keys = FakeKeys{
        .results = &.{ .timeout, .quit },
    };
    const lease = try runDiscoverClient(
        allocator,
        std.testing.io,
        &transport,
        .{
            .client_ethernet = client_mac,
            .xid_seed = 0x1000,
        },
        &keys,
    );
    try std.testing.expectEqual(@as(u32, 40_000), keys.wait_timeouts[0]);
    try std.testing.expectEqual(@as(u32, 30_000), keys.wait_timeouts[1]);
    try std.testing.expectEqual(@as(u32, 30), lease.extend_interval_seconds);
    try std.testing.expectEqual(@as(usize, 4), transport.sent.items.len);

    var renew_request = try pktForFrame(allocator, transport.sent.items[2]);
    defer renew_request.deinit();
    try std.testing.expectEqual(@as(u32, 0x1001), renew_request.packet.header.xid);
    try std.testing.expect(renew_request.packet.header.client_ip.eql(client_ip));
    try std.testing.expect(renew_request.packet.messageType().?.eql(.request));
}

test "dhcp4_release_on_q_key" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const offer = try makeReplyFrame(
        allocator,
        0x2000,
        server_mac,
        server_ip,
        client_ip,
        .offer,
        120,
        client_mac,
    );
    defer allocator.free(offer);
    const ack = try makeReplyFrame(
        allocator,
        0x2000,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        120,
        client_mac,
    );
    defer allocator.free(ack);
    const incoming = [_][]const u8{ offer, ack };
    var transport = FakeTransport.init(allocator, &incoming);
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{.quit} };
    _ = try runDiscoverClient(
        allocator,
        std.testing.io,
        &transport,
        .{
            .client_ethernet = client_mac,
            .xid_seed = 0x2000,
        },
        &keys,
    );
    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    var release = try pktForFrame(allocator, transport.sent.items[2]);
    defer release.deinit();
    try std.testing.expectEqual(@as(u32, 0x2001), release.packet.header.xid);
    try std.testing.expect(release.packet.messageType().?.eql(.release));
    try std.testing.expectEqualSlices(
        u8,
        &server_ip.octets,
        release.packet.findOption(54).?,
    );
}

test "dhcp4_inform_requires_client_ip" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    var transport = FakeTransport.init(allocator, &.{});
    defer transport.deinit();
    var session = Session(*FakeTransport).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .client_ethernet = client_mac,
            .xid_seed = 0x3000,
        },
    );
    try std.testing.expectError(
        error.InvalidParameter,
        session.inform(Ipv4Address.unspecified()),
    );
    try std.testing.expectEqual(@as(usize, 0), transport.sent.items.len);
}

test "dhcp4_inform_ack_displays_options" {
    const allocator = std.testing.allocator;
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const ack = try makeInformAckFrame(
        allocator,
        0x3000,
        server_mac,
        server_ip,
        client_ip,
        client_mac,
    );
    defer allocator.free(ack);
    const incoming = [_][]const u8{ack};
    var transport = FakeTransport.init(allocator, &incoming);
    defer transport.deinit();
    var trace = std.Io.Writer.Allocating.init(allocator);
    defer trace.deinit();
    var session = Session(*FakeTransport).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .client_ethernet = client_mac,
            .trace = &trace.writer,
            .xid_seed = 0x3000,
        },
    );
    try session.inform(client_ip);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expect(std.mem.indexOf(
        u8,
        trace.written(),
        "gateways=192.0.2.1",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        trace.written(),
        "dns=192.0.2.53",
    ) != null);

    var sent = try pktForFrame(allocator, transport.sent.items[0]);
    defer sent.deinit();
    try std.testing.expect(sent.packet.messageType().?.eql(.inform));
    try std.testing.expect(sent.packet.header.client_ip.eql(client_ip));
}

const FakeKeys = struct {
    results: []const KeyResult,
    index: usize = 0,
    wait_timeouts: [8]u32 = @splat(0),
    wait_count: usize = 0,

    fn wait(self: *FakeKeys, timeout_ms: u32) Error!KeyResult {
        if (self.wait_count < self.wait_timeouts.len) {
            self.wait_timeouts[self.wait_count] = timeout_ms;
        }
        self.wait_count += 1;
        if (self.index >= self.results.len) return .quit;
        const result = self.results[self.index];
        self.index += 1;
        return result;
    }
};

const DecodedDhcpForTest = struct {
    stack: []u8,
    packet: dhcp.DecodedPacket,
    allocator: std.mem.Allocator,

    fn deinit(self: *DecodedDhcpForTest) void {
        self.packet.deinit();
        self.allocator.free(self.stack);
    }
};

fn pktForFrame(
    allocator: std.mem.Allocator,
    frame: []const u8,
) !DecodedDhcpForTest {
    const decoded = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    const payload = @constCast(decoded.stack.udp.payload);
    const packet = try dhcp.decode(allocator, payload);
    return .{
        .stack = payload,
        .packet = packet,
        .allocator = allocator,
    };
}

fn makeReplyFrame(
    allocator: std.mem.Allocator,
    xid: u32,
    server_mac: EthernetAddress,
    server_ip: Ipv4Address,
    client_ip: Ipv4Address,
    message_type: dhcp.MessageType,
    lease_seconds: u32,
    client_mac: EthernetAddress,
) ![]u8 {
    const message_type_byte = [_]u8{message_type.asU8()};
    const server_id = server_ip.octets;
    var lease_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &lease_bytes, lease_seconds, .big);
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type_byte },
        .{ .code = 54, .data = &server_id },
        .{ .code = 51, .data = &lease_bytes },
    };
    const dhcp_bytes = try dhcp.encode(allocator, .{
        .opcode = .reply,
        .xid = xid,
        .your_ip = client_ip,
        .server_ip = server_ip,
        .client_ethernet = client_mac,
    }, &options);
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        broadcastEthernet(),
        server_mac,
        server_ip,
        broadcastIpv4(),
        dhcp.server_port,
        dhcp.client_port,
        dhcp_bytes,
    );
}

fn makeInformAckFrame(
    allocator: std.mem.Allocator,
    xid: u32,
    server_mac: EthernetAddress,
    server_ip: Ipv4Address,
    client_ip: Ipv4Address,
    client_mac: EthernetAddress,
) ![]u8 {
    const ack_type: dhcp.MessageType = .ack;
    const message_type_byte = [_]u8{ack_type.asU8()};
    const server_id = server_ip.octets;
    const gateways = [_]u8{ 192, 0, 2, 1 };
    const dns = [_]u8{ 192, 0, 2, 53 };
    const options = [_]dhcp.Option{
        .{ .code = 53, .data = &message_type_byte },
        .{ .code = 54, .data = &server_id },
        .{ .code = 3, .data = &gateways },
        .{ .code = 6, .data = &dns },
    };
    const dhcp_bytes = try dhcp.encode(allocator, .{
        .opcode = .reply,
        .xid = xid,
        .your_ip = client_ip,
        .server_ip = server_ip,
        .client_ethernet = client_mac,
    }, &options);
    defer allocator.free(dhcp_bytes);
    return wrapUdpFrame(
        allocator,
        broadcastEthernet(),
        server_mac,
        server_ip,
        broadcastIpv4(),
        dhcp.server_port,
        dhcp.client_port,
        dhcp_bytes,
    );
}
