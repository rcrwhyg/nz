//! 虚拟套接字（sniff + spoof 链路通道）。
//!
//! 对照 netwox `modules/sockv/`：以太网帧上直接构造 IPv4/IPv6 的 UDP/TCP
//! 报文，不经过内核 TCP/IP 套接字。当前实现同步阻塞收发；TCP 覆盖三次握手、
//! 序号确认、有限乱序缓存、FIN/RST 与重传。

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const err = @import("../err.zig");
const ip = @import("ip.zig");
const ethernet = @import("ethernet.zig");
const sniff = @import("sniff.zig");
const spoof = @import("spoof.zig");
const system_inventory = @import("system_inventory.zig");
const packet = @import("../pkt/packet.zig");

pub const IpAddress = ip.IpAddress;
pub const EthernetAddress = ethernet.EthernetAddress;
pub const TcpReadResult = union(enum) {
    data: []u8,
    ended,
    timeout,
};

/// VIRT 所需配置。
pub const Config = struct {
    /// 内部缓冲分配器。
    allocator: std.mem.Allocator = std.heap.page_allocator,
    /// 套接字类型。
    kind: Kind,
    /// 网卡名。
    device: []const u8,
    /// 本地 IP。
    local_ip: IpAddress,
    /// 本地端口；0 表示随机端口。
    local_port: u16 = 0,
    /// 远端 IP（客户端必填）。
    remote_ip: ?IpAddress = null,
    /// 远端端口（客户端必填）。
    remote_port: u16 = 0,
    /// 本地 MAC。
    local_mac: EthernetAddress,
    /// 远端 MAC（客户端必填）。
    remote_mac: ?EthernetAddress = null,
    /// IPv4 options（写入构造报文）。
    ip4_options: []const u8 = &.{},
};

/// 虚拟套接字类型。
pub const Kind = enum {
    udp_client,
    udp_server,
    udp_mulser,
    tcp_client,
    tcp_server,
    tcp_mulser,
};

/// 收到的 UDP 数据报。
pub const ReceivedDatagram = struct {
    data: []u8,
    source: IpAddress,
    source_port: u16,
    truncated: bool,
};

const Peer = struct {
    ip: IpAddress,
    port: u16,
    mac: EthernetAddress,
};

const RealChannel = struct {
    allocator: std.mem.Allocator,
    sniff: sniff.Sniff,
    link: spoof.LinkSpoof,
    receive_buffer: []u8,

    fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        device: []const u8,
    ) err.Error!*RealChannel {
        const self = allocator.create(RealChannel) catch
            return err.Error.OutOfMemory;
        errdefer allocator.destroy(self);
        var sniffer = try sniff.Sniff.open(io, allocator, device, null);
        errdefer sniffer.close();
        var link = try spoof.LinkSpoof.open(io, device);
        errdefer link.close();
        const receive_buffer = allocator.alloc(u8, 65536) catch
            return err.Error.OutOfMemory;
        self.* = .{
            .allocator = allocator,
            .sniff = sniffer,
            .link = link,
            .receive_buffer = receive_buffer,
        };
        return self;
    }

    fn sendFrame(self: *RealChannel, frame: []const u8) err.Error!void {
        return self.link.send(frame);
    }

    fn receiveFrame(
        self: *RealChannel,
        timeout_ms: u32,
    ) err.Error!?[]u8 {
        return self.sniff.read(self.receive_buffer, timeout_ms);
    }

    fn close(self: *RealChannel) void {
        self.sniff.close();
        self.link.close();
        self.allocator.free(self.receive_buffer);
        const allocator = self.allocator;
        allocator.destroy(self);
    }
};

const UdpObservation = struct {
    source_mac: EthernetAddress,
    source_ip: IpAddress,
    source_port: u16,
    destination_ip: IpAddress,
    destination_port: u16,
    payload: []const u8,
};

fn observeUdp(frame: []const u8) ?UdpObservation {
    const decoded = packet.Packet.decode(.ether, frame) catch return null;
    const eth = switch (decoded.link orelse return null) {
        .ethernet => |value| value,
        else => return null,
    };
    const endpoints = packetEndpoints(decoded) orelse return null;
    const udp = switch (decoded.transport orelse return null) {
        .udp => |value| value,
        else => return null,
    };
    return .{
        .source_mac = eth.source,
        .source_ip = endpoints.source,
        .source_port = udp.source_port,
        .destination_ip = endpoints.destination,
        .destination_port = udp.destination_port,
        .payload = decoded.payload,
    };
}

const IpEndpoints = struct {
    source: IpAddress,
    destination: IpAddress,
};

fn packetEndpoints(decoded: packet.Packet) ?IpEndpoints {
    return switch (decoded.network orelse return null) {
        .ipv4 => |header| .{
            .source = .{ .v4 = header.source },
            .destination = .{ .v4 = header.destination },
        },
        .ipv6 => |header| .{
            .source = .{ .v6 = header.source },
            .destination = .{ .v6 = header.destination },
        },
        .arp => null,
    };
}

fn buildDatagram(
    allocator: std.mem.Allocator,
    source_ip: IpAddress,
    source_port: u16,
    source_mac: EthernetAddress,
    destination_ip: IpAddress,
    destination_port: u16,
    destination_mac: EthernetAddress,
    ip4_options: []const u8,
    ip_id: *u16,
    transport: packet.TransportHeader,
    payload: []const u8,
) err.Error![]u8 {
    _ = source_port;
    _ = destination_port;
    if (!sameFamily(source_ip, destination_ip)) {
        return err.Error.InvalidParameter;
    }
    const network: packet.NetworkLayer = switch (source_ip) {
        .v4 => |local| .{ .ipv4 = .{
            .type_of_service = 0,
            .identification = ip_id.*,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = null,
            .header_checksum = null,
            .source = local,
            .destination = destination_ip.v4,
            .options = ip4_options,
            .total_length = null,
            .internet_header_length = null,
        } },
        .v6 => |local| .{ .ipv6 = .{
            .traffic_class = 0,
            .flow_label = 0,
            .next_header = transport.protocolNumber(),
            .hop_limit = 64,
            .source = local,
            .destination = destination_ip.v6,
            .payload_length = null,
        } },
    };
    ip_id.* +%= 1;
    const frame = packet.Packet{
        .dlt = .ether,
        .link = .{ .ethernet = .{
            .destination = destination_mac,
            .source = source_mac,
            .ether_type = null,
        } },
        .network = network,
        .transport = transport,
        .payload = payload,
    };
    return frame.encode(allocator);
}

fn sendUdp(
    allocator: std.mem.Allocator,
    channel: *RealChannel,
    source_ip: IpAddress,
    source_port: u16,
    source_mac: EthernetAddress,
    destination_ip: IpAddress,
    destination_port: u16,
    destination_mac: EthernetAddress,
    ip4_options: []const u8,
    ip_id: *u16,
    payload: []const u8,
) err.Error!void {
    const frame = try buildDatagram(
        allocator,
        source_ip,
        source_port,
        source_mac,
        destination_ip,
        destination_port,
        destination_mac,
        ip4_options,
        ip_id,
        .{ .udp = .{
            .source_port = source_port,
            .destination_port = destination_port,
        } },
        payload,
    );
    defer allocator.free(frame);
    return channel.sendFrame(frame);
}

/// 虚拟 UDP 客户端。
pub const UdpClient = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    channel: *RealChannel,
    local_ip: IpAddress,
    local_port: u16,
    local_mac: EthernetAddress,
    remote_ip: IpAddress,
    remote_port: u16,
    remote_mac: EthernetAddress,
    ip4_options: []u8,
    ip_id: u16 = 1,
    last_peer: ?Peer = null,
    peers: std.ArrayList(Peer) = .empty,
    closed: bool = false,

    pub fn open(io: std.Io, config: Config) err.Error!UdpClient {
        if (config.kind != .udp_client) return err.Error.InvalidParameter;
        try validateVirtualOptions(config);
        const remote_ip = config.remote_ip orelse return err.Error.InvalidParameter;
        const remote_mac = config.remote_mac orelse return err.Error.InvalidParameter;
        if (config.remote_port == 0) return err.Error.InvalidParameter;
        const options = config.allocator.dupe(u8, config.ip4_options) catch
            return err.Error.OutOfMemory;
        errdefer config.allocator.free(options);
        const channel = try RealChannel.open(io, config.allocator, config.device);
        errdefer channel.close();
        return .{
            .io = io,
            .allocator = config.allocator,
            .channel = channel,
            .local_ip = config.local_ip,
            .local_port = if (config.local_port == 0)
                randomPort(io)
            else
                config.local_port,
            .local_mac = config.local_mac,
            .remote_ip = remote_ip,
            .remote_port = config.remote_port,
            .remote_mac = remote_mac,
            .ip4_options = options,
            .ip_id = randomU16(io),
        };
    }

    pub fn send(self: *UdpClient, payload: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        return sendUdp(
            self.allocator,
            self.channel,
            self.local_ip,
            self.local_port,
            self.local_mac,
            self.remote_ip,
            self.remote_port,
            self.remote_mac,
            self.ip4_options,
            &self.ip_id,
            payload,
        );
    }

    pub fn sendTo(
        self: *UdpClient,
        destination_ip: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (destination_port == 0) return err.Error.InvalidParameter;
        if (!sameFamily(self.local_ip, destination_ip)) {
            return err.Error.InvalidParameter;
        }
        const destination_mac = self.resolveDestinationMac(
            destination_ip,
            destination_port,
        ) orelse return err.Error.NotAvailable;
        return sendUdp(
            self.allocator,
            self.channel,
            self.local_ip,
            self.local_port,
            self.local_mac,
            destination_ip,
            destination_port,
            destination_mac,
            self.ip4_options,
            &self.ip_id,
            payload,
        );
    }

    pub fn receive(
        self: *UdpClient,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        const deadline = Deadline.init(self.io, timeout_ms);
        while (deadline.remaining(self.io)) |wait_ms| {
            const frame = (try self.channel.receiveFrame(wait_ms)) orelse
                return null;
            const observed = observeUdp(frame) orelse continue;
            if (!observed.destination_ip.eql(self.local_ip) or
                observed.destination_port != self.local_port or
                !observed.source_ip.eql(self.remote_ip) or
                observed.source_port != self.remote_port or
                !observed.source_mac.eql(self.remote_mac))
            {
                continue;
            }
            const peer = Peer{
                .ip = observed.source_ip,
                .port = observed.source_port,
                .mac = observed.source_mac,
            };
            self.last_peer = peer;
            try rememberPeer(
                &self.peers,
                self.allocator,
                peer,
            );
            const length = @min(buffer.len, observed.payload.len);
            @memcpy(buffer[0..length], observed.payload[0..length]);
            return .{
                .data = buffer[0..length],
                .source = observed.source_ip,
                .source_port = observed.source_port,
                .truncated = observed.payload.len > buffer.len,
            };
        }
        return null;
    }

    pub fn localPort(self: *const UdpClient) u16 {
        return self.local_port;
    }

    pub fn close(self: *UdpClient) void {
        if (self.closed) return;
        self.channel.close();
        self.allocator.free(self.ip4_options);
        self.peers.deinit(self.allocator);
        self.closed = true;
    }

    fn resolveDestinationMac(
        self: *const UdpClient,
        ip_address: IpAddress,
        port: u16,
    ) ?EthernetAddress {
        if (ip_address.eql(self.remote_ip) and port == self.remote_port) {
            return self.remote_mac;
        }
        if (self.last_peer) |peer| {
            if (peer.ip.eql(ip_address) and peer.port == port) return peer.mac;
        }
        for (self.peers.items) |peer| {
            if (peer.ip.eql(ip_address) and peer.port == port) return peer.mac;
        }
        return null;
    }
};

/// 虚拟 UDP 服务端/多客户服务端。
pub const UdpServer = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    channel: *RealChannel,
    kind: Kind,
    local_ip: IpAddress,
    local_port: u16,
    local_mac: EthernetAddress,
    ip4_options: []u8,
    ip_id: u16 = 1,
    locked_peer: ?Peer = null,
    peers: std.ArrayList(Peer) = .empty,
    closed: bool = false,

    pub fn open(io: std.Io, config: Config) err.Error!UdpServer {
        if (config.kind != .udp_server and config.kind != .udp_mulser) {
            return err.Error.InvalidParameter;
        }
        try validateVirtualOptions(config);
        const options = config.allocator.dupe(u8, config.ip4_options) catch
            return err.Error.OutOfMemory;
        errdefer config.allocator.free(options);
        const channel = try RealChannel.open(io, config.allocator, config.device);
        errdefer channel.close();
        return .{
            .io = io,
            .allocator = config.allocator,
            .channel = channel,
            .kind = config.kind,
            .local_ip = config.local_ip,
            .local_port = if (config.local_port == 0)
                randomPort(io)
            else
                config.local_port,
            .local_mac = config.local_mac,
            .ip4_options = options,
            .ip_id = randomU16(io),
        };
    }

    pub fn receive(
        self: *UdpServer,
        buffer: []u8,
        timeout_ms: u32,
    ) err.Error!?ReceivedDatagram {
        if (self.closed) return err.Error.InvalidParameter;
        const deadline = Deadline.init(self.io, timeout_ms);
        while (deadline.remaining(self.io)) |wait_ms| {
            const frame = (try self.channel.receiveFrame(wait_ms)) orelse
                return null;
            const observed = observeUdp(frame) orelse continue;
            if (!observed.destination_ip.eql(self.local_ip) or
                observed.destination_port != self.local_port)
            {
                continue;
            }
            const peer = Peer{
                .ip = observed.source_ip,
                .port = observed.source_port,
                .mac = observed.source_mac,
            };
            if (self.kind == .udp_server) {
                if (self.locked_peer) |locked| {
                    if (!samePeer(locked, peer)) continue;
                } else {
                    self.locked_peer = peer;
                }
            }
            try rememberPeer(&self.peers, self.allocator, peer);
            const length = @min(buffer.len, observed.payload.len);
            @memcpy(buffer[0..length], observed.payload[0..length]);
            return .{
                .data = buffer[0..length],
                .source = observed.source_ip,
                .source_port = observed.source_port,
                .truncated = observed.payload.len > buffer.len,
            };
        }
        return null;
    }

    pub fn sendTo(
        self: *UdpServer,
        destination_ip: IpAddress,
        destination_port: u16,
        payload: []const u8,
    ) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (destination_port == 0) return err.Error.InvalidParameter;
        var destination_mac: ?EthernetAddress = null;
        for (self.peers.items) |peer| {
            if (peer.ip.eql(destination_ip) and peer.port == destination_port) {
                destination_mac = peer.mac;
                break;
            }
        }
        return sendUdp(
            self.allocator,
            self.channel,
            self.local_ip,
            self.local_port,
            self.local_mac,
            destination_ip,
            destination_port,
            destination_mac orelse return err.Error.NotAvailable,
            self.ip4_options,
            &self.ip_id,
            payload,
        );
    }

    pub fn localPort(self: *const UdpServer) u16 {
        return self.local_port;
    }

    pub fn ended(self: *const UdpServer) bool {
        _ = self;
        return false;
    }

    pub fn close(self: *UdpServer) void {
        if (self.closed) return;
        self.channel.close();
        self.allocator.free(self.ip4_options);
        self.peers.deinit(self.allocator);
        self.closed = true;
    }
};

const TcpFlags = struct {
    syn: bool = false,
    ack: bool = false,
    fin: bool = false,
    psh: bool = false,
    rst: bool = false,
};

const TcpObservation = struct {
    source_mac: EthernetAddress,
    source_ip: IpAddress,
    source_port: u16,
    destination_ip: IpAddress,
    destination_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: TcpFlags,
    payload: []const u8,
};

fn observeTcp(frame: []const u8) ?TcpObservation {
    const decoded = packet.Packet.decode(.ether, frame) catch return null;
    const eth = switch (decoded.link orelse return null) {
        .ethernet => |value| value,
        else => return null,
    };
    const endpoints = packetEndpoints(decoded) orelse return null;
    const tcp = switch (decoded.transport orelse return null) {
        .tcp => |value| value,
        else => return null,
    };
    return .{
        .source_mac = eth.source,
        .source_ip = endpoints.source,
        .source_port = tcp.source_port,
        .destination_ip = endpoints.destination,
        .destination_port = tcp.destination_port,
        .sequence = tcp.sequence_number,
        .acknowledgement = tcp.acknowledgement_number,
        .flags = .{
            .syn = tcp.syn,
            .ack = tcp.ack,
            .fin = tcp.fin,
            .psh = tcp.psh,
            .rst = tcp.rst,
        },
        .payload = decoded.payload,
    };
}

const TcpSegment = struct {
    sequence: u32,
    payload: []u8,
    fin: bool,
};

const max_tcp_payload: usize = 1200;
const max_pending_segments: usize = 16;

const TcpCore = struct {
    allocator: std.mem.Allocator,
    local_ip: IpAddress,
    local_port: u16,
    local_mac: EthernetAddress,
    remote_ip: IpAddress,
    remote_port: u16,
    remote_mac: EthernetAddress,
    ip4_options: []u8,
    send_seq: u32 = 0,
    recv_seq: u32 = 0,
    ip_id: u16 = 1,
    incoming: std.ArrayList(u8) = .empty,
    incoming_start: usize = 0,
    pending: std.ArrayList(TcpSegment) = .empty,
    ended: bool = false,

    fn init(
        allocator: std.mem.Allocator,
        local_ip: IpAddress,
        local_port: u16,
        local_mac: EthernetAddress,
        remote_ip: IpAddress,
        remote_port: u16,
        remote_mac: EthernetAddress,
        ip4_options: []const u8,
    ) err.Error!TcpCore {
        const options = allocator.dupe(u8, ip4_options) catch
            return err.Error.OutOfMemory;
        return .{
            .allocator = allocator,
            .local_ip = local_ip,
            .local_port = local_port,
            .local_mac = local_mac,
            .remote_ip = remote_ip,
            .remote_port = remote_port,
            .remote_mac = remote_mac,
            .ip4_options = options,
        };
    }

    fn deinit(self: *TcpCore) void {
        for (self.pending.items) |segment| {
            self.allocator.free(segment.payload);
        }
        self.pending.deinit(self.allocator);
        self.incoming.deinit(self.allocator);
        self.allocator.free(self.ip4_options);
    }

    fn matches(self: *const TcpCore, observed: TcpObservation) bool {
        return observed.source_mac.eql(self.remote_mac) and
            observed.source_ip.eql(self.remote_ip) and
            observed.source_port == self.remote_port and
            observed.destination_ip.eql(self.local_ip) and
            observed.destination_port == self.local_port;
    }

    fn acceptData(
        self: *TcpCore,
        sequence: u32,
        payload: []const u8,
        fin: bool,
    ) err.Error!bool {
        if (self.ended) return false;
        if (payload.len == 0 and !fin) return false;
        if (sequenceGreater(sequence, self.recv_seq)) {
            if (!try self.storePending(sequence, payload, fin)) {
                return true;
            }
            return true;
        }
        try self.applySegment(sequence, payload, fin);
        try self.drainPending();
        return true;
    }

    fn storePending(
        self: *TcpCore,
        sequence: u32,
        payload: []const u8,
        fin: bool,
    ) err.Error!bool {
        const distance = sequence -% self.recv_seq;
        if (distance > 65535 or self.pending.items.len >= max_pending_segments) {
            return false;
        }
        for (self.pending.items) |*segment| {
            if (segment.sequence == sequence and segment.fin == fin and
                std.mem.eql(u8, segment.payload, payload))
            {
                return true;
            }
        }
        const copy = self.allocator.dupe(u8, payload) catch
            return err.Error.OutOfMemory;
        self.pending.append(self.allocator, .{
            .sequence = sequence,
            .payload = copy,
            .fin = fin,
        }) catch {
            self.allocator.free(copy);
            return err.Error.OutOfMemory;
        };
        return true;
    }

    fn drainPending(self: *TcpCore) err.Error!void {
        while (true) {
            var chosen: ?usize = null;
            for (self.pending.items, 0..) |segment, index| {
                if (!sequenceGreaterOrEqual(self.recv_seq, segment.sequence)) {
                    continue;
                }
                if (chosen) |current_index| {
                    if (!sequenceGreater(
                        self.pending.items[current_index].sequence,
                        segment.sequence,
                    )) {
                        continue;
                    }
                }
                chosen = index;
            }
            const index = chosen orelse return;
            const segment = self.pending.orderedRemove(index);
            defer self.allocator.free(segment.payload);
            try self.applySegment(
                segment.sequence,
                segment.payload,
                segment.fin,
            );
        }
    }

    fn applySegment(
        self: *TcpCore,
        sequence: u32,
        payload: []const u8,
        fin: bool,
    ) err.Error!void {
        var offset: usize = 0;
        if (sequenceGreater(self.recv_seq, sequence)) {
            const distance = self.recv_seq -% sequence;
            if (distance >= payload.len) {
                offset = payload.len;
            } else {
                offset = @intCast(distance);
            }
        }
        if (offset < payload.len) {
            const fresh = payload[offset..];
            self.incoming.appendSlice(self.allocator, fresh) catch
                return err.Error.OutOfMemory;
            self.recv_seq +%= @intCast(fresh.len);
        }
        if (fin and sequence +% @as(u32, @intCast(payload.len)) == self.recv_seq) {
            self.recv_seq +%= 1;
            self.ended = true;
        }
    }

    fn takeIncoming(self: *TcpCore, buffer: []u8) usize {
        const available = self.incoming.items[self.incoming_start..];
        const length = @min(buffer.len, available.len);
        if (length == 0) return 0;
        @memcpy(buffer[0..length], available[0..length]);
        self.incoming_start += length;
        if (self.incoming_start == self.incoming.items.len) {
            self.incoming.clearRetainingCapacity();
            self.incoming_start = 0;
        }
        return length;
    }
};

fn sendTcpSegment(
    channel: *RealChannel,
    core: *TcpCore,
    sequence: u32,
    acknowledgement: u32,
    flags: TcpFlags,
    payload: []const u8,
) err.Error!void {
    const tcp = packet.TcpHeader{
        .source_port = core.local_port,
        .destination_port = core.remote_port,
        .sequence_number = sequence,
        .acknowledgement_number = acknowledgement,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = flags.fin,
        .syn = flags.syn,
        .rst = flags.rst,
        .psh = flags.psh,
        .ack = flags.ack,
        .urg = false,
        .window = 65535,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const frame = try buildDatagram(
        core.allocator,
        core.local_ip,
        core.local_port,
        core.local_mac,
        core.remote_ip,
        core.remote_port,
        core.remote_mac,
        core.ip4_options,
        &core.ip_id,
        .{ .tcp = tcp },
        payload,
    );
    defer core.allocator.free(frame);
    return channel.sendFrame(frame);
}

/// 虚拟 TCP 客户端/已连接会话。
pub const TcpClient = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    channel: ?*RealChannel,
    core: TcpCore,
    closed: bool = false,

    pub fn open(io: std.Io, config: Config) err.Error!TcpClient {
        if (config.kind != .tcp_client) return err.Error.InvalidParameter;
        try validateVirtualOptions(config);
        const remote_ip = config.remote_ip orelse return err.Error.InvalidParameter;
        const remote_mac = config.remote_mac orelse return err.Error.InvalidParameter;
        if (config.remote_port == 0) return err.Error.InvalidParameter;
        var core = try TcpCore.init(
            config.allocator,
            config.local_ip,
            if (config.local_port == 0)
                randomPort(io)
            else
                config.local_port,
            config.local_mac,
            remote_ip,
            config.remote_port,
            remote_mac,
            config.ip4_options,
        );
        errdefer core.deinit();
        const channel = try RealChannel.open(io, config.allocator, config.device);
        errdefer channel.close();
        core.ip_id = randomU16(io);
        const initial_sequence = randomU32(io);
        core.send_seq = initial_sequence;

        var attempt: usize = 0;
        while (attempt < 5) : (attempt += 1) {
            try sendTcpSegment(
                channel,
                &core,
                initial_sequence,
                0,
                .{ .syn = true },
                &.{},
            );
            const deadline = Deadline.init(io, 1000);
            while (deadline.remaining(io)) |wait_ms| {
                const frame = (try channel.receiveFrame(wait_ms)) orelse break;
                const observed = observeTcp(frame) orelse continue;
                if (!core.matches(observed)) continue;
                if (observed.flags.rst) return err.Error.NotAvailable;
                if (observed.flags.syn and observed.flags.ack and
                    observed.acknowledgement == initial_sequence +% 1)
                {
                    core.recv_seq = observed.sequence +% 1;
                    core.send_seq = initial_sequence +% 1;
                    try sendTcpSegment(
                        channel,
                        &core,
                        core.send_seq,
                        core.recv_seq,
                        .{ .ack = true },
                        &.{},
                    );
                    if (observed.payload.len != 0) {
                        _ = try core.acceptData(
                            observed.sequence +% 1,
                            observed.payload,
                            observed.flags.fin,
                        );
                        try sendAck(channel, &core);
                    }
                    return .{
                        .io = io,
                        .allocator = config.allocator,
                        .channel = channel,
                        .core = core,
                    };
                }
            }
        }
        return err.Error.NotAvailable;
    }

    pub fn write(self: *TcpClient, data: []const u8) err.Error!void {
        if (self.closed) return err.Error.InvalidParameter;
        if (self.core.ended) return err.Error.NotAvailable;
        var offset: usize = 0;
        while (offset < data.len) {
            const count = @min(max_tcp_payload, data.len - offset);
            const chunk = data[offset .. offset + count];
            const sequence = self.core.send_seq;
            const expected = sequence +% @as(u32, @intCast(chunk.len));
            var acknowledged = false;
            var attempt: usize = 0;
            while (attempt < 5 and !acknowledged) : (attempt += 1) {
                try sendTcpSegment(
                    self.channel.?,
                    &self.core,
                    sequence,
                    self.core.recv_seq,
                    .{ .ack = true, .psh = true },
                    chunk,
                );
                const deadline = Deadline.init(self.io, 1000);
                while (deadline.remaining(self.io)) |wait_ms| {
                    const frame = (try self.channel.?.receiveFrame(wait_ms)) orelse
                        break;
                    const observed = observeTcp(frame) orelse continue;
                    if (!self.core.matches(observed)) continue;
                    if (observed.flags.rst) return err.Error.NotAvailable;
                    try handleIncomingTcp(
                        self.channel.?,
                        &self.core,
                        observed,
                    );
                    if (observed.flags.ack and
                        sequenceGreaterOrEqual(
                            observed.acknowledgement,
                            expected,
                        ))
                    {
                        acknowledged = true;
                        break;
                    }
                }
            }
            if (!acknowledged) return err.Error.NotAvailable;
            self.core.send_seq = expected;
            offset += count;
        }
    }

    pub fn read(
        self: *TcpClient,
        buffer: []u8,
        timeout_ms: ?u32,
    ) err.Error!TcpReadResult {
        if (self.closed) return err.Error.InvalidParameter;
        if (buffer.len == 0) return err.Error.InvalidParameter;
        const immediate = self.core.takeIncoming(buffer);
        if (immediate != 0) return .{ .data = buffer[0..immediate] };
        if (self.core.ended) return .ended;

        const deadline = Deadline.init(self.io, timeout_ms);
        while (true) {
            const wait_ms: u32 = if (deadline.remaining(self.io)) |remaining|
                remaining
            else
                1000;
            const frame = (try self.channel.?.receiveFrame(wait_ms)) orelse {
                if (deadline.timestamp != null) return .timeout;
                continue;
            };
            const observed = observeTcp(frame) orelse continue;
            if (!self.core.matches(observed)) continue;
            if (observed.flags.rst) {
                self.core.ended = true;
                const taken = self.core.takeIncoming(buffer);
                if (taken != 0) return .{ .data = buffer[0..taken] };
                return .ended;
            }
            try handleIncomingTcp(self.channel.?, &self.core, observed);
            const taken = self.core.takeIncoming(buffer);
            if (taken != 0) return .{ .data = buffer[0..taken] };
            if (self.core.ended) return .ended;
            if (deadline.timestamp != null and
                deadline.remaining(self.io) == 0)
            {
                return .timeout;
            }
        }
    }

    pub fn localPort(self: *const TcpClient) u16 {
        return self.core.local_port;
    }

    pub fn localIp(self: *const TcpClient) ?IpAddress {
        if (self.closed) return null;
        return self.core.local_ip;
    }

    pub fn remoteIp(self: *const TcpClient) ?IpAddress {
        return self.core.remote_ip;
    }

    pub fn remotePort(self: *const TcpClient) u16 {
        return self.core.remote_port;
    }

    pub fn close(self: *TcpClient) void {
        if (self.closed) return;
        if (!self.core.ended) {
            sendTcpSegment(
                self.channel.?,
                &self.core,
                self.core.send_seq,
                self.core.recv_seq,
                .{ .ack = true, .fin = true },
                &.{},
            ) catch {};
        }
        self.channel.?.close();
        self.core.deinit();
        self.closed = true;
    }
};

fn handleIncomingTcp(
    channel: *RealChannel,
    core: *TcpCore,
    observed: TcpObservation,
) err.Error!void {
    if (observed.flags.rst) {
        core.ended = true;
        return;
    }
    const changed = try core.acceptData(
        observed.sequence,
        observed.payload,
        observed.flags.fin,
    );
    if (changed) try sendAck(channel, core);
}

fn sendAck(channel: *RealChannel, core: *TcpCore) err.Error!void {
    return sendTcpSegment(
        channel,
        core,
        core.send_seq,
        core.recv_seq,
        .{ .ack = true },
        &.{},
    );
}

/// 虚拟 TCP 服务端/多客户监听。
pub const TcpServer = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    channel: *RealChannel,
    device: []u8,
    kind: Kind,
    local_ip: IpAddress,
    local_port: u16,
    local_mac: EthernetAddress,
    ip4_options: []u8,
    closed: bool = false,

    pub fn open(io: std.Io, config: Config) err.Error!TcpServer {
        if (config.kind != .tcp_server and config.kind != .tcp_mulser) {
            return err.Error.InvalidParameter;
        }
        try validateVirtualOptions(config);
        const device = config.allocator.dupe(u8, config.device) catch
            return err.Error.OutOfMemory;
        errdefer config.allocator.free(device);
        const options = config.allocator.dupe(u8, config.ip4_options) catch
            return err.Error.OutOfMemory;
        errdefer config.allocator.free(options);
        const channel = RealChannel.open(io, config.allocator, device) catch |e| {
            return e;
        };
        errdefer channel.close();
        return .{
            .io = io,
            .allocator = config.allocator,
            .channel = channel,
            .device = device,
            .kind = config.kind,
            .local_ip = config.local_ip,
            .local_port = if (config.local_port == 0)
                randomPort(io)
            else
                config.local_port,
            .local_mac = config.local_mac,
            .ip4_options = options,
        };
    }

    pub fn accept(self: *TcpServer) err.Error!TcpClient {
        if (self.closed) return err.Error.InvalidParameter;
        while (true) {
            const frame = (try self.channel.receiveFrame(1000)) orelse continue;
            const observed = observeTcp(frame) orelse continue;
            if (!observed.destination_ip.eql(self.local_ip) or
                observed.destination_port != self.local_port or
                !observed.flags.syn or observed.flags.ack)
            {
                continue;
            }

            var core = try TcpCore.init(
                self.allocator,
                self.local_ip,
                self.local_port,
                self.local_mac,
                observed.source_ip,
                observed.source_port,
                observed.source_mac,
                self.ip4_options,
            );
            var retain_core = false;
            defer if (!retain_core) core.deinit();
            core.ip_id = randomU16(self.io);
            const server_sequence = randomU32(self.io);
            core.send_seq = server_sequence;
            core.recv_seq = observed.sequence +% 1;

            var attempt: usize = 0;
            var established = false;
            while (attempt < 5 and !established) : (attempt += 1) {
                try sendTcpSegment(
                    self.channel,
                    &core,
                    server_sequence,
                    core.recv_seq,
                    .{ .syn = true, .ack = true },
                    &.{},
                );
                const deadline = Deadline.init(self.io, 1000);
                while (deadline.remaining(self.io)) |wait_ms| {
                    const reply = (try self.channel.receiveFrame(wait_ms)) orelse
                        break;
                    const incoming = observeTcp(reply) orelse continue;
                    if (!core.matches(incoming)) continue;
                    if (incoming.flags.rst) return err.Error.NotAvailable;
                    if (incoming.flags.syn and !incoming.flags.ack) {
                        core.recv_seq = incoming.sequence +% 1;
                        break;
                    }
                    if (incoming.flags.ack and
                        incoming.acknowledgement == server_sequence +% 1)
                    {
                        core.send_seq = server_sequence +% 1;
                        if (incoming.payload.len != 0 or incoming.flags.fin) {
                            _ = try core.acceptData(
                                incoming.sequence,
                                incoming.payload,
                                incoming.flags.fin,
                            );
                            try sendAck(self.channel, &core);
                        }
                        established = true;
                        break;
                    }
                }
            }
            if (!established) continue;

            const connection_channel = try RealChannel.open(
                self.io,
                self.allocator,
                self.device,
            );
            errdefer connection_channel.close();
            retain_core = true;
            return .{
                .io = self.io,
                .allocator = self.allocator,
                .channel = connection_channel,
                .core = core,
            };
        }
    }

    pub fn localPort(self: *const TcpServer) u16 {
        return self.local_port;
    }

    pub fn close(self: *TcpServer) void {
        if (self.closed) return;
        self.channel.close();
        self.allocator.free(self.device);
        self.allocator.free(self.ip4_options);
        self.closed = true;
    }
};

const Deadline = struct {
    timestamp: ?std.Io.Clock.Timestamp,

    fn init(io: std.Io, timeout_ms: ?u32) Deadline {
        return .{
            .timestamp = if (timeout_ms) |milliseconds|
                std.Io.Clock.Timestamp.fromNow(io, .{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(
                        @intCast(milliseconds),
                    ),
                })
            else
                null,
        };
    }

    fn remaining(self: *const Deadline, io: std.Io) ?u32 {
        const timestamp = self.timestamp orelse return null;
        const left = timestamp.durationFromNow(io);
        if (left.raw.nanoseconds <= 0) return 0;
        const milliseconds = @divCeil(
            left.raw.nanoseconds,
            std.time.ns_per_ms,
        );
        return @intCast(@min(
            milliseconds,
            @as(i96, std.math.maxInt(u32)),
        ));
    }
};

fn validateVirtualOptions(config: Config) err.Error!void {
    if (config.device.len == 0) return err.Error.InvalidParameter;
    if (isUnspecified(config.local_ip)) return err.Error.InvalidParameter;
    if (config.ip4_options.len > 40 or config.ip4_options.len % 4 != 0) {
        return err.Error.InvalidParameter;
    }
    if (config.ip4_options.len != 0 and config.local_ip != .v4) {
        return err.Error.InvalidParameter;
    }
    switch (config.kind) {
        .udp_client, .tcp_client => {
            const remote_ip = config.remote_ip orelse
                return err.Error.InvalidParameter;
            if (!sameFamily(config.local_ip, remote_ip) or
                config.remote_mac == null or config.remote_port == 0)
            {
                return err.Error.InvalidParameter;
            }
        },
        else => {},
    }
}

fn isUnspecified(address: IpAddress) bool {
    return switch (address) {
        .v4 => |value| std.mem.allEqual(u8, &value.octets, 0),
        .v6 => |value| std.mem.allEqual(u8, &value.octets, 0),
    };
}

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn samePeer(left: Peer, right: Peer) bool {
    return left.ip.eql(right.ip) and left.port == right.port and
        left.mac.eql(right.mac);
}

fn rememberPeer(
    peers: *std.ArrayList(Peer),
    allocator: std.mem.Allocator,
    peer: Peer,
) err.Error!void {
    for (peers.items) |existing| {
        if (samePeer(existing, peer)) return;
    }
    peers.append(allocator, peer) catch return err.Error.OutOfMemory;
}

fn randomPort(io: std.Io) u16 {
    var bytes: [2]u8 = undefined;
    io.random(&bytes);
    const value = std.mem.readInt(u16, &bytes, .native);
    return 1024 + (value % (std.math.maxInt(u16) - 1024 + 1));
}

fn randomU16(io: std.Io) u16 {
    var bytes: [2]u8 = undefined;
    io.random(&bytes);
    return std.mem.readInt(u16, &bytes, .native);
}

fn randomU32(io: std.Io) u32 {
    var bytes: [4]u8 = undefined;
    io.random(&bytes);
    return std.mem.readInt(u32, &bytes, .native);
}

fn sequenceGreater(left: u32, right: u32) bool {
    const difference: i32 = @bitCast(left -% right);
    return difference > 0;
}

fn sequenceGreaterOrEqual(left: u32, right: u32) bool {
    const difference: i32 = @bitCast(left -% right);
    return difference >= 0;
}

pub fn probeVirtualTransport(
    io: std.Io,
    allocator: std.mem.Allocator,
    device: []const u8,
) err.Error!void {
    const channel = try RealChannel.open(io, allocator, device);
    channel.close();
}

/// Find an Ethernet device whose real Sniff + LinkSpoof channel opens.
///
/// macOS inventory currently marks every non-loopback interface as Ethernet
/// without reading AF_LINK metadata. A lexicographically first interface can
/// therefore expose BPF with a non-Ethernet DLT. Probe candidates with the
/// actual channel and close them immediately; prefer `en*` first, then try all
/// remaining candidates. Never send frames and never skip a required probe.
pub fn findEthernetDevice(
    io: std.Io,
    allocator: std.mem.Allocator,
) err.Error![]u8 {
    const snapshot = try system_inventory.SystemLocalConfiguration.query(
        allocator,
        io,
    );
    defer {
        snapshot.deinit();
        allocator.destroy(snapshot);
    }

    var last_error: err.Error = err.Error.NotAvailable;
    var preferred_pass: usize = 0;
    while (preferred_pass < 2) : (preferred_pass += 1) {
        for (snapshot.devices) |device| {
            if (device.hardware_type != .ethernet) continue;
            const preferred = std.mem.startsWith(u8, device.real_name, "en");
            if ((preferred_pass == 0) != preferred) continue;
            probeVirtualTransport(io, allocator, device.real_name) catch |probe_error| {
                if (probe_error == error.OutOfMemory) {
                    return err.Error.OutOfMemory;
                }
                last_error = probe_error;
                continue;
            };
            return allocator.dupe(u8, device.real_name) catch
                err.Error.OutOfMemory;
        }
    }
    return last_error;
}

test "virt_udp_packet_observation_matches_built_frame" {
    const allocator = std.testing.allocator;
    const local_ip = try IpAddress.parse("192.0.2.10");
    const remote_ip = try IpAddress.parse("192.0.2.20");
    const local_mac = EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 });
    const remote_mac = EthernetAddress.fromBytes(.{ 6, 5, 4, 3, 2, 1 });
    var ip_id: u16 = 7;
    const frame = try buildDatagram(
        allocator,
        local_ip,
        1234,
        local_mac,
        remote_ip,
        53,
        remote_mac,
        &.{},
        &ip_id,
        .{ .udp = .{ .source_port = 1234, .destination_port = 53 } },
        "query",
    );
    defer allocator.free(frame);
    const observed = observeUdp(frame).?;
    try std.testing.expect(observed.source_ip.eql(local_ip));
    try std.testing.expect(observed.destination_ip.eql(remote_ip));
    try std.testing.expectEqual(@as(u16, 53), observed.destination_port);
    try std.testing.expectEqualStrings("query", observed.payload);
}

test "virt_tcp_core_reorders_acknowledges_and_handles_fin" {
    const allocator = std.testing.allocator;
    var core = try TcpCore.init(
        allocator,
        try IpAddress.parse("192.0.2.10"),
        40000,
        EthernetAddress.fromBytes(.{ 1, 2, 3, 4, 5, 6 }),
        try IpAddress.parse("192.0.2.20"),
        80,
        EthernetAddress.fromBytes(.{ 6, 5, 4, 3, 2, 1 }),
        &.{},
    );
    defer core.deinit();
    core.recv_seq = 100;

    try std.testing.expect(try core.acceptData(105, "world", false));
    try std.testing.expect(try core.acceptData(100, "hello", false));
    try std.testing.expectEqual(@as(u32, 110), core.recv_seq);

    var buffer: [16]u8 = undefined;
    const count = core.takeIncoming(&buffer);
    try std.testing.expectEqualStrings("helloworld", buffer[0..count]);

    try std.testing.expect(try core.acceptData(110, "", true));
    try std.testing.expectEqual(@as(u32, 111), core.recv_seq);
    try std.testing.expect(core.ended);
}

test "sock_virt_real_probe" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const device = findEthernetDevice(io, std.testing.allocator) catch |e| {
        if (build_options.require_privileged_tests) return e;
        return error.SkipZigTest;
    };
    defer std.testing.allocator.free(device);
    try std.testing.expect(device.len > 0);
}
