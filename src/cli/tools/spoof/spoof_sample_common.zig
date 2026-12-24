//! spoof sample 工具族共用报文构造（对照 `modules/sample.c`）。
//!
//! 工具 42–48 与 192 共用五个样本、默认端口与随机范围；IPv4 options
//! 由调用方传入，样本 1 的 syslog 时间字段沿用 `nz_net.dat` 的 UTC 口径。

const std = @import("std");
const nz_net = @import("nz_net");
const memfmt = @import("../../memfmt.zig");

const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv4Protocol = nz_net.pkt.Ipv4Protocol;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;

/// 缺省目的 IPv4（对照 toolarg IP_DST 类型默认）。
pub const default_ipv4_destination = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });
/// TCP/样本目的端口缺省值。
pub const default_destination_port: u16 = 80;
/// 样本 1 固定的 UDP syslog 目的端口。
pub const syslog_destination_port: u16 = 42;
/// 样本 4 的 TCP 载荷与样本 5 的 ICMP Echo 载荷。
pub const hello_payload = "hello, how are you ?";

/// 五个硬编码样本编号。
pub const Sample = enum(u32) {
    /// UDP syslog。
    udp_syslog = 1,
    /// TCP SYN。
    tcp_syn = 2,
    /// TCP SYN+ACK。
    tcp_syn_ack = 3,
    /// TCP ACK 带载荷。
    tcp_ack = 4,
    /// ICMPv4 Echo Request。
    icmp_ping = 5,

    /// 从 CLI `uint32` 解析样本编号；越界返回 null。
    pub fn fromNumber(value: u32) ?Sample {
        return switch (value) {
            1 => .udp_syslog,
            2 => .tcp_syn,
            3 => .tcp_syn_ack,
            4 => .tcp_ack,
            5 => .icmp_ping,
            else => null,
        };
    }
};

/// 样本构造输入；端口来自 `--tcp-src` / `--tcp-dst` 或 initdefault。
pub const SampleInfo = struct {
    /// 源 IPv4。
    ipv4_source: Ipv4Address,
    /// 目的 IPv4。
    ipv4_destination: Ipv4Address,
    /// 源端口；样本 1 时作为 UDP 源端口。
    source_port: u16,
    /// 目的端口；样本 1 不使用该值。
    destination_port: u16,
    /// IPv4 options；工具 42 为空，43–48/192 复用该字段。
    ipv4_options: []const u8 = &.{},
};

/// 样本 1 syslog 文本使用的 Unix 时间。
pub const UnixTime = struct {
    /// 自 Unix epoch 起的秒。
    seconds: u32,
    /// 纳秒部分。
    nanoseconds: u32,

    /// 读取当前真实时间并按 `netwib_time` 的 u32 秒域截断。
    pub fn now(io: std.Io) UnixTime {
        const total_nanoseconds = std.Io.Timestamp.now(io, .real).nanoseconds;
        if (total_nanoseconds < 0) return .{ .seconds = 0, .nanoseconds = 0 };
        const seconds_value = @divFloor(total_nanoseconds, std.time.ns_per_s);
        const seconds: u32 = if (seconds_value > std.math.maxInt(u32))
            std.math.maxInt(u32)
        else
            @intCast(seconds_value);
        return .{
            .seconds = seconds,
            .nanoseconds = @intCast(@mod(total_nanoseconds, std.time.ns_per_s)),
        };
    }
};

/// 按 `1024..65535` 生成源端口（样本 initdefault 与 TCP ACK 随机范围）。
pub fn nextEphemeralPort(random: anytype) u16 {
    const span: u32 = std.math.maxInt(u16) - 1024 + 1;
    return @intCast(1024 + (random.nextU32() % span));
}

/// 构造指定编号的完整 IPv4 样本报文。
///
/// 基础头字段对齐 `iphdr/udphdr/tcphdr/icmp4_initdefault`：TTL 128、
/// TCP window 1500、随机 IPv4 ID 与 TCP 序号。分配失败或组帧失败返回
/// `nz_net.err.Error`；调用方拥有返回缓冲。
pub fn buildPacket(
    allocator: std.mem.Allocator,
    sample: Sample,
    info: SampleInfo,
    random: anytype,
    unix_time: UnixTime,
) nz_net.err.Error![]u8 {
    const base_ip = Ipv4Packet{
        .type_of_service = 0,
        .identification = random.nextU16(),
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = null,
        .header_checksum = null,
        .source = info.ipv4_source,
        .destination = info.ipv4_destination,
        .options = info.ipv4_options,
        .total_length = null,
        .internet_header_length = null,
    };
    return switch (sample) {
        .udp_syslog => buildUdpSyslog(allocator, base_ip, info, unix_time),
        .tcp_syn, .tcp_syn_ack, .tcp_ack => buildTcpSample(
            allocator,
            base_ip,
            info,
            sample,
            random,
        ),
        .icmp_ping => buildIcmpPing(allocator, base_ip, random),
    };
}

fn buildUdpSyslog(
    allocator: std.mem.Allocator,
    base_ip: Ipv4Packet,
    info: SampleInfo,
    unix_time: UnixTime,
) nz_net.err.Error![]u8 {
    const payload = try buildSyslogPayload(
        allocator,
        info.ipv4_source,
        unix_time,
    );
    defer allocator.free(payload);

    const udp = UdpDatagram{
        .source_port = info.source_port,
        .destination_port = syslog_destination_port,
        .length = null,
        .checksum = null,
        .payload = payload,
    };
    const bytes = try udp.encodeWithIpv4Pseudo(
        allocator,
        info.ipv4_source,
        info.ipv4_destination,
        .udp,
    );
    defer allocator.free(bytes);
    return encodeIpv4(allocator, base_ip, .udp, bytes);
}

fn buildSyslogPayload(
    allocator: std.mem.Allocator,
    source: Ipv4Address,
    unix_time: UnixTime,
) nz_net.err.Error![]u8 {
    const source_text = source.textAlloc(allocator) catch
        return nz_net.err.Error.OutOfMemory;
    defer allocator.free(source_text);

    // USER facility (1) << 3 | ALERT severity (1) = 9.
    const priority: u8 = (1 << 3) | 1;
    const date_time = nz_net.dat.fromUnixSeconds(
        unix_time.seconds,
        unix_time.nanoseconds,
    );
    var output = memfmt.Buf.init(allocator);
    defer output.deinit();
    output.print("<{d}>", .{priority}) catch return nz_net.err.Error.OutOfMemory;
    date_time.formatSyslogTimestamp(output.w()) catch
        return nz_net.err.Error.OutOfMemory;
    output.writeAll(" ") catch return nz_net.err.Error.OutOfMemory;
    output.writeAll(source_text) catch return nz_net.err.Error.OutOfMemory;
    output.writeAll(" Hello ") catch return nz_net.err.Error.OutOfMemory;
    output.print("{d} {d}", .{
        unix_time.seconds,
        unix_time.nanoseconds,
    }) catch return nz_net.err.Error.OutOfMemory;
    return output.toOwned() catch return nz_net.err.Error.OutOfMemory;
}

fn buildTcpSample(
    allocator: std.mem.Allocator,
    base_ip: Ipv4Packet,
    info: SampleInfo,
    sample: Sample,
    random: anytype,
) nz_net.err.Error![]u8 {
    const sequence_number = 1 + (random.nextU32() % std.math.maxInt(u32));
    const acknowledgement_number: u32 = switch (sample) {
        .tcp_syn => 0,
        .tcp_syn_ack, .tcp_ack => nextEphemeralPort(random),
        else => return nz_net.err.Error.InvalidParameter,
    };
    const tcp = TcpHeader{
        .source_port = info.source_port,
        .destination_port = info.destination_port,
        .sequence_number = sequence_number,
        .acknowledgement_number = acknowledgement_number,
        .data_offset = null,
        .reserved1 = false,
        .reserved2 = false,
        .reserved3 = false,
        .reserved4 = false,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = sample == .tcp_syn or sample == .tcp_syn_ack,
        .rst = false,
        .psh = false,
        .ack = sample == .tcp_syn_ack or sample == .tcp_ack,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const payload: []const u8 = if (sample == .tcp_ack) hello_payload else &.{};
    const segment = try tcp.encodeWithIpv4Pseudo(
        allocator,
        info.ipv4_source,
        info.ipv4_destination,
        .tcp,
        payload,
    );
    defer allocator.free(segment);
    return encodeIpv4(allocator, base_ip, .tcp, segment);
}

fn buildIcmpPing(
    allocator: std.mem.Allocator,
    base_ip: Ipv4Packet,
    random: anytype,
) nz_net.err.Error![]u8 {
    var icmp = Icmp4Packet.initDefault(.echo_request, random);
    icmp.message.echo.data = hello_payload;
    const bytes = try icmp.encode(allocator);
    defer allocator.free(bytes);
    return encodeIpv4(allocator, base_ip, .icmp, bytes);
}

fn encodeIpv4(
    allocator: std.mem.Allocator,
    base_ip: Ipv4Packet,
    protocol: Ipv4Protocol,
    payload: []const u8,
) nz_net.err.Error![]u8 {
    var header = base_ip;
    header.protocol = protocol;
    header.header_checksum = null;
    header.total_length = null;
    header.internet_header_length = null;
    return header.encodeWithPayload(allocator, payload);
}
