//! 分层报文编解码。
//!
//! 对照 `spec/netwib/pkt.md` 与 `nz-packet-codec`：未指定高级字段则自动计算；
//! 指定则字面写入。`layer`/`packet` 提供按 DLT 的统一组合编解码。

const std = @import("std");
const err = @import("err.zig");
const ethernet = @import("net/ethernet.zig");
const ip = @import("net/ip.zig");

pub const stack_eth = @import("pkt/ethernet.zig");
pub const stack_ipv4 = @import("pkt/ipv4.zig");
pub const stack_ip4opt = @import("pkt/ip4opt.zig");
pub const stack_udp = @import("pkt/udp.zig");
pub const stack_arp = @import("pkt/arp.zig");
pub const stack_tcp = @import("pkt/tcp.zig");
pub const stack_tcpopt = @import("pkt/tcpopt.zig");
pub const stack_icmp4 = @import("pkt/icmp4.zig");
pub const stack_icmp6 = @import("pkt/icmp6.zig");
pub const stack_icmp6nd = @import("pkt/icmp6nd.zig");
pub const stack_ip6ext = @import("pkt/ip6ext.zig");
pub const stack_ipv6 = @import("pkt/ipv6.zig");
pub const stack_dns = @import("pkt/dns.zig");
pub const stack_tls = @import("pkt/tls.zig");
pub const stack_dnssec = @import("pkt/dnssec.zig");
pub const stack_dot = @import("pkt/dot.zig");
pub const stack_doh = @import("pkt/doh.zig");
pub const stack_ntp = @import("pkt/ntp.zig");
pub const stack_dhcp = @import("pkt/dhcp.zig");
pub const stack_dhcp6 = @import("pkt/dhcp6.zig");
pub const stack_dhcp6_validation = @import("pkt/dhcp6_validation.zig");
pub const stack_dhcp6_machine = @import("pkt/dhcp6_machine.zig");
pub const stack_rtp = @import("pkt/rtp.zig");
pub const stack_multicast_membership = @import("pkt/multicast_membership.zig");
pub const stack_igmp = @import("pkt/igmp.zig");
pub const stack_mld = @import("pkt/mld.zig");
pub const stack_multicast_machine = @import("pkt/multicast_machine.zig");
pub const stack_multicast_router = @import("pkt/multicast_router.zig");
pub const layer = @import("pkt/layer.zig");
pub const packet = @import("pkt/packet.zig");
pub const conv = @import("pkt/conv.zig");
pub const checksum = @import("pkt/checksum.zig");
pub const ipfrag = @import("pkt/ipfrag.zig");
pub const reasm = @import("pkt/reasm.zig");

comptime {
    // 锚定：ARP/TCP/IPv6 编解码测试全平台收集（见 05-zig 规则「测试收集陷阱」）。
    _ = stack_arp;
    _ = stack_ip4opt;
    _ = stack_tcp;
    _ = stack_tcpopt;
    _ = stack_icmp4;
    _ = stack_icmp6;
    _ = stack_icmp6nd;
    _ = stack_ip6ext;
    _ = stack_ipv6;
    _ = stack_dns;
    _ = stack_tls;
    _ = stack_dnssec;
    _ = stack_dot;
    _ = stack_doh;
    _ = stack_ntp;
    _ = stack_dhcp;
    _ = stack_dhcp6;
    _ = stack_dhcp6_validation;
    _ = stack_dhcp6_machine;
    _ = stack_rtp;
    _ = stack_multicast_membership;
    _ = stack_igmp;
    _ = stack_mld;
    _ = stack_multicast_machine;
    _ = stack_multicast_router;
    _ = layer;
    _ = packet;
    _ = conv;
    _ = checksum;
    _ = ipfrag;
    _ = reasm;
}

pub const EthernetFrame = stack_eth.EthernetFrame;
pub const EthernetType = stack_eth.EthernetType;
pub const Ipv4Packet = stack_ipv4.Ipv4Packet;
pub const Ipv4Protocol = stack_ipv4.Ipv4Protocol;
pub const ip4opt = stack_ip4opt;
pub const Ip4Option = stack_ip4opt.Option;
pub const Ip4OptionType = stack_ip4opt.OptionType;
pub const UdpDatagram = stack_udp.UdpDatagram;
pub const ArpPacket = stack_arp.ArpPacket;
pub const ArpOperation = stack_arp.ArpOperation;
pub const TcpHeader = stack_tcp.TcpHeader;
pub const tcpopt = stack_tcpopt;
pub const TcpOption = stack_tcpopt.Option;
pub const TcpOptionType = stack_tcpopt.OptionType;
pub const Icmp4Packet = stack_icmp4.Icmp4Packet;
pub const Icmp4Type = stack_icmp4.Icmp4Type;
pub const Icmp6Packet = stack_icmp6.Icmp6Packet;
pub const Icmp6Type = stack_icmp6.Icmp6Type;
pub const Ipv6Packet = stack_ipv6.Ipv6Packet;
pub const dns = stack_dns;
pub const tls = stack_tls;
pub const dnssec = stack_dnssec;
pub const dot = stack_dot;
pub const doh = stack_doh;
pub const ntp = stack_ntp;
pub const dhcp = stack_dhcp;
pub const dhcp6 = stack_dhcp6;
pub const dhcp6_validation = stack_dhcp6_validation;
pub const dhcp6_machine = stack_dhcp6_machine;
pub const rtp = stack_rtp;
pub const multicast_membership = stack_multicast_membership;
pub const igmp = stack_igmp;
pub const mld = stack_mld;
pub const multicast_machine = stack_multicast_machine;
pub const multicast_router = stack_multicast_router;
pub const DnsHeader = stack_dns.DnsHeader;
pub const DnsQuestion = stack_dns.DnsQuestion;
pub const DecodedQuestion = stack_dns.DecodedQuestion;
pub const DecodedDnsPacket = stack_dns.DecodedPacket;
pub const DnsRecordType = stack_dns.RecordType;
pub const DnsRecordClass = stack_dns.RecordClass;
pub const FixedAnswerOptions = stack_dns.FixedAnswerOptions;
pub const FixedAnswer = stack_dns.FixedAnswer;
pub const DecodedTlsStream = stack_tls.Decoded;
pub const TlsClientHello = stack_tls.ClientHello;
pub const TlsServerHello = stack_tls.ServerHello;
pub const DnssecAlgorithm = stack_dnssec.Algorithm;
pub const DnssecDnskey = stack_dnssec.Dnskey;
pub const DnssecDs = stack_dnssec.Ds;
pub const DnssecRrsig = stack_dnssec.Rrsig;
pub const DnssecNsec3Param = stack_dnssec.Nsec3Param;
pub const NtpHeader = stack_ntp.NtpHeader;
pub const NtpTimestamp = stack_ntp.NtpTimestamp;
pub const locateIpv6UpperLayer = stack_ipv6.locateUpperLayer;
pub const setIpv6UpperProtocol = stack_ipv6.setUpperProtocol;

/// 最小链路栈：Ethernet + IPv4 + UDP。
pub const EthernetIpv4Udp = struct {
    /// 以太网头字段。
    ethernet: EthernetFrame,
    /// IPv4 头字段。
    ipv4: Ipv4Packet,
    /// UDP 头与载荷。
    udp: UdpDatagram,

    /// 编码为线字节；自动填以太网 type、IPv4 ihl/totlen/protocol/checksum、UDP len/checksum。
    ///
    /// 选项过长或字段非法时返回 `err.Error.InvalidParameter`。
    pub fn encode(self: *const EthernetIpv4Udp, allocator: std.mem.Allocator) err.Error![]u8 {
        const udp_bytes = try self.udp.encodeWithIpv4Pseudo(
            allocator,
            self.ipv4.source,
            self.ipv4.destination,
            self.ipv4.protocolOrDefault(.udp),
        );
        defer allocator.free(udp_bytes);

        var ipv4_packet = self.ipv4;
        if (ipv4_packet.protocol == null) ipv4_packet.protocol = .udp;
        const ip_bytes = try ipv4_packet.encodeWithPayload(allocator, udp_bytes);
        defer allocator.free(ip_bytes);

        var ethernet_frame = self.ethernet;
        if (ethernet_frame.ether_type == null) ethernet_frame.ether_type = .ipv4;
        return ethernet_frame.encodeWithPayload(allocator, ip_bytes);
    }

    /// 从线字节解码 Ethernet + IPv4 + UDP。UDP 载荷为分配的拷贝。
    ///
    /// 长度不足、类型不匹配或校验字段非法时返回错误。
    pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) err.Error!DecodedEthernetIpv4Udp {
        const decoded_eth = try EthernetFrame.decode(bytes);
        if (!decoded_eth.frame.resolvedEtherType().eql(.ipv4)) {
            return err.Error.InvalidParameter;
        }
        const decoded_ip = try Ipv4Packet.decode(decoded_eth.payload);
        if (!decoded_ip.packet.resolvedProtocol().eql(.udp)) {
            return err.Error.InvalidParameter;
        }
        const udp = try UdpDatagram.decode(allocator, decoded_ip.payload);
        return .{
            .stack = .{
                .ethernet = decoded_eth.frame,
                .ipv4 = decoded_ip.packet,
                .udp = udp,
            },
        };
    }
};

/// 解码产物：链路栈（UDP 载荷需调用方释放）。
pub const DecodedEthernetIpv4Udp = struct {
    stack: EthernetIpv4Udp,
};

/// 构造最小测试用 Eth+IPv4+UDP（自动字段均未指定）。
pub fn sampleEthernetIpv4Udp() EthernetIpv4Udp {
    return .{
        .ethernet = .{
            .destination = ethernet.EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
            .source = ethernet.EthernetAddress.fromBytes(.{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 }),
            .ether_type = null,
        },
        .ipv4 = .{
            .type_of_service = 0,
            .identification = 0x1234,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 64,
            .protocol = null,
            .header_checksum = null,
            .source = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
            .destination = ip.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
            .options = &[_]u8{},
            .total_length = null,
            .internet_header_length = null,
        },
        .udp = .{
            .source_port = 12345,
            .destination_port = 53,
            .length = null,
            .checksum = null,
            .payload = "hello",
        },
    };
}

test "eth_ip4_udp_roundtrip" {
    const allocator = std.testing.allocator;
    const sample = sampleEthernetIpv4Udp();
    const encoded = try sample.encode(allocator);
    defer allocator.free(encoded);
    const decoded = try EthernetIpv4Udp.decode(allocator, encoded);
    defer allocator.free(@constCast(decoded.stack.udp.payload));
    const reencoded = try decoded.stack.encode(allocator);
    defer allocator.free(reencoded);
    try std.testing.expectEqualSlices(u8, encoded, reencoded);
    try std.testing.expectEqualStrings("hello", decoded.stack.udp.payload);
    try std.testing.expect(decoded.stack.ipv4.source.eql(sample.ipv4.source));
    try std.testing.expectEqual(@as(u16, 12345), decoded.stack.udp.source_port);
}

test "ipv4_literal_checksum_not_recomputed" {
    const allocator = std.testing.allocator;
    var sample = sampleEthernetIpv4Udp();
    sample.ipv4.header_checksum = 0xABCD;
    const encoded = try sample.encode(allocator);
    defer allocator.free(encoded);
    // Ethernet(14) + IPv4 checksum at offset 10..12 within IP header → absolute 24..26
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAB, 0xCD }, encoded[24..26]);
    const header = try Ipv4Packet.decode(encoded[14..]);
    try std.testing.expectEqual(@as(?u16, 0xABCD), header.packet.header_checksum);
}

test "decode_rejects_short_frames_and_wrong_types" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, EthernetIpv4Udp.decode(allocator, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }));
    var sample = sampleEthernetIpv4Udp();
    sample.ethernet.ether_type = .arp;
    const encoded = try sample.encode(allocator);
    defer allocator.free(encoded);
    // 线上 ARP 类型与栈解码期望不符
    try std.testing.expectError(err.Error.InvalidParameter, EthernetIpv4Udp.decode(allocator, encoded));
}
