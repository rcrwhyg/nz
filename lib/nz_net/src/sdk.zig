//! `nz_net` 公共测试 SDK：假后端、虚拟输入与 golden 断言。

const std = @import("std");
const pkt = @import("pkt.zig");
const device = @import("net/device.zig");
const conf = @import("net/conf.zig");
const host = @import("net/host.zig");
const sniff = @import("net/sniff.zig");
const spoof = @import("net/spoof.zig");
const sock = @import("net/sock.zig");
const dhcp = @import("net/dhcp.zig");
const bpf_filter = @import("net/bpf_filter.zig");

/// 公共类型化协议对象。
pub const packet = struct {
    /// Ethernet 头。
    pub const Ethernet = pkt.EthernetFrame;
    /// IPv4 头。
    pub const Ipv4 = pkt.Ipv4Packet;
    /// IPv6 头。
    pub const Ipv6 = pkt.Ipv6Packet;
    /// TCP 头。
    pub const Tcp = pkt.TcpHeader;
    /// UDP 头与载荷。
    pub const Udp = pkt.UdpDatagram;
    /// 最小 Ethernet+IPv4+UDP 组合。
    pub const EthernetIpv4Udp = pkt.EthernetIpv4Udp;
};

/// BPF 过滤器公共类型与确定性编译入口。
pub const filter = struct {
    /// 编译后的过滤器程序。
    pub const Program = bpf_filter.Program;

    /// 编译 BPF 子集表达式。
    pub fn compile(allocator: std.mem.Allocator, expression: []const u8) !Program {
        return bpf_filter.compile(allocator, expression);
    }

    /// 判断一帧是否匹配。
    pub fn matches(program: *const Program, frame: []const u8) bool {
        return bpf_filter.matches(program, frame);
    }
};

/// 测试用假网络后端集合；不访问真实网卡、系统配置或外部网络。
pub const fake = struct {
    /// 假网卡表。
    pub const DeviceInventory = device.FakeDeviceInventory;
    /// 假本机配置四表。
    pub const LocalConfiguration = conf.FakeLocalConfiguration;
    /// 假主机解析器。
    pub const HostResolver = host.FakeHostResolver;
    /// 假嗅探通道。
    pub const Sniff = sniff.FakeSniff;
    /// 假发包通道。
    pub const Spoof = spoof.FakeSpoof;
    /// 假 UDP 客户端。
    pub const UdpClient = sock.FakeUdpClient;
    /// 假 UDP 服务端。
    pub const UdpServer = sock.FakeUdpServer;
    /// 假 TCP 客户端。
    pub const TcpClient = sock.FakeTcpClient;
    /// 假 TCP 服务端。
    pub const TcpServer = sock.FakeTcpServer;
    /// 假 TCP 连接。
    pub const TcpConnection = sock.FakeTcpConnection;
    /// 假 DHCP 传输。
    pub const DhcpTransport = dhcp.FakeTransport;
};

/// golden 向量与确定性断言。
pub const golden = struct {
    /// 比较完整字节序列并在差异处失败。
    pub fn expectBytesEqual(expected: []const u8, actual: []const u8) !void {
        try std.testing.expectEqualSlices(u8, expected, actual);
    }

    /// 构造默认值确定的 Ethernet+IPv4+UDP 样例。
    pub fn sampleEthernetIpv4Udp() pkt.EthernetIpv4Udp {
        return pkt.sampleEthernetIpv4Udp();
    }
};

test "m1_nz_net_sdk_fake_backends" {
    const allocator = std.testing.allocator;

    const devices = try fake.DeviceInventory.sample().listDevices(allocator);
    defer allocator.free(devices);
    try std.testing.expect(devices.len >= 2);

    const frame = try golden.sampleEthernetIpv4Udp().encode(allocator);
    defer allocator.free(frame);
    const decoded = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    defer allocator.free(@constCast(decoded.stack.udp.payload));
    try golden.expectBytesEqual("hello", decoded.stack.udp.payload);

    var program = try filter.compile(allocator, "host 192.168.1.20");
    defer program.deinit();
    try std.testing.expect(filter.matches(&program, frame));

    var capture = fake.Sniff.fromFrames(&.{frame});
    defer capture.close();
    var buffer: [256]u8 = undefined;
    const observed = (try capture.read(&buffer, 0)).?;
    try golden.expectBytesEqual(frame, observed);

    var filtered = try fake.Sniff.withFilter(
        allocator,
        &.{frame},
        .ether,
        "host 192.168.1.20",
    );
    defer filtered.close();
    const filtered_frame = (try filtered.read(&buffer, 0)).?;
    try golden.expectBytesEqual(frame, filtered_frame);

    var sender = fake.Spoof.init(allocator);
    defer sender.deinit();
    try sender.send(frame);
    try golden.expectBytesEqual(frame, sender.sent.items[0]);
}
