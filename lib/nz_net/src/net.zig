//! 网络地址与本机配置。
//!
//! 对照 `spec/netwib/net-addr.md`、`net-device.md`、`net-conf.md`。

const std = @import("std");

pub const ip = @import("net/ip.zig");
pub const ethernet = @import("net/ethernet.zig");
pub const device = @import("net/device.zig");
pub const port_set = @import("net/port_set.zig");
pub const ip_set = @import("net/ip_set.zig");
pub const conf = @import("net/conf.zig");
pub const system_inventory = @import("net/system_inventory.zig");
pub const sniff = @import("net/sniff.zig");
pub const spoof = @import("net/spoof.zig");
pub const sock = @import("net/sock.zig");
pub const dhcp = @import("net/dhcp.zig");
pub const snmp = @import("net/snmp.zig");
pub const telnet = @import("net/telnet.zig");
pub const ftp = @import("net/ftp.zig");
pub const ftp_server = @import("net/ftp_server.zig");
pub const tftp = @import("net/tftp.zig");
pub const tftp_server = @import("net/tftp_server.zig");
pub const http = @import("net/http.zig");
pub const http_server = @import("net/http_server.zig");
pub const smtp = @import("net/smtp.zig");
pub const smtp_server = @import("net/smtp_server.zig");
pub const nntp = @import("net/nntp.zig");
pub const irc = @import("net/irc.zig");
pub const perf = @import("net/perf.zig");
pub const remadm = @import("net/remadm.zig");
pub const url_download = @import("net/url_download.zig");
pub const smb = @import("net/smb.zig");
pub const smb_server = @import("net/smb_server.zig");
pub const spider = @import("net/spider.zig");
pub const spider_pipeline = @import("net/spider_pipeline.zig");

comptime {
    // 锚定：平台相关模块（真后端按 comptime 平台分支引用）的纯逻辑测试
    // 须全平台收集执行（见 05-zig 规则「测试收集陷阱」）。
    _ = @import("net/af_packet.zig");
    _ = @import("net/bpf.zig");
    _ = @import("net/sniff.zig");
    _ = @import("net/spoof.zig");
    _ = @import("net/sock.zig");
    _ = @import("net/dhcp.zig");
    _ = @import("net/snmp.zig");
    _ = @import("net/telnet.zig");
    _ = @import("net/ftp.zig");
    _ = @import("net/ftp_server.zig");
    _ = @import("net/tftp.zig");
    _ = @import("net/tftp_server.zig");
    _ = @import("net/http.zig");
    _ = @import("net/http_server.zig");
    _ = @import("net/smtp.zig");
    _ = @import("net/smtp_server.zig");
    _ = @import("net/nntp.zig");
    _ = @import("net/irc.zig");
    _ = @import("net/perf.zig");
    _ = @import("net/remadm.zig");
    _ = @import("net/url_download.zig");
    _ = @import("net/smb.zig");
    _ = @import("net/smb_server.zig");
    _ = @import("net/spider_pipeline.zig");
}

pub const IpAddress = ip.IpAddress;
pub const Ipv4Address = ip.Ipv4Address;
pub const Ipv6Address = ip.Ipv6Address;
pub const EthernetAddress = ethernet.EthernetAddress;
pub const EthernetAddressSet = ethernet.EthernetAddressSet;
pub const HardwareType = device.HardwareType;
pub const Device = device.Device;
pub const FakeDeviceInventory = device.FakeDeviceInventory;
pub const PortSet = port_set.PortSet;
pub const IpAddressSet = ip_set.IpAddressSet;
pub const IpAddressRange = ip_set.IpAddressRange;
pub const IpOnDevice = conf.IpOnDevice;
pub const ArpEntry = conf.ArpEntry;
pub const RouteSource = conf.RouteSource;
pub const Route = conf.Route;
pub const Reachability = conf.Reachability;
pub const FakeLocalConfiguration = conf.FakeLocalConfiguration;
pub const SystemLocalConfiguration = system_inventory.SystemLocalConfiguration;
pub const SpiderConfig = spider.SpiderConfig;
pub const SockInfo = sock.SockInfo;
pub const UdpClient = sock.UdpClient;
pub const FakeUdpClient = sock.FakeUdpClient;
pub const UdpServer = sock.UdpServer;
pub const FakeUdpServer = sock.FakeUdpServer;
pub const TcpClient = sock.TcpClient;
pub const FakeTcpClient = sock.FakeTcpClient;
pub const TcpServer = sock.TcpServer;
pub const FakeTcpConnection = sock.FakeTcpConnection;
pub const FakeTcpServer = sock.FakeTcpServer;
pub const LineReadResult = sock.LineReadResult;
pub const TcpLineReader = sock.TcpLineReader;
pub const SystemHostResolver = @import("net/host.zig").SystemHostResolver;
pub const FakeHostResolver = @import("net/host.zig").FakeHostResolver;
pub const ReverseResolution = @import("net/host.zig").ReverseResolution;
pub const localToUrl = spider.localToUrl;
pub const urlToLocal = spider.urlToLocal;

test {
    std.testing.refAllDecls(@This());
    _ = @import("net/ip.zig");
    _ = @import("net/ethernet.zig");
    _ = @import("net/device.zig");
    _ = @import("net/port_set.zig");
    _ = @import("net/ip_set.zig");
    _ = @import("net/conf.zig");
    _ = @import("net/system_inventory.zig");
    _ = @import("net/host.zig");
    _ = @import("net/ftp.zig");
    _ = @import("net/dhcp.zig");
    _ = @import("net/snmp.zig");
    _ = @import("net/ftp_server.zig");
    _ = @import("net/tftp.zig");
    _ = @import("net/tftp_server.zig");
    _ = @import("net/http.zig");
    _ = @import("net/http_server.zig");
    _ = @import("net/smtp.zig");
    _ = @import("net/smtp_server.zig");
    _ = @import("net/nntp.zig");
    _ = @import("net/irc.zig");
    _ = @import("net/perf.zig");
    _ = @import("net/remadm.zig");
    _ = @import("net/url_download.zig");
    _ = @import("net/smb_server.zig");
    _ = @import("net/spider.zig");
    _ = @import("net/spider_pipeline.zig");
}
