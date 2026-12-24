//! TFTP 服务端 CLI 测试用的假传输端口后端。

const nz_net = @import("nz_net");

const IpAddress = nz_net.net.ip.IpAddress;
const client_socket = nz_net.net.sock;
const tftp_server = nz_net.net.tftp_server;
const FakeUdpServer = client_socket.FakeUdpServer;

/// 按序交付预置传输端口的假 TFTP 服务端后端。
pub const FakeTftpServerBackend = struct {
    /// 与真实服务端兼容的临时端口类型。
    pub const Transfer = FakeUdpServer;

    /// 每个请求依次使用的临时端口。
    transfers: []const *FakeUdpServer = &.{},
    /// 下一个传输端口索引。
    index: usize = 0,

    /// 返回下一个预置临时端口。
    pub fn openTransfer(
        self: *FakeTftpServerBackend,
        peer_ip: IpAddress,
    ) tftp_server.Error!*FakeUdpServer {
        _ = peer_ip;
        if (self.index >= self.transfers.len) return error.Channel;
        const transfer = self.transfers[self.index];
        self.index += 1;
        return transfer;
    }
};
