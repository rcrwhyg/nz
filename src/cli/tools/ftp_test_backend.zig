//! FTP CLI 测试用假主动/被动数据通道后端。

const nz_net = @import("nz_net");

const client_socket = nz_net.net.sock;
const ftp = nz_net.net.ftp;
const IpAddress = nz_net.net.ip.IpAddress;
const FakeTcpClient = client_socket.FakeTcpClient;

/// 假主动模式监听器。
pub const FakeActiveListener = struct {
    client: *FakeTcpClient,
    local_port: u16,
    closed: bool = false,

    /// 返回固定测试端口。
    pub fn localPort(self: *const FakeActiveListener) u16 {
        return self.local_port;
    }

    /// 返回预置的数据连接。
    pub fn accept(self: *FakeActiveListener) ftp.Error!*FakeTcpClient {
        return self.client;
    }

    /// 标记监听器关闭。
    pub fn close(self: *FakeActiveListener) void {
        self.closed = true;
    }
};

/// 记录端点并返回预置数据连接的假后端。
pub const FakeDataBackend = struct {
    /// 被动模式返回的数据连接。
    passive_client: ?*FakeTcpClient = null,
    /// 递归操作按序使用的被动数据连接。
    passive_clients: []const *FakeTcpClient = &.{},
    /// 下一个被动连接索引。
    passive_index: usize = 0,
    /// 主动模式接受的数据连接。
    active_client: ?*FakeTcpClient = null,
    /// 主动模式固定端口。
    active_port: u16 = 50_000,
    /// 最近一次被动端点。
    passive_endpoint: ?ftp.DataEndpoint = null,
    /// 最近一次主动本地 IP。
    active_local_ip: ?IpAddress = null,

    /// 返回预置被动数据连接。
    pub fn connectPassive(
        self: *FakeDataBackend,
        endpoint: ftp.DataEndpoint,
    ) ftp.Error!*FakeTcpClient {
        self.passive_endpoint = endpoint;
        if (self.passive_clients.len != 0) {
            if (self.passive_index >= self.passive_clients.len) {
                return error.Channel;
            }
            const client = self.passive_clients[self.passive_index];
            self.passive_index += 1;
            return client;
        }
        return self.passive_client orelse error.Channel;
    }

    /// 构造预置主动监听器。
    pub fn openActive(
        self: *FakeDataBackend,
        local_ip: IpAddress,
    ) ftp.Error!FakeActiveListener {
        self.active_local_ip = local_ip;
        return .{
            .client = self.active_client orelse return error.Channel,
            .local_port = self.active_port,
        };
    }
};
