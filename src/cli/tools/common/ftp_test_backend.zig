//! FTP CLI 测试用假主动/被动数据通道后端。

const nz_net = @import("nz_net");

const client_socket = nz_net.net.sock;
const ftp = nz_net.net.ftp;
const ftp_server = nz_net.net.ftp_server;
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

/// 假 FTP 服务端数据通道后端；按序交付被动连接或返回主动连接。
pub const FakeFtpServerBackend = struct {
    /// 与服务端会话兼容的数据连接类型。
    pub const DataConnection = FakeTcpClient;

    /// PASV/EPSV 返回的固定端口。
    passive_port: u16 = 50_000,
    /// 被动传输按序使用的数据连接。
    passive_clients: []const *FakeTcpClient = &.{},
    /// 下一个被动连接索引。
    passive_index: usize = 0,
    /// PORT/EPRT 主动连接成功时返回的数据连接。
    active_client: ?*FakeTcpClient = null,
    /// 强制 PORT/EPRT 连接失败。
    active_connect_fails: bool = false,
    /// 最近一次主动连接目标 IP。
    active_remote_ip: ?IpAddress = null,
    /// 最近一次主动连接目标端口。
    active_remote_port: u16 = 0,
    /// 最近一次被动监听使用的本地 IP。
    passive_local_ip: ?IpAddress = null,
    pending_passive: bool = false,
    active_ready: bool = false,
    current: ?*FakeTcpClient = null,

    /// 模拟打开被动监听。
    pub fn openPassive(
        self: *FakeFtpServerBackend,
        local_ip: ?IpAddress,
    ) ftp_server.Error!u16 {
        self.closeData();
        self.passive_local_ip = local_ip;
        self.pending_passive = true;
        return self.passive_port;
    }

    /// 模拟接受被动数据连接。
    pub fn acceptPassive(
        self: *FakeFtpServerBackend,
    ) ftp_server.Error!*FakeTcpClient {
        if (!self.pending_passive or
            self.passive_index >= self.passive_clients.len)
        {
            return error.Channel;
        }
        const client = self.passive_clients[self.passive_index];
        self.passive_index += 1;
        self.current = client;
        self.pending_passive = false;
        return client;
    }

    /// 模拟 PORT/EPRT 主动连接。
    pub fn openActive(
        self: *FakeFtpServerBackend,
        remote_ip: IpAddress,
        remote_port: u16,
    ) ftp_server.Error!void {
        self.closeData();
        self.active_remote_ip = remote_ip;
        self.active_remote_port = remote_port;
        if (self.active_connect_fails) return error.Channel;
        self.current = self.active_client orelse return error.Channel;
        self.active_ready = true;
    }

    /// 返回已建立的主动连接。
    pub fn activeData(
        self: *FakeFtpServerBackend,
    ) ftp_server.Error!*FakeTcpClient {
        if (!self.active_ready) return error.Channel;
        return self.current orelse error.Channel;
    }

    /// 关闭或解除当前数据连接。
    pub fn closeData(self: *FakeFtpServerBackend) void {
        if (self.current) |client| {
            if (!client.closed) client.close();
        }
        self.current = null;
        self.pending_passive = false;
        self.active_ready = false;
    }
};
