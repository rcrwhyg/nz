//! FTP CLI 工具共用参数、配置与真实数据通道适配。
//!
//! 集中承载工具 111–117/174 共用的控制端字段、主动/被动数据监听，
//! 避免各工具复制协议连接与失败映射。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const ftp = nz_net.net.ftp;

/// FTP CLI 工具共用失败集合。
pub const Error = ftp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 终端输出失败。
    Output,
};

/// FTP 客户工具共用字段。
pub const Options = struct {
    /// FTP 服务器地址。
    destination_ip: IpAddress,
    /// 控制端口。
    destination_port: u16,
    /// 可选本地源 IP（首期显式拒绝）。
    source_ip: ?IpAddress,
    /// 本地源端口（首期仅允许 0）。
    source_port: u16,
    /// 可选虚拟设备。
    device: ?[]const u8,
    /// 可选虚拟源 Ethernet。
    source_ethernet: ?EthernetAddress,
    /// 可选虚拟目的 Ethernet。
    destination_ethernet: ?EthernetAddress,
    /// IPv4 选项。
    ip4_options: []const u8,
    /// IPv6 扩展头。
    ip6_extensions: []const u8,
    /// 登录用户名。
    user: []const u8,
    /// 登录密码。
    password: []const u8,
    /// 是否使用被动模式。
    passive: bool,
    /// 超时毫秒数。
    timeout_ms: u32,
};

/// 从已解析公共参数构造 FTP 配置字段。
pub fn parseBaseOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!Options {
    const destination_text = values.getString('i').?;
    const destination_ip = IpAddress.parse(destination_text) catch {
        setInvalid(failure, "dst-ip", destination_text);
        return Error.Parse;
    };
    const destination_port = try parsePortOption(
        values,
        'p',
        "dst-port",
        ftp.default_port,
        failure,
    );
    const source_port = try parsePortOption(
        values,
        'P',
        "src-port",
        0,
        failure,
    );
    const source_ip = try parseOptionalIp(
        values,
        'I',
        "src-ip",
        failure,
    );
    const source_ethernet = try parseOptionalEthernet(
        values,
        'E',
        "src-eth",
        failure,
    );
    const destination_ethernet = try parseOptionalEthernet(
        values,
        'e',
        "dst-eth",
        failure,
    );

    return .{
        .destination_ip = destination_ip,
        .destination_port = destination_port,
        .source_ip = source_ip,
        .source_port = source_port,
        .device = optionalNonEmpty(values.getString('d')),
        .source_ethernet = source_ethernet,
        .destination_ethernet = destination_ethernet,
        .ip4_options = values.getString('o') orelse "",
        .ip6_extensions = values.getString('O') orelse "",
        .user = values.getString('u') orelse ftp.default_user,
        .password = values.getString('a') orelse ftp.default_password,
        .passive = values.getBool('V') orelse false,
        .timeout_ms = values.getU32('T') orelse ftp.default_timeout_ms,
    };
}

/// 校验首期支持的 TCP 通道能力。
pub fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return Error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return Error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return Error.NotImplemented;
    }
}

/// 构造真实 FTP 控制连接描述。
pub fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_client,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .address_family = addressFamily(options.destination_ip),
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

/// 打开真实 FTP 控制 TCP 连接。
pub fn openControl(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    return client_socket.openTcpClient(
        ctx.io,
        buildSockInfo(options),
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return Error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP client");
            return Error.NotImplemented;
        },
        else => {
            setOpenFailure(failure, "TCP FTP control socket", null);
            return Error.Channel;
        },
    };
}

/// 构造 FTP 会话配置。
pub fn buildConfig(options: Options) ftp.Config {
    return .{
        .destination_ip = options.destination_ip,
        .destination_port = options.destination_port,
        .user = options.user,
        .password = options.password,
        .passive = options.passive,
        .timeout_ms = options.timeout_ms,
    };
}

/// 映射 FTP 错误为 CLI 结构化失败。
pub fn failFtp(
    value: ftp.Error,
    failure: ?*Fail,
    operation: []const u8,
) Error {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, operation);
            return Error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, operation);
            return Error.Protocol;
        },
        error.Authentication => {
            setOperationFailure(failure, "FTP authentication");
            return Error.Authentication;
        },
        error.NotFound => {
            setOperationFailure(failure, "FTP file not found");
            return Error.NotFound;
        },
        error.CommandFailed => {
            setOperationFailure(failure, operation);
            return Error.CommandFailed;
        },
        error.Timeout => {
            setOperationFailure(failure, "FTP timeout");
            return Error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "FTP channel");
            return Error.Channel;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "FTP client");
            return Error.NotImplemented;
        },
        error.FileIo => {
            setOperationFailure(failure, "FTP local file I/O");
            return Error.FileIo;
        },
    }
}

/// 真实主动/被动数据通道后端。
pub const RealDataBackend = struct {
    io: std.Io,
    passive_client: client_socket.TcpClient = undefined,

    /// 连接服务器在 PASV/EPSV 中返回的数据端点。
    pub fn connectPassive(
        self: *RealDataBackend,
        endpoint: ftp.DataEndpoint,
    ) ftp.Error!*client_socket.TcpClient {
        self.passive_client = client_socket.openTcpClient(
            self.io,
            .{
                .socket_type = .tcp_client,
                .init_mode = .real_easy,
                .remote_ip = endpoint.ip,
                .remote_port = endpoint.port,
                .address_family = addressFamily(endpoint.ip),
            },
        ) catch |open_error| return mapSocketError(open_error);
        return &self.passive_client;
    }

    /// 打开主动模式临时数据监听器。
    pub fn openActive(
        self: *RealDataBackend,
        local_ip: IpAddress,
    ) ftp.Error!RealActiveListener {
        const server = client_socket.openTcpServer(
            self.io,
            .{
                .socket_type = .tcp_server,
                .init_mode = .real_easy,
                .local_ip = local_ip,
                .local_port = 0,
                .address_family = addressFamily(local_ip),
            },
        ) catch |open_error| return mapSocketError(open_error);
        return .{ .server = server };
    }
};

/// 真实主动模式临时监听器。
pub const RealActiveListener = struct {
    server: client_socket.TcpServer,
    accepted: client_socket.TcpClient = undefined,
    has_accepted: bool = false,

    /// 实际绑定端口。
    pub fn localPort(self: *const RealActiveListener) u16 {
        return self.server.localPort();
    }

    /// 接受 FTP 服务器主动建立的数据连接。
    pub fn accept(
        self: *RealActiveListener,
    ) ftp.Error!*client_socket.TcpClient {
        self.accepted = self.server.accept() catch |accept_error|
            return mapSocketError(accept_error);
        self.has_accepted = true;
        return &self.accepted;
    }

    /// 关闭已接受连接与监听器。
    pub fn close(self: *RealActiveListener) void {
        if (self.has_accepted) self.accepted.close();
        self.server.close();
    }
};

fn addressFamily(address: IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}

fn mapSocketError(value: anyerror) ftp.Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.InvalidParameter) return error.InvalidParameter;
    if (value == error.NotImplemented) return error.NotImplemented;
    return error.Channel;
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) Error!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return Error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return Error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return Error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

/// 写入 not-implemented 失败负载。
pub fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

/// 写入打开失败负载。
pub fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

/// 写入操作失败负载。
pub fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
