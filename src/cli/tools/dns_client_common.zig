//! DNS 客户工具（102/103）共用的套接字参数、打开与错误映射。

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

/// DNS 默认端口。
pub const default_port: u16 = 53;
/// DNS 默认等待时间（毫秒）。
pub const default_timeout_ms: u32 = 60_000;

/// DNS 客户工具失败集合。
pub const Error = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// 通道打开、发送或接收失败。
    Channel,
    /// 在时限内未收到匹配 DNS ID 的应答。
    Timeout,
    /// DNS 报文或应答格式错误。
    Protocol,
    /// 输出失败。
    Output,
} || error{OutOfMemory};

/// DNS 客户套接字与传输公共参数。
pub const ClientOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    tcp: bool,
    timeout_ms: u32,
};

/// 从已解析参数构造 DNS 客户公共选项。
pub fn parseClientOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!ClientOptions {
    const destination_text = values.getString('i').?;
    const destination_ip = IpAddress.parse(destination_text) catch {
        setInvalid(failure, "dst-ip", destination_text);
        return error.Parse;
    };
    return .{
        .destination_ip = destination_ip,
        .destination_port = try parsePortOption(
            values,
            'p',
            "dst-port",
            default_port,
            failure,
        ),
        .source_ip = try parseOptionalIp(values, 'I', "src-ip", failure),
        .source_port = try parsePortOption(
            values,
            'P',
            "src-port",
            0,
            failure,
        ),
        .device = optionalNonEmpty(values.getString('d')),
        .source_ethernet = try parseOptionalEthernet(
            values,
            'E',
            "src-eth",
            failure,
        ),
        .destination_ethernet = try parseOptionalEthernet(
            values,
            'e',
            "dst-eth",
            failure,
        ),
        .ip4_options = values.getString('o') orelse "",
        .ip6_extensions = values.getString('O') orelse "",
        .tcp = values.getBool('C') orelse false,
        .timeout_ms = values.getU32('T') orelse default_timeout_ms,
    };
}

/// 校验首期真实套接字支持范围。
pub fn ensureTransportSupported(
    options: ClientOptions,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual DNS client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "DNS IP options");
        return error.NotImplemented;
    }
    if (options.tcp and
        (options.source_ip != null or options.source_port != 0))
    {
        setNotImplemented(failure, "TCP local binding");
        return error.NotImplemented;
    }
}

/// 打开真实 UDP DNS 客户端。
pub fn openUdp(
    ctx: *RunCtx,
    options: ClientOptions,
    failure: ?*Fail,
) Error!client_socket.UdpClient {
    return client_socket.openUdpClient(
        ctx.io,
        buildSockInfo(options, .udp_client),
    ) catch |open_error| mapOpenError(
        open_error,
        "UDP DNS client",
        failure,
    );
}

/// 打开真实 TCP DNS 客户端。
pub fn openTcp(
    ctx: *RunCtx,
    options: ClientOptions,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    return client_socket.openTcpClient(
        ctx.io,
        buildSockInfo(options, .tcp_client),
    ) catch |open_error| mapOpenError(
        open_error,
        "TCP DNS client",
        failure,
    );
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    subject: []const u8,
    failure: ?*Fail,
) Error {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "DNS endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, subject);
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, subject);
            return error.Channel;
        },
    };
}

fn buildSockInfo(
    options: ClientOptions,
    socket_type: client_socket.SocketType,
) SockInfo {
    return .{
        .socket_type = socket_type,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

/// 映射查询层 `err.Error` 到 DNS CLI 失败。
pub fn mapQueryError(
    value: nz_net.err.Error,
    operation: []const u8,
    failure: ?*Fail,
) Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, operation);
            return error.NotImplemented;
        },
        error.DataEnded => {
            setOperationFailure(failure, operation);
            return error.Timeout;
        },
        error.InvalidParameter => {
            setOperationFailure(failure, operation);
            return error.Protocol;
        },
        else => {
            setOperationFailure(failure, operation);
            return error.Channel;
        },
    };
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
        return error.Parse;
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
        return error.Parse;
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
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

/// 记录参数非法。
pub fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

/// 记录未实现能力。
pub fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

/// 记录操作失败。
pub fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
