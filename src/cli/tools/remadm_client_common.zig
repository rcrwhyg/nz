//! remadm 客户端 94–96 共用参数、TCP 连接与会话错误映射。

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
const remadm = nz_net.net.remadm;

/// 客户端公共失败集合。
pub const Error = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 或会话通道失败。
    Channel,
    /// 认证、权限、超时或协议失败。
    Protocol,
    /// 标准输出或本地文件失败。
    Output,
} || error{OutOfMemory};

/// 94–96 共用的套接字与会话参数。
pub const TransportOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    password: []const u8,
    cypher: bool,
    timeout_sec: u32,
};

/// 解析 TCP 目的端点、可选源参数、口令、cypher 与超时。
pub fn parseTransportOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!TransportOptions {
    const destination_text = values.getString('i').?;
    const destination_ip = IpAddress.parse(destination_text) catch {
        setInvalid(failure, "dst-ip", destination_text);
        return error.Parse;
    };
    return .{
        .destination_ip = destination_ip,
        .destination_port = try parseRequiredPortOption(
            values,
            'p',
            "dst-port",
            failure,
        ),
        .source_ip = try parseOptionalIp(
            values,
            'I',
            "src-ip",
            failure,
        ),
        .source_port = try parseOptionalPortOption(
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
        .password = values.getString('w') orelse "netwox",
        .cypher = values.getBool('x') orelse false,
        .timeout_sec = values.getU32('T') orelse 100,
    };
}

/// 校验并打开真实 TCP 客户端。
pub fn openClient(
    ctx: *RunCtx,
    options: TransportOptions,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    try ensureTransportSupported(options, failure);
    const info = buildSockInfo(options);
    return client_socket.openTcpClient(
        ctx.io,
        info,
    ) catch |open_error| mapOpenError(open_error, failure);
}

/// 校验当前 TCP 客户端尚未支持的虚拟/绑定/选项路径。
pub fn ensureTransportSupported(
    options: TransportOptions,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return error.NotImplemented;
    }
}

/// 将命令/文件结果写入指定文件或标准输出。
pub fn writeOutput(
    ctx: *RunCtx,
    dst_file: ?[]const u8,
    output: []const u8,
    failure: ?*Fail,
) Error!void {
    if (dst_file) |path| {
        const file = std.Io.Dir.cwd().createFile(
            ctx.io,
            path,
            .{ .truncate = true },
        ) catch {
            setOperationFailure(failure, "remadm output file");
            return error.Output;
        };
        defer file.close(ctx.io);
        file.writeStreamingAll(ctx.io, output) catch {
            setOperationFailure(failure, "remadm output file");
            return error.Output;
        };
        return;
    }
    ctx.stdout.writeAll(output) catch {
        setOperationFailure(failure, "remadm output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "remadm output");
        return error.Output;
    };
}

/// 将协议错误映射到 CLI 失败集合。
pub fn mapSessionError(
    session_error: remadm.Error,
    failure: ?*Fail,
) Error {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "remadm protocol");
            return error.NotImplemented;
        },
        error.Channel => {
            setOperationFailure(failure, "remadm channel");
            return error.Channel;
        },
        error.Auth => {
            setOperationFailure(failure, "remadm authentication");
            return error.Protocol;
        },
        error.NotAllowed => {
            setOperationFailure(failure, "remadm permission");
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "remadm timeout");
            return error.Protocol;
        },
        error.Protocol => {
            setOperationFailure(failure, "remadm protocol");
            return error.Protocol;
        },
        error.ExecFailed => {
            setOperationFailure(failure, "remadm command");
            return error.Protocol;
        },
        error.FileFailed => {
            setOperationFailure(failure, "remadm file");
            return error.Protocol;
        },
    };
}

fn buildSockInfo(options: TransportOptions) SockInfo {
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
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) Error {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "remadm TCP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "remadm TCP client socket");
            return error.Channel;
        },
    };
}

fn parseRequiredPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!u16 {
    const raw = values.getU32(key).?;
    if (raw == 0 or raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 1-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalPortOption(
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

/// 空串视作未设置。
pub fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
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

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
