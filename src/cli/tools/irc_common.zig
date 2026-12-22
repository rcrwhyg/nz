//! IRC 工具族共用的 TCP 选项、连接、端点与错误映射。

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
const irc = nz_net.net.irc;

/// IRC CLI 工具共用失败集合。
pub const Error = irc.Error || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// 标准输出失败。
    Output,
};

/// IRC 客户连接参数。
pub const ConnectionOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
};

/// 注册 USER 命令使用的本地/远端地址。
pub const Endpoints = struct {
    local: IpAddress,
    remote: IpAddress,
};

/// 从已解析参数提取 IRC 连接配置。
pub fn parseConnectionOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!ConnectionOptions {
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
            irc.default_port,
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
    };
}

/// 校验当前真实 TCP 客户端支持范围。
pub fn ensureTransportSupported(
    options: ConnectionOptions,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual IRC client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "IRC IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "IRC TCP local binding");
        return error.NotImplemented;
    }
}

/// 打开真实 IRC TCP 客户端。
pub fn openTcp(
    ctx: *RunCtx,
    options: ConnectionOptions,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    const info: SockInfo = .{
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
    return client_socket.openTcpClient(ctx.io, info) catch |open_error|
        switch (open_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidParameter => {
                setInvalid(failure, "IRC endpoint", "invalid");
                return error.Parse;
            },
            error.NotImplemented => {
                setNotImplemented(failure, "IRC TCP client");
                return error.NotImplemented;
            },
            else => {
                setOperationFailure(failure, "IRC TCP client");
                return error.Channel;
            },
        };
}

/// 读取注册 USER 所需的本地与远端地址。
pub fn resolveEndpoints(
    client: anytype,
    destination: IpAddress,
    failure: ?*Fail,
) Error!Endpoints {
    const local = client.localIp() orelse {
        setOperationFailure(failure, "IRC local address");
        return error.Channel;
    };
    return .{
        .local = local,
        .remote = client.remoteIp() orelse destination,
    };
}

/// 映射 IRC 会话错误到 CLI 失败。
pub fn failIrc(
    value: irc.Error,
    failure: ?*Fail,
    operation: []const u8,
) Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, operation);
            return error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, operation);
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "IRC timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, operation);
            return error.Channel;
        },
    };
}

/// 记录终端输出失败并返回 `Output`。
pub fn failOutput(failure: ?*Fail) Error {
    setOperationFailure(failure, "IRC output");
    return error.Output;
}

/// 记录 IRC 操作失败。
pub fn setOperationFailure(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = subject };
}

/// 构造工具成功返回的空文本。
pub fn emptyResult(ctx: *RunCtx) Error![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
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
