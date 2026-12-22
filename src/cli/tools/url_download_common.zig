//! URL 下载工具（136/175/182）共用的目标解析、DNS 与 FTP 控制连接辅助。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const client_socket = nz_net.net.sock;
const url_download = nz_net.net.url_download;

/// URL 下载辅助层失败集合。
pub const Error = error{
    OutOfMemory,
    Parse,
    NotImplemented,
    Channel,
};

/// 解析 URL 下载目标并映射为 CLI 结构化失败。
pub fn parseTarget(
    ctx: *RunCtx,
    uri: []const u8,
    failure: ?*Fail,
) Error!url_download.Target {
    return url_download.parseTarget(
        ctx.allocator,
        uri,
    ) catch |target_error| switch (target_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "uri", uri);
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "URL scheme");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "URL parse");
            return error.Channel;
        },
    };
}

/// 解析下载目标主机名。
pub fn resolveHost(
    resolver: anytype,
    host: []const u8,
    failure: ?*Fail,
) Error!IpAddress {
    return resolver.resolveFirstIp(host) catch |resolve_error| switch (resolve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "uri host", host);
            return error.Parse;
        },
        else => {
            setOperationFailure(failure, "URL DNS resolve");
            return error.Channel;
        },
    };
}

/// 建立真实 FTP 控制 TCP 连接。
pub fn openControl(
    ctx: *RunCtx,
    destination_ip: IpAddress,
    destination_port: u16,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    return client_socket.openTcpClient(
        ctx.io,
        .{
            .socket_type = .tcp_client,
            .init_mode = .real_easy,
            .remote_ip = destination_ip,
            .remote_port = destination_port,
            .address_family = addressFamily(destination_ip),
        },
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "FTP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "TCP FTP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "FTP TCP connect");
            return error.Channel;
        },
    };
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

/// 记录不支持能力。
pub fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject } };
}

/// 记录操作失败。
pub fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn addressFamily(address: IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}
