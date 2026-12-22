//! SMTP 工具族共用的 TCP 选项、连接打开与错误映射。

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
const smtp = nz_net.net.smtp;
const SockInfo = client_socket.SockInfo;

/// SMTP 缺省端口。
pub const default_port: u16 = smtp.default_port;
/// 工具 106/223 缺省超时（毫秒）。
pub const default_timeout_ms: u32 = smtp.default_timeout_ms;
/// 工具 177 探测缺省超时（毫秒）。
pub const probe_timeout_ms: u32 = 60_000;
const max_local_file_bytes: usize = 64 << 20;

/// SMTP 工具族公共失败集合。
pub const Error = smtp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟通道或 IP 选项尚未实现。
    NotImplemented,
    /// 本地正文或附件读取失败。
    FileIo,
};

/// SMTP 客户连接参数。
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
    timeout_ms: u32,
};

/// 从已解析参数提取 SMTP 连接配置。
pub fn parseConnectionOptions(
    values: *const ParsedArgs,
    fallback_timeout_ms: u32,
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
        .timeout_ms = values.getU32('T') orelse fallback_timeout_ms,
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
        setNotImplemented(failure, "virtual SMTP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "SMTP IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "SMTP TCP local binding");
        return error.NotImplemented;
    }
}

/// 打开真实 SMTP TCP 连接。
pub fn openTcp(
    ctx: *RunCtx,
    options: ConnectionOptions,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    return client_socket.openTcpClient(
        ctx.io,
        buildSockInfo(options),
    ) catch |open_error| mapOpenError(
        open_error,
        "SMTP TCP client",
        failure,
    );
}

fn buildSockInfo(options: ConnectionOptions) SockInfo {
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

/// 映射 SMTP 会话错误到 CLI 失败。
pub fn failSmtp(
    value: smtp.Error,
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
            setOperationFailure(failure, "SMTP timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "SMTP channel");
            return error.Channel;
        },
    };
}

/// 通过已打开 TCP 通道发送完整 MIME 邮件。
pub fn sendMessage(
    ctx: *RunCtx,
    options: ConnectionOptions,
    mail_from: []const u8,
    rcpt_to: []const u8,
    message: []const u8,
    client: anytype,
    failure: ?*Fail,
) Error!void {
    var session = smtp.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        .{ .timeout_ms = options.timeout_ms },
    );
    defer session.deinit();
    session.send(mail_from, rcpt_to, message) catch |send_error|
        return failSmtp(send_error, failure, "SMTP send");
}

/// 读取本地正文/附件/转发邮件文件。
pub fn readLocalFile(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) Error![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        path,
        ctx.allocator,
        .limited(max_local_file_bytes),
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "SMTP local file");
            return error.FileIo;
        },
    };
}

/// 取得邮件 Date 头使用的当前 UTC Unix 秒数。
pub fn currentUnixSeconds(ctx: *RunCtx) u32 {
    const value = std.Io.Timestamp.now(ctx.io, .real);
    const seconds = @divFloor(value.nanoseconds, std.time.ns_per_s);
    if (seconds < 0) return 0;
    if (seconds > std.math.maxInt(u32)) {
        return std.math.maxInt(u32);
    }
    return @intCast(seconds);
}

/// 构造工具成功返回的空文本。
pub fn emptyResult(ctx: *RunCtx) Error![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    subject: []const u8,
    failure: ?*Fail,
) Error {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "SMTP endpoint", "invalid");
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
