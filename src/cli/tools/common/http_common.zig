//! HTTP 客户工具公用的参数、连接、输出与失败映射。
//!
//! 覆盖 HTTP 族 118–124 的代理、认证、User-Agent、headers/body 文件与
//! 屏幕输出流程，避免每个工具复制同一套连接和错误处理。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const http = nz_net.net.http;
const hash = nz_net.dat.hash;

/// HTTP 缺省代理端口。
pub const default_proxy_port: u16 = http.default_proxy_port;
/// HTTP 缺省超时毫秒数。
pub const default_timeout_ms: u32 = http.default_timeout_ms;

/// HTTP 客户工具公共失败集合。
pub const Error = http.Error || error{
    /// 参数解析失败。
    Parse,
    /// 不支持的直连 scheme。
    Unsupported,
    /// 本地输出文件打开失败。
    FileIo,
};

/// 118–124 共用参数。
pub const Options = struct {
    uri: []const u8,
    proxy_ip: ?IpAddress,
    proxy_port: u16,
    proxy_login: []const u8,
    proxy_password: []const u8,
    user_agent: []const u8,
    display_status: bool,
    display_headers: bool,
    file_headers: ?[]const u8,
    timeout_ms: u32,
};

/// 固定请求体与可选 Content-Type。
pub const RequestBody = struct {
    bytes: []const u8,
    content_type: ?[]const u8 = null,
};

/// 响应 body 的显示/文件目标；file 优先于 display。
pub const BodyOutput = struct {
    display: bool = false,
    file: ?[]const u8 = null,
};

/// 从已解析参数提取 HTTP 公共字段。
pub fn parseOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!Options {
    return .{
        .uri = values.getString('u').?,
        .proxy_ip = try parseOptionalIp(
            values,
            'p',
            "proxy-ip",
            failure,
        ),
        .proxy_port = try parsePortOption(
            values,
            'P',
            "proxy-port",
            default_proxy_port,
            failure,
        ),
        .proxy_login = values.getString('l') orelse "",
        .proxy_password = values.getString('L') orelse "",
        .user_agent = if (values.isset('U'))
            values.getString('U').?
        else
            "",
        .display_status = values.getBool('s') orelse false,
        .display_headers = values.getBool('h') orelse false,
        .file_headers = if (values.isset('H'))
            values.getString('H').?
        else
            null,
        .timeout_ms = values.getU32('T') orelse default_timeout_ms,
    };
}

/// 构造 HTTP 客户端配置。
pub fn buildClient(ctx: *RunCtx, options: Options) http.Client {
    return http.Client.init(ctx.allocator, ctx.io, .{
        .timeout_ms = options.timeout_ms,
        .use_proxy = options.proxy_ip != null,
        .proxy_ip = options.proxy_ip,
        .proxy_port = options.proxy_port,
        .proxy_user = options.proxy_login,
        .proxy_password = options.proxy_password,
        .user_agent = options.user_agent,
    });
}

/// 打开真实 TCP 连接并执行请求。
pub fn executeReal(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    body: ?RequestBody,
    body_output: ?BodyOutput,
    failure: ?*Fail,
) Error!void {
    return executeRealInternal(
        ctx,
        options,
        method,
        body,
        null,
        body_output,
        failure,
    );
}

/// 打开真实 TCP 连接并流式发送本地文件作为请求体。
pub fn executeFileReal(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    file: std.Io.File,
    failure: ?*Fail,
) Error!void {
    return executeRealInternal(
        ctx,
        options,
        method,
        null,
        file,
        null,
        failure,
    );
}

fn executeRealInternal(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    body: ?RequestBody,
    upload_file: ?std.Io.File,
    body_output: ?BodyOutput,
    failure: ?*Fail,
) Error!void {
    var client = buildClient(ctx, options);
    var request = prepareRequest(
        ctx,
        &client,
        options,
        method,
        body,
        upload_file,
        failure,
    ) catch |prepare_error| return prepare_error;
    defer request.deinit(ctx.allocator);

    var transport = try openRealTransport(
        ctx,
        &request,
        failure,
    );
    defer transport.close();
    try executeWithTransport(
        ctx,
        options,
        &client,
        &request,
        &transport,
        upload_file,
        body_output,
        failure,
    );
}

/// 打开真实 TCP 连接并流式计算响应 body 摘要。
pub fn executeHashReal(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    alg: hash.HashAlg,
    failure: ?*Fail,
) Error!hash.Digest {
    var client = buildClient(ctx, options);
    var request = prepareRequest(
        ctx,
        &client,
        options,
        method,
        null,
        null,
        failure,
    ) catch |prepare_error| return prepare_error;
    defer request.deinit(ctx.allocator);
    var transport = try openRealTransport(ctx, &request, failure);
    defer transport.close();
    return client.executeHash(
        &transport,
        &request,
        alg,
    ) catch |request_error| failHttp(request_error, failure);
}

/// 执行一次 GET 并只返回 HTTP 状态码（后置 131/132 使用）。
pub fn getStatusReal(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) Error!u16 {
    var client = buildClient(ctx, options);
    var request = prepareRequest(
        ctx,
        &client,
        options,
        .get,
        null,
        null,
        failure,
    ) catch |prepare_error| return prepare_error;
    defer request.deinit(ctx.allocator);
    var transport = try openRealTransport(ctx, &request, failure);
    defer transport.close();
    var response = client.execute(
        &transport,
        &request,
        null,
        null,
    ) catch |request_error| return failHttp(request_error, failure);
    defer response.deinit(ctx.allocator);
    return response.status_code;
}

/// 注入 TCP 通道与解析器执行请求。
pub fn executeWithInjected(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    body: ?RequestBody,
    body_output: ?BodyOutput,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) Error!void {
    return executeInjectedInternal(
        ctx,
        options,
        method,
        body,
        null,
        body_output,
        transport,
        resolver,
        failure,
    );
}

/// 注入 TCP 通道并流式计算响应 body 摘要。
pub fn executeHashInjected(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    alg: hash.HashAlg,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) Error!hash.Digest {
    var client = buildClient(ctx, options);
    var request = try prepareRequest(
        ctx,
        &client,
        options,
        method,
        null,
        null,
        failure,
    );
    defer request.deinit(ctx.allocator);
    _ = try resolveConnectIp(&request, resolver, failure);
    return client.executeHash(
        transport,
        &request,
        alg,
    ) catch |request_error| failHttp(request_error, failure);
}

/// 对真实 HTTP 服务执行 HEAD 并返回 200 响应的 Content-Length。
pub fn loadSizeReal(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) Error!?u32 {
    var client = buildClient(ctx, options);
    var request = prepareRequest(
        ctx,
        &client,
        options,
        .head,
        null,
        null,
        failure,
    ) catch |prepare_error| return prepare_error;
    defer request.deinit(ctx.allocator);
    var transport = try openRealTransport(ctx, &request, failure);
    defer transport.close();
    return executeSizeWithTransport(
        &client,
        &request,
        &transport,
        failure,
    );
}

/// 对注入 HTTP 通道执行 HEAD 并返回 200 响应的 Content-Length。
pub fn loadSizeInjected(
    ctx: *RunCtx,
    options: Options,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) Error!?u32 {
    var client = buildClient(ctx, options);
    var request = try prepareRequest(
        ctx,
        &client,
        options,
        .head,
        null,
        null,
        failure,
    );
    defer request.deinit(ctx.allocator);
    _ = try resolveConnectIp(&request, resolver, failure);
    return executeSizeWithTransport(
        &client,
        &request,
        transport,
        failure,
    );
}

/// 注入 TCP 通道并流式发送本地文件作为请求体。
pub fn executeFileInjected(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    file: std.Io.File,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) Error!void {
    return executeInjectedInternal(
        ctx,
        options,
        method,
        null,
        file,
        null,
        transport,
        resolver,
        failure,
    );
}

fn executeInjectedInternal(
    ctx: *RunCtx,
    options: Options,
    method: http.Method,
    body: ?RequestBody,
    upload_file: ?std.Io.File,
    body_output: ?BodyOutput,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) Error!void {
    var client = buildClient(ctx, options);
    var request = try prepareRequest(
        ctx,
        &client,
        options,
        method,
        body,
        upload_file,
        failure,
    );
    defer request.deinit(ctx.allocator);
    _ = try resolveConnectIp(&request, resolver, failure);
    try executeWithTransport(
        ctx,
        options,
        &client,
        &request,
        transport,
        upload_file,
        body_output,
        failure,
    );
}

fn prepareRequest(
    ctx: *RunCtx,
    client: *http.Client,
    options: Options,
    method: http.Method,
    body: ?RequestBody,
    upload_file: ?std.Io.File,
    failure: ?*Fail,
) Error!http.PreparedRequest {
    if (upload_file) |file| {
        const stat = file.stat(ctx.io) catch {
            setOperationFailure(failure, "HTTP body file");
            return error.FileIo;
        };
        return client.prepareRequestWithContentLength(
            method,
            options.uri,
            stat.size,
            null,
        ) catch |prepare_error| failHttp(prepare_error, failure);
    }
    return client.prepareRequestWithBody(
        method,
        options.uri,
        if (body) |value| value.bytes else null,
        if (body) |value| value.content_type else null,
    ) catch |prepare_error| failHttp(prepare_error, failure);
}

fn openRealTransport(
    ctx: *RunCtx,
    request: *const http.PreparedRequest,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    var resolver = nz_net.net.SystemHostResolver{ .io = ctx.io };
    const connect_ip = try resolveConnectIp(
        request,
        &resolver,
        failure,
    );
    return client_socket.openTcpClient(
        ctx.io,
        .{
            .socket_type = .tcp_client,
            .init_mode = .real_easy,
            .remote_ip = connect_ip,
            .remote_port = request.connect_port,
            .address_family = addressFamily(connect_ip),
        },
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "HTTP TCP endpoint");
            return error.Channel;
        },
        error.NotImplemented => {
            setOperationFailure(failure, "HTTP TCP client");
            return error.Channel;
        },
        else => {
            setOperationFailure(failure, "HTTP TCP connect");
            return error.Channel;
        },
    };
}

fn executeSizeWithTransport(
    client: *http.Client,
    request: *const http.PreparedRequest,
    transport: anytype,
    failure: ?*Fail,
) Error!?u32 {
    var response = client.execute(
        transport,
        request,
        null,
        null,
    ) catch |request_error| return failHttp(request_error, failure);
    defer response.deinit(client.allocator);
    if (response.status_code != 200) return null;
    return response.content_length;
}

fn resolveConnectIp(
    request: *const http.PreparedRequest,
    resolver: anytype,
    failure: ?*Fail,
) Error!IpAddress {
    if (request.use_proxy) {
        return request.proxy_ip orelse {
            setInvalid(failure, "proxy-ip", "required with proxy");
            return error.Parse;
        };
    }
    return resolver.resolveFirstIp(request.connect_host) catch |resolve_error|
        switch (resolve_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setOperationFailure(failure, "HTTP DNS resolve");
                return error.Channel;
            },
        };
}

fn executeWithTransport(
    ctx: *RunCtx,
    options: Options,
    client: *http.Client,
    request: *const http.PreparedRequest,
    transport: anytype,
    upload_file: ?std.Io.File,
    body_output: ?BodyOutput,
    failure: ?*Fail,
) Error!void {
    var header_file: ?std.Io.File = null;
    defer if (header_file) |file| file.close(ctx.io);
    var header_buffer: [4096]u8 = undefined;
    var header_file_writer: std.Io.File.Writer = undefined;
    var header_writer: ?*std.Io.Writer = null;
    if (options.file_headers) |path| {
        header_file = openOutputFile(ctx, path, "HTTP headers file", failure) catch
            return error.FileIo;
        header_file_writer = std.Io.File.Writer.init(
            header_file.?,
            ctx.io,
            &header_buffer,
        );
        header_writer = &header_file_writer.interface;
    } else if (options.display_headers) {
        header_writer = ctx.stdout;
    }

    var body_file: ?std.Io.File = null;
    defer if (body_file) |file| file.close(ctx.io);
    var body_buffer: [4096]u8 = undefined;
    var body_file_writer: std.Io.File.Writer = undefined;
    var body_writer: ?*std.Io.Writer = null;
    if (body_output) |output| {
        if (output.file) |path| {
            body_file = openOutputFile(ctx, path, "HTTP body file", failure) catch
                return error.FileIo;
            body_file_writer = std.Io.File.Writer.init(
                body_file.?,
                ctx.io,
                &body_buffer,
            );
            body_writer = &body_file_writer.interface;
        } else if (output.display) {
            body_writer = ctx.stdout;
        }
    }

    var response = (if (upload_file) |file|
        client.executeWithFile(
            transport,
            request,
            file,
            header_writer,
            body_writer,
        )
    else
        client.execute(
            transport,
            request,
            header_writer,
            body_writer,
        )) catch |request_error| return failHttp(request_error, failure);
    defer response.deinit(ctx.allocator);

    if (header_file != null) {
        header_file_writer.interface.flush() catch {
            setOperationFailure(failure, "HTTP headers output");
            return error.Output;
        };
    }
    if (body_file != null) {
        body_file_writer.interface.flush() catch {
            setOperationFailure(failure, "HTTP body output");
            return error.Output;
        };
    }
    if (options.display_status) {
        ctx.stdout.print("{d}\n", .{response.status_code}) catch {
            setOperationFailure(failure, "HTTP status output");
            return error.Output;
        };
    }
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "HTTP output");
        return error.Output;
    };
}

fn openOutputFile(
    ctx: *RunCtx,
    path: []const u8,
    subject: []const u8,
    failure: ?*Fail,
) error{FileIo}!std.Io.File {
    return std.Io.Dir.cwd().createFile(
        ctx.io,
        path,
        .{ .truncate = true },
    ) catch {
        setOpenFailure(failure, subject, path);
        return error.FileIo;
    };
}

/// 把 `net.http.Error` 映射为 CLI 结构化失败。
pub fn failHttp(
    value: http.Error,
    failure: ?*Fail,
) Error {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "HTTP URI", "invalid");
            return error.Parse;
        },
        error.UnsupportedScheme => {
            setUnsupported(failure, "HTTP URI scheme");
            return error.Unsupported;
        },
        error.Channel => {
            setOperationFailure(failure, "HTTP channel");
            return error.Channel;
        },
        error.Timeout => {
            setOperationFailure(failure, "HTTP timeout");
            return error.Timeout;
        },
        error.Protocol => {
            setOperationFailure(failure, "HTTP protocol");
            return error.Protocol;
        },
        error.FileIo => {
            setOperationFailure(failure, "HTTP body file");
            return error.FileIo;
        },
        error.Output => {
            setOperationFailure(failure, "HTTP output");
            return error.Output;
        },
    }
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

fn addressFamily(address: IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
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

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject } };
}

fn setOpenFailure(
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
