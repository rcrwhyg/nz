//! HTTP/1.0 明文客户端首期能力。
//!
//! 对照 `spec/netwib/proto-http.md`、`modules/http/httpcli*.c` 与
//! `httphdr.c`：生成直连/代理请求、解析状态行与响应头，并按
//! Content-Length 或对端关闭读取 body。传输通道通过 comptime 注入，
//! 测试使用假 TCP 客户端。

const std = @import("std");
const encode = @import("../dat/encode.zig");
const hash = @import("../dat/hash.zig");
const url = @import("../dat/url.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;

/// HTTP 缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 60_000;
/// HTTP 缺省端口。
pub const default_http_port: u16 = 80;
/// HTTP 代理缺省端口。
pub const default_proxy_port: u16 = 3128;

/// HTTP 请求方法。
pub const Method = enum {
    get,
    head,
    post,
    put,
    delete,
    trace,
    options,

    /// 请求行中的方法名。
    pub fn text(self: Method) []const u8 {
        return switch (self) {
            .get => "GET",
            .head => "HEAD",
            .post => "POST",
            .put => "PUT",
            .delete => "DELETE",
            .trace => "TRACE",
            .options => "OPTIONS",
        };
    }
};

/// HTTP 客户端配置（对应 `netwox_httpclictx`）。
pub const Config = struct {
    /// 等待应答或 body 的毫秒数。
    timeout_ms: u32 = default_timeout_ms,
    /// 是否启用 HTTP 代理。
    use_proxy: bool = false,
    /// 代理服务器 IP；启用代理时必填。
    proxy_ip: ?IpAddress = null,
    /// 代理端口。
    proxy_port: u16 = default_proxy_port,
    /// 代理 Basic 认证用户名。
    proxy_user: []const u8 = "",
    /// 代理 Basic 认证密码。
    proxy_password: []const u8 = "",
    /// 仅非空时发送 User-Agent。
    user_agent: []const u8 = "",
};

/// HTTP 客户端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// URL 或配置非法。
    InvalidParameter,
    /// 直连时仅允许 http://。
    UnsupportedScheme,
    /// 底层 TCP 通道失败。
    Channel,
    /// 应答或 body 超时。
    Timeout,
    /// 状态行、头或 body 不符合预期。
    Protocol,
    /// 请求体文件读取失败。
    FileIo,
    /// 输出 writer 失败。
    Output,
};

/// 已准备的 HTTP 请求；调用方用其中的连接目标打开 TCP，再交给 `Client.execute`。
pub const PreparedRequest = struct {
    /// 请求方法。
    method: Method,
    /// 完整请求头（含结尾空行）；当前不含请求体。
    request_bytes: []u8,
    /// 直连时用于解析的主机名；代理模式为空串。
    connect_host: []u8,
    /// 直连目标端口或代理端口。
    connect_port: u16,
    /// 是否经代理。
    use_proxy: bool,
    /// 代理 IP；直连为 null。
    proxy_ip: ?IpAddress,

    /// 释放请求与连接主机。
    pub fn deinit(
        self: *PreparedRequest,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.request_bytes);
        allocator.free(self.connect_host);
        self.* = undefined;
    }
};

/// 解析后的响应元数据。
pub const ResponseInfo = struct {
    /// HTTP 状态码。
    status_code: u16,
    /// 状态行中的消息部分（可空）。
    status_message: []u8,
    /// 首个合法 Content-Length；null 表示读到 EOF。
    content_length: ?u32,
    /// 首个 Location 头。
    location: ?[]u8,
    /// 首个 Content-Type 头。
    content_type: ?[]u8,

    /// 释放拥有的头字段。
    pub fn deinit(
        self: *ResponseInfo,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.status_message);
        if (self.location) |value| allocator.free(value);
        if (self.content_type) |value| allocator.free(value);
        self.* = undefined;
    }
};

/// HTTP 客户端会话。
pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,

    /// 构造会话；不发起网络 I/O。
    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) Client {
        return .{
            .allocator = allocator,
            .io = io,
            .config = config,
        };
    }

    /// 规范化 URI 并构造请求头与连接目标。
    pub fn prepareRequest(
        self: *Client,
        method: Method,
        uri_text: []const u8,
    ) Error!PreparedRequest {
        return self.prepareRequestInternal(
            method,
            uri_text,
            null,
            null,
            null,
        );
    }

    /// 规范化 URI 并构造可带固定请求体的请求。
    pub fn prepareRequestWithBody(
        self: *Client,
        method: Method,
        uri_text: []const u8,
        body: ?[]const u8,
        content_type: ?[]const u8,
    ) Error!PreparedRequest {
        return self.prepareRequestInternal(
            method,
            uri_text,
            if (body) |payload| payload.len else null,
            content_type,
            body,
        );
    }

    /// 仅构造 Content-Length 头，供文件流式请求体随后发送。
    pub fn prepareRequestWithContentLength(
        self: *Client,
        method: Method,
        uri_text: []const u8,
        content_length: ?u64,
        content_type: ?[]const u8,
    ) Error!PreparedRequest {
        return self.prepareRequestInternal(
            method,
            uri_text,
            content_length,
            content_type,
            null,
        );
    }

    fn prepareRequestInternal(
        self: *Client,
        method: Method,
        uri_text: []const u8,
        content_length: ?u64,
        content_type: ?[]const u8,
        body: ?[]const u8,
    ) Error!PreparedRequest {
        if (self.config.use_proxy and self.config.proxy_ip == null) {
            return error.InvalidParameter;
        }
        var parsed = url.parseUri(
            self.allocator,
            uri_text,
        ) catch |parse_error| switch (parse_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => return error.UnsupportedScheme,
            else => return error.InvalidParameter,
        };
        defer parsed.deinit(self.allocator);

        if (!self.config.use_proxy and parsed.scheme != .http) {
            return error.UnsupportedScheme;
        }

        var request: std.ArrayList(u8) = .empty;
        errdefer request.deinit(self.allocator);
        const target = if (self.config.use_proxy)
            parsed.absolute_without_userinfo
        else
            parsed.path_query;
        request.print(
            self.allocator,
            "{s} {s} HTTP/1.0\r\nHost: ",
            .{ method.text(), target },
        ) catch return error.OutOfMemory;
        try appendHostValue(
            self.allocator,
            &request,
            parsed.host,
            parsed.port,
        );
        request.appendSlice(self.allocator, "\r\n") catch
            return error.OutOfMemory;

        if (parsed.user.len != 0 or parsed.password.len != 0) {
            try appendBasicAuthorization(
                self.allocator,
                &request,
                "Authorization",
                parsed.user,
                parsed.password,
            );
        }
        if (self.config.use_proxy and
            (self.config.proxy_user.len != 0 or
                self.config.proxy_password.len != 0))
        {
            try appendBasicAuthorization(
                self.allocator,
                &request,
                "Proxy-Authorization",
                self.config.proxy_user,
                self.config.proxy_password,
            );
        }
        if (self.config.user_agent.len != 0) {
            request.print(
                self.allocator,
                "User-Agent: {s}\r\n",
                .{self.config.user_agent},
            ) catch return error.OutOfMemory;
        }
        if (content_type) |value| {
            request.print(
                self.allocator,
                "Content-Type: {s}\r\n",
                .{value},
            ) catch return error.OutOfMemory;
        }
        if (content_length) |length| {
            request.print(
                self.allocator,
                "Content-Length: {d}\r\n",
                .{length},
            ) catch return error.OutOfMemory;
        }
        request.appendSlice(self.allocator, "\r\n") catch
            return error.OutOfMemory;
        if (body) |payload| {
            request.appendSlice(self.allocator, payload) catch
                return error.OutOfMemory;
        }

        const request_bytes = request.toOwnedSlice(self.allocator) catch
            return error.OutOfMemory;
        errdefer self.allocator.free(request_bytes);
        const connect_host = self.allocator.dupe(
            u8,
            if (self.config.use_proxy) "" else parsed.host,
        ) catch return error.OutOfMemory;
        return .{
            .method = method,
            .request_bytes = request_bytes,
            .connect_host = connect_host,
            .connect_port = if (self.config.use_proxy)
                self.config.proxy_port
            else
                parsed.port,
            .use_proxy = self.config.use_proxy,
            .proxy_ip = if (self.config.use_proxy)
                self.config.proxy_ip
            else
                null,
        };
    }

    /// 在已连接的 TCP 通道上发送请求并解析响应。
    pub fn execute(
        self: *Client,
        transport: anytype,
        request: *const PreparedRequest,
        header_output: ?*std.Io.Writer,
        body_output: ?*std.Io.Writer,
    ) Error!ResponseInfo {
        transport.write(request.request_bytes) catch |write_error|
            return mapTransportError(write_error);
        return self.readResponse(
            transport,
            header_output,
            body_output,
        );
    }

    /// 发送请求头，随后流式发送已打开文件作为请求体，再解析响应。
    pub fn executeWithFile(
        self: *Client,
        transport: anytype,
        request: *const PreparedRequest,
        file: std.Io.File,
        header_output: ?*std.Io.Writer,
        body_output: ?*std.Io.Writer,
    ) Error!ResponseInfo {
        transport.write(request.request_bytes) catch |write_error|
            return mapTransportError(write_error);
        var buffer: [8192]u8 = undefined;
        var offset: u64 = 0;
        while (true) {
            const count = file.readPositionalAll(
                self.io,
                &buffer,
                offset,
            ) catch return error.FileIo;
            if (count == 0) break;
            offset += count;
            transport.write(buffer[0..count]) catch |write_error|
                return mapTransportError(write_error);
        }
        return self.readResponse(
            transport,
            header_output,
            body_output,
        );
    }

    /// 发送请求并把响应 body 流式送入指定哈希算法。
    pub fn executeHash(
        self: *Client,
        transport: anytype,
        request: *const PreparedRequest,
        alg: hash.HashAlg,
    ) Error!hash.Digest {
        transport.write(request.request_bytes) catch |write_error|
            return mapTransportError(write_error);
        var buffer: [4096]u8 = undefined;
        var hashing = std.Io.Writer.Hashing(hash.Hasher).initHasher(
            hash.Hasher.init(alg),
            &buffer,
        );
        var response = try self.readResponse(
            transport,
            null,
            &hashing.writer,
        );
        defer response.deinit(self.allocator);
        hashing.writer.flush() catch return error.Output;
        return hashing.hasher.final();
    }

    fn readResponse(
        self: *Client,
        transport: anytype,
        header_output: ?*std.Io.Writer,
        body_output: ?*std.Io.Writer,
    ) Error!ResponseInfo {
        var reader = sock.TcpLineReader(@TypeOf(transport)).init(
            self.allocator,
            transport,
        );
        defer reader.deinit();

        var response = try self.readResponseHeaders(
            &reader,
            header_output,
        );
        errdefer response.deinit(self.allocator);
        if (body_output) |writer| {
            try self.readResponseBody(&reader, &response, writer);
        }
        return response;
    }

    fn readResponseHeaders(
        self: *Client,
        reader: anytype,
        header_output: ?*std.Io.Writer,
    ) Error!ResponseInfo {
        const timeout = if (self.config.timeout_ms == 0)
            null
        else
            self.config.timeout_ms;
        var status_message: []u8 = &.{};
        errdefer self.allocator.free(status_message);
        var status_code: u16 = 0;
        var first_line = true;
        var content_length: ?u32 = null;
        var location: ?[]u8 = null;
        errdefer if (location) |value| self.allocator.free(value);
        var content_type: ?[]u8 = null;
        errdefer if (content_type) |value| self.allocator.free(value);

        while (true) {
            const result = reader.readLine(
                self.io,
                timeout,
            ) catch |read_error| return mapTransportError(read_error);
            const line = switch (result) {
                .ended => return error.Protocol,
                .timeout => return error.Timeout,
                .line => |value| value,
            };
            if (first_line) {
                const status = try parseStatusLine(line);
                status_code = status.code;
                status_message = try self.allocator.dupe(
                    u8,
                    status.message,
                );
                first_line = false;
                try writeHeaderLine(header_output, line);
                continue;
            }
            if (line.len == 0) break;

            if (content_length == null) {
                if (headerValue(line, "Content-Length")) |value| {
                    content_length = std.fmt.parseInt(
                        u32,
                        value,
                        10,
                    ) catch null;
                }
            }
            if (location == null) {
                if (headerValue(line, "Location")) |value| {
                    location = self.allocator.dupe(
                        u8,
                        value,
                    ) catch return error.OutOfMemory;
                }
            }
            if (content_type == null) {
                if (headerValue(line, "Content-Type")) |value| {
                    content_type = self.allocator.dupe(
                        u8,
                        value,
                    ) catch return error.OutOfMemory;
                }
            }
            try writeHeaderLine(header_output, line);
        }
        return .{
            .status_code = status_code,
            .status_message = status_message,
            .content_length = content_length,
            .location = location,
            .content_type = content_type,
        };
    }

    fn readResponseBody(
        self: *Client,
        reader: anytype,
        response: *const ResponseInfo,
        output: *std.Io.Writer,
    ) Error!void {
        const timeout = if (self.config.timeout_ms == 0)
            null
        else
            self.config.timeout_ms;
        var buffer: [8192]u8 = undefined;
        if (response.content_length) |initial_length| {
            var remaining: u32 = initial_length;
            while (remaining != 0) {
                const wanted: usize = @min(remaining, buffer.len);
                const result = reader.read(
                    buffer[0..wanted],
                    timeout,
                ) catch |read_error| return mapTransportError(read_error);
                switch (result) {
                    .data => |bytes| {
                        output.writeAll(bytes) catch return error.Output;
                        remaining -= @intCast(bytes.len);
                    },
                    .ended => return error.Protocol,
                    .timeout => return error.Timeout,
                }
            }
            return;
        }

        while (true) {
            const result = reader.read(
                &buffer,
                timeout,
            ) catch |read_error| return mapTransportError(read_error);
            switch (result) {
                .data => |bytes| output.writeAll(bytes) catch
                    return error.Output,
                .ended => return,
                .timeout => return error.Timeout,
            }
        }
    }
};

const StatusLine = struct {
    code: u16,
    message: []const u8,
};

fn parseStatusLine(line: []const u8) Error!StatusLine {
    if (!std.mem.startsWith(u8, line, "HTTP/")) return error.Protocol;
    const version_end = std.mem.indexOfScalar(u8, line, ' ') orelse
        return error.Protocol;
    if (version_end <= 5) return error.Protocol;
    const status_start = version_end + 1;
    const status_end = std.mem.indexOfScalarPos(
        u8,
        line,
        status_start,
        ' ',
    ) orelse line.len;
    if (status_end == status_start) return error.Protocol;
    const code = std.fmt.parseInt(
        u16,
        line[status_start..status_end],
        10,
    ) catch return error.Protocol;
    const message = if (status_end < line.len)
        line[status_end + 1 ..]
    else
        "";
    return .{ .code = code, .message = message };
}

fn headerValue(line: []const u8, name: []const u8) ?[]const u8 {
    if (line.len < name.len + 2) return null;
    if (!std.ascii.eqlIgnoreCase(line[0..name.len], name)) return null;
    if (line[name.len] != ':' or line[name.len + 1] != ' ') return null;
    return line[name.len + 2 ..];
}

fn writeHeaderLine(
    writer: ?*std.Io.Writer,
    line: []const u8,
) Error!void {
    if (writer) |output| {
        output.writeAll(line) catch return error.Output;
        output.writeAll("\r\n") catch return error.Output;
    }
}

fn appendHostValue(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    host: []const u8,
    port: u16,
) Error!void {
    const is_ipv6 = if (ip.Ipv6Address.parse(host)) |_| true else |_| false;
    if (is_ipv6) output.append(allocator, '[') catch
        return error.OutOfMemory;
    output.appendSlice(allocator, host) catch
        return error.OutOfMemory;
    if (is_ipv6) output.append(allocator, ']') catch
        return error.OutOfMemory;
    if (port != default_http_port) {
        output.print(allocator, ":{d}", .{port}) catch
            return error.OutOfMemory;
    }
}

fn appendBasicAuthorization(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    header_name: []const u8,
    user: []const u8,
    password: []const u8,
) Error!void {
    const credentials = allocator.print(
        "{s}:{s}",
        .{ user, password },
    ) catch return error.OutOfMemory;
    defer allocator.free(credentials);
    const encoded = encode.encodeBytes(
        allocator,
        credentials,
        .base64,
    ) catch return error.OutOfMemory;
    defer allocator.free(encoded);
    output.print(
        allocator,
        "{s}: Basic {s}\r\n",
        .{ header_name, encoded },
    ) catch return error.OutOfMemory;
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.InvalidParameter) return error.InvalidParameter;
    return error.Channel;
}

test "http_get_fake_status_and_body" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\n" ++
        "Content-Length: 5\r\n" ++
        "X-Test: yes\r\n" ++
        "\r\n" ++
        "hello" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequest(
        .get,
        "http://example.test/path?q=1",
    );
    defer request.deinit(allocator);
    var headers = std.Io.Writer.Allocating.init(allocator);
    defer headers.deinit();
    var body = std.Io.Writer.Allocating.init(allocator);
    defer body.deinit();

    var response = try client.execute(
        &fake,
        &request,
        &headers.writer,
        &body.writer,
    );
    defer response.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), response.status_code);
    try std.testing.expectEqualStrings("OK", response.status_message);
    try std.testing.expectEqual(@as(?u32, 5), response.content_length);
    const header_text = try headers.toOwnedSlice();
    defer allocator.free(header_text);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 OK\r\n" ++
            "Content-Length: 5\r\n" ++
            "X-Test: yes\r\n",
        header_text,
    );
    const body_text = try body.toOwnedSlice();
    defer allocator.free(body_text);
    try std.testing.expectEqualStrings("hello", body_text);
    try std.testing.expectEqualStrings(
        "GET /path?q=1 HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        fake.sent.items[0],
    );
}

test "http_no_user_agent_when_unset" {
    const allocator = std.testing.allocator;
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequest(
        .get,
        "http://example.test/",
    );
    defer request.deinit(allocator);
    try std.testing.expect(
        std.mem.indexOf(u8, request.request_bytes, "User-Agent:") == null,
    );
}

test "http_proxy_full_url_when_enabled" {
    const allocator = std.testing.allocator;
    const proxy_ip = try IpAddress.parse("192.0.2.9");
    var client = Client.init(allocator, std.testing.io, .{
        .use_proxy = true,
        .proxy_ip = proxy_ip,
        .proxy_port = 3129,
        .proxy_user = "pu",
        .proxy_password = "pp",
        .user_agent = "Agent/1",
    });
    var request = try client.prepareRequest(
        .get,
        "http://example.test:8080/p?q=1",
    );
    defer request.deinit(allocator);
    try std.testing.expect(request.use_proxy);
    try std.testing.expectEqual(@as(?IpAddress, proxy_ip), request.proxy_ip);
    try std.testing.expectEqual(@as(u16, 3129), request.connect_port);
    try std.testing.expectEqualStrings("", request.connect_host);
    try std.testing.expect(std.mem.startsWith(
        u8,
        request.request_bytes,
        "GET http://example.test:8080/p?q=1 HTTP/1.0\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(
        u8,
        request.request_bytes,
        "Host: example.test:8080\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        request.request_bytes,
        "Proxy-Authorization: Basic cHU6cHA=\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        request.request_bytes,
        "User-Agent: Agent/1\r\n",
    ) != null);
}

test "http_non_http_scheme_fails_direct" {
    const allocator = std.testing.allocator;
    var client = Client.init(allocator, std.testing.io, .{});
    try std.testing.expectError(
        error.UnsupportedScheme,
        client.prepareRequest(.get, "ftp://example.test/file"),
    );
}

test "http_head_no_body_io" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{
        .{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\n" },
        .{ .data = "BODY" },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequest(
        .head,
        "http://example.test/resource",
    );
    defer request.deinit(allocator);

    var response = try client.execute(&fake, &request, null, null);
    defer response.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), response.status_code);
    try std.testing.expectEqual(@as(?u32, 4), response.content_length);
    try std.testing.expectEqual(@as(usize, 1), fake.event_index);
    try std.testing.expect(std.mem.startsWith(
        u8,
        fake.sent.items[0],
        "HEAD /resource HTTP/1.0\r\n",
    ));
}

test "http_post_sends_parameters" {
    const allocator = std.testing.allocator;
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequestWithBody(
        .post,
        "http://example.test/form",
        "a=1&b=2",
        "application/x-www-form-urlencoded",
    );
    defer request.deinit(allocator);
    try std.testing.expectEqualStrings(
        "POST /form HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "Content-Type: application/x-www-form-urlencoded\r\n" ++
            "Content-Length: 7\r\n" ++
            "\r\n" ++
            "a=1&b=2",
        request.request_bytes,
    );
}

test "http_put_streams_file_body" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "upload.bin" },
    );
    defer allocator.free(local_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = local_path,
        .data = "payload",
    });
    var file = try std.Io.Dir.cwd().openFile(
        std.testing.io,
        local_path,
        .{},
    );
    defer file.close(std.testing.io);

    const events = [_]sock.FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequestWithContentLength(
        .put,
        "http://example.test/upload",
        7,
        null,
    );
    defer request.deinit(allocator);

    var response = try client.executeWithFile(
        &fake,
        &request,
        file,
        null,
        null,
    );
    defer response.deinit(allocator);

    try std.testing.expectEqualStrings(
        "PUT /upload HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "Content-Length: 7\r\n" ++
            "\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings("payload", fake.sent.items[1]);
    try std.testing.expectEqual(@as(u16, 200), response.status_code);
}

test "http_download_hash_streams_body" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequest(
        .get,
        "http://example.test/file",
    );
    defer request.deinit(allocator);

    const digest = try client.executeHash(&fake, &request, .md5);
    const hex = try hash.hexDigest(allocator, &digest);
    defer allocator.free(hex);
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592",
        hex,
    );
    try std.testing.expectEqualStrings(
        "GET /file HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        fake.sent.items[0],
    );
}

test "http_head_size_reads_content_length" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 4321\r\n\r\n" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client.init(allocator, std.testing.io, .{});
    var request = try client.prepareRequest(
        .head,
        "http://example.test/file",
    );
    defer request.deinit(allocator);

    var response = try client.execute(&fake, &request, null, null);
    defer response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), response.status_code);
    try std.testing.expectEqual(@as(?u32, 4321), response.content_length);
    try std.testing.expectEqualStrings(
        "HEAD /file HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        fake.sent.items[0],
    );
}
