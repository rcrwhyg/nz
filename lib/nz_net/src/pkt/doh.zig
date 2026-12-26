//! DNS over HTTPS（RFC 8484）HTTP/1.1 消息编解码。
//!
//! 负责 `application/dns-message`、GET `dns` 查询参数的无填充 Base64URL、
//! POST 原始 DNS 报文和完整 HTTP/1.1 请求/成功响应。传输层 TLS 与 HTTP/2、
//! HTTP/3 不在本模块内；HTTP/1.1 的 Transfer-Encoding 只接受单条未分块消息，
//! 带 `Transfer-Encoding` 的输入明确返回 `InvalidParameter`。

const std = @import("std");
const err = @import("../err.zig");
const dns = @import("dns.zig");

/// RFC 8484 注册的 DNS 线格式媒体类型。
pub const media_type = "application/dns-message";
/// RFC 8484 示例使用的默认端点路径。
pub const default_path = "/dns-query";
/// DNS 消息最大线上长度。
pub const max_dns_message_len: usize = std.math.maxInt(u16);
/// 无填充 Base64URL 编码后的最大长度。
pub const max_base64url_len: usize = (max_dns_message_len * 4 + 2) / 3;

/// DoH 解析资源上限。
pub const Limits = struct {
    /// 请求行、头字段和分隔行的总字节上限。
    max_header_bytes: usize = 16 * 1024,
    /// DNS 正文或 HTTP 正文的字节上限。
    max_body_bytes: usize = max_dns_message_len,
    /// 请求目标或端点路径的字节上限。
    max_target_bytes: usize = 16 * 1024,
};

/// RFC 8484 使用的 HTTP 方法。
pub const Method = enum {
    get,
    post,

    pub fn text(self: Method) []const u8 {
        return switch (self) {
            .get => "GET",
            .post => "POST",
        };
    }

    pub fn parse(text_value: []const u8) ?Method {
        if (std.mem.eql(u8, text_value, "GET")) return .get;
        if (std.mem.eql(u8, text_value, "POST")) return .post;
        return null;
    }
};

/// 编码 DoH 请求所需字段。
pub const RequestOptions = struct {
    method: Method,
    host: []const u8,
    path: []const u8 = default_path,
    dns_message: []const u8,
};

/// 已解码的 DoH 请求。
pub const DecodedRequest = struct {
    /// 请求方法。
    method: Method,
    /// 借用输入缓冲区的请求目标。
    target: []const u8,
    /// 解码后的 DNS 消息，由本对象持有。
    dns_message: []u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *DecodedRequest) void {
        self.allocator.free(self.dns_message);
        self.* = undefined;
    }
};

/// 已解码的 DoH 成功响应。
pub const DecodedResponse = struct {
    /// HTTP 状态码，必须为 2xx。
    status_code: u16,
    /// 解码后的 DNS 消息，由本对象持有。
    dns_message: []u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *DecodedResponse) void {
        self.allocator.free(self.dns_message);
        self.* = undefined;
    }
};

/// 自动识别的 DoH HTTP/1.1 消息。
pub const DecodedMessage = union(enum) {
    request: DecodedRequest,
    response: DecodedResponse,

    pub fn deinit(self: *DecodedMessage) void {
        switch (self.*) {
            .request => |*value| value.deinit(),
            .response => |*value| value.deinit(),
        }
        self.* = undefined;
    }
};

const HeaderValues = struct {
    host: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    content_length: ?usize = null,
    transfer_encoding: ?[]const u8 = null,
};

const SplitHttp = struct {
    first_line: []const u8,
    header_block: []const u8,
    body: []const u8,
};

/// 将 DNS 消息编码为 RFC 8484 GET 请求目标（路径 + 无填充 Base64URL）。
pub fn encodeGetTarget(
    allocator: std.mem.Allocator,
    path: []const u8,
    dns_message: []const u8,
) err.Error![]u8 {
    try validatePath(path);
    try validateDnsMessage(dns_message);
    const encoded_len = std.base64.url_safe_no_pad.Encoder.calcSize(dns_message.len);
    const target = allocator.alloc(u8, path.len + "?dns=".len + encoded_len) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(target);
    @memcpy(target[0..path.len], path);
    @memcpy(target[path.len .. path.len + "?dns=".len], "?dns=");
    const encoded = std.base64.url_safe_no_pad.Encoder.encode(
        target[path.len + "?dns=".len ..],
        dns_message,
    );
    if (encoded.len != encoded_len) return err.Error.InvalidParameter;
    return target;
}

/// 编码完整的 HTTP/1.1 DoH 请求。
pub fn encodeRequest(
    allocator: std.mem.Allocator,
    options: RequestOptions,
) err.Error![]u8 {
    try validateHost(options.host);
    try validatePath(options.path);
    try validateDnsMessage(options.dns_message);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    switch (options.method) {
        .get => {
            const target = try encodeGetTarget(allocator, options.path, options.dns_message);
            defer allocator.free(target);
            try appendPrint(allocator, &out, "GET {s} HTTP/1.1\r\n", .{target});
            try appendPrint(allocator, &out, "Host: {s}\r\n", .{options.host});
            try appendPrint(allocator, &out, "Accept: {s}\r\n", .{media_type});
            try appendPrint(allocator, &out, "Connection: close\r\n\r\n", .{});
        },
        .post => {
            try appendPrint(allocator, &out, "POST {s} HTTP/1.1\r\n", .{options.path});
            try appendPrint(allocator, &out, "Host: {s}\r\n", .{options.host});
            try appendPrint(allocator, &out, "Accept: {s}\r\n", .{media_type});
            try appendPrint(allocator, &out, "Content-Type: {s}\r\n", .{media_type});
            try appendPrint(
                allocator,
                &out,
                "Content-Length: {d}\r\nConnection: close\r\n\r\n",
                .{options.dns_message.len},
            );
            out.appendSlice(allocator, options.dns_message) catch
                return err.Error.OutOfMemory;
        },
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

/// 编码 HTTP/1.1 200 DoH 成功响应。
pub fn encodeSuccessResponse(
    allocator: std.mem.Allocator,
    dns_message: []const u8,
) err.Error![]u8 {
    try validateDnsMessage(dns_message);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendPrint(allocator, &out, "HTTP/1.1 200 OK\r\n", .{});
    try appendPrint(allocator, &out, "Content-Type: {s}\r\n", .{media_type});
    try appendPrint(
        allocator,
        &out,
        "Content-Length: {d}\r\nConnection: close\r\n\r\n",
        .{dns_message.len},
    );
    out.appendSlice(allocator, dns_message) catch
        return err.Error.OutOfMemory;
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

/// 自动识别并解码 HTTP/1.1 DoH 请求或成功响应。
pub fn decodeMessage(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedMessage {
    if (std.mem.startsWith(u8, bytes, "HTTP/")) {
        return .{ .response = try decodeResponse(allocator, bytes, limits) };
    }
    return .{ .request = try decodeRequest(allocator, bytes, limits) };
}

/// 解码 HTTP/1.1 DoH 请求。
pub fn decodeRequest(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedRequest {
    const split = try splitHttp(bytes, limits);
    if (split.first_line.len > limits.max_target_bytes) {
        return err.Error.InvalidParameter;
    }
    var request_line = std.mem.splitScalar(u8, split.first_line, ' ');
    const method_text = request_line.next() orelse return err.Error.InvalidParameter;
    const target = request_line.next() orelse return err.Error.InvalidParameter;
    const version = request_line.next() orelse return err.Error.InvalidParameter;
    if (request_line.next() != null or
        !std.mem.eql(u8, version, "HTTP/1.1") or
        target.len == 0 or target.len > limits.max_target_bytes)
    {
        return err.Error.InvalidParameter;
    }
    const method = Method.parse(method_text) orelse return err.Error.InvalidParameter;
    const headers = try scanHeaders(split.header_block);
    if (headers.host == null or headers.host.?.len == 0) {
        return err.Error.InvalidParameter;
    }
    if (headers.transfer_encoding != null) return err.Error.InvalidParameter;

    switch (method) {
        .get => {
            if (headers.content_length) |length| {
                if (length != 0) return err.Error.InvalidParameter;
            }
            if (split.body.len != 0) return err.Error.InvalidParameter;
            const dns_message = try decodeGetTarget(allocator, target, limits);
            return .{
                .method = .get,
                .target = target,
                .dns_message = dns_message,
                .allocator = allocator,
            };
        },
        .post => {
            if (headers.content_type == null or
                !std.ascii.eqlIgnoreCase(headers.content_type.?, media_type))
            {
                return err.Error.InvalidParameter;
            }
            try validatePath(target);
            const declared_length = headers.content_length orelse
                return err.Error.InvalidParameter;
            if (declared_length != split.body.len or split.body.len == 0 or
                split.body.len > limits.max_body_bytes)
            {
                return err.Error.InvalidParameter;
            }
            try validateDnsMessage(split.body);
            const dns_message = allocator.dupe(u8, split.body) catch
                return err.Error.OutOfMemory;
            return .{
                .method = .post,
                .target = target,
                .dns_message = dns_message,
                .allocator = allocator,
            };
        },
    }
}

/// 解码 HTTP/1.1 2xx DoH 响应。
pub fn decodeResponse(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedResponse {
    const split = try splitHttp(bytes, limits);
    const first_space = std.mem.indexOfScalar(u8, split.first_line, ' ') orelse
        return err.Error.InvalidParameter;
    const version = split.first_line[0..first_space];
    if (!std.mem.eql(u8, version, "HTTP/1.1")) return err.Error.InvalidParameter;
    const status_start = first_space + 1;
    if (split.first_line.len - status_start < 3) return err.Error.InvalidParameter;
    const status_digits = split.first_line[status_start .. status_start + 3];
    for (status_digits) |digit| {
        if (digit < '0' or digit > '9') return err.Error.InvalidParameter;
    }
    if (split.first_line.len > status_start + 3 and
        split.first_line[status_start + 3] != ' ')
    {
        return err.Error.InvalidParameter;
    }
    const status = std.fmt.parseInt(u16, status_digits, 10) catch
        return err.Error.InvalidParameter;
    if (status < 200 or status > 299) return err.Error.InvalidParameter;

    const headers = try scanHeaders(split.header_block);
    if (headers.transfer_encoding != null or headers.content_type == null or
        !std.ascii.eqlIgnoreCase(headers.content_type.?, media_type))
    {
        return err.Error.InvalidParameter;
    }
    const declared_length = headers.content_length orelse
        return err.Error.InvalidParameter;
    if (declared_length != split.body.len or split.body.len == 0 or
        split.body.len > limits.max_body_bytes)
    {
        return err.Error.InvalidParameter;
    }
    try validateDnsMessage(split.body);
    const dns_message = allocator.dupe(u8, split.body) catch
        return err.Error.OutOfMemory;
    return .{
        .status_code = status,
        .dns_message = dns_message,
        .allocator = allocator,
    };
}

fn decodeGetTarget(
    allocator: std.mem.Allocator,
    target: []const u8,
    limits: Limits,
) err.Error![]u8 {
    if (target.len == 0 or target[0] != '/' or target.len > limits.max_target_bytes or
        std.mem.indexOfScalar(u8, target, '#') != null)
    {
        return err.Error.InvalidParameter;
    }
    for (target) |byte| {
        if (byte <= ' ' or byte == 0x7f) return err.Error.InvalidParameter;
    }
    const question = std.mem.indexOfScalar(u8, target, '?') orelse
        return err.Error.InvalidParameter;
    if (question + 1 >= target.len) return err.Error.InvalidParameter;
    const query = target[question + 1 ..];
    var found: ?[]const u8 = null;
    var pairs = std.mem.splitScalar(u8, query, '&');
    while (pairs.next()) |pair| {
        if (pair.len == 0) return err.Error.InvalidParameter;
        const equals = std.mem.indexOfScalar(u8, pair, '=') orelse pair.len;
        const key = pair[0..equals];
        if (!std.mem.eql(u8, key, "dns")) continue;
        if (found != null or equals == pair.len) return err.Error.InvalidParameter;
        found = pair[equals + 1 ..];
    }
    const encoded = found orelse return err.Error.InvalidParameter;
    if (encoded.len == 0 or encoded.len > max_base64url_len) {
        return err.Error.InvalidParameter;
    }
    if (std.mem.indexOfScalar(u8, encoded, '=') != null) {
        return err.Error.InvalidParameter;
    }
    const decoded_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded) catch
        return err.Error.InvalidParameter;
    if (decoded_len < dns.header_wire_len or decoded_len > limits.max_body_bytes or
        decoded_len > max_dns_message_len)
    {
        return err.Error.InvalidParameter;
    }
    const decoded = allocator.alloc(u8, decoded_len) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(decoded);
    std.base64.url_safe_no_pad.Decoder.decode(decoded, encoded) catch
        return err.Error.InvalidParameter;
    if (!try isCanonicalBase64Url(allocator, decoded, encoded)) {
        return err.Error.InvalidParameter;
    }
    try validateDnsMessage(decoded);
    return decoded;
}

fn isCanonicalBase64Url(
    allocator: std.mem.Allocator,
    decoded: []const u8,
    encoded: []const u8,
) err.Error!bool {
    const canonical_buffer = allocator.alloc(
        u8,
        std.base64.url_safe_no_pad.Encoder.calcSize(decoded.len),
    ) catch return err.Error.OutOfMemory;
    defer allocator.free(canonical_buffer);
    const canonical = std.base64.url_safe_no_pad.Encoder.encode(
        canonical_buffer,
        decoded,
    );
    return std.mem.eql(u8, canonical, encoded);
}

fn splitHttp(bytes: []const u8, limits: Limits) err.Error!SplitHttp {
    const delimiter = std.mem.indexOf(u8, bytes, "\r\n\r\n") orelse
        return err.Error.InvalidParameter;
    if (delimiter > limits.max_header_bytes) return err.Error.InvalidParameter;
    const first_line_end = std.mem.indexOf(u8, bytes[0..delimiter], "\r\n") orelse
        delimiter;
    if (first_line_end == 0) return err.Error.InvalidParameter;
    const first_line = bytes[0..first_line_end];
    const header_block = if (first_line_end < delimiter)
        bytes[first_line_end + 2 .. delimiter]
    else
        "";
    const body = bytes[delimiter + 4 ..];
    if (body.len > limits.max_body_bytes) return err.Error.InvalidParameter;
    return .{
        .first_line = first_line,
        .header_block = header_block,
        .body = body,
    };
}

fn scanHeaders(block: []const u8) err.Error!HeaderValues {
    var result: HeaderValues = .{};
    var cursor: usize = 0;
    while (cursor < block.len) {
        const remaining = block[cursor..];
        const line_end = std.mem.indexOf(u8, remaining, "\r\n") orelse remaining.len;
        const line = remaining[0..line_end];
        cursor += line_end + @as(usize, if (line_end < remaining.len) 2 else 0);
        if (line.len == 0 or line[0] == ' ' or line[0] == '\t') {
            return err.Error.InvalidParameter;
        }
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse
            return err.Error.InvalidParameter;
        if (colon == 0) return err.Error.InvalidParameter;
        const name = line[0..colon];
        for (name) |byte| {
            if (!isTokenByte(byte)) return err.Error.InvalidParameter;
        }
        const value = trimOptionalWhitespace(line[colon + 1 ..]);
        for (value) |byte| {
            if (byte == '\r' or byte == '\n' or byte == 0) {
                return err.Error.InvalidParameter;
            }
        }
        if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (result.host != null) return err.Error.InvalidParameter;
            result.host = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (result.content_type != null) return err.Error.InvalidParameter;
            result.content_type = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (result.content_length != null or value.len == 0) {
                return err.Error.InvalidParameter;
            }
            for (value) |byte| {
                if (byte < '0' or byte > '9') return err.Error.InvalidParameter;
            }
            result.content_length = std.fmt.parseInt(usize, value, 10) catch
                return err.Error.InvalidParameter;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (result.transfer_encoding != null) return err.Error.InvalidParameter;
            result.transfer_encoding = value;
        }
    }
    return result;
}

fn trimOptionalWhitespace(value: []const u8) []const u8 {
    return std.mem.trim(u8, value, " \t");
}

fn isTokenByte(byte: u8) bool {
    return switch (byte) {
        '0'...'9', 'A'...'Z', 'a'...'z' => true,
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

fn validateDnsMessage(message: []const u8) err.Error!void {
    if (message.len < dns.header_wire_len or message.len > max_dns_message_len) {
        return err.Error.InvalidParameter;
    }
    _ = dns.DnsHeader.decode(message) catch return err.Error.InvalidParameter;
}

fn validatePath(path: []const u8) err.Error!void {
    if (path.len == 0 or path[0] != '/' or path.len > 16 * 1024) {
        return err.Error.InvalidParameter;
    }
    for (path) |byte| {
        if (byte <= ' ' or byte == 0x7f or byte == '?' or byte == '#') {
            return err.Error.InvalidParameter;
        }
    }
}

fn validateHost(host: []const u8) err.Error!void {
    if (host.len == 0 or host.len > 1_024) return err.Error.InvalidParameter;
    for (host) |byte| {
        if (byte <= ' ' or byte == 0x7f or byte == '/' or byte == '?' or byte == '#') {
            return err.Error.InvalidParameter;
        }
    }
}

fn appendPrint(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    comptime format: []const u8,
    args: anytype,
) err.Error!void {
    out.print(allocator, format, args) catch return err.Error.OutOfMemory;
}

fn testDnsMessage() [dns.header_wire_len + 21]u8 {
    return .{
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 3,    'w',  'w',  'w',
        7,    'e',  'x',  'a',  'm',  'p',  'l',  'e',
        3,    'c',  'o',  'm',  0,    0x00, 0x01, 0x00,
        0x01,
    };
}

test "doh_get_uses_rfc8484_base64url_fixed_vector" {
    const allocator = std.testing.allocator;
    const message = testDnsMessage();
    const target = try encodeGetTarget(allocator, default_path, &message);
    defer allocator.free(target);
    try std.testing.expectEqualStrings(
        "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB",
        target,
    );

    const request = try encodeRequest(allocator, .{
        .method = .get,
        .host = "doh.example",
        .dns_message = &message,
    });
    defer allocator.free(request);
    try std.testing.expect(std.mem.startsWith(
        u8,
        request,
        "GET /dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB HTTP/1.1\r\n",
    ));

    var decoded = try decodeRequest(allocator, request, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(Method.get, decoded.method);
    try std.testing.expectEqualStrings(&message, decoded.dns_message);
}

test "doh_post_roundtrips_and_validates_media_type_and_length" {
    const allocator = std.testing.allocator;
    const message = testDnsMessage();
    const request = try encodeRequest(allocator, .{
        .method = .post,
        .host = "doh.example:443",
        .dns_message = &message,
    });
    defer allocator.free(request);
    var decoded = try decodeRequest(allocator, request, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(Method.post, decoded.method);
    try std.testing.expectEqualStrings(&message, decoded.dns_message);

    const wrong_type = try std.mem.replaceOwned(
        u8,
        allocator,
        request,
        media_type,
        "application/octet-stream",
    );
    defer allocator.free(wrong_type);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequest(allocator, wrong_type, .{}),
    );

    const wrong_length = try std.mem.replaceOwned(
        u8,
        allocator,
        request,
        "Content-Length: 33",
        "Content-Length: 34",
    );
    defer allocator.free(wrong_length);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequest(allocator, wrong_length, .{}),
    );
}

test "doh_rejects_invalid_get_padding_duplicate_and_transfer_encoding" {
    const allocator = std.testing.allocator;
    const message = testDnsMessage();
    const request = try encodeRequest(allocator, .{
        .method = .get,
        .host = "doh.example",
        .dns_message = &message,
    });
    defer allocator.free(request);

    const padded = try std.mem.replaceOwned(
        u8,
        allocator,
        request,
        "AAAQAB HTTP",
        "AAAQAB= HTTP",
    );
    defer allocator.free(padded);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequest(allocator, padded, .{}),
    );

    const duplicate = try std.mem.replaceOwned(
        u8,
        allocator,
        request,
        " HTTP/1.1",
        "&dns=AAAB HTTP/1.1",
    );
    defer allocator.free(duplicate);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequest(allocator, duplicate, .{}),
    );

    const chunked = try std.mem.replaceOwned(
        u8,
        allocator,
        request,
        "Connection: close",
        "Transfer-Encoding: chunked",
    );
    defer allocator.free(chunked);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequest(allocator, chunked, .{}),
    );
}

test "doh_decodes_success_response_and_rejects_bad_status" {
    const allocator = std.testing.allocator;
    const message = testDnsMessage();
    const response = try encodeSuccessResponse(allocator, &message);
    defer allocator.free(response);
    const decoded = try decodeMessage(allocator, response, .{});
    var owned = decoded;
    defer owned.deinit();
    switch (owned) {
        .response => |value| {
            try std.testing.expectEqual(@as(u16, 200), value.status_code);
            try std.testing.expectEqualStrings(&message, value.dns_message);
        },
        .request => return error.TestUnexpectedResult,
    }

    const failed = try std.mem.replaceOwned(
        u8,
        allocator,
        response,
        "200 OK",
        "500 Error",
    );
    defer allocator.free(failed);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeResponse(allocator, failed, .{}),
    );
}

test "doh_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    var seed: u32 = 0x444f485f;
    var buffer: [192]u8 = undefined;
    for (0..256) |_| {
        seed = seed *% 1_664_525 +% 1_013_904_223;
        const length = seed % (buffer.len + 1);
        var cursor: usize = 0;
        while (cursor < length) : (cursor += 1) {
            seed = seed *% 1_664_525 +% 1_013_904_223;
            buffer[cursor] = @truncate(seed >> 16);
        }
        if (decodeMessage(allocator, buffer[0..length], .{})) |decoded_value| {
            var decoded = decoded_value;
            decoded.deinit();
        } else |_| {}
    }
}
