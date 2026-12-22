//! HTTP/FTP URL 下载目标解析。
//!
//! 对照 `netwox_url_download` 与 `netwox_url_decode_ftp`：识别
//! `http://` / `ftp://`，拆分凭据、主机、端口与解码后的请求路径；
//! 具体传输复用 `net.http.Client` 与 `net.ftp.Session`。

const std = @import("std");
const err = @import("../err.zig");
const url = @import("../dat/url.zig");

/// URL 下载缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 60_000;
/// URL 下载 HTTP 代理缺省端口。
pub const default_proxy_port: u16 = 3128;

/// 支持的下载传输协议。
pub const Scheme = enum {
    http,
    ftp,
};

/// 解析后的下载目标。
pub const Target = struct {
    /// 下载协议。
    scheme: Scheme,
    /// 解码后的用户名；空串表示未提供。
    user: []u8,
    /// 解码后的密码；空串表示未提供。
    password: []u8,
    /// 主机名或 IP 文本（IPv6 不带方括号）。
    host: []u8,
    /// 实际端口。
    port: u16,
    /// 解码后的路径（丢弃 query/fragment）。
    path: []u8,

    /// 释放目标各字段。
    pub fn deinit(self: *Target, allocator: std.mem.Allocator) void {
        allocator.free(self.user);
        allocator.free(self.password);
        allocator.free(self.host);
        allocator.free(self.path);
        self.* = undefined;
    }
};

/// 解析下载 URL；仅接受 http/ftp，非法 URL 返回 `InvalidParameter`，
/// 其他 scheme（如 HTTPS）返回 `NotImplemented`。
pub fn parseTarget(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error!Target {
    var parsed = try url.parseUri(allocator, input);
    const scheme: Scheme = switch (parsed.scheme) {
        .http => .http,
        .ftp => .ftp,
        else => {
            parsed.deinit(allocator);
            return err.Error.NotImplemented;
        },
    };
    const path = url.decodeRequestTargetPath(
        allocator,
        parsed.path_query,
    ) catch |decode_error| {
        parsed.deinit(allocator);
        return decode_error;
    };
    allocator.free(parsed.path_query);
    allocator.free(parsed.absolute_without_userinfo);
    return .{
        .scheme = scheme,
        .user = parsed.user,
        .password = parsed.password,
        .host = parsed.host,
        .port = parsed.port,
        .path = path,
    };
}

test "url_download_parse_target_http_and_ftp" {
    const allocator = std.testing.allocator;
    var http_target = try parseTarget(
        allocator,
        "http://example.test:8080/a%20b?x=1",
    );
    defer http_target.deinit(allocator);
    try std.testing.expectEqual(Scheme.http, http_target.scheme);
    try std.testing.expectEqualStrings("example.test", http_target.host);
    try std.testing.expectEqual(@as(u16, 8080), http_target.port);
    try std.testing.expectEqualStrings("/a b", http_target.path);

    var ftp_target = try parseTarget(
        allocator,
        "ftp://alice:pa%73s@example.test/pub/file.bin",
    );
    defer ftp_target.deinit(allocator);
    try std.testing.expectEqual(Scheme.ftp, ftp_target.scheme);
    try std.testing.expectEqualStrings("alice", ftp_target.user);
    try std.testing.expectEqualStrings("pass", ftp_target.password);
    try std.testing.expectEqualStrings("/pub/file.bin", ftp_target.path);
}

test "url_download_parse_target_rejects_https" {
    try std.testing.expectError(
        err.Error.NotImplemented,
        parseTarget(std.testing.allocator, "https://example.test/"),
    );
}
