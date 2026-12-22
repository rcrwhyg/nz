//! URL/URI 规范化（工具 133 与 HTTP 工具族共用）。
//!
//! 对照 netwox `modules/url/url.c`、`urlcanon.c` 及 netwib
//! `sys/path.c`：支持无 scheme 相对 URI 与 http/https/ftp，未知 scheme
//! 返回 `NotImplemented`，非法 percent 编码、端口或越根路径返回
//! `InvalidParameter`。规范化过程先 decode 再按各部件规则 encode。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");

/// scheme 分类；`unknown` 对应 `mailto:` 等本模块不处理的 scheme。
pub const Scheme = enum {
    none,
    unknown,
    http,
    https,
    ftp,
};

/// scheme 识别结果。
pub const SchemeInfo = struct {
    scheme: Scheme,
    /// scheme 前缀（含 `://` 或 unknown 的 `:`）之后的首字节偏移。
    prefix_len: usize,
};

/// 规范化并拆分后的绝对 URI。
pub const ParsedUri = struct {
    /// scheme 分类。
    scheme: Scheme,
    /// 解码后的用户名；空串表示无。
    user: []u8,
    /// 解码后的密码；空串表示无。
    password: []u8,
    /// 解码后的主机名或 IP 文本（IPv6 不带方括号）。
    host: []u8,
    /// 实际端口（未显式给出时为 scheme 缺省端口）。
    port: u16,
    /// 编码后的 path?query，去掉 fragment。
    path_query: []u8,
    /// 不含 userinfo 的完整 URL，供 HTTP 代理请求行使用。
    absolute_without_userinfo: []u8,

    /// 释放各字段。
    pub fn deinit(self: *ParsedUri, allocator: std.mem.Allocator) void {
        allocator.free(self.user);
        allocator.free(self.password);
        allocator.free(self.host);
        allocator.free(self.path_query);
        allocator.free(self.absolute_without_userinfo);
        self.* = undefined;
    }
};

const PartType = enum {
    path,
    query,
    fragment,
    host,
    user_password,
};

const ParsedPqf = struct {
    path: []const u8,
    query: []const u8,
    fragment: []const u8,
};

const ParsedAuthority = struct {
    user: []u8,
    password: []u8,
    host: []u8,
    port: u16,
};

/// 识别 URL scheme。
///
/// 与 netwox 一致：已知 scheme 前缀大小写敏感；其他符合 RFC 2396
/// `alpha *(alpha|digit|+|-|.) ":"` 的组合归为 `unknown`。
pub fn decodeScheme(input: []const u8) SchemeInfo {
    if (std.mem.startsWith(u8, input, "http://")) {
        return .{ .scheme = .http, .prefix_len = 7 };
    }
    if (std.mem.startsWith(u8, input, "https://")) {
        return .{ .scheme = .https, .prefix_len = 8 };
    }
    if (std.mem.startsWith(u8, input, "ftp://")) {
        return .{ .scheme = .ftp, .prefix_len = 6 };
    }
    if (input.len == 0 or !std.ascii.isAlphabetic(input[0])) {
        return .{ .scheme = .none, .prefix_len = 0 };
    }

    var index: usize = 1;
    while (index < input.len) : (index += 1) {
        const byte = input[index];
        if (std.ascii.isAlphanumeric(byte) or byte == '+' or byte == '-' or byte == '.') {
            continue;
        }
        if (byte == ':') {
            return .{ .scheme = .unknown, .prefix_len = index + 1 };
        }
        break;
    }
    return .{ .scheme = .none, .prefix_len = 0 };
}

/// 规范化 URL/URI，返回调用方拥有的切片。
///
/// 中间解码结果放在临时 arena；最终字符串直接由 `allocator` 分配。
pub fn canonicalize(allocator: std.mem.Allocator, input: []const u8) err.Error![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const scheme = decodeScheme(input);
    switch (scheme.scheme) {
        .unknown => return err.Error.NotImplemented,
        .none => try canonicalizeRelative(allocator, arena, input, &out),
        .http, .https => try canonicalizeAbsolute(allocator, arena, scheme, input, &out),
        .ftp => try canonicalizeFtp(allocator, arena, input, &out),
    }
    return out.toOwnedSlice(allocator);
}

/// 将 `input` 转为绝对 URL。
///
/// 对照 netwox `urlcanon_file_read`：绝对 http/https/ftp 直接规范化；
/// 未知 scheme 返回 `NotImplemented`；相对 URI 以 `base_href`（若非空）或
/// `page_url` 为基准解析。`base_href` 应为已规范化值，空串表示未设置。
/// 相对 URI 无路径、基准 scheme 不受支持或 percent 编码非法时返回错误。
pub fn resolve(
    allocator: std.mem.Allocator,
    page_url: []const u8,
    base_href: []const u8,
    input: []const u8,
) err.Error![]u8 {
    const input_scheme = decodeScheme(input);
    if (input_scheme.scheme == .unknown) return err.Error.NotImplemented;
    if (input_scheme.scheme != .none) return canonicalize(allocator, input);

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const relative_canonical = try canonicalize(arena, input);

    const base = if (base_href.len > 0) base_href else page_url;
    const base_scheme = decodeScheme(base);
    if (base_scheme.scheme == .none or base_scheme.scheme == .unknown) {
        return err.Error.NotImplemented;
    }

    const base_rest = base[base_scheme.prefix_len..];
    const slash_index = std.mem.indexOfScalar(u8, base_rest, '/');
    const authority_raw = if (slash_index) |index| base_rest[0..index] else base_rest;

    var base_path: []const u8 = if (base_scheme.scheme == .ftp) "./" else "/";
    if (slash_index) |index| {
        const after_slash = base_rest[index + 1 ..];
        if (base_scheme.scheme == .ftp) {
            if (after_slash.len > 0) {
                const param_index = std.mem.indexOfScalar(u8, after_slash, ';') orelse
                    after_slash.len;
                base_path = try percentDecode(
                    arena,
                    after_slash[0..param_index],
                    false,
                );
            }
        } else {
            const pqf = try decodePqf(arena, base_rest[index..]);
            base_path = pqf.path;
        }
    }
    if (base_path.len == 0) return err.Error.InvalidParameter;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, schemeText(base_scheme.scheme));
    try out.appendSlice(allocator, authority_raw);
    if (base_scheme.scheme == .ftp) try out.append(allocator, '/');

    if (relative_canonical.len > 0 and relative_canonical[0] == '/') {
        try out.appendSlice(allocator, relative_canonical);
        return out.toOwnedSlice(allocator);
    }

    const directory = try baseDirectory(base_path);
    var combined: std.ArrayList(u8) = .empty;
    try combined.appendSlice(arena, directory);
    try combined.appendSlice(arena, relative_canonical);
    const combined_slice = try combined.toOwnedSlice(arena);

    if (base_scheme.scheme == .ftp) {
        const combined_canonical = try canonicalize(arena, combined_slice);
        const path_to_encode = if (std.mem.eql(u8, combined_canonical, "."))
            combined_canonical[combined_canonical.len..]
        else if (std.mem.startsWith(u8, combined_canonical, "./"))
            combined_canonical[2..]
        else
            combined_canonical;
        try percentEncode(allocator, &out, path_to_encode, .path);
    } else {
        const resolved_tail = try canonicalize(arena, combined_slice);
        try out.appendSlice(allocator, resolved_tail);
    }
    return out.toOwnedSlice(allocator);
}

/// 解析绝对 URI 为连接、Host 与请求行所需组件。
pub fn parseUri(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error!ParsedUri {
    const canonical = try canonicalize(allocator, input);
    defer allocator.free(canonical);

    const scheme = decodeScheme(canonical);
    if (scheme.scheme == .none or scheme.scheme == .unknown) {
        return err.Error.InvalidParameter;
    }
    const rest = canonical[scheme.prefix_len..];
    const slash_index = std.mem.indexOfScalar(u8, rest, '/') orelse
        return err.Error.InvalidParameter;
    const authority = try parseAuthority(
        allocator,
        scheme.scheme,
        rest[0..slash_index],
    );
    errdefer {
        allocator.free(authority.user);
        allocator.free(authority.password);
        allocator.free(authority.host);
    }

    const tail = rest[slash_index..];
    const fragment_index = std.mem.indexOfScalar(u8, tail, '#') orelse
        tail.len;
    const path_query = try allocator.dupe(u8, tail[0..fragment_index]);
    errdefer allocator.free(path_query);

    var absolute: std.ArrayList(u8) = .empty;
    errdefer absolute.deinit(allocator);
    try absolute.appendSlice(allocator, schemeText(scheme.scheme));
    var scratch_state = std.heap.ArenaAllocator.init(allocator);
    defer scratch_state.deinit();
    try appendAuthority(
        scratch_state.allocator(),
        allocator,
        &absolute,
        scheme.scheme,
        .{
            .user = "",
            .password = "",
            .host = authority.host,
            .port = authority.port,
        },
    );
    try absolute.appendSlice(allocator, path_query);
    const absolute_uri = try absolute.toOwnedSlice(allocator);

    return .{
        .scheme = scheme.scheme,
        .user = authority.user,
        .password = authority.password,
        .host = authority.host,
        .port = authority.port,
        .path_query = path_query,
        .absolute_without_userinfo = absolute_uri,
    };
}

/// 解码 HTTP 服务端 origin-form 请求目标中的 path，丢弃 query/fragment。
///
/// 对应 `netwox_url_pqf_decode` 仅取 path 的路径规则：percent 解码后保留
/// 原始 `/` 和 `+`（query 的 `+` 空格规则不作用于 path）。非法 percent
/// 编码返回 `InvalidParameter`。
pub fn decodeRequestTargetPath(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const pqf = try decodePqf(arena_state.allocator(), input);
    return allocator.dupe(u8, pqf.path) catch err.Error.OutOfMemory;
}

/// 提取并校验 HTTP 服务端 origin-form 请求目标中的原始 query。
///
/// path/fragment 的 percent 编码仍按 [`decodeRequestTargetPath`] 的规则校验；
/// query 本身保持原样，供后续按参数名解码。
pub fn decodeRequestTargetQuery(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const pqf = try decodePqf(arena_state.allocator(), input);
    return allocator.dupe(u8, pqf.query) catch err.Error.OutOfMemory;
}

/// 从 `application/x-www-form-urlencoded` query/body 中提取并解码指定参数。
///
/// 参数名精确匹配；`+` 解码为空格，非法 percent 编码返回
/// `InvalidParameter`。参数不存在返回 `null`，存在但无 `=` 返回空串。
pub fn decodeQueryParameter(
    allocator: std.mem.Allocator,
    query: []const u8,
    wanted_name: []const u8,
) err.Error!?[]u8 {
    var remaining = query;
    while (remaining.len != 0) {
        const pair: []const u8 = if (std.mem.indexOfScalar(
            u8,
            remaining,
            '&',
        )) |amp_index| blk: {
            const value = remaining[0..amp_index];
            remaining = remaining[amp_index + 1 ..];
            break :blk value;
        } else blk: {
            const value = remaining;
            remaining = "";
            break :blk value;
        };
        const equals_index = std.mem.indexOfScalar(u8, pair, '=');
        const raw_name = if (equals_index) |index|
            pair[0..index]
        else
            pair;
        const name = try percentDecode(allocator, raw_name, true);
        defer allocator.free(name);
        if (!std.mem.eql(u8, name, wanted_name)) continue;
        if (equals_index) |index| {
            return try percentDecode(allocator, pair[index + 1 ..], true);
        }
        return allocator.alloc(u8, 0) catch err.Error.OutOfMemory;
    }
    return null;
}

fn baseDirectory(path: []const u8) err.Error![]const u8 {
    if (path.len == 0) return err.Error.InvalidParameter;
    var index = path.len;
    while (index > 0) {
        index -= 1;
        if (path[index] == '/') return path[0 .. index + 1];
        if (index == 0) return "./";
    }
    return "./";
}

fn canonicalizeAbsolute(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    scheme: SchemeInfo,
    input: []const u8,
    out: *std.ArrayList(u8),
) err.Error!void {
    const rest = input[scheme.prefix_len..];
    const slash_index = std.mem.indexOfScalar(u8, rest, '/');
    const authority_raw = if (slash_index) |index| rest[0..index] else rest;
    const authority = try parseAuthority(arena, scheme.scheme, authority_raw);

    var path_decoded: []const u8 = "/";
    var query_raw: []const u8 = "";
    var fragment_decoded: []const u8 = "";
    if (slash_index) |index| {
        const pqf = try decodePqf(arena, rest[index..]);
        path_decoded = pqf.path;
        query_raw = pqf.query;
        fragment_decoded = pqf.fragment;
    }

    const path_canonical = try canonicalizeUrlPath(arena, path_decoded);
    const query_canonical = try canonicalizeQuery(arena, query_raw);

    try out.appendSlice(allocator, schemeText(scheme.scheme));
    try appendAuthority(arena, allocator, out, scheme.scheme, authority);
    try percentEncode(allocator, out, path_canonical, .path);
    if (query_canonical.len > 0) {
        try out.append(allocator, '?');
        try out.appendSlice(allocator, query_canonical);
    }
    if (fragment_decoded.len > 0) {
        try out.append(allocator, '#');
        try percentEncode(allocator, out, fragment_decoded, .fragment);
    }
}

fn canonicalizeFtp(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    input: []const u8,
    out: *std.ArrayList(u8),
) err.Error!void {
    const rest = input["ftp://".len..];
    const slash_index = std.mem.indexOfScalar(u8, rest, '/');
    const authority_raw = if (slash_index) |index| rest[0..index] else rest;
    const authority = try parseAuthority(arena, .ftp, authority_raw);

    var path_decoded: []const u8 = "./";
    if (slash_index) |index| {
        const after_slash = rest[index + 1 ..];
        if (after_slash.len > 0) {
            const param_index = std.mem.indexOfScalar(u8, after_slash, ';') orelse
                after_slash.len;
            path_decoded = try percentDecode(
                arena,
                after_slash[0..param_index],
                false,
            );
        }
    }
    const path_canonical = try canonicalizeUrlPath(arena, path_decoded);

    try out.appendSlice(allocator, "ftp://");
    try appendAuthority(arena, allocator, out, .ftp, authority);
    try out.append(allocator, '/');

    const path_to_encode = if (std.mem.eql(u8, path_canonical, "."))
        path_canonical[path_canonical.len..]
    else if (std.mem.startsWith(u8, path_canonical, "./"))
        path_canonical[2..]
    else
        path_canonical;
    try percentEncode(allocator, out, path_to_encode, .path);
}

fn canonicalizeRelative(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    input: []const u8,
    out: *std.ArrayList(u8),
) err.Error!void {
    const pqf = try decodePqf(arena, input);
    const path_canonical = try canonicalizeUrlPath(arena, pqf.path);
    const query_canonical = try canonicalizeQuery(arena, pqf.query);

    try percentEncode(allocator, out, path_canonical, .path);
    if (query_canonical.len > 0) {
        try out.append(allocator, '?');
        try out.appendSlice(allocator, query_canonical);
    }
    if (pqf.fragment.len > 0) {
        try out.append(allocator, '#');
        try percentEncode(allocator, out, pqf.fragment, .fragment);
    }
}

fn decodePqf(allocator: std.mem.Allocator, input: []const u8) err.Error!ParsedPqf {
    var path_raw = input;
    var query_raw: []const u8 = "";
    var fragment_raw: []const u8 = "";

    if (std.mem.indexOfScalar(u8, input, '?')) |question_index| {
        path_raw = input[0..question_index];
        const after_question = input[question_index + 1 ..];
        if (std.mem.indexOfScalar(u8, after_question, '#')) |hash_index| {
            query_raw = after_question[0..hash_index];
            fragment_raw = after_question[hash_index + 1 ..];
        } else {
            query_raw = after_question;
        }
    } else if (std.mem.indexOfScalar(u8, input, '#')) |hash_index| {
        path_raw = input[0..hash_index];
        fragment_raw = input[hash_index + 1 ..];
    }

    const path = try percentDecode(allocator, path_raw, false);
    const fragment = try percentDecode(allocator, fragment_raw, false);
    return .{
        .path = path,
        .query = query_raw,
        .fragment = fragment,
    };
}

fn parseAuthority(
    allocator: std.mem.Allocator,
    scheme: Scheme,
    raw: []const u8,
) err.Error!ParsedAuthority {
    if (raw.len == 0) return err.Error.InvalidParameter;

    var user: []u8 = allocator.alloc(u8, 0) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(user);
    var password: []u8 = allocator.alloc(u8, 0) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(password);
    var host_port = raw;

    if (std.mem.indexOfScalar(u8, raw, '@')) |at_index| {
        const userinfo = raw[0..at_index];
        host_port = raw[at_index + 1 ..];
        if (host_port.len == 0) return err.Error.InvalidParameter;

        if (std.mem.indexOfScalar(u8, userinfo, ':')) |colon_index| {
            const decoded_user = try percentDecode(
                allocator,
                userinfo[0..colon_index],
                false,
            );
            allocator.free(user);
            user = decoded_user;
            const decoded_password = try percentDecode(
                allocator,
                userinfo[colon_index + 1 ..],
                false,
            );
            allocator.free(password);
            password = decoded_password;
        } else {
            const decoded_user = try percentDecode(
                allocator,
                userinfo,
                false,
            );
            allocator.free(user);
            user = decoded_user;
        }
    }

    var host_raw: []const u8 = undefined;
    var port = defaultPort(scheme).?;
    if (host_port[0] == '[') {
        const close_index = std.mem.indexOfScalar(u8, host_port, ']') orelse
            return err.Error.InvalidParameter;
        host_raw = host_port[1..close_index];
        const suffix = host_port[close_index + 1 ..];
        if (suffix.len > 0) {
            if (suffix[0] != ':') return err.Error.InvalidParameter;
            port = try parsePort(suffix[1..]);
        }
    } else if (std.mem.indexOfScalar(u8, host_port, ':')) |colon_index| {
        host_raw = host_port[0..colon_index];
        port = try parsePort(host_port[colon_index + 1 ..]);
    } else {
        host_raw = host_port;
    }

    return .{
        .user = user,
        .password = password,
        .host = try percentDecode(allocator, host_raw, false),
        .port = port,
    };
}

fn appendAuthority(
    arena: std.mem.Allocator,
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    scheme: Scheme,
    authority: ParsedAuthority,
) err.Error!void {
    if (authority.user.len > 0) {
        try percentEncode(allocator, out, authority.user, .user_password);
        try out.append(allocator, ':');
        try percentEncode(allocator, out, authority.password, .user_password);
        try out.append(allocator, '@');
    }

    const maybe_ipv6: ?ip.Ipv6Address = ip.Ipv6Address.parse(authority.host) catch null;
    if (maybe_ipv6) |address| {
        const host_text = try address.textAlloc(arena);
        try out.append(allocator, '[');
        try out.appendSlice(allocator, host_text);
        try out.append(allocator, ']');
    } else {
        try percentEncode(allocator, out, authority.host, .host);
    }

    if (authority.port != defaultPort(scheme).?) {
        try out.print(allocator, ":{d}", .{authority.port});
    }
}

fn canonicalizeQuery(
    allocator: std.mem.Allocator,
    raw_query: []const u8,
) err.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var remaining = raw_query;
    var add_amp = false;
    while (remaining.len > 0) {
        const pair: []const u8 = if (std.mem.indexOfScalar(u8, remaining, '&')) |amp_index| blk: {
            const value = remaining[0..amp_index];
            remaining = remaining[amp_index + 1 ..];
            break :blk value;
        } else blk: {
            const value = remaining;
            remaining = remaining[remaining.len..];
            break :blk value;
        };

        const equals_index = std.mem.indexOfScalar(u8, pair, '=');
        const name_raw = if (equals_index) |index| pair[0..index] else pair;
        const name = try percentDecode(allocator, name_raw, true);

        if (add_amp) try out.append(allocator, '&');
        try percentEncode(allocator, &out, name, .query);
        if (equals_index) |index| {
            const value = try percentDecode(allocator, pair[index + 1 ..], true);
            try out.append(allocator, '=');
            try percentEncode(allocator, &out, value, .query);
        }
        add_amp = true;
    }
    return out.toOwnedSlice(allocator);
}

fn canonicalizeUrlPath(
    allocator: std.mem.Allocator,
    path: []const u8,
) err.Error![]const u8 {
    if (path.len == 0) return err.Error.InvalidParameter;

    const ends_with_slash = path[path.len - 1] == '/';
    const canonical = try canonicalizePath(allocator, path);
    if (!ends_with_slash or
        (canonical.len > 0 and canonical[canonical.len - 1] == '/'))
    {
        return canonical;
    }

    const expanded = try allocator.alloc(u8, canonical.len + 1);
    @memcpy(expanded[0..canonical.len], canonical);
    expanded[canonical.len] = '/';
    return expanded;
}

fn canonicalizePath(allocator: std.mem.Allocator, input: []const u8) err.Error![]u8 {
    if (input.len == 0) return err.Error.InvalidParameter;

    if (try tryCanonicalizeSmb(allocator, input)) |smb| return smb;

    if (input.len >= 2 and std.ascii.isAlphabetic(input[0]) and input[1] == ':') {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.append(allocator, std.ascii.toLower(input[0]));
        try out.append(allocator, ':');
        if (input.len == 2) return out.toOwnedSlice(allocator);

        if (isPathSeparator(input[2])) {
            const tail = try canonicalizeSegments(allocator, input[2..], true);
            try out.appendSlice(allocator, tail);
        } else {
            const tail = try canonicalizeSegments(allocator, input[2..], false);
            if (!std.mem.eql(u8, tail, ".")) try out.appendSlice(allocator, tail);
        }
        return out.toOwnedSlice(allocator);
    }

    return canonicalizeSegments(allocator, input, isPathSeparator(input[0]));
}

fn tryCanonicalizeSmb(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error!?[]u8 {
    if (input.len < 2 or !isPathSeparator(input[0]) or !isPathSeparator(input[1])) {
        return null;
    }
    const server_end = findPathSeparator(input, 2) orelse return null;
    if (server_end == 2) return null;
    const server = input[2..server_end];

    const share_start = server_end + 1;
    const share_end = findPathSeparator(input, share_start) orelse input.len;
    if (share_end == share_start) return null;
    const share = input[share_start..share_end];
    const rest = if (share_end == input.len) "/" else input[share_end..];
    const canonical_rest = try canonicalizeSegments(allocator, rest, true);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "//");
    try appendAsciiLower(allocator, &out, server);
    try out.append(allocator, '/');
    try appendAsciiLower(allocator, &out, share);
    try out.appendSlice(allocator, canonical_rest);
    return try out.toOwnedSlice(allocator);
}

fn canonicalizeSegments(
    allocator: std.mem.Allocator,
    input: []const u8,
    absolute: bool,
) err.Error![]u8 {
    var segments: std.ArrayList([]const u8) = .empty;
    defer segments.deinit(allocator);

    var cursor: usize = 0;
    while (cursor < input.len) {
        while (cursor < input.len and isPathSeparator(input[cursor])) : (cursor += 1) {}
        if (cursor == input.len) break;

        const start = cursor;
        while (cursor < input.len and !isPathSeparator(input[cursor])) : (cursor += 1) {}
        const segment = input[start..cursor];

        if (std.mem.eql(u8, segment, ".")) {
            continue;
        }
        if (std.mem.eql(u8, segment, "..")) {
            if (segments.items.len > 0 and
                !std.mem.eql(u8, segments.items[segments.items.len - 1], ".."))
            {
                _ = segments.pop();
            } else if (absolute) {
                return err.Error.InvalidParameter;
            } else {
                try segments.append(allocator, "..");
            }
            continue;
        }
        try segments.append(allocator, segment);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (absolute) try out.append(allocator, '/');
    for (segments.items, 0..) |segment, index| {
        if (index > 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, segment);
    }
    if (!absolute and segments.items.len == 0) try out.append(allocator, '.');
    return out.toOwnedSlice(allocator);
}

fn appendAsciiLower(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
) error{OutOfMemory}!void {
    for (input) |byte| try out.append(allocator, std.ascii.toLower(byte));
}

fn percentDecode(
    allocator: std.mem.Allocator,
    input: []const u8,
    plus_as_space: bool,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var index: usize = 0;
    while (index < input.len) {
        const byte = input[index];
        if (byte == '%') {
            if (input.len - index < 3) return err.Error.InvalidParameter;
            const high = hexValue(input[index + 1]) orelse
                return err.Error.InvalidParameter;
            const low = hexValue(input[index + 2]) orelse
                return err.Error.InvalidParameter;
            try out.append(allocator, (high << 4) | low);
            index += 3;
        } else if (byte == '+' and plus_as_space) {
            try out.append(allocator, ' ');
            index += 1;
        } else {
            try out.append(allocator, byte);
            index += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn percentEncode(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    part: PartType,
) error{OutOfMemory}!void {
    const hex = "0123456789abcdef";
    for (input) |byte| {
        if (isAllowed(part, byte)) {
            try out.append(allocator, byte);
        } else {
            try out.append(allocator, '%');
            try out.append(allocator, hex[byte >> 4]);
            try out.append(allocator, hex[byte & 0x0F]);
        }
    }
}

fn isAllowed(part: PartType, byte: u8) bool {
    if (std.ascii.isAlphanumeric(byte)) return true;
    return switch (part) {
        .path => byte == '_' or byte == '.' or byte == '-' or byte == '+' or byte == '/',
        .query => byte == '_' or byte == '.' or byte == '-' or byte == '=' or byte == '&',
        .fragment => byte == '_' or byte == '.' or byte == '-',
        .host => byte == '.' or byte == '-' or byte == '_',
        .user_password => false,
    };
}

fn hexValue(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

fn parsePort(text: []const u8) err.Error!u16 {
    if (text.len == 0) return err.Error.InvalidParameter;
    var value: u32 = 0;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return err.Error.InvalidParameter;
        value = value * 10 + (byte - '0');
        if (value > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    }
    return @intCast(value);
}

pub fn defaultPort(scheme: Scheme) ?u16 {
    return switch (scheme) {
        .http => 80,
        .https => 443,
        .ftp => 21,
        .none, .unknown => null,
    };
}

pub fn schemeText(scheme: Scheme) []const u8 {
    return switch (scheme) {
        .http => "http://",
        .https => "https://",
        .ftp => "ftp://",
        .none, .unknown => "",
    };
}

fn isPathSeparator(byte: u8) bool {
    return byte == '/' or byte == '\\';
}

fn findPathSeparator(input: []const u8, start: usize) ?usize {
    var index = start;
    while (index < input.len) : (index += 1) {
        if (isPathSeparator(input[index])) return index;
    }
    return null;
}

fn expectCanonical(input: []const u8, expected: []const u8) !void {
    const actual = try canonicalize(std.testing.allocator, input);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

fn expectResolved(
    page_url: []const u8,
    base_href: []const u8,
    input: []const u8,
    expected: []const u8,
) !void {
    const actual = try resolve(
        std.testing.allocator,
        page_url,
        base_href,
        input,
    );
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

test "url_decode_scheme_matches_netwox_prefixes" {
    try std.testing.expectEqual(Scheme.http, decodeScheme("http://example").scheme);
    try std.testing.expectEqual(@as(usize, 7), decodeScheme("http://example").prefix_len);
    try std.testing.expectEqual(Scheme.https, decodeScheme("https://example").scheme);
    try std.testing.expectEqual(@as(usize, 8), decodeScheme("https://example").prefix_len);
    try std.testing.expectEqual(Scheme.ftp, decodeScheme("ftp://example").scheme);
    try std.testing.expectEqual(@as(usize, 6), decodeScheme("ftp://example").prefix_len);
    try std.testing.expectEqual(Scheme.unknown, decodeScheme("mailto:user@example").scheme);
    try std.testing.expectEqual(Scheme.unknown, decodeScheme("HTTPS://example").scheme);
    try std.testing.expectEqual(Scheme.none, decodeScheme("../path").scheme);
    try std.testing.expectEqual(Scheme.none, decodeScheme("1abc:def").scheme);
}

// spec `url_canon_collapses_dotdot`
test "url_canon_collapses_dotdot" {
    try expectCanonical("http://server/path/../foo", "http://server/foo");
    try expectCanonical("https://server/a/b/../../c/", "https://server/c/");
    try expectCanonical("/a/b/../c", "/a/c");
}

test "url_canon_normalizes_http_components" {
    try expectCanonical(
        "http://user:p%40ss@Example.COM:80/a%2Fb/./c?x=a+b&y=1%2fz#f%20g",
        "http://user:p%40ss@Example.COM/a/b/c?x=a%20b&y=1%2fz#f%20g",
    );
    try expectCanonical("http://example.test", "http://example.test/");
    try expectCanonical("http://example.test/path?", "http://example.test/path");
    try expectCanonical("http://example.test/path#", "http://example.test/path");
    try expectCanonical("http://host?q", "http://host%3fq/");
}

test "url_canon_normalizes_ports_and_ipv6_hosts" {
    try expectCanonical("https://example.test:443/path", "https://example.test/path");
    try expectCanonical("http://example.test:080", "http://example.test/");
    try expectCanonical(
        "http://[2001:0DB8:0:0:0:0:0:1]:8080/x",
        "http://[2001:db8::1]:8080/x",
    );
    try expectCanonical("http://[Host]/", "http://Host/");
}

test "url_canon_normalizes_ftp_paths_and_ignores_type_params" {
    try expectCanonical("ftp://ftp.example/a/../b;type=i", "ftp://ftp.example/b");
    try expectCanonical("ftp://ftp.example", "ftp://ftp.example/");
    try expectCanonical("ftp://ftp.example/dir/", "ftp://ftp.example/dir/");
    try expectCanonical(
        "ftp://ftp.example/a?b#c",
        "ftp://ftp.example/a%3fb%23c",
    );
    try expectCanonical("ftp://ftp.example:21//dir", "ftp://ftp.example//dir");
    try expectCanonical("ftp://ftp.example/a%3bb;type=i", "ftp://ftp.example/a%3bb");
    try expectCanonical("ftp://ftp.example/C:/Dir/../File", "ftp://ftp.example/c%3a/File");
}

test "url_canon_relative_and_query_rules" {
    try expectCanonical("../a/./b/../c?x=a+b", "../a/c?x=a%20b");
    try expectCanonical("./foo#f%2f", "foo#f%2f");
    try expectCanonical("http://h/p?a&&b=&c", "http://h/p?a&&b=&c");
    try expectCanonical("http://h/p?a%3Db", "http://h/p?a=b");
    try expectCanonical("http://h/p?a=1%262", "http://h/p?a=1&2");
}

test "url_canon_preserves_netwox_userinfo_rules" {
    try expectCanonical("http://user@Host/", "http://user:@Host/");
    try expectCanonical("http://:pass@Host/", "http://Host/");
    try expectCanonical(
        "http://User%20Name:P%40ss@Host/",
        "http://User%20Name:P%40ss@Host/",
    );
}

test "url_canon_uses_netwib_path_collapse_rules" {
    try expectCanonical("http://h/a//b", "http://h/a/b");
    try expectCanonical("http://h/a/b/..", "http://h/a");
    try expectCanonical("//Server/Share/a/..", "//server/share/");
    try expectCanonical("http://h//Server/Share", "http://h//server/share/");
    try expectCanonical("http://h//onlyone", "http://h/onlyone");
    try expectCanonical("http://h/a%5Cb", "http://h/a/b");
}

test "url_canon_rejects_invalid_and_unknown_schemes" {
    try std.testing.expectError(
        err.Error.NotImplemented,
        canonicalize(std.testing.allocator, "mailto:user@example.com"),
    );
    const invalid = [_][]const u8{
        "",
        "http://",
        "http:///path",
        "http://server/%zz",
        "http://server/x?q=%",
        "?q=1",
        "#fragment",
        "http://[::1",
        "http://[::1]suffix/",
        "http://host:70000/",
        "http://host:abc/",
        "http://host:/x",
        "/../x",
    };
    for (invalid) |input| {
        try std.testing.expectError(
            err.Error.InvalidParameter,
            canonicalize(std.testing.allocator, input),
        );
    }
}

test "url_resolve_relative_uses_page_directory" {
    try expectResolved(
        "http://srv/R/index.html",
        "",
        "../S/img.png",
        "http://srv/S/img.png",
    );
    try expectResolved(
        "http://srv/R/index.html",
        "",
        "/root.png",
        "http://srv/root.png",
    );
    try expectResolved(
        "http://srv/R/",
        "",
        "a/../b?x=a+b",
        "http://srv/R/b?x=a%20b",
    );
    try expectResolved(
        "http://srv/R/index.html",
        "",
        "http://OTHER:80/a/../b",
        "http://OTHER/b",
    );
    try expectResolved(
        "http://srv:80/R/index.html",
        "",
        "x",
        "http://srv:80/R/x",
    );
}

test "url_resolve_uses_canonical_base_href" {
    try expectResolved(
        "http://srv/R/index.html",
        "http://base.test/Dir/",
        "img.png",
        "http://base.test/Dir/img.png",
    );
    try expectResolved(
        "http://srv/R/index.html",
        "http://base.test/Dir/",
        "../x",
        "http://base.test/x",
    );
}

test "url_resolve_preserves_netwox_ftp_resolution_rules" {
    try expectResolved(
        "ftp://host/R/index",
        "",
        "img.png",
        "ftp://host/R/img.png",
    );
    try expectResolved(
        "ftp://host/R/index",
        "",
        "/img.png",
        "ftp://host//img.png",
    );
}

test "url_resolve_rejects_unsupported_or_invalid_inputs" {
    try std.testing.expectError(
        err.Error.NotImplemented,
        resolve(std.testing.allocator, "http://host/R/", "", "mailto:a@b"),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        resolve(std.testing.allocator, "mailto:a@b", "", "x.png"),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        resolve(std.testing.allocator, "http://host/R/", "/relative/", "x.png"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        resolve(std.testing.allocator, "http://host/R/", "", "?q=1"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        resolve(std.testing.allocator, "http://host/R/", "", "http://x/%zz"),
    );
}

test "url_parse_uri_components" {
    const allocator = std.testing.allocator;
    var parsed = try parseUri(
        allocator,
        "http://user:pa%73s@[2001:db8::1]:8080/a%20b?x=1#frag",
    );
    defer parsed.deinit(allocator);

    try std.testing.expectEqual(Scheme.http, parsed.scheme);
    try std.testing.expectEqualStrings("user", parsed.user);
    try std.testing.expectEqualStrings("pass", parsed.password);
    try std.testing.expectEqualStrings("2001:db8::1", parsed.host);
    try std.testing.expectEqual(@as(u16, 8080), parsed.port);
    try std.testing.expectEqualStrings("/a%20b?x=1", parsed.path_query);
    try std.testing.expectEqualStrings(
        "http://[2001:db8::1]:8080/a%20b?x=1",
        parsed.absolute_without_userinfo,
    );

    var default_port = try parseUri(allocator, "http://example.test");
    defer default_port.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 80), default_port.port);
    try std.testing.expectEqualStrings("/", default_port.path_query);
    try std.testing.expectEqualStrings(
        "http://example.test/",
        default_port.absolute_without_userinfo,
    );
}

test "url_decode_request_target_path_strips_query_and_plus" {
    const path = try decodeRequestTargetPath(
        std.testing.allocator,
        "/a%20b+c?x=1&y=two+words",
    );
    defer std.testing.allocator.free(path);
    try std.testing.expectEqualStrings("/a b+c", path);
}

test "url_decode_request_target_query_validates_and_keeps_raw_query" {
    const allocator = std.testing.allocator;
    const query = try decodeRequestTargetQuery(
        allocator,
        "/exec?x=a+b&cmd=%2Fbin%2Fsh#frag",
    );
    defer allocator.free(query);
    try std.testing.expectEqualStrings("x=a+b&cmd=%2Fbin%2Fsh", query);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeRequestTargetQuery(allocator, "/bad%zz?cmd=x"),
    );
}

test "url_decode_query_parameter_searches_decodes_and_preserves_empty" {
    const allocator = std.testing.allocator;
    const command = (try decodeQueryParameter(
        allocator,
        "x=a+b&cmd=%2Fbin%2Fsh+-c+%22pwd%3Bls%22",
        "cmd",
    )).?;
    defer allocator.free(command);
    try std.testing.expectEqualStrings("/bin/sh -c \"pwd;ls\"", command);

    const empty = (try decodeQueryParameter(allocator, "cmd", "cmd")).?;
    defer allocator.free(empty);
    try std.testing.expectEqualStrings("", empty);
    try std.testing.expect((try decodeQueryParameter(
        allocator,
        "x=1&y=2",
        "cmd",
    )) == null);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeQueryParameter(allocator, "cmd=%zz", "cmd"),
    );
}
