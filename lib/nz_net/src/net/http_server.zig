//! HTTP/1.0 明文静态文件多客户服务端。
//!
//! 对照 `spec/netwib/proto-http.md`、`modules/http/httpser*.c` 与
//! `tools/000125.c`：仅实现 GET；提供常规文件、目录列表、目录尾斜杠
//! 重定向、符号链接说明页、可选 Basic 认证与客户端 IP 过滤。所有请求
//! 路径均限制在 `rootdir` 内，并拒绝穿越中间符号链接。

const std = @import("std");
const builtin = @import("builtin");
const decode = @import("../dat/decode.zig");
const url = @import("../dat/url.zig");
const ip = @import("ip.zig");
const ip_set = @import("ip_set.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;
const IpAddressSet = ip_set.IpAddressSet;

/// HTTP 服务端缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 60_000;

/// HTTP 服务端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 底层 TCP 监听、接受或连接 I/O 失败。
    Channel,
};

/// 解析后的 Basic 认证字段。
pub const BasicAuth = struct {
    /// 解码后的用户名。
    login: []const u8,
    /// 解码后的密码。
    password: []const u8,
};

/// 解析后的 HTTP 请求。
pub const Request = struct {
    /// 请求方法文本。
    method: []const u8,
    /// 原始请求目标。
    target: []const u8,
    /// 可选 Basic 认证；格式非法或缺失时为 null。
    authorization: ?BasicAuth = null,
    /// POST body；未配置处理器或 GET 请求时为空。
    body: []const u8 = "",
    /// POST body 在超时或对端提前结束时为 true。
    body_incomplete: bool = false,
};

/// 自定义处理器返回的 HTTP 响应。
pub const Response = struct {
    /// 三或四位状态码。
    status_code: u16 = 200,
    /// 状态消息。
    status_message: []const u8 = "Ok",
    /// 可选 Content-Type。
    content_type: ?[]const u8 = "text/html",
    /// 完整响应体。
    body: []const u8 = "",
};

/// 可注入 HTTP 处理器；处理函数在单请求 arena 上执行。
pub const Handler = struct {
    /// 调用方上下文。
    context: ?*anyopaque = null,
    /// 处理请求并返回完整响应。
    callback: *const fn (
        ?*anyopaque,
        std.mem.Allocator,
        Request,
    ) Error!Response,

    /// 调用处理器。
    pub fn handle(
        self: Handler,
        allocator: std.mem.Allocator,
        request: Request,
    ) Error!Response {
        return self.callback(self.context, allocator, request);
    }
};

/// HTTP 服务端配置。
pub const Config = struct {
    /// 对外文件根目录，缺省 `.`。
    rootdir: []const u8 = ".",
    /// 可选必需 Basic 认证用户名；空表示不认证。
    login: []const u8 = "",
    /// 可选必需 Basic 认证密码。
    password: []const u8 = "",
    /// 等待请求行的超时毫秒数，缺省 60000。
    timeout_ms: u32 = default_timeout_ms,
    /// 可选允许客户端集合；null 表示全部允许。
    allowed_clients: ?*const IpAddressSet = null,
    /// 拒绝客户端时的跟踪 writer。
    trace: ?*std.Io.Writer = null,
    /// 自定义请求处理器；null 时使用工具 125 的静态文件服务。
    handler: ?Handler = null,
};

/// HTTP 服务端实例。
pub const Server = struct {
    allocator: std.mem.Allocator,
    config: Config,

    /// 构造服务端。
    pub fn init(allocator: std.mem.Allocator, config: Config) Server {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    /// 真实/假 TCP 多客户接受循环。
    pub fn serve(
        self: *Server,
        io: std.Io,
        listener: anytype,
    ) Error!void {
        while (true) {
            var control = listener.accept() catch |accept_error| switch (accept_error) {
                error.DataEnded => break,
                error.NotAvailable => continue,
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
            self.serveConnection(io, &control) catch |session_error|
                switch (session_error) {
                    error.OutOfMemory => {
                        control.close();
                        return error.OutOfMemory;
                    },
                    error.Channel => {},
                };
            control.close();
        }
    }

    /// 在一条已接受的 TCP 连接上处理一个 HTTP 请求。
    pub fn serveConnection(
        self: *Server,
        io: std.Io,
        control: anytype,
    ) Error!void {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        if (!self.clientAllowed(control)) {
            self.traceDeniedClient(arena, control);
            return self.sendError(
                arena,
                control,
                403,
                "Your address is forbidden",
            );
        }

        const request = try self.readRequest(arena, io, control) orelse return;
        if (self.config.handler) |handler| {
            const response = try handler.handle(arena, request);
            return self.sendResponse(arena, control, response);
        }
        try self.answer(arena, io, control, request);
    }

    fn clientAllowed(self: *const Server, control: anytype) bool {
        const allowed = self.config.allowed_clients orelse return true;
        const remote_ip = control.remoteIp() orelse return false;
        return allowed.contains(remote_ip);
    }

    fn traceDeniedClient(
        self: *const Server,
        allocator: std.mem.Allocator,
        control: anytype,
    ) void {
        const writer = self.config.trace orelse return;
        const remote_ip = control.remoteIp() orelse return;
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(allocator);
        remote_ip.writeText(allocator, &text) catch return;
        writer.print(
            "IP address {s} is not allowed\n",
            .{text.items},
        ) catch {};
        writer.flush() catch {};
    }

    fn readRequest(
        self: *Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        control: anytype,
    ) Error!?Request {
        var reader = sock.TcpLineReader(@TypeOf(control)).init(
            allocator,
            control,
        );
        defer reader.deinit();
        const timeout = if (self.config.timeout_ms == 0)
            null
        else
            self.config.timeout_ms;

        const first_result = reader.readLine(io, timeout) catch |read_error|
            return mapReadError(read_error);
        const first_line = switch (first_result) {
            .ended, .timeout => return null,
            .line => |value| value,
        };
        var request = try parseRequestLine(allocator, first_line) orelse return null;
        var auth_seen = false;
        var content_length: ?usize = null;

        while (true) {
            const result = reader.readLine(io, timeout) catch |read_error|
                return mapReadError(read_error);
            const line = switch (result) {
                .ended, .timeout => return null,
                .line => |value| value,
            };
            if (line.len == 0) {
                if (self.config.handler != null and
                    std.mem.eql(u8, request.method, "POST"))
                {
                    try readPostBody(
                        allocator,
                        &reader,
                        &request,
                        content_length,
                        timeout,
                    );
                }
                return request;
            }

            const field = splitHeaderLine(line) orelse continue;
            if (!auth_seen and
                std.ascii.eqlIgnoreCase(field.name, "Authorization"))
            {
                auth_seen = true;
                request.authorization = try parseBasicAuthorization(
                    allocator,
                    field.value,
                );
            }
            if (content_length == null and
                std.ascii.eqlIgnoreCase(field.name, "Content-Length"))
            {
                const parsed = std.fmt.parseInt(
                    u32,
                    field.value,
                    10,
                ) catch return null;
                content_length = parsed;
            }
        }
    }

    fn answer(
        self: *Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        control: anytype,
        request: Request,
    ) Error!void {
        if (!std.mem.eql(u8, request.method, "GET")) {
            return self.sendError(
                allocator,
                control,
                501,
                "Only GET method is implemented",
            );
        }

        if (self.config.login.len != 0) {
            const auth = request.authorization;
            const allowed = if (auth) |value|
                std.mem.eql(u8, self.config.login, value.login) and
                    std.mem.eql(u8, self.config.password, value.password)
            else
                false;
            if (!allowed) {
                return self.sendError(
                    allocator,
                    control,
                    401,
                    "Bad login and password",
                );
            }
        }

        const decoded_path = url.decodeRequestTargetPath(
            allocator,
            request.target,
        ) catch |decode_error| switch (decode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.sendError(
                allocator,
                control,
                400,
                "URI not decoded",
            ),
        };
        if (decoded_path.len == 0 or decoded_path[0] != '/') {
            return self.sendError(
                allocator,
                control,
                400,
                "URI not canonized",
            );
        }

        const real_path = resolvePath(
            io,
            allocator,
            self.config.rootdir,
            decoded_path,
        ) catch |path_error| switch (path_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BadPath => return self.sendError(
                allocator,
                control,
                400,
                "URI not canonized",
            ),
        };

        const stat = std.Io.Dir.cwd().statFile(
            io,
            real_path,
            .{ .follow_symlinks = false },
        ) catch {
            return self.sendError(allocator, control, 404, "not found");
        };

        switch (stat.kind) {
            .file => return self.sendFile(allocator, io, control, real_path),
            .sym_link => return self.sendLink(
                allocator,
                io,
                control,
                real_path,
            ),
            .directory => {
                if (decoded_path[decoded_path.len - 1] == '/') {
                    return self.sendDirectory(
                        allocator,
                        io,
                        control,
                        real_path,
                        decoded_path,
                    );
                }
                var target: std.ArrayList(u8) = .empty;
                defer target.deinit(allocator);
                target.appendSlice(allocator, decoded_path) catch
                    return error.OutOfMemory;
                target.append(allocator, '/') catch
                    return error.OutOfMemory;
                return self.sendDirectoryRedirect(
                    allocator,
                    control,
                    target.items,
                );
            },
            else => return self.sendError(
                allocator,
                control,
                501,
                "Unsupported filename type",
            ),
        }
    }

    fn sendFile(
        self: *Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        control: anytype,
        real_path: []const u8,
    ) Error!void {
        var file = std.Io.Dir.cwd().openFile(io, real_path, .{}) catch {
            return self.sendError(allocator, control, 404, "not found");
        };
        defer file.close(io);

        try self.sendStatusHeaders(
            allocator,
            control,
            200,
            "Ok",
            null,
            null,
        );
        var buffer: [8192]u8 = undefined;
        var offset: u64 = 0;
        while (true) {
            const count = file.readPositionalAll(
                io,
                &buffer,
                offset,
            ) catch return error.Channel;
            if (count == 0) break;
            offset += count;
            try writeBytes(control, buffer[0..count]);
        }
    }

    fn sendDirectory(
        self: *Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        control: anytype,
        real_path: []const u8,
        decoded_path: []const u8,
    ) Error!void {
        var directory = std.Io.Dir.cwd().openDir(
            io,
            real_path,
            .{ .iterate = true },
        ) catch {
            return self.sendError(allocator, control, 404, "not found");
        };
        defer directory.close(io);

        var items: std.ArrayList(ListingItem) = .empty;
        var iterator = directory.iterate();
        while (true) {
            const maybe_entry = iterator.next(io) catch return error.Channel;
            const entry = maybe_entry orelse break;
            const name = allocator.dupe(u8, entry.name) catch
                return error.OutOfMemory;
            items.append(allocator, .{
                .name = name,
                .is_directory = entry.kind == .directory,
            }) catch return error.OutOfMemory;
        }
        std.mem.sort(
            ListingItem,
            items.items,
            {},
            struct {
                fn lessThan(_: void, left: ListingItem, right: ListingItem) bool {
                    return std.mem.lessThan(u8, left.name, right.name);
                }
            }.lessThan,
        );

        try self.sendStatusHeaders(
            allocator,
            control,
            200,
            "Ok",
            "text/html",
            null,
        );
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.appendSlice(allocator, "<HTML><BODY><H1>Directory ") catch
            return error.OutOfMemory;
        body.appendSlice(allocator, decoded_path) catch
            return error.OutOfMemory;
        body.appendSlice(allocator, "</H1><HR><PRE>") catch
            return error.OutOfMemory;
        if (!std.mem.eql(u8, decoded_path, "/")) {
            body.appendSlice(allocator, "<A HREF=\"..\">..</A>\n") catch
                return error.OutOfMemory;
        }
        for (items.items) |item| {
            const suffix = if (item.is_directory) "/" else "";
            body.print(
                allocator,
                "<A HREF=\"{s}{s}\">{s}{s}</A>\n",
                .{ item.name, suffix, item.name, suffix },
            ) catch return error.OutOfMemory;
        }
        body.appendSlice(
            allocator,
            "</PRE></BODY></HTML>\n",
        ) catch return error.OutOfMemory;
        try writeBytes(control, body.items);
    }

    fn sendDirectoryRedirect(
        self: *Server,
        allocator: std.mem.Allocator,
        control: anytype,
        redirect_path: []const u8,
    ) Error!void {
        try self.sendStatusHeaders(
            allocator,
            control,
            301,
            "Permanently moved",
            "text/html",
            redirect_path,
        );
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.print(
            allocator,
            "<HTML><BODY><PRE>Directory is at : " ++
                "<A HREF=\"{s}\">{s}</A>\n" ++
                "</PRE></BODY></HTML>\n",
            .{ redirect_path, redirect_path },
        ) catch return error.OutOfMemory;
        try writeBytes(control, body.items);
    }

    fn sendLink(
        self: *Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        control: anytype,
        real_path: []const u8,
    ) Error!void {
        var target_buffer: [4096]u8 = undefined;
        const length = std.Io.Dir.cwd().readLink(
            io,
            real_path,
            &target_buffer,
        ) catch {
            return self.sendError(allocator, control, 404, "not found");
        };
        const target = target_buffer[0..length];
        try self.sendStatusHeaders(
            allocator,
            control,
            200,
            "Ok",
            "text/html",
            null,
        );
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.appendSlice(allocator, "<HTML><BODY><PRE>Link points to : ") catch
            return error.OutOfMemory;
        body.print(
            allocator,
            "<A HREF=\"{s}\">{s}</A>\n",
            .{ target, target },
        ) catch return error.OutOfMemory;
        body.appendSlice(
            allocator,
            "</PRE></BODY></HTML>\n",
        ) catch return error.OutOfMemory;
        try writeBytes(control, body.items);
    }

    fn sendError(
        self: *Server,
        allocator: std.mem.Allocator,
        control: anytype,
        status_code: u16,
        message: []const u8,
    ) Error!void {
        try self.sendStatusHeaders(
            allocator,
            control,
            status_code,
            message,
            "text/html",
            null,
        );
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.print(
            allocator,
            "<HTML><BODY><PRE>Error {d} : {s}</PRE></BODY></HTML>\n",
            .{ status_code, message },
        ) catch return error.OutOfMemory;
        try writeBytes(control, body.items);
    }

    fn sendResponse(
        self: *Server,
        allocator: std.mem.Allocator,
        control: anytype,
        response: Response,
    ) Error!void {
        try self.sendStatusHeaders(
            allocator,
            control,
            response.status_code,
            response.status_message,
            response.content_type,
            null,
        );
        try writeBytes(control, response.body);
    }

    fn sendStatusHeaders(
        self: *Server,
        allocator: std.mem.Allocator,
        control: anytype,
        status_code: u16,
        status_message: []const u8,
        content_type: ?[]const u8,
        location: ?[]const u8,
    ) Error!void {
        var headers: std.ArrayList(u8) = .empty;
        defer headers.deinit(allocator);
        headers.print(
            allocator,
            "HTTP/1.0 {d} {s}\r\n",
            .{ status_code, status_message },
        ) catch return error.OutOfMemory;
        if (self.config.login.len != 0) {
            headers.appendSlice(
                allocator,
                "WWW-Authenticate: Basic realm=\"HTTP Server\"\r\n",
            ) catch return error.OutOfMemory;
        }
        headers.appendSlice(
            allocator,
            "Connection: Close\r\n",
        ) catch return error.OutOfMemory;
        if (content_type) |value| {
            headers.print(
                allocator,
                "Content-Type: {s}\r\n",
                .{value},
            ) catch return error.OutOfMemory;
        }
        if (location) |value| {
            headers.print(
                allocator,
                "Location: {s}\r\n",
                .{value},
            ) catch return error.OutOfMemory;
        }
        headers.appendSlice(allocator, "\r\n") catch
            return error.OutOfMemory;
        try writeBytes(control, headers.items);
    }
};

fn readPostBody(
    allocator: std.mem.Allocator,
    reader: anytype,
    request: *Request,
    content_length: ?usize,
    timeout: ?u32,
) Error!void {
    const body = if (content_length) |length|
        try readBodyWithLength(allocator, reader, length, timeout)
    else
        try readBodyUntilEnd(allocator, reader, timeout);
    if (body) |bytes| {
        request.body = bytes;
    } else {
        request.body_incomplete = true;
    }
}

fn readBodyWithLength(
    allocator: std.mem.Allocator,
    reader: anytype,
    length: usize,
    timeout: ?u32,
) Error!?[]const u8 {
    if (length == 0) return "";
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    body.ensureTotalCapacity(allocator, length) catch
        return error.OutOfMemory;
    var buffer: [4096]u8 = undefined;
    while (body.items.len < length) {
        const remaining = length - body.items.len;
        const chunk = buffer[0..@min(buffer.len, remaining)];
        const result = reader.read(chunk, timeout) catch |read_error|
            return mapReadError(read_error);
        switch (result) {
            .ended, .timeout => return null,
            .data => |bytes| {
                if (bytes.len == 0) return null;
                body.appendSlice(allocator, bytes) catch
                    return error.OutOfMemory;
            },
        }
    }
    return body.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn readBodyUntilEnd(
    allocator: std.mem.Allocator,
    reader: anytype,
    timeout: ?u32,
) Error!?[]const u8 {
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    var buffer: [4096]u8 = undefined;
    while (true) {
        const result = reader.read(&buffer, timeout) catch |read_error|
            return mapReadError(read_error);
        switch (result) {
            .ended => return body.toOwnedSlice(allocator) catch
                return error.OutOfMemory,
            .timeout => return null,
            .data => |bytes| {
                if (bytes.len == 0) return null;
                body.appendSlice(allocator, bytes) catch
                    return error.OutOfMemory;
            },
        }
    }
}

const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

const ListingItem = struct {
    name: []const u8,
    is_directory: bool,
};

const PathError = error{
    OutOfMemory,
    BadPath,
};

fn parseRequestLine(
    allocator: std.mem.Allocator,
    line: []const u8,
) Error!?Request {
    const first_space = std.mem.indexOfScalar(u8, line, ' ') orelse return null;
    if (first_space == 0) return null;
    const rest = line[first_space + 1 ..];
    const second_space = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
    if (second_space == 0) return null;
    const method = line[0..first_space];
    const target = rest[0..second_space];
    const version = rest[second_space + 1 ..];
    if (!std.mem.startsWith(u8, version, "HTTP/") or version.len == 5) {
        return null;
    }
    return .{
        .method = allocator.dupe(u8, method) catch return error.OutOfMemory,
        .target = allocator.dupe(u8, target) catch return error.OutOfMemory,
    };
}

fn splitHeaderLine(line: []const u8) ?HeaderField {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return null;
    const name = std.mem.trim(u8, line[0..colon], " \t");
    if (name.len == 0) return null;
    return .{
        .name = name,
        .value = std.mem.trim(u8, line[colon + 1 ..], " \t"),
    };
}

fn parseBasicAuthorization(
    allocator: std.mem.Allocator,
    value: []const u8,
) Error!?BasicAuth {
    if (value.len < 6 or !std.ascii.eqlIgnoreCase(value[0..6], "Basic ")) {
        return null;
    }
    const encoded = std.mem.trim(u8, value[6..], " \t");
    const decoded = decode.decodeInput(
        allocator,
        encoded,
        .base64,
    ) catch |decode_error| switch (decode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const colon = std.mem.indexOfScalar(u8, decoded, ':') orelse return null;
    return .{
        .login = decoded[0..colon],
        .password = decoded[colon + 1 ..],
    };
}

fn resolvePath(
    io: std.Io,
    allocator: std.mem.Allocator,
    rootdir: []const u8,
    decoded_path: []const u8,
) PathError![]u8 {
    var segments: std.ArrayList([]const u8) = .empty;
    var parts = std.mem.splitScalar(u8, decoded_path, '/');
    while (parts.next()) |segment| {
        if (segment.len == 0 or std.mem.eql(u8, segment, ".")) continue;
        if (std.mem.eql(u8, segment, "..")) {
            if (segments.items.len == 0) return error.BadPath;
            _ = segments.pop();
            continue;
        }
        if (std.mem.indexOfScalar(u8, segment, 0) != null or
            std.mem.indexOfScalar(u8, segment, '\\') != null)
        {
            return error.BadPath;
        }
        if (builtin.target.os.tag == .windows and
            std.mem.indexOfScalar(u8, segment, ':') != null)
        {
            return error.BadPath;
        }
        segments.append(allocator, segment) catch return error.OutOfMemory;
    }

    const intermediate_count = if (segments.items.len == 0)
        0
    else
        segments.items.len - 1;
    try ensureNoSymlinkTraversal(
        io,
        allocator,
        rootdir,
        segments.items[0..intermediate_count],
    );

    if (segments.items.len == 0) {
        return allocator.dupe(u8, rootdir) catch return error.OutOfMemory;
    }
    var relative: std.ArrayList(u8) = .empty;
    defer relative.deinit(allocator);
    for (segments.items, 0..) |segment, index| {
        if (index != 0) {
            relative.append(allocator, '/') catch return error.OutOfMemory;
        }
        relative.appendSlice(allocator, segment) catch
            return error.OutOfMemory;
    }
    return std.fs.path.join(
        allocator,
        &.{ rootdir, relative.items },
    ) catch return error.OutOfMemory;
}

fn ensureNoSymlinkTraversal(
    io: std.Io,
    allocator: std.mem.Allocator,
    rootdir: []const u8,
    segments: []const []const u8,
) PathError!void {
    var current: std.ArrayList(u8) = .empty;
    defer current.deinit(allocator);
    current.appendSlice(allocator, rootdir) catch return error.OutOfMemory;
    for (segments) |segment| {
        if (current.items.len != 0 and
            current.items[current.items.len - 1] != std.fs.path.sep)
        {
            current.append(allocator, std.fs.path.sep) catch
                return error.OutOfMemory;
        }
        current.appendSlice(allocator, segment) catch
            return error.OutOfMemory;
        const stat = std.Io.Dir.cwd().statFile(
            io,
            current.items,
            .{ .follow_symlinks = false },
        ) catch |stat_error| switch (stat_error) {
            error.FileNotFound, error.NotDir => break,
            else => return error.BadPath,
        };
        if (stat.kind == .sym_link) return error.BadPath;
    }
}

fn mapReadError(read_error: anyerror) Error {
    return switch (read_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Channel,
    };
}

fn writeBytes(control: anytype, data: []const u8) Error!void {
    control.write(data) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Channel,
    };
}

test "http_server_rootdir_default_dot" {
    const config = Config{};
    try std.testing.expectEqualStrings(".", config.rootdir);
    try std.testing.expectEqual(@as(u32, 60_000), config.timeout_ms);
    try std.testing.expect(config.allowed_clients == null);
}

test "http_server_rejects_root_escape" {
    try std.testing.expectError(
        error.BadPath,
        resolvePath(
            std.testing.io,
            std.testing.allocator,
            ".",
            "/../secret",
        ),
    );
}

fn echoHandler(
    _: ?*anyopaque,
    _: std.mem.Allocator,
    request: Request,
) Error!Response {
    return .{
        .status_code = 200,
        .status_message = "Ok",
        .content_type = "text/plain",
        .body = request.body,
    };
}

test "http_server_handler_reads_buffered_post_body" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{
        .data = "POST /echo HTTP/1.0\r\nContent-Length: 5\r\n\r\nhello",
    }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    const connections = [_]*sock.FakeTcpClient{&client};
    var listener = sock.FakeTcpServer.init(&connections);
    var server = Server.init(allocator, .{
        .handler = .{ .callback = echoHandler },
    });

    try server.serve(std.testing.io, &listener);
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(allocator);
    for (client.sent.items) |part| try received.appendSlice(allocator, part);
    try std.testing.expect(std.mem.startsWith(
        u8,
        received.items,
        "HTTP/1.0 200 Ok\r\n",
    ));
    try std.testing.expect(std.mem.endsWith(
        u8,
        received.items,
        "\r\n\r\nhello",
    ));
}
