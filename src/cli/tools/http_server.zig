//! 工具 125：HTTP 服务端（http-server）。
//!
//! 对照 `spec/netwox/http/125.md`、`tools/000125.c` 与
//! `modules/http/httpser*.c`：监听 TCP/80，仅实现 GET，以 `--rootdir`
//! 为根目录提供静态文件、目录列表与重定向，并支持可选 Basic 认证、
//! 客户端 IP 过滤与超时。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;
const http_server = nz_net.net.http_server;

const default_port: u16 = 80;
const default_timeout_ms: u32 = http_server.default_timeout_ms;

/// 工具 125 失败。
pub const HttpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或会话循环失败。
    Channel,
    /// 服务端输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    rootdir: []const u8,
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 多客户监听。
pub fn runHttpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return HttpServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP server");
                    return HttpServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP HTTP server", null);
                    return HttpServerError.Channel;
                },
            };
            defer listener.close();
            try serve(ctx, options, &listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 服务端运行（测试/回放）。
pub fn runHttpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    failure: ?*Fail,
) HttpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) HttpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return HttpServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return HttpServerError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_mulser,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    failure: ?*Fail,
) HttpServerError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    const config = http_server.Config{
        .rootdir = options.rootdir,
        .login = options.login,
        .password = options.password,
        .timeout_ms = options.timeout_ms,
        .allowed_clients = allowed_ptr,
        .trace = ctx.stdout,
    };
    var server = http_server.Server.init(ctx.allocator, config);
    server.serve(ctx.io, listener) catch |serve_error| switch (serve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Channel => {
            setOperationFailure(failure, "HTTP server");
            return HttpServerError.Channel;
        },
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "HTTP server output");
        return HttpServerError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpServerError!ParseOutcome {
    const schema = tool_schemas.tool125Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return HttpServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_port,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype_text, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype_text, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype_text);
                    return HttpServerError.Parse;
                };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(
                    ctx.allocator,
                    text,
                ) catch |set_error| switch (set_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setInvalid(failure, "allowed-clients", text);
                        return HttpServerError.Parse;
                    },
                };
                break :blk set;
            } else null;

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .rootdir = optionalNonEmpty(values.getString('r')) orelse ".",
                .login = values.getString('l') orelse "",
                .password = values.getString('L') orelse "",
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) HttpServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return HttpServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) HttpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return HttpServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) HttpServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return HttpServerError.Parse;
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

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(125).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -r|--rootdir       local root directory (default: .)");
    try buf.writeAll("\n  -l|--login         username needed to access");
    try buf.writeAll("\n  -L|--password      password needed to access");
    try buf.writeAll(
        "\n  -P|--src-port      listening port (advanced, default: 80)",
    );
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll(
        "\n  -E|--src-eth       virtual server source Ethernet (advanced)",
    );
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

fn joinSent(
    allocator: std.mem.Allocator,
    client: *FakeTcpClient,
) ![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    for (client.sent.items) |part| {
        try output.appendSlice(allocator, part);
    }
    return output.toOwnedSlice(allocator);
}

// spec `t125_help_parses`
test "t125_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    const output = try runHttpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "http-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t125_rootdir_default_dot`
test "t125_rootdir_default_dot" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqualStrings(".", options.rootdir);
            try std.testing.expectEqual(@as(u16, 80), options.source_port);
            try std.testing.expectEqual(@as(u32, 60_000), options.timeout_ms);
            try std.testing.expect(options.allowed_clients == null);
        },
    }
}

// spec `t125_serves_static_file`
test "t125_serves_static_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    try std.Io.Dir.cwd().createDir(t.ctx.io, root, .default_dir);
    const file_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "hello.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = file_path,
        .data = "hello",
    });

    const events = [_]FakeTcpEvent{.{ .data = "GET /hello.txt HTTP/1.0\r\nHost: example.test\r\n\r\n" }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runHttpServerWith(&t.ctx, &.{ "-r", root }, &listener, null);
    try std.testing.expectEqual(@as(usize, 1), listener.index);
    const response = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 Ok\r\n" ++
            "Connection: Close\r\n" ++
            "\r\n" ++
            "hello",
        response,
    );
}

// spec `t125_allowed_clients`
test "t125_allowed_clients" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    client.peer_ip = try IpAddress.parse("192.0.2.20");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runHttpServerWith(
        &t.ctx,
        &.{ "-c", "192.0.2.10" },
        &listener,
        null,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.20 is not allowed\n",
        t.stdoutText(),
    );
    const response = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 403 Your address is forbidden\r\n" ++
            "Connection: Close\r\n" ++
            "Content-Type: text/html\r\n" ++
            "\r\n" ++
            "<HTML><BODY><PRE>Error 403 : Your address is forbidden" ++
            "</PRE></BODY></HTML>\n",
        response,
    );
}

test "t125_basic_auth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "auth-root" },
    );
    try std.Io.Dir.cwd().createDir(t.ctx.io, root, .default_dir);
    const file_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "hello.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = file_path,
        .data = "hello",
    });

    const denied_events = [_]FakeTcpEvent{.{ .data = "GET /hello.txt HTTP/1.0\r\n\r\n" }};
    const allowed_events = [_]FakeTcpEvent{.{ .data = "GET /hello.txt HTTP/1.0\r\n" ++
        "Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n" }};
    var denied = FakeTcpClient.init(t.ctx.allocator, &denied_events);
    defer denied.deinit();
    var allowed = FakeTcpClient.init(t.ctx.allocator, &allowed_events);
    defer allowed.deinit();
    const connections = [_]*FakeTcpClient{ &denied, &allowed };
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runHttpServerWith(
        &t.ctx,
        &.{ "-r", root, "-l", "alice", "-L", "secret" },
        &listener,
        null,
    );
    const denied_response = try joinSent(t.ctx.allocator, &denied);
    defer t.ctx.allocator.free(denied_response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 401 Bad login and password\r\n" ++
            "WWW-Authenticate: Basic realm=\"HTTP Server\"\r\n" ++
            "Connection: Close\r\n" ++
            "Content-Type: text/html\r\n" ++
            "\r\n" ++
            "<HTML><BODY><PRE>Error 401 : Bad login and password" ++
            "</PRE></BODY></HTML>\n",
        denied_response,
    );
    const allowed_response = try joinSent(t.ctx.allocator, &allowed);
    defer t.ctx.allocator.free(allowed_response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 Ok\r\n" ++
            "WWW-Authenticate: Basic realm=\"HTTP Server\"\r\n" ++
            "Connection: Close\r\n" ++
            "\r\n" ++
            "hello",
        allowed_response,
    );
}

test "t125_directory_redirect_and_listing" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dir-root" },
    );
    const sub = try std.fs.path.join(t.ctx.allocator, &.{ root, "sub" });
    try std.Io.Dir.cwd().createDir(t.ctx.io, root, .default_dir);
    try std.Io.Dir.cwd().createDir(t.ctx.io, sub, .default_dir);
    const file_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ sub, "inside.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = file_path,
        .data = "inside",
    });

    const redirect_events = [_]FakeTcpEvent{.{ .data = "GET /sub HTTP/1.0\r\n\r\n" }};
    const listing_events = [_]FakeTcpEvent{.{ .data = "GET /sub/ HTTP/1.0\r\n\r\n" }};
    var redirect = FakeTcpClient.init(t.ctx.allocator, &redirect_events);
    defer redirect.deinit();
    var listing = FakeTcpClient.init(t.ctx.allocator, &listing_events);
    defer listing.deinit();
    const connections = [_]*FakeTcpClient{ &redirect, &listing };
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runHttpServerWith(&t.ctx, &.{ "-r", root }, &listener, null);
    const redirect_response = try joinSent(t.ctx.allocator, &redirect);
    defer t.ctx.allocator.free(redirect_response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 301 Permanently moved\r\n" ++
            "Connection: Close\r\n" ++
            "Content-Type: text/html\r\n" ++
            "Location: /sub/\r\n" ++
            "\r\n" ++
            "<HTML><BODY><PRE>Directory is at : " ++
            "<A HREF=\"/sub/\">/sub/</A>\n" ++
            "</PRE></BODY></HTML>\n",
        redirect_response,
    );
    const listing_response = try joinSent(t.ctx.allocator, &listing);
    defer t.ctx.allocator.free(listing_response);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 Ok\r\n" ++
            "Connection: Close\r\n" ++
            "Content-Type: text/html\r\n" ++
            "\r\n" ++
            "<HTML><BODY><H1>Directory /sub/</H1><HR><PRE>" ++
            "<A HREF=\"..\">..</A>\n" ++
            "<A HREF=\"inside.txt\">inside.txt</A>\n" ++
            "</PRE></BODY></HTML>\n",
        listing_response,
    );
}
