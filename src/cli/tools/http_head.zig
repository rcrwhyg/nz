//! 工具 119：HTTP HEAD（http-head）。
//!
//! 对照 `spec/netwox/http/119.md`、`tools/000119.c` 与
//! `modules/http/httpcli.c`：发送 HEAD 请求，只读取状态行与响应头；
//! 不提供 body display/file 参数，也不从连接读取响应正文。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const http = nz_net.net.http;

const default_proxy_port: u16 = http.default_proxy_port;
const default_timeout_ms: u32 = http.default_timeout_ms;

/// 工具 119 失败。
pub const HttpHeadError = http.Error || error{
    /// 参数解析失败。
    Parse,
    /// 不支持的直连 scheme。
    NotImplemented,
    /// 本地输出文件打开失败。
    FileIo,
};

const Options = struct {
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

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 HTTP 客户端连接。
pub fn runHttpHead(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpHeadError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var client = buildClient(ctx, options);
            var request = client.prepareRequest(
                .head,
                options.uri,
            ) catch |prepare_error| return failHttp(
                prepare_error,
                failure,
            );
            defer request.deinit(ctx.allocator);

            var resolver = nz_net.net.SystemHostResolver{
                .io = ctx.io,
            };
            const connect_ip = try resolveConnectIp(
                &request,
                &resolver,
                failure,
            );
            var transport = client_socket.openTcpClient(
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
            defer transport.close();
            try sendPrepared(
                ctx,
                options,
                &client,
                &request,
                &transport,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runHttpHeadWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) HttpHeadError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var client = buildClient(ctx, options);
            var request = client.prepareRequest(
                .head,
                options.uri,
            ) catch |prepare_error| return failHttp(
                prepare_error,
                failure,
            );
            defer request.deinit(ctx.allocator);
            _ = try resolveConnectIp(&request, resolver, failure);
            try sendPrepared(
                ctx,
                options,
                &client,
                &request,
                transport,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn buildClient(ctx: *RunCtx, options: Options) http.Client {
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

fn resolveConnectIp(
    request: *const http.PreparedRequest,
    resolver: anytype,
    failure: ?*Fail,
) HttpHeadError!IpAddress {
    if (request.use_proxy) {
        return request.proxy_ip orelse {
            setInvalid(failure, "proxy-ip", "required with proxy");
            return error.InvalidParameter;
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

fn sendPrepared(
    ctx: *RunCtx,
    options: Options,
    client: *http.Client,
    request: *const http.PreparedRequest,
    transport: anytype,
    failure: ?*Fail,
) HttpHeadError!void {
    var header_file: ?std.Io.File = null;
    defer if (header_file) |file| file.close(ctx.io);
    var header_buffer: [4096]u8 = undefined;
    var header_file_writer: std.Io.File.Writer = undefined;
    var header_output: ?*std.Io.Writer = null;
    if (options.file_headers) |path| {
        header_file = std.Io.Dir.cwd().createFile(
            ctx.io,
            path,
            .{ .truncate = true },
        ) catch {
            setOpenFailure(failure, "HTTP headers file", path);
            return error.FileIo;
        };
        header_file_writer = std.Io.File.Writer.init(
            header_file.?,
            ctx.io,
            &header_buffer,
        );
        header_output = &header_file_writer.interface;
    } else if (options.display_headers) {
        header_output = ctx.stdout;
    }

    var response = client.execute(
        transport,
        request,
        header_output,
        null,
    ) catch |request_error| return failHttp(request_error, failure);
    defer response.deinit(ctx.allocator);

    if (header_file != null) {
        header_file_writer.interface.flush() catch {
            setOperationFailure(failure, "HTTP headers output");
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

fn failHttp(
    value: http.Error,
    failure: ?*Fail,
) HttpHeadError {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "HTTP URI", "invalid");
            return error.Parse;
        },
        error.UnsupportedScheme => {
            setUnsupported(failure, "HTTP URI scheme");
            return error.NotImplemented;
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
        error.Output => {
            setOperationFailure(failure, "HTTP output");
            return error.Output;
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpHeadError!ParseOutcome {
    const schema = tool_schemas.tool119Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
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
) HttpHeadError!u16 {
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
) HttpHeadError!?IpAddress {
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

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(119).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to query (required)");
    try buf.writeAll("\n  -p|--proxy-ip      proxy IP address (enables proxy)");
    try buf.writeAll("\n  -P|--proxy-port    proxy port (default: 3128)");
    try buf.writeAll("\n  -l|--proxy-login   proxy login");
    try buf.writeAll("\n  -L|--proxy-password  proxy password");
    try buf.writeAll("\n  -U|--user-agent    HTTP User-Agent header");
    try buf.writeAll("\n  -s|--display-status  display status code");
    try buf.writeAll("\n  -h|--display-headers  display headers to screen");
    try buf.writeAll("\n  -H|--file-headers  write headers to file (default: filehdr.txt)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 60000)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const RecordingResolver = struct {
    hostname: []const u8,
    address: IpAddress,
    calls: usize = 0,

    fn resolveFirstIp(
        self: *RecordingResolver,
        hostname: []const u8,
    ) nz_net.err.Error!IpAddress {
        if (!std.mem.eql(u8, hostname, self.hostname)) {
            return error.NotAvailable;
        }
        self.calls += 1;
        return self.address;
    }
};

// spec `t119_help_parses`
test "t119_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runHttpHeadWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "http-head") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-status") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-headers") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-body") == null);
}

// spec `t119_head_no_body_io`
test "t119_head_no_body_io" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\n" },
        .{ .data = "BODY" },
    };
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runHttpHeadWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/resource",
            "-h", "-s",
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.event_index);
    try std.testing.expectEqualStrings(
        "HEAD /resource HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        transport.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 OK\r\n" ++
            "Content-Length: 4\r\n" ++
            "200\n",
        t.stdoutText(),
    );
}
