//! 工具 126：HTTP 远程管理服务端（remadm-http）。
//!
//! 对照 `spec/netwox/remadm/126.md`、`000126.c` 与 `modules/http/`：
//! 多客户 HTTP 服务，提供命令输入表单，通过 GET query 或 POST body
//! 接收 `cmd` 参数并执行，可选 Basic 认证和客户端 IP 过滤。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const remadm_exec_common = @import("remadm_exec_common.zig");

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
const url = nz_net.dat.url;
const remadm = nz_net.net.remadm;

const default_port: u16 = 80;
const default_timeout_ms: u32 = http_server.default_timeout_ms;

/// 工具 126 失败。
pub const RemadmHttpError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或响应通道失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP mulser HTTP 远程管理服务端。
pub fn runRemadmHttp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmHttpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var listener = client_socket.openTcpServer(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| return mapOpenError(open_error, failure);
            defer listener.close();
            var executor = remadm_exec_common.SystemExecutor{ .io = ctx.io };
            try serve(ctx, options, &listener, &executor, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 监听器与命令执行器运行（测试/回放）。
pub fn runRemadmHttpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    executor: anytype,
    failure: ?*Fail,
) RemadmHttpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, executor, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn HandlerContext(comptime Executor: type) type {
    return struct {
        options: Options,
        executor: Executor,

        fn callback(
            raw_context: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: http_server.Request,
        ) http_server.Error!http_server.Response {
            const self: *@This() = @ptrCast(@alignCast(raw_context.?));
            return handleRequest(
                allocator,
                self.options,
                self.executor,
                request,
            );
        }
    };
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    executor: anytype,
    failure: ?*Fail,
) RemadmHttpError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    const Context = HandlerContext(@TypeOf(executor));
    var handler_context = Context{
        .options = options,
        .executor = executor,
    };
    var server = http_server.Server.init(ctx.allocator, .{
        .login = options.login,
        .password = options.password,
        .timeout_ms = options.timeout_ms,
        .allowed_clients = allowed_ptr,
        .trace = ctx.stdout,
        .handler = .{
            .context = @ptrCast(&handler_context),
            .callback = Context.callback,
        },
    });
    server.serve(ctx.io, listener) catch |serve_error| switch (serve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Channel => {
            setOperationFailure(failure, "remadm HTTP server");
            return error.Channel;
        },
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "remadm HTTP output");
        return error.Output;
    };
}

fn handleRequest(
    allocator: std.mem.Allocator,
    options: Options,
    executor: anytype,
    request: http_server.Request,
) http_server.Error!http_server.Response {
    if (!std.mem.eql(u8, request.method, "GET") and
        !std.mem.eql(u8, request.method, "POST"))
    {
        return errorResponse(
            allocator,
            501,
            "Only GET and POST methods are implemented",
        );
    }
    if (options.login.len != 0) {
        const authorized = if (request.authorization) |authorization|
            std.mem.eql(u8, options.login, authorization.login) and
                std.mem.eql(u8, options.password, authorization.password)
        else
            false;
        if (!authorized) {
            return errorResponse(
                allocator,
                401,
                "Bad login and password",
            );
        }
    }

    var query: []const u8 = "";
    if (std.mem.eql(u8, request.method, "GET")) {
        query = url.decodeRequestTargetQuery(
            allocator,
            request.target,
        ) catch |decode_error| switch (decode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return errorResponse(
                allocator,
                400,
                "URI not decoded",
            ),
        };
    } else {
        if (request.body_incomplete) {
            return errorResponse(allocator, 400, "Timeout");
        }
        query = request.body;
    }

    var command: []const u8 = "";
    if (query.len != 0) {
        command = (url.decodeQueryParameter(
            allocator,
            query,
            "cmd",
        ) catch |decode_error| switch (decode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return errorResponse(
                allocator,
                400,
                "URI/POST does not contain a valid command",
            ),
        }) orelse return errorResponse(
            allocator,
            400,
            "URI/POST does not contain a valid command",
        );
    }

    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    body.appendSlice(
        allocator,
        "<HTML><BODY><BR>\nCommand : " ++
            "<FORM METHOD=POST ACTION=\"/exec\">" ++
            "<INPUT NAME=\"cmd\" TYPE=text SIZE=80 VALUE=\"",
    ) catch return error.OutOfMemory;
    appendHtmlEncodedMost(allocator, &body, command) catch
        return error.OutOfMemory;
    body.appendSlice(
        allocator,
        "\"><INPUT TYPE=submit VALUE=\"Run\">" ++
            "</FORM><BR>\n" ++
            "Examples: /bin/ls, /bin/sh -c \"pwd;ls\", cmd /c dir c:<BR>\n" ++
            "Note: full path has to be specified<BR>\n" ++
            "Note: cannot use 'prog1 | prog2', 'program &gt; file' or " ++
            "'program &lt; file'<BR>\n" ++
            "Note: program must not expect keyboard presses (stdin) " ++
            "from user<BR>\n<HR><PRE>",
    ) catch return error.OutOfMemory;

    if (command.len == 0) {
        return .{ .body = body.toOwnedSlice(allocator) catch
            return error.OutOfMemory };
    }

    const outcome = executor.run(allocator, command) catch |exec_error|
        switch (exec_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                body.appendSlice(
                    allocator,
                    "Cannot run this command",
                ) catch return error.OutOfMemory;
                return .{ .body = body.toOwnedSlice(allocator) catch
                    return error.OutOfMemory };
            },
        };
    body.appendSlice(allocator, outcome.output) catch
        return error.OutOfMemory;
    body.appendSlice(allocator, "</PRE><HR>") catch
        return error.OutOfMemory;
    if (outcome.exited_normally) {
        body.print(
            allocator,
            "Program exited with return code {d}<BR>\n",
            .{outcome.exit_code},
        ) catch return error.OutOfMemory;
    } else {
        body.appendSlice(
            allocator,
            "Program was interrupted<BR>\n",
        ) catch return error.OutOfMemory;
    }
    body.appendSlice(allocator, "</BODY></HTML>") catch
        return error.OutOfMemory;
    return .{ .body = body.toOwnedSlice(allocator) catch
        return error.OutOfMemory };
}

fn errorResponse(
    allocator: std.mem.Allocator,
    status_code: u16,
    message: []const u8,
) http_server.Error!http_server.Response {
    const body = allocator.print(
        "<HTML><BODY><PRE>Error {d} : {s}</PRE></BODY></HTML>",
        .{ status_code, message },
    ) catch return error.OutOfMemory;
    return .{
        .status_code = status_code,
        .status_message = message,
        .content_type = "text/html",
        .body = body,
    };
}

fn appendHtmlEncodedMost(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
) error{OutOfMemory}!void {
    for (input) |byte| {
        if (std.ascii.isAlphanumeric(byte)) {
            try out.append(allocator, byte);
        } else {
            try out.print(allocator, "&#{d};", .{byte});
        }
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) RemadmHttpError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual remadm HTTP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "remadm HTTP IP options");
        return error.NotImplemented;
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RemadmHttpError!ParseOutcome {
    const schema = tool_schemas.tool126Schema();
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
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_port,
                failure,
            );
            const iptype = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype);
                    return error.Parse;
                };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(ctx.allocator, text) catch |set_error|
                    switch (set_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            setInvalid(failure, "allowed-clients", text);
                            return error.Parse;
                        },
                    };
                break :blk set;
            } else null;
            return .{ .options = .{
                .source_ip = try parseOptionalIp(values, failure),
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(values, failure),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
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
) RemadmHttpError!u16 {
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
    failure: ?*Fail,
) RemadmHttpError!?IpAddress {
    if (!values.isset('I')) return null;
    const text = values.getString('I').?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, "src-ip", text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    failure: ?*Fail,
) RemadmHttpError!?EthernetAddress {
    if (!values.isset('E')) return null;
    const text = values.getString('E').?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, "src-eth", text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) RemadmHttpError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "remadm HTTP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "remadm HTTP server socket");
            return error.Channel;
        },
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

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(126).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -l|--login         username needed to access");
    try buf.writeAll("\n  -L|--password      password needed to access");
    try buf.writeAll(
        "\n  -P|--src-port      listening port (advanced, default: 80)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced)",
    );
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        ip4 or ip6 when src-ip unset " ++
            "(advanced, default: ip4)",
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

const FakeExecutor = struct {
    allocator: std.mem.Allocator,
    output: []const u8 = "",
    exit_code: u32 = 0,
    fail: bool = false,
    commands: std.ArrayList([]u8) = .empty,

    fn run(
        self: *FakeExecutor,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) !remadm.ExecOutcome {
        const copy = self.allocator.dupe(u8, command) catch
            return error.OutOfMemory;
        self.commands.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
        if (self.fail) return error.CommandFailed;
        return .{
            .output = allocator.dupe(u8, self.output) catch
                return error.OutOfMemory,
            .exit_code = self.exit_code,
        };
    }

    fn deinit(self: *FakeExecutor) void {
        for (self.commands.items) |command| self.allocator.free(command);
        self.commands.deinit(self.allocator);
    }
};

fn joinSent(
    allocator: std.mem.Allocator,
    client: *FakeTcpClient,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (client.sent.items) |part| try out.appendSlice(allocator, part);
    return out.toOwnedSlice(allocator);
}

fn setClientPeer(
    client: *FakeTcpClient,
    text: []const u8,
) !void {
    client.peer_ip = try IpAddress.parse(text);
}

// spec `t126_help_parses`
test "t126_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();

    const output = try runRemadmHttpWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &executor,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "remadm-http") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--login") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t126_serves_exec_via_http`
test "t126_serves_exec_via_http" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const requests = [_]FakeTcpEvent{.{
        .data = "GET /exec?cmd=%2Fbin%2Fecho+hello HTTP/1.0\r\n" ++
            "Host: example.test\r\n\r\n",
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &requests);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var executor = FakeExecutor{
        .allocator = t.ctx.allocator,
        .output = "hello\n",
    };
    defer executor.deinit();

    _ = try runRemadmHttpWith(
        &t.ctx,
        &.{},
        &listener,
        &executor,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), executor.commands.items.len);
    try std.testing.expectEqualStrings(
        "/bin/echo hello",
        executor.commands.items[0],
    );
    const sent = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(sent);
    try std.testing.expect(std.mem.startsWith(
        u8,
        sent,
        "HTTP/1.0 200 Ok\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(
        u8,
        sent,
        "VALUE=\"&#47;bin&#47;echo&#32;hello\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        sent,
        "hello\n</PRE><HR>Program exited with return code 0<BR>\n" ++
            "</BODY></HTML>",
    ) != null);
}

test "t126_post_exec_body" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const body = "cmd=%2Fbin%2Fecho+posted";
    const request = try std.fmt.allocPrint(
        t.ctx.allocator,
        "POST /exec HTTP/1.0\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ body.len, body },
    );
    const requests = [_]FakeTcpEvent{.{ .data = request }};
    var client = FakeTcpClient.init(t.ctx.allocator, &requests);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var executor = FakeExecutor{
        .allocator = t.ctx.allocator,
        .output = "posted\n",
    };
    defer executor.deinit();

    _ = try runRemadmHttpWith(
        &t.ctx,
        &.{},
        &listener,
        &executor,
        null,
    );
    try std.testing.expectEqualStrings(
        "/bin/echo posted",
        executor.commands.items[0],
    );
}

// spec `t126_login_password_auth`
test "t126_login_password_auth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const denied = [_]FakeTcpEvent{.{
        .data = "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n",
    }};
    const allowed = [_]FakeTcpEvent{.{
        .data = "GET /?cmd=%2Fbin%2Ftrue HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
    }};
    var client1 = FakeTcpClient.init(t.ctx.allocator, &denied);
    defer client1.deinit();
    var client2 = FakeTcpClient.init(t.ctx.allocator, &allowed);
    defer client2.deinit();
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(&connections);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();

    _ = try runRemadmHttpWith(
        &t.ctx,
        &.{ "--login", "user", "--password", "pass" },
        &listener,
        &executor,
        null,
    );
    const denied_text = try joinSent(t.ctx.allocator, &client1);
    defer t.ctx.allocator.free(denied_text);
    try std.testing.expect(std.mem.startsWith(
        u8,
        denied_text,
        "HTTP/1.0 401 Bad login and password\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(
        u8,
        denied_text,
        "WWW-Authenticate: Basic realm=\"HTTP Server\"\r\n",
    ) != null);
    try std.testing.expectEqual(@as(usize, 1), executor.commands.items.len);
    try std.testing.expectEqualStrings(
        "/bin/true",
        executor.commands.items[0],
    );
}

// spec `t126_allowed_clients_reject`
test "t126_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    try setClientPeer(&client, "192.0.2.10");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();

    _ = try runRemadmHttpWith(
        &t.ctx,
        &.{ "--allowed-clients", "192.0.2.11" },
        &listener,
        &executor,
        null,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        t.stdoutText(),
    );
    const sent = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(sent);
    try std.testing.expect(std.mem.startsWith(
        u8,
        sent,
        "HTTP/1.0 403 Your address is forbidden\r\n",
    ));
    try std.testing.expectEqual(@as(usize, 0), executor.commands.items.len);
}

test "t126_empty_command_serves_form_without_exec" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const requests = [_]FakeTcpEvent{.{
        .data = "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n",
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &requests);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(&connections);
    var executor = FakeExecutor{ .allocator = t.ctx.allocator };
    defer executor.deinit();

    _ = try runRemadmHttpWith(
        &t.ctx,
        &.{},
        &listener,
        &executor,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), executor.commands.items.len);
    const sent = try joinSent(t.ctx.allocator, &client);
    defer t.ctx.allocator.free(sent);
    try std.testing.expect(std.mem.indexOf(
        u8,
        sent,
        "<FORM METHOD=POST ACTION=\"/exec\">",
    ) != null);
    try std.testing.expect(std.mem.endsWith(u8, sent, "<HR><PRE>"));
}
