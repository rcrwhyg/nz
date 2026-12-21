//! 工具 193：查询 IDENT 服务器中一个已存在 TCP 会话的身份信息。
//!
//! 对照 `spec/netwox/ident/193.md`、`tools/000193.c` 与
//! `modules/ident/identclient.c`：连接 `--dst-ip` 的 TCP/113（可经 `-p`
//! 覆盖），发送 `远端会话端口,本地会话端口\r\n`，读取一行并去掉行尾
//! CR/LF 后补一个 `\n` 输出。`--timeout 0` 对齐 C 的立即到期语义。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;

/// IDENT 协议缺省 TCP 端口。
pub const default_port: u16 = 113;
/// IDENT 查询缺省等待时限（毫秒）。
pub const default_timeout_ms: u32 = 60000;

/// 工具 193 失败。
pub const IdentQueryError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 套接字打开、发送、接收或 IDENT 响应失败。
    Channel,
    /// 在 deadline 内未收到完整一行。
    Timeout,
    /// 响应输出到标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    session_local_port: u16,
    session_remote_port: u16,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端。
pub fn runIdentQuery(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentQueryError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var client = client_socket.openTcpClient(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return IdentQueryError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP client");
                    return IdentQueryError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP client socket", null);
                    return IdentQueryError.Channel;
                },
            };
            defer client.close();
            try queryWithClient(
                ctx,
                options.session_local_port,
                options.session_remote_port,
                options.timeout_ms,
                &client,
                failure,
            );
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runIdentQueryWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) IdentQueryError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try queryWithClient(
                ctx,
                options.session_local_port,
                options.session_remote_port,
                options.timeout_ms,
                client,
                failure,
            );
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) IdentQueryError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return IdentQueryError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return IdentQueryError.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return IdentQueryError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentQueryError!ParseOutcome {
    const schema = tool_schemas.tool193Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return IdentQueryError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return IdentQueryError.Parse;
            };
            const destination_port = try parseOptionalPort(
                values,
                'p',
                "dst-port",
                default_port,
                failure,
            );
            const source_port = try parseOptionalPort(
                values,
                'P',
                "src-port",
                0,
                failure,
            );
            const session_local_port = try validatePort(
                values.getU32('L').?,
                "localport",
                failure,
            );
            const session_remote_port = try validatePort(
                values.getU32('R').?,
                "remoteport",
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
            const destination_ethernet = try parseOptionalEthernet(
                values,
                'e',
                "dst-eth",
                failure,
            );

            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = destination_port,
                .source_ip = source_ip,
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .session_local_port = session_local_port,
                .session_remote_port = session_remote_port,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
            } };
        },
    }
}

/// 向已连接的 IDENT 客户端发送 `remoteport,localport\r\n` 并输出一行响应。
///
/// `timeout_ms` 为响应阶段共享 deadline；`0` 表示立即到期。
pub fn queryWithClient(
    ctx: *RunCtx,
    session_local_port: u16,
    session_remote_port: u16,
    timeout_ms: u32,
    client: anytype,
    failure: ?*Fail,
) IdentQueryError!void {
    const request = ctx.allocator.print(
        "{d},{d}\r\n",
        .{
            session_remote_port,
            session_local_port,
        },
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(request);

    client.write(request) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP send");
            return IdentQueryError.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP send");
            return IdentQueryError.Channel;
        },
    };

    var line_reader = client_socket.TcpLineReader(@TypeOf(client)).init(
        ctx.allocator,
        client,
    );
    defer line_reader.deinit();
    const result = line_reader.readLine(
        ctx.io,
        timeout_ms,
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP receive");
            return IdentQueryError.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP receive");
            return IdentQueryError.Channel;
        },
    };

    switch (result) {
        .line => |line| {
            ctx.stdout.writeAll(line) catch {
                setOperationFailure(failure, "IDENT output");
                return IdentQueryError.Output;
            };
            ctx.stdout.writeByte('\n') catch {
                setOperationFailure(failure, "IDENT output");
                return IdentQueryError.Output;
            };
            ctx.stdout.flush() catch {
                setOperationFailure(failure, "IDENT output");
                return IdentQueryError.Output;
            };
        },
        .ended => {
            setOperationFailure(failure, "IDENT reply");
            return IdentQueryError.Channel;
        },
        .timeout => {
            setOperationFailure(failure, "IDENT query");
            return IdentQueryError.Timeout;
        },
    }
}

fn parseOptionalPort(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) IdentQueryError!u16 {
    if (!values.isset(key)) return fallback_port;
    return validatePort(values.getU32(key).?, field, failure);
}

fn validatePort(
    raw: u32,
    field: []const u8,
    failure: ?*Fail,
) IdentQueryError!u16 {
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return IdentQueryError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentQueryError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return IdentQueryError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentQueryError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return IdentQueryError.Parse;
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
    const meta = tool_schemas.textMetaForTool(193).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        IDENT server IP (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 113)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -L|--localport     local port of session to query (required)");
    try buf.writeAll("\n  -R|--remoteport    remote port of session to query (required)");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 60000)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

fn expectOperationFailure(failure: Fail, expected: []const u8) !void {
    switch (failure) {
        .operation_failed => |actual| {
            try std.testing.expectEqualStrings(expected, actual);
        },
        else => return error.TestUnexpectedResult,
    }
}

// spec `t193_help_parses`
test "t193_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runIdentQueryWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ident-query") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--localport") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remoteport") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t193_queries_ident`
test "t193_queries_ident" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "40000,80: USERID : UNIX :alice\r\n" },
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    _ = try runIdentQueryWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.113",
            "-L", "40000",
            "-R", "80",
        },
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("80,40000\r\n", fake.sent.items[0]);
    try std.testing.expectEqualStrings(
        "40000,80: USERID : UNIX :alice\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(?u32, 60000), fake.timeout_requests.items[0]);
}

test "t193_streams_fragmented_reply_until_eof" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "40000," },
        .{ .data = "80: ERROR : NO-USER" },
        .ended,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    _ = try runIdentQueryWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.113",
            "-L", "40000",
            "-R", "80",
        },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings(
        "40000,80: ERROR : NO-USER\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.timeout_requests.items.len);
    try std.testing.expectEqual(@as(?u32, 60000), fake.timeout_requests.items[0]);
    try std.testing.expect(fake.timeout_requests.items[1].? <= 60000);
    try std.testing.expect(fake.timeout_requests.items[2].? <= 60000);
}

test "t193_timeout_reports_failure" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.timeout};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentQueryError.Timeout,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "40000",
                "-R", "80",
            },
            &fake,
            &failure,
        ),
    );
    try expectOperationFailure(failure, "IDENT query");
}

test "t193_timeout_zero_expires_immediately" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "unused\n" }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentQueryError.Timeout,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "40000",
                "-R", "80",
                "-T", "0",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), fake.timeout_requests.items.len);
    try expectOperationFailure(failure, "IDENT query");
}

test "t193_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{
            "-i", "192.0.2.113",
            "-L", "40000",
            "-R", "80",
        },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 113), options.destination_port);
            try std.testing.expectEqual(@as(u16, 0), options.source_port);
            try std.testing.expectEqual(@as(u32, 60000), options.timeout_ms);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.SocketType.tcp_client, info.socket_type);
            try std.testing.expectEqual(client_socket.InitMode.real, info.init_mode);
            try std.testing.expectEqual(@as(u16, 113), info.remote_port);
        },
    }
}

test "t193_rejects_unsupported_transport_and_invalid_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentQueryError.Parse,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "not-an-ip",
                "-L", "40000",
                "-R", "80",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentQueryError.Parse,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-p", "70000",
                "-L", "40000",
                "-R", "80",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentQueryError.Parse,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "70000",
                "-R", "80",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentQueryError.NotImplemented,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "40000",
                "-R", "80",
                "-d", "eth0",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentQueryError.NotImplemented,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "40000",
                "-R", "80",
                "-I", "192.0.2.10",
            },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentQueryError.NotImplemented,
        runIdentQueryWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-L", "40000",
                "-R", "80",
                "-o", "00",
            },
            &fake,
            &failure,
        ),
    );
}
