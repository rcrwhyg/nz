//! 工具 196：向 WHOIS 服务器发送查询并显示原始响应（whois）。
//!
//! 对照 `spec/netwox/whois/196.md`、`tools/000196.c` 与 `modules/whois.c`：
//! TCP 目的端口缺省 43，发送 `--query` 后追加 CRLF；在 `--timeout`
//! 指定的总时限内等待可读并原样显示响应。对端 EOF 成功结束，超时返回
//! 超时错误（即使此前已显示部分响应）。测试注入假 TCP 客户端。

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

/// WHOIS 协议缺省 TCP 目的端口。
pub const default_port: u16 = 43;
/// WHOIS 查询缺省总等待时限（毫秒）。
pub const default_timeout_ms: u32 = 60000;
const read_buffer_len: usize = 8192;

/// 工具 196 失败。
pub const WhoisError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 套接字打开、发送或接收失败。
    Channel,
    /// 在总时限内未等到对端关闭。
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
    query: []const u8,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端。
pub fn runWhois(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WhoisError![]u8 {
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
                    return WhoisError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP client");
                    return WhoisError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP client socket", null);
                    return WhoisError.Channel;
                },
            };
            defer client.close();
            try queryWithClient(
                ctx,
                options.query,
                options.timeout_ms,
                &client,
                failure,
            );
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runWhoisWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) WhoisError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try queryWithClient(
                ctx,
                options.query,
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
) WhoisError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return WhoisError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return WhoisError.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return WhoisError.NotImplemented;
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
) WhoisError!ParseOutcome {
    const schema = tool_schemas.tool196Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return WhoisError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return WhoisError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                default_port,
                failure,
            );
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                0,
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
                .query = values.getString('q').?,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
            } };
        },
    }
}

/// 向已连接的 WHOIS 客户端发送 `query + CRLF` 并流式输出响应。
///
/// `timeout_ms == 0` 表示无限等待；否则所有响应读取共享同一 deadline。
pub fn queryWithClient(
    ctx: *RunCtx,
    request_query: []const u8,
    timeout_ms: u32,
    client: anytype,
    failure: ?*Fail,
) WhoisError!void {
    const request = ctx.allocator.alloc(u8, request_query.len + 2) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(request);
    @memcpy(request[0..request_query.len], request_query);
    request[request_query.len] = '\r';
    request[request_query.len + 1] = '\n';

    client.write(request) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP send");
            return WhoisError.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP send");
            return WhoisError.Channel;
        },
    };

    const deadline: ?std.Io.Clock.Timestamp = if (timeout_ms == 0)
        null
    else
        std.Io.Clock.Timestamp.fromNow(ctx.io, .{
            .clock = .awake,
            .raw = std.Io.Duration.fromMilliseconds(
                @intCast(timeout_ms),
            ),
        });
    var first_read = true;
    while (true) {
        const wait_ms: ?u32 = if (deadline) |deadline_value| blk: {
            if (first_read) break :blk timeout_ms;
            break :blk try remainingTimeout(
                ctx,
                deadline_value,
                failure,
            );
        } else null;
        first_read = false;

        var buffer: [read_buffer_len]u8 = undefined;
        const result = client.read(&buffer, wait_ms) catch |read_error|
            switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP receive");
                    return WhoisError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "TCP receive");
                    return WhoisError.Channel;
                },
            };
        switch (result) {
            .data => |bytes| {
                if (bytes.len == 0) continue;
                ctx.stdout.writeAll(bytes) catch {
                    setOperationFailure(failure, "WHOIS output");
                    return WhoisError.Output;
                };
                ctx.stdout.flush() catch {
                    setOperationFailure(failure, "WHOIS output");
                    return WhoisError.Output;
                };
            },
            .ended => return,
            .timeout => {
                setOperationFailure(failure, "WHOIS query");
                return WhoisError.Timeout;
            },
        }
    }
}

fn remainingTimeout(
    ctx: *RunCtx,
    deadline: std.Io.Clock.Timestamp,
    failure: ?*Fail,
) WhoisError!u32 {
    const remaining = deadline.durationFromNow(ctx.io);
    if (remaining.raw.nanoseconds <= 0) {
        setOperationFailure(failure, "WHOIS query");
        return WhoisError.Timeout;
    }
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(milliseconds, @as(i96, std.math.maxInt(u32))));
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) WhoisError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return WhoisError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) WhoisError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return WhoisError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) WhoisError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return WhoisError.Parse;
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
    const meta = tool_schemas.textMetaForTool(196).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 43)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -q|--query         information to query (required)");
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

// spec `t196_help_parses`
test "t196_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runWhoisWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "whois") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--query") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t196_queries_whois`
test "t196_queries_whois" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const response =
        "Domain Name: EXAMPLE.ORG\r\n" ++
        "Registrar: Example Registrar\r\n";
    const events = [_]FakeTcpEvent{
        .{ .data = "Domain Name: EXAMPLE.ORG\r\n" },
        .{ .data = "Registrar: Example Registrar\r\n" },
        .ended,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    _ = try runWhoisWith(
        &t.ctx,
        &.{ "-i", "192.0.2.43", "-q", "example.org" },
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("example.org\r\n", fake.sent.items[0]);
    try std.testing.expectEqualStrings(response, t.stdoutText());
    try std.testing.expectEqual(@as(?u32, 60000), fake.timeout_requests.items[0]);
}

test "t196_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-i", "192.0.2.43", "-q", "example.org" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 43), options.destination_port);
            try std.testing.expectEqual(@as(u16, 0), options.source_port);
            try std.testing.expectEqual(@as(u32, 60000), options.timeout_ms);
            try std.testing.expectEqualStrings("example.org", options.query);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.SocketType.tcp_client, info.socket_type);
            try std.testing.expectEqual(client_socket.InitMode.real, info.init_mode);
            try std.testing.expectEqual(@as(u16, 43), info.remote_port);
            try std.testing.expectEqual(@as(u16, 0), info.local_port);
        },
    }
}

test "t196_timeout_preserves_partial_response" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "partial response" },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        WhoisError.Timeout,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-T", "10" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectEqualStrings("partial response", t.stdoutText());
    try expectOperationFailure(failure, "WHOIS query");
    try std.testing.expectEqual(@as(?u32, 10), fake.timeout_requests.items[0]);
    try std.testing.expect(fake.timeout_requests.items.len >= 2);
    try std.testing.expect(fake.timeout_requests.items[1] != null);
    try std.testing.expect(fake.timeout_requests.items[1].? <= 10);
}

test "t196_timeout_zero_disables_deadline" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "ok" },
        .ended,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    _ = try runWhoisWith(
        &t.ctx,
        &.{ "-i", "192.0.2.43", "-q", "example.org", "-T", "0" },
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), fake.timeout_requests.items.len);
    try std.testing.expect(fake.timeout_requests.items[0] == null);
    try std.testing.expect(fake.timeout_requests.items[1] == null);
    try std.testing.expectEqualStrings("ok", t.stdoutText());
}

test "t196_rejects_unsupported_transport_and_invalid_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        WhoisError.Parse,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "not-an-ip", "-q", "example.org" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        WhoisError.Parse,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-p", "70000" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        WhoisError.NotImplemented,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-d", "eth0" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        WhoisError.NotImplemented,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-I", "192.0.2.10" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        WhoisError.NotImplemented,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-P", "12345" },
            &fake,
            &failure,
        ),
    );
    try std.testing.expectError(
        WhoisError.NotImplemented,
        runWhoisWith(
            &t.ctx,
            &.{ "-i", "192.0.2.43", "-q", "example.org", "-o", "00" },
            &fake,
            &failure,
        ),
    );
}
