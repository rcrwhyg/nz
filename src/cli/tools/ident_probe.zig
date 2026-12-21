//! 工具 194：创建一个 TCP 服务会话并查询对应 IDENT 信息（ident-probe）。
//!
//! 对照 `spec/netwox/ident/194.md`、`tools/000194.c`：先连接
//! `--dst-ip:--remoteport` 创建待查询会话，读取系统分配的本地端口，再连接
//! 同一服务器的 IDENT 端口（缺省 113），发送
//! `remoteport,localport\r\n` 并输出一行响应。第一条服务连接在整个查询
//! 期间保持打开；测试注入两条假 TCP 通道。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ident_query = @import("ident_query.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;

/// 工具 194 失败。
pub const IdentProbeError = ident_query.IdentQueryError;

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
    session_remote_port: u16,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实服务连接与 IDENT 连接。
pub fn runIdentProbe(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentProbeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const service_info = buildServiceSockInfo(options);
            var service = try openClient(
                ctx.io,
                service_info,
                "service TCP socket",
                failure,
            );
            var service_closed = false;
            defer if (!service_closed) service.close();

            const local_port = service.localPort();
            const ident_info = buildIdentSockInfo(options);
            var ident = try openClient(
                ctx.io,
                ident_info,
                "IDENT TCP socket",
                failure,
            );
            defer ident.close();

            const query_result = ident_query.queryWithClient(
                ctx,
                local_port,
                options.session_remote_port,
                options.timeout_ms,
                &ident,
                failure,
            );
            service.close();
            service_closed = true;
            try query_result;
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入已建立的服务连接与 IDENT 连接运行（测试/回放）。
pub fn runIdentProbeWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    service_client: anytype,
    ident_client: anytype,
    failure: ?*Fail,
) IdentProbeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const local_port = service_client.localPort();
            try ident_query.queryWithClient(
                ctx,
                local_port,
                options.session_remote_port,
                options.timeout_ms,
                ident_client,
                failure,
            );
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn openClient(
    io: std.Io,
    info: SockInfo,
    subject: []const u8,
    failure: ?*Fail,
) IdentProbeError!client_socket.TcpClient {
    return client_socket.openTcpClient(
        io,
        info,
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return IdentProbeError.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP client");
            return IdentProbeError.NotImplemented;
        },
        else => {
            setOpenFailure(failure, subject, null);
            return IdentProbeError.Channel;
        },
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) IdentProbeError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return IdentProbeError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return IdentProbeError.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return IdentProbeError.NotImplemented;
    }
}

fn buildServiceSockInfo(options: Options) SockInfo {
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
        .remote_port = options.session_remote_port,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn buildIdentSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_client,
        .init_mode = .real,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IdentProbeError!ParseOutcome {
    const schema = tool_schemas.tool194Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return IdentProbeError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return IdentProbeError.Parse;
            };
            const destination_port = try parseOptionalPort(
                values,
                'p',
                "dst-port",
                ident_query.default_port,
                failure,
            );
            const source_port = try parseOptionalPort(
                values,
                'P',
                "src-port",
                0,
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
                .session_remote_port = session_remote_port,
                .timeout_ms = values.getU32('T') orelse
                    ident_query.default_timeout_ms,
            } };
        },
    }
}

fn parseOptionalPort(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) IdentProbeError!u16 {
    if (!values.isset(key)) return fallback_port;
    return validatePort(values.getU32(key).?, field, failure);
}

fn validatePort(
    raw: u32,
    field: []const u8,
    failure: ?*Fail,
) IdentProbeError!u16 {
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return IdentProbeError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentProbeError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return IdentProbeError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) IdentProbeError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return IdentProbeError.Parse;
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

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(194).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        server IP (required)");
    try buf.writeAll("\n  -p|--dst-port      IDENT port (advanced, default: 113)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -R|--remoteport    remote port to probe (required)");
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

// spec `t194_help_parses`
test "t194_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var service = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer service.deinit();
    var ident = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer ident.deinit();

    const output = try runIdentProbeWith(
        &t.ctx,
        &.{"--help"},
        &service,
        &ident,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ident-probe") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remoteport") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expectEqual(@as(usize, 0), ident.sent.items.len);
}

// spec `t194_probes_ident`
test "t194_probes_ident" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var service = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer service.deinit();
    service.local_port = 40000;
    const events = [_]FakeTcpEvent{
        .{ .data = "40000,80: USERID : UNIX :bob\r\n" },
    };
    var ident = FakeTcpClient.init(t.ctx.allocator, &events);
    defer ident.deinit();

    _ = try runIdentProbeWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.113",
            "-R", "80",
        },
        &service,
        &ident,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), service.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), ident.sent.items.len);
    try std.testing.expectEqualStrings("80,40000\r\n", ident.sent.items[0]);
    try std.testing.expectEqualStrings(
        "40000,80: USERID : UNIX :bob\n",
        t.stdoutText(),
    );
}

test "t194_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{
            "-i", "192.0.2.113",
            "-R", "80",
        },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 113), options.destination_port);
            try std.testing.expectEqual(@as(u16, 80), options.session_remote_port);
            try std.testing.expectEqual(@as(u32, 60000), options.timeout_ms);
            const service_info = buildServiceSockInfo(options);
            try std.testing.expectEqual(@as(u16, 80), service_info.remote_port);
            const ident_info = buildIdentSockInfo(options);
            try std.testing.expectEqual(@as(u16, 113), ident_info.remote_port);
            try std.testing.expectEqual(
                client_socket.InitMode.real,
                ident_info.init_mode,
            );
        },
    }
}

test "t194_timeout_zero_expires_immediately" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var service = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer service.deinit();
    service.local_port = 40000;
    const events = [_]FakeTcpEvent{.{ .data = "unused\n" }};
    var ident = FakeTcpClient.init(t.ctx.allocator, &events);
    defer ident.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentProbeError.Timeout,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "80",
                "-T", "0",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), ident.timeout_requests.items.len);
}

test "t194_rejects_unsupported_transport_and_invalid_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var service = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer service.deinit();
    var ident = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer ident.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        IdentProbeError.Parse,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "not-an-ip",
                "-R", "80",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentProbeError.Parse,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "70000",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentProbeError.NotImplemented,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "80",
                "-d", "eth0",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentProbeError.NotImplemented,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "80",
                "-I", "192.0.2.10",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentProbeError.NotImplemented,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "80",
                "-P", "12345",
            },
            &service,
            &ident,
            &failure,
        ),
    );
    try std.testing.expectError(
        IdentProbeError.NotImplemented,
        runIdentProbeWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.113",
                "-R", "80",
                "-o", "00",
            },
            &service,
            &ident,
            &failure,
        ),
    );
}
