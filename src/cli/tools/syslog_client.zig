//! 工具 97：向 SYSLOG 服务器发送一条 UDP 报文（syslog-client）。
//!
//! 对照 `spec/netwox/syslog/097.md` 与 `tools/000097.c`：缺省目的端口 514，
//! 优先度缺省 0，消息缺省 `hello`。报文体由 `dat/syslog.formatMessage`
//! 生成 `<priority>Mmm dd hh:mm:ss source message`；真实路径经 UDP 客户端
//! 发送，测试注入假 UDP 客户端、源地址与时钟。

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

const default_syslog_port: u16 = 514;

/// 工具 97 失败。
pub const SyslogClientError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开、发送或源地址解析失败。
    Channel,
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
    priority: u32,
    message: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const SystemClock = struct {
    io: std.Io,

    fn nowDateTime(self: *const SystemClock) nz_net.dat.DateTime {
        const now = std.Io.Timestamp.now(self.io, .real);
        if (now.nanoseconds < 0) return nz_net.dat.fromUnixSeconds(0, 0);
        const seconds = @divFloor(now.nanoseconds, std.time.ns_per_s);
        const clamped: u32 = if (seconds > std.math.maxInt(u32))
            std.math.maxInt(u32)
        else
            @intCast(seconds);
        return nz_net.dat.fromUnixSeconds(
            clamped,
            @intCast(@mod(now.nanoseconds, std.time.ns_per_s)),
        );
    }
};

/// 默认入口：真实 UDP 客户端与墙钟。
pub fn runSyslogClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SyslogClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const local_ip = options.source_ip orelse try resolveLocalIp(
                ctx,
                options.destination_ip,
                failure,
            );
            const info = buildSockInfo(options);
            var client = client_socket.openUdpClient(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return SyslogClientError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP client");
                    return SyslogClientError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP socket", null);
                    return SyslogClientError.Channel;
                },
            };
            defer client.close();
            const clock = SystemClock{ .io = ctx.io };
            try sendMessage(ctx, options, &client, local_ip, &clock, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 UDP 客户端、源地址与时钟运行（测试/回放）。
pub fn runSyslogClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    source_ip: IpAddress,
    clock: anytype,
    failure: ?*Fail,
) SyslogClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const local_ip = options.source_ip orelse source_ip;
            try sendMessage(ctx, options, client, local_ip, clock, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SyslogClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual UDP client");
        return SyslogClientError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return SyslogClientError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_client,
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

fn sendMessage(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    local_ip: IpAddress,
    clock: anytype,
    failure: ?*Fail,
) SyslogClientError!void {
    const datagram = nz_net.dat.syslog.formatMessage(
        ctx.allocator,
        options.priority,
        clock.nowDateTime(),
        local_ip,
        options.message,
    ) catch |format_error| switch (format_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "SYSLOG message encode");
            return SyslogClientError.Channel;
        },
    };
    defer ctx.allocator.free(datagram);
    client.send(datagram) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "UDP send");
            return SyslogClientError.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP send");
            return SyslogClientError.Channel;
        },
    };
}

fn resolveLocalIp(
    ctx: *RunCtx,
    destination: IpAddress,
    failure: ?*Fail,
) SyslogClientError!IpAddress {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch |query_error| switch (query_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "local route");
            return SyslogClientError.Channel;
        },
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    const reach = snapshot.reach(destination) catch {
        setOperationFailure(failure, "local route");
        return SyslogClientError.Channel;
    };
    if (reach.unresolved) {
        setOperationFailure(failure, "local route");
        return SyslogClientError.Channel;
    }
    return reach.source_ip orelse {
        setOperationFailure(failure, "local address");
        return SyslogClientError.Channel;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SyslogClientError!ParseOutcome {
    const schema = tool_schemas.tool97Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SyslogClientError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return SyslogClientError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                default_syslog_port,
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
                .priority = values.getU32('y') orelse 0,
                .message = values.getString('m') orelse "hello",
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) SyslogClientError!u16 {
    if (!values.isset(key)) return default_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SyslogClientError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SyslogClientError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SyslogClientError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SyslogClientError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SyslogClientError.Parse;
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
    const meta = tool_schemas.textMetaForTool(97).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 514)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -y|--priority      message priority (default: 0)");
    try buf.writeAll("\n  -m|--message       message (default: hello)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeUdpClient = client_socket.FakeUdpClient;

const FakeClock = struct {
    value: nz_net.dat.DateTime,

    fn nowDateTime(self: *const FakeClock) nz_net.dat.DateTime {
        return self.value;
    }
};

fn testSourceIp() !IpAddress {
    return IpAddress.parse("192.0.2.10");
}

// spec `t097_help_parses`
test "t097_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{
        .value = nz_net.dat.fromUnixSeconds(0, 0),
    };

    const output = try runSyslogClientWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        try testSourceIp(),
        &clock,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "syslog-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--priority") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--message") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t097_sends_syslog_udp`
test "t097_sends_syslog_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{
        .value = nz_net.dat.fromUnixSeconds(1_703_462_400, 0),
    };

    _ = try runSyslogClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-y", "14", "-m", "test alert" },
        &fake,
        try testSourceIp(),
        &clock,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "<14>Dec 25 00:00:00 192.0.2.10 test alert",
        fake.sent.items[0],
    );
}

// spec `t097_priority_default_0`
test "t097_priority_default_0" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{
        .value = nz_net.dat.fromUnixSeconds(0, 0),
    };

    _ = try runSyslogClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-m", "test" },
        &fake,
        try testSourceIp(),
        &clock,
        null,
    );
    try std.testing.expectEqualStrings(
        "<0>Jan  1 00:00:00 192.0.2.10 test",
        fake.sent.items[0],
    );
}

test "t097_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 514), options.destination_port);
            try std.testing.expectEqual(@as(u16, 0), options.source_port);
            try std.testing.expectEqual(@as(u32, 0), options.priority);
            try std.testing.expectEqualStrings("hello", options.message);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.SocketType.udp_client, info.socket_type);
            try std.testing.expectEqual(client_socket.InitMode.real, info.init_mode);
            try std.testing.expectEqual(@as(u16, 514), info.remote_port);
            try std.testing.expectEqual(@as(u16, 0), info.local_port);
        },
    }
}

test "t097_source_override_ipv6_and_custom_ports" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{
        .value = nz_net.dat.fromUnixSeconds(0, 0),
    };
    const args = [_][]const u8{
        "-i", "192.0.2.1",
        "-I", "2001:db8::1",
        "-P", "12345",
        "-p", "1514",
        "-y", "3",
        "-m", "hi",
    };

    _ = try runSyslogClientWith(
        &t.ctx,
        &args,
        &fake,
        try testSourceIp(),
        &clock,
        null,
    );
    try std.testing.expectEqualStrings(
        "<3>Jan  1 00:00:00 2001:db8::1 hi",
        fake.sent.items[0],
    );

    const parsed = try parseOptions(&t.ctx, &args, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            const info = buildSockInfo(options);
            try std.testing.expectEqual(@as(u16, 12345), info.local_port);
            try std.testing.expectEqual(@as(u16, 1514), info.remote_port);
            try std.testing.expect(info.local_ip.?.eql(try IpAddress.parse("2001:db8::1")));
        },
    }
}

test "t097_rejects_invalid_values_and_unsupported_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const clock = FakeClock{ .value = nz_net.dat.fromUnixSeconds(0, 0) };
    var failure: Fail = .none;

    try std.testing.expectError(
        SyslogClientError.Parse,
        runSyslogClientWith(
            &t.ctx,
            &.{ "-i", "not-an-ip" },
            &fake,
            try testSourceIp(),
            &clock,
            &failure,
        ),
    );
    try std.testing.expectError(
        SyslogClientError.Parse,
        runSyslogClientWith(
            &t.ctx,
            &.{ "-i", "192.0.2.1", "-p", "70000" },
            &fake,
            try testSourceIp(),
            &clock,
            &failure,
        ),
    );
    try std.testing.expectError(
        SyslogClientError.NotImplemented,
        runSyslogClientWith(
            &t.ctx,
            &.{ "-i", "192.0.2.1", "-d", "eth0" },
            &fake,
            try testSourceIp(),
            &clock,
            &failure,
        ),
    );
    try std.testing.expectError(
        SyslogClientError.NotImplemented,
        runSyslogClientWith(
            &t.ctx,
            &.{ "-i", "192.0.2.1", "-o", "00" },
            &fake,
            try testSourceIp(),
            &clock,
            &failure,
        ),
    );
}
