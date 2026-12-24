//! 工具 197：按查询猜测 WHOIS 服务器并查询（whois-guess）。
//!
//! 对照 `spec/netwox/whois/197.md`、`tools/000197.c` 与 `modules/whois.c`：
//! IPv4 查询选 `whois.arin.net`，IPv6 选 `whois.6bone.net`；以 2/3 位小写
//! ASCII 字母 TLD 结尾时选 `<tld>.whois-servers.net`，其余回落
//! `whois.internic.net`。先显示所选服务器，再解析并连接 TCP/43，查询与
//! 工具 196 共用同一协议行为。测试注入假解析器与假 TCP 客户端。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const whois = @import("whois.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;

/// 工具 197 失败。
pub const WhoisGuessError = whois.WhoisError;

const Options = struct {
    query: []const u8,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const RealChannel = struct {
    io: std.Io,

    fn query(
        self: *const RealChannel,
        ctx: *RunCtx,
        request_query: []const u8,
        timeout_ms: u32,
        server_ip: IpAddress,
        failure: ?*Fail,
    ) WhoisGuessError!void {
        const info = buildSockInfo(server_ip);
        var client = client_socket.openTcpClient(
            self.io,
            info,
        ) catch |open_error| switch (open_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => {
                setUnsupported(failure, "TCP client");
                return WhoisGuessError.Unsupported;
            },
            else => {
                setOpenFailure(failure, "TCP client socket", null);
                return WhoisGuessError.Channel;
            },
        };
        defer client.close();
        try whois.queryWithClient(
            ctx,
            request_query,
            timeout_ms,
            &client,
            failure,
        );
    }
};

/// 默认入口：系统主机解析器与真实 TCP 客户端。
pub fn runWhoisGuess(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WhoisGuessError![]u8 {
    const resolver = nz_net.net.SystemHostResolver{ .io = ctx.io };
    const channel = RealChannel{ .io = ctx.io };
    return runWhoisGuessWith(
        ctx,
        tool_arguments,
        &resolver,
        &channel,
        failure,
    );
}

/// 注入主机解析器与 TCP 通道运行（测试/回放）。
pub fn runWhoisGuessWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    channel: anytype,
    failure: ?*Fail,
) WhoisGuessError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const hostname = try guessServerHostname(
                ctx.allocator,
                options.query,
            );
            try announceServer(ctx, hostname, failure);
            const server_ip = resolver.resolveFirstIp(
                hostname,
            ) catch |resolve_error| switch (resolve_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "server hostname", hostname);
                    return WhoisGuessError.Parse;
                },
                error.NotImplemented => {
                    setUnsupported(failure, "hostname lookup");
                    return WhoisGuessError.Unsupported;
                },
                else => {
                    setOperationFailure(failure, "WHOIS server lookup");
                    return WhoisGuessError.Channel;
                },
            };
            try channel.query(
                ctx,
                options.query,
                options.timeout_ms,
                server_ip,
                failure,
            );
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WhoisGuessError!ParseOutcome {
    const schema = tool_schemas.tool197Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return WhoisGuessError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .query = values.getString('q').?,
                .timeout_ms = values.getU32('T') orelse whois.default_timeout_ms,
            } };
        },
    }
}

fn guessServerHostname(
    allocator: std.mem.Allocator,
    request_query: []const u8,
) ![]const u8 {
    if (IpAddress.parse(request_query)) |address| {
        return switch (address) {
            .v4 => "whois.arin.net",
            .v6 => "whois.6bone.net",
        };
    } else |_| {}

    const dot_index = std.mem.lastIndexOfScalar(
        u8,
        request_query,
        '.',
    ) orelse return "whois.internic.net";
    const tld = request_query[dot_index + 1 ..];
    if (tld.len != 2 and tld.len != 3) return "whois.internic.net";
    for (tld) |character| {
        if (character < 'a' or character > 'z') {
            return "whois.internic.net";
        }
    }
    return allocator.print("{s}.whois-servers.net", .{tld});
}

fn announceServer(
    ctx: *RunCtx,
    hostname: []const u8,
    failure: ?*Fail,
) WhoisGuessError!void {
    ctx.stdout.print(
        "Using {s} server.\n" ++
            "You may have to refine your query using another server " ++
            "(tool 196).\n",
        .{hostname},
    ) catch {
        setOperationFailure(failure, "WHOIS server announcement");
        return WhoisGuessError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "WHOIS server announcement");
        return WhoisGuessError.Output;
    };
}

fn buildSockInfo(server_ip: IpAddress) SockInfo {
    return .{
        .socket_type = .tcp_client,
        .init_mode = .real_easy,
        .remote_ip = server_ip,
        .remote_port = whois.default_port,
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
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject, .platform = true } };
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
    const meta = tool_schemas.textMetaForTool(197).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -q|--query     information to query (required)");
    try buf.writeAll("\n  -T|--timeout   timeout in milliseconds (advanced, default: 60000)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeHostResolver = nz_net.net.FakeHostResolver;

const TestChannel = struct {
    client: *FakeTcpClient,
    server_ip: ?IpAddress = null,
    timeout_ms: ?u32 = null,

    fn query(
        self: *TestChannel,
        ctx: *RunCtx,
        request_query: []const u8,
        timeout_ms: u32,
        server_ip: IpAddress,
        failure: ?*Fail,
    ) WhoisGuessError!void {
        self.timeout_ms = timeout_ms;
        self.server_ip = server_ip;
        return whois.queryWithClient(
            ctx,
            request_query,
            timeout_ms,
            self.client,
            failure,
        );
    }
};

fn expectOperationFailure(failure: Fail, expected: []const u8) !void {
    switch (failure) {
        .operation_failed => |actual| {
            try std.testing.expectEqualStrings(expected, actual);
        },
        else => return error.TestUnexpectedResult,
    }
}

// spec `t197_help_parses`
test "t197_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake_client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake_client.deinit();
    var resolver = FakeHostResolver{
        .hostname = "com.whois-servers.net",
        .address = try IpAddress.parse("192.0.2.43"),
    };
    var channel = TestChannel{ .client = &fake_client };

    const output = try runWhoisGuessWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &channel,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "whois-guess") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--query") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
    try std.testing.expect(resolver.last_hostname == null);
    try std.testing.expectEqual(@as(usize, 0), fake_client.sent.items.len);
}

// spec `t197_guesses_server_and_queries`
test "t197_guesses_server_and_queries" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const expected_ip = try IpAddress.parse("192.0.2.43");
    const events = [_]FakeTcpEvent{
        .{ .data = "Domain Name: EXAMPLE.COM\r\n" },
        .ended,
    };
    var fake_client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake_client.deinit();
    var resolver = FakeHostResolver{
        .hostname = "com.whois-servers.net",
        .address = expected_ip,
    };
    var channel = TestChannel{ .client = &fake_client };

    _ = try runWhoisGuessWith(
        &t.ctx,
        &.{ "-q", "example.com" },
        &resolver,
        &channel,
        null,
    );

    try std.testing.expectEqualStrings(
        "com.whois-servers.net",
        resolver.last_hostname.?,
    );
    try std.testing.expect(channel.server_ip.?.eql(expected_ip));
    try std.testing.expectEqual(@as(?u32, 60000), channel.timeout_ms);
    try std.testing.expectEqual(@as(usize, 1), fake_client.sent.items.len);
    try std.testing.expectEqualStrings(
        "example.com\r\n",
        fake_client.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "Using com.whois-servers.net server.\n" ++
            "You may have to refine your query using another server " ++
            "(tool 196).\n" ++
            "Domain Name: EXAMPLE.COM\r\n",
        t.stdoutText(),
    );
}

test "t197_server_selection_rules" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const cases = [_]struct {
        query: []const u8,
        server: []const u8,
    }{
        .{ .query = "192.0.2.1", .server = "whois.arin.net" },
        .{ .query = "2001:db8::1", .server = "whois.6bone.net" },
        .{ .query = "enterprise.fr", .server = "fr.whois-servers.net" },
        .{ .query = "example.com", .server = "com.whois-servers.net" },
        .{ .query = "foo.co.uk", .server = "uk.whois-servers.net" },
        .{ .query = "example.tool", .server = "whois.internic.net" },
        .{ .query = "example.COM", .server = "whois.internic.net" },
        .{ .query = "localhost", .server = "whois.internic.net" },
        .{ .query = "example.com.", .server = "whois.internic.net" },
    };
    for (cases) |case| {
        const actual = try guessServerHostname(
            t.ctx.allocator,
            case.query,
        );
        try std.testing.expectEqualStrings(case.server, actual);
    }
}

test "t197_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-q", "example.org" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u32, 60000), options.timeout_ms);
            try std.testing.expectEqualStrings("example.org", options.query);
            const info = buildSockInfo(try IpAddress.parse("192.0.2.43"));
            try std.testing.expectEqual(
                client_socket.SocketType.tcp_client,
                info.socket_type,
            );
            try std.testing.expectEqual(
                client_socket.InitMode.real_easy,
                info.init_mode,
            );
            try std.testing.expectEqual(@as(u16, 43), info.remote_port);
        },
    }
}

test "t197_resolution_failure_announces_then_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake_client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake_client.deinit();
    var resolver = FakeHostResolver{
        .hostname = "org.whois-servers.net",
        .address = try IpAddress.parse("192.0.2.43"),
    };
    var channel = TestChannel{ .client = &fake_client };
    var failure: Fail = .none;

    try std.testing.expectError(
        WhoisGuessError.Channel,
        runWhoisGuessWith(
            &t.ctx,
            &.{ "-q", "example.com" },
            &resolver,
            &channel,
            &failure,
        ),
    );
    try std.testing.expectEqualStrings(
        "Using com.whois-servers.net server.\n" ++
            "You may have to refine your query using another server " ++
            "(tool 196).\n",
        t.stdoutText(),
    );
    try expectOperationFailure(failure, "WHOIS server lookup");
    try std.testing.expect(channel.server_ip == null);
    try std.testing.expectEqual(@as(usize, 0), fake_client.sent.items.len);
}

test "t197_timeout_zero_and_override_propagate" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "ok" },
        .ended,
    };
    var fake_client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake_client.deinit();
    var resolver = FakeHostResolver{
        .hostname = "org.whois-servers.net",
        .address = try IpAddress.parse("192.0.2.43"),
    };
    var channel = TestChannel{ .client = &fake_client };

    _ = try runWhoisGuessWith(
        &t.ctx,
        &.{ "-q", "example.org", "-T", "0" },
        &resolver,
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(?u32, 0), channel.timeout_ms);
    try std.testing.expectEqual(@as(usize, 2), fake_client.timeout_requests.items.len);
    try std.testing.expect(fake_client.timeout_requests.items[0] == null);
    try std.testing.expect(fake_client.timeout_requests.items[1] == null);
}
