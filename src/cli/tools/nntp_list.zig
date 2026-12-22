//! 工具 108：列出 NNTP 服务器新闻组（nntp-list）。
//!
//! 对照 `spec/netwox/nntp/108.md`、`000108.c` 与 `modules/nntp/`：
//! 执行 banner → MODE READER → LIST → QUIT，按原版格式输出标准 LIST 行；
//! 无法解析为 `name last first status` 的行原样输出。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const nntp_common = @import("nntp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const nntp = nz_net.net.nntp;

/// 工具 108 失败。
pub const NntpListError = nntp_common.Error;

const Options = struct {
    connection: nntp_common.ConnectionOptions,
    user: []const u8,
    password: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP NNTP 列组。
pub fn runNntpList(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpListError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try nntp_common.ensureTransportSupported(
                options.connection,
                failure,
            );
            var client = try nntp_common.openTcp(
                ctx,
                options.connection,
                failure,
            );
            defer client.close();
            try listNewsgroups(ctx, options, &client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runNntpListWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) NntpListError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try nntp_common.ensureTransportSupported(
                options.connection,
                failure,
            );
            try listNewsgroups(ctx, options, client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

fn listNewsgroups(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) NntpListError!void {
    var session = nntp.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        .{ .timeout_ms = options.connection.timeout_ms },
    );
    defer session.deinit();
    session.banner() catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP banner");
    session.modeReader(
        options.user,
        options.password,
    ) catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP mode reader");
    var lines = session.list(
        options.user,
        options.password,
    ) catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP list");
    defer lines.deinit(ctx.allocator);

    try renderLines(ctx, lines.items, failure);
    session.quit() catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP quit");
}

fn renderLines(
    ctx: *RunCtx,
    lines: []const []const u8,
    failure: ?*Fail,
) NntpListError!void {
    for (lines) |line| {
        if (nntp.parseListEntry(line)) |entry| {
            ctx.stdout.print(
                "{s} first={d} last={d} canpost={s}\n",
                .{
                    entry.name,
                    entry.first_article,
                    entry.last_article,
                    entry.can_post,
                },
            ) catch return nntp_common.failOutput(failure);
        } else {
            ctx.stdout.print("{s}\n", .{line}) catch
                return nntp_common.failOutput(failure);
        }
    }
    ctx.stdout.flush() catch return nntp_common.failOutput(failure);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpListError!ParseOutcome {
    const schema = tool_schemas.tool108Schema();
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
                .connection = try nntp_common.parseConnectionOptions(
                    values,
                    failure,
                ),
                .user = values.getString('u') orelse "",
                .password = values.getString('a') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(108).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 119)");
    try buf.writeAll("\n  -u|--user          username");
    try buf.writeAll("\n  -a|--pass          password");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 60000)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const client_socket = nz_net.net.sock;
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

const list_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
};

fn nntpReplies() []const u8 {
    return "200 service ready\r\n" ++
        "200 reader mode\r\n" ++
        "215 list follows\r\n" ++
        "comp.test\t10 1 y\r\n" ++
        "not a standard list line\r\n" ++
        "alt.test 3 2 n\r\n" ++
        ".\r\n" ++
        "205 closing\r\n";
}

// spec `t108_help_parses`
test "t108_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runNntpListWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "nntp-list") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--user") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--pass") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
}

// spec `t108_lists_newsgroups`
test "t108_lists_newsgroups" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = nntpReplies() }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    const output = try runNntpListWith(
        &t.ctx,
        &list_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "comp.test first=1 last=10 canpost=y\n" ++
            "not a standard list line\n" ++
            "alt.test first=2 last=3 canpost=n\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "MODE READER\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings("LIST\r\n", fake.sent.items[1]);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[2]);
}

test "t108_authenticates_on_480" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = "200 ready\r\n" ++
        "200 reader\r\n" ++
        "480 auth required\r\n" ++
        "381 password required\r\n" ++
        "281 authentication accepted\r\n" ++
        "215 list follows\r\n" ++
        "comp.test 10 1 y\r\n" ++
        ".\r\n" ++
        "205 closing\r\n";
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    const args = list_arguments ++ [_][]const u8{
        "--user",
        "alice",
        "--pass",
        "secret",
    };

    _ = try runNntpListWith(&t.ctx, &args, &fake, null);
    try std.testing.expectEqualStrings(
        "comp.test first=1 last=10 canpost=y\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "AUTHINFO USER alice\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "AUTHINFO PASS secret\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings("LIST\r\n", fake.sent.items[4]);
}

test "t108_defaults_parse" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const parsed = try parseOptions(
        &t.ctx,
        &list_arguments,
        &failure,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(
                @as(u16, 119),
                options.connection.destination_port,
            );
            try std.testing.expectEqual(
                @as(u32, 60_000),
                options.connection.timeout_ms,
            );
            try std.testing.expectEqualStrings("", options.user);
            try std.testing.expectEqualStrings("", options.password);
        },
    }
}
