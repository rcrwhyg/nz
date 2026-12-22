//! 工具 173：下载 NNTP 新闻组文章摘要（nntp-over）。
//!
//! 对照 `spec/netwox/nntp/173.md`、`000173.c` 与 `modules/nntp/`：
//! 执行 banner → MODE READER → GROUP → XOVER → QUIT，逐行输出反转义后的
//! 224 摘要正文；`-N` 未显式提供时与 `-n` 相同。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const nntp_common = @import("nntp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const nntp = nz_net.net.nntp;

/// 工具 173 失败。
pub const NntpOverError = nntp_common.Error;

const Options = struct {
    connection: nntp_common.ConnectionOptions,
    newsgroup: []const u8,
    first_article: u32,
    last_article: u32,
    user: []const u8,
    password: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 下载 NNTP 摘要。
pub fn runNntpOver(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpOverError![]u8 {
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
            try downloadOverview(ctx, options, &client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runNntpOverWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) NntpOverError![]u8 {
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
            try downloadOverview(ctx, options, client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

fn downloadOverview(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) NntpOverError!void {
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
    session.group(
        options.newsgroup,
        options.user,
        options.password,
    ) catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP group");
    var lines = session.xover(
        options.first_article,
        options.last_article,
        options.user,
        options.password,
    ) catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP xover");
    defer lines.deinit(ctx.allocator);

    for (lines.items) |line| {
        ctx.stdout.print("{s}\n", .{line}) catch
            return nntp_common.failOutput(failure);
    }
    ctx.stdout.flush() catch return nntp_common.failOutput(failure);

    session.quit() catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP quit");
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpOverError!ParseOutcome {
    const schema = tool_schemas.tool173Schema();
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
            const first_article = values.getU32('n').?;
            return .{ .options = .{
                .connection = try nntp_common.parseConnectionOptions(
                    values,
                    failure,
                ),
                .newsgroup = values.getString('g').?,
                .first_article = first_article,
                .last_article = if (values.isset('N'))
                    values.getU32('N').?
                else
                    first_article,
                .user = values.getString('u') orelse "",
                .password = values.getString('a') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(173).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 119)");
    try buf.writeAll("\n  -g|--newsgroup     newsgroup name (required)");
    try buf.writeAll("\n  -n|--firstartnum   first article number (required)");
    try buf.writeAll("\n  -N|--lastartnum    last article number (default: same as --firstartnum)");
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

const overview_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--newsgroup",
    "comp.test",
    "--firstartnum",
    "5",
    "--lastartnum",
    "7",
};

// spec `t173_help_parses`
test "t173_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runNntpOverWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "nntp-over") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--newsgroup") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--firstartnum") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--lastartnum") != null);
}

// spec `t173_downloads_overview`
test "t173_downloads_overview" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "200 ready\r\n" ++
        "200 reader\r\n" ++
        "211 0 1 20 comp.test\r\n" ++
        "224 overview follows\r\n" ++
        "5\tSubject five\tAuthor\tdate\t<id>\trefs\t10\t2\r\n" ++
        "..dot overview\r\n" ++
        ".\r\n" ++
        "205 bye\r\n" }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    const output = try runNntpOverWith(
        &t.ctx,
        &overview_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "5\tSubject five\tAuthor\tdate\t<id>\trefs\t10\t2\n" ++
            ".dot overview\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 4), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "MODE READER\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "GROUP comp.test\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "XOVER 5-7\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[3]);
}

test "t173_defaults_parse" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const parsed = try parseOptions(
        &t.ctx,
        &.{
            "--dst-ip",
            "192.0.2.1",
            "--newsgroup",
            "comp.test",
            "--firstartnum",
            "5",
        },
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
            try std.testing.expectEqual(@as(u32, 5), options.first_article);
            try std.testing.expectEqual(@as(u32, 5), options.last_article);
            try std.testing.expectEqualStrings("", options.user);
            try std.testing.expectEqualStrings("", options.password);
        },
    }
}
