//! 工具 109：下载 NNTP 新闻组文章（nntp-get）。
//!
//! 对照 `spec/netwox/nntp/109.md`、`000109.c` 与 `modules/nntp/`：
//! 进入新闻组后按编号范围逐个执行 `ARTICLE`，将 220 正文反转义点填充并
//! 以 CRLF 写入 `<newsgroup>_<article>.txt`；遇到 423/430 正常停止。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const nntp_common = @import("nntp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const nntp = nz_net.net.nntp;

/// 工具 109 失败。
pub const NntpGetError = nntp_common.Error;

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

/// 默认入口：真实 TCP NNTP 下载。
pub fn runNntpGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpGetError![]u8 {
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
            try downloadArticles(ctx, options, &client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runNntpGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) NntpGetError![]u8 {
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
            try downloadArticles(ctx, options, client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

fn downloadArticles(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) NntpGetError!void {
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

    try downloadRange(ctx, options, &session, failure);
    session.quit() catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP quit");
}

fn downloadRange(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    failure: ?*Fail,
) NntpGetError!void {
    if (options.first_article > options.last_article) return;
    var article_number = options.first_article;
    while (true) {
        if (!try downloadArticle(
            ctx,
            options,
            article_number,
            session,
            failure,
        )) {
            return;
        }
        if (article_number == options.last_article) return;
        article_number += 1;
    }
}

fn downloadArticle(
    ctx: *RunCtx,
    options: Options,
    article_number: u32,
    session: anytype,
    failure: ?*Fail,
) NntpGetError!bool {
    var lines = session.article(
        article_number,
        options.user,
        options.password,
    ) catch |session_error| switch (session_error) {
        error.NotFound => return false,
        else => return nntp_common.failNntp(
            session_error,
            failure,
            "NNTP article",
        ),
    };
    defer lines.deinit(ctx.allocator);

    const path = ctx.allocator.print(
        "{s}_{d}.txt",
        .{ options.newsgroup, article_number },
    ) catch return error.OutOfMemory;
    defer ctx.allocator.free(path);
    var file = std.Io.Dir.cwd().createFile(
        ctx.io,
        path,
        .{ .truncate = true },
    ) catch return failLocalFile(failure, path);
    defer file.close(ctx.io);

    for (lines.items) |line| {
        file.writeStreamingAll(ctx.io, line) catch
            return failLocalFile(failure, path);
        file.writeStreamingAll(ctx.io, "\r\n") catch
            return failLocalFile(failure, path);
    }
    return true;
}

fn failLocalFile(failure: ?*Fail, path: []const u8) NntpGetError {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .write,
                .subject = "NNTP local file",
                .path = path,
            },
        };
    }
    return error.FileIo;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpGetError!ParseOutcome {
    const schema = tool_schemas.tool109Schema();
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
                .newsgroup = values.getString('g').?,
                .first_article = values.getU32('n').?,
                .last_article = values.getU32('N') orelse
                    std.math.maxInt(u32),
                .user = values.getString('u') orelse "",
                .password = values.getString('a') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(109).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 119)");
    try buf.writeAll("\n  -g|--newsgroup     newsgroup name (required)");
    try buf.writeAll("\n  -n|--firstartnum   first article number (required)");
    try buf.writeAll("\n  -N|--lastartnum    last article number (default: 4294967295)");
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

// spec `t109_help_parses`
test "t109_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runNntpGetWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "nntp-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--newsgroup") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--firstartnum") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--lastartnum") != null);
}

// spec `t109_downloads_articles`
test "t109_downloads_articles" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const newsgroup_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "comp.test" },
    );
    const group_command = try t.ctx.allocator.print(
        "GROUP {s}\r\n",
        .{newsgroup_path},
    );
    const replies = try t.ctx.allocator.print(
        "200 service ready\r\n" ++
            "200 reader mode\r\n" ++
            "211 0 1 3 {s}\r\n" ++
            "220 article 1 follows\r\n" ++
            "From: one\r\n" ++
            "..leading dot\r\n" ++
            ".\r\n" ++
            "220 article 2 follows\r\n" ++
            "Subject: two\r\n" ++
            ".\r\n" ++
            "423 no article 3\r\n" ++
            "205 closing\r\n",
        .{newsgroup_path},
    );
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    const args = [_][]const u8{
        "--dst-ip",
        "192.0.2.1",
        "--newsgroup",
        newsgroup_path,
        "--firstartnum",
        "1",
        "--lastartnum",
        "3",
    };

    const output = try runNntpGetWith(
        &t.ctx,
        &args,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);

    const first_path = try t.ctx.allocator.print(
        "{s}_1.txt",
        .{newsgroup_path},
    );
    const second_path = try t.ctx.allocator.print(
        "{s}_2.txt",
        .{newsgroup_path},
    );
    const third_path = try t.ctx.allocator.print(
        "{s}_3.txt",
        .{newsgroup_path},
    );
    const first_data = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        first_path,
        t.ctx.allocator,
        .limited(1024),
    );
    const second_data = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        second_path,
        t.ctx.allocator,
        .limited(1024),
    );
    try std.testing.expectEqualStrings(
        "From: one\r\n.leading dot\r\n",
        first_data,
    );
    try std.testing.expectEqualStrings(
        "Subject: two\r\n",
        second_data,
    );
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(t.ctx.io, third_path, .{}),
    );

    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "MODE READER\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        group_command,
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "ARTICLE 1\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "ARTICLE 2\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "ARTICLE 3\r\n",
        fake.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[5]);
}

test "t109_defaults_parse" {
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
            "7",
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
            try std.testing.expectEqual(@as(u32, 7), options.first_article);
            try std.testing.expectEqual(
                std.math.maxInt(u32),
                options.last_article,
            );
            try std.testing.expectEqualStrings("", options.user);
            try std.testing.expectEqualStrings("", options.password);
        },
    }
}
