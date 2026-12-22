//! 工具 107：向 NNTP 服务器投稿文章（nntp-post）。
//!
//! 对照 `spec/netwox/nntp/107.md`、`000107.c` 与 `modules/nntp/`：
//! 复用 MIME 构造器生成带 Newsgroups 头的新闻文章，再执行
//! banner → MODE READER → GROUP → POST → QUIT 会话。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const nntp_common = @import("nntp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smtp = nz_net.net.smtp;
const nntp = nz_net.net.nntp;

/// 工具 107 失败。
pub const NntpPostError = nntp_common.Error;

const Options = struct {
    connection: nntp_common.ConnectionOptions,
    from: []const u8,
    from_name: []const u8,
    newsgroup: []const u8,
    subject: []const u8,
    file_body: ?[]const u8,
    file_att: ?[]const u8,
    user: []const u8,
    password: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP NNTP 投稿。
pub fn runNntpPost(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpPostError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const message = try buildMessage(ctx, options, failure);
            defer ctx.allocator.free(message);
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
            try postMessage(ctx, options, message, &client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runNntpPostWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) NntpPostError![]u8 {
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
            const message = try buildMessage(ctx, options, failure);
            defer ctx.allocator.free(message);
            try postMessage(ctx, options, message, client, failure);
            return nntp_common.emptyResult(ctx);
        },
    }
}

fn buildMessage(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) NntpPostError![]u8 {
    const body = if (options.file_body) |path|
        try nntp_common.readLocalFile(ctx, path, failure)
    else
        null;
    defer if (body) |bytes| ctx.allocator.free(bytes);

    const attachment_data = if (options.file_att) |path|
        try nntp_common.readLocalFile(ctx, path, failure)
    else
        null;
    defer if (attachment_data) |bytes| ctx.allocator.free(bytes);

    const attachment: ?smtp.Attachment = if (options.file_att) |path|
        .{ .filename = path, .data = attachment_data.? }
    else
        null;

    return smtp.MimeMessage.build(ctx.allocator, ctx.io, .{
        .from = options.from,
        .from_name = options.from_name,
        .to = "",
        .newsgroups = options.newsgroup,
        .subject = options.subject,
        .date_unix_seconds = nntp_common.currentUnixSeconds(ctx),
        .body = body,
        .attachment = attachment,
    }) catch |message_error| return mapMessageError(message_error, failure);
}

fn mapMessageError(
    message_error: smtp.Error,
    failure: ?*Fail,
) NntpPostError {
    return switch (message_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => nntp_common.failNntp(
            error.InvalidParameter,
            failure,
            "NNTP message",
        ),
        error.Protocol => nntp_common.failNntp(
            error.Protocol,
            failure,
            "NNTP message",
        ),
        error.Timeout => nntp_common.failNntp(
            error.Timeout,
            failure,
            "NNTP message",
        ),
        error.Channel => nntp_common.failNntp(
            error.Channel,
            failure,
            "NNTP message",
        ),
    };
}

fn postMessage(
    ctx: *RunCtx,
    options: Options,
    message: []const u8,
    client: anytype,
    failure: ?*Fail,
) NntpPostError!void {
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
    session.post(
        message,
        options.user,
        options.password,
    ) catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP post");
    session.quit() catch |session_error|
        return nntp_common.failNntp(session_error, failure, "NNTP quit");
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NntpPostError!ParseOutcome {
    const schema = tool_schemas.tool107Schema();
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
                .from = values.getString('f').?,
                .from_name = values.getString('n') orelse "",
                .newsgroup = values.getString('g').?,
                .subject = values.getString('S').?,
                .file_body = if (values.isset('B'))
                    values.getString('B').?
                else
                    null,
                .file_att = if (values.isset('A'))
                    values.getString('A').?
                else
                    null,
                .user = values.getString('u') orelse "",
                .password = values.getString('a') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(107).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 119)");
    try buf.writeAll("\n  -f|--from          user email address (required)");
    try buf.writeAll("\n  -n|--from-name     display name in From header (advanced)");
    try buf.writeAll("\n  -g|--newsgroup     newsgroup name (required)");
    try buf.writeAll("\n  -S|--subject       email subject (required)");
    try buf.writeAll("\n  -B|--file-body     file containing the message body");
    try buf.writeAll("\n  -A|--file-att      file containing an attachment (advanced)");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 60000)");
    try buf.writeAll("\n  -u|--user          username");
    try buf.writeAll("\n  -a|--pass          password");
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

fn nntpReplies() []const u8 {
    return "200 service ready\r\n" ++
        "200 reader mode\r\n" ++
        "211 0 1 1 comp.test\r\n" ++
        "340 send article\r\n" ++
        "240 article posted\r\n" ++
        "205 closing\r\n";
}

const post_base_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--from",
    "user@example.com",
    "--newsgroup",
    "comp.test",
    "--subject",
    "hello",
};

// spec `t107_help_parses`
test "t107_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runNntpPostWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "nntp-post") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--from") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--newsgroup") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--subject") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-body") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-att") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--user") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--pass") != null);
}

// spec `t107_posts_message`
test "t107_posts_message" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const body_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "body.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = body_path,
        .data = "hello newsgroup\n",
    });
    const attachment_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "att.bin" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = attachment_path,
        .data = "attachment bytes\n",
    });
    const replies = nntpReplies();
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    const args = post_base_arguments ++ [_][]const u8{
        "--from-name",
        "Lab User",
        "--file-body",
        body_path,
        "--file-att",
        attachment_path,
    };

    _ = try runNntpPostWith(&t.ctx, &args, &fake, null);
    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "MODE READER\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "GROUP comp.test\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings("POST\r\n", fake.sent.items[2]);
    const message = fake.sent.items[3];
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "From: \"Lab User\" <user@example.com>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Newsgroups: comp.test\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "To:") == null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Subject: hello\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: multipart/mixed;",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "hello newsgroup\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "filename=\"att.bin\"",
    ) != null);
    try std.testing.expectEqualStrings(".\r\n", fake.sent.items[4]);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[5]);
}

test "t107_defaults_parse" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const parsed = try parseOptions(
        &t.ctx,
        &post_base_arguments,
        &failure,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 119), options.connection.destination_port);
            try std.testing.expectEqual(@as(u32, 60_000), options.connection.timeout_ms);
            try std.testing.expectEqual(null, options.file_body);
            try std.testing.expectEqual(null, options.file_att);
        },
    }
}

test "t107_authenticates_on_480" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = "200 ready\r\n" ++
        "480 auth required\r\n" ++
        "381 password required\r\n" ++
        "281 authentication accepted\r\n" ++
        "200 reader mode\r\n" ++
        "211 0 1 1 comp.test\r\n" ++
        "340 send article\r\n" ++
        "240 article posted\r\n" ++
        "205 closing\r\n";
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var args: std.ArrayList([]const u8) = .empty;
    try args.appendSlice(t.ctx.allocator, &post_base_arguments);
    try args.appendSlice(t.ctx.allocator, &.{
        "--user",
        "alice",
        "--pass",
        "secret",
    });

    _ = try runNntpPostWith(&t.ctx, args.items, &fake, null);
    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "AUTHINFO USER alice\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "AUTHINFO PASS secret\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "MODE READER\r\n",
        fake.sent.items[3],
    );
}
