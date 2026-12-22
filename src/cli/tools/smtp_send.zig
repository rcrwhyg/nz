//! 工具 106：发送一封 MIME 邮件（smtp-send）。
//!
//! 对照 `spec/netwox/smtp/106.md`、`tools/000106.c` 与
//! `modules/smtp/`、`modules/mailex.c`：构造可选正文/附件的邮件，
//! 通过 HELO/MAIL/RCPT/DATA/QUIT 会话投递。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smtp_common = @import("smtp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smtp = nz_net.net.smtp;

/// 工具 106 失败。
pub const SmtpSendError = smtp_common.Error;

const Options = struct {
    connection: smtp_common.ConnectionOptions,
    from: []const u8,
    from_name: []const u8,
    to: []const u8,
    subject: []const u8,
    mail_from: []const u8,
    rcpt_to: []const u8,
    file_body: ?[]const u8,
    file_att: ?[]const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const max_local_file_bytes: usize = 64 << 20;

/// 默认入口：真实 TCP SMTP 发送。
pub fn runSmtpSend(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpSendError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const message = try buildMessage(ctx, options, failure);
            defer ctx.allocator.free(message);
            try smtp_common.ensureTransportSupported(
                options.connection,
                failure,
            );
            var client = try smtp_common.openTcp(
                ctx,
                options.connection,
                failure,
            );
            defer client.close();
            try execute(ctx, options, message, &client, failure);
            return emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runSmtpSendWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SmtpSendError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smtp_common.ensureTransportSupported(
                options.connection,
                failure,
            );
            const message = try buildMessage(ctx, options, failure);
            defer ctx.allocator.free(message);
            try execute(ctx, options, message, client, failure);
            return emptyResult(ctx);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    message: []const u8,
    client: anytype,
    failure: ?*Fail,
) SmtpSendError!void {
    var session = smtp.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        .{ .timeout_ms = options.connection.timeout_ms },
    );
    defer session.deinit();
    session.send(options.mail_from, options.rcpt_to, message) catch |send_error|
        return smtp_common.failSmtp(
            send_error,
            failure,
            "SMTP send",
        );
}

fn buildMessage(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SmtpSendError![]u8 {
    const body = if (options.file_body) |path|
        try readLocalFile(ctx, path, failure)
    else
        null;
    defer if (body) |bytes| ctx.allocator.free(bytes);

    const attachment_data = if (options.file_att) |path|
        try readLocalFile(ctx, path, failure)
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
        .to = options.to,
        .subject = options.subject,
        .date_unix_seconds = currentUnixSeconds(ctx),
        .body = body,
        .attachment = attachment,
    }) catch |message_error| return smtp_common.failSmtp(
        message_error,
        failure,
        "SMTP message",
    );
}

fn readLocalFile(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) SmtpSendError![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        path,
        ctx.allocator,
        .limited(max_local_file_bytes),
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            smtp_common.setOperationFailure(
                failure,
                "SMTP local file",
            );
            return error.FileIo;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpSendError!ParseOutcome {
    const schema = tool_schemas.tool106Schema();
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
            const from = values.getString('f').?;
            const to = values.getString('r').?;
            return .{ .options = .{
                .connection = try smtp_common.parseConnectionOptions(
                    values,
                    smtp_common.default_timeout_ms,
                    failure,
                ),
                .from = from,
                .from_name = values.getString('n') orelse "",
                .to = to,
                .subject = values.getString('S').?,
                .mail_from = smtp.envelopeAddress(
                    if (values.isset('F')) values.getString('F').? else null,
                    from,
                ),
                .rcpt_to = smtp.envelopeAddress(
                    if (values.isset('R')) values.getString('R').? else null,
                    to,
                ),
                .file_body = if (values.isset('B'))
                    values.getString('B').?
                else
                    null,
                .file_att = if (values.isset('A'))
                    values.getString('A').?
                else
                    null,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(106).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        SMTP server address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMTP server port (default: 25)");
    try buf.writeAll("\n  -f|--from          From header address (required)");
    try buf.writeAll("\n  -n|--from-name     From display name");
    try buf.writeAll("\n  -r|--to            To header address (required)");
    try buf.writeAll("\n  -S|--subject       mail subject (required)");
    try buf.writeAll("\n  -F|--mail-from     envelope MAIL FROM (fallback: --from)");
    try buf.writeAll("\n  -R|--rcpt-to       envelope RCPT TO (fallback: --to)");
    try buf.writeAll("\n  -B|--file-body     file containing the mail body");
    try buf.writeAll("\n  -A|--file-att      file containing an attachment");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 180000)",
    );
    try buf.writeAll("\n  -P|--src-port      source port (advanced)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet address (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn currentUnixSeconds(ctx: *RunCtx) u32 {
    const value = std.Io.Timestamp.now(ctx.io, .real);
    const seconds = @divFloor(value.nanoseconds, std.time.ns_per_s);
    if (seconds < 0) return 0;
    if (seconds > std.math.maxInt(u32)) {
        return std.math.maxInt(u32);
    }
    return @intCast(seconds);
}

fn emptyResult(ctx: *RunCtx) SmtpSendError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

const harness = @import("../test_harness.zig");
const client_socket = nz_net.net.sock;
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

fn smtpReplies() []const u8 {
    return "220 smtp ready\r\n" ++
        "250 hello\r\n" ++
        "250 sender ok\r\n" ++
        "250 recipient ok\r\n" ++
        "354 send data\r\n" ++
        "250 queued\r\n" ++
        "221 goodbye\r\n";
}

// spec `t106_help_parses`
test "t106_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    const output = try runSmtpSendWith(
        &t.ctx,
        &.{"--help"},
        &client,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smtp-send") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--from") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-att") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--mail-from") != null);
}

// spec `t106_sends_minimal_headers`
test "t106_sends_minimal_headers" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpSendWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "Header@Example.COM",
            "-r", "To@Example.ORG",
            "-S", "hello",
            "-F", "Envelope@Example.COM",
            "-R", "Rcpt@Example.ORG",
        },
        &client,
        null,
    );
    try std.testing.expectEqual(@as(usize, 7), client.sent.items.len);
    try std.testing.expectEqualStrings(
        "HELO Example.COM\r\n",
        client.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "MAIL FROM:<Envelope@Example.COM>\r\n",
        client.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "RCPT TO:<Rcpt@Example.ORG>\r\n",
        client.sent.items[2],
    );
    try std.testing.expectEqualStrings("DATA\r\n", client.sent.items[3]);
    const message = client.sent.items[4];
    try std.testing.expect(std.mem.indexOf(u8, message, "Date: ") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "MIME-Version: 1.0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "From: <Header@Example.COM>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "To: <To@Example.ORG>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Subject: hello\r\n\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Message-ID: <",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "@Example.COM>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type:",
    ) == null);
    try std.testing.expectEqualStrings(".\r\n", client.sent.items[5]);
    try std.testing.expectEqualStrings("QUIT\r\n", client.sent.items[6]);
}

// spec `t106_body_and_attachment_multipart`
test "t106_body_and_attachment_multipart" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const dir = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    const body_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ dir, "body.txt" },
    );
    const att_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ dir, "note.bin" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = body_path,
        .data = "hello\nworld\n",
    });
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = att_path,
        .data = "ABC",
    });

    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpSendWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "me@example.com",
            "-r", "you@example.org",
            "-S", "report",
            "-B", body_path,
            "-A", att_path,
        },
        &client,
        null,
    );
    try std.testing.expectEqual(@as(usize, 7), client.sent.items.len);
    const message = client.sent.items[4];
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: multipart/mixed; boundary=\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: text/plain; charset=iso-8859-1\r\n" ++
            "Content-Transfer-Encoding: 8bit\r\n\r\n" ++
            "hello\r\nworld\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: application/octet-stream; name=\"note.bin\"\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "Content-Disposition: attachment; filename=\"note.bin\"\r\n\r\n" ++
            "QUJD\r\n",
    ) != null);
    try std.testing.expect(std.mem.endsWith(u8, message, "--\r\n"));
}

// spec `t106_envelope_fallback_from_to`
test "t106_envelope_fallback_from_to" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpSendWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "me@lab.test",
            "-r", "you@lab.test",
            "-S", "fallback",
        },
        &client,
        null,
    );
    try std.testing.expectEqualStrings(
        "HELO lab.test\r\n",
        client.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "MAIL FROM:<me@lab.test>\r\n",
        client.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "RCPT TO:<you@lab.test>\r\n",
        client.sent.items[2],
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        client.sent.items[4],
        "From: <me@lab.test>\r\nTo: <you@lab.test>\r\n",
    ) != null);
}

// spec `t106_timeout_on_no_220`
test "t106_timeout_on_no_220" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.timeout};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Timeout,
        runSmtpSendWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.1",
                "-f", "me@example.com",
                "-r", "you@example.org",
                "-S", "timeout",
            },
            &client,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
    try std.testing.expect(failure == .operation_failed);
}

test "t106_default_port_timeout_and_envelope" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "sender@example.com",
            "-r", "recipient@example.org",
            "-S", "defaults",
        },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(
                @as(u16, 25),
                options.connection.destination_port,
            );
            try std.testing.expectEqual(
                @as(u32, 180_000),
                options.connection.timeout_ms,
            );
            try std.testing.expectEqualStrings(
                options.from,
                options.mail_from,
            );
            try std.testing.expectEqualStrings(
                options.to,
                options.rcpt_to,
            );
        },
    }
}
