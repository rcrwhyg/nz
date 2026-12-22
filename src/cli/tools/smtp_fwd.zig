//! 工具 223：通过 SMTP 转发一封邮件（smtp-fwd）。
//!
//! 对照 `spec/netwox/smtp/223.md` 与 `tools/000223.c`：
//! 把 `--file-fwd` 指定的原邮件嵌入 MIME 转发消息，可选附上说明正文，
//! 再复用 SMTP 发送会话投递。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smtp_common = @import("smtp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smtp = nz_net.net.smtp;

/// 工具 223 失败。
pub const SmtpFwdError = smtp_common.Error;

const Options = struct {
    connection: smtp_common.ConnectionOptions,
    from: []const u8,
    from_name: []const u8,
    to: []const u8,
    subject: []const u8,
    mail_from: []const u8,
    rcpt_to: []const u8,
    file_body: ?[]const u8,
    file_fwd: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP SMTP 转发。
pub fn runSmtpFwd(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpFwdError![]u8 {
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
            try smtp_common.sendMessage(
                ctx,
                options.connection,
                options.mail_from,
                options.rcpt_to,
                message,
                &client,
                failure,
            );
            return smtp_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runSmtpFwdWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SmtpFwdError![]u8 {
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
            try smtp_common.sendMessage(
                ctx,
                options.connection,
                options.mail_from,
                options.rcpt_to,
                message,
                client,
                failure,
            );
            return smtp_common.emptyResult(ctx);
        },
    }
}

fn buildMessage(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SmtpFwdError![]u8 {
    const body = if (options.file_body) |path|
        try smtp_common.readLocalFile(ctx, path, failure)
    else
        null;
    defer if (body) |bytes| ctx.allocator.free(bytes);

    const forwarded = try smtp_common.readLocalFile(
        ctx,
        options.file_fwd,
        failure,
    );
    defer ctx.allocator.free(forwarded);

    return smtp.MimeMessage.build(ctx.allocator, ctx.io, .{
        .from = options.from,
        .from_name = options.from_name,
        .to = options.to,
        .subject = options.subject,
        .date_unix_seconds = smtp_common.currentUnixSeconds(ctx),
        .body = body,
        .forwarded = .{
            .filename = options.file_fwd,
            .data = forwarded,
        },
    }) catch |message_error| return smtp_common.failSmtp(
        message_error,
        failure,
        "SMTP forward message",
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpFwdError!ParseOutcome {
    const schema = tool_schemas.tool223Schema();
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
                .file_fwd = values.getString('A').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(223).?;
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
    try buf.writeAll("\n  -A|--file-fwd      mail file to forward (required)");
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

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;

fn smtpReplies() []const u8 {
    return "220 smtp ready\r\n" ++
        "250 hello\r\n" ++
        "250 sender ok\r\n" ++
        "250 recipient ok\r\n" ++
        "354 send data\r\n" ++
        "250 queued\r\n" ++
        "221 goodbye\r\n";
}

fn writeTempFile(
    ctx: *RunCtx,
    temp: *std.testing.TmpDir,
    name: []const u8,
    data: []const u8,
) ![]u8 {
    const path = try std.fs.path.join(
        ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
    try std.Io.Dir.cwd().writeFile(ctx.io, .{
        .sub_path = path,
        .data = data,
    });
    return path;
}

// spec `t223_help_parses`
test "t223_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    const output = try runSmtpFwdWith(
        &t.ctx,
        &.{"--help"},
        &client,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smtp-fwd") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-fwd") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--file-body") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--mail-from") != null);
}

// spec `t223_requires_file_fwd`
test "t223_requires_file_fwd" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Parse,
        runSmtpFwdWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.1",
                "-f", "me@example.com",
                "-r", "you@example.org",
                "-S", "missing forward",
            },
            &client,
            &failure,
        ),
    );
    try std.testing.expect(failure != .none);
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
}

// spec `t223_embeds_forwarded_message`
test "t223_embeds_forwarded_message" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const fwd_path = try writeTempFile(
        &t.ctx,
        &temp,
        "saved.eml",
        "Subject: original\n\nold body",
    );
    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpFwdWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "forwarder@example.com",
            "-r", "recipient@example.org",
            "-S", "Fwd",
            "-A", fwd_path,
        },
        &client,
        null,
    );
    try std.testing.expectEqual(@as(usize, 7), client.sent.items.len);
    const message = client.sent.items[4];
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: message/rfc822; charset=iso-8859-1; name=\"saved.eml\"\r\n" ++
            "Content-Transfer-Encoding: 8bit\r\n\r\n" ++
            "Subject: original\r\n\r\nold body\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "multipart/mixed",
    ) == null);
}

// spec `t223_optional_body_with_fwd`
test "t223_optional_body_with_fwd" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const body_path = try writeTempFile(
        &t.ctx,
        &temp,
        "body.txt",
        "please see forwarded mail\n",
    );
    const fwd_path = try writeTempFile(
        &t.ctx,
        &temp,
        "original.eml",
        "Subject: old\n\nbody",
    );
    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpFwdWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "forwarder@example.com",
            "-r", "recipient@example.org",
            "-S", "Fwd with note",
            "-B", body_path,
            "-A", fwd_path,
        },
        &client,
        null,
    );
    const message = client.sent.items[4];
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: multipart/mixed; boundary=\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "please see forwarded mail\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: message/rfc822; charset=iso-8859-1; name=\"original.eml\"\r\n" ++
            "Content-Disposition: inline\r\n" ++
            "Content-Transfer-Encoding: 8bit\r\n\r\n" ++
            "Subject: old\r\n\r\nbody\r\n",
    ) != null);
    try std.testing.expect(std.mem.endsWith(u8, message, "--\r\n"));
}

// spec `t223_envelope_fallback_from_to`
test "t223_envelope_fallback_from_to" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const fwd_path = try writeTempFile(
        &t.ctx,
        &temp,
        "original.eml",
        "Subject: old\n\nbody\n",
    );
    const events = [_]FakeTcpEvent{.{ .data = smtpReplies() }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpFwdWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-f", "me@fwd.test",
            "-r", "you@fwd.test",
            "-S", "fallback",
            "-A", fwd_path,
        },
        &client,
        null,
    );
    try std.testing.expectEqualStrings(
        "HELO fwd.test\r\n",
        client.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "MAIL FROM:<me@fwd.test>\r\n",
        client.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "RCPT TO:<you@fwd.test>\r\n",
        client.sent.items[2],
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        client.sent.items[4],
        "From: <me@fwd.test>\r\nTo: <you@fwd.test>\r\n",
    ) != null);
}
