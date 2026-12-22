//! SMTP 客户端文本会话与 MIME 邮件构造。
//!
//! 对照 `spec/netwib/proto-smtp.md`、`modules/smtp/smtp.c`、
//! `modules/mailex.c`、`modules/mail.c` 与 `modules/mime/mime.c`：
//! 工具 106 使用最小客户端发送路径，传输通道通过 comptime 注入。

const std = @import("std");
const encode = @import("../dat/encode.zig");
const date_time = @import("../dat/time.zig");
const sock = @import("sock.zig");

/// SMTP 缺省端口。
pub const default_port: u16 = 25;
/// 工具 106 缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 180_000;

/// SMTP 客户端与 MIME 构造失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 参数含换行或无法编码。
    InvalidParameter,
    /// 应答格式或状态码不符合预期。
    Protocol,
    /// 在时限内未读到完整应答。
    Timeout,
    /// 底层 TCP 通道失败或提前关闭。
    Channel,
};

/// 客户端会话配置。
pub const Config = struct {
    /// 每轮等待应答的毫秒数。
    timeout_ms: u32 = default_timeout_ms,
};

/// 一条完整 SMTP 应答。
pub const Reply = struct {
    /// 三位应答码。
    code: u16,
    /// 已拼接的多行应答文本；由 `deinit` 释放。
    message: []u8,

    /// 释放应答文本。
    pub fn deinit(self: *Reply, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
        self.message = &.{};
    }
};

/// MIME 附件。
pub const Attachment = struct {
    /// 原始路径或文件名；构造时只保留最后一个路径分隔符后的名称。
    filename: []const u8,
    /// 附件原始字节。
    data: []const u8,
};

/// 解析 SMTP 信封地址：显式值优先，否则回落到对应邮件头地址。
pub fn envelopeAddress(
    explicit: ?[]const u8,
    header: []const u8,
) []const u8 {
    return explicit orelse header;
}

/// MIME 邮件构造参数。
pub const MimeOptions = struct {
    /// From 头地址，也用于派生 Message-ID 域。
    from: []const u8,
    /// To 头地址。
    to: []const u8,
    /// Newsgroups 头；设置后取代 To 头（NNTP 投稿使用）。
    newsgroups: ?[]const u8 = null,
    /// Subject 原文。
    subject: []const u8,
    /// 写入 Date 头的 Unix 秒数（UTC）。
    date_unix_seconds: u32,
    /// From 显示名；空串时不输出引号名称。
    from_name: []const u8 = "",
    /// 正文字节；`null` 表示不生成正文段。
    body: ?[]const u8 = null,
    /// 附件；`null` 表示不生成附件段。
    attachment: ?Attachment = null,
    /// 待转发邮件；`null` 表示不包含转发段。
    forwarded: ?Attachment = null,
};

/// MIME 邮件构造入口。
pub const MimeMessage = struct {
    /// 按工具 106/223 的正文、附件与转发组合构造完整邮件字节。
    pub fn build(
        allocator: std.mem.Allocator,
        io: std.Io,
        options: MimeOptions,
    ) Error![]u8 {
        if (containsLineBreak(options.from) or
            containsLineBreak(options.to) or
            containsLineBreak(options.subject) or
            containsLineBreak(options.from_name))
        {
            return error.InvalidParameter;
        }
        if (options.newsgroups) |newsgroups| {
            if (containsLineBreak(newsgroups)) return error.InvalidParameter;
        }
        if (options.attachment) |attachment| {
            if (containsLineBreak(attachment.filename)) {
                return error.InvalidParameter;
            }
        }
        if (options.forwarded) |forwarded| {
            if (containsLineBreak(forwarded.filename)) {
                return error.InvalidParameter;
            }
        }
        if (options.attachment != null and options.forwarded != null) {
            return error.InvalidParameter;
        }

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        const date = date_time.fromUnixSeconds(
            options.date_unix_seconds,
            0,
        );
        var date_writer = std.Io.Writer.Allocating.init(allocator);
        defer date_writer.deinit();
        date.formatRfc822(&date_writer.writer) catch
            return error.OutOfMemory;
        try out.appendSlice(allocator, "Date: ");
        try out.appendSlice(allocator, date_writer.written());
        try out.appendSlice(allocator, "\r\n");

        const domain = emailDomain(options.from);
        try appendMessageId(allocator, io, &out, domain);
        try out.appendSlice(allocator, "MIME-Version: 1.0\r\n");
        try appendAddressHeader(
            allocator,
            &out,
            "From",
            options.from_name,
            options.from,
        );
        if (options.newsgroups) |newsgroups| {
            try out.appendSlice(allocator, "Newsgroups: ");
            try appendHeaderEncoded(allocator, &out, newsgroups);
            try out.appendSlice(allocator, "\r\n");
        } else {
            try appendAddressHeader(allocator, &out, "To", "", options.to);
        }
        try out.appendSlice(allocator, "Subject: ");
        try appendHeaderEncoded(allocator, &out, options.subject);
        try out.appendSlice(allocator, "\r\n");
        try appendMimeContent(allocator, io, &out, options);
        return out.toOwnedSlice(allocator);
    }
};

fn appendMimeContent(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *std.ArrayList(u8),
    options: MimeOptions,
) !void {
    if (options.body) |body| {
        if (options.attachment) |attachment| {
            return appendMultipartBodyAttachment(
                allocator,
                io,
                out,
                body,
                attachment,
            );
        }
        if (options.forwarded) |forwarded| {
            return appendMultipartBodyForward(
                allocator,
                io,
                out,
                body,
                forwarded,
            );
        }
        try appendTextBodyHeaders(allocator, out);
        try out.appendSlice(allocator, "\r\n");
        try appendBody8Bit(allocator, out, body);
        return;
    }
    if (options.attachment) |attachment| {
        try appendAttachmentHeaders(allocator, out, attachment);
        try out.appendSlice(allocator, "\r\n");
        try appendBase64(allocator, out, attachment.data);
        return;
    }
    if (options.forwarded) |forwarded| {
        try appendForwardHeaders(allocator, out, forwarded, false);
        try out.appendSlice(allocator, "\r\n");
        try appendBody8Bit(allocator, out, forwarded.data);
        return;
    }
    try out.appendSlice(allocator, "\r\n");
}

fn appendMultipartBodyAttachment(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *std.ArrayList(u8),
    body: []const u8,
    attachment: Attachment,
) !void {
    var boundary: [32]u8 = undefined;
    try appendMultipartStart(allocator, io, out, &boundary);
    try appendPartBoundary(allocator, out, &boundary, false);
    try appendTextBodyHeaders(allocator, out);
    try out.appendSlice(allocator, "\r\n");
    try appendBody8Bit(allocator, out, body);
    try appendPartBoundary(allocator, out, &boundary, false);
    try appendAttachmentHeaders(allocator, out, attachment);
    try out.appendSlice(allocator, "\r\n");
    try appendBase64(allocator, out, attachment.data);
    try appendPartBoundary(allocator, out, &boundary, true);
}

fn appendMultipartBodyForward(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *std.ArrayList(u8),
    body: []const u8,
    forwarded: Attachment,
) !void {
    var boundary: [32]u8 = undefined;
    try appendMultipartStart(allocator, io, out, &boundary);
    try appendPartBoundary(allocator, out, &boundary, false);
    try appendTextBodyHeaders(allocator, out);
    try out.appendSlice(allocator, "\r\n");
    try appendBody8Bit(allocator, out, body);
    try appendPartBoundary(allocator, out, &boundary, false);
    try appendForwardHeaders(allocator, out, forwarded, true);
    try out.appendSlice(allocator, "\r\n");
    try appendBody8Bit(allocator, out, forwarded.data);
    try appendPartBoundary(allocator, out, &boundary, true);
}

fn appendMultipartStart(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *std.ArrayList(u8),
    boundary: *[32]u8,
) !void {
    fillRandomLower(io, boundary);
    try out.appendSlice(
        allocator,
        "Content-type: multipart/mixed; boundary=\"",
    );
    try out.appendSlice(allocator, boundary);
    try out.appendSlice(allocator, "\"\r\n\r\n");
}

fn appendPartBoundary(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    boundary: *const [32]u8,
    end: bool,
) !void {
    try out.appendSlice(allocator, "--");
    try out.appendSlice(allocator, boundary);
    try out.appendSlice(allocator, if (end) "--\r\n" else "\r\n");
}

/// 基于任意 TCP 文本通道的 SMTP 客户端。
pub fn Client(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        config: Config,
        line_reader: sock.TcpLineReader(Transport),

        /// 构造会话；不发起网络 I/O。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
            config: Config,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
                .config = config,
                .line_reader = sock.TcpLineReader(Transport).init(
                    allocator,
                    transport,
                ),
            };
        }

        /// 释放行读取缓冲；不关闭底层通道。
        pub fn deinit(self: *@This()) void {
            self.line_reader.deinit();
        }

        /// 读 220 问候后仅发送 QUIT 并等待 221。
        pub fn probe(self: *@This()) Error!void {
            try self.expectReply(220, null);
            try self.writeAll("QUIT\r\n");
            try self.expectReply(221, null);
        }

        /// 按 220→HELO→MAIL→RCPT→DATA→正文→QUIT 顺序投递一封邮件。
        pub fn send(
            self: *@This(),
            mail_from: []const u8,
            rcpt_to: []const u8,
            data: []const u8,
        ) Error!void {
            if (containsLineBreak(mail_from) or
                containsLineBreak(rcpt_to))
            {
                return error.InvalidParameter;
            }

            try self.expectReply(220, null);

            const domain = emailDomain(mail_from);
            var helo: std.ArrayList(u8) = .empty;
            defer helo.deinit(self.allocator);
            try helo.appendSlice(self.allocator, "HELO ");
            try helo.appendSlice(self.allocator, domain);
            try helo.appendSlice(self.allocator, "\r\n");
            try self.writeAll(helo.items);
            try self.expectReply(250, null);

            try self.writeEnvelope("MAIL FROM", mail_from);
            try self.expectReply(250, null);
            try self.writeEnvelope("RCPT TO", rcpt_to);
            try self.expectReply(250, 251);
            try self.writeAll("DATA\r\n");
            try self.expectReply(354, null);
            try self.writeDotStuffed(data);
            try self.writeAll(".\r\n");
            try self.expectReply(250, null);
            try self.writeAll("QUIT\r\n");
            try self.expectReply(221, null);
        }

        fn writeEnvelope(
            self: *@This(),
            command: []const u8,
            address: []const u8,
        ) Error!void {
            var line: std.ArrayList(u8) = .empty;
            defer line.deinit(self.allocator);
            try line.appendSlice(self.allocator, command);
            try line.appendSlice(self.allocator, ":<");
            try line.appendSlice(self.allocator, address);
            try line.appendSlice(self.allocator, ">\r\n");
            try self.writeAll(line.items);
        }

        fn writeDotStuffed(
            self: *@This(),
            data: []const u8,
        ) Error!void {
            var cursor: usize = 0;
            while (std.mem.indexOfPos(u8, data, cursor, "\n.")) |match| {
                const dot = match + 1;
                try self.writeAll(data[cursor .. dot + 1]);
                try self.writeAll(".");
                cursor = dot + 1;
            }
            try self.writeAll(data[cursor..]);
        }

        fn writeAll(self: *@This(), bytes: []const u8) Error!void {
            if (bytes.len == 0) return;
            self.transport.write(bytes) catch |write_error|
                return mapTransportError(write_error);
        }

        fn expectReply(
            self: *@This(),
            expected: u16,
            alternate: ?u16,
        ) Error!void {
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code == expected or
                (alternate != null and reply.code == alternate.?))
            {
                return;
            }
            return error.Protocol;
        }

        fn readReply(self: *@This()) Error!Reply {
            var message: std.ArrayList(u8) = .empty;
            errdefer message.deinit(self.allocator);
            var expected_code: ?u16 = null;
            while (true) {
                const result = self.line_reader.readLine(
                    self.io,
                    self.config.timeout_ms,
                ) catch |read_error| return mapTransportError(read_error);
                const line = switch (result) {
                    .line => |value| value,
                    .ended => return error.Channel,
                    .timeout => return error.Timeout,
                };
                if (expected_code) |code| {
                    if (line.len >= 4 and digitsEqual(line[0..3], code)) {
                        if (line[3] == ' ') {
                            try message.appendSlice(
                                self.allocator,
                                line[4..],
                            );
                            return .{
                                .code = code,
                                .message = try message.toOwnedSlice(
                                    self.allocator,
                                ),
                            };
                        }
                        if (line[3] == '-') {
                            try message.appendSlice(
                                self.allocator,
                                line[4..],
                            );
                            continue;
                        }
                    }
                    var content = line;
                    while (content.len != 0 and content[0] == ' ') {
                        content = content[1..];
                    }
                    try message.append(self.allocator, ' ');
                    try message.appendSlice(self.allocator, content);
                    continue;
                }

                if (line.len < 3 or !allDigits(line[0..3])) {
                    return error.Protocol;
                }
                const code = parseThreeDigits(line[0..3]);
                if (line.len == 3) {
                    return .{
                        .code = code,
                        .message = try message.toOwnedSlice(
                            self.allocator,
                        ),
                    };
                }
                if (line[3] != ' ' and line[3] != '-') {
                    return error.Protocol;
                }
                try message.appendSlice(self.allocator, line[4..]);
                if (line[3] == ' ') {
                    return .{
                        .code = code,
                        .message = try message.toOwnedSlice(
                            self.allocator,
                        ),
                    };
                }
                expected_code = code;
            }
        }
    };
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

fn appendMessageId(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *std.ArrayList(u8),
    domain: []const u8,
) !void {
    var random: [32]u8 = undefined;
    io.random(&random);
    try out.appendSlice(allocator, "Message-ID: <");
    for (random[0..16]) |byte| {
        try out.append(allocator, @as(u8, 'a') + byte % 26);
    }
    try out.append(allocator, '.');
    for (random[16..32]) |byte| {
        try out.append(allocator, @as(u8, 'A') + byte % 26);
    }
    try out.append(allocator, '@');
    try out.appendSlice(allocator, domain);
    try out.appendSlice(allocator, ">\r\n");
}

fn fillRandomLower(io: std.Io, boundary: *[32]u8) void {
    var random: [32]u8 = undefined;
    io.random(&random);
    for (random, 0..) |byte, index| {
        boundary[index] = @as(u8, 'a') + byte % 26;
    }
}

fn appendAddressHeader(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    header: []const u8,
    name: []const u8,
    address: []const u8,
) !void {
    try out.appendSlice(allocator, header);
    try out.appendSlice(allocator, ": ");
    if (name.len != 0) {
        try out.append(allocator, '"');
        try appendHeaderEncoded(allocator, out, name);
        try out.appendSlice(allocator, "\" <");
    } else {
        try out.append(allocator, '<');
    }
    try out.appendSlice(allocator, address);
    try out.appendSlice(allocator, ">\r\n");
}

fn appendHeaderEncoded(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    text: []const u8,
) !void {
    var word_start: usize = 0;
    var needs_encoding = false;
    for (text, 0..) |byte, index| {
        if (byte == ' ') {
            try appendEncodedWord(
                allocator,
                out,
                text[word_start..index],
                needs_encoding,
            );
            try out.append(allocator, ' ');
            word_start = index + 1;
            needs_encoding = false;
        } else if (!isPrintable(byte)) {
            needs_encoding = true;
        }
    }
    try appendEncodedWord(
        allocator,
        out,
        text[word_start..],
        needs_encoding,
    );
}

fn appendEncodedWord(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    word: []const u8,
    encode_word: bool,
) !void {
    if (!encode_word) {
        try out.appendSlice(allocator, word);
        return;
    }
    const hex = "0123456789ABCDEF";
    try out.appendSlice(allocator, "=?ISO-8859-1?Q?");
    for (word) |byte| {
        if (isPrintable(byte) and byte != '=' and byte != '?') {
            try out.append(allocator, byte);
        } else {
            try out.append(allocator, '=');
            try out.append(allocator, hex[byte >> 4]);
            try out.append(allocator, hex[byte & 0x0F]);
        }
    }
    try out.appendSlice(allocator, "?=");
}

fn appendTextBodyHeaders(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
) !void {
    try out.appendSlice(
        allocator,
        "Content-type: text/plain; charset=iso-8859-1\r\n",
    );
    try out.appendSlice(
        allocator,
        "Content-Transfer-Encoding: 8bit\r\n",
    );
}

fn appendAttachmentHeaders(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    attachment: Attachment,
) !void {
    const filename = attachmentName(attachment.filename);
    try out.appendSlice(
        allocator,
        "Content-type: application/octet-stream; name=\"",
    );
    try out.appendSlice(allocator, filename);
    try out.appendSlice(allocator, "\"\r\n");
    try out.appendSlice(allocator, "Content-Transfer-Encoding: base64\r\n");
    try out.appendSlice(allocator, "Content-Disposition: attachment; filename=\"");
    try out.appendSlice(allocator, filename);
    try out.appendSlice(allocator, "\"\r\n");
}

fn appendForwardHeaders(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    forwarded: Attachment,
    inline_disposition: bool,
) !void {
    const filename = attachmentName(forwarded.filename);
    try out.appendSlice(
        allocator,
        "Content-type: message/rfc822; charset=iso-8859-1; name=\"",
    );
    try out.appendSlice(allocator, filename);
    try out.appendSlice(allocator, "\"\r\n");
    if (inline_disposition) {
        try out.appendSlice(allocator, "Content-Disposition: inline\r\n");
    }
    try out.appendSlice(
        allocator,
        "Content-Transfer-Encoding: 8bit\r\n",
    );
}

fn appendBody8Bit(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    body: []const u8,
) !void {
    var cursor: usize = 0;
    while (cursor < body.len) {
        const start = cursor;
        while (cursor < body.len and
            body[cursor] != '\r' and
            body[cursor] != '\n')
        {
            cursor += 1;
        }
        try out.appendSlice(allocator, body[start..cursor]);
        try out.appendSlice(allocator, "\r\n");
        if (cursor == body.len) break;
        if (body[cursor] == '\r') {
            while (cursor < body.len and body[cursor] == '\r') {
                cursor += 1;
            }
            if (cursor < body.len and body[cursor] == '\n') cursor += 1;
        } else {
            cursor += 1;
        }
    }
}

fn appendBase64(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    data: []const u8,
) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        const end = @min(offset + 54, data.len);
        const encoded = try encode.encodeBytes(
            allocator,
            data[offset..end],
            .base64,
        );
        defer allocator.free(encoded);
        try out.appendSlice(allocator, encoded);
        try out.appendSlice(allocator, "\r\n");
        offset = end;
    }
}

fn emailDomain(email: []const u8) []const u8 {
    const at = std.mem.indexOfScalar(u8, email, '@') orelse
        return email;
    return email[at + 1 ..];
}

fn attachmentName(path: []const u8) []const u8 {
    var start: usize = 0;
    for (path, 0..) |byte, index| {
        if (byte == '/' or byte == '\\' or byte == ':') {
            start = index + 1;
        }
    }
    const name = path[start..];
    return if (name.len == 0) "filename" else name;
}

fn containsLineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n") != null;
}

fn isPrintable(byte: u8) bool {
    return byte >= 0x20 and byte <= 0x7E;
}

fn allDigits(text: []const u8) bool {
    for (text) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn parseThreeDigits(text: []const u8) u16 {
    return @as(u16, text[0] - '0') * 100 +
        @as(u16, text[1] - '0') * 10 +
        @as(u16, text[2] - '0');
}

fn digitsEqual(text: []const u8, code: u16) bool {
    if (text.len != 3 or !allDigits(text)) return false;
    return parseThreeDigits(text) == code;
}

const FakeTcpClient = sock.FakeTcpClient;
const FakeTcpEvent = sock.FakeTcpEvent;

test "smtp_send_greeting_mail_rcpt_data_quit" {
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "220-first line\r\n" ++
            "220 service ready\r\n" ++
            "250 hello\r\n" ++
            "250 sender ok\r\n" ++
            "251 recipient forwarded\r\n" ++
            "354 send data\r\n" ++
            "250 queued\r\n" ++
            "221 goodbye\r\n",
    }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{},
    );
    defer client.deinit();

    const mail = "Date: test\r\n\r\nbody\r\n.\r\nlast\r\n";
    try client.send(
        "sender@example.com",
        "recipient@example.org",
        mail,
    );

    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "HELO example.com\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "MAIL FROM:<sender@example.com>\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "RCPT TO:<recipient@example.org>\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings("DATA\r\n", fake.sent.items[3]);
    try std.testing.expectEqualStrings(
        "Date: test\r\n\r\nbody\r\n.",
        fake.sent.items[4],
    );
    try std.testing.expectEqualStrings(".", fake.sent.items[5]);
    try std.testing.expectEqualStrings("\r\nlast\r\n", fake.sent.items[6]);
    try std.testing.expectEqualStrings(".\r\n", fake.sent.items[7]);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[8]);
}

test "smtp_rejects_malformed_reply" {
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = "abc invalid\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{},
    );
    defer client.deinit();
    try std.testing.expectError(
        error.Protocol,
        client.send("a@example.com", "b@example.org", "\r\n"),
    );
}

test "smtp_probe_quit_only_177" {
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = "220 ready\r\n221 bye\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{},
    );
    defer client.deinit();
    try client.probe();
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[0]);
}

test "mailex_newsgroup_header" {
    const allocator = std.testing.allocator;
    const message = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "sender@example.com",
        .to = "",
        .newsgroups = "comp.test",
        .subject = "hello",
        .date_unix_seconds = 0,
    });
    defer allocator.free(message);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "From: <sender@example.com>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Newsgroups: comp.test\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "To:") == null);
}

test "mailex_body_attachment_multipart" {
    const allocator = std.testing.allocator;
    const date: u32 = 0;

    const minimal = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "sender@example.com",
        .to = "recipient@example.org",
        .subject = "hello",
        .date_unix_seconds = date,
    });
    defer allocator.free(minimal);
    try std.testing.expect(std.mem.startsWith(
        u8,
        minimal,
        "Date: Thu,  1 Jan 1970 00:00:00 +0000\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(
        u8,
        minimal,
        "MIME-Version: 1.0\r\nFrom: <sender@example.com>\r\n" ++
            "To: <recipient@example.org>\r\nSubject: hello\r\n\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        minimal,
        "Content-type:",
    ) == null);

    const body = "line1\nline2\r\nline3";
    const multipart = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "sender@example.com",
        .from_name = "Lab User",
        .to = "recipient@example.org",
        .subject = "report",
        .date_unix_seconds = date,
        .body = body,
        .attachment = .{
            .filename = "/tmp/report.bin",
            .data = "ABC",
        },
    });
    defer allocator.free(multipart);
    try std.testing.expect(std.mem.indexOf(
        u8,
        multipart,
        "From: \"Lab User\" <sender@example.com>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        multipart,
        "Content-type: multipart/mixed; boundary=\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        multipart,
        "Content-type: text/plain; charset=iso-8859-1\r\n" ++
            "Content-Transfer-Encoding: 8bit\r\n\r\n" ++
            "line1\r\nline2\r\nline3\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        multipart,
        "Content-type: application/octet-stream; name=\"report.bin\"\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "Content-Disposition: attachment; filename=\"report.bin\"\r\n\r\n" ++
            "QUJD\r\n",
    ) != null);
}

test "mailex_forward_embeds_file_fwd" {
    const allocator = std.testing.allocator;
    const forwarded =
        "From: old@example.com\n" ++
        "Subject: original\n" ++
        "\n" ++
        "forwarded body";
    const message = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "forwarder@example.com",
        .to = "recipient@example.org",
        .subject = "Fwd",
        .date_unix_seconds = 0,
        .forwarded = .{
            .filename = "/tmp/saved.eml",
            .data = forwarded,
        },
    });
    defer allocator.free(message);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-type: message/rfc822; charset=iso-8859-1; name=\"saved.eml\"\r\n" ++
            "Content-Transfer-Encoding: 8bit\r\n\r\n" ++
            "From: old@example.com\r\n" ++
            "Subject: original\r\n" ++
            "\r\n" ++
            "forwarded body\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-Disposition:",
    ) == null);
}

test "mailex_body_and_forward_multipart" {
    const allocator = std.testing.allocator;
    const message = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "forwarder@example.com",
        .to = "recipient@example.org",
        .subject = "Fwd with note",
        .date_unix_seconds = 0,
        .body = "see attached\n",
        .forwarded = .{
            .filename = "original.eml",
            .data = "Subject: old\n\nbody",
        },
    });
    defer allocator.free(message);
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
            "see attached\r\n",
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

test "smtp_envelope_fallback_from_to_headers" {
    const allocator = std.testing.allocator;
    const from = "header-from@example.com";
    const to = "header-to@example.org";
    try std.testing.expectEqualStrings(
        from,
        envelopeAddress(null, from),
    );
    try std.testing.expectEqualStrings(
        to,
        envelopeAddress(null, to),
    );
    try std.testing.expectEqualStrings(
        "envelope-from@example.net",
        envelopeAddress("envelope-from@example.net", from),
    );

    const message = try MimeMessage.build(allocator, std.testing.io, .{
        .from = from,
        .to = to,
        .subject = "fallback",
        .date_unix_seconds = 0,
    });
    defer allocator.free(message);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "From: <header-from@example.com>\r\n" ++
            "To: <header-to@example.org>\r\n" ++
            "Subject: fallback\r\n\r\n",
    ) != null);
}

test "mailex_header_q_encoding_and_base64_wrap" {
    const allocator = std.testing.allocator;
    var attachment: [110]u8 = undefined;
    for (&attachment, 0..) |*byte, index| byte.* = @intCast(index);
    const message = try MimeMessage.build(allocator, std.testing.io, .{
        .from = "sender@example.com",
        .from_name = "A\x80 B",
        .to = "recipient@example.org",
        .subject = "cafe\x82 ok",
        .date_unix_seconds = 0,
        .attachment = .{
            .filename = "data.bin",
            .data = &attachment,
        },
    });
    defer allocator.free(message);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "From: \"=?ISO-8859-1?Q?A=80?= B\" <sender@example.com>\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Subject: =?ISO-8859-1?Q?cafe=82?= ok\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "Content-Transfer-Encoding: base64\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        message,
        "\r\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1\r\n" ++
            "Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWpr\r\n",
    ) != null);
}
