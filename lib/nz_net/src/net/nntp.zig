//! NNTP 客户端文本协议（RFC 977 / RFC 2980）。
//!
//! 覆盖 netwox NNTP 会话所需的应答读取、按需 AUTHINFO、MODE READER、
//! GROUP、POST 点填充与 QUIT。

const std = @import("std");
const sock = @import("sock.zig");

/// NNTP 缺省端口。
pub const default_port: u16 = 119;
/// NNTP 缺省等待时限（毫秒）。
pub const default_timeout_ms: u32 = 60_000;

/// NNTP 会话失败。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 参数含换行等非法字符。
    InvalidParameter,
    /// 应答格式或状态码不符合预期。
    Protocol,
    /// 在时限内未读到完整应答。
    Timeout,
    /// 底层 TCP 通道失败或提前关闭。
    Channel,
    /// 服务端要求认证但未提供用户名。
    AuthRequired,
    /// 服务端报告文章编号或文章不存在（423/430）。
    NotFound,
};

/// NNTP 客户端配置。
pub const Config = struct {
    /// 每轮等待应答的毫秒数。
    timeout_ms: u32 = default_timeout_ms,
};

/// 一条完整 NNTP 应答。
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

/// 一条多行 NNTP 应答正文。
pub const Lines = struct {
    /// 按接收顺序保存的数据行；不含结束点 `"."`，每行已去除行结束符。
    items: [][]u8,

    /// 释放所有正文行及索引数组。
    pub fn deinit(self: *Lines, allocator: std.mem.Allocator) void {
        for (self.items) |line| allocator.free(line);
        allocator.free(self.items);
        self.items = &.{};
    }
};

/// 标准 LIST 应答中的一行。
pub const ListEntry = struct {
    /// 新闻组名。
    name: []const u8,
    /// 该组最后一篇文章编号。
    last_article: u32,
    /// 该组第一篇文章编号。
    first_article: u32,
    /// 原版 `canpost` 字段（通常为 `y`/`m`/`n`）。
    can_post: []const u8,
};

/// 新闻组当前文章编号范围。
pub const ArticleRange = struct {
    /// 第一篇文章编号（GROUP 211 的 low）。
    first_article: u32,
    /// 最后一篇文章编号（GROUP 211 的 high）。
    last_article: u32,
};

/// 基于任意 TCP 文本通道的 NNTP 客户端。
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

        /// 释放行缓冲；不关闭底层通道。
        pub fn deinit(self: *@This()) void {
            self.line_reader.deinit();
        }

        /// 读取并接受 200（可投稿）或 201（只读）服务问候。
        pub fn banner(self: *@This()) Error!void {
            try self.expectReply(200, 201);
        }

        /// 发送 MODE READER；遇到 480 时按需认证并重试。
        pub fn modeReader(
            self: *@This(),
            user: []const u8,
            password: []const u8,
        ) Error!void {
            try self.sendExpectWithAuth(
                "MODE READER\r\n",
                user,
                password,
                200,
                201,
            );
        }

        /// 选择新闻组，期待 211；遇到 480 时按需认证并重试。
        pub fn group(
            self: *@This(),
            newsgroup: []const u8,
            user: []const u8,
            password: []const u8,
        ) Error!void {
            var reply = try self.groupReply(newsgroup, user, password);
            defer reply.deinit(self.allocator);
        }

        /// 发送 GROUP，返回 211 应答以读取文章数量、low、high 与组名。
        pub fn groupReply(
            self: *@This(),
            newsgroup: []const u8,
            user: []const u8,
            password: []const u8,
        ) Error!Reply {
            const command = try self.buildCommand("GROUP ", newsgroup);
            defer self.allocator.free(command);
            var reply = try self.requestWithAuth(command, user, password);
            if (reply.code != 211) {
                reply.deinit(self.allocator);
                return error.Protocol;
            }
            return reply;
        }

        /// 提交完整文章，执行 POST/340、点填充正文、结束点与 240。
        pub fn post(
            self: *@This(),
            message: []const u8,
            user: []const u8,
            password: []const u8,
        ) Error!void {
            try self.sendExpectWithAuth(
                "POST\r\n",
                user,
                password,
                340,
                null,
            );
            try self.writeDotStuffed(message);
            try self.writeAll(".\r\n");
            try self.expectReply(240, null);
        }

        /// 发送 LIST 并读取 215 之后的多行新闻组列表。
        pub fn list(
            self: *@This(),
            user: []const u8,
            password: []const u8,
        ) Error!Lines {
            try self.sendExpectWithAuth(
                "LIST\r\n",
                user,
                password,
                215,
                null,
            );
            return self.readMultiline(.preserve_dots);
        }

        /// 发送 XOVER 范围并读取 224 之后反转义点填充的摘要行。
        pub fn xover(
            self: *@This(),
            first_article: u32,
            last_article: u32,
            user: []const u8,
            password: []const u8,
        ) Error!Lines {
            const command = if (last_article > first_article)
                self.allocator.print(
                    "XOVER {d}-{d}\r\n",
                    .{ first_article, last_article },
                ) catch return error.OutOfMemory
            else
                self.allocator.print(
                    "XOVER {d}\r\n",
                    .{first_article},
                ) catch return error.OutOfMemory;
            defer self.allocator.free(command);
            try self.sendExpectWithAuth(
                command,
                user,
                password,
                224,
                null,
            );
            return self.readMultiline(.unstuff_dots);
        }

        /// 发送 ARTICLE 并按 220 读取文章，423/430 映射为 `NotFound`。
        pub fn article(
            self: *@This(),
            article_number: u32,
            user: []const u8,
            password: []const u8,
        ) Error!Lines {
            const command = self.allocator.print(
                "ARTICLE {d}\r\n",
                .{article_number},
            ) catch return error.OutOfMemory;
            defer self.allocator.free(command);
            var reply = try self.requestWithAuth(command, user, password);
            defer reply.deinit(self.allocator);
            return switch (reply.code) {
                220 => self.readMultiline(.unstuff_dots),
                423, 430 => error.NotFound,
                else => error.Protocol,
            };
        }

        /// 发送 QUIT 并接受 205。
        pub fn quit(self: *@This()) Error!void {
            try self.writeAll("QUIT\r\n");
            try self.expectReply(205, null);
        }

        fn sendExpectWithAuth(
            self: *@This(),
            command: []const u8,
            user: []const u8,
            password: []const u8,
            expected: u16,
            alternate: ?u16,
        ) Error!void {
            var reply = try self.requestWithAuth(command, user, password);
            defer reply.deinit(self.allocator);
            if (reply.code == expected or
                (alternate != null and reply.code == alternate.?))
            {
                return;
            }
            return error.Protocol;
        }

        fn requestWithAuth(
            self: *@This(),
            command: []const u8,
            user: []const u8,
            password: []const u8,
        ) Error!Reply {
            try self.writeAll(command);
            var reply = try self.readReply();
            if (reply.code == 480) {
                reply.deinit(self.allocator);
                try self.auth(user, password);
                try self.writeAll(command);
                reply = try self.readReply();
            }
            return reply;
        }

        fn auth(
            self: *@This(),
            user: []const u8,
            password: []const u8,
        ) Error!void {
            if (user.len == 0) return error.AuthRequired;
            const user_command = try self.buildCommand(
                "AUTHINFO USER ",
                user,
            );
            defer self.allocator.free(user_command);
            try self.writeAll(user_command);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code == 281) return;
            if (reply.code != 381) return error.Protocol;

            const pass_command = try self.buildCommand(
                "AUTHINFO PASS ",
                password,
            );
            defer self.allocator.free(pass_command);
            try self.writeAll(pass_command);
            try self.expectReply(281, null);
        }

        fn buildCommand(
            self: *@This(),
            prefix: []const u8,
            value: []const u8,
        ) Error![]u8 {
            if (containsLineBreak(value)) return error.InvalidParameter;
            var command: std.ArrayList(u8) = .empty;
            errdefer command.deinit(self.allocator);
            command.appendSlice(
                self.allocator,
                prefix,
            ) catch return error.OutOfMemory;
            command.appendSlice(
                self.allocator,
                value,
            ) catch return error.OutOfMemory;
            command.appendSlice(
                self.allocator,
                "\r\n",
            ) catch return error.OutOfMemory;
            return command.toOwnedSlice(
                self.allocator,
            ) catch return error.OutOfMemory;
        }

        fn writeDotStuffed(
            self: *@This(),
            data: []const u8,
        ) Error!void {
            if (data.len != 0 and data[0] == '.') {
                try self.writeAll(".");
            }
            var cursor: usize = 0;
            while (std.mem.indexOfPos(u8, data, cursor, "\n.")) |match| {
                const dot = match + 1;
                try self.writeAll(data[cursor .. dot + 1]);
                try self.writeAll(".");
                cursor = dot + 1;
            }
            try self.writeAll(data[cursor..]);
        }

        fn writeAll(
            self: *@This(),
            bytes: []const u8,
        ) Error!void {
            if (bytes.len == 0) return;
            self.transport.write(bytes) catch |write_error|
                return mapTransportError(write_error);
        }

        fn readMultiline(
            self: *@This(),
            dot_handling: DotHandling,
        ) Error!Lines {
            var lines: std.ArrayList([]u8) = .empty;
            errdefer {
                for (lines.items) |line| self.allocator.free(line);
                lines.deinit(self.allocator);
            }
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
                if (std.mem.eql(u8, line, ".")) {
                    return .{
                        .items = lines.toOwnedSlice(
                            self.allocator,
                        ) catch return error.OutOfMemory,
                    };
                }
                const content = switch (dot_handling) {
                    .preserve_dots => line,
                    .unstuff_dots => if (line.len != 0 and line[0] == '.')
                        line[1..]
                    else
                        line,
                };
                const owned = self.allocator.dupe(
                    u8,
                    content,
                ) catch return error.OutOfMemory;
                lines.append(self.allocator, owned) catch {
                    self.allocator.free(owned);
                    return error.OutOfMemory;
                };
            }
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
                        .message = try message.toOwnedSlice(self.allocator),
                    };
                }
                if (line[3] != ' ' and line[3] != '-') {
                    return error.Protocol;
                }
                try message.appendSlice(self.allocator, line[4..]);
                if (line[3] == ' ') {
                    return .{
                        .code = code,
                        .message = try message.toOwnedSlice(self.allocator),
                    };
                }
                expected_code = code;
            }
        }
    };
}

const DotHandling = enum {
    preserve_dots,
    unstuff_dots,
};

/// 按工具 108 的 `%{buf} %{uint32:08} %{uint32:08} %{buf}` 口径解析 LIST 行。
///
/// 返回切片借用 `line`；格式不匹配时返回 `null`，由调用方回退为原样输出。
pub fn parseListEntry(line: []const u8) ?ListEntry {
    var tokens = std.mem.tokenizeAny(u8, line, " \t");
    const name = tokens.next() orelse return null;
    const last_text = tokens.next() orelse return null;
    const first_text = tokens.next() orelse return null;
    const can_post = tokens.next() orelse return null;
    const last_article = parseDecimalU32(last_text) orelse return null;
    const first_article = parseDecimalU32(first_text) orelse return null;
    return .{
        .name = name,
        .last_article = last_article,
        .first_article = first_article,
        .can_post = can_post,
    };
}

/// 按工具 172 的 `%{*;uint32:08} %{uint32:08} %{uint32:08} ` 口径解析 GROUP。
///
/// GROUP 211 文本格式为 `<count> <low> <high> <group>`；返回 low/high。
pub fn parseGroupRange(message: []const u8) ?ArticleRange {
    var cursor: usize = 0;
    _ = parseDecimalToken(message, &cursor) orelse return null;
    if (!consumeWhitespace(message, &cursor)) return null;
    const first_article = parseDecimalToken(message, &cursor) orelse return null;
    if (!consumeWhitespace(message, &cursor)) return null;
    const last_article = parseDecimalToken(message, &cursor) orelse return null;
    if (!consumeWhitespace(message, &cursor)) return null;
    return .{
        .first_article = first_article,
        .last_article = last_article,
    };
}

fn containsLineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n") != null;
}

fn parseDecimalToken(text: []const u8, cursor: *usize) ?u32 {
    const start = cursor.*;
    while (cursor.* < text.len) {
        const byte = text[cursor.*];
        if (byte != '+' and !std.ascii.isDigit(byte)) break;
        cursor.* += 1;
    }
    if (cursor.* == start) return null;
    return parseDecimalU32(text[start..cursor.*]);
}

fn consumeWhitespace(text: []const u8, cursor: *usize) bool {
    const start = cursor.*;
    while (cursor.* < text.len) {
        const byte = text[cursor.*];
        if (byte != ' ' and byte != '\t') break;
        cursor.* += 1;
    }
    return cursor.* != start;
}

fn parseDecimalU32(text: []const u8) ?u32 {
    const digits = if (text.len != 0 and text[0] == '+') text[1..] else text;
    if (digits.len == 0) return null;
    for (digits) |byte| {
        if (!std.ascii.isDigit(byte)) return null;
    }
    return std.fmt.parseInt(u32, digits, 10) catch null;
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

fn allDigits(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (!std.ascii.isDigit(byte)) return false;
    }
    return true;
}

fn digitsEqual(bytes: []const u8, value: u16) bool {
    return bytes.len == 3 and
        bytes[0] == @as(u8, @intCast(value / 100)) + '0' and
        bytes[1] == @as(u8, @intCast((value / 10) % 10)) + '0' and
        bytes[2] == @as(u8, @intCast(value % 10)) + '0';
}

fn parseThreeDigits(bytes: []const u8) u16 {
    return @as(u16, bytes[0] - '0') * 100 +
        @as(u16, bytes[1] - '0') * 10 +
        @as(u16, bytes[2] - '0');
}

test "nntp_post_dot_stuffs_and_auths" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "480 auth required\r\n" ++
            "381 password\r\n" ++
            "281 ok\r\n" ++
            "200 reader\r\n" ++
            "211 0 1 1 comp.test\r\n" ++
            "340 send\r\n" ++
            "240 posted\r\n" ++
            "205 bye\r\n",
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
    try client.banner();
    try client.modeReader("alice", "secret");
    try client.group("comp.test", "alice", "secret");
    try client.post(".first\r\nbody\r\n.dot\r\n", "alice", "secret");
    try client.quit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    for (fake.sent.items) |part| try wire.appendSlice(allocator, part);
    try std.testing.expect(std.mem.indexOf(
        u8,
        wire.items,
        "POST\r\n..first\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        wire.items,
        "body\r\n..dot\r\n",
    ) != null);
}

test "nntp_list_reads_multiline_and_auths" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "200 reader\r\n" ++
            "480 auth required\r\n" ++
            "381 password\r\n" ++
            "281 ok\r\n" ++
            "215 list follows\r\n" ++
            "comp.test 10 1 y\r\n" ++
            "\r\n" ++
            "alt.test 3 2 n\r\n" ++
            ".\r\n" ++
            "205 bye\r\n",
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

    try client.banner();
    try client.modeReader("alice", "secret");
    var lines = try client.list("alice", "secret");
    defer lines.deinit(allocator);
    try client.quit();

    try std.testing.expectEqual(@as(usize, 3), lines.items.len);
    try std.testing.expectEqualStrings("comp.test 10 1 y", lines.items[0]);
    try std.testing.expectEqualStrings("", lines.items[1]);
    try std.testing.expectEqualStrings("alt.test 3 2 n", lines.items[2]);
    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "AUTHINFO USER alice\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "LIST\r\n",
        fake.sent.items[4],
    );
}

test "nntp_parse_list_entry_matches_netwox_format" {
    const entry = parseListEntry("  comp.test\t10 1 y ignored").?;
    try std.testing.expectEqualStrings("comp.test", entry.name);
    try std.testing.expectEqual(@as(u32, 10), entry.last_article);
    try std.testing.expectEqual(@as(u32, 1), entry.first_article);
    try std.testing.expectEqualStrings("y", entry.can_post);
    try std.testing.expect(parseListEntry("comp.test 10 1") == null);
    try std.testing.expect(parseListEntry("comp.test x 1 y") == null);
}

test "nntp_list_empty_response" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "200 reader\r\n" ++
            "215 list follows\r\n" ++
            ".\r\n" ++
            "205 bye\r\n",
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

    try client.banner();
    try client.modeReader("", "");
    var lines = try client.list("", "");
    defer lines.deinit(allocator);
    try client.quit();
    try std.testing.expectEqual(@as(usize, 0), lines.items.len);
}

test "nntp_article_unstuffs_and_maps_not_found" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "200 reader\r\n" ++
            "211 0 1 1 comp.test\r\n" ++
            "480 auth required\r\n" ++
            "381 password\r\n" ++
            "281 ok\r\n" ++
            "220 article follows\r\n" ++
            "From: sender\r\n" ++
            "..leading dot\r\n" ++
            ".\r\n" ++
            "423 no article\r\n" ++
            "430 no article found\r\n" ++
            "205 bye\r\n",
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

    try client.banner();
    try client.modeReader("", "");
    try client.group("comp.test", "alice", "secret");
    var lines = try client.article(1, "alice", "secret");
    defer lines.deinit(allocator);
    try std.testing.expectError(
        error.NotFound,
        client.article(2, "alice", "secret"),
    );
    try std.testing.expectError(
        error.NotFound,
        client.article(3, "alice", "secret"),
    );
    try client.quit();

    try std.testing.expectEqual(@as(usize, 2), lines.items.len);
    try std.testing.expectEqualStrings("From: sender", lines.items[0]);
    try std.testing.expectEqualStrings(".leading dot", lines.items[1]);
    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);
    try std.testing.expectEqualStrings("ARTICLE 1\r\n", fake.sent.items[2]);
    try std.testing.expectEqualStrings(
        "AUTHINFO USER alice\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings("ARTICLE 1\r\n", fake.sent.items[5]);
    try std.testing.expectEqualStrings("ARTICLE 2\r\n", fake.sent.items[6]);
    try std.testing.expectEqualStrings("ARTICLE 3\r\n", fake.sent.items[7]);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[8]);
}

test "nntp_group_reply_returns_211_message" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "200 reader\r\n" ++
            "211 0 5 42 comp.test\r\n" ++
            "205 bye\r\n",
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

    try client.banner();
    try client.modeReader("", "");
    var reply = try client.groupReply("comp.test", "", "");
    defer reply.deinit(allocator);
    try client.quit();

    try std.testing.expectEqual(@as(u16, 211), reply.code);
    try std.testing.expectEqualStrings("0 5 42 comp.test", reply.message);
}

test "nntp_parse_group_range_matches_netwox_format" {
    const range = parseGroupRange("0 5 42 comp.test").?;
    try std.testing.expectEqual(@as(u32, 5), range.first_article);
    try std.testing.expectEqual(@as(u32, 42), range.last_article);
    try std.testing.expect(parseGroupRange("0 5 42") == null);
    try std.testing.expect(parseGroupRange(" 0 5 42 comp.test") == null);
    try std.testing.expect(parseGroupRange("0 x 42 comp.test") == null);
    const trailing_whitespace = parseGroupRange("0 5 42 ").?;
    try std.testing.expectEqual(@as(u32, 5), trailing_whitespace.first_article);
    try std.testing.expectEqual(@as(u32, 42), trailing_whitespace.last_article);
}

test "nntp_xover_sends_range_and_unstuffs" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{
        .data = "200 ready\r\n" ++
            "200 reader\r\n" ++
            "211 0 1 20 comp.test\r\n" ++
            "480 auth required\r\n" ++
            "381 password\r\n" ++
            "281 ok\r\n" ++
            "224 overview follows\r\n" ++
            "10\tSubject\tAuthor\tdate\t<id>\trefs\t20\t2\r\n" ++
            "..dot line\r\n" ++
            ".\r\n" ++
            "205 bye\r\n",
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

    try client.banner();
    try client.modeReader("", "");
    try client.group("comp.test", "", "");
    var lines = try client.xover(10, 20, "alice", "secret");
    defer lines.deinit(allocator);
    try client.quit();

    try std.testing.expectEqual(@as(usize, 2), lines.items.len);
    try std.testing.expectEqualStrings(
        "10\tSubject\tAuthor\tdate\t<id>\trefs\t20\t2",
        lines.items[0],
    );
    try std.testing.expectEqualStrings(".dot line", lines.items[1]);
    try std.testing.expectEqual(@as(usize, 7), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "XOVER 10-20\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "AUTHINFO USER alice\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "AUTHINFO PASS secret\r\n",
        fake.sent.items[4],
    );
    try std.testing.expectEqualStrings(
        "XOVER 10-20\r\n",
        fake.sent.items[5],
    );
}

test "nntp_xover_uses_single_number_when_last_not_greater" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = "224 overview follows\r\n.\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{},
    );
    defer client.deinit();

    var lines = try client.xover(10, 10, "", "");
    defer lines.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), lines.items.len);
    try std.testing.expectEqualStrings("XOVER 10\r\n", fake.sent.items[0]);
}
