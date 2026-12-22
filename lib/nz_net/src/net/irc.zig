//! IRC 文本协议（RFC 1459 / RFC 2812）。
//!
//! 对照 `modules/irc/irc.c`、`modules/irc/ircses.c`：覆盖工具 152 所需的
//! 行解析、PASS/NICK/USER 注册、PING/PONG、PRIVMSG 与原始命令行发送。

const std = @import("std");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

/// IRC 缺省端口。
pub const default_port: u16 = 6667;

/// IRC 会话失败。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 命令或参数含换行等非法字符。
    InvalidParameter,
    /// IRC 行格式非法。
    Protocol,
    /// 在时限内未读到完整行。
    Timeout,
    /// 底层 TCP 通道失败或提前关闭。
    Channel,
};

/// 已识别的 IRC 命令或三位数字应答码。
pub const Command = union(enum) {
    /// 三位数字应答码。
    numeric: u16,
    /// JOIN。
    join,
    /// KICK。
    kick,
    /// NICK。
    nick,
    /// NOTICE。
    notice,
    /// PART。
    part,
    /// PING。
    ping,
    /// PRIVMSG。
    privmsg,
    /// QUIT。
    quit,
    /// 其他命令；切片借用输入行。
    unknown: []const u8,
};

/// 一条解析后的 IRC 行。
pub const ParsedLine = struct {
    /// 可选 `:` 前缀；无前缀时为空串。
    prefix: []const u8,
    /// 识别出的命令或数字码。
    command: Command,
    /// 命令后的原始参数串（保留冒号与前导文本）。
    parameters: []const u8,
};

/// 读取一行的结果。
pub const LineEvent = union(enum) {
    /// 完整一行；切片借用客户端行缓冲。
    line: []const u8,
    /// 对端关闭。
    ended,
    /// 等待超时。
    timeout,
};

/// 解析 IRC 行，语义对齐 `netwox_irc_decode_line`。
pub fn parseLine(line: []const u8) Error!ParsedLine {
    if (line.len == 0) return error.Protocol;
    var remaining = line;
    var prefix: []const u8 = "";
    if (line[0] == ':') {
        const separator = std.mem.indexOfScalar(u8, line, ' ') orelse
            return error.Protocol;
        prefix = line[1..separator];
        remaining = line[separator + 1 ..];
    }
    const separator = std.mem.indexOfScalar(u8, remaining, ' ');
    const command_text = if (separator) |index|
        remaining[0..index]
    else
        remaining;
    const parameters = if (separator) |index|
        remaining[index + 1 ..]
    else
        "";
    return .{
        .prefix = prefix,
        .command = parseCommand(command_text),
        .parameters = parameters,
    };
}

/// 按 `[":prefix "]command [parameter] [:trailing]\r\n` 构造一行。
pub fn formatCommand(
    allocator: std.mem.Allocator,
    command: []const u8,
    parameter: ?[]const u8,
    trailing: ?[]const u8,
) Error![]u8 {
    if (containsLineBreak(command) or
        (parameter != null and containsLineBreak(parameter.?)) or
        (trailing != null and containsLineBreak(trailing.?)))
    {
        return error.InvalidParameter;
    }
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    output.appendSlice(allocator, command) catch return error.OutOfMemory;
    if (parameter) |value| {
        output.append(allocator, ' ') catch return error.OutOfMemory;
        output.appendSlice(allocator, value) catch return error.OutOfMemory;
    }
    if (trailing) |value| {
        output.appendSlice(allocator, " :") catch return error.OutOfMemory;
        output.appendSlice(allocator, value) catch return error.OutOfMemory;
    }
    output.appendSlice(allocator, "\r\n") catch return error.OutOfMemory;
    return output.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn parseCommand(text: []const u8) Command {
    if (text.len == 3 and
        std.ascii.isDigit(text[0]) and
        std.ascii.isDigit(text[1]) and
        std.ascii.isDigit(text[2]))
    {
        return .{
            .numeric = @as(u16, text[0] - '0') * 100 +
                @as(u16, text[1] - '0') * 10 +
                (text[2] - '0'),
        };
    }
    if (std.ascii.eqlIgnoreCase(text, "JOIN")) return .join;
    if (std.ascii.eqlIgnoreCase(text, "KICK")) return .kick;
    if (std.ascii.eqlIgnoreCase(text, "NICK")) return .nick;
    if (std.ascii.eqlIgnoreCase(text, "NOTICE")) return .notice;
    if (std.ascii.eqlIgnoreCase(text, "PART")) return .part;
    if (std.ascii.eqlIgnoreCase(text, "PING")) return .ping;
    if (std.ascii.eqlIgnoreCase(text, "PRIVMSG")) return .privmsg;
    if (std.ascii.eqlIgnoreCase(text, "QUIT")) return .quit;
    return .{ .unknown = text };
}

/// 基于任意 TCP 文本通道的 IRC 客户端。
pub fn Client(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        line_reader: sock.TcpLineReader(Transport),

        /// 构造 IRC 会话；不发起网络 I/O。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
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

        /// 按原版顺序发送可选 PASS、NICK 与 USER 注册命令。
        pub fn register(
            self: *@This(),
            password: []const u8,
            nickname: []const u8,
            username: []const u8,
            realname: []const u8,
            local_ip: ip.IpAddress,
            remote_ip: ip.IpAddress,
        ) Error!void {
            if (password.len != 0) {
                try self.writeCommand("PASS", password, null);
            }
            try self.writeCommand("NICK", nickname, null);

            const local_text = local_ip.textAlloc(self.allocator) catch
                return error.OutOfMemory;
            defer self.allocator.free(local_text);
            const remote_text = remote_ip.textAlloc(self.allocator) catch
                return error.OutOfMemory;
            defer self.allocator.free(remote_text);
            var parameter: std.ArrayList(u8) = .empty;
            defer parameter.deinit(self.allocator);
            parameter.appendSlice(
                self.allocator,
                username,
            ) catch return error.OutOfMemory;
            parameter.append(self.allocator, ' ') catch
                return error.OutOfMemory;
            parameter.appendSlice(
                self.allocator,
                local_text,
            ) catch return error.OutOfMemory;
            parameter.append(self.allocator, ' ') catch
                return error.OutOfMemory;
            parameter.appendSlice(
                self.allocator,
                remote_text,
            ) catch return error.OutOfMemory;
            const display_name = if (realname.len != 0) realname else username;
            try self.writeCommand("USER", parameter.items, display_name);
        }

        /// 等待注册完成：自动应答 PING，并在 PING 或 376 后返回。
        pub fn waitReady(self: *@This()) Error!void {
            while (true) {
                const event = try self.readLine(null);
                const line = switch (event) {
                    .line => |value| value,
                    .ended, .timeout => return,
                };
                const parsed = try parseLine(line);
                switch (parsed.command) {
                    .ping => {
                        try self.pong(parsed.parameters);
                        return;
                    },
                    .numeric => |code| if (code == 376) return,
                    else => {},
                }
            }
        }

        /// 发送一行原始 IRC 命令；自动追加 CRLF。
        pub fn sendRaw(self: *@This(), line: []const u8) Error!void {
            if (containsLineBreak(line)) return error.InvalidParameter;
            var output: std.ArrayList(u8) = .empty;
            defer output.deinit(self.allocator);
            output.appendSlice(
                self.allocator,
                line,
            ) catch return error.OutOfMemory;
            output.appendSlice(
                self.allocator,
                "\r\n",
            ) catch return error.OutOfMemory;
            try self.writeAll(output.items);
        }

        /// 发送 PONG；参数按原样作为单个 IRC 参数写入。
        pub fn pong(self: *@This(), parameters: []const u8) Error!void {
            try self.writeCommand("PONG", parameters, null);
        }

        /// 向频道发送 PRIVMSG 文本。
        pub fn privmsg(
            self: *@This(),
            channel: []const u8,
            text: []const u8,
        ) Error!void {
            try self.writeCommand("PRIVMSG", channel, text);
        }

        /// 发送 JOIN <channel>。
        pub fn join(self: *@This(), channel: []const u8) Error!void {
            try self.writeCommand("JOIN", channel, null);
        }

        /// 发送 QUIT；消息为空时省略 trailing 参数。
        pub fn quit(self: *@This(), message: ?[]const u8) Error!void {
            try self.writeCommand("QUIT", null, message);
        }

        /// 读取下一行；返回切片在下次读取前有效。
        pub fn readLine(
            self: *@This(),
            timeout_ms: ?u32,
        ) Error!LineEvent {
            const result = self.line_reader.readLine(
                self.io,
                timeout_ms,
            ) catch |read_error| return mapTransportError(read_error);
            return switch (result) {
                .line => |value| .{ .line = value },
                .ended => .ended,
                .timeout => .timeout,
            };
        }

        fn writeCommand(
            self: *@This(),
            command: []const u8,
            parameter: ?[]const u8,
            trailing: ?[]const u8,
        ) Error!void {
            const line = try formatCommand(
                self.allocator,
                command,
                parameter,
                trailing,
            );
            defer self.allocator.free(line);
            try self.writeAll(line);
        }

        fn writeAll(self: *@This(), bytes: []const u8) Error!void {
            if (bytes.len == 0) return;
            self.transport.write(bytes) catch |write_error|
                return mapTransportError(write_error);
        }
    };
}

fn containsLineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n") != null;
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

test "irc_parse_line_prefix_command_parameters" {
    const ping = try parseLine(":nick!user@host PING :server1");
    try std.testing.expectEqualStrings("nick!user@host", ping.prefix);
    try std.testing.expect(ping.command == .ping);
    try std.testing.expectEqualStrings(":server1", ping.parameters);

    const privmsg = try parseLine("pRiVmSg #chan :hello world");
    try std.testing.expect(privmsg.command == .privmsg);
    try std.testing.expectEqualStrings("#chan :hello world", privmsg.parameters);

    const numeric = try parseLine(":server 376 alice :End of MOTD");
    try std.testing.expectEqual(@as(u16, 376), numeric.command.numeric);
    try std.testing.expectEqualStrings("alice :End of MOTD", numeric.parameters);

    const unknown = try parseLine("WHOIS alice");
    try std.testing.expectEqualStrings("WHOIS", unknown.command.unknown);
    try std.testing.expectError(error.Protocol, parseLine(""));
    try std.testing.expectError(error.Protocol, parseLine(":serveronly"));
}

test "irc_format_command_matches_rfc" {
    const allocator = std.testing.allocator;
    const privmsg = try formatCommand(allocator, "PRIVMSG", "#chan", "hello");
    defer allocator.free(privmsg);
    try std.testing.expectEqualStrings("PRIVMSG #chan :hello\r\n", privmsg);

    const quit = try formatCommand(allocator, "QUIT", null, null);
    defer allocator.free(quit);
    try std.testing.expectEqualStrings("QUIT\r\n", quit);

    const pong = try formatCommand(allocator, "PONG", ":server1", null);
    defer allocator.free(pong);
    try std.testing.expectEqualStrings("PONG :server1\r\n", pong);
}

test "irc_register_orders_pass_nick_user" {
    const FakeTcpClient = sock.FakeTcpClient;
    const allocator = std.testing.allocator;
    var fake = FakeTcpClient.init(allocator, &.{});
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    try client.register(
        "secret",
        "alice",
        "user",
        "Alice A",
        try ip.IpAddress.parse("192.0.2.10"),
        try ip.IpAddress.parse("192.0.2.20"),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "PASS secret\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "NICK alice\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "USER user 192.0.2.10 192.0.2.20 :Alice A\r\n",
        fake.sent.items[2],
    );
}

test "irc_register_defaults_realname_to_username" {
    const FakeTcpClient = sock.FakeTcpClient;
    const allocator = std.testing.allocator;
    var fake = FakeTcpClient.init(allocator, &.{});
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    try client.register(
        "",
        "bob",
        "bobuser",
        "",
        try ip.IpAddress.parse("198.51.100.10"),
        try ip.IpAddress.parse("198.51.100.20"),
    );
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqualStrings("NICK bob\r\n", fake.sent.items[0]);
    try std.testing.expectEqualStrings(
        "USER bobuser 198.51.100.10 198.51.100.20 :bobuser\r\n",
        fake.sent.items[1],
    );
}

test "irc_read_line_and_send_pong" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = "PING :server1\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    const event = try client.readLine(null);
    const line = switch (event) {
        .line => |value| value,
        else => return error.TestUnexpectedResult,
    };
    const parsed = try parseLine(line);
    try std.testing.expect(parsed.command == .ping);
    try client.pong(parsed.parameters);
    try std.testing.expectEqualStrings(
        "PONG :server1\r\n",
        fake.sent.items[0],
    );
}

test "irc_join_command" {
    const FakeTcpClient = sock.FakeTcpClient;
    const allocator = std.testing.allocator;
    var fake = FakeTcpClient.init(allocator, &.{});
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    try client.join("#chan");
    try std.testing.expectEqualStrings("JOIN #chan\r\n", fake.sent.items[0]);
}

test "irc_wait_ready_stops_on_motd_end" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = ":server 001 alice :welcome\r\n" ++
        ":server 376 alice :End of MOTD\r\n" ++
        ":server PING :after\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    try client.waitReady();
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

test "irc_wait_ready_answers_ping_and_stops" {
    const FakeTcpClient = sock.FakeTcpClient;
    const FakeTcpEvent = sock.FakeTcpEvent;
    const allocator = std.testing.allocator;
    const events = [_]FakeTcpEvent{.{ .data = ":server 001 alice :welcome\r\n" ++
        ":server PING :token\r\n" ++
        ":server 376 alice :End of MOTD\r\n" }};
    var fake = FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var client = Client(*FakeTcpClient).init(allocator, std.testing.io, &fake);
    defer client.deinit();

    try client.waitReady();
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "PONG :token\r\n",
        fake.sent.items[0],
    );
}
