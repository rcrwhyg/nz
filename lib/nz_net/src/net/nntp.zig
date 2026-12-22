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
            const command = try self.buildCommand("GROUP ", newsgroup);
            defer self.allocator.free(command);
            try self.sendExpectWithAuth(
                command,
                user,
                password,
                211,
                null,
            );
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
            try self.writeAll(command);
            var reply = try self.readReply();
            if (reply.code == 480) {
                reply.deinit(self.allocator);
                try self.auth(user, password);
                try self.writeAll(command);
                reply = try self.readReply();
            }
            defer reply.deinit(self.allocator);
            if (reply.code == expected or
                (alternate != null and reply.code == alternate.?))
            {
                return;
            }
            return error.Protocol;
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

fn containsLineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n") != null;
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
