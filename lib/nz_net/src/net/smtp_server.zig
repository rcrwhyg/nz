//! 明文 SMTP 存储服务端。
//!
//! 对照 `spec/netwib/proto-smtp.md`、`modules/smtp/smtpserver.c` 与
//! `tools/000189.c`：按客户端连接创建 `maildir/msgN.txt`，记录命令、
//! DATA 内容与终止点；不向外部 MTA 转发。

const std = @import("std");
const ip = @import("ip.zig");
const ip_set = @import("ip_set.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;
const IpAddressSet = ip_set.IpAddressSet;

/// SMTP 服务端缺省端口。
pub const default_port: u16 = 25;
/// SMTP 服务端缺省会话超时（毫秒）。
pub const default_timeout_ms: u32 = 180_000;

/// SMTP 服务端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 监听、接受或连接通道失败。
    Channel,
    /// 邮件存储文件创建或写入失败。
    FileIo,
};

/// SMTP 服务端配置。
pub const Config = struct {
    /// 邮件落盘目录，必须已存在。
    maildir: []const u8,
    /// 每轮等待一行的毫秒数。
    timeout_ms: u32 = default_timeout_ms,
    /// 可选允许客户端集合；null 表示全部允许。
    allowed_clients: ?*const IpAddressSet = null,
    /// 拒绝客户端时的跟踪 writer。
    trace: ?*std.Io.Writer = null,
};

/// SMTP 服务端实例。
pub const Server = struct {
    allocator: std.mem.Allocator,
    config: Config,
    next_mail_number: u32 = 1,

    /// 构造服务端。
    pub fn init(allocator: std.mem.Allocator, config: Config) Server {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    /// 在真实或假 TCP 多客户监听通道上顺序处理连接。
    pub fn serve(
        self: *Server,
        io: std.Io,
        listener: anytype,
    ) Error!void {
        while (true) {
            var control = listener.accept() catch |accept_error| switch (accept_error) {
                error.DataEnded => break,
                error.NotAvailable => continue,
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
            self.serveConnection(io, &control) catch |session_error|
                switch (session_error) {
                    error.OutOfMemory => {
                        control.close();
                        return error.OutOfMemory;
                    },
                    error.Channel, error.FileIo => {},
                };
            control.close();
        }
    }

    /// 在一条已接受的连接上提供一次 SMTP 会话。
    pub fn serveConnection(
        self: *Server,
        io: std.Io,
        control: anytype,
    ) Error!void {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        if (!self.clientAllowed(control)) {
            self.traceDeniedClient(arena, control);
            try writeReply(
                control,
                "554 Your IP address is forbidden\r\n",
            );
            return;
        }

        try writeReply(control, "220 Welcome\r\n");

        const mail_number = self.next_mail_number;
        self.next_mail_number +%= 1;
        const filename = arena.print("msg{d}.txt", .{mail_number}) catch
            return error.OutOfMemory;
        const path = std.fs.path.join(
            arena,
            &.{ self.config.maildir, filename },
        ) catch return error.OutOfMemory;
        var file = std.Io.Dir.cwd().createFile(
            io,
            path,
            .{ .truncate = true },
        ) catch return error.FileIo;
        defer file.close(io);

        var line_reader = sock.TcpLineReader(@TypeOf(control)).init(
            arena,
            control,
        );
        defer line_reader.deinit();

        var in_data = false;
        session: while (true) {
            const result = line_reader.readLine(
                io,
                self.config.timeout_ms,
            ) catch |read_error| return mapSocketError(read_error);
            const line = switch (result) {
                .line => |value| value,
                .ended, .timeout => break,
            };

            file.writeStreamingAll(io, line) catch return error.FileIo;
            file.writeStreamingAll(io, "\r\n") catch return error.FileIo;

            if (in_data) {
                if (std.mem.eql(u8, line, ".")) {
                    try writeReply(control, "250 Ok.\r\n");
                    in_data = false;
                }
                continue;
            }

            if (line.len == 0) {
                try writeReply(control, "500 Syntax error.\r\n");
                continue;
            }
            switch (parseCommand(line)) {
                .ehlo, .helo => try writeReply(control, "250 server\r\n"),
                .mail, .rcpt, .rset, .noop => try writeReply(
                    control,
                    "250 Ok.\r\n",
                ),
                .data => {
                    try writeReply(
                        control,
                        "354 Send data ending with a dot.\r\n",
                    );
                    in_data = true;
                },
                .vrfy, .expn => try writeReply(
                    control,
                    "252 Cannot verify.\r\n",
                ),
                .help => try writeReply(
                    control,
                    "214 No help available.\r\n",
                ),
                .quit => {
                    try writeReply(control, "221 Bye.\r\n");
                    break :session;
                },
                .unknown => try writeReply(
                    control,
                    "502 Command not implemented.\r\n",
                ),
            }
        }
    }

    fn clientAllowed(self: *const Server, control: anytype) bool {
        const allowed = self.config.allowed_clients orelse return true;
        const remote_ip = control.remoteIp() orelse return false;
        return allowed.contains(remote_ip);
    }

    fn traceDeniedClient(
        self: *const Server,
        allocator: std.mem.Allocator,
        control: anytype,
    ) void {
        const writer = self.config.trace orelse return;
        const remote_ip = control.remoteIp() orelse return;
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(allocator);
        remote_ip.writeText(allocator, &text) catch return;
        writer.print(
            "IP address {s} is not allowed\n",
            .{text.items},
        ) catch {};
        writer.flush() catch {};
    }
};

const Command = enum {
    ehlo,
    helo,
    mail,
    rcpt,
    data,
    rset,
    vrfy,
    expn,
    help,
    noop,
    quit,
    unknown,
};

fn parseCommand(line: []const u8) Command {
    const end = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
    const command = line[0..end];
    if (std.ascii.eqlIgnoreCase(command, "EHLO")) return .ehlo;
    if (std.ascii.eqlIgnoreCase(command, "HELO")) return .helo;
    if (std.ascii.eqlIgnoreCase(command, "MAIL")) return .mail;
    if (std.ascii.eqlIgnoreCase(command, "RCPT")) return .rcpt;
    if (std.ascii.eqlIgnoreCase(command, "DATA")) return .data;
    if (std.ascii.eqlIgnoreCase(command, "RSET")) return .rset;
    if (std.ascii.eqlIgnoreCase(command, "VRFY")) return .vrfy;
    if (std.ascii.eqlIgnoreCase(command, "EXPN")) return .expn;
    if (std.ascii.eqlIgnoreCase(command, "HELP")) return .help;
    if (std.ascii.eqlIgnoreCase(command, "NOOP")) return .noop;
    if (std.ascii.eqlIgnoreCase(command, "QUIT")) return .quit;
    return .unknown;
}

fn writeReply(control: anytype, bytes: []const u8) Error!void {
    control.write(bytes) catch |write_error|
        return mapSocketError(write_error);
}

fn mapSocketError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

const FakeTcpClient = sock.FakeTcpClient;
const FakeTcpEvent = sock.FakeTcpEvent;
const FakeTcpServer = sock.FakeTcpServer;

test "smtp_server_writes_msg_txt_in_maildir" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const maildir = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(maildir);

    const events = [_]FakeTcpEvent{.{
        .data = "EHLO client.test\r\nDATA\r\nhello\r\n.\r\nQUIT\r\n",
    }};
    var client = FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{ .maildir = maildir });
    try server.serve(std.testing.io, &listener);

    const message_path = try std.fs.path.join(
        allocator,
        &.{ maildir, "msg1.txt" },
    );
    defer allocator.free(message_path);
    const contents = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        message_path,
        allocator,
        .limited(4096),
    );
    defer allocator.free(contents);
    try std.testing.expectEqualStrings(
        "EHLO client.test\r\n" ++
            "DATA\r\n" ++
            "hello\r\n" ++
            ".\r\n" ++
            "QUIT\r\n",
        contents,
    );
    try std.testing.expectEqual(@as(usize, 5), client.sent.items.len);
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n",
        client.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "250 server\r\n",
        client.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "354 Send data ending with a dot.\r\n",
        client.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "250 Ok.\r\n",
        client.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "221 Bye.\r\n",
        client.sent.items[4],
    );
}

test "smtp_server_allowed_clients_reject" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const maildir = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(maildir);

    var allowed = try IpAddressSet.parse(allocator, "192.0.2.11");
    defer allowed.deinit(allocator);
    var client = FakeTcpClient.init(allocator, &.{});
    defer client.deinit();
    client.peer_ip = try IpAddress.parse("192.0.2.10");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{
        .maildir = maildir,
        .allowed_clients = &allowed,
    });
    try server.serve(std.testing.io, &listener);

    try std.testing.expectEqual(@as(usize, 1), client.sent.items.len);
    try std.testing.expectEqualStrings(
        "554 Your IP address is forbidden\r\n",
        client.sent.items[0],
    );
    const message_path = try std.fs.path.join(
        allocator,
        &.{ maildir, "msg1.txt" },
    );
    defer allocator.free(message_path);
    var exists = true;
    _ = std.Io.Dir.cwd().statFile(
        std.testing.io,
        message_path,
        .{},
    ) catch |stat_error| {
        if (stat_error == error.FileNotFound) exists = false;
    };
    try std.testing.expect(!exists);
}
