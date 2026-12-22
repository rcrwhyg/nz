//! 工具 189：SMTP 存储服务端（smtp-server）。
//!
//! 对照 `spec/netwox/smtp/189.md`、`tools/000189.c` 与
//! `modules/smtp/smtpserver.c`：监听 TCP mulser，按会话把命令、DATA
//! 内容及终止点写入 `maildir/msg{N}.txt`，不转发到外部 MTA。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;
const smtp_server = nz_net.net.smtp_server;

const default_port: u16 = smtp_server.default_port;
const default_timeout_ms: u32 = smtp_server.default_timeout_ms;

/// 工具 189 失败。
pub const SmtpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接失败。
    Channel,
    /// 邮件存储文件读写失败。
    FileIo,
    /// 服务端输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    maildir: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 多客户监听。
pub fn runSmtpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var listener = client_socket.openTcpServer(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return error.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP SMTP server");
                    return error.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP SMTP server", null);
                    return error.Channel;
                },
            };
            defer listener.close();
            try serve(ctx, options, &listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 服务端运行（测试/回放）。
pub fn runSmtpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    failure: ?*Fail,
) SmtpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SmtpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_mulser,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    failure: ?*Fail,
) SmtpServerError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    const config = smtp_server.Config{
        .maildir = options.maildir,
        .timeout_ms = options.timeout_ms,
        .allowed_clients = allowed_ptr,
        .trace = ctx.stdout,
    };
    var server = smtp_server.Server.init(ctx.allocator, config);
    server.serve(ctx.io, listener) catch |serve_error| switch (serve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileIo => {
            setOperationFailure(failure, "SMTP server file");
            return error.FileIo;
        },
        error.Channel => {
            setOperationFailure(failure, "SMTP server");
            return error.Channel;
        },
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "SMTP server output");
        return error.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpServerError!ParseOutcome {
    const schema = tool_schemas.tool189Schema();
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
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_port,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype_text, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype_text, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype_text);
                    return error.Parse;
                };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(
                    ctx.allocator,
                    text,
                ) catch |set_error| switch (set_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setInvalid(failure, "allowed-clients", text);
                        return error.Parse;
                    },
                };
                break :blk set;
            } else null;

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .maildir = values.getString('m').?,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(189).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll(
        "\n  -m|--maildir       directory used to store messages (required)",
    );
    try buf.writeAll("\n  -P|--src-port      listening port (advanced, default: 25)");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 180000)");
    try buf.writeAll("\n  -c|--allowed-clients  clients allowed to connect (advanced)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -t|--iptype        IP type when src-ip is unset (advanced, default: ip4)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) SmtpServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmtpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmtpServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

fn joinSent(
    allocator: std.mem.Allocator,
    client: *FakeTcpClient,
) ![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    for (client.sent.items) |part| {
        try output.appendSlice(allocator, part);
    }
    return output.toOwnedSlice(allocator);
}

fn createMaildir(
    ctx: *RunCtx,
    temp: *std.testing.TmpDir,
) ![]u8 {
    const maildir = try std.fs.path.join(
        ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "mail" },
    );
    try std.Io.Dir.cwd().createDir(ctx.io, maildir, .default_dir);
    return maildir;
}

fn expectFileAbsent(ctx: *RunCtx, path: []const u8) !void {
    var exists = true;
    _ = std.Io.Dir.cwd().statFile(ctx.io, path, .{}) catch |stat_error| {
        if (stat_error == error.FileNotFound) exists = false;
    };
    try std.testing.expect(!exists);
}

// spec `t189_help_parses`
test "t189_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    const output = try runSmtpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smtp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--maildir") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "--allowed-clients",
    ) != null);
}

// spec `t189_requires_maildir`
test "t189_requires_maildir" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Parse,
        runSmtpServerWith(&t.ctx, &.{}, &listener, &failure),
    );
    try std.testing.expect(failure != .none);
    try std.testing.expectEqual(@as(usize, 0), listener.index);
}

// spec `t189_writes_msg_txt_per_session`
test "t189_writes_msg_txt_per_session" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const maildir = try createMaildir(&t.ctx, &temp);

    const events1 = [_]FakeTcpEvent{.{
        .data = "EHLO client.test\r\nNOOP\r\nQUIT\r\n",
    }};
    const events2 = [_]FakeTcpEvent{.{
        .data = "HELO second.test\r\nQUIT\r\n",
    }};
    var client1 = FakeTcpClient.init(t.ctx.allocator, &events1);
    defer client1.deinit();
    var client2 = FakeTcpClient.init(t.ctx.allocator, &events2);
    defer client2.deinit();
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runSmtpServerWith(
        &t.ctx,
        &.{ "-m", maildir },
        &listener,
        null,
    );
    const msg1_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ maildir, "msg1.txt" },
    );
    const msg2_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ maildir, "msg2.txt" },
    );
    const msg1 = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        msg1_path,
        t.ctx.allocator,
        .limited(4096),
    );
    const msg2 = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        msg2_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expectEqualStrings(
        "EHLO client.test\r\nNOOP\r\nQUIT\r\n",
        msg1,
    );
    try std.testing.expectEqualStrings(
        "HELO second.test\r\nQUIT\r\n",
        msg2,
    );
    const sent1 = try joinSent(t.ctx.allocator, &client1);
    const sent2 = try joinSent(t.ctx.allocator, &client2);
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n250 server\r\n250 Ok.\r\n221 Bye.\r\n",
        sent1,
    );
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n250 server\r\n221 Bye.\r\n",
        sent2,
    );
}

// spec `t189_allowed_clients_reject`
test "t189_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const maildir = try createMaildir(&t.ctx, &temp);

    const allowed_events = [_]FakeTcpEvent{.{
        .data = "QUIT\r\n",
    }};
    var denied = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer denied.deinit();
    denied.peer_ip = try IpAddress.parse("192.0.2.10");
    var allowed = FakeTcpClient.init(t.ctx.allocator, &allowed_events);
    defer allowed.deinit();
    allowed.peer_ip = try IpAddress.parse("192.0.2.11");
    const connections = [_]*FakeTcpClient{ &denied, &allowed };
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runSmtpServerWith(
        &t.ctx,
        &.{
            "-m", maildir,
            "-c", "192.0.2.11",
        },
        &listener,
        null,
    );
    const denied_sent = try joinSent(t.ctx.allocator, &denied);
    const allowed_sent = try joinSent(t.ctx.allocator, &allowed);
    try std.testing.expectEqualStrings(
        "554 Your IP address is forbidden\r\n",
        denied_sent,
    );
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n221 Bye.\r\n",
        allowed_sent,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        t.stdoutText(),
    );
    const msg1_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ maildir, "msg1.txt" },
    );
    const msg2_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ maildir, "msg2.txt" },
    );
    const msg1 = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        msg1_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expectEqualStrings("QUIT\r\n", msg1);
    try expectFileAbsent(&t.ctx, msg2_path);
}

// spec `t189_data_dot_terminates`
test "t189_data_dot_terminates" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const maildir = try createMaildir(&t.ctx, &temp);

    const events = [_]FakeTcpEvent{.{
        .data = "DATA\r\nhello\r\n.\r\nNOOP\r\nQUIT\r\n",
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runSmtpServerWith(
        &t.ctx,
        &.{ "-m", maildir },
        &listener,
        null,
    );
    const sent = try joinSent(t.ctx.allocator, &client);
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n" ++
            "354 Send data ending with a dot.\r\n" ++
            "250 Ok.\r\n" ++
            "250 Ok.\r\n" ++
            "221 Bye.\r\n",
        sent,
    );
    const msg1_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ maildir, "msg1.txt" },
    );
    const msg1 = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        msg1_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expectEqualStrings(
        "DATA\r\nhello\r\n.\r\nNOOP\r\nQUIT\r\n",
        msg1,
    );
}

test "t189_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-m", "maildir" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 25), options.source_port);
            try std.testing.expectEqual(
                @as(u32, 180_000),
                options.timeout_ms,
            );
            try std.testing.expect(options.allowed_clients == null);
        },
    }
}
