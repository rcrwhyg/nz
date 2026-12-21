//! 工具 111：列出 FTP 远端目录（ftp-ls）。
//!
//! 对照 `spec/netwox/ftp/111.md`、`tools/000111.c` 与
//! `modules/ftp/ftpclient.c`：登录后按 `--passive` 选择 PASV/EPSV 或
//! PORT/EPRT 数据通道，发送 `LIST --dir`，解析 Unix 风格目录行并输出
//! `file of size`、`dir`、`link to`。测试注入假控制/数据 TCP 通道。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const ftp = nz_net.net.ftp;

/// 工具 111 失败。
pub const FtpLsError = ftp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 终端输出失败。
    Output,
};

const Options = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    user: []const u8,
    password: []const u8,
    passive: bool,
    dirname: []const u8,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpLs(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpLsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var control = client_socket.openTcpClient(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return FtpLsError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP client");
                    return FtpLsError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP FTP control socket", null);
                    return FtpLsError.Channel;
                },
            };
            defer control.close();
            var data_backend = RealDataBackend{ .io = ctx.io };
            try execute(
                ctx,
                options,
                &control,
                &data_backend,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入控制通道与数据通道后端运行（测试/回放）。
pub fn runFtpLsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try execute(ctx, options, control, data_backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError!void {
    const config = ftp.Config{
        .destination_ip = options.destination_ip,
        .destination_port = options.destination_port,
        .user = options.user,
        .password = options.password,
        .passive = options.passive,
        .timeout_ms = options.timeout_ms,
    };
    var session = ftp.Session(@TypeOf(control)).init(
        ctx.allocator,
        ctx.io,
        control,
        config,
    );
    defer session.deinit();
    session.begin() catch |session_error| {
        return failFtp(session_error, failure, "FTP greeting");
    };
    session.login() catch |session_error| {
        return failFtp(session_error, failure, "FTP login");
    };
    defer session.quit();

    const entries = if (options.passive)
        try listPassive(ctx, options, &session, data_backend, failure)
    else blk: {
        const local_ip = control.localIp() orelse {
            setOperationFailure(failure, "FTP local address");
            return FtpLsError.Channel;
        };
        break :blk try listActive(
            ctx,
            options,
            &session,
            local_ip,
            data_backend,
            failure,
        );
    };
    defer ftp.freeDirectoryEntries(ctx.allocator, entries);

    try renderEntries(ctx, entries, failure);
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "FTP output");
        return FtpLsError.Output;
    };
}

fn listPassive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]ftp.DirectoryEntry {
    const endpoint = session.enterPassive() catch |session_error| {
        return failFtp(session_error, failure, "FTP passive mode");
    };
    const data = data_backend.connectPassive(endpoint) catch |data_error| {
        return failFtp(data_error, failure, "FTP data connection");
    };
    defer data.close();
    session.startList(options.dirname) catch |session_error| {
        return failFtp(session_error, failure, "FTP LIST");
    };
    const entries = ftp.readDirectoryEntries(
        ctx.allocator,
        ctx.io,
        data,
        options.timeout_ms,
    ) catch |read_error| {
        return failFtp(read_error, failure, "FTP directory data");
    };
    errdefer ftp.freeDirectoryEntries(ctx.allocator, entries);
    session.finishData() catch |session_error| {
        return failFtp(session_error, failure, "FTP transfer end");
    };
    return entries;
}

fn listActive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    local_ip: IpAddress,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]ftp.DirectoryEntry {
    var listener = data_backend.openActive(local_ip) catch |listen_error| {
        return failFtp(listen_error, failure, "FTP active listener");
    };
    defer listener.close();
    session.enterActive(
        local_ip,
        listener.localPort(),
    ) catch |session_error| {
        return failFtp(session_error, failure, "FTP active mode");
    };
    session.startList(options.dirname) catch |session_error| {
        return failFtp(session_error, failure, "FTP LIST");
    };
    const data = listener.accept() catch |accept_error| {
        return failFtp(accept_error, failure, "FTP active accept");
    };
    defer data.close();
    const entries = ftp.readDirectoryEntries(
        ctx.allocator,
        ctx.io,
        data,
        options.timeout_ms,
    ) catch |read_error| {
        return failFtp(read_error, failure, "FTP directory data");
    };
    errdefer ftp.freeDirectoryEntries(ctx.allocator, entries);
    session.finishData() catch |session_error| {
        return failFtp(session_error, failure, "FTP transfer end");
    };
    return entries;
}

fn renderEntries(
    ctx: *RunCtx,
    entries: []const ftp.DirectoryEntry,
    failure: ?*Fail,
) FtpLsError!void {
    for (entries) |entry| {
        switch (entry.kind) {
            .file => ctx.stdout.print(
                "{s} (file of size {d})\n",
                .{ entry.name, entry.file_size },
            ) catch {
                setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            .directory => ctx.stdout.print(
                "{s} (dir)\n",
                .{entry.name},
            ) catch {
                setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            .link => ctx.stdout.print(
                "{s} (link to {s})\n",
                .{ entry.name, entry.link_target orelse "" },
            ) catch {
                setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            else => ctx.stdout.print(
                "{s}\n",
                .{entry.name},
            ) catch {
                setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
        }
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpLsError!ParseOutcome {
    const schema = tool_schemas.tool111Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpLsError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return FtpLsError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                ftp.default_port,
                failure,
            );
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                0,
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
            const destination_ethernet = try parseOptionalEthernet(
                values,
                'e',
                "dst-eth",
                failure,
            );

            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = destination_port,
                .source_ip = source_ip,
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .user = values.getString('u') orelse ftp.default_user,
                .password = values.getString('a') orelse
                    ftp.default_password,
                .passive = values.getBool('V') orelse false,
                .dirname = values.getString('D').?,
                .timeout_ms = values.getU32('T') orelse
                    ftp.default_timeout_ms,
            } };
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) FtpLsError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return FtpLsError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return FtpLsError.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return FtpLsError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_client,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .address_family = addressFamily(options.destination_ip),
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn addressFamily(address: IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}

fn failFtp(
    value: ftp.Error,
    failure: ?*Fail,
    operation: []const u8,
) FtpLsError {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, operation);
            return FtpLsError.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, operation);
            return FtpLsError.Protocol;
        },
        error.Authentication => {
            setOperationFailure(failure, "FTP authentication");
            return FtpLsError.Authentication;
        },
        error.CommandFailed => {
            setOperationFailure(failure, operation);
            return FtpLsError.CommandFailed;
        },
        error.Timeout => {
            setOperationFailure(failure, "FTP timeout");
            return FtpLsError.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "FTP channel");
            return FtpLsError.Channel;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "FTP client");
            return FtpLsError.NotImplemented;
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) FtpLsError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return FtpLsError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) FtpLsError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return FtpLsError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) FtpLsError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return FtpLsError.Parse;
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

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(111).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -D|--dir           remote directory to list (required)");
    try buf.writeAll("\n  -p|--dst-port      control port (advanced, default: 21)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll("\n  -I|--src-ip        local IP address (advanced)");
    try buf.writeAll("\n  -P|--src-port      local port (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const RealDataBackend = struct {
    io: std.Io,
    passive_client: client_socket.TcpClient = undefined,

    fn connectPassive(
        self: *RealDataBackend,
        endpoint: ftp.DataEndpoint,
    ) ftp.Error!*client_socket.TcpClient {
        self.passive_client = client_socket.openTcpClient(
            self.io,
            .{
                .socket_type = .tcp_client,
                .init_mode = .real_easy,
                .remote_ip = endpoint.ip,
                .remote_port = endpoint.port,
                .address_family = addressFamily(endpoint.ip),
            },
        ) catch |open_error| return mapSocketError(open_error);
        return &self.passive_client;
    }

    fn openActive(
        self: *RealDataBackend,
        local_ip: IpAddress,
    ) ftp.Error!RealActiveListener {
        const server = client_socket.openTcpServer(
            self.io,
            .{
                .socket_type = .tcp_server,
                .init_mode = .real_easy,
                .local_ip = local_ip,
                .local_port = 0,
                .address_family = addressFamily(local_ip),
            },
        ) catch |open_error| return mapSocketError(open_error);
        return .{ .server = server };
    }
};

const RealActiveListener = struct {
    server: client_socket.TcpServer,
    accepted: client_socket.TcpClient = undefined,
    has_accepted: bool = false,

    fn localPort(self: *const RealActiveListener) u16 {
        return self.server.localPort();
    }

    fn accept(
        self: *RealActiveListener,
    ) ftp.Error!*client_socket.TcpClient {
        self.accepted = self.server.accept() catch |accept_error|
            return mapSocketError(accept_error);
        self.has_accepted = true;
        return &self.accepted;
    }

    fn close(self: *RealActiveListener) void {
        if (self.has_accepted) self.accepted.close();
        self.server.close();
    }
};

fn mapSocketError(value: anyerror) ftp.Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.InvalidParameter) return error.InvalidParameter;
    if (value == error.NotImplemented) return error.NotImplemented;
    return error.Channel;
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

const FakeActiveListener = struct {
    client: *FakeTcpClient,
    local_port: u16,
    closed: bool = false,

    fn localPort(self: *const FakeActiveListener) u16 {
        return self.local_port;
    }

    fn accept(self: *FakeActiveListener) ftp.Error!*FakeTcpClient {
        return self.client;
    }

    fn close(self: *FakeActiveListener) void {
        self.closed = true;
    }
};

const FakeDataBackend = struct {
    passive_client: ?*FakeTcpClient = null,
    active_client: ?*FakeTcpClient = null,
    active_port: u16 = 50_000,
    passive_endpoint: ?ftp.DataEndpoint = null,
    active_local_ip: ?IpAddress = null,

    fn connectPassive(
        self: *FakeDataBackend,
        endpoint: ftp.DataEndpoint,
    ) ftp.Error!*FakeTcpClient {
        self.passive_endpoint = endpoint;
        return self.passive_client orelse error.Channel;
    }

    fn openActive(
        self: *FakeDataBackend,
        local_ip: IpAddress,
    ) ftp.Error!FakeActiveListener {
        self.active_local_ip = local_ip;
        return .{
            .client = self.active_client orelse return error.Channel,
            .local_port = self.active_port,
        };
    }
};

// spec `t111_help_parses`
test "t111_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = FakeDataBackend{};

    const output = try runFtpLsWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-ls") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dir") != null);
}

// spec `t111_lists_remote_dir`
test "t111_lists_remote_dir" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data connection\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "drwxr-xr-x 2 alice staff 4096 Jan 02 12:00 docs\r\n" ++
        "-rw-r--r-- 1 alice staff 12 Jan 02 12:00 report final.txt\r\n" ++
        "lrwxrwxrwx 1 alice staff 4 Jan 02 12:00 latest -> docs\r\n" ++
        "drwxr-xr-x 2 alice staff 4096 Jan 02 12:00 .\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = FakeDataBackend{ .passive_client = &data };

    _ = try runFtpLsWith(
        &t.ctx,
        &.{
            "-i",   "192.0.2.10",
            "-p",   "2121",
            "-u",   "alice",
            "-a",   "secret",
            "-V",   "-D",
            "/pub",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings(
        "docs (dir)\n" ++
            "report final.txt (file of size 12)\n" ++
            "latest (link to docs)\n",
        t.stdoutText(),
    );
    const endpoint = backend.passive_endpoint.?;
    try std.testing.expect(endpoint.ip.eql(
        try IpAddress.parse("192.0.2.10"),
    ));
    try std.testing.expectEqual(@as(u16, 50_000), endpoint.port);
    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER alice\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS secret\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "LIST /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[4]);
}

// spec `t111_anonymous_defaults`
test "t111_anonymous_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 PORT command successful\r\n" ++
        "150 Opening data connection\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "-rw-r--r-- 1 user staff 7 Jan 02 2026 alpha.txt\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.20");
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = FakeDataBackend{ .active_client = &data };

    _ = try runFtpLsWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-D", "/pub" },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings(
        "alpha.txt (file of size 7)\n",
        t.stdoutText(),
    );
    try std.testing.expect(backend.active_local_ip.?.eql(
        try IpAddress.parse("192.0.2.20"),
    ));
    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER anonymous\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS user@\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "LIST /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[4]);
}

test "t111_rejects_unsupported_transport_and_invalid_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = FakeDataBackend{};
    var failure: Fail = .none;

    try std.testing.expectError(
        FtpLsError.Parse,
        runFtpLsWith(
            &t.ctx,
            &.{ "-i", "192.0.2.10", "-p", "70000", "-D", "/pub" },
            &control,
            &backend,
            &failure,
        ),
    );
    try std.testing.expectError(
        FtpLsError.Parse,
        runFtpLsWith(
            &t.ctx,
            &.{ "-i", "not-an-ip", "-D", "/pub" },
            &control,
            &backend,
            &failure,
        ),
    );
    try std.testing.expectError(
        FtpLsError.NotImplemented,
        runFtpLsWith(
            &t.ctx,
            &.{ "-i", "192.0.2.10", "-d", "eth0", "-D", "/pub" },
            &control,
            &backend,
            &failure,
        ),
    );
}
