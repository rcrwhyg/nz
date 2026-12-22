//! 工具 168：FTP 服务端（ftp-server）。
//!
//! 对照 `spec/netwox/ftp/168.md`、`tools/000168.c` 与
//! `modules/ftp/ftpserver.c`：监听 TCP/21，按可选用户名/密码认证，
//! 以 `--rootdir` 为根目录提供 FTP 读写命令，并支持允许客户端过滤和
//! `--allow-put`（默认开启）。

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
const ftp_server = nz_net.net.ftp_server;

const default_port: u16 = 21;
const default_timeout_ms: u32 = ftp_server.default_timeout_ms;

/// 工具 168 失败。
pub const FtpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或会话循环失败。
    Channel,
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
    rootdir: []const u8,
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
    allow_put: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 多客户监听。
pub fn runFtpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return FtpServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP server");
                    return FtpServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP FTP server", null);
                    return FtpServerError.Channel;
                },
            };
            defer listener.close();
            var backend = ftp_server.RealBackend.init(ctx.io);
            defer backend.closeData();
            try serve(ctx, options, &listener, &backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 服务端与数据后端运行（测试/回放）。
pub fn runFtpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    backend: anytype,
    failure: ?*Fail,
) FtpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) FtpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return FtpServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return FtpServerError.NotImplemented;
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
    backend: anytype,
    failure: ?*Fail,
) FtpServerError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    const config = ftp_server.Config{
        .rootdir = options.rootdir,
        .login = options.login,
        .password = options.password,
        .timeout_ms = options.timeout_ms,
        .allowed_clients = allowed_ptr,
        .allow_put = options.allow_put,
        .trace = ctx.stdout,
    };
    var server = ftp_server.Server.init(ctx.allocator, config);
    server.serve(ctx.io, listener, backend) catch |serve_error| switch (serve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Channel => {
            setOperationFailure(failure, "FTP server");
            return FtpServerError.Channel;
        },
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "FTP server output");
        return FtpServerError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpServerError!ParseOutcome {
    const schema = tool_schemas.tool168Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpServerError.Parse,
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
                    return FtpServerError.Parse;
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
                        return FtpServerError.Parse;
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
                .rootdir = optionalNonEmpty(values.getString('r')) orelse
                    ".",
                .login = values.getString('l') orelse "",
                .password = values.getString('L') orelse "",
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
                .allow_put = values.getBool('U') orelse true,
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) FtpServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return FtpServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) FtpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return FtpServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) FtpServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return FtpServerError.Parse;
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
    const meta = tool_schemas.textMetaForTool(168).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -r|--rootdir       local root directory (default: .)");
    try buf.writeAll("\n  -l|--login         username needed to access");
    try buf.writeAll("\n  -L|--password      password needed to access");
    try buf.writeAll(
        "\n  -P|--src-port      listening port (advanced, default: 21)",
    );
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll(
        "\n  -E|--src-eth       virtual server source Ethernet (advanced)",
    );
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 180000)",
    );
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced)",
    );
    try buf.writeAll("\n  -U|--allow-put     allow put/write on server (default: on)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const test_backend = @import("ftp_test_backend.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

// spec `t168_help_parses`
test "t168_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var backend = test_backend.FakeFtpServerBackend{};

    const output = try runFtpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allow-put") != null);
}

// spec `t168_allow_put_default_on`
test "t168_allow_put_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();

    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(options.allow_put),
    }
    const disabled = try parseOptions(&t.ctx, &.{"+U"}, null);
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(!options.allow_put),
    }
    const enabled = try parseOptions(&t.ctx, &.{"-U"}, null);
    switch (enabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(options.allow_put),
    }
}

// spec `t168_timeout_180000`
test "t168_timeout_180000" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(
                @as(u32, 180_000),
                options.timeout_ms,
            );
            try std.testing.expectEqual(@as(u16, 21), options.source_port);
            try std.testing.expectEqualStrings(".", options.rootdir);
        },
    }
}

test "t168_session_commands" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    const pub_dir = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "pub" },
    );
    try std.Io.Dir.cwd().createDir(t.ctx.io, root, .default_dir);
    try std.Io.Dir.cwd().createDir(t.ctx.io, pub_dir, .default_dir);
    const hello_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ pub_dir, "hello.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = hello_path,
        .data = "hello",
    });

    const control_events = [_]FakeTcpEvent{.{ .data = "USER anonymous\r\n" ++
        "PASS user@\r\n" ++
        "TYPE I\r\n" ++
        "PASV\r\n" ++
        "LIST pub\r\n" ++
        "PASV\r\n" ++
        "RETR pub/hello.txt\r\n" ++
        "PASV\r\n" ++
        "STOR pub/new.txt\r\n" ++
        "MKD scratch\r\n" ++
        "RMD scratch\r\n" ++
        "DELE pub/hello.txt\r\n" ++
        "RNFR pub/new.txt\r\n" ++
        "RNTO pub/renamed.txt\r\n" ++
        "SIZE pub/renamed.txt\r\n" ++
        "PWD\r\n" ++
        "QUIT\r\n" }};
    const upload_events = [_]FakeTcpEvent{.{ .data = "uploaded" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.10");
    control.peer_ip = try IpAddress.parse("192.0.2.20");
    control.local_port = 21;
    var list_data = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer list_data.deinit();
    var retr_data = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer retr_data.deinit();
    var stor_data = FakeTcpClient.init(t.ctx.allocator, &upload_events);
    defer stor_data.deinit();
    const data_clients = [_]*FakeTcpClient{
        &list_data,
        &retr_data,
        &stor_data,
    };
    var backend = test_backend.FakeFtpServerBackend{
        .passive_clients = data_clients[0..],
    };
    var connections = [_]*FakeTcpClient{&control};
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runFtpServerWith(
        &t.ctx,
        &.{
            "-r", root,
            "-I", "192.0.2.10",
        },
        &listener,
        &backend,
        null,
    );

    try std.testing.expectEqual(@as(usize, 3), backend.passive_index);
    var listing_text: std.ArrayList(u8) = .empty;
    defer listing_text.deinit(t.ctx.allocator);
    for (list_data.sent.items) |part| {
        try listing_text.appendSlice(t.ctx.allocator, part);
    }
    try std.testing.expect(std.mem.indexOf(
        u8,
        listing_text.items,
        "hello.txt",
    ) != null);
    try std.testing.expectEqualStrings(
        "hello",
        retr_data.sent.items[0],
    );
    try std.testing.expectEqual(@as(usize, 21), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "220 Welcome\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "250 File deleted.\r\n",
        control.sent.items[15],
    );
    try std.testing.expectEqualStrings(
        "213 8\r\n",
        control.sent.items[18],
    );
    try std.testing.expectEqualStrings(
        "257 \"/\" is current directory\r\n",
        control.sent.items[19],
    );
    try std.testing.expectEqualStrings(
        "221 Service closing control connection.\r\n",
        control.sent.items[20],
    );

    const renamed_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ pub_dir, "renamed.txt" },
    );
    const uploaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        renamed_path,
        t.ctx.allocator,
        .limited(32),
    );
    try std.testing.expectEqualStrings("uploaded", uploaded);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(t.ctx.io, hello_path, .{}),
    );
}
