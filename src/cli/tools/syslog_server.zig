//! 工具 188：接收 SYSLOG UDP 数据报（syslog-server）。
//!
//! 对照 `spec/netwox/syslog/188.md` 与 `tools/000188.c`：UDP 多客户服务端
//! 缺省监听 514，按 `--allowed-clients` 过滤来源 IP；收到的原始字节追加
//! ` [source_ip]\n`，按 `--showscreen`（缺省开）显示并可按 `--logfile`
//! 顺序追加落盘。测试注入假 UDP 服务端与实际临时日志文件。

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

const default_syslog_port: u16 = 514;

/// 工具 188 失败。
pub const SyslogServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开或接收失败。
    Channel,
    /// 屏幕输出失败。
    Output,
    /// 日志文件打开或写入失败。
    Log,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    showscreen: bool,
    logfile: ?[]const u8,
    allowed_clients: ?IpAddressSet,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 文件日志输出；`file == null` 时写操作无效果。
const FileLogger = struct {
    io: std.Io,
    file: ?std.Io.File = null,

    fn open(io: std.Io, path: ?[]const u8) error{System}!FileLogger {
        const file_path = path orelse return .{ .io = io };
        const file = std.Io.Dir.cwd().createFile(
            io,
            file_path,
            .{ .truncate = true },
        ) catch return error.System;
        return .{ .io = io, .file = file };
    }

    fn write(self: *FileLogger, data: []const u8) error{System}!void {
        if (self.file) |file| {
            file.writeStreamingAll(self.io, data) catch return error.System;
        }
    }

    fn close(self: *FileLogger) void {
        if (self.file) |file| file.close(self.io);
        self.file = null;
    }
};

/// 默认入口：真实 UDP 多客户服务端与文件日志。
pub fn runSyslogServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SyslogServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var server = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return SyslogServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP server");
                    return SyslogServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP server socket", null);
                    return SyslogServerError.Channel;
                },
            };
            defer server.close();

            var logger = FileLogger.open(
                ctx.io,
                options.logfile,
            ) catch {
                setLogFailure(failure, options.logfile);
                return SyslogServerError.Log;
            };
            defer logger.close();
            try serve(ctx, options, &server, &logger, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 UDP 服务端与日志通道运行（测试/回放）。
pub fn runSyslogServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    logger: anytype,
    failure: ?*Fail,
) SyslogServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, server, logger, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SyslogServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return SyslogServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return SyslogServerError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_mulser,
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SyslogServerError!ParseOutcome {
    const schema = tool_schemas.tool188Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SyslogServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_syslog_port,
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
            const address_family: AddressFamily = if (std.mem.eql(
                u8,
                iptype_text,
                "ip4",
            ))
                .ip4
            else if (std.mem.eql(u8, iptype_text, "ip6"))
                .ip6
            else {
                setInvalid(failure, "iptype", iptype_text);
                return SyslogServerError.Parse;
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
                        return SyslogServerError.Parse;
                    },
                };
                break :blk set;
            } else null;

            const logfile: ?[]const u8 = if (values.isset('l'))
                values.getString('l').?
            else
                null;

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .showscreen = values.getBool('s') orelse true,
                .logfile = logfile,
                .allowed_clients = allowed_clients,
            } };
        },
    }
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    server: anytype,
    logger: anytype,
    failure: ?*Fail,
) SyslogServerError!void {
    var buffer: [65536]u8 = undefined;
    while (true) {
        const received = server.receive(&buffer, 1000) catch |receive_error|
            switch (receive_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP receive");
                    return SyslogServerError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP receive");
                    return SyslogServerError.Channel;
                },
            };
        const datagram = received orelse {
            if (server.ended()) break;
            continue;
        };
        if (datagram.truncated) continue;
        if (options.allowed_clients) |*allowed| {
            if (!allowed.contains(datagram.source)) continue;
        }

        {
            const line = nz_net.dat.syslog.formatServerLine(
                ctx.allocator,
                datagram.data,
                datagram.source,
            ) catch |format_error| switch (format_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "SYSLOG server line");
                    return SyslogServerError.Output;
                },
            };
            defer ctx.allocator.free(line);

            if (options.showscreen) {
                ctx.stdout.writeAll(line) catch {
                    setOperationFailure(failure, "packet display");
                    return SyslogServerError.Output;
                };
            }
            logger.write(line) catch {
                setLogFailure(failure, options.logfile);
                return SyslogServerError.Log;
            };
        }
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) SyslogServerError!u16 {
    if (!values.isset(key)) return default_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SyslogServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SyslogServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SyslogServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SyslogServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SyslogServerError.Parse;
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

fn setLogFailure(failure: ?*Fail, path: ?[]const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .write,
                .subject = "log file",
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(188).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port        source/listen port (advanced, default: 514)");
    try buf.writeAll("\n  -I|--src-ip          source IP address (advanced)");
    try buf.writeAll("\n  -d|--device          virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth         virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts         IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts         IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype          IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll("\n  -s|--showscreen      show messages to screen (default: on)");
    try buf.writeAll("\n  -l|--logfile         append messages to log file");
    try buf.writeAll(
        "\n  -c|--allowed-clients clients allowed to connect " ++
            "(advanced, default: all)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeUdpServer = client_socket.FakeUdpServer;

fn tempPath(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
) ![]u8 {
    return std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
}

// spec `t188_help_parses`
test "t188_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var logger = try FileLogger.open(t.ctx.io, null);
    defer logger.close();

    const output = try runSyslogServerWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &logger,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "syslog-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--showscreen") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--logfile") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t188_showscreen_default_on`
test "t188_showscreen_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40000,
        .payload = "hello",
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    var logger = try FileLogger.open(t.ctx.io, null);
    defer logger.close();

    _ = try runSyslogServerWith(
        &t.ctx,
        &.{},
        &fake,
        &logger,
        null,
    );
    try std.testing.expectEqualStrings(
        "hello [192.0.2.10]\n",
        t.stdoutText(),
    );
}

// spec `t188_writes_logfile`
test "t188_writes_logfile" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(t.ctx.allocator, &temp, "syslog.log");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40000,
        .payload = "logged",
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    var logger = try FileLogger.open(t.ctx.io, path);
    defer logger.close();

    _ = try runSyslogServerWith(
        &t.ctx,
        &.{ "-l", path, "+s" },
        &fake,
        &logger,
        null,
    );
    logger.close();
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        path,
        t.ctx.allocator,
        .limited(1024),
    );
    try std.testing.expectEqualStrings("logged [192.0.2.10]\n", written);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t188_allowed_clients_reject`
test "t188_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const incoming = [_]FakeIncomingDatagram{
        .{
            .source = try IpAddress.parse("192.0.2.10"),
            .source_port = 40000,
            .payload = "yes",
        },
        .{
            .source = try IpAddress.parse("192.0.2.200"),
            .source_port = 40001,
            .payload = "no",
        },
    };
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    var logger = try FileLogger.open(t.ctx.io, null);
    defer logger.close();

    _ = try runSyslogServerWith(
        &t.ctx,
        &.{ "-c", "192.0.2.0/25" },
        &fake,
        &logger,
        null,
    );
    try std.testing.expectEqualStrings(
        "yes [192.0.2.10]\n",
        t.stdoutText(),
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "no [") == null);
}

test "t188_server_options_and_unsupported_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 514), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip4, options.address_family);
            try std.testing.expect(options.showscreen);
            try std.testing.expect(options.logfile == null);
            try std.testing.expect(options.allowed_clients == null);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.InitMode.real_easy, info.init_mode);
            try std.testing.expectEqual(client_socket.SocketType.udp_mulser, info.socket_type);
        },
    }

    const custom_args = [_][]const u8{
        "-P", "1514",
        "-t", "ip6",
        "-I", "2001:db8::1",
        "-c", "2001:db8::/64",
        "+s",
    };
    const custom = try parseOptions(&t.ctx, &custom_args, null);
    switch (custom) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 1514), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip6, options.address_family);
            try std.testing.expect(!options.showscreen);
            try std.testing.expect(options.allowed_clients.?.contains(
                try IpAddress.parse("2001:db8::42"),
            ));
            try std.testing.expect(!options.allowed_clients.?.contains(
                try IpAddress.parse("2001:db9::1"),
            ));
        },
    }

    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var logger = try FileLogger.open(t.ctx.io, null);
    defer logger.close();
    var failure: Fail = .none;
    try std.testing.expectError(
        SyslogServerError.Parse,
        runSyslogServerWith(
            &t.ctx,
            &.{ "-c", "not-an-ip" },
            &fake,
            &logger,
            &failure,
        ),
    );
    try std.testing.expectError(
        SyslogServerError.NotImplemented,
        runSyslogServerWith(
            &t.ctx,
            &.{ "-d", "eth0" },
            &fake,
            &logger,
            &failure,
        ),
    );
    try std.testing.expectError(
        SyslogServerError.NotImplemented,
        runSyslogServerWith(
            &t.ctx,
            &.{ "-o", "00" },
            &fake,
            &logger,
            &failure,
        ),
    );
}
