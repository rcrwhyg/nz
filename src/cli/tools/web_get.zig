//! 工具 136：从 HTTP 或 FTP URL 下载文件（web-get）。
//!
//! 对照 `spec/netwox/http/136.md`、`tools/000136.c` 与
//! `modules/url/urldown.c`：直连 HTTP 下载，或 FTP 主动/被动下载；
//! 指定 HTTP 代理时按 C 语义统一经 HTTP 下载；可选显示状态码。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const http_common = @import("http_common.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const client_socket = nz_net.net.sock;
const ftp = nz_net.net.ftp;
const url_download = nz_net.net.url_download;

/// 工具 136 失败。
pub const WebGetError = http_common.Error || ftp_common.Error;

const Options = struct {
    common: http_common.Options,
    destination_file: []const u8,
    ftp_passive: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 连接（HTTP 或 FTP）。
pub fn runWebGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebGetError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try parseTarget(ctx, options, failure);
            defer target.deinit(ctx.allocator);
            if (options.common.proxy_ip != null or target.scheme == .http) {
                try http_common.executeReal(
                    ctx,
                    options.common,
                    .get,
                    null,
                    bodyOutput(options),
                    failure,
                );
            } else {
                var resolver = nz_net.net.SystemHostResolver{ .io = ctx.io };
                const destination_ip = try resolveHost(
                    &resolver,
                    target.host,
                    failure,
                );
                var control = try openControl(
                    ctx,
                    destination_ip,
                    target.port,
                    failure,
                );
                defer control.close();
                var backend = ftp_common.RealDataBackend{ .io = ctx.io };
                try executeFtp(
                    ctx,
                    options,
                    target,
                    destination_ip,
                    &control,
                    &backend,
                    failure,
                );
            }
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 HTTP TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runWebGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebGetError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try parseTarget(ctx, options, failure);
            defer target.deinit(ctx.allocator);
            if (options.common.proxy_ip == null and target.scheme == .ftp) {
                setUnsupported(failure, "FTP transport");
                return WebGetError.NotImplemented;
            }
            try http_common.executeWithInjected(
                ctx,
                options.common,
                .get,
                null,
                bodyOutput(options),
                transport,
                resolver,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 FTP 控制/数据通道与 DNS 解析器运行（测试/回放）。
pub fn runWebGetFtpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebGetError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try parseTarget(ctx, options, failure);
            defer target.deinit(ctx.allocator);
            if (target.scheme != .ftp or options.common.proxy_ip != null) {
                setUnsupported(failure, "FTP URL");
                return WebGetError.NotImplemented;
            }
            const destination_ip = try resolveHost(
                resolver,
                target.host,
                failure,
            );
            try executeFtp(
                ctx,
                options,
                target,
                destination_ip,
                control,
                data_backend,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn bodyOutput(options: Options) http_common.BodyOutput {
    return .{ .file = options.destination_file };
}

fn executeFtp(
    ctx: *RunCtx,
    options: Options,
    target: url_download.Target,
    destination_ip: IpAddress,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) WebGetError!void {
    const has_user = target.user.len != 0;
    const config = ftp.Config{
        .destination_ip = destination_ip,
        .destination_port = target.port,
        .user = if (has_user) target.user else ftp.default_user,
        .password = if (has_user) target.password else ftp.default_password,
        .passive = options.ftp_passive,
        .timeout_ms = options.common.timeout_ms,
    };
    var session = ftp.Session(@TypeOf(control)).init(
        ctx.allocator,
        ctx.io,
        control,
        config,
    );
    defer session.deinit();
    session.begin() catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP greeting");
    };
    session.login() catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP login");
    };
    defer session.quit();
    session.binary() catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP binary mode");
    };

    var local_file = std.Io.Dir.cwd().createFile(
        ctx.io,
        options.destination_file,
        .{ .truncate = true },
    ) catch {
        ftp_common.setOpenFailure(
            failure,
            "FTP local file",
            options.destination_file,
        );
        return WebGetError.FileIo;
    };
    defer local_file.close(ctx.io);

    var status_code: u16 = 200;
    _ = session.getFile(
        data_backend,
        control.localIp(),
        target.path,
        local_file,
    ) catch |transfer_error| switch (transfer_error) {
        error.NotFound => {
            status_code = 404;
            local_file.writeStreamingAll(
                ctx.io,
                "<HTML><BODY>Error : FTP url not found</BODY></HTML>\n",
            ) catch {
                setOperationFailure(failure, "FTP local file write");
                return error.FileIo;
            };
        },
        else => return ftp_common.failFtp(
            transfer_error,
            failure,
            "FTP download",
        ),
    };

    if (options.common.display_status) {
        ctx.stdout.print("{d}\n", .{status_code}) catch {
            setOperationFailure(failure, "status output");
            return error.Output;
        };
    }
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "status output");
        return error.Output;
    };
}

fn parseTarget(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) WebGetError!url_download.Target {
    return url_download.parseTarget(
        ctx.allocator,
        options.common.uri,
    ) catch |target_error| switch (target_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "uri", options.common.uri);
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "URL scheme");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "URL parse");
            return error.Channel;
        },
    };
}

fn resolveHost(
    resolver: anytype,
    host: []const u8,
    failure: ?*Fail,
) WebGetError!IpAddress {
    return resolver.resolveFirstIp(host) catch |resolve_error| switch (resolve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "uri host", host);
            return error.Parse;
        },
        else => {
            setOperationFailure(failure, "URL DNS resolve");
            return error.Channel;
        },
    };
}

fn openControl(
    ctx: *RunCtx,
    destination_ip: IpAddress,
    destination_port: u16,
    failure: ?*Fail,
) WebGetError!client_socket.TcpClient {
    return client_socket.openTcpClient(
        ctx.io,
        .{
            .socket_type = .tcp_client,
            .init_mode = .real_easy,
            .remote_ip = destination_ip,
            .remote_port = destination_port,
            .address_family = addressFamily(destination_ip),
        },
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "FTP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "TCP FTP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "FTP TCP connect");
            return error.Channel;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebGetError!ParseOutcome {
    const schema = tool_schemas.tool136Schema();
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
            return .{ .options = .{
                .common = try http_common.parseOptions(values, failure),
                .destination_file = values.getString('f').?,
                .ftp_passive = values.getBool('F') orelse false,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(136).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to download (required)");
    try buf.writeAll("\n  -f|--dst-file      local output file (required)");
    try buf.writeAll("\n  -p|--proxy-ip      proxy IP address (routes via HTTP)");
    try buf.writeAll("\n  -P|--proxy-port    proxy port (default: 3128)");
    try buf.writeAll("\n  -l|--proxy-login   proxy login");
    try buf.writeAll("\n  -L|--proxy-password  proxy password");
    try buf.writeAll("\n  -U|--user-agent    HTTP User-Agent header");
    try buf.writeAll("\n  -F|--ftp-passive   use passive FTP");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 60000)",
    );
    try buf.writeAll("\n  -s|--display-status  display status code");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn addressFamily(address: IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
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

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject } };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

const harness = @import("../test_harness.zig");
const test_backend = @import("ftp_test_backend.zig");
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const RecordingResolver = struct {
    hostname: []const u8,
    address: IpAddress,
    calls: usize = 0,

    pub fn resolveFirstIp(
        self: *RecordingResolver,
        hostname: []const u8,
    ) nz_net.err.Error!IpAddress {
        if (!std.mem.eql(u8, hostname, self.hostname)) {
            return error.NotAvailable;
        }
        self.calls += 1;
        return self.address;
    }
};

// spec `t136_help_parses`
test "t136_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runWebGetWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "web-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ftp-passive") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-status") != null);
}

// spec `t136_downloads_to_file`
test "t136_downloads_to_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const destination = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "download.bin" },
    );
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runWebGetWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/file.bin",
            "-f", destination,
        },
        &transport,
        &resolver,
        null,
    );
    const contents = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        destination,
        t.ctx.allocator,
        .limited(16),
    );
    try std.testing.expectEqualStrings("hello", contents);
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqualStrings(
        "GET /file.bin HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        transport.sent.items[0],
    );
}

test "t136_downloads_ftp_to_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const destination = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "ftp.bin" },
    );
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "ftp payload" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runWebGetFtpWith(
        &t.ctx,
        &.{
            "-u", "ftp://alice:secret@example.test/pub/file.bin",
            "-f", destination,
            "-F",
        },
        &control,
        &backend,
        &resolver,
        null,
    );
    const contents = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        destination,
        t.ctx.allocator,
        .limited(32),
    );
    try std.testing.expectEqualStrings("ftp payload", contents);
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings("USER alice\r\n", control.sent.items[0]);
    try std.testing.expectEqualStrings("PASS secret\r\n", control.sent.items[1]);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[3]);
    try std.testing.expectEqualStrings(
        "RETR /pub/file.bin\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}

// spec `t136_display_status_optional`
test "t136_display_status_optional" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const destination = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "status.bin" },
    );
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n" }};
    var quiet_transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer quiet_transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runWebGetWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/empty",
            "-f", destination,
        },
        &quiet_transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    var status_transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer status_transport.deinit();
    _ = try runWebGetWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/empty",
            "-f", destination,
            "-s",
        },
        &status_transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("200\n", t.stdoutText());
}
