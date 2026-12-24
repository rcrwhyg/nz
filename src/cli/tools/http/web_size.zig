//! 工具 182：查询 HTTP/FTP 文件大小（web-size）。
//!
//! 对照 `spec/netwox/http/182.md`、`tools/000182.c` 与
//! `modules/url/urldown.c`：HTTP 发送 HEAD 读取 Content-Length，FTP
//! 发送 SIZE；不下载正文，结果以 uint32 一行输出。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const http_common = @import("../common/http_common.zig");
const ftp_common = @import("../common/ftp_common.zig");
const download_common = @import("url_download_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const ftp = nz_net.net.ftp;
const client_socket = nz_net.net.sock;

/// 工具 182 失败。
pub const WebSizeError =
    http_common.Error ||
    ftp_common.Error ||
    download_common.Error ||
    error{NotFound};

const Options = struct {
    common: http_common.Options,
    ftp_passive: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 连接（HTTP 或 FTP）。
pub fn runWebSize(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebSizeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try download_common.parseTarget(
                ctx,
                options.common.uri,
                failure,
            );
            defer target.deinit(ctx.allocator);

            const size: u32 = if (options.common.proxy_ip != null or
                target.scheme == .http)
            blk: {
                const maybe_size = try http_common.loadSizeReal(
                    ctx,
                    options.common,
                    failure,
                );
                break :blk maybe_size orelse {
                    download_common.setOperationFailure(failure, "URL size");
                    return WebSizeError.NotFound;
                };
            } else blk: {
                var resolver = nz_net.net.SystemHostResolver{ .io = ctx.io };
                const destination_ip = try download_common.resolveHost(
                    &resolver,
                    target.host,
                    failure,
                );
                var control = try download_common.openControl(
                    ctx,
                    destination_ip,
                    target.port,
                    failure,
                );
                defer control.close();
                break :blk try executeFtpSize(
                    ctx,
                    options,
                    target,
                    destination_ip,
                    &control,
                    failure,
                );
            };
            return printSize(ctx, size, failure);
        },
    }
}

/// 注入 HTTP TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runWebSizeWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebSizeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try download_common.parseTarget(
                ctx,
                options.common.uri,
                failure,
            );
            defer target.deinit(ctx.allocator);
            if (options.common.proxy_ip == null and target.scheme == .ftp) {
                download_common.setUnsupported(failure, "FTP transport");
                return WebSizeError.Unsupported;
            }
            const maybe_size = try http_common.loadSizeInjected(
                ctx,
                options.common,
                transport,
                resolver,
                failure,
            );
            const size = maybe_size orelse {
                download_common.setOperationFailure(failure, "URL size");
                return WebSizeError.NotFound;
            };
            return printSize(ctx, size, failure);
        },
    }
}

/// 注入 FTP 控制通道与 DNS 解析器运行（测试/回放）。
pub fn runWebSizeFtpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebSizeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var target = try download_common.parseTarget(
                ctx,
                options.common.uri,
                failure,
            );
            defer target.deinit(ctx.allocator);
            if (target.scheme != .ftp or options.common.proxy_ip != null) {
                download_common.setUnsupported(failure, "FTP URL");
                return WebSizeError.Unsupported;
            }
            const destination_ip = try download_common.resolveHost(
                resolver,
                target.host,
                failure,
            );
            const size = try executeFtpSize(
                ctx,
                options,
                target,
                destination_ip,
                control,
                failure,
            );
            return printSize(ctx, size, failure);
        },
    }
}

fn executeFtpSize(
    ctx: *RunCtx,
    options: Options,
    target: nz_net.net.url_download.Target,
    destination_ip: IpAddress,
    control: anytype,
    failure: ?*Fail,
) WebSizeError!u32 {
    if (target.path.len == 0 or
        target.path[target.path.len - 1] == '/')
    {
        download_common.setOperationFailure(failure, "FTP size");
        return WebSizeError.NotFound;
    }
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
    return session.fileSize(target.path) catch |size_error| {
        return ftp_common.failFtp(size_error, failure, "FTP size");
    };
}

fn printSize(
    ctx: *RunCtx,
    size: u32,
    failure: ?*Fail,
) WebSizeError![]u8 {
    ctx.stdout.print("{d}\n", .{size}) catch {
        download_common.setOperationFailure(failure, "size output");
        return WebSizeError.Output;
    };
    ctx.stdout.flush() catch {
        download_common.setOperationFailure(failure, "size output");
        return WebSizeError.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebSizeError!ParseOutcome {
    const schema = tool_schemas.tool182Schema();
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
                .ftp_passive = values.getBool('f') orelse false,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(182).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to query (required)");
    try buf.writeAll("\n  -p|--proxy-ip      proxy IP address (routes via HTTP)");
    try buf.writeAll("\n  -P|--proxy-port    proxy port (default: 3128)");
    try buf.writeAll("\n  -l|--proxy-login   proxy login");
    try buf.writeAll("\n  -L|--proxy-password  proxy password");
    try buf.writeAll("\n  -U|--user-agent    HTTP User-Agent header");
    try buf.writeAll("\n  -f|--ftp-passive   use passive FTP");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 60000)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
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

// spec `t182_help_parses`
test "t182_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runWebSizeWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "web-size") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--uri") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ftp-passive") != null);
}

// spec `t182_prints_size_line`
test "t182_prints_size_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 1234\r\n\r\n" },
        .{ .data = "BODY" },
    };
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    const output = try runWebSizeWith(
        &t.ctx,
        &.{ "-u", "http://example.test/big.bin" },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings("1234\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqual(@as(usize, 1), transport.event_index);
    try std.testing.expectEqualStrings(
        "HEAD /big.bin HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        transport.sent.items[0],
    );
}

test "t182_ftp_size_line" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "213 4321\r\n" ++
        "221 Goodbye\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &events);
    defer control.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    const output = try runWebSizeFtpWith(
        &t.ctx,
        &.{
            "-u", "ftp://example.test/pub/file.bin",
            "-f",
        },
        &control,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings("4321\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings("USER anonymous\r\n", control.sent.items[0]);
    try std.testing.expectEqualStrings("PASS user@\r\n", control.sent.items[1]);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "SIZE /pub/file.bin\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[4]);
}
