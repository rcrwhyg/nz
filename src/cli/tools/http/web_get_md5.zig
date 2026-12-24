//! 工具 175：下载 HTTP/FTP 文件并校验 MD5（web-get-md5）。
//!
//! 对照 `spec/netwox/http/175.md` 与 `tools/000175.c`：按 URL scheme
//! 选择 HTTP GET 或 FTP RETR，流式计算 MD5；不匹配时打印实际值与期望
//! 值并返回 `BADVALUE`。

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
const hash = nz_net.dat.hash;
const ftp = nz_net.net.ftp;
const client_socket = nz_net.net.sock;

/// 工具 175 失败。
pub const WebGetMd5Error =
    http_common.Error ||
    ftp_common.Error ||
    download_common.Error ||
    error{BadValue};

const Options = struct {
    common: http_common.Options,
    wanted_md5: []const u8,
    ftp_passive: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 连接（HTTP 或 FTP）。
pub fn runWebGetMd5(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebGetMd5Error![]u8 {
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

            var digest: hash.Digest = undefined;
            if (options.common.proxy_ip != null or target.scheme == .http) {
                digest = try http_common.executeHashReal(
                    ctx,
                    options.common,
                    .get,
                    .md5,
                    failure,
                );
            } else {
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
                var backend = ftp_common.RealDataBackend{ .io = ctx.io };
                digest = try executeFtpHash(
                    ctx,
                    options,
                    target,
                    destination_ip,
                    &control,
                    &backend,
                    failure,
                );
            }
            return finishDigest(ctx, options.wanted_md5, &digest, failure);
        },
    }
}

/// 注入 HTTP TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runWebGetMd5With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebGetMd5Error![]u8 {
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
                return WebGetMd5Error.Unsupported;
            }
            const digest = try http_common.executeHashInjected(
                ctx,
                options.common,
                .get,
                .md5,
                transport,
                resolver,
                failure,
            );
            return finishDigest(ctx, options.wanted_md5, &digest, failure);
        },
    }
}

/// 注入 FTP 控制/数据通道与 DNS 解析器运行（测试/回放）。
pub fn runWebGetMd5FtpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    resolver: anytype,
    failure: ?*Fail,
) WebGetMd5Error![]u8 {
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
                return WebGetMd5Error.Unsupported;
            }
            const destination_ip = try download_common.resolveHost(
                resolver,
                target.host,
                failure,
            );
            const digest = try executeFtpHash(
                ctx,
                options,
                target,
                destination_ip,
                control,
                data_backend,
                failure,
            );
            return finishDigest(ctx, options.wanted_md5, &digest, failure);
        },
    }
}

fn executeFtpHash(
    ctx: *RunCtx,
    options: Options,
    target: nz_net.net.url_download.Target,
    destination_ip: IpAddress,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) WebGetMd5Error!hash.Digest {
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

    const local_ip: ?IpAddress = if (options.ftp_passive)
        null
    else
        control.localIp() orelse {
            ftp_common.setOperationFailure(failure, "FTP local address");
            return WebGetMd5Error.Channel;
        };
    return session.getFileMd5(
        data_backend,
        local_ip,
        target.path,
    ) catch |retrieve_error| {
        return ftp_common.failFtp(
            retrieve_error,
            failure,
            "FTP MD5 retrieval",
        );
    };
}

fn finishDigest(
    ctx: *RunCtx,
    wanted_md5: []const u8,
    digest: *const hash.Digest,
    failure: ?*Fail,
) WebGetMd5Error![]u8 {
    const actual = hash.hexDigest(ctx.allocator, digest) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(actual);
    if (std.mem.eql(u8, actual, wanted_md5)) {
        return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
    }

    ctx.stdout.print(
        "MD5 is {s} instead of {s}\n",
        .{ actual, wanted_md5 },
    ) catch {
        download_common.setOperationFailure(failure, "MD5 output");
        return WebGetMd5Error.Output;
    };
    ctx.stdout.flush() catch {
        download_common.setOperationFailure(failure, "MD5 output");
        return WebGetMd5Error.Output;
    };
    download_common.setOperationFailure(failure, "MD5 check");
    return WebGetMd5Error.BadValue;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) WebGetMd5Error!ParseOutcome {
    const schema = tool_schemas.tool175Schema();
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
                .wanted_md5 = values.getString('m').?,
                .ftp_passive = values.getBool('f') orelse false,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(175).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to download (required)");
    try buf.writeAll("\n  -m|--md5           expected MD5 digest (required)");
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
const test_backend = @import("../common/ftp_test_backend.zig");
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

// spec `t175_help_parses`
test "t175_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runWebGetMd5With(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "web-get-md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ftp-passive") != null);
}

// spec `t175_md5_match_ok`
test "t175_md5_match_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    const output = try runWebGetMd5With(
        &t.ctx,
        &.{
            "-u", "http://example.test/hello",
            "-m", "5d41402abc4b2a76b9719d911017c592",
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqualStrings(
        "GET /hello HTTP/1.0\r\nHost: example.test\r\n\r\n",
        transport.sent.items[0],
    );
}

// spec `t175_md5_mismatch_badvalue`
test "t175_md5_mismatch_badvalue" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    try std.testing.expectError(
        WebGetMd5Error.BadValue,
        runWebGetMd5With(
            &t.ctx,
            &.{
                "-u", "http://example.test/hello",
                "-m", "00000000000000000000000000000000",
            },
            &transport,
            &resolver,
            null,
        ),
    );
    try std.testing.expectEqualStrings(
        "MD5 is 5d41402abc4b2a76b9719d911017c592 " ++
            "instead of 00000000000000000000000000000000\n",
        t.stdoutText(),
    );
}

test "t175_ftp_md5_match" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "abc" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    const output = try runWebGetMd5FtpWith(
        &t.ctx,
        &.{
            "-u", "ftp://example.test/pub/abc.txt",
            "-m", "900150983cd24fb0d6963f7d28e17f72",
            "-f",
        },
        &control,
        &backend,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings("USER anonymous\r\n", control.sent.items[0]);
    try std.testing.expectEqualStrings("PASS user@\r\n", control.sent.items[1]);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[3]);
    try std.testing.expectEqualStrings(
        "RETR /pub/abc.txt\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}
