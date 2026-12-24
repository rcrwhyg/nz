//! 工具 118：HTTP GET（http-get）。
//!
//! 对照 `spec/netwox/http/118.md` 与 `tools/000118.c`：发送 GET 请求，
//! 响应头/body 可分别输出到屏幕或文件；文件参数优先于对应 display 开关。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const http_common = @import("../common/http_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const client_socket = nz_net.net.sock;

/// 工具 118 失败。
pub const HttpGetError = http_common.Error;

const Options = struct {
    common: http_common.Options,
    display_body: bool,
    file_body: ?[]const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 HTTP 客户端连接。
pub fn runHttpGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpGetError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try http_common.executeReal(
                ctx,
                options.common,
                .get,
                null,
                bodyOutput(options),
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runHttpGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) HttpGetError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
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

fn bodyOutput(options: Options) http_common.BodyOutput {
    return .{
        .display = options.display_body,
        .file = options.file_body,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpGetError!ParseOutcome {
    const schema = tool_schemas.tool118Schema();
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
                .display_body = values.getBool('b') orelse false,
                .file_body = if (values.isset('B'))
                    values.getString('B').?
                else
                    null,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(118).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to fetch (required)");
    try buf.writeAll("\n  -p|--proxy-ip      proxy IP address (enables proxy)");
    try buf.writeAll("\n  -P|--proxy-port    proxy port (default: 3128)");
    try buf.writeAll("\n  -l|--proxy-login   proxy login");
    try buf.writeAll("\n  -L|--proxy-password  proxy password");
    try buf.writeAll("\n  -U|--user-agent    HTTP User-Agent header");
    try buf.writeAll("\n  -s|--display-status  display status code");
    try buf.writeAll("\n  -h|--display-headers  display headers to screen");
    try buf.writeAll("\n  -H|--file-headers  write headers to file (default: filehdr.txt)");
    try buf.writeAll("\n  -b|--display-body  display body to screen");
    try buf.writeAll("\n  -B|--file-body     write body to file (default: filebody.txt)");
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

// spec `t118_help_parses`
test "t118_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runHttpGetWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "http-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--proxy-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-headers") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-body") != null);
}

// spec `t118_get_fake_200`
test "t118_get_fake_200" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\n" ++
        "Content-Length: 5\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "hello" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runHttpGetWith(
        &t.ctx,
        &.{
            "-u", "http://example.test:8080/path?q=1",
            "-s", "-h",
            "-b",
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 OK\r\n" ++
            "Content-Length: 5\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "hello200\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqualStrings(
        "GET /path?q=1 HTTP/1.0\r\n" ++
            "Host: example.test:8080\r\n" ++
            "\r\n",
        transport.sent.items[0],
    );
}

// spec `t118_file_body_overrides_display`
test "t118_file_body_overrides_display" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const body_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "body.bin" },
    );
    const header_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "headers.txt" },
    );
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runHttpGetWith(
        &t.ctx,
        &.{
            "-u",      "http://example.test/",
            "-b",      "-B",
            body_path, "-h",
            "-H",      header_path,
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    const body = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        body_path,
        t.ctx.allocator,
        .limited(32),
    );
    defer t.ctx.allocator.free(body);
    try std.testing.expectEqualStrings("hello", body);
    const headers = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        header_path,
        t.ctx.allocator,
        .limited(256),
    );
    defer t.ctx.allocator.free(headers);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n",
        headers,
    );
}
