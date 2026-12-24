//! 工具 120：HTTP POST（http-post）。
//!
//! 对照 `spec/netwox/http/120.md` 与 `tools/000120.c`：把 `--parameters`
//! 原样作为 application/x-www-form-urlencoded 请求体，并复用 GET 的
//! 响应状态/头/body 输出语义。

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

/// 工具 120 失败。
pub const HttpPostError = http_common.Error;

const Options = struct {
    common: http_common.Options,
    parameters: []const u8,
    display_body: bool,
    file_body: ?[]const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 HTTP 客户端连接。
pub fn runHttpPost(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpPostError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try http_common.executeReal(
                ctx,
                options.common,
                .post,
                requestBody(options),
                bodyOutput(options),
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runHttpPostWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) HttpPostError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try http_common.executeWithInjected(
                ctx,
                options.common,
                .post,
                requestBody(options),
                bodyOutput(options),
                transport,
                resolver,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn requestBody(options: Options) http_common.RequestBody {
    return .{
        .bytes = options.parameters,
        .content_type = "application/x-www-form-urlencoded",
    };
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
) HttpPostError!ParseOutcome {
    const schema = tool_schemas.tool120Schema();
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
                .parameters = values.getString('a') orelse "",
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
    const meta = tool_schemas.textMetaForTool(120).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to post (required)");
    try buf.writeAll("\n  -a|--parameters    form-urlencoded request body");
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

// spec `t120_help_parses`
test "t120_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runHttpPostWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "http-post") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--parameters") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-body") != null);
}

// spec `t120_post_sends_parameters`
test "t120_post_sends_parameters" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{ .data = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok" }};
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runHttpPostWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/form",
            "-a", "a=1&b=2",
            "-b", "-s",
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqualStrings(
        "POST /form HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "Content-Type: application/x-www-form-urlencoded\r\n" ++
            "Content-Length: 7\r\n" ++
            "\r\n" ++
            "a=1&b=2",
        transport.sent.items[0],
    );
    try std.testing.expectEqualStrings("ok200\n", t.stdoutText());
}
