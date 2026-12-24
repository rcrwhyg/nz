//! 工具 124：HTTP OPTIONS（http-options）。
//!
//! 对照 `spec/netwox/http/124.md` 与 `tools/000124.c`：发送 OPTIONS
//! 请求，仅读取状态行与响应头，不读取响应正文。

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

/// 工具 124 失败。
pub const HttpOptionsError = http_common.Error;

const Options = http_common.Options;

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 HTTP 客户端连接。
pub fn runHttpOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpOptionsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try http_common.executeReal(
                ctx,
                options,
                .options,
                null,
                null,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 通道与 DNS 解析器运行（测试/回放）。
pub fn runHttpOptionsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    resolver: anytype,
    failure: ?*Fail,
) HttpOptionsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try http_common.executeWithInjected(
                ctx,
                options,
                .options,
                null,
                null,
                transport,
                resolver,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpOptionsError!ParseOutcome {
    const schema = tool_schemas.tool124Schema();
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
            return .{
                .options = try http_common.parseOptions(values, failure),
            };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(124).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri           URL/URI to query (required)");
    try buf.writeAll("\n  -p|--proxy-ip      proxy IP address (enables proxy)");
    try buf.writeAll("\n  -P|--proxy-port    proxy port (default: 3128)");
    try buf.writeAll("\n  -l|--proxy-login   proxy login");
    try buf.writeAll("\n  -L|--proxy-password  proxy password");
    try buf.writeAll("\n  -U|--user-agent    HTTP User-Agent header");
    try buf.writeAll("\n  -s|--display-status  display status code");
    try buf.writeAll("\n  -h|--display-headers  display headers to screen");
    try buf.writeAll("\n  -H|--file-headers  write headers to file (default: filehdr.txt)");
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

// spec `t124_help_parses`
test "t124_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };
    const output = try runHttpOptionsWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "http-options") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-headers") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-body") == null);
}

// spec `t124_options_method`
test "t124_options_method" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "HTTP/1.0 200 OK\r\n" ++
            "Allow: GET, POST, OPTIONS\r\n" ++
            "Content-Length: 4\r\n\r\n" },
        .{ .data = "BODY" },
    };
    var transport = FakeTcpClient.init(t.ctx.allocator, &events);
    defer transport.deinit();
    var resolver = RecordingResolver{
        .hostname = "example.test",
        .address = try IpAddress.parse("192.0.2.10"),
    };

    _ = try runHttpOptionsWith(
        &t.ctx,
        &.{
            "-u", "http://example.test/resource",
            "-h", "-s",
        },
        &transport,
        &resolver,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), resolver.calls);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqualStrings(
        "OPTIONS /resource HTTP/1.0\r\n" ++
            "Host: example.test\r\n" ++
            "\r\n",
        transport.sent.items[0],
    );
    try std.testing.expectEqual(@as(usize, 1), transport.event_index);
    try std.testing.expectEqualStrings(
        "HTTP/1.0 200 OK\r\n" ++
            "Allow: GET, POST, OPTIONS\r\n" ++
            "Content-Length: 4\r\n" ++
            "200\n",
        t.stdoutText(),
    );
}
