//! 工具 139：全递归 Web spider（spider-full）。
//!
//! 对照 `spec/netwox/http/139.md`、`tools/000139.c` 与
//! `modules/webspider/`：抓取起点 URL 并可递归下载 HTML 中链接，
//! 保存镜像、重链、生成索引与 urllist，最后清理 tmp。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const client_socket = nz_net.net.sock;
const http = nz_net.net.http;
const spider = nz_net.net.spider;

/// 工具 139 失败。
pub const SpiderFullError = nz_net.err.Error || error{ Parse, Output };

const Options = struct {
    url: []const u8,
    rootdir: []const u8,
    verbose: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 HTTP 抓取。
pub fn runSpiderFull(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderFullError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var fetcher = RealFetcher{
                .allocator = ctx.allocator,
                .io = ctx.io,
                .client = http.Client.init(
                    ctx.allocator,
                    ctx.io,
                    .{},
                ),
            };
            return execute(ctx, options, &fetcher, failure);
        },
    }
}

/// 注入 fetcher 运行（测试/回放）。
pub fn runSpiderFullWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    fetcher: anytype,
    failure: ?*Fail,
) SpiderFullError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            return execute(ctx, options, fetcher, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    fetcher: anytype,
    failure: ?*Fail,
) SpiderFullError![]u8 {
    const config = spider.PipelineConfig{
        .localrootdir = options.rootdir,
        .stay_in_start_dir = false,
        .trace = if (options.verbose) ctx.stdout else null,
    };
    const starts = [_][]const u8{options.url};
    spider.runPipeline(
        ctx.allocator,
        ctx.io,
        config,
        starts[0..],
        fetcher,
    ) catch |pipeline_error| return failPipeline(
        pipeline_error,
        options.url,
        failure,
    );
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "spider output");
        return SpiderFullError.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

const RealFetcher = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    client: http.Client,

    pub fn fetch(
        self: *RealFetcher,
        request_allocator: std.mem.Allocator,
        url_text: []const u8,
    ) nz_net.err.Error!spider.Fetched {
        var request = self.client.prepareRequest(
            .get,
            url_text,
        ) catch |request_error| return mapHttpError(request_error);
        defer request.deinit(self.allocator);

        var resolver = nz_net.net.SystemHostResolver{ .io = self.io };
        const destination_ip = resolver.resolveFirstIp(
            request.connect_host,
        ) catch |resolve_error| return mapResolveError(resolve_error);
        var transport = client_socket.openTcpClient(
            self.io,
            .{
                .socket_type = .tcp_client,
                .init_mode = .real_easy,
                .remote_ip = destination_ip,
                .remote_port = request.connect_port,
                .address_family = addressFamily(destination_ip),
            },
        ) catch |open_error| return mapOpenError(open_error);
        defer transport.close();

        var body = std.Io.Writer.Allocating.init(request_allocator);
        defer body.deinit();
        var response = self.client.execute(
            &transport,
            &request,
            null,
            &body.writer,
        ) catch |execute_error| return mapHttpError(execute_error);
        defer response.deinit(self.allocator);

        const content_type = if (response.content_type) |value|
            request_allocator.dupe(u8, value) catch return error.OutOfMemory
        else
            request_allocator.dupe(u8, "") catch return error.OutOfMemory;
        errdefer request_allocator.free(content_type);
        const body_bytes = body.toOwnedSlice() catch return error.OutOfMemory;
        return .{
            .status_code = response.status_code,
            .content_type = content_type,
            .body = body_bytes,
        };
    }
};

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderFullError!ParseOutcome {
    const schema = tool_schemas.tool139Schema();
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
                .url = values.getString('u').?,
                .rootdir = values.getString('r') orelse "./spider",
                .verbose = values.getBool('v') orelse false,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(139).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--url           starting URL (required)");
    try buf.writeAll("\n  -r|--rootdir       local spider root (default: ./spider)");
    try buf.writeAll("\n  -v|--verbose       log every GET/STORE/RELINK");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn failPipeline(
    value: nz_net.err.Error,
    url: []const u8,
    failure: ?*Fail,
) SpiderFullError {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "url", url);
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "spider URL");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "web spider");
            return error.System;
        },
    }
}

fn mapHttpError(value: http.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.UnsupportedScheme => error.NotImplemented,
        else => error.System,
    };
}

fn mapResolveError(value: nz_net.err.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.NotImplemented => error.NotImplemented,
        else => error.System,
    };
}

fn mapOpenError(value: nz_net.err.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.NotImplemented => error.NotImplemented,
        else => error.System,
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

fn addressFamily(address: nz_net.net.ip.IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}

const harness = @import("../test_harness.zig");
const FakeResponse = struct {
    url: []const u8,
    content_type: []const u8 = "text/html",
    body: []const u8,
    status_code: u16 = 200,
};
const FakeFetcher = struct {
    record_allocator: std.mem.Allocator,
    responses: []const FakeResponse,
    requested: *std.ArrayList([]const u8),

    pub fn fetch(
        self: *FakeFetcher,
        request_allocator: std.mem.Allocator,
        url_text: []const u8,
    ) nz_net.err.Error!spider.Fetched {
        const recorded = self.record_allocator.dupe(u8, url_text) catch
            return error.OutOfMemory;
        self.requested.append(self.record_allocator, recorded) catch {
            self.record_allocator.free(recorded);
            return error.OutOfMemory;
        };
        for (self.responses) |response| {
            if (!std.mem.eql(u8, response.url, url_text)) continue;
            const content_type = request_allocator.dupe(
                u8,
                response.content_type,
            ) catch return error.OutOfMemory;
            errdefer request_allocator.free(content_type);
            const body = request_allocator.dupe(u8, response.body) catch
                return error.OutOfMemory;
            return .{
                .status_code = response.status_code,
                .content_type = content_type,
                .body = body,
            };
        }
        return error.NotAvailable;
    }
};

// spec `t139_help_parses`
test "t139_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var requested: std.ArrayList([]const u8) = .empty;
    defer requested.deinit(t.ctx.allocator);
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &.{},
        .requested = &requested,
    };
    const output = try runSpiderFullWith(
        &t.ctx,
        &.{"--help"},
        &fetcher,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-full") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--verbose") != null);
}

// spec `t139_rootdir_default_spider`
test "t139_rootdir_default_spider" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{
        "-u",
        "http://example.test/",
    }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqualStrings("./spider", options.rootdir);
            try std.testing.expect(!options.verbose);
        },
    }
}

const start_url = "http://example.test/site/index.html";
const second_url = "http://example.test/site/page2.html";

// spec `t139_recursive_fake`
test "t139_recursive_fake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "spider-root" },
    );
    const responses = [_]FakeResponse{
        .{
            .url = start_url,
            .body = "<HTML><BODY>" ++
                "<A HREF=\"http://example.test/site/page2.html\">2</A>" ++
                "</BODY></HTML>\n",
        },
        .{
            .url = second_url,
            .body = "<HTML><BODY>" ++
                "<A HREF=\"http://example.test/site/index.html\">1</A>" ++
                "</BODY></HTML>\n",
        },
    };
    var requested: std.ArrayList([]const u8) = .empty;
    defer {
        for (requested.items) |url| t.ctx.allocator.free(url);
        requested.deinit(t.ctx.allocator);
    }
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &responses,
        .requested = &requested,
    };

    const output = try runSpiderFullWith(
        &t.ctx,
        &.{ "-u", start_url, "-r", root },
        &fetcher,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), requested.items.len);
    try std.testing.expectEqualStrings(start_url, requested.items[0]);
    try std.testing.expectEqualStrings(second_url, requested.items[1]);

    const first_file = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "files", "index.html" },
    );
    const second_file = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "files", "page2.html" },
    );
    const first_html = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        first_file,
        t.ctx.allocator,
        .limited(4096),
    );
    const second_html = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        second_file,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        first_html,
        "HREF=\"page2.html\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        second_html,
        "HREF=\"index.html\"",
    ) != null);

    const index_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "index.html" },
    );
    const index_html = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        index_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        index_html,
        "HREF=\"files/index.html\"",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, index_html, start_url) != null);

    const urllist_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "urllist.txt" },
    );
    const urllist = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        urllist_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expectEqualStrings(
        start_url ++ "\tfiles/index.html\n" ++
            second_url ++ "\tfiles/page2.html\n",
        urllist,
    );
    const tmp_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "tmp" },
    );
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(t.ctx.io, tmp_path, .{}),
    );
}
