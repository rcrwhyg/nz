//! 工具 138：按配置文件运行 Web spider（spider-conf）。
//!
//! 对照 `spec/netwox/http/138.md`、`tools/000138.c` 与
//! `modules/webspider/webspidercf.c`：读取 137 格式配置，使用
//! `localrootdir`、`urltodownload` 列表及 HTTP 设置运行完整流水线。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const file_io = @import("../common/file_io.zig");
const spider_common = @import("spider_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const spider = nz_net.net.spider;

/// 工具 138 失败。
pub const SpiderConfError = spider_common.Error;

const Options = struct {
    conffile: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：读取配置并真实抓取。
pub fn runSpiderConf(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderConfError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var config = try loadConfig(ctx, options.conffile, failure);
            defer config.deinit(ctx.allocator);

            var starts = try buildStarts(ctx.allocator, &config);
            defer starts.deinit(ctx.allocator);

            var fetch_options = spider_common.FetchOptions{
                .proxy_port = config.proxy_port,
                .proxy_user = config.proxy_user orelse "",
                .proxy_password = config.proxy_password orelse "",
                .user_agent = config.user_agent orelse "",
                .timeout_ms = config.timeout_ms,
            };
            if (config.proxy_host) |host| {
                if (host.len != 0) {
                    var resolver = nz_net.net.SystemHostResolver{ .io = ctx.io };
                    const proxy_ip = resolver.resolveFirstIp(host) catch |resolve_error|
                        switch (resolve_error) {
                            error.OutOfMemory => return error.OutOfMemory,
                            error.InvalidParameter => {
                                setInvalid(failure, "proxyhost", host);
                                return error.Parse;
                            },
                            else => {
                                setOperationFailure(
                                    failure,
                                    "spider proxy DNS",
                                );
                                return error.System;
                            },
                        };
                    fetch_options.use_proxy = true;
                    fetch_options.proxy_ip = proxy_ip;
                }
            }

            return spider_common.runRealWithOptions(
                ctx,
                config.localrootdir,
                false,
                config.log_level >= 1,
                starts.items,
                fetch_options,
                failure,
            );
        },
    }
}

/// 注入 fetcher 运行配置文件流水线（测试/回放）。
pub fn runSpiderConfWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    fetcher: anytype,
    failure: ?*Fail,
) SpiderConfError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            var config = try loadConfig(ctx, options.conffile, failure);
            defer config.deinit(ctx.allocator);
            var starts = try buildStarts(ctx.allocator, &config);
            defer starts.deinit(ctx.allocator);
            return spider_common.executeUrls(
                ctx,
                config.localrootdir,
                false,
                config.log_level >= 1,
                starts.items,
                fetcher,
                failure,
            );
        },
    }
}

fn loadConfig(
    ctx: *RunCtx,
    path: []const u8,
    failure: ?*Fail,
) SpiderConfError!spider.SpiderConfig {
    const contents = file_io.readAllStreaming(
        ctx.allocator,
        ctx.io,
        path,
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.System => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .read,
                        .subject = "spider config",
                        .path = path,
                    },
                };
            }
            return error.System;
        },
    };
    defer ctx.allocator.free(contents);
    return spider.SpiderConfig.parse(
        ctx.allocator,
        contents,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "conffile", path);
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "spider URL");
            return error.Unsupported;
        },
        else => {
            setOperationFailure(failure, "spider config");
            return error.System;
        },
    };
}

fn buildStarts(
    allocator: std.mem.Allocator,
    config: *const spider.SpiderConfig,
) error{OutOfMemory}!std.ArrayList([]const u8) {
    var starts: std.ArrayList([]const u8) = .empty;
    errdefer starts.deinit(allocator);
    for (config.urls_to_download.items) |url| {
        try starts.append(allocator, url);
    }
    return starts;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderConfError!ParseOutcome {
    const schema = tool_schemas.tool138Schema();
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
                .conffile = values.getString('f').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(138).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--conffile      spider configuration file (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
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

const harness = @import("../../test_harness.zig");
const test_fetcher = @import("spider_test_fetcher.zig");
const FakeResponse = test_fetcher.FakeResponse;
const FakeFetcher = test_fetcher.FakeFetcher;

// spec `t138_help_parses`
test "t138_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &.{},
    };
    defer fetcher.deinit();
    const output = try runSpiderConfWith(
        &t.ctx,
        &.{"--help"},
        &fetcher,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-conf") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--conffile") != null);
}

const first_url = "http://example.test/site/index.html";
const second_url = "http://example.test/site/page2.html";

// spec `t138_runs_pipeline`
test "t138_runs_pipeline" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "spider-conf-root" },
    );
    const config_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "spider.conf" },
    );
    const config_text = try t.ctx.allocator.print(
        "localrootdir = \"{s}\"\n" ++
            "urltodownload = \"{s}\"\n" ++
            "urltodownload = \"{s}\"\n" ++
            "maxrecursion = 0\n" ++
            "loglevel = 0\n" ++
            "timeoutms = 1234\n",
        .{ root, first_url, second_url },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = config_path,
        .data = config_text,
    });
    const responses = [_]FakeResponse{
        .{
            .url = first_url,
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
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &responses,
    };
    defer fetcher.deinit();

    const output = try runSpiderConfWith(
        &t.ctx,
        &.{ "-f", config_path },
        &fetcher,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), fetcher.requested.items.len);
    try std.testing.expectEqualStrings(first_url, fetcher.requested.items[0]);
    try std.testing.expectEqualStrings(second_url, fetcher.requested.items[1]);

    const index_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "index.html" },
    );
    const urllist_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "urllist.txt" },
    );
    const index_html = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        index_path,
        t.ctx.allocator,
        .limited(4096),
    );
    const urllist = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        urllist_path,
        t.ctx.allocator,
        .limited(4096),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        index_html,
        first_url,
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        index_html,
        second_url,
    ) != null);
    try std.testing.expectEqualStrings(
        first_url ++ "\tfiles/index.html\n" ++
            second_url ++ "\tfiles/page2.html\n",
        urllist,
    );
}
