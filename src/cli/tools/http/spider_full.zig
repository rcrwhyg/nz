//! 工具 139：全递归 Web spider（spider-full）。
//!
//! 对照 `spec/netwox/http/139.md`、`tools/000139.c` 与
//! `modules/webspider/`：抓取起点 URL 并可递归下载 HTML 中链接。

const std = @import("std");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spider_common = @import("spider_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 139 失败。
pub const SpiderFullError = spider_common.Error;

/// 默认入口：真实 HTTP 抓取。
pub fn runSpiderFull(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderFullError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return spider_common.formatHelp(
                ctx.allocator,
                139,
                include_advanced,
            );
        },
        .options => |options| {
            return spider_common.runReal(
                ctx,
                options,
                false,
                failure,
            );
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
            return spider_common.formatHelp(
                ctx.allocator,
                139,
                include_advanced,
            );
        },
        .options => |options| {
            return spider_common.execute(
                ctx,
                options,
                false,
                fetcher,
                failure,
            );
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderFullError!spider_common.ParseOutcome {
    const schema = tool_schemas.tool139Schema();
    return spider_common.parseOptions(
        ctx,
        &schema,
        tool_arguments,
        failure,
    );
}

const harness = @import("../../test_harness.zig");
const test_fetcher = @import("spider_test_fetcher.zig");
const FakeResponse = test_fetcher.FakeResponse;
const FakeFetcher = test_fetcher.FakeFetcher;

// spec `t139_help_parses`
test "t139_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &.{},
    };
    defer fetcher.deinit();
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
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &responses,
    };
    defer fetcher.deinit();

    const output = try runSpiderFullWith(
        &t.ctx,
        &.{ "-u", start_url, "-r", root },
        &fetcher,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), fetcher.requested.items.len);
    try std.testing.expectEqualStrings(start_url, fetcher.requested.items[0]);
    try std.testing.expectEqualStrings(second_url, fetcher.requested.items[1]);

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
