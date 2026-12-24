//! 工具 210：限定起始目录的 Web spider（spider-dir）。
//!
//! 对照 `spec/netwox/http/210.md`、`tools/000210.c`：与 139 使用同一
//! 全流水线，但只抓取起始 URL 同目录下的链接。

const std = @import("std");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spider_common = @import("spider_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 210 失败。
pub const SpiderDirError = spider_common.Error;

/// 默认入口：真实 HTTP 抓取，限制在起始 URL 同目录。
pub fn runSpiderDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderDirError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return spider_common.formatHelp(
                ctx.allocator,
                210,
                include_advanced,
            );
        },
        .options => |options| {
            return spider_common.runReal(
                ctx,
                options,
                true,
                failure,
            );
        },
    }
}

/// 注入 fetcher 运行（测试/回放）。
pub fn runSpiderDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    fetcher: anytype,
    failure: ?*Fail,
) SpiderDirError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return spider_common.formatHelp(
                ctx.allocator,
                210,
                include_advanced,
            );
        },
        .options => |options| {
            return spider_common.execute(
                ctx,
                options,
                true,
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
) SpiderDirError!spider_common.ParseOutcome {
    const schema = tool_schemas.tool210Schema();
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

// spec `t210_help_parses`
test "t210_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &.{},
    };
    defer fetcher.deinit();
    const output = try runSpiderDirWith(
        &t.ctx,
        &.{"--help"},
        &fetcher,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--verbose") != null);
}

const start_url = "http://example.test/dir/page.html";
const inside_url = "http://example.test/dir/inside.html";
const sibling_prefix_url = "http://example.test/dir2/outside.html";
const outside_url = "http://example.test/other/outside.html";

// spec `t210_stays_in_directory`
test "t210_stays_in_directory" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "spider-dir-root" },
    );
    const responses = [_]FakeResponse{
        .{
            .url = start_url,
            .body = "<HTML><BODY>" ++
                "<A HREF=\"http://example.test/dir/inside.html\">in</A>" ++
                "<A HREF=\"http://example.test/dir2/outside.html\">prefix</A>" ++
                "<A HREF=\"http://example.test/other/outside.html\">out</A>" ++
                "</BODY></HTML>\n",
        },
        .{
            .url = inside_url,
            .body = "<HTML><BODY>inside</BODY></HTML>\n",
        },
    };
    var fetcher = FakeFetcher{
        .record_allocator = t.ctx.allocator,
        .responses = &responses,
    };
    defer fetcher.deinit();

    const output = try runSpiderDirWith(
        &t.ctx,
        &.{ "-u", start_url, "-r", root },
        &fetcher,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), fetcher.requested.items.len);
    try std.testing.expectEqualStrings(start_url, fetcher.requested.items[0]);
    try std.testing.expectEqualStrings(inside_url, fetcher.requested.items[1]);

    const outside_files = [_][]const u8{
        "outside.html",
    };
    for (outside_files) |name| {
        const path = try std.fs.path.join(
            t.ctx.allocator,
            &.{ root, "files", name },
        );
        try std.testing.expectError(
            error.FileNotFound,
            std.Io.Dir.cwd().statFile(t.ctx.io, path, .{}),
        );
    }
    const inside_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "files", "inside.html" },
    );
    _ = try std.Io.Dir.cwd().statFile(t.ctx.io, inside_path, .{});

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
        inside_url ++ "\tfiles/inside.html\n" ++
            start_url ++ "\tfiles/page.html\n",
        urllist,
    );
    _ = sibling_prefix_url;
    _ = outside_url;
}
