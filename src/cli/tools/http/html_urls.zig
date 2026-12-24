//! 工具 134：从 HTML 文件中提取 URL/URI（html-urls）。
//!
//! 对照 `spec/netwox/http/134.md` 与 `tools/000134.c`：读取 HTML 中的
//! netwox 白名单链接属性；五类 scheme display 开关任一开启时只输出所选
//! 类别，全部未开启则输出全部。文件处理完全离线。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 134 失败。
pub const HtmlUrlsError = error{
    /// 参数解析、文件读取或 HTML 处理失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runHtmlUrls(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HtmlUrlsError![]u8 {
    const schema = tool_schemas.tool134Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return HtmlUrlsError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('f').?;
            const contents = file_io.readAllStreaming(
                ctx.allocator,
                ctx.io,
                source_path,
            ) catch |read_error| switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.System => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .read,
                                .subject = "HTML file",
                                .path = source_path,
                            },
                        };
                    }
                    return HtmlUrlsError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            var extracted = nz_net.dat.html.extractUrls(
                ctx.allocator,
                contents,
            ) catch |extract_error| switch (extract_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| f.* = .{ .operation_failed = "parse HTML" };
                    return HtmlUrlsError.Parse;
                },
            };
            defer extracted.deinit(ctx.allocator);

            const show_http = values.getBool('h') orelse false;
            const show_https = values.getBool('s') orelse false;
            const show_ftp = values.getBool('t') orelse false;
            const show_none = values.getBool('n') orelse false;
            const show_unknown = values.getBool('u') orelse false;
            const show_all = !(show_http or show_https or show_ftp or
                show_none or show_unknown);

            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            for (extracted.items) |item| {
                const display = if (show_all)
                    true
                else switch (nz_net.dat.url.decodeScheme(item.value).scheme) {
                    .http => show_http,
                    .https => show_https,
                    .ftp => show_ftp,
                    .none => show_none,
                    .unknown => show_unknown,
                };
                if (!display) continue;
                try output.writeAll(item.value);
                try output.writeByte('\n');
            }
            return output.toOwned();
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(134).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--filename        HTML file (required)");
    try buf.writeAll("\n  -h|--display-http    display http:// uris");
    try buf.writeAll("\n  -s|--display-https   display https:// uris");
    try buf.writeAll("\n  -t|--display-ftp     display ftp:// uris");
    try buf.writeAll("\n  -n|--display-none    display local uris");
    try buf.writeAll("\n  -u|--display-unknown display unknown uris");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn tempPath(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
) ![]u8 {
    return std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

const mixed_scheme_html =
    \\<a href="http://example.test/a">http</a>
    \\<img src="https://example.test/b.png">
    \\<a href="ftp://files.example/c">ftp</a>
    \\<a href="/local/d">local</a>
    \\<a href="mailto:user@example.test">unknown</a>
;

// spec `t134_help_parses`
test "t134_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "html-urls") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--filename") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display-http") != null);
}

// spec `t134_all_when_no_filter`
test "t134_all_when_no_filter" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "all.html");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = mixed_scheme_html,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(&t.ctx, &.{ "--filename", path }, null);
    try std.testing.expectEqualStrings(
        "http://example.test/a\n" ++
            "https://example.test/b.png\n" ++
            "ftp://files.example/c\n" ++
            "/local/d\n" ++
            "mailto:user@example.test\n",
        output,
    );
}

// spec `t134_filter_http_only`
test "t134_filter_http_only" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "filter.html");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = mixed_scheme_html,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(&t.ctx, &.{ "-f", path, "-h" }, null);
    try std.testing.expectEqualStrings("http://example.test/a\n", output);
}

test "t134_filters_can_select_multiple_classes" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "union.html");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = mixed_scheme_html,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(
        &t.ctx,
        &.{ "-f", path, "--display-https", "--display-none", "--display-unknown" },
        null,
    );
    try std.testing.expectEqualStrings(
        "https://example.test/b.png\n/local/d\nmailto:user@example.test\n",
        output,
    );
}

test "t134_decodes_entities_and_skips_script_style" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "decode.html");
    defer allocator.free(path);
    const html =
        "<a href=\" \t\nhttp://example.test/?a=1&amp;b=&#50;\r\n \"></a>\n" ++
        "<script src=\"http://ignored.example/script\"></script>\n" ++
        "<style><a href=\"http://ignored.example/style\"></a></style>\n" ++
        "<img alt=\"x>y\" src=\"https://example.test/i.png\">\n";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = html,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expectEqualStrings(
        "http://example.test/?a=1&b=2\nhttps://example.test/i.png\n",
        output,
    );
}

test "t134_empty_file_has_empty_output" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "empty.html");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUrls(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}

test "t134_missing_file_fails_with_path" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "missing.html");
    defer allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runHtmlUrls(&t.ctx, &.{ "-f", path }, &failure);
    try std.testing.expectError(HtmlUrlsError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, path) != null);
}
