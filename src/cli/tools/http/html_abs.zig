//! 工具 135：把 HTML 文件中的 URL/URI 转为绝对 URL（html-abs）。
//!
//! 对照 `spec/netwox/http/135.md` 与 `tools/000135.c`：按 `--url` 页面地址
//! 解析相对链接，处理 `<base href>` 与 `meta refresh`，写出新 HTML 文件。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 135 失败。
pub const HtmlAbsError = error{
    /// 参数解析或文件读写失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runHtmlAbs(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HtmlAbsError![]u8 {
    const schema = tool_schemas.tool135Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return HtmlAbsError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('i').?;
            const destination_path = values.getString('o').?;
            const page_url = values.getString('u').?;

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
                                .subject = "source HTML file",
                                .path = source_path,
                            },
                        };
                    }
                    return HtmlAbsError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const rewritten = nz_net.dat.html.makeAbsolute(
                ctx.allocator,
                contents,
                page_url,
            ) catch |rewrite_error| switch (rewrite_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| f.* = .{ .operation_failed = "rewrite HTML" };
                    return HtmlAbsError.Parse;
                },
            };
            defer ctx.allocator.free(rewritten);

            file_io.writeAll(
                ctx.io,
                destination_path,
                rewritten,
            ) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .write,
                            .subject = "destination HTML file",
                            .path = destination_path,
                        },
                    };
                }
                return HtmlAbsError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(135).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  input HTML file (required)");
    try buf.writeAll("\n  -o|--dst-file  output HTML file (required)");
    try buf.writeAll("\n  -u|--url       absolute URL of file (required)");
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

// spec `t135_help_parses`
test "t135_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlAbs(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "html-abs") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--url") != null);
}

// spec `t135_makes_absolute_links`
test "t135_makes_absolute_links" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.html");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "absolute.html");
    defer allocator.free(destination_path);

    const source =
        "<a href=\"../S/img.png\">x</a>\n" ++
        "<img src='c.png'>\n" ++
        "<a href=\"/root\">r</a>";
    const expected =
        "<a href=\"http://example.com/S/img.png\">x</a>\n" ++
        "<img src=\"http://example.com/R/c.png\">\n" ++
        "<a href=\"http://example.com/root\">r</a>";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = source,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runHtmlAbs(
        &t.ctx,
        &.{
            "-i",
            source_path,
            "-o",
            destination_path,
            "-u",
            "http://example.com/R/index.html",
        },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings(expected, written);
}

test "t135_removes_base_href_and_rewrites_meta_refresh" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "base.html");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "base-out.html");
    defer allocator.free(destination_path);

    const source =
        "<base href=\"http://cdn.example/Dir/\">\n" ++
        "<img src=\"logo.png\">\n" ++
        "<meta http-equiv=\"refresh\" content=\"0;url=next.html\">";
    const expected =
        "\n<img src=\"http://cdn.example/Dir/logo.png\">\n" ++
        "<meta http-equiv=\"refresh\" content=\"0;url=http://cdn.example/Dir/next.html\">";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = source,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runHtmlAbs(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path, "-u", "http://srv/R/page.html" },
        null,
    );
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        destination_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings(expected, written);
}

test "t135_missing_source_fails_with_path" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.html");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "out.html");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runHtmlAbs(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path, "-u", "http://srv/R/" },
        &failure,
    );
    try std.testing.expectError(HtmlAbsError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
