//! 工具 222：删除 HTML 中指向本地/未知 scheme 的链接标签。
//!
//! 对照 `spec/netwox/http/222.md` 与 `tools/000222.c`：删除触发项的整个
//! 开始标签，保留 http/https/ftp 与页内 `#` 锚点；完全离线。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 222 失败。
pub const HtmlUnlinkLocalError = error{
    /// 参数解析或文件读写失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runHtmlUnlinkLocal(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HtmlUnlinkLocalError![]u8 {
    const schema = tool_schemas.tool222Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return HtmlUnlinkLocalError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const source_path = values.getString('i').?;
            const destination_path = values.getString('o').?;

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
                    return HtmlUnlinkLocalError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const rewritten = nz_net.dat.html.unlinkLocal(
                ctx.allocator,
                contents,
            ) catch |rewrite_error| switch (rewrite_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| f.* = .{ .operation_failed = "rewrite HTML" };
                    return HtmlUnlinkLocalError.Parse;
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
                return HtmlUnlinkLocalError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(222).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--src-file  input HTML file (required)");
    try buf.writeAll("\n  -o|--dst-file  output HTML file (required)");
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

// spec `t222_help_parses`
test "t222_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runHtmlUnlinkLocal(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "html-unlink-local") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-file") != null);
}

// spec `t222_suppresses_local_links`
test "t222_suppresses_local_links" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.html");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "cleaned.html");
    defer allocator.free(destination_path);

    const source =
        "<a href=\"http://s/\">keep</a>" ++
        "<img src=\"mailto:a@a\">" ++
        "<img src=\"dir/file\">" ++
        "<img src=\"//host/file\">" ++
        "<a href=\"#anchor\">anchor</a>";
    const expected =
        "<a href=\"http://s/\">keep</a>" ++
        "<a href=\"#anchor\">anchor</a>";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = source,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runHtmlUnlinkLocal(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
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

test "t222_rewrites_kept_remote_value_with_numeric_entities" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "remote.html");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "remote-out.html");
    defer allocator.free(destination_path);

    const source = "<a href='http://s/?a=1&amp;b=2'>x</a>";
    const expected = "<a href=\"http://s/?a=1&#38;b=2\">x</a>";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = source_path,
        .data = source,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runHtmlUnlinkLocal(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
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

test "t222_missing_source_fails_with_path" {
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
    const result = runHtmlUnlinkLocal(
        &t.ctx,
        &.{ "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(HtmlUnlinkLocalError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
