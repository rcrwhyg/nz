//! 工具 212：用 spider 配置把原 URL 映射为本地镜像文件名。
//!
//! 对照 `spec/netwox/http/212.md` 与 `tools/000212.c`：读取配置中的
//! `localrootdir`，查询该目录下 `urllist.txt` 的 `url<TAB>local` 表。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 212 失败。
pub const SpiderUrlToFileError = error{
    /// 参数解析、配置读取或映射失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runSpiderUrlToFile(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderUrlToFileError![]u8 {
    const schema = tool_schemas.tool212Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpiderUrlToFileError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const conffile_path = values.getString('c').?;
            const url = values.getString('u').?;

            const config_contents = file_io.readAllStreaming(
                ctx.allocator,
                ctx.io,
                conffile_path,
            ) catch |read_error| switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.System => {
                    setReadFailure(failure, "configuration file", conffile_path);
                    return SpiderUrlToFileError.Parse;
                },
            };
            defer ctx.allocator.free(config_contents);

            var config = nz_net.net.SpiderConfig.parse(
                ctx.allocator,
                config_contents,
            ) catch |config_error| switch (config_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "configuration file",
                                .value = conffile_path,
                            },
                        };
                    }
                    return SpiderUrlToFileError.Parse;
                },
            };
            defer config.deinit(ctx.allocator);

            const urllist_path = try config.urllistPath(ctx.allocator);
            defer ctx.allocator.free(urllist_path);
            const urllist_contents = file_io.readAllStreaming(
                ctx.allocator,
                ctx.io,
                urllist_path,
            ) catch |read_error| switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.System => {
                    setReadFailure(failure, "URL list", urllist_path);
                    return SpiderUrlToFileError.Parse;
                },
            };
            defer ctx.allocator.free(urllist_contents);

            const found = nz_net.net.spider.urlToLocal(
                urllist_contents,
                url,
            ) catch |lookup_error| switch (lookup_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "URL list",
                                .value = urllist_path,
                            },
                        };
                    }
                    return SpiderUrlToFileError.Parse;
                },
            };
            if (found) |local_filename| {
                return ctx.allocator.dupe(u8, local_filename);
            }

            if (failure) |f| {
                f.* = .{
                    .not_found = .{
                        .subject = "URL",
                        .path = url,
                    },
                };
            }
            return SpiderUrlToFileError.Parse;
        },
    }
}

fn setReadFailure(failure: ?*Fail, subject: []const u8, path: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .read,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(212).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -c|--conffile  spider configuration file (required)");
    try buf.writeAll("\n  -u|--url       URL to convert (required)");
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

// spec `t212_help_parses`
test "t212_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runSpiderUrlToFile(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-url-to-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--conffile") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--url") != null);
}

// spec `t212_url_to_local`
test "t212_url_to_local" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root_dir = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root_dir);
    const urllist_path = try std.fs.path.join(
        allocator,
        &.{ root_dir, "urllist.txt" },
    );
    defer allocator.free(urllist_path);
    const config_path = try tempPath(allocator, &temp, "spider.conf");
    defer allocator.free(config_path);

    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = urllist_path,
        .data = "http://s/f.php\tfiles/02/f.html\n",
    });
    const config_text = try allocator.print(
        "localrootdir = \"{s}\"\n",
        .{root_dir},
    );
    defer allocator.free(config_text);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = config_path,
        .data = config_text,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runSpiderUrlToFile(
        &t.ctx,
        &.{ "--conffile", config_path, "--url", "http://s/f.php" },
        null,
    );
    try std.testing.expectEqualStrings("files/02/f.html", output);
}

test "t212_missing_mapping_fails_with_url" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root_dir = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root_dir);
    const urllist_path = try std.fs.path.join(
        allocator,
        &.{ root_dir, "urllist.txt" },
    );
    defer allocator.free(urllist_path);
    const config_path = try tempPath(allocator, &temp, "spider.conf");
    defer allocator.free(config_path);

    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = urllist_path,
        .data = "http://s/f.php\tfiles/02/f.html\n",
    });
    const config_text = try allocator.print(
        "localrootdir = \"{s}\"\n",
        .{root_dir},
    );
    defer allocator.free(config_text);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = config_path,
        .data = config_text,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runSpiderUrlToFile(
        &t.ctx,
        &.{ "-c", config_path, "-u", "http://s/missing" },
        &failure,
    );
    try std.testing.expectError(SpiderUrlToFileError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "http://s/missing") != null);
}
