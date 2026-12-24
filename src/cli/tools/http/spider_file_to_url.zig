//! 工具 211：用 spider 配置把本地镜像文件名映射回原 URL。
//!
//! 对照 `spec/netwox/http/211.md` 与 `tools/000211.c`：读取配置中的
//! `localrootdir`，查询该目录下 `urllist.txt` 的 `url<TAB>local` 表。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 211 失败。
pub const SpiderFileToUrlError = error{
    /// 参数解析、配置读取或映射失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runSpiderFileToUrl(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderFileToUrlError![]u8 {
    const schema = tool_schemas.tool211Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpiderFileToUrlError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const conffile_path = values.getString('c').?;
            const local_filename = values.getString('f').?;

            const config_contents = file_io.readAllStreaming(
                ctx.allocator,
                ctx.io,
                conffile_path,
            ) catch |read_error| switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.System => {
                    setReadFailure(failure, "configuration file", conffile_path);
                    return SpiderFileToUrlError.Parse;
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
                    return SpiderFileToUrlError.Parse;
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
                    return SpiderFileToUrlError.Parse;
                },
            };
            defer ctx.allocator.free(urllist_contents);

            const found = nz_net.net.spider.localToUrl(
                urllist_contents,
                local_filename,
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
                    return SpiderFileToUrlError.Parse;
                },
            };
            if (found) |url| return ctx.allocator.dupe(u8, url);

            if (failure) |f| {
                f.* = .{
                    .not_found = .{
                        .subject = "local filename",
                        .path = local_filename,
                    },
                };
            }
            return SpiderFileToUrlError.Parse;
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
    const meta = tool_schemas.textMetaForTool(211).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -c|--conffile  spider configuration file (required)");
    try buf.writeAll("\n  -f|--filename  local filename to convert (required)");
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

// spec `t211_help_parses`
test "t211_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runSpiderFileToUrl(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-file-to-url") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--conffile") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--filename") != null);
}

// spec `t211_local_to_url`
test "t211_local_to_url" {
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
    const output = try runSpiderFileToUrl(
        &t.ctx,
        &.{ "--conffile", config_path, "--filename", "files/02/f.html" },
        null,
    );
    try std.testing.expectEqualStrings("http://s/f.php", output);
}

test "t211_missing_mapping_fails_with_filename" {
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
    const result = runSpiderFileToUrl(
        &t.ctx,
        &.{ "-c", config_path, "-f", "files/missing.html" },
        &failure,
    );
    try std.testing.expectError(SpiderFileToUrlError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "files/missing.html") != null);
}

test "t211_missing_url_list_reports_path" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root_dir = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root_dir);
    const config_path = try tempPath(allocator, &temp, "spider.conf");
    defer allocator.free(config_path);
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
    const result = runSpiderFileToUrl(
        &t.ctx,
        &.{ "-c", config_path, "-f", "files/02/f.html" },
        &failure,
    );
    try std.testing.expectError(SpiderFileToUrlError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "URL list") != null);
}
