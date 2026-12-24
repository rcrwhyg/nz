//! 工具 137：写出工具 138 使用的 spider 配置样例。
//!
//! 对照 `spec/netwox/http/137.md` 与 `tools/000137.c`：离线生成完整样例
//! 配置文件；用户需手动编辑后交给 spider 工具使用。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 137 失败。
pub const SpiderConfSampleError = error{
    /// 参数解析或文件写入失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runSpiderConfSample(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpiderConfSampleError![]u8 {
    const schema = tool_schemas.tool137Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpiderConfSampleError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const output_path = values.getString('f').?;
            const sample = try nz_net.net.SpiderConfig.writeSample(ctx.allocator);
            defer ctx.allocator.free(sample);
            file_io.writeAll(ctx.io, output_path, sample) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .write,
                            .subject = "configuration file",
                            .path = output_path,
                        },
                    };
                }
                return SpiderConfSampleError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(137).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--conffile  configuration file (required)");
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

// spec `t137_help_parses`
test "t137_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runSpiderConfSample(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spider-conf-sample") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--conffile") != null);
}

// spec `t137_writes_sample_conf`
test "t137_writes_sample_conf" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "spider.conf");
    defer allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runSpiderConfSample(&t.ctx, &.{ "--conffile", path }, null);
    const written = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);

    const expected = try nz_net.net.SpiderConfig.writeSample(allocator);
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, written);
    try std.testing.expect(std.mem.indexOf(u8, written, "acl = \"begin\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "  text/html = \"html,htm\"\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, written, "\n\n"));
}

test "t137_write_failure_reports_path" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const missing_dir_path = try tempPath(allocator, &temp, "missing-dir/spider.conf");
    defer allocator.free(missing_dir_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runSpiderConfSample(
        &t.ctx,
        &.{ "-f", missing_dir_path },
        &failure,
    );
    try std.testing.expectError(SpiderConfSampleError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, missing_dir_path) != null);
}
