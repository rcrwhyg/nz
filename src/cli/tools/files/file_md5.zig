//! 工具 27：计算文件 MD5（file-md5）。
//!
//! 对照 `spec/netwox/files/027.md` 与 `tools/000027.c`：顺序读取文件，
//! 输出一行小写十六进制 MD5。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 27 失败。
pub const FileMd5Error = error{Parse} || error{OutOfMemory};

/// 工具 27 的领域结果。
pub const FileMd5Result = struct {
    /// 输入文件路径（借用 argv）。
    source: []const u8,
    /// 固定算法名。
    algorithm: []const u8,
    /// 小写十六进制 MD5 摘要（调用方 arena 持有）。
    digest_hex: []u8,
};

/// 工具 27 的模型调用结果。
pub const FileMd5Outcome = union(enum) {
    /// 计算成功。
    result: FileMd5Result,
    /// 请求的是帮助文本。
    help: []u8,
};

/// 默认入口。
pub fn runFileMd5(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileMd5Error![]u8 {
    return switch (try runFileMd5Structured(ctx, tool_arguments, failure)) {
        .result => |result| result.digest_hex,
        .help => |help| help,
    };
}

/// 解析参数并返回领域结果或帮助文本。
pub fn runFileMd5Structured(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileMd5Error!FileMd5Outcome {
    const schema = tool_schemas.tool27Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileMd5Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{
            .help = try formatHelp(ctx.allocator, help.include_advanced),
        },
        .parsed => |*values| {
            const path = values.getString('f').?;
            const digest = nz_net.dat.hashFile(ctx.io, .md5, path) catch |hash_error|
                switch (hash_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .read,
                                    .subject = "file",
                                    .path = path,
                                },
                            };
                        }
                        return FileMd5Error.Parse;
                    },
                };
            return .{
                .result = .{
                    .source = path,
                    .algorithm = "md5",
                    .digest_hex = try nz_net.dat.hexDigest(ctx.allocator, &digest),
                },
            };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(27).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file  source filename (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn writeTempFile(
    allocator: std.mem.Allocator,
    temp: *std.testing.TmpDir,
    name: []const u8,
    data: []const u8,
) ![]u8 {
    const path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
    errdefer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = data,
    });
    return path;
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t027_help_parses`
test "t027_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileMd5(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-file") != null);
}

// spec `t027_empty_md5`
test "t027_empty_md5" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "empty.bin",
        "",
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileMd5(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expectEqualStrings(
        "d41d8cd98f00b204e9800998ecf8427e",
        output,
    );
}

// spec `t027_missing_file_fails`
test "t027_missing_file_fails" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.bin" },
    );
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileMd5(&t.ctx, &.{ "-f", path }, &failure);
    try std.testing.expectError(FileMd5Error.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, path) != null);
}

test "t027_hello_md5" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "hello.txt",
        "hello",
    );
    defer std.testing.allocator.free(path);
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileMd5(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592",
        output,
    );
}
