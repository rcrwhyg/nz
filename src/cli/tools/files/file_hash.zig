//! 工具 219：计算文件的多算法密码学哈希（file-hash）。
//!
//! 对照 `spec/netwox/files/219.md` 与 `tools/000219.c`：算法顺序与
//! 显示开关对齐工具 22；仅当标题关且没有任何哈希开关开时，自动打开
//! 标题与全部哈希。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const HashAlg = nz_net.dat.HashAlg;

const hash_keys = [_]u8{ '2', '4', '5', 'C', 'D', 'E', 'F', 'G', 'J', 'K' };

/// 工具 219 失败。
pub const FileHashError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileHash(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileHashError![]u8 {
    const schema = tool_schemas.tool219Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileHashError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const path = values.getString('f').?;
            var show_title = values.getBool('t') orelse false;
            var selected: [HashAlg.all.len]bool = @splat(false);
            for (hash_keys, 0..) |key, index| {
                selected[index] = values.getBool(key) orelse false;
            }

            if (!show_title) {
                var any_selected = false;
                for (selected) |enabled| {
                    if (enabled) any_selected = true;
                }
                if (!any_selected) {
                    show_title = true;
                    @memset(&selected, true);
                }
            }

            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            var emitted = false;
            for (HashAlg.all, 0..) |alg, index| {
                if (!selected[index]) continue;
                if (emitted) try output.writeByte('\n');
                emitted = true;
                if (show_title) try output.print("{s}: ", .{alg.name()});

                const digest = nz_net.dat.hashFile(ctx.io, alg, path) catch |hash_error|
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
                            return FileHashError.Parse;
                        },
                    };
                const digest_hex = try nz_net.dat.hexDigest(ctx.allocator, &digest);
                defer ctx.allocator.free(digest_hex);
                try output.writeAll(digest_hex);
            }
            return output.toOwned();
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(219).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file         source filename (required)");
    try buf.writeAll("\n  -t|--title            display algorithm titles");
    try buf.writeAll("\n  -2|--disp-md2         display MD2");
    try buf.writeAll("\n  -4|--disp-md4         display MD4");
    try buf.writeAll("\n  -5|--disp-md5         display MD5");
    try buf.writeAll("\n  -C|--disp-ripemd128   display RIPEMD-128");
    try buf.writeAll("\n  -D|--disp-ripemd160   display RIPEMD-160");
    try buf.writeAll("\n  -E|--disp-sha1        display SHA-1");
    try buf.writeAll("\n  -F|--disp-sha224      display SHA-224");
    try buf.writeAll("\n  -G|--disp-sha256      display SHA-256");
    try buf.writeAll("\n  -J|--disp-sha384      display SHA-384");
    try buf.writeAll("\n  -K|--disp-sha512      display SHA-512");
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

// spec `t219_help_parses`
test "t219_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileHash(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-hash") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--disp-md5") != null);
}

// spec `t219_empty_all`
test "t219_empty_all" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileHash(&t.ctx, &.{ "-f", path }, null);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            output,
            "md5: d41d8cd98f00b204e9800998ecf8427e",
        ) != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "md2: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "sha512: ") != null);
    try std.testing.expectEqual(@as(usize, 10), std.mem.count(u8, output, "\n") + 1);
}

// spec `t219_md5_only`
test "t219_md5_only" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileHash(
        &t.ctx,
        &.{ "-f", path, "--disp-md5" },
        null,
    );
    try std.testing.expectEqualStrings(
        "d41d8cd98f00b204e9800998ecf8427e",
        output,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "md2:") == null);
}

// spec `t219_title_only_prints_nothing`
test "t219_title_only_prints_nothing" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "empty.bin");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileHash(&t.ctx, &.{ "-f", path, "-t" }, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
}

test "t219_selected_hashes_with_title" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "abc.bin");
    defer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "abc",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileHash(
        &t.ctx,
        &.{ "-f", path, "-t", "--disp-md5", "--disp-sha256" },
        null,
    );
    try std.testing.expectEqualStrings(
        "md5: 900150983cd24fb0d6963f7d28e17f72\n" ++
            "sha256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        output,
    );
}

test "t219_missing_file_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileHash(&t.ctx, &.{ "-f", path }, &failure);
    try std.testing.expectError(FileHashError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, path) != null);
}
