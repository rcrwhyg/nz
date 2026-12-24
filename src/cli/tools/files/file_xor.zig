//! 工具 127：用口令派生的 XOR 密钥流变换文件（file-xor）。
//!
//! 对照 `spec/netwox/files/127.md` 与 `tools/000127.c`：同一口令再运行一次
//! 即还原原文；算法仅作兼容性实现，不提供安全加密保证。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const file_io = @import("../common/file_io.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 127 失败。
pub const FileXorError = error{Parse} || error{OutOfMemory};

/// 默认入口。
pub fn runFileXor(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FileXorError![]u8 {
    const schema = tool_schemas.tool127Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FileXorError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const password = values.getString('p').?;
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
                                .subject = "source file",
                                .path = source_path,
                            },
                        };
                    }
                    return FileXorError.Parse;
                },
            };
            defer ctx.allocator.free(contents);

            const key = try nz_net.dat.xor.deriveKey(ctx.allocator, password, 0);
            defer ctx.allocator.free(key);
            var cipher = nz_net.dat.xor.Cipher.init(
                ctx.allocator,
                key,
            ) catch |cipher_error| switch (cipher_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| f.* = .{ .invalid_argument = "xor key" };
                    return FileXorError.Parse;
                },
            };
            defer cipher.deinit(ctx.allocator);
            cipher.apply(contents);

            file_io.writeAllAtomic(
                ctx.io,
                destination_path,
                contents,
            ) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .write,
                            .subject = "destination file",
                            .path = destination_path,
                        },
                    };
                }
                return FileXorError.Parse;
            };
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(127).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -p|--password  password (required)");
    try buf.writeAll("\n  -i|--src-file  source filename (required)");
    try buf.writeAll("\n  -o|--dst-file  destination filename (required)");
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

// spec `t127_help_parses`
test "t127_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runFileXor(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "file-xor") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
}

// spec `t127_roundtrip`
test "t127_roundtrip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.bin");
    defer allocator.free(source_path);
    const cipher_path = try tempPath(allocator, &temp, "cipher.bin");
    defer allocator.free(cipher_path);
    const restored_path = try tempPath(allocator, &temp, "restored.bin");
    defer allocator.free(restored_path);

    var payload: [2050]u8 = undefined;
    for (&payload, 0..) |*byte, index| {
        byte.* = @truncate(index * 53 + 7);
    }
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = &payload,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "secret", "-i", source_path, "-o", cipher_path },
        null,
    );
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "secret", "-i", cipher_path, "-o", restored_path },
        null,
    );
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        restored_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualSlices(u8, &payload, restored);
}

// spec `t127_wrong_password_differs`
test "t127_wrong_password_differs" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "source.bin");
    defer allocator.free(source_path);
    const cipher_path = try tempPath(allocator, &temp, "cipher.bin");
    defer allocator.free(cipher_path);
    const wrong_path = try tempPath(allocator, &temp, "wrong.bin");
    defer allocator.free(wrong_path);
    const payload = "known plaintext bytes";
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = payload,
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "right", "-i", source_path, "-o", cipher_path },
        null,
    );
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "wrong", "-i", cipher_path, "-o", wrong_path },
        null,
    );
    const wrong = try std.Io.Dir.cwd().readFileAlloc(
        io,
        wrong_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(wrong);
    try std.testing.expect(!std.mem.eql(u8, payload, wrong));
}

test "t127_empty_password_roundtrips" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "empty-password.bin");
    defer allocator.free(source_path);
    const cipher_path = try tempPath(allocator, &temp, "empty-password.cipher");
    defer allocator.free(cipher_path);
    const restored_path = try tempPath(allocator, &temp, "empty-password.out");
    defer allocator.free(restored_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "abc",
    });

    const t = try harness.TestHarness.init();
    defer t.deinit();
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "", "-i", source_path, "-o", cipher_path },
        null,
    );
    _ = try runFileXor(
        &t.ctx,
        &.{ "-p", "", "-i", cipher_path, "-o", restored_path },
        null,
    );
    const restored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        restored_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(restored);
    try std.testing.expectEqualStrings("abc", restored);
}

test "t127_missing_source_fails" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const source_path = try tempPath(allocator, &temp, "missing.bin");
    defer allocator.free(source_path);
    const destination_path = try tempPath(allocator, &temp, "missing.xor");
    defer allocator.free(destination_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runFileXor(
        &t.ctx,
        &.{ "-p", "secret", "-i", source_path, "-o", destination_path },
        &failure,
    );
    try std.testing.expectError(FileXorError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, source_path) != null);
}
