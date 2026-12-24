//! 工具 25：检查目录是否安全（dir-secure）。
//!
//! 对照 `spec/netwox/files/025.md` 与 `tools/000025.c`：Unix 上若目标或任一
//! 祖先目录对所有人可写，则输出 `0`，否则输出 `1`；
//! Windows 确认存在后恒为安全。

const std = @import("std");
const builtin = @import("builtin");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 25 失败。
pub const DirSecureError = error{Parse} || error{OutOfMemory};

const InspectError = error{ OutOfMemory, NotFound, System };

/// 默认入口。
pub fn runDirSecure(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DirSecureError![]u8 {
    const schema = tool_schemas.tool25Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DirSecureError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const directory = values.getString('d').?;
            const secure = inspectDirectory(
                ctx.allocator,
                ctx.io,
                directory,
            ) catch |inspect_error| switch (inspect_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotFound => {
                    if (failure) |f| {
                        f.* = .{
                            .not_found = .{
                                .subject = "directory",
                                .path = directory,
                            },
                        };
                    }
                    return DirSecureError.Parse;
                },
                error.System => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .inspect,
                                .subject = "directory",
                                .path = directory,
                            },
                        };
                    }
                    return DirSecureError.Parse;
                },
            };
            return ctx.allocator.dupe(u8, if (secure) "1\n" else "0\n");
        },
    }
}

fn inspectDirectory(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) InspectError!bool {
    if (builtin.target.os.tag == .windows) {
        _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch |stat_error|
            return mapStatError(stat_error);
        return true;
    }
    return inspectUnixDirectory(allocator, io, path);
}

fn inspectUnixDirectory(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) InspectError!bool {
    var cwd_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const cwd_len = std.Io.Dir.cwd().realPath(io, &cwd_buffer) catch
        return error.System;

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(allocator);
    if (std.fs.path.isAbsolute(path)) {
        try combined.appendSlice(allocator, path);
    } else {
        try combined.appendSlice(allocator, cwd_buffer[0..cwd_len]);
        try combined.append(allocator, '/');
        try combined.appendSlice(allocator, path);
    }

    var components: std.ArrayList([]const u8) = .empty;
    defer components.deinit(allocator);
    var iterator = std.mem.splitScalar(u8, combined.items, '/');
    while (iterator.next()) |component| {
        if (component.len == 0) continue;
        if (std.mem.eql(u8, component, ".")) continue;
        if (std.mem.eql(u8, component, "..")) {
            if (components.items.len > 0) _ = components.pop();
            continue;
        }
        try components.append(allocator, component);
    }

    if (components.items.len == 0) {
        const root = std.Io.Dir.cwd().statFile(io, "/", .{
            .follow_symlinks = false,
        }) catch |stat_error| return mapStatError(stat_error);
        return !isWorldWritable(root.permissions);
    }

    var prefix: std.ArrayList(u8) = .empty;
    defer prefix.deinit(allocator);
    for (components.items, 0..) |component, index| {
        try prefix.append(allocator, '/');
        try prefix.appendSlice(allocator, component);
        const stat = std.Io.Dir.cwd().statFile(io, prefix.items, .{
            .follow_symlinks = false,
        }) catch |stat_error| return mapStatError(stat_error);
        const is_last = index + 1 == components.items.len;
        switch (stat.kind) {
            .directory => {
                if (isWorldWritable(stat.permissions)) return false;
            },
            .sym_link => {
                // 原版对符号链接只检查所有者信任；
                // 当前元数据无 uid，沿用可信假设。
                if (is_last) return true;
            },
            else => return false,
        }
    }
    return true;
}

fn isWorldWritable(permissions: std.Io.File.Permissions) bool {
    return (permissions.toMode() & 0o002) != 0;
}

fn mapStatError(stat_error: anyerror) InspectError {
    return switch (stat_error) {
        error.FileNotFound, error.NotDir => error.NotFound,
        else => error.System,
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(25).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--dir  directory to test (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn createTestDirectory(
    dir: std.Io.Dir,
    io: std.Io,
    name: []const u8,
    mode: std.posix.mode_t,
) !void {
    if (builtin.target.os.tag == .windows) {
        try dir.createDir(io, name, .default_dir);
    } else {
        try dir.createDir(io, name, std.Io.File.Permissions.fromMode(mode));
        try dir.setFilePermissions(io, name, std.Io.File.Permissions.fromMode(mode), .{});
    }
}

fn tempChildPath(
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

// spec `t025_help_parses`
test "t025_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDirSecure(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dir-secure") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dir") != null);
}

// spec `t025_private_dir_is_secure`
test "t025_private_dir_is_secure" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    try createTestDirectory(temp.dir, io, "private", 0o700);
    const path = try tempChildPath(std.testing.allocator, &temp, "private");
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDirSecure(&t.ctx, &.{ "-d", path }, null);
    try std.testing.expectEqualStrings("1\n", output);
}

// spec `t025_world_writable_unix`
test "t025_world_writable_unix" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    try createTestDirectory(temp.dir, io, "world", 0o700);
    if (builtin.target.os.tag != .windows) {
        try temp.dir.setFilePermissions(
            io,
            "world",
            std.Io.File.Permissions.fromMode(0o777),
            .{},
        );
    }
    const path = try tempChildPath(std.testing.allocator, &temp, "world");
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDirSecure(&t.ctx, &.{ "-d", path }, null);
    if (builtin.target.os.tag == .windows) {
        try std.testing.expectEqualStrings("1\n", output);
    } else {
        try std.testing.expectEqualStrings("0\n", output);
    }
}

// spec `t025_missing_dir_fails`
test "t025_missing_dir_fails" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try tempChildPath(std.testing.allocator, &temp, "missing");
    defer std.testing.allocator.free(path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runDirSecure(&t.ctx, &.{ "-d", path }, &failure);
    try std.testing.expectError(DirSecureError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, path) != null);
}

test "t025_world_writable_ancestor_is_insecure" {
    if (builtin.target.os.tag == .windows) return;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    try createTestDirectory(temp.dir, io, "outer", 0o700);
    try temp.dir.setFilePermissions(
        io,
        "outer",
        std.Io.File.Permissions.fromMode(0o777),
        .{},
    );
    const outer = try temp.dir.openDir(io, "outer", .{});
    defer outer.close(io);
    try createTestDirectory(outer, io, "inner", 0o700);

    const path = try tempChildPath(std.testing.allocator, &temp, "outer/inner");
    defer std.testing.allocator.free(path);
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDirSecure(&t.ctx, &.{ "-d", path }, null);
    try std.testing.expectEqualStrings("0\n", output);
}

test "t025_non_directory_is_insecure" {
    if (builtin.target.os.tag == .windows) return;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const file = try temp.dir.createFile(io, "plain-file", .{});
    file.close(io);
    const path = try tempChildPath(std.testing.allocator, &temp, "plain-file");
    defer std.testing.allocator.free(path);
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDirSecure(&t.ctx, &.{ "-d", path }, null);
    try std.testing.expectEqualStrings("0\n", output);
}
