//! 工具 20：在 record 整包字节中搜索模式（record-grep）。
//!
//! 对照 `spec/netwox/record/020.md` 与 `tools/000020.c`：支持原始字符串、
//! mixed 解码后字符串和字节级正则子集；默认不区分大小写，正则模式匹配前
//! 把包内 NUL 替换为空格。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const RecordEncode = nz_net.sys.RecordEncode;
const RecordReader = nz_net.sys.RecordReader;
const RecordWriter = nz_net.sys.RecordWriter;

/// 工具 20 失败。
pub const RecordGrepError = error{
    /// 参数解析失败。
    Parse,
    /// record 文件读写失败。
    Record,
} || error{OutOfMemory};

const Mode = enum { string, mixed, regexp };

const Options = struct {
    source_path: []const u8,
    destination_path: []const u8,
    encoding: RecordEncode,
    pattern: []const u8,
    case_sensitive: bool,
    mode: Mode,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口。
pub fn runRecordGrep(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordGrepError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            switch (options.mode) {
                .string => try grepRecord(ctx, options, options.pattern, null, failure),
                .mixed => {
                    const decoded = nz_net.dat.decodeInput(ctx.allocator, options.pattern, .mixed) catch |e| switch (e) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            if (failure) |f| f.* = .{ .invalid_argument = "mixed pattern" };
                            return RecordGrepError.Parse;
                        },
                    };
                    defer ctx.allocator.free(decoded);
                    try grepRecord(ctx, options, decoded, null, failure);
                },
                .regexp => {
                    var regex = nz_net.dat.Regex.compile(
                        ctx.allocator,
                        options.pattern,
                        options.case_sensitive,
                    ) catch |e| switch (e) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            if (failure) |f| {
                                f.* = .{
                                    .invalid_value = .{
                                        .field = "regexp",
                                        .value = options.pattern,
                                    },
                                };
                            }
                            return RecordGrepError.Parse;
                        },
                    };
                    defer regex.deinit();
                    try grepRecord(ctx, options, "", &regex, failure);
                },
            }
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) RecordGrepError!ParseOutcome {
    const schema = tool_schemas.tool20Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RecordGrepError.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const encoding_text = values.getString('r') orelse "bin";
            const encoding = RecordEncode.parse(encoding_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "recordencode",
                            .value = encoding_text,
                        },
                    };
                }
                return RecordGrepError.Parse;
            };
            const search_options = [_]struct { key: u8, mode: Mode }{
                .{ .key = 'S', .mode = .string },
                .{ .key = 'M', .mode = .mixed },
                .{ .key = 'R', .mode = .regexp },
            };
            var selected_mode: ?Mode = null;
            var selected: u8 = 0;
            for (search_options) |option| {
                if (!values.isset(option.key)) continue;
                if (!(values.getBool(option.key) orelse false)) continue;
                selected_mode = option.mode;
                selected += 1;
            }
            if (selected > 1) {
                if (failure) |f| f.* = .{ .conflict = "search options" };
                return RecordGrepError.Parse;
            }
            if (selected == 0) {
                if (!values.isset('S') and
                    (values.getBool('S') orelse false))
                {
                    selected_mode = .string;
                } else {
                    if (failure) |f| {
                        f.* = .{ .invalid_argument = "one search mode" };
                    }
                    return RecordGrepError.Parse;
                }
            }
            return .{ .options = .{
                .source_path = values.getString('f').?,
                .destination_path = values.getString('F').?,
                .encoding = encoding,
                .pattern = values.getString('p').?,
                .case_sensitive = values.getBool('c') orelse false,
                .mode = selected_mode.?,
            } };
        },
    }
}

fn grepRecord(
    ctx: *RunCtx,
    options: Options,
    needle: []const u8,
    regexp: ?*const nz_net.dat.Regex,
    failure: ?*Fail,
) RecordGrepError!void {
    var reader = RecordReader.open(ctx.io, ctx.allocator, options.source_path, .mixed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "input record",
                        .path = options.source_path,
                    },
                };
            }
            return RecordGrepError.Record;
        },
    };
    defer reader.close();

    var writer = RecordWriter.open(
        ctx.io,
        ctx.allocator,
        options.destination_path,
        options.encoding,
        false,
    ) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .open,
                        .subject = "output record",
                        .path = options.destination_path,
                    },
                };
            }
            return RecordGrepError.Record;
        },
    };
    defer writer.close();

    while (true) {
        const packet = reader.next() catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .read,
                            .subject = "input record",
                            .path = options.source_path,
                        },
                    };
                }
                return RecordGrepError.Record;
            },
        } orelse break;

        const matched = if (regexp) |regex| blk: {
            const sanitized = ctx.allocator.dupe(u8, packet) catch return error.OutOfMemory;
            defer ctx.allocator.free(sanitized);
            for (sanitized) |*byte| {
                if (byte.* == 0) byte.* = ' ';
            }
            break :blk try regex.search(sanitized);
        } else containsBytes(packet, needle, options.case_sensitive);

        if (matched) {
            writer.write(packet) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .write,
                                .subject = "output record",
                                .path = options.destination_path,
                            },
                        };
                    }
                    return RecordGrepError.Record;
                },
            };
        }
    }
}

fn containsBytes(haystack: []const u8, needle: []const u8, case_sensitive: bool) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var start: usize = 0;
    while (start + needle.len <= haystack.len) : (start += 1) {
        const window = haystack[start..][0..needle.len];
        if (case_sensitive) {
            if (std.mem.eql(u8, window, needle)) return true;
        } else {
            var matched = true;
            for (window, needle) |left, right| {
                if (std.ascii.toLower(left) != std.ascii.toLower(right)) {
                    matched = false;
                    break;
                }
            }
            if (matched) return true;
        }
    }
    return false;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(20).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -f|--src-file      input record file (required)");
    try buf.writeAll("\n  -F|--dst-file      output record file (required)");
    try buf.writeAll("\n  -r|--recordencode  encoding type for output record (default: bin)");
    try buf.writeAll("\n  -p|--pattern       searched pattern (required)");
    try buf.writeAll("\n  -c|--case          case sensitive (default: off)");
    try buf.writeAll("\n  -S|--string        search string (default)");
    try buf.writeAll("\n  -M|--mixed         search mixed string");
    try buf.writeAll("\n  -R|--regexp        search regular expression");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-grep-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writeRecord(ctx: *RunCtx, path: []const u8, packets: []const []const u8) !void {
    var writer = try RecordWriter.open(ctx.io, ctx.allocator, path, .bin, false);
    defer writer.close();
    for (packets) |packet| try writer.write(packet);
}

fn expectOutput(ctx: *RunCtx, path: []const u8, expected: []const []const u8) !void {
    var reader = try RecordReader.open(ctx.io, ctx.allocator, path, null);
    defer reader.close();
    for (expected) |packet| {
        try std.testing.expectEqualStrings(packet, (try reader.next()).?);
    }
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// spec `t020_help_parses`
test "t020_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runRecordGrep(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "record-grep") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "pattern") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "regexp") != null);
}

// spec `t020_string_http`
test "t020_string_http" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "GET / HTTP/1.1", "hello" };
    try writeRecord(&t.ctx, source_path, &packets);

    _ = try runRecordGrep(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-p", "HTTP" }, null);
    try expectOutput(&t.ctx, destination_path, &.{packets[0]});
}

// spec `t020_case_off_matches_http`
test "t020_case_off_matches_http" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "HTTP/1.1", "hxxp" };
    try writeRecord(&t.ctx, source_path, &packets);

    _ = try runRecordGrep(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-p", "http" }, null);
    try expectOutput(&t.ctx, destination_path, &.{packets[0]});
}

// spec `t020_mixed_tab`
test "t020_mixed_tab" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "A\tB", "A B" };
    try writeRecord(&t.ctx, source_path, &packets);

    _ = try runRecordGrep(
        &t.ctx,
        &.{ "-f", source_path, "-F", destination_path, "-M", "-p", "'A' 09 'B'" },
        null,
    );
    try expectOutput(&t.ctx, destination_path, &.{packets[0]});
}

// spec `t020_regexp_nul_as_space`
test "t020_regexp_nul_as_space" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "A\x00B", "AB" };
    try writeRecord(&t.ctx, source_path, &packets);

    _ = try runRecordGrep(
        &t.ctx,
        &.{ "-f", source_path, "-F", destination_path, "-R", "-p", "A B" },
        null,
    );
    try expectOutput(&t.ctx, destination_path, &.{packets[0]});
}

test "t020_empty_pattern_matches_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source_path = try tempPath(t.ctx.allocator, "source");
    const destination_path = try tempPath(t.ctx.allocator, "destination");
    defer deleteQuietly(t.ctx.io, source_path);
    defer deleteQuietly(t.ctx.io, destination_path);
    const packets = [_][]const u8{ "one", "two" };
    try writeRecord(&t.ctx, source_path, &packets);

    _ = try runRecordGrep(&t.ctx, &.{ "-f", source_path, "-F", destination_path, "-p", "" }, null);
    try expectOutput(&t.ctx, destination_path, &packets);
}

test "t020_radio_conflict_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        RecordGrepError.Parse,
        runRecordGrep(&t.ctx, &.{ "-f", "unused", "-F", "unused", "-p", "x", "-S", "-M" }, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "mutually exclusive") != null);
}
