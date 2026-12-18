//! `nz-arg` 验收测试（对照 `spec/nz-arg/mvp.md`）。
//!
//! 按包内存约定使用 arena（解析产物引用 token / 静态数据）；
//! arena 生命周期覆盖全部断言。

const std = @import("std");
const nz_arg = @import("root.zig");

const ArgSchema = nz_arg.ArgSchema;
const ArgSpec = nz_arg.ArgSpec;
const ParseMode = nz_arg.ParseMode;

fn sampleSchema() ArgSchema {
    const specs = [_]ArgSpec{
        ArgSpec.optionalBool('t', "tools", "list tools"),
        ArgSpec.optionalBool('a', "alpha", "alpha flag"),
        ArgSpec.optionalBool('b', "beta", "beta flag"),
        ArgSpec.optionalString('d', "device", "network device", null),
        ArgSpec.optionalString('n', "name", "a name", null),
        ArgSpec.optionalU32('u', "uint", "an integer", null),
        ArgSpec.requiredString('s', "server", "server name"),
        ArgSpec.more("files", "extra files"),
    };
    return ArgSchema.tryFromSpecs(&specs, null) catch unreachable;
}

fn expectParsed(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8) !nz_arg.ParsedArgs {
    const outcome = try nz_arg.parse(allocator, io, &sampleSchema(), args, .cli, null);
    return switch (outcome) {
        .parsed => |values| values,
        .help => error.TestUnexpectedResult,
    };
}

var unique_counter = std.atomic.Value(u64).init(0);

fn makeTestIo() std.Io.Threaded {
    return std.Io.Threaded.init(std.heap.page_allocator, .{});
}

test "parse_long_string_and_u32" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(threaded.io(), arena.allocator(), &[_][]const u8{ "--name", "alice", "-u", "42", "-s", "srv" });
    try std.testing.expectEqualStrings("alice", values.getString('n').?);
    try std.testing.expectEqual(@as(?u32, 42), values.getU32('u'));
    try std.testing.expect(values.isset('n'));
}

test "bool_triple_short_long" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const on = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "-t", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, true), on.getBool('t'));
    try std.testing.expect(on.isset('t'));

    const off_plus = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "+t", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, false), off_plus.getBool('t'));
    try std.testing.expect(off_plus.isset('t'));

    const on_long = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "--tools", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, true), on_long.getBool('t'));

    const off_long = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "--no-tools", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, false), off_long.getBool('t'));
    try std.testing.expect(off_long.isset('t'));
}

test "bool_cluster_short" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const values = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "-ab", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, true), values.getBool('a'));
    try std.testing.expectEqual(@as(?bool, true), values.getBool('b'));

    const off = try expectParsed(threaded.io(), allocator, &[_][]const u8{ "+ab", "-s", "x" });
    try std.testing.expectEqual(@as(?bool, false), off.getBool('a'));
    try std.testing.expectEqual(@as(?bool, false), off.getBool('b'));
}

test "long_name_unique_prefix" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(threaded.io(), arena.allocator(), &[_][]const u8{ "--dev", "eth0", "-s", "x" });
    try std.testing.expectEqualStrings("eth0", values.getString('d').?);
}

test "long_name_ambiguous_prefix_errors" {
    const specs = [_]ArgSpec{
        ArgSpec.optionalString('d', "device", "dev", null),
        ArgSpec.optionalString('e', "devil", "evil", null),
        ArgSpec.optionalBool('x', "extra", "x"),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var failure: nz_arg.ParseFailure = .out_of_memory;
    const result = nz_arg.parse(arena.allocator(), threaded.io(), &schema, &[_][]const u8{"--de"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.AmbiguousPrefix, result);
    const failure_text = try failure.renderAlloc(arena.allocator());
    try std.testing.expectEqualStrings(
        "ambiguous long option prefix 'de' matches --device and --devil",
        failure_text,
    );
}

fn expectHelp(io: std.Io, args: []const []const u8, include_advanced: bool) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const outcome = try nz_arg.parse(arena.allocator(), io, &sampleSchema(), args, .cli, null);
    try std.testing.expectEqual(include_advanced, outcome.help.include_advanced);
}

test "help_flags_basic" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    try expectHelp(threaded.io(), &[_][]const u8{"--help"}, false);
    try expectHelp(threaded.io(), &[_][]const u8{"--?"}, false);
}

test "help_flags_advanced" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    try expectHelp(threaded.io(), &[_][]const u8{"--help2"}, true);
    try expectHelp(threaded.io(), &[_][]const u8{"--??"}, true);
}

test "formupdate_ignores_help" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const result = nz_arg.parse(
        arena.allocator(),
        threaded.io(),
        &sampleSchema(),
        &[_][]const u8{"--help"},
        .form_update,
        null,
    );
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, result);
}

test "formupdate_ignores_argfile" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const result = nz_arg.parse(
        arena.allocator(),
        threaded.io(),
        &sampleSchema(),
        &[_][]const u8{ "--argfile", "x" },
        .form_update,
        null,
    );
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, result);
}

test "required_missing_errors" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var failure: nz_arg.ParseFailure = .out_of_memory;
    const result = nz_arg.parse(
        arena.allocator(),
        threaded.io(),
        &sampleSchema(),
        &[_][]const u8{"-t"},
        .cli,
        &failure,
    );
    try std.testing.expectError(nz_arg.ParseError.MissingRequired, result);
    const failure_text = try failure.renderAlloc(arena.allocator());
    try std.testing.expectEqualStrings(
        "required option '-s|--server' is missing",
        failure_text,
    );
}

test "unknown_option_errors" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const first = nz_arg.parse(allocator, threaded.io(), &sampleSchema(), &[_][]const u8{ "-z", "-s", "x" }, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, first);
    const second = nz_arg.parse(allocator, threaded.io(), &sampleSchema(), &[_][]const u8{ "--zzz", "-s", "x" }, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, second);
}

test "value_option_missing_value_errors" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const result = nz_arg.parse(arena.allocator(), threaded.io(), &sampleSchema(), &[_][]const u8{"-u"}, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.MissingValue, result);
}

test "more_after_double_dash" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(threaded.io(), arena.allocator(), &[_][]const u8{ "-s", "srv", "--", "a", "b" });
    try std.testing.expectEqual(@as(usize, 2), values.moreTokens().len);
    try std.testing.expectEqualStrings("a", values.moreTokens()[0]);
    try std.testing.expectEqualStrings("b", values.moreTokens()[1]);
}

test "more_after_required_satisfied" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(threaded.io(), arena.allocator(), &[_][]const u8{ "-s", "srv", "file1", "file2" });
    try std.testing.expectEqual(@as(usize, 2), values.moreTokens().len);
    try std.testing.expectEqualStrings("file1", values.moreTokens()[0]);
    try std.testing.expectEqualStrings("file2", values.moreTokens()[1]);
}

test "positional_fills_required" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(threaded.io(), arena.allocator(), &[_][]const u8{"myserver"});
    try std.testing.expectEqualStrings("myserver", values.getString('s').?);
    try std.testing.expect(values.isset('s'));
}

fn writeTempFile(io: std.Io, dir: []const u8, name: []const u8, content: []const u8) ![]u8 {
    const allocator = std.heap.page_allocator;
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir, name });
    errdefer allocator.free(path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = content });
    return path;
}

fn makeTempDir(io: std.Io, comptime label: []const u8) ![]u8 {
    const allocator = std.heap.page_allocator;
    const unique = unique_counter.fetchAdd(1, .monotonic);
    const path = try std.fmt.allocPrint(allocator, "/tmp/nz-arg-test-" ++ label ++ "-{d}", .{unique});
    try std.Io.Dir.cwd().createDirPath(io, path);
    return path;
}

fn cleanupTempDir(io: std.Io, dir: []u8) void {
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    std.heap.page_allocator.free(dir);
}

test "argfile_loads_and_merges" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    const io = threaded.io();
    const dir = try makeTempDir(io, "merge");
    defer cleanupTempDir(io, dir);
    const path = try writeTempFile(io, dir, "args.txt", "# comment\n\n-t --name alice\n-s srv\n");
    defer std.heap.page_allocator.free(path);

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(io, arena.allocator(), &[_][]const u8{ "--argfile", path });
    try std.testing.expectEqual(@as(?bool, true), values.getBool('t'));
    try std.testing.expectEqualStrings("alice", values.getString('n').?);
    try std.testing.expectEqualStrings("srv", values.getString('s').?);
}

test "argfile_quoted_tokens" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    const io = threaded.io();
    const dir = try makeTempDir(io, "quote");
    defer cleanupTempDir(io, dir);
    const path = try writeTempFile(io, dir, "q.txt", "-n \"hello world\" -s srv");
    defer std.heap.page_allocator.free(path);

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const values = try expectParsed(io, arena.allocator(), &[_][]const u8{ "--argfile", path });
    try std.testing.expectEqualStrings("hello world", values.getString('n').?);
}

test "kbd_not_supported_errors" {
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const result = nz_arg.parse(
        arena.allocator(),
        threaded.io(),
        &sampleSchema(),
        &[_][]const u8{"--kbd"},
        .cli,
        null,
    );
    try std.testing.expectError(nz_arg.ParseError.InteractiveNotSupported, result);
}
