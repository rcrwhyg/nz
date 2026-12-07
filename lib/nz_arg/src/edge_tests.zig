//! 边缘路径补测，拉高行覆盖（参考指标）。

const std = @import("std");
const nz_arg = @import("root.zig");

const ArgSchema = nz_arg.ArgSchema;

var unique_counter = std.atomic.Value(u64).init(0);

fn makeTestIo() std.Io.Threaded {
    return std.Io.Threaded.init(std.heap.page_allocator, .{});
}
const ArgSpec = nz_arg.ArgSpec;
const ParseMode = nz_arg.ParseMode;

test "parse_bare_signs_and_clusters" {
    const specs = [_]ArgSpec{
        ArgSpec.optionalBool('a', "alpha", "a"),
        ArgSpec.optionalString('s', "str", "s", null),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var failure = nz_arg.ParseFailure{};
    const dash = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"-"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.BareSign, dash);
    try std.testing.expectEqualStrings("option '-' is not recognized", failure.message());

    const plus = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"+"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.BareSign, plus);

    const cluster = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"-as"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.NonBooleanInCluster, cluster);
    try std.testing.expectEqualStrings(
        "option 's' is not boolean (in '-as')",
        failure.message(),
    );

    const plus_cluster = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"+as"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.NonBooleanInCluster, plus_cluster);
}

test "parse_unexpected_more_and_missing_paths" {
    const specs = [_]ArgSpec{ArgSpec.optionalBool('t', "tools", "t")};
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var failure = nz_arg.ParseFailure{};
    const extra = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"extra"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.UnexpectedPositional, extra);
    try std.testing.expectEqualStrings(
        "unexpected positional argument: extra",
        failure.message(),
    );

    const no_path = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"--argfile"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.ArgFileMissingPath, no_path);

    const unknown = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"--name"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, unknown);
}

test "parse_long_value_missing_and_nonbool_no" {
    const specs = [_]ArgSpec{
        ArgSpec.optionalString('n', "name", "n", null),
        ArgSpec.optionalBool('t', "tools", "t"),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const missing = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"--name"}, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.MissingValue, missing);

    const non_bool = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"--no-name"}, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, non_bool);
}

test "parse_invalid_values_and_defaults" {
    const specs = [_]ArgSpec{
        ArgSpec.optionalU32('u', "uint", "u", 3),
        ArgSpec.optionalString('s', "str", "s", "hi"),
        ArgSpec.optionalBool('t', "tools", "t"),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var failure = nz_arg.ParseFailure{};
    const bad = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "-u", "nope" }, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.InvalidValue, bad);
    try std.testing.expectEqualStrings(
        "option '-u|--uint' could not parse value 'nope'",
        failure.message(),
    );

    const outcome = try nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{}, .cli, null);
    const values = switch (outcome) {
        .parsed => |parsed| parsed,
        .help => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(?u32, 3), values.getU32('u'));
    try std.testing.expectEqualStrings("hi", values.getString('s').?);
    try std.testing.expectEqual(@as(?bool, false), values.getBool('t'));
    try std.testing.expect(!values.isset('t'));
    try std.testing.expect(values.getBool('u') == null);
    try std.testing.expect(values.getString('u') == null);
    try std.testing.expect(values.getU32('t') == null);
}

fn makeEdgeDir(io: std.Io, comptime label: []const u8) ![]u8 {
    const allocator = std.heap.page_allocator;
    const unique = unique_counter.fetchAdd(1, .monotonic);
    const path = try std.fmt.allocPrint(allocator, "/tmp/nz-arg-edge-" ++ label ++ "-{d}", .{unique});
    std.Io.Dir.cwd().deleteTree(io, path) catch {};
    try std.Io.Dir.cwd().createDirPath(io, path);
    return path;
}

fn writeEdgeFile(io: std.Io, dir: []const u8, name: []const u8, content: []const u8) ![]u8 {
    const allocator = std.heap.page_allocator;
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir, name });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = content });
    return path;
}

fn cleanupEdgeDir(io: std.Io, dir: []u8) void {
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    std.heap.page_allocator.free(dir);
}

test "parse_bool_string_aliases_via_argfile_empty_and_io" {
    const specs = [_]ArgSpec{ArgSpec.optionalBool('t', "tools", "t")};
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    const dir = try makeEdgeDir(threaded.io(), "empty");
    defer cleanupEdgeDir(threaded.io(), dir);
    const empty = try writeEdgeFile(threaded.io(), dir, "empty.txt", "# only comment\n\n");
    defer std.heap.page_allocator.free(empty);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const outcome = try nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "--argfile", empty }, .cli, null);
    const values = switch (outcome) {
        .parsed => |parsed| parsed,
        .help => return error.TestUnexpectedResult,
    };
    try std.testing.expect(!values.isset('t'));

    const missing_path = try std.fmt.allocPrint(std.heap.page_allocator, "{s}/missing.txt", .{dir});
    defer std.heap.page_allocator.free(missing_path);
    const io_fail = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "--argfile", missing_path }, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.ArgFileIo, io_fail);
}

test "cmdline_error_paths_via_argfile" {
    const specs = [_]ArgSpec{ArgSpec.optionalString('n', "name", "n", null)};
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    const dir = try makeEdgeDir(threaded.io(), "cmdline");
    defer cleanupEdgeDir(threaded.io(), dir);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const bad = try writeEdgeFile(threaded.io(), dir, "bad.txt", "-n \"unterminated");
    defer std.heap.page_allocator.free(bad);
    const unterminated = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "--argfile", bad }, .cli, null);
    try std.testing.expectError(nz_arg.ParseError.ArgFileTokenize, unterminated);

    const esc = try writeEdgeFile(threaded.io(), dir, "esc.txt", "-n \"a\\ b\"\n");
    defer std.heap.page_allocator.free(esc);
    const outcome = try nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "--argfile", esc }, .cli, null);
    const values = switch (outcome) {
        .parsed => |parsed| parsed,
        .help => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("a b", values.getString('n').?);

    const trail = try writeEdgeFile(threaded.io(), dir, "trail.txt", "-n x\\");
    defer std.heap.page_allocator.free(trail);
    // trailing backslash outside quotes：解析失败与否均可（对照 Rust 期仅执行不断言）。
    _ = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "--argfile", trail }, .cli, null) catch {};
}

test "argfile_can_request_help" {
    const specs = [_]ArgSpec{ArgSpec.optionalBool('t', "tools", "t")};
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    const dir = try makeEdgeDir(threaded.io(), "helpfile");
    defer cleanupEdgeDir(threaded.io(), dir);
    const path = try writeEdgeFile(threaded.io(), dir, "h.txt", "--help2\n");
    defer std.heap.page_allocator.free(path);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const outcome = try nz_arg.parse(arena.allocator(), threaded.io(), &schema, &[_][]const u8{ "--argfile", path }, .cli, null);
    try std.testing.expectEqual(true, outcome.help.include_advanced);
}

test "formupdate_skips_required_check" {
    const specs = [_]ArgSpec{ArgSpec.requiredString('s', "server", "s")};
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    var threaded = makeTestIo();
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const outcome = try nz_arg.parse(arena.allocator(), threaded.io(), &schema, &[_][]const u8{}, .form_update, null);
    const values = switch (outcome) {
        .parsed => |parsed| parsed,
        .help => return error.TestUnexpectedResult,
    };
    try std.testing.expect(!values.isset('s'));
}

test "error_display_smoke" {
    var failure = nz_arg.ParseFailure{};
    try std.testing.expectEqual(nz_arg.ParseError.InvalidSchema, nz_arg.error_mod.fail(&failure, .invalid_schema, "{s}", .{"x"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.UnknownOption, nz_arg.error_mod.fail(&failure, .unknown_option, "unknown option: {s}", .{"--z"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.AmbiguousPrefix, nz_arg.error_mod.fail(&failure, .ambiguous_prefix, "ambiguous long option prefix '{s}' matches --{s} and --{s}", .{ "d", "device", "devil" }));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.MissingValue, nz_arg.error_mod.fail(&failure, .missing_value, "option '{s}' requires a value", .{"--n"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.InvalidValue, nz_arg.error_mod.fail(&failure, .invalid_value, "option '{s}' could not parse value '{s}'", .{ "-u", "x" }));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.MissingRequired, nz_arg.error_mod.fail(&failure, .missing_required, "required option '-{c}|--{s}' is missing", .{ 's', "server" }));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.UnexpectedPositional, nz_arg.error_mod.fail(&failure, .unexpected_positional, "unexpected positional argument: {s}", .{"a"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.ArgFileMissingPath, nz_arg.error_mod.fail(&failure, .argfile_missing_path, "option '--argfile' must be followed by a filename", .{}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.ArgFileIo, nz_arg.error_mod.fail(&failure, .argfile_io, "failed to read argfile '{s}': {s}", .{ "p", "m" }));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.ArgFileTokenize, nz_arg.error_mod.fail(&failure, .argfile_tokenize, "failed to tokenize argfile content: {s}", .{"t"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.InteractiveNotSupported, nz_arg.error_mod.fail(&failure, .interactive_not_supported, "interactive --kbd is not supported in nz-arg MVP", .{}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.BareSign, nz_arg.error_mod.fail(&failure, .bare_sign, "option '{s}' is not recognized", .{"-"}));
    try std.testing.expect(failure.message().len > 0);
    try std.testing.expectEqual(nz_arg.ParseError.NonBooleanInCluster, nz_arg.error_mod.fail(&failure, .non_boolean_in_cluster, "option '{c}' is not boolean (in '{s}')", .{ 's', "-as" }));
    try std.testing.expect(failure.message().len > 0);
}
