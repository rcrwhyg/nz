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

    var failure: nz_arg.ParseFailure = .out_of_memory;
    const dash = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"-"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.BareSign, dash);
    const dash_text = try failure.renderAlloc(allocator);
    try std.testing.expectEqualStrings("option '-' is not recognized", dash_text);

    const plus = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"+"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.BareSign, plus);

    const cluster = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"-as"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.NonBooleanInCluster, cluster);
    const cluster_text = try failure.renderAlloc(allocator);
    try std.testing.expectEqualStrings(
        "option 's' is not boolean (in '-as')",
        cluster_text,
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

    var failure: nz_arg.ParseFailure = .out_of_memory;
    const extra = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{"extra"}, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.UnexpectedPositional, extra);
    const extra_text = try failure.renderAlloc(allocator);
    try std.testing.expectEqualStrings(
        "unexpected positional argument: extra",
        extra_text,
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

    var failure: nz_arg.ParseFailure = .out_of_memory;
    const bad = nz_arg.parse(allocator, threaded.io(), &schema, &[_][]const u8{ "-u", "nope" }, .cli, &failure);
    try std.testing.expectError(nz_arg.ParseError.InvalidValue, bad);
    const bad_text = try failure.renderAlloc(allocator);
    try std.testing.expectEqualStrings(
        "option '-u|--uint' could not parse value 'nope'",
        bad_text,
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
    const allocator = std.testing.allocator;
    var failure: nz_arg.ParseFailure = .out_of_memory;
    const cases = [_]struct {
        value: nz_arg.ParseFailure,
        error_code: nz_arg.ParseError,
    }{
        .{
            .value = .{ .invalid_schema = .{ .duplicate_key = 'a' } },
            .error_code = nz_arg.ParseError.InvalidSchema,
        },
        .{
            .value = .{ .unknown_option = .{ .long_name = "z" } },
            .error_code = nz_arg.ParseError.UnknownOption,
        },
        .{
            .value = .{
                .ambiguous_prefix = .{
                    .prefix = "d",
                    .first = "device",
                    .second = "devil",
                },
            },
            .error_code = nz_arg.ParseError.AmbiguousPrefix,
        },
        .{
            .value = .{ .missing_value = .{ .token = "--n" } },
            .error_code = nz_arg.ParseError.MissingValue,
        },
        .{
            .value = .{
                .invalid_value = .{
                    .option = .{ .key = 'u', .long_name = "uint" },
                    .raw = "x",
                },
            },
            .error_code = nz_arg.ParseError.InvalidValue,
        },
        .{
            .value = .{
                .missing_required = .{ .key = 's', .long_name = "server" },
            },
            .error_code = nz_arg.ParseError.MissingRequired,
        },
        .{
            .value = .{ .unexpected_positional = "a" },
            .error_code = nz_arg.ParseError.UnexpectedPositional,
        },
        .{
            .value = .argfile_missing_path,
            .error_code = nz_arg.ParseError.ArgFileMissingPath,
        },
        .{
            .value = .{ .argfile_io = .{ .path = "p" } },
            .error_code = nz_arg.ParseError.ArgFileIo,
        },
        .{
            .value = .{ .argfile_tokenize = .unclosed_quote },
            .error_code = nz_arg.ParseError.ArgFileTokenize,
        },
        .{
            .value = .interactive_not_supported,
            .error_code = nz_arg.ParseError.InteractiveNotSupported,
        },
        .{
            .value = .{ .bare_sign = "-" },
            .error_code = nz_arg.ParseError.BareSign,
        },
        .{
            .value = .{ .non_boolean_in_cluster = .{ .key = 's', .token = "-as" } },
            .error_code = nz_arg.ParseError.NonBooleanInCluster,
        },
    };
    for (cases) |case| {
        try std.testing.expectEqual(
            case.error_code,
            nz_arg.error_mod.fail(&failure, case.value),
        );
        const text = try failure.renderAlloc(allocator);
        defer allocator.free(text);
        try std.testing.expect(text.len > 0);
    }
}
