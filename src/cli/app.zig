//! CLI profile 选择与 modern 子命令路由。

const std = @import("std");
const build_options = @import("build_options");
const api = @import("api.zig");
const contract = @import("contract.zig");
const protocol = @import("protocol.zig");
const registry = @import("registry.zig");
const runtime = @import("runtime.zig");
const tool_model = @import("tool_model.zig");
const version = @import("version.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;

/// 运行一次现代或兼容 CLI，并返回进程退出码。
pub fn run(
    ctx: *RunCtx,
    raw_arguments: []const []const u8,
    failure: *Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    var arguments = raw_arguments;
    var profile: contract.Profile = .modern;
    var profile_explicit = false;

    if (arguments.len > 0 and std.mem.eql(u8, arguments[0], "--profile")) {
        if (arguments.len < 2) {
            try ctx.stderr.writeAll("nz: --profile requires a value\n");
            return 2;
        }
        profile = contract.Profile.parse(arguments[1]) orelse {
            try ctx.stderr.print("nz: invalid profile: {s}\n", .{arguments[1]});
            return 2;
        };
        profile_explicit = true;
        arguments = arguments[2..];
    } else if (arguments.len > 0 and std.mem.startsWith(u8, arguments[0], "--profile=")) {
        const value = arguments[0]["--profile=".len..];
        profile = contract.Profile.parse(value) orelse {
            try ctx.stderr.print("nz: invalid profile: {s}\n", .{value});
            return 2;
        };
        profile_explicit = true;
        arguments = arguments[1..];
    }

    if (!profile_explicit and arguments.len > 0 and
        std.mem.eql(u8, arguments[0], "compat"))
    {
        profile = .compat;
        arguments = arguments[1..];
    }

    return switch (profile) {
        .modern => runModern(ctx, arguments, failure),
        .compat => runCompat(ctx, arguments, failure),
    };
}

fn runModern(
    ctx: *RunCtx,
    arguments: []const []const u8,
    failure: *Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    _ = failure;
    if (arguments.len == 0) {
        return commandCatalog(ctx, &.{});
    }
    const command = arguments[0];
    const rest = arguments[1..];
    if (std.mem.eql(u8, command, "catalog")) return commandCatalog(ctx, rest);
    if (std.mem.eql(u8, command, "schema")) return commandSchema(ctx, rest);
    if (std.mem.eql(u8, command, "doc")) return commandScalarView(ctx, rest, .doc);
    if (std.mem.eql(u8, command, "complete")) {
        return commandScalarView(ctx, rest, .complete);
    }
    if (std.mem.eql(u8, command, "form")) return commandScalarView(ctx, rest, .form);
    if (std.mem.eql(u8, command, "run")) return commandRun(ctx, rest);
    if (std.mem.eql(u8, command, "version") or std.mem.eql(u8, command, "--version")) {
        try ctx.stdout.print("nz {s}\n", .{version.version});
        return 0;
    }
    if (std.mem.eql(u8, command, "help") or std.mem.eql(u8, command, "--help")) {
        try ctx.stdout.writeAll(
            "Usage: nz [--profile modern|compat] <command>\n" ++
                "Commands: catalog, schema, doc, complete, form, run, compat, version\n",
        );
        return 0;
    }
    try ctx.stderr.print("nz: unknown modern command: {s}\n", .{command});
    return 2;
}

fn commandCatalog(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    var json = false;
    var include_all = false;
    for (arguments) |argument| {
        if (std.mem.eql(u8, argument, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, argument, "--all")) {
            include_all = true;
        } else {
            try ctx.stderr.print("nz: unknown catalog option: {s}\n", .{argument});
            return 2;
        }
    }
    const text = if (json)
        try tool_model.catalogJson(ctx.allocator)
    else
        try tool_model.catalogText(ctx.allocator, include_all);
    try writeOutput(ctx.stdout, text);
    return 0;
}

fn commandSchema(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    var selector: ?[]const u8 = null;
    for (arguments) |argument| {
        if (std.mem.eql(u8, argument, "--json")) continue;
        if (selector != null) {
            try ctx.stderr.writeAll("nz: schema accepts exactly one tool name\n");
            return 2;
        }
        selector = argument;
    }
    const name = selector orelse {
        try ctx.stderr.writeAll("nz: schema requires a tool name\n");
        return 2;
    };
    const command = (try tool_model.findModernCommand(ctx.allocator, name)) orelse {
        const rendered = try protocol.renderStandaloneError(
            ctx.allocator,
            null,
            name,
            "unknown_tool",
            "unknown modern command",
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
        return 1;
    };
    const descriptor = tool_model.descriptorForCommand(command) orelse {
        const rendered = try protocol.renderStandaloneError(
            ctx.allocator,
            command.primary_id,
            command.name,
            "not_implemented",
            "aggregate modern command schema is not implemented in M1",
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
        return 1;
    };
    const text = try tool_model.schemaJson(ctx.allocator, descriptor);
    try writeOutput(ctx.stdout, text);
    return 0;
}

const ScalarView = enum { doc, complete, form };

fn commandScalarView(
    ctx: *RunCtx,
    arguments: []const []const u8,
    view: ScalarView,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (arguments.len != 1) {
        try ctx.stderr.writeAll("nz: command requires exactly one tool name\n");
        return 2;
    }
    const command = (try tool_model.findModernCommand(ctx.allocator, arguments[0])) orelse {
        try ctx.stderr.print("nz: unknown tool: {s}\n", .{arguments[0]});
        return 1;
    };
    const descriptor = tool_model.descriptorForCommand(command) orelse {
        try ctx.stderr.print(
            "nz: aggregate modern command {s} is not implemented in M1\n",
            .{command.name},
        );
        return 1;
    };
    const text = switch (view) {
        .doc => try tool_model.docsMarkdown(ctx.allocator, descriptor),
        .complete => try tool_model.completionText(ctx.allocator, descriptor),
        .form => try tool_model.formText(ctx.allocator, descriptor),
    };
    try writeOutput(ctx.stdout, text);
    return 0;
}

fn commandRun(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    var format: contract.OutputFormat = .human;
    var index: usize = 0;
    while (index < arguments.len) {
        const argument = arguments[index];
        if (std.mem.eql(u8, argument, "--")) {
            index += 1;
            break;
        }
        if (std.mem.eql(u8, argument, "--output")) {
            if (index + 1 >= arguments.len) {
                try ctx.stderr.writeAll("nz: --output requires human|json|ndjson\n");
                return 2;
            }
            format = contract.OutputFormat.parse(arguments[index + 1]) orelse {
                try ctx.stderr.print(
                    "nz: invalid output format: {s}\n",
                    .{arguments[index + 1]},
                );
                return 2;
            };
            index += 2;
            continue;
        }
        if (std.mem.startsWith(u8, argument, "--output=")) {
            const value = argument["--output=".len..];
            format = contract.OutputFormat.parse(value) orelse {
                try ctx.stderr.print("nz: invalid output format: {s}\n", .{value});
                return 2;
            };
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, argument, "--json")) {
            format = .json;
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, argument, "--ndjson")) {
            format = .ndjson;
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, argument, "--human")) {
            format = .human;
            index += 1;
            continue;
        }
        break;
    }
    if (index >= arguments.len) {
        try ctx.stderr.writeAll("nz: run requires a tool name\n");
        return 2;
    }
    const selector = arguments[index];
    const tool_arguments = arguments[index + 1 ..];
    const outcome = try api.call(ctx.allocator, ctx.io, selector, tool_arguments);
    const rendered = try protocol.renderOutcome(ctx.allocator, outcome, format);
    return switch (outcome) {
        .success => {
            try writeOutput(ctx.stdout, rendered);
            return 0;
        },
        .failure => {
            if (format == .human) {
                try ctx.stderr.print("nz: {s}\n", .{rendered});
            } else {
                try writeOutput(ctx.stderr, rendered);
            }
            return 1;
        },
    };
}

fn runCompat(
    ctx: *RunCtx,
    arguments: []const []const u8,
    failure: *Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (!build_options.enable_compat_profile) {
        try ctx.stderr.writeAll("nz: compat profile is disabled in this build\n");
        return 2;
    }
    const compat_argv = try ctx.allocator.alloc([]const u8, arguments.len + 1);
    compat_argv[0] = "nz";
    @memcpy(compat_argv[1..], arguments);
    const request = registry.dispatch(compat_argv, failure) catch {
        try ctx.stderr.writeAll("nz: ");
        try failure.write(ctx.stderr);
        try ctx.stderr.writeByte('\n');
        return 2;
    };
    return switch (request) {
        .catalog => blk: {
            const text = try tool_model.compatCatalogText(ctx.allocator);
            try writeOutput(ctx.stdout, text);
            break :blk 0;
        },
        .run => |run_request| blk: {
            const descriptor = tool_model.descriptorById(run_request.entry.id) orelse {
                try ctx.stderr.print(
                    "nz: unknown compat tool: {d}\n",
                    .{run_request.entry.id},
                );
                break :blk 2;
            };
            if (!descriptor.compat_available) {
                try ctx.stderr.print(
                    "nz: tool {d} ({s}) is retired from compat by M0\n",
                    .{ descriptor.id, descriptor.name },
                );
                break :blk 2;
            }
            break :blk registry.invokeTool(
                ctx,
                run_request.entry,
                run_request.tool_arguments,
                failure,
            );
        },
    };
}

fn writeOutput(writer: *std.Io.Writer, text: []const u8) error{OutOfMemory}!void {
    if (text.len == 0) return;
    writer.writeAll(text) catch return error.OutOfMemory;
    if (!std.mem.endsWith(u8, text, "\n")) {
        writer.writeByte('\n') catch return error.OutOfMemory;
    }
}

const harness = @import("test_harness.zig");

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

test "m1_modern_compat_profiles" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;

    const modern_code = try run(&t.ctx, &.{ "catalog", "--json" }, &failure);
    try std.testing.expectEqual(@as(i32, 0), modern_code);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "\"nz.catalog.v1\"") != null);

    const bare_numeric_code = try run(&t.ctx, &.{"27"}, &failure);
    try std.testing.expectEqual(@as(i32, 2), bare_numeric_code);
    try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "unknown modern command") != null);

    const compat_code = try run(&t.ctx, &.{ "compat", "27", "--help" }, &failure);
    if (build_options.enable_compat_profile) {
        try std.testing.expectEqual(@as(i32, 0), compat_code);
        try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "file-md5") != null);
        const explicit_profile_code = try run(
            &t.ctx,
            &.{ "--profile", "compat", "27", "--help" },
            &failure,
        );
        try std.testing.expectEqual(@as(i32, 0), explicit_profile_code);
        const removed_compat_code = try run(
            &t.ctx,
            &.{ "compat", "21", "--help" },
            &failure,
        );
        try std.testing.expectEqual(@as(i32, 2), removed_compat_code);
        try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "retired from compat") != null);
    } else {
        try std.testing.expectEqual(@as(i32, 2), compat_code);
        try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "disabled") != null);
    }
}

test "m1_disposition_command_admission" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;

    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t.ctx, &.{ "catalog", "--json" }, &failure),
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "\"name\":\"sniff\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "\"name\":\"conv-num\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "\"name\":\"ftp-ls\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "\"name\":\"packet-send\"") == null);

    try std.testing.expectEqual(
        @as(i32, 1),
        try run(&t.ctx, &.{ "schema", "conv-num", "--json" }, &failure),
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "unknown_tool") != null);
    try std.testing.expectEqual(
        @as(i32, 1),
        try run(&t.ctx, &.{ "doc", "ftp-ls" }, &failure),
    );
    try std.testing.expectEqual(
        @as(i32, 1),
        try run(&t.ctx, &.{ "complete", "ftp-ls" }, &failure),
    );
    try std.testing.expectEqual(
        @as(i32, 1),
        try run(&t.ctx, &.{ "form", "ftp-ls" }, &failure),
    );
    try std.testing.expectEqual(
        @as(i32, 1),
        try run(
            &t.ctx,
            &.{ "run", "--output", "json", "conv-num", "-n", "10" },
            &failure,
        ),
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "unknown_tool") != null);

    const restricted_schema_code = try run(
        &t.ctx,
        &.{ "schema", "simulate-presence", "--json" },
        &failure,
    );
    const restricted_run_code = try run(
        &t.ctx,
        &.{ "run", "--output", "json", "simulate-presence" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), restricted_run_code);
    if (build_options.enable_deferred_tools) {
        try std.testing.expectEqual(@as(i32, 0), restricted_schema_code);
        try std.testing.expect(
            std.mem.indexOf(u8, t.stderrText(), "authorization_required") != null,
        );
    } else {
        try std.testing.expectEqual(@as(i32, 1), restricted_schema_code);
        try std.testing.expect(
            std.mem.indexOf(u8, t.stderrText(), "authorization_required") == null,
        );
    }
}

test "m1_file_md5_cli_json_and_library" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "hello.txt",
        "hello",
    );
    defer std.testing.allocator.free(path);
    const missing_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.txt" },
    );
    defer std.testing.allocator.free(missing_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const code = try run(
        &t.ctx,
        &.{ "run", "--output", "json", "file-md5", "-f", path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), code);
    var cli_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer cli_json.deinit();
    const cli_data = cli_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592",
        cli_data.get("digest").?.string,
    );

    var api_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer api_arena.deinit();
    const outcome = try api.call(
        api_arena.allocator(),
        std.testing.io,
        "file-md5",
        &.{ "-f", path },
    );
    try std.testing.expect(outcome == .success);
    try std.testing.expectEqualStrings(
        "md5",
        outcome.success.output.file_md5.algorithm,
    );
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592",
        outcome.success.output.file_md5.digest_hex,
    );

    const missing_outcome = try api.call(
        api_arena.allocator(),
        std.testing.io,
        "file-md5",
        &.{ "-f", missing_path },
    );
    try std.testing.expect(missing_outcome == .failure);
    try std.testing.expectEqualStrings("io_failure", missing_outcome.failure.code);

    const error_t = try harness.TestHarness.init();
    defer error_t.deinit();
    const error_code = try run(
        &error_t.ctx,
        &.{ "run", "--output", "json", "file-md5", "-f", missing_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), error_code);
    try std.testing.expectEqual(@as(usize, 0), error_t.stdoutText().len);
    var error_json = try std.json.parseFromSlice(
        std.json.Value,
        error_t.ctx.allocator,
        error_t.stderrText(),
        .{},
    );
    defer error_json.deinit();
    try std.testing.expectEqualStrings(
        contract.error_contract,
        error_json.value.object.get("contract").?.string,
    );
}

test "m1_mixed_to_bin_cli_json_and_library" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const input_path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "mixed.txt",
        "41 42 43 44\n",
    );
    defer std.testing.allocator.free(input_path);
    const cli_output_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "cli.bin" },
    );
    defer std.testing.allocator.free(cli_output_path);
    const api_output_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "api.bin" },
    );
    defer std.testing.allocator.free(api_output_path);
    const missing_input_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.txt" },
    );
    defer std.testing.allocator.free(missing_input_path);
    const unused_output_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "unused.bin" },
    );
    defer std.testing.allocator.free(unused_output_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const code = try run(
        &t.ctx,
        &.{
            "run",
            "--output",
            "json",
            "mixed-to-bin",
            "-i",
            input_path,
            "-o",
            cli_output_path,
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), code);
    var cli_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer cli_json.deinit();
    const cli_data = cli_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), cli_data.get("records").?.integer);
    try std.testing.expectEqual(@as(i64, 4), cli_data.get("bytes_written").?.integer);
    const cli_bytes = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        cli_output_path,
        std.testing.allocator,
        .limited(16),
    );
    defer std.testing.allocator.free(cli_bytes);
    try std.testing.expectEqualStrings("ABCD", cli_bytes);

    var api_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer api_arena.deinit();
    const outcome = try api.call(
        api_arena.allocator(),
        std.testing.io,
        "mixed-to-bin",
        &.{ "-i", input_path, "-o", api_output_path },
    );
    try std.testing.expect(outcome == .success);
    const result = outcome.success.output.mixed_to_bin;
    try std.testing.expectEqual(@as(u64, 1), result.records);
    try std.testing.expectEqual(@as(u64, 4), result.bytes_written);

    const missing_outcome = try api.call(
        api_arena.allocator(),
        std.testing.io,
        "mixed-to-bin",
        &.{ "-i", missing_input_path, "-o", unused_output_path },
    );
    try std.testing.expect(missing_outcome == .failure);
    try std.testing.expectEqualStrings("io_failure", missing_outcome.failure.code);

    const error_t = try harness.TestHarness.init();
    defer error_t.deinit();
    const error_code = try run(
        &error_t.ctx,
        &.{
            "run",
            "--output",
            "json",
            "mixed-to-bin",
            "-i",
            missing_input_path,
            "-o",
            unused_output_path,
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), error_code);
    try std.testing.expectEqual(@as(usize, 0), error_t.stdoutText().len);
    var error_json = try std.json.parseFromSlice(
        std.json.Value,
        error_t.ctx.allocator,
        error_t.stderrText(),
        .{},
    );
    defer error_json.deinit();
    try std.testing.expectEqualStrings(
        contract.error_contract,
        error_json.value.object.get("contract").?.string,
    );
}
