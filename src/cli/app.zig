//! CLI profile 选择与 modern 子命令路由。

const std = @import("std");
const build_options = @import("build_options");
const nz_net = @import("nz_net");
const api = @import("api.zig");
const contract = @import("contract.zig");
const lab_command = @import("lab.zig");
const proto_command = @import("proto.zig");
const protocol = @import("protocol.zig");
const runtime = @import("runtime.zig");
const security = @import("security.zig");
const session = @import("session.zig");
const session_protocol = @import("session_protocol.zig");
const tool_model = @import("tool_model.zig");
const version = @import("version.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;

/// 运行一次现代 CLI，并返回进程退出码。
pub fn run(
    ctx: *RunCtx,
    raw_arguments: []const []const u8,
    failure: *Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    var arguments = raw_arguments;
    var profile: contract.Profile = .modern;

    if (arguments.len > 0 and std.mem.eql(u8, arguments[0], "--profile")) {
        if (arguments.len < 2) {
            try ctx.stderr.writeAll("nz: --profile requires a value\n");
            return 2;
        }
        profile = contract.Profile.parse(arguments[1]) orelse {
            try ctx.stderr.print("nz: invalid profile: {s}\n", .{arguments[1]});
            return 2;
        };
        arguments = arguments[2..];
    } else if (arguments.len > 0 and std.mem.startsWith(u8, arguments[0], "--profile=")) {
        const value = arguments[0]["--profile=".len..];
        profile = contract.Profile.parse(value) orelse {
            try ctx.stderr.print("nz: invalid profile: {s}\n", .{value});
            return 2;
        };
        arguments = arguments[1..];
    }

    if (profile == .compat or
        (arguments.len > 0 and std.mem.eql(u8, arguments[0], "compat")))
    {
        try ctx.stderr.writeAll(
            "nz: compat profile was removed in M3; use v0.1.0 for the phase-1 CLI\n",
        );
        return 2;
    }
    return runModern(ctx, arguments, failure);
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
    if (std.mem.eql(u8, command, "lab")) return lab_command.run(ctx, rest);
    if (std.mem.eql(u8, command, "proto")) return proto_command.run(ctx, rest);
    if (std.mem.eql(u8, command, "version") or std.mem.eql(u8, command, "--version")) {
        try ctx.stdout.print("nz {s}\n", .{version.version});
        return 0;
    }
    if (std.mem.eql(u8, command, "help") or std.mem.eql(u8, command, "--help")) {
        try ctx.stdout.writeAll(
            "Usage: nz [--profile modern] <command>\n" ++
                "Commands: catalog, schema, doc, complete, form, run, lab, proto, version\n",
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
    var start_options: session.StartOptions = .{};
    var policy: security.Policy = .{};
    var authorized_targets: std.ArrayList([]const u8) = .empty;
    defer authorized_targets.deinit(ctx.allocator);
    var index: usize = 0;
    while (index < arguments.len) {
        const argument = arguments[index];
        if (std.mem.eql(u8, argument, "--")) {
            index += 1;
            break;
        }
        switch (matchRunOption(arguments, index, "--output")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --output requires human|json|ndjson\n");
                return 2;
            },
            .value => |option| {
                format = contract.OutputFormat.parse(option.text) orelse {
                    try ctx.stderr.print(
                        "nz: invalid output format: {s}\n",
                        .{option.text},
                    );
                    return 2;
                };
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--timeout-ms")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --timeout-ms requires a value\n");
                return 2;
            },
            .value => |option| {
                start_options.timeout_ms =
                    try parseUnsignedOption(u64, ctx, "--timeout-ms", option.text, false) orelse
                    return 2;
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--drop-policy")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --drop-policy requires a value\n");
                return 2;
            },
            .value => |option| {
                start_options.drop_policy = session.DropPolicy.parse(option.text) orelse {
                    try ctx.stderr.print(
                        "nz: invalid drop policy: {s}\n",
                        .{option.text},
                    );
                    return 2;
                };
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--queue-events")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --queue-events requires a value\n");
                return 2;
            },
            .value => |option| {
                start_options.max_queue_events =
                    try parseUnsignedOption(usize, ctx, "--queue-events", option.text, true) orelse
                    return 2;
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--queue-bytes")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --queue-bytes requires a value\n");
                return 2;
            },
            .value => |option| {
                start_options.max_queue_bytes =
                    try parseUnsignedOption(usize, ctx, "--queue-bytes", option.text, true) orelse
                    return 2;
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--max-output-bytes")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --max-output-bytes requires a value\n");
                return 2;
            },
            .value => |option| {
                start_options.max_output_bytes =
                    try parseUnsignedOption(
                        usize,
                        ctx,
                        "--max-output-bytes",
                        option.text,
                        true,
                    ) orelse
                    return 2;
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--capability-profile")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll(
                    "nz: --capability-profile requires local|lab|privileged\n",
                );
                return 2;
            },
            .value => |option| {
                policy.profile = contract.CapabilityProfile.parse(option.text) orelse {
                    try ctx.stderr.print(
                        "nz: invalid capability profile: {s}\n",
                        .{option.text},
                    );
                    return 2;
                };
                index += option.consumed;
                continue;
            },
        }
        switch (matchRunOption(arguments, index, "--authorize")) {
            .not_present => {},
            .missing_value => {
                try ctx.stderr.writeAll("nz: --authorize requires a target\n");
                return 2;
            },
            .value => |option| {
                const check = try security.validateAuthorizationTokens(
                    ctx.allocator,
                    &.{option.text},
                );
                if (!check) {
                    try ctx.stderr.print(
                        "nz: invalid authorization target: {s}\n",
                        .{option.text},
                    );
                    return 2;
                }
                try authorized_targets.append(ctx.allocator, option.text);
                index += option.consumed;
                continue;
            },
        }
        if (std.mem.eql(u8, argument, "--dry-run")) {
            policy.dry_run = true;
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, argument, "--confirm")) {
            policy.confirmed = true;
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, argument, "--enable-restricted")) {
            policy.enable_restricted = true;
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
    policy.authorized_targets = authorized_targets.items;
    policy.now_ms = currentTimeMillis(ctx.io);

    var manager = session.Manager.init(ctx.allocator, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidLimits => {
            try ctx.stderr.writeAll("nz: invalid session limits\n");
            return 2;
        },
        else => {
            try ctx.stderr.print(
                "nz: session runtime initialization failed: {s}\n",
                .{@errorName(err)},
            );
            return 2;
        },
    };
    defer manager.deinit();
    const session_id = session_protocol.startToolWithPolicy(
        &manager,
        ctx.io,
        selector,
        tool_arguments,
        format,
        start_options,
        policy,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (format == .human) {
                try ctx.stderr.print("nz: session start failed: {s}\n", .{@errorName(err)});
            } else {
                const code = if (err == error.InvalidLimits)
                    "invalid_limits"
                else
                    "session_start_failed";
                const rendered = try protocol.renderStandaloneError(
                    ctx.allocator,
                    null,
                    selector,
                    code,
                    @errorName(err),
                    format,
                );
                try writeOutput(ctx.stderr, rendered);
            }
            return 2;
        },
    };

    while (true) {
        const state = manager.step(session_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try reportSessionRuntimeError(ctx, format, "session_step_failed", err);
                return 1;
            },
        };
        try drainSessionEvents(ctx, &manager, session_id, format);
        if (state.isTerminal()) break;
        if (state == .waiting_input or state == .paused) {
            manager.cancel(
                session_id,
                "session requires interactive input",
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try reportSessionRuntimeError(ctx, format, "session_cancel_failed", err);
                    return 1;
                },
            };
            try drainSessionEvents(ctx, &manager, session_id, format);
            try ctx.stderr.writeAll("nz: session requires interactive input\n");
            return 1;
        }
    }
    return manager.exitCode(session_id) orelse 1;
}

fn currentTimeMillis(io: std.Io) u64 {
    const milliseconds = std.Io.Timestamp.now(io, .real).toMilliseconds();
    if (milliseconds <= 0) return 0;
    return @intCast(milliseconds);
}

fn reportSessionRuntimeError(
    ctx: *RunCtx,
    format: contract.OutputFormat,
    code: []const u8,
    err: anyerror,
) error{ OutOfMemory, WriteFailed }!void {
    if (format == .human) {
        try ctx.stderr.print("nz: {s}: {s}\n", .{ code, @errorName(err) });
        return;
    }
    const rendered = try protocol.renderStandaloneError(
        ctx.allocator,
        null,
        null,
        code,
        @errorName(err),
        format,
    );
    try writeOutput(ctx.stderr, rendered);
}

const RunOption = union(enum) {
    not_present,
    missing_value,
    value: struct {
        text: []const u8,
        consumed: usize,
    },
};

fn matchRunOption(
    arguments: []const []const u8,
    index: usize,
    name: []const u8,
) RunOption {
    const argument = arguments[index];
    if (std.mem.eql(u8, argument, name)) {
        if (index + 1 >= arguments.len) return .missing_value;
        return .{ .value = .{
            .text = arguments[index + 1],
            .consumed = 2,
        } };
    }
    if (argument.len > name.len and
        std.mem.startsWith(u8, argument, name) and
        argument[name.len] == '=')
    {
        return .{ .value = .{
            .text = argument[name.len + 1 ..],
            .consumed = 1,
        } };
    }
    return .not_present;
}

fn parseUnsignedOption(
    comptime T: type,
    ctx: *RunCtx,
    name: []const u8,
    text: []const u8,
    require_positive: bool,
) error{ OutOfMemory, WriteFailed }!?T {
    const value = std.fmt.parseInt(T, text, 10) catch {
        try ctx.stderr.print("nz: invalid integer for {s}: {s}\n", .{ name, text });
        return null;
    };
    if (require_positive and value == 0) {
        try ctx.stderr.print("nz: {s} must be greater than zero\n", .{name});
        return null;
    }
    return value;
}

fn drainSessionEvents(
    ctx: *RunCtx,
    manager: *session.Manager,
    session_id: session.SessionId,
    format: contract.OutputFormat,
) error{OutOfMemory}!void {
    while (manager.nextEvent(session_id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
        switch (event.kind) {
            .output => try writeOutput(ctx.stdout, event.text),
            .stderr => {
                if (format == .human) {
                    ctx.stderr.writeAll("nz: ") catch return error.OutOfMemory;
                }
                try writeOutput(ctx.stderr, event.text);
            },
            else => {},
        }
    }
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
    try std.testing.expectEqual(@as(i32, 2), compat_code);
    try std.testing.expect(std.mem.indexOf(u8, t.stderrText(), "removed in M3") != null);
    const explicit_profile_code = try run(
        &t.ctx,
        &.{ "--profile", "compat", "27", "--help" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), explicit_profile_code);
}

test "m3_compat_profile_removed" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;

    const help_code = try run(&t.ctx, &.{"help"}, &failure);
    try std.testing.expectEqual(@as(i32, 0), help_code);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "compat") == null);

    const compat_code = try run(&t.ctx, &.{ "compat", "27" }, &failure);
    try std.testing.expectEqual(@as(i32, 2), compat_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stderrText(), "compat profile was removed in M3") != null,
    );

    const modern_profile_code = try run(
        &t.ctx,
        &.{ "--profile", "modern", "catalog", "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), modern_profile_code);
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

test "m2_cli_run_uses_session_without_files" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const input_path = try writeTempFile(
        std.testing.allocator,
        &temp,
        "hello.txt",
        "hello",
    );
    defer std.testing.allocator.free(input_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const code = try run(
        &t.ctx,
        &.{
            "run",
            "--output=json",
            "--timeout-ms",
            "10000",
            "--drop-policy=block",
            "--queue-events",
            "1",
            "--queue-bytes=4096",
            "--max-output-bytes",
            "1048576",
            "file-md5",
            "-f",
            input_path,
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), code);
    try std.testing.expect(std.meta.activeTag(failure) == .none);
    try std.testing.expectEqual(@as(usize, 0), t.stderrText().len);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer parsed.deinit();
    try std.testing.expectEqualStrings(
        contract.result_contract,
        parsed.value.object.get("contract").?.string,
    );
    const data = parsed.value.object.get("data").?.object;
    try std.testing.expectEqualStrings(
        "5d41402abc4b2a76b9719d911017c592",
        data.get("digest").?.string,
    );

    const temp_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer std.testing.allocator.free(temp_path);
    var dir = try std.Io.Dir.cwd().openDir(
        std.testing.io,
        temp_path,
        .{ .iterate = true },
    );
    defer dir.close(std.testing.io);
    var iterator = dir.iterate();
    var file_count: usize = 0;
    while (try iterator.next(std.testing.io)) |entry| {
        try std.testing.expectEqualStrings("hello.txt", entry.name);
        file_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), file_count);
}

test "m3_cli_policy_options_and_receipt" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const code = try run(
        &t.ctx,
        &.{
            "run",
            "--output",
            "json",
            "--capability-profile",
            "privileged",
            "--authorize",
            "device:eth0",
            "--dry-run",
            "sniff",
            "--device",
            "eth0",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), code);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings("dry_run", root.get("status").?.string);
    const data = root.get("data").?.object;
    const plan = data.get("dry_run").?.object;
    try std.testing.expectEqualStrings(
        contract.plan_contract,
        plan.get("contract").?.string,
    );
    const receipt = root.get("receipt").?.object;
    try std.testing.expectEqualStrings(
        contract.receipt_contract,
        receipt.get("contract").?.string,
    );
    try std.testing.expectEqualStrings("dry_run", receipt.get("result").?.string);
    try std.testing.expectEqual(@as(i64, 1), receipt.get("session_id").?.integer);
    try std.testing.expect(receipt.get("time_ms").?.integer > 0);

    const denied_t = try harness.TestHarness.init();
    defer denied_t.deinit();
    const denied_code = try run(
        &denied_t.ctx,
        &.{
            "run",
            "--output",
            "json",
            "--capability-profile",
            "privileged",
            "--authorize",
            "device:eth1",
            "--dry-run",
            "sniff",
            "--device",
            "eth0",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), denied_code);
    try std.testing.expectEqual(@as(usize, 0), denied_t.stdoutText().len);
    var denied_json = try std.json.parseFromSlice(
        std.json.Value,
        denied_t.ctx.allocator,
        denied_t.stderrText(),
        .{},
    );
    defer denied_json.deinit();
    const denied_root = denied_json.value.object;
    try std.testing.expectEqualStrings(
        "authorization_denied",
        denied_root.get("error").?.object.get("code").?.string,
    );
    try std.testing.expectEqualStrings(
        "denied",
        denied_root.get("receipt").?.object.get("result").?.string,
    );

    const invalid_t = try harness.TestHarness.init();
    defer invalid_t.deinit();
    const invalid_code = try run(
        &invalid_t.ctx,
        &.{
            "run",
            "--authorize",
            "network:not-an-ip",
            "file-md5",
            "--src-file",
            "README.md",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), invalid_code);
    try std.testing.expect(
        std.mem.indexOf(u8, invalid_t.stderrText(), "invalid authorization target") != null,
    );
}

test "m3_confirmation_required_before_execution" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const code = try run(
        &t.ctx,
        &.{
            "run",
            "--output",
            "json",
            "--capability-profile",
            "privileged",
            "--authorize",
            "device:eth0",
            "sniff",
            "--device",
            "eth0",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), code);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stderrText(),
        .{},
    );
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings(
        "confirmation_required",
        root.get("error").?.object.get("code").?.string,
    );
    try std.testing.expectEqualStrings(
        "denied",
        root.get("receipt").?.object.get("result").?.string,
    );
}

test "m4_cli_lab_scenario_analyze_filter_and_replay" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const scenario_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "scenario.pcapng" },
    );
    defer allocator.free(scenario_path);
    const scenario_again_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "scenario-again.pcapng" },
    );
    defer allocator.free(scenario_again_path);
    const filtered_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "filtered.pcapng" },
    );
    defer allocator.free(filtered_path);
    const rewritten_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "rewritten.pcapng" },
    );
    defer allocator.free(rewritten_path);
    const missing_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.pcapng" },
    );
    defer allocator.free(missing_path);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;

    const scenario_code = try run(
        &t.ctx,
        &.{ "lab", "scenario", "--output", scenario_path, "--seed", "42", "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), scenario_code);
    var scenario_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer scenario_json.deinit();
    try std.testing.expectEqualStrings(
        contract.lab_scenario_contract,
        scenario_json.value.object.get("contract").?.string,
    );
    const scenario_data = scenario_json.value.object.get("data").?.object;
    const frames = scenario_data.get("frames").?.integer;
    try std.testing.expect(frames > 10);
    try std.testing.expectEqualStrings(
        "10.10.0.2",
        scenario_data.get("client_ip").?.string,
    );

    const t_again = try harness.TestHarness.init();
    defer t_again.deinit();
    const again_code = try run(
        &t_again.ctx,
        &.{ "lab", "scenario", "--output", scenario_again_path, "--seed", "42" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), again_code);
    const scenario_bytes = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        scenario_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(scenario_bytes);
    const scenario_again_bytes = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        scenario_again_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(scenario_again_bytes);
    try std.testing.expectEqualSlices(u8, scenario_bytes, scenario_again_bytes);

    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", scenario_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analyze_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analyze_json.deinit();
    try std.testing.expectEqualStrings(
        contract.lab_analysis_contract,
        analyze_json.value.object.get("contract").?.string,
    );
    const analyze_data = analyze_json.value.object.get("data").?.object;
    try std.testing.expect(
        analyze_data.get("ip_fragments").?.integer >= 4,
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        analyze_data.get("missing_bytes").?.integer,
    );
    const flows = analyze_data.get("flows").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), flows.len);
    const flow = flows[0].object;
    try std.testing.expect(flow.get("handshake_complete").?.bool);
    try std.testing.expect(flow.get("bidirectional").?.bool);
    const http = flow.get("http").?.object;
    try std.testing.expectEqualStrings("GET", http.get("method").?.string);
    try std.testing.expectEqualStrings(
        "/lab/items/42?view=full",
        http.get("path").?.string,
    );
    try std.testing.expectEqual(@as(i64, 200), http.get("status_code").?.integer);

    const t_filter = try harness.TestHarness.init();
    defer t_filter.deinit();
    const filter_code = try run(
        &t_filter.ctx,
        &.{
            "lab",
            "filter",
            "--input",
            scenario_path,
            "--output",
            filtered_path,
            "--host",
            "10.10.0.2",
            "--port",
            "8080",
            "--method",
            "GET",
            "--status",
            "200",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), filter_code);
    var filter_json = try std.json.parseFromSlice(
        std.json.Value,
        t_filter.ctx.allocator,
        t_filter.stdoutText(),
        .{},
    );
    defer filter_json.deinit();
    try std.testing.expectEqualStrings(
        contract.lab_filter_contract,
        filter_json.value.object.get("contract").?.string,
    );
    const filter_data = filter_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), filter_data.get("matched_flows").?.integer);
    try std.testing.expectEqual(frames, filter_data.get("written_frames").?.integer);
    const filtered_bytes = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        filtered_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(filtered_bytes);
    try std.testing.expectEqualSlices(u8, scenario_bytes, filtered_bytes);

    const t_rewrite = try harness.TestHarness.init();
    defer t_rewrite.deinit();
    const rewrite_code = try run(
        &t_rewrite.ctx,
        &.{
            "lab",
            "filter",
            "--input",
            scenario_path,
            "--output",
            rewritten_path,
            "--set-ttl",
            "17",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), rewrite_code);
    try std.testing.expect(std.mem.indexOf(u8, t_rewrite.stdoutText(), "matched_flows=1") != null);

    const t_replay = try harness.TestHarness.init();
    defer t_replay.deinit();
    const replay_code = try run(
        &t_replay.ctx,
        &.{ "lab", "replay", "--input", scenario_path, "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_code);
    var line_count: i64 = 0;
    var lines = std.mem.splitScalar(u8, t_replay.stdoutText(), '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        line_count += 1;
        var event = try std.json.parseFromSlice(
            std.json.Value,
            t_replay.ctx.allocator,
            line,
            .{},
        );
        defer event.deinit();
        try std.testing.expectEqualStrings(
            contract.lab_replay_contract,
            event.value.object.get("contract").?.string,
        );
        try std.testing.expectEqualStrings("packet", event.value.object.get("type").?.string);
    }
    try std.testing.expectEqual(frames, line_count);

    const t_replay_json = try harness.TestHarness.init();
    defer t_replay_json.deinit();
    const replay_json_code = try run(
        &t_replay_json.ctx,
        &.{ "lab", "replay", "--input", scenario_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_json_code);
    var replay_json = try std.json.parseFromSlice(
        std.json.Value,
        t_replay_json.ctx.allocator,
        t_replay_json.stdoutText(),
        .{},
    );
    defer replay_json.deinit();
    try std.testing.expectEqual(
        @as(usize, @intCast(frames)),
        replay_json.value.object.get("data").?.object.get("packets").?.array.items.len,
    );
}

test "m5_cli_lab_multicast_scenario_analyze_and_replay" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const first_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast-first.pcapng" },
    );
    defer allocator.free(first_path);
    const second_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast-second.pcapng" },
    );
    defer allocator.free(second_path);
    const bad_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast-bad.pcapng" },
    );
    defer allocator.free(bad_path);
    var failure: Fail = .none;

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const scenario_code = try run(
        &t.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "multicast",
            "--output",
            first_path,
            "--seed",
            "42",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), scenario_code);
    var scenario_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer scenario_json.deinit();
    const scenario_data = scenario_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings(
        "multicast",
        scenario_data.get("profile").?.string,
    );
    try std.testing.expectEqual(@as(i64, 9), scenario_data.get("frames").?.integer);
    const multicast = scenario_data.get("multicast").?.object;
    try std.testing.expectEqual(@as(i64, 3), multicast.get("igmp_groups").?.integer);
    try std.testing.expectEqual(@as(i64, 2), multicast.get("mld_groups").?.integer);
    try std.testing.expectEqualStrings(
        "192.0.2.10",
        multicast.get("ipv4_host").?.string,
    );
    try std.testing.expectEqualStrings(
        "fe80::2",
        multicast.get("ipv6_host").?.string,
    );
    const faults = scenario_data.get("faults").?.object;
    try std.testing.expectEqual(@as(i64, 1), faults.get("dropped").?.integer);
    try std.testing.expectEqual(@as(i64, 1), faults.get("duplicated").?.integer);
    try std.testing.expectEqual(@as(i64, 1), faults.get("truncated").?.integer);

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "multicast",
            "--output",
            second_path,
            "--seed",
            "42",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "profile=multicast") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "multicast igmp_groups=3 mld_groups=2") != null,
    );
    const first_bytes = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        first_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(first_bytes);
    const second_bytes = try std.Io.Dir.cwd().readFileAlloc(
        t_human.ctx.io,
        second_path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(second_bytes);
    try std.testing.expectEqualSlices(u8, first_bytes, second_bytes);

    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", first_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analysis_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analysis_json.deinit();
    const analysis = analysis_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 9), analysis.get("total_frames").?.integer);
    try std.testing.expectEqual(@as(i64, 7), analysis.get("multicast_group_count").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analysis.get("igmp_queries").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analysis.get("mld_queries").?.integer);
    try std.testing.expect(
        analysis.get("truncated_frames").?.integer >= 1,
    );
    try std.testing.expectEqual(@as(usize, 0), analysis.get("flows").?.array.items.len);

    const t_replay = try harness.TestHarness.init();
    defer t_replay.deinit();
    const replay_code = try run(
        &t_replay.ctx,
        &.{ "lab", "replay", "--input", first_path, "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_replay.stdoutText(), "\"multicast\":") != null,
    );

    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "unknown",
            "--output",
            bad_path,
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_arguments",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_lab_multicast_boundary_scenario_and_paths" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast-boundary.pcapng" },
    );
    defer allocator.free(path);
    var failure: Fail = .none;

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const scenario_code = try run(
        &t.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "multicast-boundary",
            "--output",
            path,
            "--seed",
            "42",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), scenario_code);
    var scenario_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer scenario_json.deinit();
    const data = scenario_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings(
        "multicast-boundary",
        data.get("profile").?.string,
    );
    try std.testing.expectEqual(@as(i64, 14), data.get("frames").?.integer);
    try std.testing.expectEqual(
        @as(i64, 4),
        data.get("multicast").?.object.get("boundary_paths").?.integer,
    );
    try std.testing.expectEqualStrings(
        "5942835545bdbb10d34b2f00814615b5dbf380b6fd943653bef95a886c055a9e",
        data.get("sha256").?.string,
    );

    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analysis_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analysis_json.deinit();
    const analysis = analysis_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 4), analysis.get("multicast_path_count").?.integer);
    try std.testing.expectEqual(@as(i64, 4), analysis.get("multicast_boundary_count").?.integer);
    try std.testing.expectEqual(@as(i64, 2), analysis.get("multicast_routed_boundaries").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analysis.get("multicast_bridged_boundaries").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analysis.get("multicast_inconsistent_boundaries").?.integer);
    try std.testing.expectEqual(@as(i64, 5), analysis.get("multicast_missing_membership_hops").?.integer);
    const paths = analysis.get("multicast_paths").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), paths.len);
    var routed: usize = 0;
    var bridged: usize = 0;
    var inconsistent: usize = 0;
    for (paths) |path_value| {
        const transition = path_value.object.get("transitions").?.array.items[0].object;
        const kind = transition.get("kind").?.string;
        if (std.mem.eql(u8, kind, "routed")) routed += 1;
        if (std.mem.eql(u8, kind, "bridged")) bridged += 1;
        if (std.mem.eql(u8, kind, "inconsistent")) inconsistent += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), routed);
    try std.testing.expectEqual(@as(usize, 1), bridged);
    try std.testing.expectEqual(@as(usize, 1), inconsistent);

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "lab", "analyze", "--input", path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "multicast-path source=10.0.0.2") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "routed=1 bridged=0 inconsistent=0") != null,
    );
}

test "m5_cli_lab_multicast_lmq_scenario_analyze_and_replay" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast-lmq.pcapng" },
    );
    defer allocator.free(path);
    var failure: Fail = .none;

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const scenario_code = try run(
        &t.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "multicast-lmq",
            "--output",
            path,
            "--seed",
            "42",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), scenario_code);
    var scenario_json = try std.json.parseFromSlice(
        std.json.Value,
        t.ctx.allocator,
        t.stdoutText(),
        .{},
    );
    defer scenario_json.deinit();
    const data = scenario_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("multicast-lmq", data.get("profile").?.string);
    try std.testing.expectEqual(@as(i64, 19), data.get("frames").?.integer);
    try std.testing.expectEqual(
        @as(i64, 8),
        data.get("multicast").?.object.get("specific_queries").?.integer,
    );
    try std.testing.expectEqualStrings(
        "b1cdd722de41bb31930b53603a112f09b36e551c1bbd1b478ec007bcc0b3aa9e",
        data.get("sha256").?.string,
    );

    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analysis_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analysis_json.deinit();
    const analysis = analysis_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 19), analysis.get("total_frames").?.integer);
    try std.testing.expectEqual(@as(i64, 6), analysis.get("multicast_group_count").?.integer);
    try std.testing.expectEqual(@as(i64, 5), analysis.get("igmp_queries").?.integer);
    try std.testing.expectEqual(@as(i64, 5), analysis.get("mld_queries").?.integer);

    const t_replay = try harness.TestHarness.init();
    defer t_replay.deinit();
    const replay_code = try run(
        &t_replay.ctx,
        &.{ "lab", "replay", "--input", path, "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_replay.stdoutText(), "\"specific\":true") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_replay.stdoutText(), "\"max_response_delay_ms\":1000") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_replay.stdoutText(), "\"suppress_router_processing\":false") != null,
    );

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{
            "lab",
            "scenario",
            "--profile",
            "multicast-lmq",
            "--output",
            path,
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "profile=multicast-lmq") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "multicast-lmq specific_queries=8") != null,
    );
}

test "m4_cli_lab_help_and_structured_errors" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;

    const help_code = try run(&t.ctx, &.{ "lab", "--help" }, &failure);
    try std.testing.expectEqual(@as(i32, 0), help_code);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "scenario, analyze, filter, replay") != null);

    const t_scenario_help = try harness.TestHarness.init();
    defer t_scenario_help.deinit();
    const scenario_help_code = try run(
        &t_scenario_help.ctx,
        &.{ "lab", "scenario", "--help" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), scenario_help_code);
    try std.testing.expect(std.mem.indexOf(u8, t_scenario_help.stdoutText(), "--seed") != null);
    try std.testing.expect(std.mem.indexOf(u8, t_scenario_help.stdoutText(), "--profile") != null);

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const scenario_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "scenario.pcapng" },
    );
    defer std.testing.allocator.free(scenario_path);
    const missing_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.pcapng" },
    );
    defer std.testing.allocator.free(missing_path);

    const t_make = try harness.TestHarness.init();
    defer t_make.deinit();
    const make_code = try run(
        &t_make.ctx,
        &.{ "lab", "scenario", "--output", scenario_path, "--seed", "5" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), make_code);

    const t_conflict = try harness.TestHarness.init();
    defer t_conflict.deinit();
    const conflict_code = try run(
        &t_conflict.ctx,
        &.{ "lab", "replay", "--input", scenario_path, "--json", "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), conflict_code);
    var conflict_json = try std.json.parseFromSlice(
        std.json.Value,
        t_conflict.ctx.allocator,
        t_conflict.stderrText(),
        .{},
    );
    defer conflict_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_arguments",
        conflict_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_limit = try harness.TestHarness.init();
    defer t_limit.deinit();
    const limit_code = try run(
        &t_limit.ctx,
        &.{ "lab", "analyze", "--input", scenario_path, "--max-flows", "0", "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), limit_code);
    var limit_json = try std.json.parseFromSlice(
        std.json.Value,
        t_limit.ctx.allocator,
        t_limit.stderrText(),
        .{},
    );
    defer limit_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_pcapng",
        limit_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_bytes_limit = try harness.TestHarness.init();
    defer t_bytes_limit.deinit();
    const bytes_limit_code = try run(
        &t_bytes_limit.ctx,
        &.{ "lab", "analyze", "--input", scenario_path, "--max-bytes", "8", "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bytes_limit_code);
    var bytes_limit_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bytes_limit.ctx.allocator,
        t_bytes_limit.stderrText(),
        .{},
    );
    defer bytes_limit_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_pcapng",
        bytes_limit_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_missing = try harness.TestHarness.init();
    defer t_missing.deinit();
    const missing_code = try run(
        &t_missing.ctx,
        &.{ "lab", "analyze", "--input", missing_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), missing_code);
    var missing_json = try std.json.parseFromSlice(
        std.json.Value,
        t_missing.ctx.allocator,
        t_missing.stderrText(),
        .{},
    );
    defer missing_json.deinit();
    try std.testing.expectEqualStrings(
        "io_error",
        missing_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_lab_dhcp6_analyze_and_replay" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const capture_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dhcp6-lab.pcapng" },
    );
    defer allocator.free(capture_path);
    const capture_bytes = try writeDhcp6LabCapture(allocator);
    defer allocator.free(capture_bytes);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = capture_path,
        .data = capture_bytes,
    });

    var failure: Fail = .none;
    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", capture_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analyze_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analyze_json.deinit();
    const analyze_data = analyze_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 5), analyze_data.get("dhcp6_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 5), analyze_data.get("dhcp6_valid_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 0), analyze_data.get("dhcp6_invalid_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 2), analyze_data.get("dhcp6_exchange_count").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analyze_data.get("dhcp6_retransmissions").?.integer);
    const exchanges = analyze_data.get("dhcp6_exchanges").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), exchanges.len);
    const first_exchange = exchanges[0].object;
    try std.testing.expectEqual(
        @as(i64, 0x123456),
        first_exchange.get("transaction_id").?.integer,
    );
    try std.testing.expectEqual(@as(i64, 1), first_exchange.get("request_type").?.integer);
    try std.testing.expectEqual(@as(i64, 2), first_exchange.get("last_response_type").?.integer);
    try std.testing.expectEqual(@as(i64, 1), first_exchange.get("retransmissions").?.integer);
    try std.testing.expect(first_exchange.get("saw_advertise").?.bool);
    const second_exchange = exchanges[1].object;
    try std.testing.expectEqual(
        @as(i64, 0x654321),
        second_exchange.get("transaction_id").?.integer,
    );
    try std.testing.expect(second_exchange.get("saw_reply").?.bool);

    const t_replay = try harness.TestHarness.init();
    defer t_replay.deinit();
    const replay_code = try run(
        &t_replay.ctx,
        &.{ "lab", "replay", "--input", capture_path, "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_code);
    var lines = std.mem.splitScalar(u8, t_replay.stdoutText(), '\n');
    var first_packet: ?std.json.Parsed(std.json.Value) = null;
    defer if (first_packet) |*parsed| parsed.deinit();
    var packet_count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(
            std.json.Value,
            t_replay.ctx.allocator,
            line,
            .{},
        );
        if (packet_count == 0) {
            first_packet = parsed;
        } else {
            parsed.deinit();
        }
        packet_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 5), packet_count);
    const first_root = first_packet.?.value.object;
    try std.testing.expectEqualStrings(
        contract.lab_replay_contract,
        first_root.get("contract").?.string,
    );
    try std.testing.expectEqual(@as(i64, 546), first_root.get("source_port").?.integer);
    try std.testing.expectEqual(@as(i64, 547), first_root.get("destination_port").?.integer);
    const first_dhcp6 = first_root.get("dhcp6").?.object;
    try std.testing.expectEqual(@as(i64, 1), first_dhcp6.get("message_type").?.integer);
    try std.testing.expectEqual(
        @as(i64, 0x123456),
        first_dhcp6.get("transaction_id").?.integer,
    );
    try std.testing.expect(first_dhcp6.get("valid").?.bool);

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "lab", "analyze", "--input", capture_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "dhcp6 messages=5") != null,
    );
}

fn writeDhcp6LabCapture(allocator: std.mem.Allocator) ![]u8 {
    const d6 = nz_net.pkt.dhcp6;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const elapsed_zero = [_]u8{ 0, 0 };
    const elapsed_later = [_]u8{ 0, 100 };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const solicit_options = [_]d6.Option{
        .{ .code = d6.option_code.client_id, .data = &client_duid },
        .{ .code = d6.option_code.elapsed_time, .data = &elapsed_zero },
        .{ .code = d6.option_code.oro, .data = &oro },
    };
    const solicit = try d6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x123456,
        .options = &solicit_options,
    } });
    defer allocator.free(solicit);
    const solicit_retry_options = [_]d6.Option{
        .{ .code = d6.option_code.client_id, .data = &client_duid },
        .{ .code = d6.option_code.elapsed_time, .data = &elapsed_later },
        .{ .code = d6.option_code.oro, .data = &oro },
    };
    const solicit_retry = try d6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x123456,
        .options = &solicit_retry_options,
    } });
    defer allocator.free(solicit_retry);
    const advertise_options = [_]d6.Option{
        .{ .code = d6.option_code.client_id, .data = &client_duid },
        .{ .code = d6.option_code.server_id, .data = &server_duid },
        .{ .code = d6.option_code.preference, .data = &[_]u8{10} },
    };
    const advertise = try d6.encode(allocator, .{ .client_server = .{
        .message_type = .advertise,
        .transaction_id = 0x123456,
        .options = &advertise_options,
    } });
    defer allocator.free(advertise);
    const request_options = [_]d6.Option{
        .{ .code = d6.option_code.client_id, .data = &client_duid },
        .{ .code = d6.option_code.server_id, .data = &server_duid },
        .{ .code = d6.option_code.elapsed_time, .data = &elapsed_zero },
        .{ .code = d6.option_code.oro, .data = &oro },
    };
    const request = try d6.encode(allocator, .{ .client_server = .{
        .message_type = .request,
        .transaction_id = 0x654321,
        .options = &request_options,
    } });
    defer allocator.free(request);
    const reply_options = [_]d6.Option{
        .{ .code = d6.option_code.client_id, .data = &client_duid },
        .{ .code = d6.option_code.server_id, .data = &server_duid },
    };
    const reply = try d6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x654321,
        .options = &reply_options,
    } });
    defer allocator.free(reply);

    const client = try nz_net.net.ip.Ipv6Address.parse("fe80::1");
    const server = try nz_net.net.ip.Ipv6Address.parse("fe80::2");
    const client_eth = nz_net.net.ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01 },
    );
    const server_eth = nz_net.net.ethernet.EthernetAddress.fromBytes(
        .{ 0x02, 0x00, 0x5e, 0x10, 0x00, 0x02 },
    );
    const multicast_eth = nz_net.net.ethernet.EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0x00, 0x01, 0x00, 0x02 },
    );

    var builder = nz_net.sys.pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{
        .os = "portable",
        .user_application = "nz lab dhcp6 cli test",
    });
    _ = try builder.writeInterface(.{
        .link_type = .ethernet,
        .snap_length = 65_535,
        .timestamp_resolution = nz_net.sys.pcapng.TimestampResolution.nanoseconds(),
    });
    const base = nz_net.lab.base_timestamp_ns;
    try writeDhcp6LabFrame(
        &builder,
        allocator,
        client,
        d6.all_relay_agents_and_servers,
        546,
        547,
        client_eth,
        multicast_eth,
        solicit,
        base,
    );
    try writeDhcp6LabFrame(
        &builder,
        allocator,
        server,
        client,
        547,
        546,
        server_eth,
        client_eth,
        advertise,
        base + 1_000_000,
    );
    try writeDhcp6LabFrame(
        &builder,
        allocator,
        client,
        d6.all_relay_agents_and_servers,
        546,
        547,
        client_eth,
        multicast_eth,
        solicit_retry,
        base + 2_000_000,
    );
    try writeDhcp6LabFrame(
        &builder,
        allocator,
        client,
        server,
        546,
        547,
        client_eth,
        server_eth,
        request,
        base + 3_000_000,
    );
    try writeDhcp6LabFrame(
        &builder,
        allocator,
        server,
        client,
        547,
        546,
        server_eth,
        client_eth,
        reply,
        base + 4_000_000,
    );
    return builder.finish();
}

fn writeDhcp6LabFrame(
    builder: *nz_net.sys.pcapng.Builder,
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv6Address,
    destination: nz_net.net.ip.Ipv6Address,
    source_port: u16,
    destination_port: u16,
    source_eth: nz_net.net.ethernet.EthernetAddress,
    destination_eth: nz_net.net.ethernet.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const udp_bytes = try (nz_net.pkt.UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = payload,
    }).encodeWithIpv6Pseudo(allocator, source, destination, 17);
    defer allocator.free(udp_bytes);
    const ip_bytes = try (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = udp_bytes,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = destination_eth,
        .source = source_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

test "m5_cli_proto_dhcp6_build_parse_json_and_wire_vector" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "solicit.raw" },
    );
    defer allocator.free(output_path);

    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    var failure: Fail = .none;
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "dhcp6",
            "build",
            "--output",
            output_path,
            "--type",
            "solicit",
            "--transaction-id",
            "123456",
            "--json",
            "--",
            "1=0003000102005e100001",
            "8=0000",
            "3=000000010000000000000000",
            "6=00170018",
            "14=",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);
    var build_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build.ctx.allocator,
        t_build.stdoutText(),
        .{},
    );
    defer build_json.deinit();
    try std.testing.expectEqualStrings(
        contract.dhcp6_contract,
        build_json.value.object.get("contract").?.string,
    );
    const build_data = build_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("build", build_data.get("action").?.string);
    try std.testing.expectEqualStrings(output_path, build_data.get("output").?.string);
    try std.testing.expectEqual(@as(i64, 52), build_data.get("bytes").?.integer);
    try std.testing.expectEqualStrings("client_server", build_data.get("kind").?.string);
    try std.testing.expectEqualStrings(
        "solicit",
        build_data.get("message_type").?.object.get("name").?.string,
    );
    try std.testing.expectEqualStrings(
        "0x123456",
        build_data.get("transaction_id").?.string,
    );

    const build_option_entries = build_data.get("options").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), build_option_entries.len);
    try std.testing.expectEqualStrings(
        "ll",
        build_option_entries[0].object.get("decoded").?.object.get("kind").?.string,
    );
    const requested = build_option_entries[3].object.get("decoded").?.array.items;
    try std.testing.expectEqual(@as(i64, 23), requested[0].integer);
    try std.testing.expectEqual(@as(i64, 24), requested[1].integer);

    const expected = [_]u8{
        0x01, 0x12, 0x34, 0x56,
        0x00, 0x01, 0x00, 0x0a,
        0x00, 0x03, 0x00, 0x01,
        0x02, 0x00, 0x5e, 0x10,
        0x00, 0x01, 0x00, 0x08,
        0x00, 0x02, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x0c,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x06, 0x00, 0x04,
        0x00, 0x17, 0x00, 0x18,
        0x00, 0x0e, 0x00, 0x00,
    };
    const wire = try std.Io.Dir.cwd().readFileAlloc(
        t_build.ctx.io,
        output_path,
        allocator,
        .limited(65_535),
    );
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &expected, wire);

    const t_parse_json = try harness.TestHarness.init();
    defer t_parse_json.deinit();
    const parse_json_code = try run(
        &t_parse_json.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", output_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_json_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse_json.ctx.allocator,
        t_parse_json.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    try std.testing.expectEqualStrings(
        contract.dhcp6_contract,
        parse_json.value.object.get("contract").?.string,
    );
    const parse_data = parse_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("parse", parse_data.get("action").?.string);
    try std.testing.expectEqualStrings(
        "0x123456",
        parse_data.get("transaction_id").?.string,
    );
    try std.testing.expectEqual(
        @as(usize, 5),
        parse_data.get("options").?.array.items.len,
    );

    const t_parse_human = try harness.TestHarness.init();
    defer t_parse_human.deinit();
    const parse_human_code = try run(
        &t_parse_human.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", output_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_parse_human.stdoutText(), "DHCPv6 solicit (1)") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_parse_human.stdoutText(), "xid=0x123456") != null,
    );
}

test "m5_cli_proto_dhcp6_relay_and_obsolete_options" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const relay_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "relay.raw" },
    );
    defer allocator.free(relay_path);
    const obsolete_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "obsolete.raw" },
    );
    defer allocator.free(obsolete_path);

    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    var failure: Fail = .none;
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "dhcp6",
            "build",
            "--output",
            relay_path,
            "--type",
            "relay-forward",
            "--hop-count",
            "1",
            "--link-address",
            "2001:db8::1",
            "--peer-address",
            "fe80::1",
            "--json",
            "--",
            "9=01000001",
            "18=65746830",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);

    const t_parse = try harness.TestHarness.init();
    defer t_parse.deinit();
    const parse_code = try run(
        &t_parse.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", relay_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse.ctx.allocator,
        t_parse.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    const data = parse_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("relay", data.get("kind").?.string);
    try std.testing.expectEqualStrings(
        "relay-forward",
        data.get("message_type").?.object.get("name").?.string,
    );
    try std.testing.expectEqual(std.json.Value.null, data.get("transaction_id").?);
    const relay = data.get("relay").?.object;
    try std.testing.expectEqual(@as(i64, 1), relay.get("hop_count").?.integer);
    try std.testing.expectEqualStrings("2001:db8::1", relay.get("link_address").?.string);
    try std.testing.expectEqualStrings("fe80::1", relay.get("peer_address").?.string);
    const options = data.get("options").?.array.items;
    const relay_message = options[0].object.get("decoded").?.object;
    try std.testing.expectEqualStrings("01000001", relay_message.get("nested_hex").?.string);
    const nested = relay_message.get("message").?.object;
    try std.testing.expectEqualStrings(
        "solicit",
        nested.get("message_type").?.object.get("name").?.string,
    );
    try std.testing.expectEqual(@as(usize, 0), nested.get("options").?.array.items.len);

    const obsolete_wire = [_]u8{
        1, 0,  0, 1,
        0, 4,  0, 0,
        0, 12, 0, 0,
    };
    try std.Io.Dir.cwd().writeFile(t_parse.ctx.io, .{
        .sub_path = obsolete_path,
        .data = &obsolete_wire,
    });
    const t_obsolete = try harness.TestHarness.init();
    defer t_obsolete.deinit();
    const obsolete_code = try run(
        &t_obsolete.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", obsolete_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), obsolete_code);
    var obsolete_json = try std.json.parseFromSlice(
        std.json.Value,
        t_obsolete.ctx.allocator,
        t_obsolete.stdoutText(),
        .{},
    );
    defer obsolete_json.deinit();
    const obsolete_options = obsolete_json.value.object.get("data").?.object.get("options").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), obsolete_options.len);
    try std.testing.expect(
        obsolete_options[0].object.get("obsolete").?.bool,
    );
    try std.testing.expect(
        obsolete_options[1].object.get("obsolete").?.bool,
    );
}

test "m5_cli_proto_dhcp6_help_and_structured_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const malformed_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "malformed.raw" },
    );
    defer allocator.free(malformed_path);
    const missing_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.raw" },
    );
    defer allocator.free(missing_path);

    var failure: Fail = .none;
    const t_help = try harness.TestHarness.init();
    defer t_help.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t_help.ctx, &.{ "proto", "help" }, &failure),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_help.stdoutText(), "Protocols: dhcp6") != null,
    );

    const t_subhelp = try harness.TestHarness.init();
    defer t_subhelp.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t_subhelp.ctx, &.{ "proto", "dhcp6", "help" }, &failure),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_subhelp.stdoutText(), "Commands: parse, build, validate, help") != null,
    );

    const t_top_help = try harness.TestHarness.init();
    defer t_top_help.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t_top_help.ctx, &.{"help"}, &failure),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_top_help.stdoutText(), "lab, proto, version") != null,
    );

    const t_relay_error = try harness.TestHarness.init();
    defer t_relay_error.deinit();
    const relay_error_code = try run(
        &t_relay_error.ctx,
        &.{
            "proto",
            "dhcp6",
            "build",
            "--type",
            "relay-forward",
            "--peer-address",
            "fe80::1",
            "--json",
            "--",
            "9=01000001",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), relay_error_code);
    var relay_error = try std.json.parseFromSlice(
        std.json.Value,
        t_relay_error.ctx.allocator,
        t_relay_error.stderrText(),
        .{},
    );
    defer relay_error.deinit();
    try std.testing.expectEqualStrings(
        "invalid_arguments",
        relay_error.value.object.get("error").?.object.get("code").?.string,
    );

    const t_option_error = try harness.TestHarness.init();
    defer t_option_error.deinit();
    const option_error_code = try run(
        &t_option_error.ctx,
        &.{
            "proto",
            "dhcp6",
            "build",
            "--output",
            missing_path,
            "--type",
            "solicit",
            "--json",
            "--",
            "1=ABC",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), option_error_code);

    const t_missing_equals = try harness.TestHarness.init();
    defer t_missing_equals.deinit();
    const missing_equals_code = try run(
        &t_missing_equals.ctx,
        &.{
            "proto",
            "dhcp6",
            "build",
            "--output",
            missing_path,
            "--type",
            "solicit",
            "--json",
            "--",
            "14",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), missing_equals_code);

    try std.Io.Dir.cwd().writeFile(t_option_error.ctx.io, .{
        .sub_path = malformed_path,
        .data = &[_]u8{ 1, 0, 0 },
    });
    const t_malformed = try harness.TestHarness.init();
    defer t_malformed.deinit();
    const malformed_code = try run(
        &t_malformed.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", malformed_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), malformed_code);
    var malformed_json = try std.json.parseFromSlice(
        std.json.Value,
        t_malformed.ctx.allocator,
        t_malformed.stderrText(),
        .{},
    );
    defer malformed_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_dhcp6",
        malformed_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_missing = try harness.TestHarness.init();
    defer t_missing.deinit();
    const missing_code = try run(
        &t_missing.ctx,
        &.{ "proto", "dhcp6", "parse", "--input", missing_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), missing_code);
    var missing_json = try std.json.parseFromSlice(
        std.json.Value,
        t_missing.ctx.allocator,
        t_missing.stderrText(),
        .{},
    );
    defer missing_json.deinit();
    try std.testing.expectEqualStrings(
        "io_error",
        missing_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_dhcp6_validate_json_and_exit_codes" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const valid_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "valid-solicit.raw" },
    );
    defer allocator.free(valid_path);
    const invalid_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "invalid-solicit.raw" },
    );
    defer allocator.free(invalid_path);
    const advertise_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "advertise.raw" },
    );
    defer allocator.free(advertise_path);
    const malformed_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "malformed-dhcp6.raw" },
    );
    defer allocator.free(malformed_path);
    const missing_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing-dhcp6.raw" },
    );
    defer allocator.free(missing_path);

    var failure: Fail = .none;
    const t_build_valid = try harness.TestHarness.init();
    defer t_build_valid.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(
            &t_build_valid.ctx,
            &.{
                "proto",
                "dhcp6",
                "build",
                "--output",
                valid_path,
                "--type",
                "solicit",
                "--transaction-id",
                "123456",
                "--",
                "1=0003000102005e100001",
                "6=00170018",
            },
            &failure,
        ),
    );

    const t_valid = try harness.TestHarness.init();
    defer t_valid.deinit();
    const valid_code = try run(
        &t_valid.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            valid_path,
            "--role",
            "server",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), valid_code);
    var valid_json = try std.json.parseFromSlice(
        std.json.Value,
        t_valid.ctx.allocator,
        t_valid.stdoutText(),
        .{},
    );
    defer valid_json.deinit();
    try std.testing.expectEqualStrings(
        contract.dhcp6_contract,
        valid_json.value.object.get("contract").?.string,
    );
    const valid_data = valid_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("validate", valid_data.get("action").?.string);
    try std.testing.expectEqualStrings("server", valid_data.get("role").?.string);
    try std.testing.expectEqual(true, valid_data.get("valid").?.bool);
    try std.testing.expectEqual(@as(i64, 0), valid_data.get("error_count").?.integer);
    try std.testing.expectEqual(@as(i64, 0), valid_data.get("warning_count").?.integer);
    try std.testing.expectEqual(false, valid_data.get("truncated").?.bool);
    try std.testing.expectEqual(
        @as(usize, 0),
        valid_data.get("issues").?.array.items.len,
    );

    const t_wrong_role = try harness.TestHarness.init();
    defer t_wrong_role.deinit();
    const wrong_role_code = try run(
        &t_wrong_role.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            valid_path,
            "--role",
            "client",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), wrong_role_code);
    var wrong_role_json = try std.json.parseFromSlice(
        std.json.Value,
        t_wrong_role.ctx.allocator,
        t_wrong_role.stdoutText(),
        .{},
    );
    defer wrong_role_json.deinit();
    const wrong_role_data = wrong_role_json.value.object.get("data").?.object;
    try std.testing.expectEqual(false, wrong_role_data.get("valid").?.bool);
    const wrong_role_issues = wrong_role_data.get("issues").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), wrong_role_issues.len);
    try std.testing.expectEqualStrings(
        "message_not_allowed",
        wrong_role_issues[0].object.get("code").?.string,
    );

    const t_build_invalid = try harness.TestHarness.init();
    defer t_build_invalid.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(
            &t_build_invalid.ctx,
            &.{
                "proto",
                "dhcp6",
                "build",
                "--output",
                invalid_path,
                "--type",
                "solicit",
                "--",
                "1=0003000102005e100001",
            },
            &failure,
        ),
    );

    const t_invalid = try harness.TestHarness.init();
    defer t_invalid.deinit();
    const invalid_code = try run(
        &t_invalid.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            invalid_path,
            "--role",
            "server",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), invalid_code);
    var invalid_json = try std.json.parseFromSlice(
        std.json.Value,
        t_invalid.ctx.allocator,
        t_invalid.stdoutText(),
        .{},
    );
    defer invalid_json.deinit();
    const invalid_data = invalid_json.value.object.get("data").?.object;
    try std.testing.expectEqual(false, invalid_data.get("valid").?.bool);
    try std.testing.expectEqual(@as(i64, 1), invalid_data.get("error_count").?.integer);
    const invalid_issues = invalid_data.get("issues").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), invalid_issues.len);
    try std.testing.expectEqualStrings(
        "missing_option",
        invalid_issues[0].object.get("code").?.string,
    );
    try std.testing.expectEqual(
        @as(i64, 6),
        invalid_issues[0].object.get("option_code").?.integer,
    );

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            invalid_path,
            "--role",
            "server",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "valid=false") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "missing_option option=6") != null,
    );

    const t_build_advertise = try harness.TestHarness.init();
    defer t_build_advertise.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(
            &t_build_advertise.ctx,
            &.{
                "proto",
                "dhcp6",
                "build",
                "--output",
                advertise_path,
                "--type",
                "advertise",
                "--transaction-id",
                "123456",
                "--",
                "1=0003000102005e100001",
                "2=000200007ed90cc0010203",
            },
            &failure,
        ),
    );

    const t_advertise_ok = try harness.TestHarness.init();
    defer t_advertise_ok.deinit();
    const advertise_ok_code = try run(
        &t_advertise_ok.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            advertise_path,
            "--role",
            "client",
            "--client-duid",
            "0003000102005e100001",
            "--transaction-id",
            "123456",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), advertise_ok_code);

    const t_advertise_bad = try harness.TestHarness.init();
    defer t_advertise_bad.deinit();
    const advertise_bad_code = try run(
        &t_advertise_bad.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            advertise_path,
            "--role",
            "client",
            "--client-duid",
            "0003000102005e100002",
            "--transaction-id",
            "123457",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), advertise_bad_code);
    var advertise_bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_advertise_bad.ctx.allocator,
        t_advertise_bad.stdoutText(),
        .{},
    );
    defer advertise_bad_json.deinit();
    const advertise_bad_issues = advertise_bad_json.value.object.get("data").?.object.get("issues").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), advertise_bad_issues.len);
    try std.testing.expectEqualStrings(
        "duid_mismatch",
        advertise_bad_issues[0].object.get("code").?.string,
    );
    try std.testing.expectEqualStrings(
        "transaction_id_mismatch",
        advertise_bad_issues[1].object.get("code").?.string,
    );

    const t_bad_role = try harness.TestHarness.init();
    defer t_bad_role.deinit();
    const bad_role_code = try run(
        &t_bad_role.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            valid_path,
            "--role",
            "router",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), bad_role_code);
    var bad_role_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad_role.ctx.allocator,
        t_bad_role.stderrText(),
        .{},
    );
    defer bad_role_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_arguments",
        bad_role_json.value.object.get("error").?.object.get("code").?.string,
    );

    try std.Io.Dir.cwd().writeFile(t_bad_role.ctx.io, .{
        .sub_path = malformed_path,
        .data = &[_]u8{ 1, 0, 0 },
    });
    const t_malformed = try harness.TestHarness.init();
    defer t_malformed.deinit();
    const malformed_code = try run(
        &t_malformed.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            malformed_path,
            "--role",
            "server",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), malformed_code);
    var malformed_json = try std.json.parseFromSlice(
        std.json.Value,
        t_malformed.ctx.allocator,
        t_malformed.stderrText(),
        .{},
    );
    defer malformed_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_dhcp6",
        malformed_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_missing = try harness.TestHarness.init();
    defer t_missing.deinit();
    const missing_code = try run(
        &t_missing.ctx,
        &.{
            "proto",
            "dhcp6",
            "validate",
            "--input",
            missing_path,
            "--role",
            "server",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), missing_code);
    var missing_json = try std.json.parseFromSlice(
        std.json.Value,
        t_missing.ctx.allocator,
        t_missing.stderrText(),
        .{},
    );
    defer missing_json.deinit();
    try std.testing.expectEqualStrings(
        "io_error",
        missing_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_rtp_build_parse_json_and_wire_vector" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "rtp.raw" },
    );
    defer allocator.free(output_path);

    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    var failure: Fail = .none;
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            output_path,
            "--payload-type",
            "96",
            "--sequence",
            "4660",
            "--timestamp",
            "0x01020304",
            "--ssrc",
            "deadbeef",
            "--marker",
            "--csrc",
            "0xaabbccdd,0x01020304",
            "--payload-hex",
            "6869",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);
    var build_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build.ctx.allocator,
        t_build.stdoutText(),
        .{},
    );
    defer build_json.deinit();
    try std.testing.expectEqualStrings(
        contract.rtp_contract,
        build_json.value.object.get("contract").?.string,
    );
    const build_data = build_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("build", build_data.get("action").?.string);
    try std.testing.expectEqualStrings(output_path, build_data.get("output").?.string);
    try std.testing.expectEqual(@as(i64, 22), build_data.get("bytes").?.integer);
    try std.testing.expectEqual(@as(i64, 2), build_data.get("version").?.integer);
    try std.testing.expectEqual(false, build_data.get("padding").?.bool);
    try std.testing.expectEqual(true, build_data.get("marker").?.bool);
    try std.testing.expectEqual(@as(i64, 96), build_data.get("payload_type").?.integer);
    try std.testing.expectEqual(@as(i64, 4660), build_data.get("sequence_number").?.integer);
    try std.testing.expectEqual(@as(i64, 16_909_060), build_data.get("timestamp").?.integer);
    try std.testing.expectEqual(@as(i64, 3_735_928_559), build_data.get("ssrc").?.integer);
    try std.testing.expectEqual(
        @as(usize, 2),
        build_data.get("csrc").?.array.items.len,
    );
    try std.testing.expectEqual(std.json.Value.null, build_data.get("extension").?);
    try std.testing.expectEqualStrings("6869", build_data.get("payload_hex").?.string);

    const expected = [_]u8{
        0x82, 0xE0, 0x12, 0x34, 0x01, 0x02, 0x03, 0x04,
        0xDE, 0xAD, 0xBE, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD,
        0x01, 0x02, 0x03, 0x04, 'h',  'i',
    };
    const wire = try std.Io.Dir.cwd().readFileAlloc(
        t_build.ctx.io,
        output_path,
        allocator,
        .limited(65_535),
    );
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &expected, wire);

    const t_parse_json = try harness.TestHarness.init();
    defer t_parse_json.deinit();
    const parse_json_code = try run(
        &t_parse_json.ctx,
        &.{ "proto", "rtp", "parse", "--input", output_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_json_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse_json.ctx.allocator,
        t_parse_json.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    try std.testing.expectEqualStrings(
        contract.rtp_contract,
        parse_json.value.object.get("contract").?.string,
    );
    const parse_data = parse_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("parse", parse_data.get("action").?.string);
    try std.testing.expectEqual(@as(i64, 22), parse_data.get("bytes").?.integer);
    try std.testing.expectEqual(@as(i64, 96), parse_data.get("payload_type").?.integer);
    try std.testing.expectEqual(@as(i64, 4660), parse_data.get("sequence_number").?.integer);

    const t_parse_human = try harness.TestHarness.init();
    defer t_parse_human.deinit();
    const parse_human_code = try run(
        &t_parse_human.ctx,
        &.{ "proto", "rtp", "parse", "--input", output_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_parse_human.stdoutText(), "RTP pt=96 seq=4660") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_parse_human.stdoutText(), "ssrc=0xdeadbeef") != null,
    );
}

test "m5_cli_proto_rtp_extensions_padding_and_two_byte" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const one_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "rtp-one.raw" },
    );
    defer allocator.free(one_path);
    const two_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "rtp-two.raw" },
    );
    defer allocator.free(two_path);

    const t_one = try harness.TestHarness.init();
    defer t_one.deinit();
    var failure: Fail = .none;
    const one_code = try run(
        &t_one.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            one_path,
            "--payload-type",
            "111",
            "--sequence",
            "1",
            "--timestamp",
            "2",
            "--ssrc",
            "01020304",
            "--extension-format",
            "one-byte",
            "--payload-hex",
            "6f6b",
            "--padding-len",
            "3",
            "--json",
            "--",
            "1=6d6964",
            "3=01020304",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), one_code);
    var one_json = try std.json.parseFromSlice(
        std.json.Value,
        t_one.ctx.allocator,
        t_one.stdoutText(),
        .{},
    );
    defer one_json.deinit();
    const one_data = one_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 33), one_data.get("bytes").?.integer);
    try std.testing.expectEqual(true, one_data.get("padding").?.bool);
    try std.testing.expectEqual(@as(i64, 3), one_data.get("padding_length").?.integer);
    try std.testing.expectEqualStrings("000003", one_data.get("padding_hex").?.string);
    const one_extension = one_data.get("extension").?.object;
    try std.testing.expectEqual(@as(i64, 48_862), one_extension.get("profile").?.integer);
    try std.testing.expectEqualStrings("0xbede", one_extension.get("profile_hex").?.string);
    try std.testing.expectEqualStrings("one-byte", one_extension.get("kind").?.string);
    try std.testing.expectEqual(std.json.Value.null, one_extension.get("app_bits").?);
    try std.testing.expectEqualStrings(
        "126d69643301020304000000",
        one_extension.get("raw_hex").?.string,
    );
    const one_elements = one_extension.get("elements").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), one_elements.len);
    try std.testing.expectEqual(@as(i64, 1), one_elements[0].object.get("id").?.integer);
    try std.testing.expectEqualStrings(
        "6d6964",
        one_elements[0].object.get("data_hex").?.string,
    );
    try std.testing.expectEqualStrings(
        "end_of_data",
        one_extension.get("stop_reason").?.string,
    );
    try std.testing.expectEqual(@as(i64, 12), one_extension.get("stop_offset").?.integer);

    const t_one_parse = try harness.TestHarness.init();
    defer t_one_parse.deinit();
    const one_parse_code = try run(
        &t_one_parse.ctx,
        &.{ "proto", "rtp", "parse", "--input", one_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), one_parse_code);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            t_one_parse.stdoutText(),
            "extension profile=0xbede kind=one-byte elements=2",
        ) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_one_parse.stdoutText(), "ext id=3 len=4") != null,
    );

    const t_two = try harness.TestHarness.init();
    defer t_two.deinit();
    const two_code = try run(
        &t_two.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            two_path,
            "--payload-type",
            "96",
            "--ssrc",
            "01020304",
            "--extension-format",
            "two-byte",
            "--extension-appbits",
            "10",
            "--json",
            "--",
            "1=6d6964",
            "200=",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), two_code);
    var two_json = try std.json.parseFromSlice(
        std.json.Value,
        t_two.ctx.allocator,
        t_two.stdoutText(),
        .{},
    );
    defer two_json.deinit();
    const two_extension = two_json.value.object.get("data").?.object.get("extension").?.object;
    try std.testing.expectEqual(@as(i64, 4106), two_extension.get("profile").?.integer);
    try std.testing.expectEqualStrings("two-byte", two_extension.get("kind").?.string);
    try std.testing.expectEqual(@as(i64, 10), two_extension.get("app_bits").?.integer);
    try std.testing.expectEqualStrings(
        "01036d6964c80000",
        two_extension.get("raw_hex").?.string,
    );
}

test "m5_cli_proto_rtp_help_and_structured_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const malformed_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "malformed-rtp.raw" },
    );
    defer allocator.free(malformed_path);
    const missing_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing-rtp.raw" },
    );
    defer allocator.free(missing_path);

    var failure: Fail = .none;
    const t_help = try harness.TestHarness.init();
    defer t_help.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t_help.ctx, &.{ "proto", "help" }, &failure),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_help.stdoutText(), "Protocols: dhcp6, igmp, mld, rtp") != null,
    );

    const t_subhelp = try harness.TestHarness.init();
    defer t_subhelp.deinit();
    try std.testing.expectEqual(
        @as(i32, 0),
        try run(&t_subhelp.ctx, &.{ "proto", "rtp", "help" }, &failure),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_subhelp.stdoutText(), "Commands: parse, build, help") != null,
    );

    const t_bad_type = try harness.TestHarness.init();
    defer t_bad_type.deinit();
    const bad_type_code = try run(
        &t_bad_type.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            missing_path,
            "--payload-type",
            "128",
            "--ssrc",
            "01020304",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), bad_type_code);
    var bad_type_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad_type.ctx.allocator,
        t_bad_type.stderrText(),
        .{},
    );
    defer bad_type_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_arguments",
        bad_type_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_extension_error = try harness.TestHarness.init();
    defer t_extension_error.deinit();
    const extension_error_code = try run(
        &t_extension_error.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            missing_path,
            "--payload-type",
            "96",
            "--ssrc",
            "01020304",
            "--extension-data",
            "00",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), extension_error_code);

    const t_appbits_error = try harness.TestHarness.init();
    defer t_appbits_error.deinit();
    const appbits_error_code = try run(
        &t_appbits_error.ctx,
        &.{
            "proto",
            "rtp",
            "build",
            "--output",
            missing_path,
            "--payload-type",
            "96",
            "--ssrc",
            "01020304",
            "--extension-format",
            "one-byte",
            "--extension-appbits",
            "1",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), appbits_error_code);

    try std.Io.Dir.cwd().writeFile(t_bad_type.ctx.io, .{
        .sub_path = malformed_path,
        .data = &[_]u8{ 0x80, 0x60 },
    });
    const t_malformed = try harness.TestHarness.init();
    defer t_malformed.deinit();
    const malformed_code = try run(
        &t_malformed.ctx,
        &.{ "proto", "rtp", "parse", "--input", malformed_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), malformed_code);
    var malformed_json = try std.json.parseFromSlice(
        std.json.Value,
        t_malformed.ctx.allocator,
        t_malformed.stderrText(),
        .{},
    );
    defer malformed_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_rtp",
        malformed_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_missing = try harness.TestHarness.init();
    defer t_missing.deinit();
    const missing_code = try run(
        &t_missing.ctx,
        &.{ "proto", "rtp", "parse", "--input", missing_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), missing_code);
    var missing_json = try std.json.parseFromSlice(
        std.json.Value,
        t_missing.ctx.allocator,
        t_missing.stderrText(),
        .{},
    );
    defer missing_json.deinit();
    try std.testing.expectEqualStrings(
        "io_error",
        missing_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_igmp_build_parse_json_and_wire_vector" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "query.raw" },
    );
    defer allocator.free(output_path);

    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    var failure: Fail = .none;
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "igmp",
            "build",
            "--output",
            output_path,
            "--type",
            "query-v3",
            "--max-response-code",
            "100",
            "--group",
            "239.1.1.1",
            "--s",
            "--qrv",
            "3",
            "--qqic",
            "125",
            "--json",
            "--",
            "192.0.2.1",
            "198.51.100.2",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);
    var build_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build.ctx.allocator,
        t_build.stdoutText(),
        .{},
    );
    defer build_json.deinit();
    try std.testing.expectEqualStrings(
        contract.igmp_contract,
        build_json.value.object.get("contract").?.string,
    );
    const build_data = build_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("build", build_data.get("action").?.string);
    try std.testing.expectEqual(@as(i64, 20), build_data.get("bytes").?.integer);
    try std.testing.expectEqualStrings(
        "query-v3",
        build_data.get("message_type").?.string,
    );
    try std.testing.expectEqual(@as(i64, 17), build_data.get("wire_type").?.integer);
    try std.testing.expectEqual(@as(i64, 1762), build_data.get("checksum").?.integer);
    try std.testing.expect(build_data.get("checksum_valid").?.bool);
    const query = build_data.get("query").?.object;
    try std.testing.expectEqual(
        @as(i64, 100),
        query.get("max_response_time_tenths").?.integer,
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        query.get("sources").?.array.items.len,
    );
    const query_flags = query.get("flags").?.object;
    try std.testing.expect(query_flags.get("s").?.bool);
    try std.testing.expectEqual(@as(i64, 3), query_flags.get("qrv").?.integer);

    const expected = [_]u8{
        0x11, 0x64, 0x06, 0xE2,
        0xEF, 0x01, 0x01, 0x01,
        0x0B, 0x7D, 0x00, 0x02,
        0xC0, 0x00, 0x02, 0x01,
        0xC6, 0x33, 0x64, 0x02,
    };
    const wire = try std.Io.Dir.cwd().readFileAlloc(
        t_build.ctx.io,
        output_path,
        allocator,
        .limited(65_535),
    );
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &expected, wire);

    const t_parse_json = try harness.TestHarness.init();
    defer t_parse_json.deinit();
    const parse_json_code = try run(
        &t_parse_json.ctx,
        &.{ "proto", "igmp", "parse", "--input", output_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_json_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse_json.ctx.allocator,
        t_parse_json.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    const parse_data = parse_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("parse", parse_data.get("action").?.string);
    try std.testing.expect(parse_data.get("checksum_valid").?.bool);

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "proto", "igmp", "parse", "--input", output_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "IGMP query-v3 (17)") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "checksum_valid=true") != null,
    );

    const malformed_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad-igmp.raw" },
    );
    defer allocator.free(malformed_path);
    try std.Io.Dir.cwd().writeFile(t_build.ctx.io, .{
        .sub_path = malformed_path,
        .data = &[_]u8{ 0x11, 0x64, 0, 0, 239, 1, 1, 1, 0, 125 },
    });
    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{ "proto", "igmp", "parse", "--input", malformed_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_igmp",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_mld_build_parse_json_and_wire_vector" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "query.raw" },
    );
    defer allocator.free(output_path);

    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    var failure: Fail = .none;
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "mld",
            "build",
            "--output",
            output_path,
            "--type",
            "query-v2",
            "--source",
            "fe80::1",
            "--destination",
            "ff02::16",
            "--max-response-code",
            "10000",
            "--multicast-address",
            "ff3e::1234",
            "--suppress-router-processing",
            "--qrv",
            "2",
            "--qqic",
            "125",
            "--json",
            "--",
            "2001:db8::1",
            "2001:db8::2",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);
    var build_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build.ctx.allocator,
        t_build.stdoutText(),
        .{},
    );
    defer build_json.deinit();
    try std.testing.expectEqualStrings(
        contract.mld_contract,
        build_json.value.object.get("contract").?.string,
    );
    const build_data = build_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 60), build_data.get("bytes").?.integer);
    try std.testing.expectEqualStrings(
        "query-v2",
        build_data.get("message_type").?.string,
    );
    try std.testing.expectEqual(@as(i64, 130), build_data.get("wire_type").?.integer);
    try std.testing.expectEqual(@as(i64, 57718), build_data.get("checksum").?.integer);
    try std.testing.expect(build_data.get("checksum_valid").?.bool);
    const query = build_data.get("query").?.object;
    try std.testing.expectEqual(
        @as(i64, 10_000),
        query.get("maximum_response_delay_ms").?.integer,
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        query.get("sources").?.array.items.len,
    );
    const query_flags = query.get("flags").?.object;
    try std.testing.expect(query_flags.get("s").?.bool);
    try std.testing.expectEqual(@as(i64, 2), query_flags.get("qrv").?.integer);

    const expected = [_]u8{
        0x82, 0x00, 0xE1, 0x76, 0x27, 0x10, 0x00, 0x00,
        0xFF, 0x3E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34,
        0x0A, 0x7D, 0x00, 0x02, 0x20, 0x01, 0x0D, 0xB8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0D, 0xB8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02,
    };
    const wire = try std.Io.Dir.cwd().readFileAlloc(
        t_build.ctx.io,
        output_path,
        allocator,
        .limited(65_535),
    );
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &expected, wire);

    const t_parse = try harness.TestHarness.init();
    defer t_parse.deinit();
    const parse_code = try run(
        &t_parse.ctx,
        &.{
            "proto",
            "mld",
            "parse",
            "--input",
            output_path,
            "--source",
            "fe80::1",
            "--destination",
            "ff02::16",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse.ctx.allocator,
        t_parse.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    const parse_data = parse_json.value.object.get("data").?.object;
    try std.testing.expect(parse_data.get("checksum_valid").?.bool);

    const t_unverified = try harness.TestHarness.init();
    defer t_unverified.deinit();
    const unverified_code = try run(
        &t_unverified.ctx,
        &.{ "proto", "mld", "parse", "--input", output_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), unverified_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_unverified.stdoutText(), "MLD query-v2 (130)") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_unverified.stdoutText(), "checksum_valid=unverified") != null,
    );

    const partial_context = try harness.TestHarness.init();
    defer partial_context.deinit();
    const partial_code = try run(
        &partial_context.ctx,
        &.{
            "proto",
            "mld",
            "parse",
            "--input",
            output_path,
            "--source",
            "fe80::1",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), partial_code);

    var tampered = try allocator.dupe(u8, &expected);
    defer allocator.free(tampered);
    tampered[30] ^= 0x01;
    const tampered_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "tampered.raw" },
    );
    defer allocator.free(tampered_path);
    try std.Io.Dir.cwd().writeFile(t_build.ctx.io, .{
        .sub_path = tampered_path,
        .data = tampered,
    });
    const t_tampered = try harness.TestHarness.init();
    defer t_tampered.deinit();
    const tampered_code = try run(
        &t_tampered.ctx,
        &.{
            "proto",
            "mld",
            "parse",
            "--input",
            tampered_path,
            "--source",
            "fe80::1",
            "--destination",
            "ff02::16",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), tampered_code);
    var tampered_json = try std.json.parseFromSlice(
        std.json.Value,
        t_tampered.ctx.allocator,
        t_tampered.stdoutText(),
        .{},
    );
    defer tampered_json.deinit();
    try std.testing.expect(
        !tampered_json.value.object.get("data").?.object.get("checksum_valid").?.bool,
    );
}

test "m5_cli_proto_igmp_mld_reports_and_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const igmp_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "report.raw" },
    );
    defer allocator.free(igmp_path);
    const mld_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "report-v2.raw" },
    );
    defer allocator.free(mld_path);
    var failure: Fail = .none;

    const t_igmp = try harness.TestHarness.init();
    defer t_igmp.deinit();
    const igmp_code = try run(
        &t_igmp.ctx,
        &.{
            "proto",
            "igmp",
            "build",
            "--output",
            igmp_path,
            "--type",
            "report-v3",
            "--json",
            "--",
            "allow-new-sources|239.1.1.1|192.0.2.1;192.0.2.2",
            "mode-is-exclude|239.2.2.2|",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), igmp_code);
    var igmp_json = try std.json.parseFromSlice(
        std.json.Value,
        t_igmp.ctx.allocator,
        t_igmp.stdoutText(),
        .{},
    );
    defer igmp_json.deinit();
    const igmp_data = igmp_json.value.object.get("data").?.object;
    try std.testing.expect(igmp_data.get("checksum_valid").?.bool);
    const igmp_records = igmp_data.get("report").?.object.get("records").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), igmp_records.len);
    try std.testing.expectEqualStrings(
        "allow-new-sources",
        igmp_records[0].object.get("record_type").?.object.get("name").?.string,
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        igmp_records[0].object.get("sources").?.array.items.len,
    );

    const t_bad_query = try harness.TestHarness.init();
    defer t_bad_query.deinit();
    const bad_query_code = try run(
        &t_bad_query.ctx,
        &.{
            "proto",
            "igmp",
            "build",
            "--output",
            igmp_path,
            "--type",
            "query-v3",
            "--group",
            "0.0.0.0",
            "--json",
            "--",
            "192.0.2.1",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 2), bad_query_code);

    const t_mld = try harness.TestHarness.init();
    defer t_mld.deinit();
    const mld_code = try run(
        &t_mld.ctx,
        &.{
            "proto",
            "mld",
            "build",
            "--output",
            mld_path,
            "--type",
            "report-v2",
            "--source",
            "fe80::1",
            "--destination",
            "ff02::16",
            "--json",
            "--",
            "mode-is-include|ff3e::1|2001:db8::1",
            "block-old-sources|ff3e::2|",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), mld_code);
    var mld_json = try std.json.parseFromSlice(
        std.json.Value,
        t_mld.ctx.allocator,
        t_mld.stdoutText(),
        .{},
    );
    defer mld_json.deinit();
    const mld_data = mld_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 64), mld_data.get("bytes").?.integer);
    try std.testing.expect(mld_data.get("checksum_valid").?.bool);
    const mld_records = mld_data.get("report").?.object.get("records").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), mld_records.len);
    try std.testing.expectEqual(
        @as(usize, 1),
        mld_records[0].object.get("sources").?.array.items.len,
    );

    const malformed_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad-mld.raw" },
    );
    defer allocator.free(malformed_path);
    var malformed_data: [26]u8 = @splat(0);
    malformed_data[0] = 130;
    try std.Io.Dir.cwd().writeFile(t_mld.ctx.io, .{
        .sub_path = malformed_path,
        .data = &malformed_data,
    });
    const t_bad_mld = try harness.TestHarness.init();
    defer t_bad_mld.deinit();
    const bad_mld_code = try run(
        &t_bad_mld.ctx,
        &.{ "proto", "mld", "parse", "--input", malformed_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_mld_code);
    var bad_mld_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad_mld.ctx.allocator,
        t_bad_mld.stderrText(),
        .{},
    );
    defer bad_mld_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_mld",
        bad_mld_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_tls_parse_json_and_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const input_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "client-hello.bin" },
    );
    defer allocator.free(input_path);
    const bad_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad-tls.bin" },
    );
    defer allocator.free(bad_path);
    const fixture = try buildTlsClientHelloFixture(allocator);
    defer allocator.free(fixture);
    const t_write = try harness.TestHarness.init();
    defer t_write.deinit();
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = input_path,
        .data = fixture,
    });
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = bad_path,
        .data = &.{ 1, 2, 3 },
    });

    var failure: Fail = .none;
    const t_json = try harness.TestHarness.init();
    defer t_json.deinit();
    const json_code = try run(
        &t_json.ctx,
        &.{ "proto", "tls", "parse", "--input", input_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), json_code);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        t_json.ctx.allocator,
        t_json.stdoutText(),
        .{},
    );
    defer parsed.deinit();
    try std.testing.expectEqualStrings(
        contract.tls_contract,
        parsed.value.object.get("contract").?.string,
    );
    const data = parsed.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), data.get("record_count").?.integer);
    const hello = data.get("handshakes").?.array.items[0].object;
    try std.testing.expectEqualStrings("client_hello", hello.get("kind").?.string);
    try std.testing.expectEqualStrings("example.com", hello.get("server_name").?.string);
    try std.testing.expectEqualStrings(
        "h2",
        hello.get("alpn").?.array.items[0].string,
    );
    try std.testing.expectEqual(
        @as(i64, 0x0304),
        hello.get("supported_versions").?.array.items[0].integer,
    );

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "proto", "tls", "parse", "--input", input_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "client-hello") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "sni=example.com") != null,
    );

    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{ "proto", "tls", "parse", "--input", bad_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_tls",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );
}

fn appendTlsTestU16(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u16,
) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn buildTlsClientHelloFixture(
    allocator: std.mem.Allocator,
) ![]u8 {
    var extensions: std.ArrayList(u8) = .empty;
    defer extensions.deinit(allocator);
    try appendTlsTestU16(allocator, &extensions, 0);
    try appendTlsTestU16(allocator, &extensions, 16);
    try appendTlsTestU16(allocator, &extensions, 14);
    try extensions.append(allocator, 0);
    try appendTlsTestU16(allocator, &extensions, 11);
    try extensions.appendSlice(allocator, "example.com");
    try appendTlsTestU16(allocator, &extensions, 16);
    try appendTlsTestU16(allocator, &extensions, 5);
    try appendTlsTestU16(allocator, &extensions, 3);
    try extensions.append(allocator, 2);
    try extensions.appendSlice(allocator, "h2");
    try appendTlsTestU16(allocator, &extensions, 43);
    try appendTlsTestU16(allocator, &extensions, 3);
    try extensions.append(allocator, 2);
    try appendTlsTestU16(allocator, &extensions, 0x0304);

    var hello: std.ArrayList(u8) = .empty;
    defer hello.deinit(allocator);
    try appendTlsTestU16(allocator, &hello, 0x0303);
    try hello.appendNTimes(allocator, 0x11, 32);
    try hello.append(allocator, 0);
    try appendTlsTestU16(allocator, &hello, 2);
    try appendTlsTestU16(allocator, &hello, 0x1301);
    try hello.append(allocator, 1);
    try hello.append(allocator, 0);
    try appendTlsTestU16(allocator, &hello, @intCast(extensions.items.len));
    try hello.appendSlice(allocator, extensions.items);

    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(allocator);
    try handshake.append(allocator, 1);
    try handshake.append(allocator, 0);
    try handshake.append(allocator, @truncate(hello.items.len >> 8));
    try handshake.append(allocator, @truncate(hello.items.len));
    try handshake.appendSlice(allocator, hello.items);

    var record: std.ArrayList(u8) = .empty;
    errdefer record.deinit(allocator);
    try record.append(allocator, 22);
    try appendTlsTestU16(allocator, &record, 0x0303);
    try appendTlsTestU16(allocator, &record, @intCast(handshake.items.len));
    try record.appendSlice(allocator, handshake.items);
    return record.toOwnedSlice(allocator);
}

test "m5_cli_lab_multicast_analyze_filter_and_replay" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const input_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "multicast.pcapng" },
    );
    defer allocator.free(input_path);
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "igmp-only.pcapng" },
    );
    defer allocator.free(output_path);

    const capture = try buildMulticastCliCapture(allocator);
    defer allocator.free(capture);
    const t_setup = try harness.TestHarness.init();
    defer t_setup.deinit();
    try std.Io.Dir.cwd().writeFile(t_setup.ctx.io, .{
        .sub_path = input_path,
        .data = capture,
    });

    var failure: Fail = .none;
    const t_analyze = try harness.TestHarness.init();
    defer t_analyze.deinit();
    const analyze_code = try run(
        &t_analyze.ctx,
        &.{ "lab", "analyze", "--input", input_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), analyze_code);
    var analyze_json = try std.json.parseFromSlice(
        std.json.Value,
        t_analyze.ctx.allocator,
        t_analyze.stdoutText(),
        .{},
    );
    defer analyze_json.deinit();
    const analyze_data = analyze_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 2), analyze_data.get("igmp_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 1), analyze_data.get("igmp_retransmissions").?.integer);
    try std.testing.expectEqual(@as(i64, 2), analyze_data.get("mld_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 3), analyze_data.get("multicast_group_count").?.integer);
    const groups = analyze_data.get("multicast_groups").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), groups.len);
    try std.testing.expectEqualStrings(
        "igmp",
        groups[0].object.get("protocol").?.string,
    );
    try std.testing.expectEqualStrings(
        "239.1.1.1",
        groups[0].object.get("group").?.string,
    );

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "lab", "analyze", "--input", input_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "igmp messages=2") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "mld messages=2") != null,
    );

    const t_replay = try harness.TestHarness.init();
    defer t_replay.deinit();
    const replay_code = try run(
        &t_replay.ctx,
        &.{ "lab", "replay", "--input", input_path, "--ndjson" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), replay_code);
    var replay_lines = std.mem.splitScalar(u8, t_replay.stdoutText(), '\n');
    const first_line = replay_lines.next().?;
    var first_event = try std.json.parseFromSlice(
        std.json.Value,
        t_replay.ctx.allocator,
        first_line,
        .{},
    );
    defer first_event.deinit();
    const first_multicast = first_event.value.object.get("multicast").?.object;
    try std.testing.expectEqualStrings(
        "igmp",
        first_multicast.get("protocol").?.string,
    );
    try std.testing.expect(first_multicast.get("query").?.bool == false);
    try std.testing.expectEqual(@as(i64, 1), first_multicast.get("record_count").?.integer);

    const t_filter = try harness.TestHarness.init();
    defer t_filter.deinit();
    const filter_code = try run(
        &t_filter.ctx,
        &.{
            "lab",
            "filter",
            "--input",
            input_path,
            "--output",
            output_path,
            "--multicast-protocol",
            "igmp",
            "--multicast-group",
            "239.1.1.1",
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), filter_code);
    var filter_json = try std.json.parseFromSlice(
        std.json.Value,
        t_filter.ctx.allocator,
        t_filter.stdoutText(),
        .{},
    );
    defer filter_json.deinit();
    const filter_data = filter_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), filter_data.get("matched_groups").?.integer);
    try std.testing.expectEqual(@as(i64, 2), filter_data.get("written_frames").?.integer);

    const t_filtered_analyze = try harness.TestHarness.init();
    defer t_filtered_analyze.deinit();
    const filtered_analyze_code = try run(
        &t_filtered_analyze.ctx,
        &.{ "lab", "analyze", "--input", output_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), filtered_analyze_code);
    var filtered_json = try std.json.parseFromSlice(
        std.json.Value,
        t_filtered_analyze.ctx.allocator,
        t_filtered_analyze.stdoutText(),
        .{},
    );
    defer filtered_json.deinit();
    const filtered_data = filtered_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 2), filtered_data.get("igmp_messages").?.integer);
    try std.testing.expectEqual(@as(i64, 0), filtered_data.get("mld_messages").?.integer);
}

fn buildMulticastCliCapture(
    allocator: std.mem.Allocator,
) ![]u8 {
    const igmp_source = [_]nz_net.net.ip.Ipv4Address{
        nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 }),
    };
    const report_records = [_]nz_net.pkt.igmp.GroupRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = nz_net.net.ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        .sources = &igmp_source,
    }};
    const igmp_report = try nz_net.pkt.igmp.encode(allocator, .{ .report_v3 = .{
        .records = &report_records,
    } }, .{});
    defer allocator.free(igmp_report);

    const mld_query_source = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const mld_report_source = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const mld_query = try nz_net.pkt.mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .query_v2 = .{
            .maximum_response_code = 1_000,
            .multicast_address = nz_net.net.ip.Ipv6Address.zero(),
        } },
        .{
            .source = mld_query_source,
            .destination = nz_net.pkt.mld.all_nodes,
        },
        .{},
    );
    defer allocator.free(mld_query);
    const mld_source = [_]nz_net.net.ip.Ipv6Address{
        nz_net.net.ip.Ipv6Address.fromGroups(
            .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
        ),
    };
    const mld_records = [_]nz_net.pkt.mld.AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = nz_net.net.ip.Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
        ),
        .sources = &mld_source,
    }};
    const mld_report = try nz_net.pkt.mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v2 = .{ .records = &mld_records } },
        .{
            .source = mld_report_source,
            .destination = nz_net.pkt.mld.all_mldv2_routers,
        },
        .{},
    );
    defer allocator.free(mld_report);

    var builder = nz_net.sys.pcapng.Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{ .user_application = "nz cli multicast test" });
    _ = try builder.writeInterface(.{
        .link_type = .ethernet,
        .timestamp_resolution = nz_net.sys.pcapng.TimestampResolution.nanoseconds(),
    });
    const source_mac = nz_net.net.EthernetAddress.fromBytes(
        .{ 0x02, 0, 0, 0, 0, 1 },
    );
    const dest_v4 = nz_net.net.EthernetAddress.fromBytes(
        .{ 0x01, 0x00, 0x5e, 0, 0, 0x16 },
    );
    const dest_v6 = nz_net.net.EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0, 0, 0, 0x16 },
    );

    try writeCliIgmpFrame(
        &builder,
        allocator,
        nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        nz_net.pkt.igmp.all_igmpv3_routers,
        source_mac,
        dest_v4,
        igmp_report,
        nz_net.lab.base_timestamp_ns,
    );
    try writeCliIgmpFrame(
        &builder,
        allocator,
        nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        nz_net.pkt.igmp.all_igmpv3_routers,
        source_mac,
        dest_v4,
        igmp_report,
        nz_net.lab.base_timestamp_ns + 1_000_000,
    );
    try writeCliMldFrame(
        &builder,
        allocator,
        mld_query_source,
        nz_net.pkt.mld.all_nodes,
        source_mac,
        dest_v6,
        mld_query,
        nz_net.lab.base_timestamp_ns + 2_000_000,
    );
    try writeCliMldFrame(
        &builder,
        allocator,
        mld_report_source,
        nz_net.pkt.mld.all_mldv2_routers,
        source_mac,
        dest_v6,
        mld_report,
        nz_net.lab.base_timestamp_ns + 3_000_000,
    );
    return builder.finish();
}

fn writeCliIgmpFrame(
    builder: *nz_net.sys.pcapng.Builder,
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv4Address,
    destination: nz_net.net.ip.Ipv4Address,
    source_mac: nz_net.net.EthernetAddress,
    destination_mac: nz_net.net.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const ip_bytes = try (nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 1,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 1,
        .protocol = nz_net.pkt.Ipv4Protocol.fromU8(2),
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, payload);
    defer allocator.free(ip_bytes);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = destination_mac,
        .source = source_mac,
        .ether_type = .ipv4,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

fn writeCliMldFrame(
    builder: *nz_net.sys.pcapng.Builder,
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv6Address,
    destination: nz_net.net.ip.Ipv6Address,
    source_mac: nz_net.net.EthernetAddress,
    destination_mac: nz_net.net.EthernetAddress,
    payload: []const u8,
    timestamp: u64,
) !void {
    const ip_bytes = try (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 1,
        .source = source,
        .destination = destination,
        .payload = payload,
    }).encode(allocator);
    defer allocator.free(ip_bytes);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = destination_mac,
        .source = source_mac,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip_bytes);
    defer allocator.free(frame);
    try builder.writePacket(.{
        .interface_id = 0,
        .timestamp = timestamp,
        .data = frame,
    });
}

test "m5_cli_proto_dnssec_parse_json_and_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const input_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dnssec.msg" },
    );
    defer allocator.free(input_path);
    const bad_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad-dnssec.msg" },
    );
    defer allocator.free(bad_path);
    const malformed_record_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "malformed-ds.msg" },
    );
    defer allocator.free(malformed_record_path);

    const fixture = try buildCliDnssecMessage(allocator);
    defer allocator.free(fixture);
    const malformed_rr = try buildCliMalformedDsMessage(allocator);
    defer allocator.free(malformed_rr);
    const t_write = try harness.TestHarness.init();
    defer t_write.deinit();
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = input_path,
        .data = fixture,
    });
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = bad_path,
        .data = &.{ 1, 2, 3 },
    });
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = malformed_record_path,
        .data = malformed_rr,
    });

    var failure: Fail = .none;
    const t_json = try harness.TestHarness.init();
    defer t_json.deinit();
    const json_code = try run(
        &t_json.ctx,
        &.{ "proto", "dnssec", "parse", "--input", input_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), json_code);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        t_json.ctx.allocator,
        t_json.stdoutText(),
        .{},
    );
    defer parsed.deinit();
    try std.testing.expectEqualStrings(
        contract.dnssec_contract,
        parsed.value.object.get("contract").?.string,
    );
    const data = parsed.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 5), data.get("record_count").?.integer);
    const counts = data.get("counts").?.object;
    try std.testing.expectEqual(@as(i64, 1), counts.get("dnskey").?.integer);
    try std.testing.expectEqual(@as(i64, 1), counts.get("ds").?.integer);
    try std.testing.expectEqual(@as(i64, 1), counts.get("rrsig").?.integer);
    try std.testing.expectEqual(@as(i64, 1), counts.get("nsec").?.integer);
    try std.testing.expectEqual(@as(i64, 1), counts.get("nsec3").?.integer);
    const records = data.get("records").?.array.items;
    try std.testing.expectEqualStrings("DNSKEY", records[0].object.get("type").?.string);
    try std.testing.expectEqual(@as(i64, 15), records[0].object.get("algorithm").?.integer);
    try std.testing.expect(records[0].object.get("algorithm_supported").?.bool);
    try std.testing.expectEqualStrings("RRSIG", records[2].object.get("type").?.string);
    try std.testing.expectEqualStrings(
        "example.com.",
        records[2].object.get("signer_name").?.string,
    );

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "proto", "dnssec", "parse", "--input", input_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "dnskey owner=example.com.") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "rrsig owner=example.com.") != null,
    );

    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{ "proto", "dnssec", "parse", "--input", bad_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_dnssec",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );

    const t_bad_record = try harness.TestHarness.init();
    defer t_bad_record.deinit();
    const bad_record_code = try run(
        &t_bad_record.ctx,
        &.{
            "proto",
            "dnssec",
            "parse",
            "--input",
            malformed_record_path,
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_record_code);
}

test "m5_cli_proto_dot_build_parse_json_and_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const dns_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dns.msg" },
    );
    defer allocator.free(dns_path);
    const dot_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "stream.dot" },
    );
    defer allocator.free(dot_path);
    const bad_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad.dot" },
    );
    defer allocator.free(bad_path);
    const fixture = try buildCliDnssecMessage(allocator);
    defer allocator.free(fixture);
    const t_write = try harness.TestHarness.init();
    defer t_write.deinit();
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = dns_path,
        .data = fixture,
    });
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = bad_path,
        .data = &.{ 0, 10, 1, 2, 3 },
    });

    var failure: Fail = .none;
    const t_build = try harness.TestHarness.init();
    defer t_build.deinit();
    const build_code = try run(
        &t_build.ctx,
        &.{
            "proto",
            "dot",
            "build",
            "--input",
            dns_path,
            "--output",
            dot_path,
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_code);
    var build_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build.ctx.allocator,
        t_build.stdoutText(),
        .{},
    );
    defer build_json.deinit();
    try std.testing.expectEqualStrings(
        contract.dot_contract,
        build_json.value.object.get("contract").?.string,
    );
    const build_data = build_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), build_data.get("frame_count").?.integer);
    try std.testing.expectEqual(
        @as(i64, @intCast(fixture.len)),
        build_data.get("frames").?.array.items[0].object.get("length").?.integer,
    );

    const t_parse = try harness.TestHarness.init();
    defer t_parse.deinit();
    const parse_code = try run(
        &t_parse.ctx,
        &.{ "proto", "dot", "parse", "--input", dot_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_code);
    var parse_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse.ctx.allocator,
        t_parse.stdoutText(),
        .{},
    );
    defer parse_json.deinit();
    const parse_data = parse_json.value.object.get("data").?.object;
    try std.testing.expectEqual(@as(i64, 1), parse_data.get("frame_count").?.integer);
    const frame = parse_data.get("frames").?.array.items[0].object;
    try std.testing.expectEqual(@as(i64, 0x1234), frame.get("id").?.integer);
    try std.testing.expectEqual(@as(i64, 5), frame.get("answer_count").?.integer);

    const t_human = try harness.TestHarness.init();
    defer t_human.deinit();
    const human_code = try run(
        &t_human.ctx,
        &.{ "proto", "dot", "parse", "--input", dot_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), human_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_human.stdoutText(), "frame #0") != null,
    );

    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{ "proto", "dot", "parse", "--input", bad_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_dot",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );
}

test "m5_cli_proto_doh_build_parse_json_and_errors" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const dns_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dns.msg" },
    );
    defer allocator.free(dns_path);
    const get_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "get.http" },
    );
    defer allocator.free(get_path);
    const post_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "post.http" },
    );
    defer allocator.free(post_path);
    const bad_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "bad.http" },
    );
    defer allocator.free(bad_path);
    const fixture = try buildCliDnssecMessage(allocator);
    defer allocator.free(fixture);
    const t_write = try harness.TestHarness.init();
    defer t_write.deinit();
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = dns_path,
        .data = fixture,
    });
    try std.Io.Dir.cwd().writeFile(t_write.ctx.io, .{
        .sub_path = bad_path,
        .data = "GET /dns-query HTTP/1.1\r\nHost: doh.example\r\n\r\n",
    });

    var failure: Fail = .none;
    const t_build_get = try harness.TestHarness.init();
    defer t_build_get.deinit();
    const build_get_code = try run(
        &t_build_get.ctx,
        &.{
            "proto",
            "doh",
            "build",
            "--method",
            "get",
            "--host",
            "doh.example",
            "--input",
            dns_path,
            "--output",
            get_path,
            "--json",
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_get_code);
    var build_get_json = try std.json.parseFromSlice(
        std.json.Value,
        t_build_get.ctx.allocator,
        t_build_get.stdoutText(),
        .{},
    );
    defer build_get_json.deinit();
    try std.testing.expectEqualStrings(
        contract.doh_contract,
        build_get_json.value.object.get("contract").?.string,
    );
    try std.testing.expectEqualStrings(
        "GET",
        build_get_json.value.object.get("data").?.object.get("method").?.string,
    );

    const t_parse_get = try harness.TestHarness.init();
    defer t_parse_get.deinit();
    const parse_get_code = try run(
        &t_parse_get.ctx,
        &.{ "proto", "doh", "parse", "--input", get_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_get_code);
    var parse_get_json = try std.json.parseFromSlice(
        std.json.Value,
        t_parse_get.ctx.allocator,
        t_parse_get.stdoutText(),
        .{},
    );
    defer parse_get_json.deinit();
    const get_data = parse_get_json.value.object.get("data").?.object;
    try std.testing.expectEqualStrings("request", get_data.get("kind").?.string);
    try std.testing.expectEqualStrings("GET", get_data.get("method").?.string);
    try std.testing.expectEqual(@as(i64, 0x1234), get_data.get("dns_id").?.integer);
    try std.testing.expectEqual(@as(i64, 5), get_data.get("answer_count").?.integer);

    const t_build_post = try harness.TestHarness.init();
    defer t_build_post.deinit();
    const build_post_code = try run(
        &t_build_post.ctx,
        &.{
            "proto",
            "doh",
            "build",
            "--method",
            "post",
            "--host",
            "doh.example",
            "--input",
            dns_path,
            "--output",
            post_path,
        },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), build_post_code);

    const t_parse_post = try harness.TestHarness.init();
    defer t_parse_post.deinit();
    const parse_post_code = try run(
        &t_parse_post.ctx,
        &.{ "proto", "doh", "parse", "--input", post_path },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 0), parse_post_code);
    try std.testing.expect(
        std.mem.indexOf(u8, t_parse_post.stdoutText(), "method=POST") != null,
    );

    const t_bad = try harness.TestHarness.init();
    defer t_bad.deinit();
    const bad_code = try run(
        &t_bad.ctx,
        &.{ "proto", "doh", "parse", "--input", bad_path, "--json" },
        &failure,
    );
    try std.testing.expectEqual(@as(i32, 1), bad_code);
    var bad_json = try std.json.parseFromSlice(
        std.json.Value,
        t_bad.ctx.allocator,
        t_bad.stderrText(),
        .{},
    );
    defer bad_json.deinit();
    try std.testing.expectEqualStrings(
        "invalid_doh",
        bad_json.value.object.get("error").?.object.get("code").?.string,
    );
}

fn buildCliDnssecMessage(allocator: std.mem.Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendCliDnsHeader(allocator, &out, 0x1234, 0x8180, 0, 5, 0, 0);

    var dnskey_rdata: [36]u8 = undefined;
    std.mem.writeInt(u16, dnskey_rdata[0..2], 257, .big);
    dnskey_rdata[2] = 3;
    dnskey_rdata[3] = 15;
    @memset(dnskey_rdata[4..], 0x42);
    const key_tag = nz_net.pkt.dnssec.keyTag(&dnskey_rdata);
    try appendCliRecord(
        allocator,
        &out,
        "example.com.",
        48,
        3600,
        &dnskey_rdata,
    );

    const digest = try nz_net.pkt.dnssec.dsDigest(
        allocator,
        "example.com.",
        &dnskey_rdata,
        .sha256,
    );
    defer allocator.free(digest);
    var ds_rdata: std.ArrayList(u8) = .empty;
    defer ds_rdata.deinit(allocator);
    try appendCliU16(allocator, &ds_rdata, key_tag);
    try ds_rdata.append(allocator, 15);
    try ds_rdata.append(allocator, 2);
    try ds_rdata.appendSlice(allocator, digest);
    try appendCliRecord(
        allocator,
        &out,
        "example.com.",
        43,
        3600,
        ds_rdata.items,
    );

    var rrsig_rdata: std.ArrayList(u8) = .empty;
    defer rrsig_rdata.deinit(allocator);
    try appendCliU16(allocator, &rrsig_rdata, 1);
    try rrsig_rdata.append(allocator, 8);
    try rrsig_rdata.append(allocator, 2);
    try appendCliU32(allocator, &rrsig_rdata, 300);
    try appendCliU32(allocator, &rrsig_rdata, 0x6553FF10);
    try appendCliU32(allocator, &rrsig_rdata, 0x6553E2F0);
    try appendCliU16(allocator, &rrsig_rdata, key_tag);
    try appendCliName(allocator, &rrsig_rdata, "example.com.");
    const signature_bytes: [64]u8 = @splat(0x11);
    try rrsig_rdata.appendSlice(allocator, &signature_bytes);
    try appendCliRecord(
        allocator,
        &out,
        "example.com.",
        46,
        300,
        rrsig_rdata.items,
    );

    var nsec_rdata: std.ArrayList(u8) = .empty;
    defer nsec_rdata.deinit(allocator);
    try appendCliName(allocator, &nsec_rdata, "a.example.com.");
    try nsec_rdata.appendSlice(allocator, &.{ 0, 4, 0x40, 0, 0, 0x08 });
    try appendCliRecord(
        allocator,
        &out,
        "example.com.",
        47,
        300,
        nsec_rdata.items,
    );

    var nsec3_rdata: std.ArrayList(u8) = .empty;
    defer nsec3_rdata.deinit(allocator);
    try nsec3_rdata.append(allocator, 1);
    try nsec3_rdata.append(allocator, 0);
    try appendCliU16(allocator, &nsec3_rdata, 1);
    try nsec3_rdata.append(allocator, 1);
    try nsec3_rdata.append(allocator, 0xAA);
    try nsec3_rdata.append(allocator, 20);
    const next_hashed: [20]u8 = @splat(0xBB);
    try nsec3_rdata.appendSlice(allocator, &next_hashed);
    try nsec3_rdata.appendSlice(allocator, &.{ 0, 4, 0x40, 0, 0, 0x08 });
    try appendCliRecord(
        allocator,
        &out,
        "hash.example.com.",
        50,
        300,
        nsec3_rdata.items,
    );
    return out.toOwnedSlice(allocator);
}

fn buildCliMalformedDsMessage(allocator: std.mem.Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendCliDnsHeader(allocator, &out, 0x4321, 0x8180, 0, 1, 0, 0);
    try appendCliRecord(allocator, &out, "example.com.", 43, 60, &.{0});
    return out.toOwnedSlice(allocator);
}

fn appendCliDnsHeader(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    id: u16,
    flags: u16,
    questions: u16,
    answers: u16,
    authorities: u16,
    additionals: u16,
) !void {
    var header: [12]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], id, .big);
    std.mem.writeInt(u16, header[2..4], flags, .big);
    std.mem.writeInt(u16, header[4..6], questions, .big);
    std.mem.writeInt(u16, header[6..8], answers, .big);
    std.mem.writeInt(u16, header[8..10], authorities, .big);
    std.mem.writeInt(u16, header[10..12], additionals, .big);
    try out.appendSlice(allocator, &header);
}

fn appendCliRecord(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    owner: []const u8,
    record_type: u16,
    ttl: u32,
    rdata: []const u8,
) !void {
    try appendCliName(allocator, out, owner);
    try appendCliU16(allocator, out, record_type);
    try appendCliU16(allocator, out, 1);
    try appendCliU32(allocator, out, ttl);
    try appendCliU16(allocator, out, @intCast(rdata.len));
    try out.appendSlice(allocator, rdata);
}

fn appendCliName(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    name: []const u8,
) !void {
    var labels = std.mem.splitScalar(u8, name, '.');
    while (labels.next()) |label| {
        if (label.len == 0) continue;
        try out.append(allocator, @intCast(label.len));
        try out.appendSlice(allocator, label);
    }
    try out.append(allocator, 0);
}

fn appendCliU16(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u16,
) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendCliU32(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u32,
) !void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}
