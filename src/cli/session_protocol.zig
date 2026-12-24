//! M2 会话与 M1 工具 API 的适配、NDJSON 事件和历史渲染。

const std = @import("std");
const api = @import("api.zig");
const contract = @import("contract.zig");
const protocol = @import("protocol.zig");
const session = @import("session.zig");
const tool_model = @import("tool_model.zig");

const ToolJobContext = struct {
    arena: std.heap.ArenaAllocator,
    io: std.Io,
    selector: []const u8,
    arguments: []const []const u8,
    format: contract.OutputFormat,
    prepared: bool = false,
    emitted: bool = false,
    rendered: []const u8 = "",
    stream: session.StreamKind = .stdout,
    failure_code: []const u8 = "execution_failed",
    failure_message: []const u8 = "",
};

/// 通过会话运行时执行一个 M1 工具命令。
///
/// 未知与聚合/受限拒绝也以失败会话返回，保持 CLI 错误契约一致。
pub fn startTool(
    manager: *session.Manager,
    io: std.Io,
    selector: []const u8,
    tool_arguments: []const []const u8,
    format: contract.OutputFormat,
    options: session.StartOptions,
) !session.SessionId {
    const allocator = manager.allocatorOf();

    var lookup_arena = std.heap.ArenaAllocator.init(allocator);
    defer lookup_arena.deinit();
    const command = try tool_model.findModernCommand(
        lookup_arena.allocator(),
        selector,
    );
    const descriptor: ?contract.ToolDescriptor = if (command) |found|
        tool_model.descriptorForCommand(found)
    else
        null;

    var rules_owned = false;
    var secret_rules: []session.SecretRule = &.{};
    defer if (rules_owned) allocator.free(secret_rules);
    if (descriptor) |desc| {
        secret_rules = try secretRulesForDescriptor(allocator, desc);
        rules_owned = secret_rules.len > 0;
    }

    const context = try allocator.create(ToolJobContext);
    context.* = .{
        .arena = .init(allocator),
        .io = io,
        .selector = &.{},
        .arguments = &.{},
        .format = format,
    };
    errdefer {
        context.arena.deinit();
        allocator.destroy(context);
    }
    const arena_allocator = context.arena.allocator();
    context.selector = try arena_allocator.dupe(u8, selector);
    const arguments_copy = try arena_allocator.alloc([]const u8, tool_arguments.len);
    for (tool_arguments, 0..) |argument, index| {
        arguments_copy[index] = try arena_allocator.dupe(u8, argument);
    }
    context.arguments = arguments_copy;

    const history_arguments: []const []const u8 = if (descriptor != null)
        tool_arguments
    else
        &.{};
    return try manager.start(.{
        .tool_id = if (descriptor) |desc| desc.id else null,
        .tool_name = if (descriptor) |desc| desc.name else selector,
        .arguments = history_arguments,
        .secret_rules = secret_rules,
        .options = options,
    }, .{
        .context = @ptrCast(context),
        .step = toolJobStep,
        .deinit = toolJobDeinit,
    });
}

fn secretRulesForDescriptor(
    allocator: std.mem.Allocator,
    descriptor: contract.ToolDescriptor,
) ![]session.SecretRule {
    const count = descriptor.safety.secrets.len;
    if (count == 0) return &.{};
    const rules = try allocator.alloc(session.SecretRule, count);
    errdefer allocator.free(rules);
    for (descriptor.safety.secrets, 0..) |secret_name, index| {
        var short_key: ?u8 = null;
        var consumes_value = true;
        if (descriptor.schema) |schema| {
            for (schema.specs) |spec| {
                if (std.mem.eql(u8, spec.long_name, secret_name)) {
                    short_key = spec.key;
                    consumes_value = spec.value_kind != .boolean;
                    break;
                }
            }
        }
        rules[index] = .{
            .long_name = secret_name,
            .short_key = short_key,
            .consumes_value = consumes_value,
        };
    }
    return rules;
}

fn toolJobStep(context: *anyopaque, driver: *session.Driver) error{OutOfMemory}!session.StepResult {
    const self: *ToolJobContext = @ptrCast(@alignCast(context));
    if (self.emitted) return terminalResult(self);
    if (!self.prepared) {
        const outcome = try api.call(
            self.arena.allocator(),
            self.io,
            self.selector,
            self.arguments,
        );
        switch (outcome) {
            .success => {
                self.rendered = try renderOutcomeForJob(
                    self.arena.allocator(),
                    outcome,
                    self.format,
                );
                self.stream = .stdout;
            },
            .failure => |failure| {
                const redacted_message = try driver.redactText(
                    self.arena.allocator(),
                    failure.message,
                );
                var redacted_outcome = outcome;
                redacted_outcome.failure.message = redacted_message;
                self.rendered = try renderOutcomeForJob(
                    self.arena.allocator(),
                    redacted_outcome,
                    self.format,
                );
                self.stream = .stderr;
                self.failure_code = failure.code;
                self.failure_message = redacted_message;
            },
        }
        self.prepared = true;
    }

    if (self.rendered.len == 0) {
        self.emitted = true;
        return terminalResult(self);
    }
    const result = if (self.stream == .stdout)
        try driver.emitOutput(self.rendered)
    else
        try driver.emitError(self.rendered);
    return switch (result) {
        .blocked => .waiting_output,
        .accepted, .dropped, .limit_exceeded => blk: {
            self.rendered = &.{};
            self.emitted = true;
            break :blk .yielded;
        },
        .inactive => .{ .failed = .{
            .code = "session_inactive",
            .message = "session became inactive while emitting result",
        } },
    };
}

fn terminalResult(self: *const ToolJobContext) session.StepResult {
    if (self.stream == .stderr) {
        return .{ .failed = .{
            .code = self.failure_code,
            .message = self.failure_message,
        } };
    }
    return .{ .completed = .{ .exit_code = 0 } };
}

fn renderOutcomeForJob(
    allocator: std.mem.Allocator,
    outcome: api.Outcome,
    format: contract.OutputFormat,
) error{OutOfMemory}![]u8 {
    return protocol.renderOutcome(allocator, outcome, format) catch
        return error.OutOfMemory;
}

fn toolJobDeinit(context: *anyopaque, allocator: std.mem.Allocator) void {
    const self: *ToolJobContext = @ptrCast(@alignCast(context));
    self.arena.deinit();
    allocator.destroy(self);
}

/// 把一条会话事件渲染成单行 `nz.event.v1` NDJSON（含换行）。
pub fn renderEventNdjson(
    allocator: std.mem.Allocator,
    event: *const session.Event,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.event_contract);
    try json.objectField("type");
    try json.write("session_event");
    try json.objectField("event");
    try json.write(event.kind.text());
    try json.objectField("session_id");
    try json.write(event.session_id);
    try json.objectField("seq");
    try json.write(event.seq);
    try json.objectField("stream");
    try json.write(event.stream.text());
    try json.objectField("text");
    try json.write(event.text);
    try json.objectField("exit_code");
    if (event.exit_code) |code| try json.write(code) else try json.write(null);
    try json.objectField("metrics");
    try writeMetrics(&json, event.metrics);
    try json.endObject();
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

/// 把 manager 的全部会话历史渲染为 `nz.history.v1` JSON。
pub fn renderHistoryJson(
    allocator: std.mem.Allocator,
    manager: *const session.Manager,
) ![]u8 {
    const snapshots = try manager.history(allocator);
    defer allocator.free(snapshots);
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.history_contract);
    try json.objectField("sessions");
    try json.beginArray();
    for (snapshots) |snapshot| {
        try json.beginObject();
        try json.objectField("id");
        try json.write(snapshot.id);
        try json.objectField("tool_id");
        if (snapshot.tool_id) |tool_id| try json.write(tool_id) else try json.write(null);
        try json.objectField("tool_name");
        try json.write(snapshot.tool_name);
        try json.objectField("mode");
        try json.write(snapshot.mode.text());
        try json.objectField("state");
        try json.write(snapshot.state.text());
        try json.objectField("exit_code");
        if (snapshot.exit_code) |code| try json.write(code) else try json.write(null);
        try json.objectField("started_at_ms");
        try json.write(snapshot.started_at_ms);
        try json.objectField("finished_at_ms");
        if (snapshot.finished_at_ms) |finished| try json.write(finished) else try json.write(null);
        try json.objectField("timeout_ms");
        if (snapshot.timeout_ms) |timeout| try json.write(timeout) else try json.write(null);
        try json.objectField("arguments");
        try json.beginArray();
        for (snapshot.redacted_arguments) |argument| try json.write(argument);
        try json.endArray();
        try json.objectField("metrics");
        try writeMetrics(&json, snapshot.metrics);
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeMetrics(json: *std.json.Stringify, metrics: session.Metrics) !void {
    try json.beginObject();
    try json.objectField("accepted_events");
    try json.write(metrics.accepted_events);
    try json.objectField("accepted_bytes");
    try json.write(metrics.accepted_bytes);
    try json.objectField("dropped_events");
    try json.write(metrics.dropped_events);
    try json.objectField("dropped_bytes");
    try json.write(metrics.dropped_bytes);
    try json.objectField("backpressure_blocks");
    try json.write(metrics.backpressure_blocks);
    try json.objectField("output_bytes");
    try json.write(metrics.output_bytes);
    try json.objectField("input_bytes");
    try json.write(metrics.input_bytes);
    try json.objectField("queued_events");
    try json.write(metrics.queued_events);
    try json.objectField("queued_bytes");
    try json.write(metrics.queued_bytes);
    try json.endObject();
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

test "m2_session_event_and_history_contracts" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try writeTempFile(allocator, &temp, "session-md5.txt", "hello");
    defer allocator.free(path);

    var manager = try session.Manager.init(allocator, .{});
    defer manager.deinit();
    const id = try startTool(
        &manager,
        std.testing.io,
        "file-md5",
        &.{ "-f", path },
        .json,
        .{ .mode = .background },
    );
    while (!manager.state(id).?.isTerminal()) {
        _ = try manager.step(id);
    }

    var event_count: usize = 0;
    while (manager.nextEvent(id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
        const rendered = try renderEventNdjson(allocator, &event);
        defer allocator.free(rendered);
        try std.testing.expect(std.mem.endsWith(u8, rendered, "\n"));
        var parsed = try std.json.parseFromSlice(
            std.json.Value,
            allocator,
            rendered,
            .{},
        );
        defer parsed.deinit();
        const root = parsed.value.object;
        try std.testing.expectEqualStrings(contract.event_contract, root.get("contract").?.string);
        try std.testing.expectEqualStrings("session_event", root.get("type").?.string);
        try std.testing.expectEqual(@as(i64, @intCast(id)), root.get("session_id").?.integer);
        if (event.kind == .output) {
            try std.testing.expect(
                std.mem.indexOf(u8, event.text, "5d41402abc4b2a76b9719d911017c592") != null,
            );
        }
        event_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 3), event_count);

    const history_json = try renderHistoryJson(allocator, &manager);
    defer allocator.free(history_json);
    var parsed_history = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        history_json,
        .{},
    );
    defer parsed_history.deinit();
    const root = parsed_history.value.object;
    try std.testing.expectEqualStrings(contract.history_contract, root.get("contract").?.string);
    const sessions = root.get("sessions").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), sessions.len);
    const record = sessions[0].object;
    try std.testing.expectEqualStrings("completed", record.get("state").?.string);
    try std.testing.expectEqual(@as(i64, 0), record.get("exit_code").?.integer);
    try std.testing.expectEqual(@as(usize, 2), record.get("arguments").?.array.items.len);
    try std.testing.expectEqualStrings("-f", record.get("arguments").?.array.items[0].string);
    try std.testing.expect(
        record.get("metrics").?.object.get("accepted_events").?.integer >= 3,
    );

    const failed_id = try startTool(
        &manager,
        std.testing.io,
        "missing-modern-command",
        &.{ "--password", "unknown-secret" },
        .json,
        .{},
    );
    while (!manager.state(failed_id).?.isTerminal()) {
        _ = try manager.step(failed_id);
    }
    try std.testing.expectEqual(session.State.failed, manager.state(failed_id).?);
    try std.testing.expectEqual(@as(?i32, 1), manager.exitCode(failed_id));
    try std.testing.expectEqual(
        @as(usize, 0),
        manager.snapshot(failed_id).?.redacted_arguments.len,
    );
    var saw_error = false;
    var saw_failed = false;
    while (manager.nextEvent(failed_id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
        if (event.kind == .stderr) {
            saw_error = true;
            try std.testing.expect(
                std.mem.indexOf(u8, event.text, contract.error_contract) != null,
            );
            try std.testing.expect(std.mem.indexOf(u8, event.text, "unknown_tool") != null);
        }
        if (event.kind == .failed) saw_failed = true;
    }
    try std.testing.expect(saw_error);
    try std.testing.expect(saw_failed);
}
