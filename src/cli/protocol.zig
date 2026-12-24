//! modern profile 的版本化 JSON / NDJSON 渲染。

const std = @import("std");
const api = @import("api.zig");
const contract = @import("contract.zig");

/// 将一次 API 调用结果渲染为指定输出格式。
pub fn renderOutcome(
    allocator: std.mem.Allocator,
    outcome: api.Outcome,
    format: contract.OutputFormat,
) ![]u8 {
    return switch (format) {
        .human => switch (outcome) {
            .success => |success| allocator.dupe(u8, success.human_output),
            .failure => |failure| allocator.dupe(u8, failure.message),
        },
        .json => switch (outcome) {
            .success => |success| renderSuccessJson(allocator, success),
            .failure => |failure| renderErrorJson(
                allocator,
                failure.tool_id,
                failure.tool_name,
                failure.code,
                failure.message,
                failure.receipt,
            ),
        },
        .ndjson => switch (outcome) {
            .success => |success| renderSuccessNdjson(allocator, success),
            .failure => |failure| renderErrorNdjson(
                allocator,
                failure.tool_id,
                failure.tool_name,
                failure.code,
                failure.message,
                failure.receipt,
            ),
        },
    };
}

/// 渲染单行独立错误信封（不执行工具时使用）。
pub fn renderStandaloneError(
    allocator: std.mem.Allocator,
    tool_id: ?u32,
    tool_name: ?[]const u8,
    code: []const u8,
    message: []const u8,
    format: contract.OutputFormat,
) ![]u8 {
    return switch (format) {
        .ndjson => renderErrorNdjson(allocator, tool_id, tool_name, code, message, null),
        else => renderErrorJson(allocator, tool_id, tool_name, code, message, null),
    };
}

fn renderSuccessJson(
    allocator: std.mem.Allocator,
    success: api.ExecutionSuccess,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.result_contract);
    try writeToolReference(
        &json,
        success.descriptor.id,
        success.descriptor.name,
    );
    try json.objectField("status");
    try json.write(successStatus(success));
    try json.objectField("data");
    try writeToolOutput(&json, success.output);
    if (success.receipt) |receipt| {
        try json.objectField("receipt");
        try writeReceipt(&json, receipt);
    }
    try json.endObject();
    return out.toOwnedSlice();
}

fn successStatus(success: api.ExecutionSuccess) []const u8 {
    return if (std.meta.activeTag(success.output) == .dry_run) "dry_run" else "ok";
}

fn renderSuccessNdjson(
    allocator: std.mem.Allocator,
    success: api.ExecutionSuccess,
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
    try json.write("result");
    try writeToolReference(
        &json,
        success.descriptor.id,
        success.descriptor.name,
    );
    try json.objectField("status");
    try json.write(successStatus(success));
    try json.objectField("data");
    try writeToolOutput(&json, success.output);
    if (success.receipt) |receipt| {
        try json.objectField("receipt");
        try writeReceipt(&json, receipt);
    }
    try json.endObject();
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

fn writeToolOutput(json: *std.json.Stringify, output: api.ToolOutput) !void {
    try json.beginObject();
    switch (output) {
        .text => |text| {
            try json.objectField("output");
            try json.write(text);
        },
        .help => |help| {
            try json.objectField("help");
            try json.write(help);
        },
        .file_md5 => |result| {
            try json.objectField("source");
            try json.write(result.source);
            try json.objectField("algorithm");
            try json.write(result.algorithm);
            try json.objectField("digest");
            try json.write(result.digest_hex);
        },
        .mixed_to_bin => |result| {
            try json.objectField("source");
            try json.write(result.source);
            try json.objectField("destination");
            try json.write(result.destination);
            try json.objectField("records");
            try json.write(result.records);
            try json.objectField("bytes_written");
            try json.write(result.bytes_written);
        },
        .dry_run => |plan| {
            try json.objectField("dry_run");
            try writePlan(json, plan);
        },
    }
    try json.endObject();
}

/// 渲染 `nz.error.v1` JSON 错误信封。
pub fn renderErrorJson(
    allocator: std.mem.Allocator,
    tool_id: ?u32,
    tool_name: ?[]const u8,
    code: []const u8,
    message: []const u8,
    receipt: ?contract.AuditReceipt,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.error_contract);
    try writeToolReference(&json, tool_id, tool_name);
    try json.objectField("error");
    try writeErrorBody(&json, code, message);
    if (receipt) |value| {
        try json.objectField("receipt");
        try writeReceipt(&json, value);
    }
    try json.endObject();
    return out.toOwnedSlice();
}

fn renderErrorNdjson(
    allocator: std.mem.Allocator,
    tool_id: ?u32,
    tool_name: ?[]const u8,
    code: []const u8,
    message: []const u8,
    receipt: ?contract.AuditReceipt,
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
    try json.write("error");
    try writeToolReference(&json, tool_id, tool_name);
    try json.objectField("error");
    try writeErrorBody(&json, code, message);
    if (receipt) |value| {
        try json.objectField("receipt");
        try writeReceipt(&json, value);
    }
    try json.endObject();
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

fn writeReceipt(
    json: *std.json.Stringify,
    receipt: contract.AuditReceipt,
) !void {
    try json.beginObject();
    try json.objectField("contract");
    try json.write(contract.receipt_contract);
    try json.objectField("capability_profile");
    try json.write(receipt.capability_profile.text());
    try json.objectField("risk");
    try json.write(receipt.risk.text());
    try json.objectField("data_sensitivity");
    try json.write(receipt.data_sensitivity.text());
    try json.objectField("retention");
    try json.write(receipt.retention.text());
    try json.objectField("required_scopes");
    try writeScopes(json, receipt.required_scopes);
    try json.objectField("requires_privileged");
    try json.write(receipt.requires_privileged);
    try json.objectField("privilege_drop_requested");
    try json.write(receipt.privilege_drop_requested);
    try json.objectField("authorized_targets");
    try writeStringArray(json, receipt.authorized_targets);
    try json.objectField("analyzed_targets");
    try writeStringArray(json, receipt.analyzed_targets);
    try json.objectField("parameter_summary");
    try json.write(receipt.parameter_summary);
    try json.objectField("time_ms");
    try json.write(receipt.time_ms);
    try json.objectField("session_id");
    if (receipt.session_id) |session_id| {
        try json.write(session_id);
    } else {
        try json.write(null);
    }
    try json.objectField("result");
    try json.write(receipt.result.text());
    try json.objectField("error_code");
    if (receipt.error_code) |code| {
        try json.write(code);
    } else {
        try json.write(null);
    }
    try json.endObject();
}

fn writePlan(
    json: *std.json.Stringify,
    plan: contract.ExecutionPlan,
) !void {
    try json.beginObject();
    try json.objectField("contract");
    try json.write(contract.plan_contract);
    try writeToolReference(json, plan.tool_id, plan.tool_name);
    try json.objectField("capability_profile");
    try json.write(plan.capability_profile.text());
    try json.objectField("risk");
    try json.write(plan.risk.text());
    try json.objectField("effects");
    try writeEffects(json, plan.effects);
    try json.objectField("required_scopes");
    try writeScopes(json, plan.required_scopes);
    try json.objectField("requires_privileged");
    try json.write(plan.requires_privileged);
    try json.objectField("privilege_drop_requested");
    try json.write(plan.privilege_drop_requested);
    try json.objectField("analyzed_targets");
    try writeStringArray(json, plan.analyzed_targets);
    try json.objectField("authorized_targets");
    try writeStringArray(json, plan.authorized_targets);
    try json.objectField("requires_confirmation");
    try json.write(plan.requires_confirmation);
    try json.objectField("restricted");
    try json.write(plan.restricted);
    try json.endObject();
}

fn writeEffects(json: *std.json.Stringify, effects: contract.Effects) !void {
    try json.beginArray();
    if (effects.filesystem_read) try json.write("filesystem_read");
    if (effects.filesystem_write) try json.write("filesystem_write");
    if (effects.network_read) try json.write("network_read");
    if (effects.network_write) try json.write("network_write");
    if (effects.process_control) try json.write("process_control");
    if (effects.terminal) try json.write("terminal");
    if (effects.waits) try json.write("waits");
    try json.endArray();
}

fn writeScopes(json: *std.json.Stringify, scopes: contract.TargetScopes) !void {
    try json.beginArray();
    if (scopes.local) try json.write("local");
    if (scopes.host) try json.write("host");
    if (scopes.device) try json.write("device");
    if (scopes.network) try json.write("network");
    try json.endArray();
}

fn writeStringArray(
    json: *std.json.Stringify,
    values: []const []const u8,
) !void {
    try json.beginArray();
    for (values) |value| try json.write(value);
    try json.endArray();
}

fn writeErrorBody(
    json: *std.json.Stringify,
    code: []const u8,
    message: []const u8,
) !void {
    try json.beginObject();
    try json.objectField("code");
    try json.write(code);
    try json.objectField("message");
    try json.write(message);
    try json.endObject();
}

fn writeToolReference(
    json: *std.json.Stringify,
    tool_id: ?u32,
    tool_name: ?[]const u8,
) !void {
    try json.objectField("tool");
    try json.beginObject();
    try json.objectField("id");
    if (tool_id) |id| try json.write(id) else try json.write(null);
    try json.objectField("name");
    if (tool_name) |name| try json.write(name) else try json.write(null);
    try json.endObject();
}

test "m1_structured_error_envelope" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const outcome = try api.call(
        allocator,
        std.testing.io,
        "file-md5",
        &.{ "-f", ".zig-cache/tmp/nz-m1-definitely-missing.bin" },
    );
    try std.testing.expect(outcome == .failure);
    const rendered = try renderOutcome(allocator, outcome, .json);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, rendered, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings(contract.error_contract, root.get("contract").?.string);
    const error_body = root.get("error").?.object;
    try std.testing.expectEqualStrings("io_failure", error_body.get("code").?.string);
    try std.testing.expect(error_body.get("message").?.string.len > 0);
}

test "m1_json_ndjson_contracts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const outcome = try api.call(
        allocator,
        std.testing.io,
        "internal-validation",
        &.{},
    );
    try std.testing.expect(outcome == .success);

    const json_text = try renderOutcome(allocator, outcome, .json);
    var parsed_json = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
    defer parsed_json.deinit();
    try std.testing.expectEqualStrings(
        contract.result_contract,
        parsed_json.value.object.get("contract").?.string,
    );
    try std.testing.expect(
        parsed_json.value.object.get("data").?.object.get("output").?.string.len > 0,
    );

    const ndjson_text = try renderOutcome(allocator, outcome, .ndjson);
    try std.testing.expect(std.mem.endsWith(u8, ndjson_text, "\n"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, ndjson_text, "\n"));
    var parsed_ndjson = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        ndjson_text[0 .. ndjson_text.len - 1],
        .{},
    );
    defer parsed_ndjson.deinit();
    try std.testing.expectEqualStrings(
        contract.event_contract,
        parsed_ndjson.value.object.get("contract").?.string,
    );
    try std.testing.expectEqualStrings(
        "result",
        parsed_ndjson.value.object.get("type").?.string,
    );
}

test "m3_audit_receipt_contract" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const outcome = try api.callWithPolicy(
        allocator,
        std.testing.io,
        "file-md5",
        &.{ "-f", "README.md" },
        .{ .now_ms = 1234, .session_id = 7 },
    );
    const rendered = try renderOutcome(allocator, outcome, .json);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        rendered,
        .{},
    );
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings("ok", root.get("status").?.string);
    const receipt = root.get("receipt").?.object;
    try std.testing.expectEqualStrings(
        contract.receipt_contract,
        receipt.get("contract").?.string,
    );
    try std.testing.expectEqualStrings(
        "local",
        receipt.get("capability_profile").?.string,
    );
    try std.testing.expectEqualStrings("low", receipt.get("risk").?.string);
    try std.testing.expectEqualStrings("success", receipt.get("result").?.string);
    try std.testing.expectEqual(@as(i64, 1234), receipt.get("time_ms").?.integer);
    try std.testing.expectEqual(@as(i64, 7), receipt.get("session_id").?.integer);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            receipt.get("parameter_summary").?.string,
            "file-md5 -f README.md",
        ) != null,
    );
}

test "m3_api_denial_structured_error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const outcome = try api.call(
        allocator,
        std.testing.io,
        "sniff",
        &.{},
    );
    const rendered = try renderOutcome(allocator, outcome, .json);
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        rendered,
        .{},
    );
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings(
        contract.error_contract,
        root.get("contract").?.string,
    );
    const error_body = root.get("error").?.object;
    try std.testing.expectEqualStrings(
        "capability_profile_denied",
        error_body.get("code").?.string,
    );
    const receipt = root.get("receipt").?.object;
    try std.testing.expectEqualStrings(
        contract.receipt_contract,
        receipt.get("contract").?.string,
    );
    try std.testing.expectEqualStrings("denied", receipt.get("result").?.string);
    try std.testing.expectEqualStrings(
        "capability_profile_denied",
        receipt.get("error_code").?.string,
    );
}
