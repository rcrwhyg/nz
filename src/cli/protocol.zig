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
        .ndjson => renderErrorNdjson(allocator, tool_id, tool_name, code, message),
        else => renderErrorJson(allocator, tool_id, tool_name, code, message),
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
    try json.write("ok");
    try json.objectField("data");
    try writeToolOutput(&json, success.output);
    try json.endObject();
    return out.toOwnedSlice();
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
    try json.objectField("data");
    try writeToolOutput(&json, success.output);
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
    try json.endObject();
    return out.toOwnedSlice();
}

fn renderErrorNdjson(
    allocator: std.mem.Allocator,
    tool_id: ?u32,
    tool_name: ?[]const u8,
    code: []const u8,
    message: []const u8,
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
    try json.endObject();
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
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
