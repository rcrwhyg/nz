//! 秘密参数脱敏、导出策略与数据保留级别。
//!
//! 会话历史、安全回执、错误与导出必须共用本模块，禁止各层维护第二套
//! 秘密识别规则。

const std = @import("std");
const contract = @import("contract.zig");

/// 秘密参数规则。
pub const SecretRule = struct {
    /// 长名（不含 `--`）。
    long_name: []const u8,
    /// 可选短键。
    short_key: ?u8 = null,
    /// 是否有独立值（布尔开关为 false）。
    consumes_value: bool = true,
};

/// 脱敏结果：可直接展示的参数与仅限会话内使用的秘密值。
pub const Redaction = struct {
    /// 将秘密值替换为 `<redacted>` 后的 argv。
    redacted_arguments: [][]const u8,
    /// 原始秘密值；只能交给受控脱敏器，不得进入展示或回执。
    secret_values: [][]u8,
};

/// 导出时的载荷处理策略。
pub const ExportPolicy = enum {
    /// 保留载荷，仅替换已知秘密值。
    standard,
    /// 对 payload/credential 数据整体替换为不可逆占位符。
    redact_payload,
};

/// 按描述符秘密元数据生成会话脱敏规则。
pub fn secretRulesForDescriptor(
    allocator: std.mem.Allocator,
    descriptor: contract.ToolDescriptor,
) ![]SecretRule {
    const count = descriptor.safety.secrets.len;
    if (count == 0) return &.{};
    const rules = try allocator.alloc(SecretRule, count);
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

/// 根据工具的最高数据敏感级别决定默认保留策略。
pub fn defaultRetention(sensitivity: contract.DataSensitivity) contract.Retention {
    return switch (sensitivity) {
        .none, .metadata => .session,
        .payload, .credential => .ephemeral,
    };
}

/// 按导出策略脱敏文本；回执与日志不得传入 `secret_values` 之外的原值。
pub fn renderExport(
    allocator: std.mem.Allocator,
    text: []const u8,
    secret_values: []const []const u8,
    sensitivity: contract.DataSensitivity,
    policy: ExportPolicy,
) error{OutOfMemory}![]u8 {
    if (policy == .redact_payload and
        (sensitivity == .payload or sensitivity == .credential))
    {
        return allocator.dupe(u8, "<redacted:payload>");
    }
    return sanitizeText(allocator, text, secret_values);
}

/// 释放脱敏结果中由 allocator 拥有的全部内存。
pub fn freeRedaction(allocator: std.mem.Allocator, redaction: *Redaction) void {
    for (redaction.redacted_arguments) |argument| allocator.free(argument);
    allocator.free(redaction.redacted_arguments);
    for (redaction.secret_values) |secret| allocator.free(secret);
    allocator.free(redaction.secret_values);
    redaction.* = undefined;
}

/// 扫描 argv，生成展示用脱敏参数与会话私有秘密值。
pub fn buildRedaction(
    allocator: std.mem.Allocator,
    rules: []const SecretRule,
    arguments: []const []const u8,
) error{OutOfMemory}!Redaction {
    const redacted = try allocator.alloc([]const u8, arguments.len);
    var filled: usize = 0;
    errdefer {
        for (redacted[0..filled]) |argument| allocator.free(argument);
        allocator.free(redacted);
    }
    var secrets: std.ArrayList([]u8) = .empty;
    errdefer {
        for (secrets.items) |secret| allocator.free(secret);
        secrets.deinit(allocator);
    }

    var redact_next = false;
    for (arguments) |argument| {
        if (redact_next) {
            try appendSecret(allocator, &secrets, argument);
            redacted[filled] = try allocator.dupe(u8, "<redacted>");
            filled += 1;
            redact_next = false;
            continue;
        }
        if (argument.len > 2 and argument[0] == '-' and argument[1] == '-') {
            if (std.mem.indexOfScalar(u8, argument, '=')) |equals| {
                const name = argument[2..equals];
                if (findLongRule(rules, name)) |rule| {
                    if (rule.consumes_value) {
                        try appendSecret(
                            allocator,
                            &secrets,
                            argument[equals + 1 ..],
                        );
                    }
                    redacted[filled] = try allocator.print(
                        "--{s}=<redacted>",
                        .{name},
                    );
                    filled += 1;
                    continue;
                }
            } else {
                const name = argument[2..];
                if (findLongRule(rules, name)) |rule| {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                    if (rule.consumes_value) redact_next = true;
                    continue;
                }
            }
        } else if (argument.len >= 2 and argument[0] == '-' and argument[1] != '-') {
            if (findShortRule(rules, argument[1])) |rule| {
                if (argument.len == 2) {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                    if (rule.consumes_value) redact_next = true;
                } else if (rule.consumes_value) {
                    try appendSecret(allocator, &secrets, argument[2..]);
                    redacted[filled] = try allocator.print(
                        "-{c}<redacted>",
                        .{argument[1]},
                    );
                    filled += 1;
                } else {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                }
                continue;
            }
            var contains_secret = false;
            var final_rule: ?SecretRule = null;
            for (argument[1..], 1..) |byte, index| {
                if (findShortRule(rules, byte)) |rule| {
                    contains_secret = true;
                    if (index == argument.len - 1) final_rule = rule;
                }
            }
            if (contains_secret) {
                redacted[filled] = try allocator.dupe(u8, "<redacted>");
                filled += 1;
                if (final_rule) |rule| {
                    if (rule.consumes_value) redact_next = true;
                }
                continue;
            }
        }
        redacted[filled] = try allocator.dupe(u8, argument);
        filled += 1;
    }
    return .{
        .redacted_arguments = redacted,
        .secret_values = try secrets.toOwnedSlice(allocator),
    };
}

/// 将完整秘密值替换为 `<redacted>`，用于 stderr、错误和回执。
pub fn sanitizeText(
    allocator: std.mem.Allocator,
    text: []const u8,
    secrets: []const []const u8,
) error{OutOfMemory}![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var index: usize = 0;
    while (index < text.len) {
        var matched = false;
        for (secrets) |secret| {
            if (secret.len == 0 or index + secret.len > text.len) continue;
            if (std.mem.eql(u8, text[index..][0..secret.len], secret)) {
                try output.appendSlice(allocator, "<redacted>");
                index += secret.len;
                matched = true;
                break;
            }
        }
        if (!matched) {
            try output.append(allocator, text[index]);
            index += 1;
        }
    }
    return output.toOwnedSlice(allocator);
}

/// 生成单行参数摘要；调用方必须传入已脱敏参数。
pub fn commandSummary(
    allocator: std.mem.Allocator,
    tool_name: []const u8,
    arguments: []const []const u8,
) error{OutOfMemory}![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    out.writer.writeAll(tool_name) catch return error.OutOfMemory;
    for (arguments) |argument| {
        out.writer.writeByte(' ') catch return error.OutOfMemory;
        out.writer.writeAll(argument) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn findLongRule(rules: []const SecretRule, name: []const u8) ?SecretRule {
    for (rules) |rule| {
        if (std.mem.eql(u8, rule.long_name, name)) return rule;
    }
    return null;
}

fn findShortRule(rules: []const SecretRule, key: u8) ?SecretRule {
    for (rules) |rule| {
        if (rule.short_key != null and rule.short_key.? == key) return rule;
    }
    return null;
}

fn appendSecret(
    allocator: std.mem.Allocator,
    secrets: *std.ArrayList([]u8),
    value: []const u8,
) !void {
    if (value.len == 0) return;
    for (secrets.items) |existing| {
        if (std.mem.eql(u8, existing, value)) return;
    }
    const copy = try allocator.dupe(u8, value);
    errdefer allocator.free(copy);
    try secrets.append(allocator, copy);
}

test "privacy_core_unit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const rules = [_]SecretRule{
        .{ .long_name = "password", .short_key = 'p', .consumes_value = true },
    };
    const raw = [_][]const u8{
        "--password",
        "hunter2",
        "-p",
        "alpha",
        "--password=hidden",
        "--keep",
    };
    const redaction = try buildRedaction(allocator, &rules, &raw);
    try std.testing.expectEqual(@as(usize, 6), redaction.redacted_arguments.len);
    try std.testing.expectEqualStrings("--password", redaction.redacted_arguments[0]);
    try std.testing.expectEqualStrings("<redacted>", redaction.redacted_arguments[1]);
    try std.testing.expectEqualStrings("-p", redaction.redacted_arguments[2]);
    try std.testing.expectEqualStrings("<redacted>", redaction.redacted_arguments[3]);
    try std.testing.expectEqualStrings("--password=<redacted>", redaction.redacted_arguments[4]);
    try std.testing.expectEqualStrings("--keep", redaction.redacted_arguments[5]);
    const sanitized = try sanitizeText(
        allocator,
        "password hunter2, alpha, hidden",
        redaction.secret_values,
    );
    try std.testing.expectEqualStrings(
        "password <redacted>, <redacted>, <redacted>",
        sanitized,
    );
}

test "m3_capture_export_redaction_and_retention" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const rules = [_]SecretRule{
        .{ .long_name = "password", .short_key = 'p', .consumes_value = true },
    };
    const redaction = try buildRedaction(
        allocator,
        &rules,
        &.{ "--password", "hunter2" },
    );
    const capture = "capture payload says hunter2";
    const standard = try renderExport(
        allocator,
        capture,
        redaction.secret_values,
        .credential,
        .standard,
    );
    try std.testing.expectEqualStrings("capture payload says <redacted>", standard);
    const redacted = try renderExport(
        allocator,
        capture,
        redaction.secret_values,
        .payload,
        .redact_payload,
    );
    try std.testing.expectEqualStrings("<redacted:payload>", redacted);
    try std.testing.expectEqual(
        contract.Retention.ephemeral,
        defaultRetention(.payload),
    );
    try std.testing.expectEqual(
        contract.Retention.ephemeral,
        defaultRetention(.credential),
    );
    try std.testing.expectEqual(
        contract.Retention.session,
        defaultRetention(.metadata),
    );
}
