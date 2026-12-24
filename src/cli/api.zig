//! modern profile 的进程内 API。
//!
//! 调用方不启动 `nz` 进程即可解析工具描述并执行同一份工具实现。M1 先提供
//! 一次性调用与类型化结果；流式会话、取消和背压由 M2 在同一模型上扩展。

const std = @import("std");
const nz_arg = @import("nz_arg");
const contract = @import("contract.zig");
const runtime = @import("runtime.zig");
const security = @import("security.zig");
const tool_model = @import("tool_model.zig");
const tools = @import("tools/tools.zig");
const file_md5 = @import("tools/files/file_md5.zig");
const mixed_to_bin = @import("tools/files/mixed_to_bin.zig");

const Fail = runtime.Fail;

/// 工具调用成功时的类型化载荷。
pub const ToolOutput = union(enum) {
    /// 非领域适配工具的已捕获文本。
    text: []const u8,
    /// 从结构化指标解析出的模型帮助。
    help: []const u8,
    /// 工具 27 的 MD5 结果。
    file_md5: file_md5.FileMd5Result,
    /// 工具 29 的文件转换摘要。
    mixed_to_bin: mixed_to_bin.MixedToBinResult,
    /// dry-run 执行计划。
    dry_run: contract.ExecutionPlan,
};

/// 成功调用。
pub const ExecutionSuccess = struct {
    /// 被调工具的规范描述。
    descriptor: contract.ToolDescriptor,
    /// 类型化结果。
    output: ToolOutput,
    /// 现代 human 视图文本（不含 CLI 追加的尾随换行）。
    human_output: []const u8,
    /// M3 审计回执。
    receipt: ?contract.AuditReceipt = null,
};

/// 结构化失败。
pub const ExecutionFailure = struct {
    /// 工具号；选择器未知时为空。
    tool_id: ?u32 = null,
    /// 现代命令名；选择器未知时为原始选择器。
    tool_name: ?[]const u8 = null,
    /// 稳定机器错误码。
    code: []const u8,
    /// 人类可读错误说明。
    message: []const u8,
    /// M3 审计回执；未知工具或参数解析失败时为空。
    receipt: ?contract.AuditReceipt = null,
};

/// 一次工具调用结果。
pub const Outcome = union(enum) {
    /// 执行成功。
    success: ExecutionSuccess,
    /// 执行失败或输入无效。
    failure: ExecutionFailure,
};

/// 按 modern 命令名执行工具。
pub fn call(
    allocator: std.mem.Allocator,
    io: std.Io,
    selector: []const u8,
    tool_arguments: []const []const u8,
) error{OutOfMemory}!Outcome {
    return callWithPolicy(allocator, io, selector, tool_arguments, .{});
}

/// 按显式 M3 策略执行 modern 命令。
pub fn callWithPolicy(
    allocator: std.mem.Allocator,
    io: std.Io,
    selector: []const u8,
    tool_arguments: []const []const u8,
    policy: security.Policy,
) error{OutOfMemory}!Outcome {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const command = (try tool_model.findModernCommand(
        scratch.allocator(),
        selector,
    )) orelse {
        return .{
            .failure = .{
                .tool_name = try allocator.dupe(u8, selector),
                .code = "unknown_tool",
                .message = try allocator.print("unknown tool: {s}", .{selector}),
            },
        };
    };
    const descriptor = tool_model.descriptorForCommand(command) orelse {
        return .{
            .failure = .{
                .tool_name = command.name,
                .code = "not_implemented",
                .message = try allocator.print(
                    "modern command {s} aggregates {d} phase-1 sources and is not executable in M1",
                    .{ command.name, command.sources.len },
                ),
            },
        };
    };
    return callDescriptorWithPolicy(allocator, io, descriptor, tool_arguments, policy);
}

/// 按第一阶段工具号执行工具，供库消费者和模型测试使用。
pub fn callById(
    allocator: std.mem.Allocator,
    io: std.Io,
    tool_id: u32,
    tool_arguments: []const []const u8,
) error{OutOfMemory}!Outcome {
    return callByIdWithPolicy(allocator, io, tool_id, tool_arguments, .{});
}

/// 按第一阶段工具号和显式 M3 策略执行工具。
pub fn callByIdWithPolicy(
    allocator: std.mem.Allocator,
    io: std.Io,
    tool_id: u32,
    tool_arguments: []const []const u8,
    policy: security.Policy,
) error{OutOfMemory}!Outcome {
    const descriptor = tool_model.descriptorById(tool_id) orelse {
        return .{
            .failure = .{
                .tool_id = tool_id,
                .code = "unknown_tool",
                .message = try allocator.print("unknown tool id {d}", .{tool_id}),
            },
        };
    };
    return callDescriptorWithPolicy(allocator, io, descriptor, tool_arguments, policy);
}

/// 使用已取得的规范描述执行工具。
pub fn callDescriptor(
    allocator: std.mem.Allocator,
    io: std.Io,
    descriptor: contract.ToolDescriptor,
    tool_arguments: []const []const u8,
) error{OutOfMemory}!Outcome {
    return callDescriptorWithPolicy(allocator, io, descriptor, tool_arguments, .{});
}

/// 使用规范描述和显式 M3 策略执行工具。
pub fn callDescriptorWithPolicy(
    allocator: std.mem.Allocator,
    io: std.Io,
    descriptor: contract.ToolDescriptor,
    tool_arguments: []const []const u8,
    policy: security.Policy,
) error{OutOfMemory}!Outcome {
    if (!descriptor.available_in_current_build) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "tool_unavailable",
                .message = try allocator.print(
                    "tool {s} is disabled in this build",
                    .{descriptor.name},
                ),
            },
        };
    }
    if (descriptor.id == 0) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "legacy_only",
                .message = try allocator.dupe(
                    u8,
                    "tool 0 is represented by built-in catalog/schema/doc/complete/form/run commands",
                ),
            },
        };
    }
    const executable = switch (descriptor.disposition) {
        .restricted => descriptor.available_in_current_build,
        else => tool_model.isExecutablePrimary(descriptor),
    };
    if (!executable) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "not_modern",
                .message = try allocator.print(
                    "tool {s} is not a standalone modern command ({s})",
                    .{
                        descriptor.name,
                        descriptor.modern_destination orelse descriptor.disposition.text(),
                    },
                ),
            },
        };
    }

    const inspection = try security.inspect(
        allocator,
        io,
        descriptor,
        tool_arguments,
        policy,
    );
    switch (inspection) {
        .help => return executeDescriptor(allocator, io, descriptor, tool_arguments),
        .invalid_arguments => |parse_failure| {
            var failure: Fail = .{ .parse = parse_failure };
            return .{ .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "invalid_arguments",
                .message = try failure.renderAlloc(allocator),
            } };
        },
        .evaluated => |evaluation| switch (evaluation.verdict) {
            .denied => return .{ .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = evaluation.denial_code orelse "authorization_denied",
                .message = evaluation.denial_message orelse "operation denied",
                .receipt = evaluation.receipt,
            } },
            .dry_run => {
                const human = try security.renderPlanHuman(allocator, evaluation.plan);
                return .{ .success = .{
                    .descriptor = descriptor,
                    .output = .{ .dry_run = evaluation.plan },
                    .human_output = human,
                    .receipt = evaluation.receipt,
                } };
            },
            .allowed => {
                var receipt = evaluation.receipt;
                var outcome = try executeDescriptor(
                    allocator,
                    io,
                    descriptor,
                    tool_arguments,
                );
                switch (outcome) {
                    .success => |*success| {
                        receipt.result = .success;
                        success.receipt = receipt;
                    },
                    .failure => |*failure| {
                        receipt.result = .failure;
                        receipt.error_code = failure.code;
                        failure.receipt = receipt;
                    },
                }
                return outcome;
            },
        },
    }
}

fn executeDescriptor(
    allocator: std.mem.Allocator,
    io: std.Io,
    descriptor: contract.ToolDescriptor,
    tool_arguments: []const []const u8,
) error{OutOfMemory}!Outcome {
    var stdout_buffer: std.Io.Writer.Allocating = .init(allocator);
    defer stdout_buffer.deinit();
    var stderr_buffer: std.Io.Writer.Allocating = .init(allocator);
    defer stderr_buffer.deinit();
    var local_ctx = runtime.RunCtx{
        .allocator = allocator,
        .io = io,
        .stdout = &stdout_buffer.writer,
        .stderr = &stderr_buffer.writer,
    };
    var tool_failure: Fail = .none;

    switch (descriptor.id) {
        27 => {
            const outcome = file_md5.runFileMd5Structured(
                &local_ctx,
                tool_arguments,
                &tool_failure,
            ) catch |err| {
                return handleToolError(
                    allocator,
                    descriptor,
                    err,
                    tool_failure,
                    stderr_buffer.written(),
                );
            };
            return switch (outcome) {
                .help => |help| .{ .success = .{
                    .descriptor = descriptor,
                    .output = .{ .help = help },
                    .human_output = help,
                } },
                .result => |result| .{ .success = .{
                    .descriptor = descriptor,
                    .output = .{ .file_md5 = result },
                    .human_output = result.digest_hex,
                } },
            };
        },
        29 => {
            const outcome = mixed_to_bin.runMixedToBinStructured(
                &local_ctx,
                tool_arguments,
                &tool_failure,
            ) catch |err| {
                return handleToolError(
                    allocator,
                    descriptor,
                    err,
                    tool_failure,
                    stderr_buffer.written(),
                );
            };
            return switch (outcome) {
                .help => |help| .{ .success = .{
                    .descriptor = descriptor,
                    .output = .{ .help = help },
                    .human_output = help,
                } },
                .result => |result| .{ .success = .{
                    .descriptor = descriptor,
                    .output = .{ .mixed_to_bin = result },
                    .human_output = "",
                } },
            };
        },
        else => {
            const returned = tools.invoke(
                &local_ctx,
                descriptor.id,
                tool_arguments,
                &tool_failure,
            ) catch |err| {
                return handleToolError(
                    allocator,
                    descriptor,
                    err,
                    tool_failure,
                    stderr_buffer.written(),
                );
            };
            const combined = try concatenateOutput(
                allocator,
                stdout_buffer.written(),
                returned,
            );
            return .{ .success = .{
                .descriptor = descriptor,
                .output = .{ .text = combined },
                .human_output = combined,
            } };
        },
    }
}

fn concatenateOutput(
    allocator: std.mem.Allocator,
    stdout_text: []const u8,
    returned_text: []const u8,
) error{OutOfMemory}![]const u8 {
    if (stdout_text.len == 0) return allocator.dupe(u8, returned_text);
    if (returned_text.len == 0) return allocator.dupe(u8, stdout_text);
    const output = try allocator.alloc(u8, stdout_text.len + returned_text.len);
    @memcpy(output[0..stdout_text.len], stdout_text);
    @memcpy(output[stdout_text.len..], returned_text);
    return output;
}

fn handleToolError(
    allocator: std.mem.Allocator,
    descriptor: contract.ToolDescriptor,
    err: anyerror,
    failure: Fail,
    stderr_text: []const u8,
) error{OutOfMemory}!Outcome {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (std.meta.activeTag(failure) != .none) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = failureCode(failure),
                .message = try failure.renderAlloc(allocator),
            },
        };
    }
    if (stderr_text.len > 0) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "execution_failed",
                .message = try allocator.dupe(u8, stderr_text),
            },
        };
    }
    return .{
        .failure = .{
            .tool_id = descriptor.id,
            .tool_name = descriptor.name,
            .code = "execution_failed",
            .message = try allocator.print(
                "tool {s} failed: {s}",
                .{ descriptor.name, @errorName(err) },
            ),
        },
    };
}

/// 将 CLI 结构化失败映射为稳定机器错误码。
pub fn failureCode(failure: Fail) []const u8 {
    return switch (std.meta.activeTag(failure)) {
        .none => "execution_failed",
        .parse, .command_file_parse, .formupdate_parse => "invalid_arguments",
        .invalid_value => "invalid_value",
        .invalid_argument => "invalid_argument",
        .conflict => "argument_conflict",
        .unsupported => "unsupported",
        .not_implemented => "not_implemented",
        .conversion_not_implemented => "unsupported_conversion",
        .io_failure => "io_failure",
        .conversion_failed => "conversion_failed",
        .operation_failed => "operation_failed",
        .invalid_state => "invalid_state",
        .overflow => "overflow",
        .not_found => "not_found",
        .mismatch => "mismatch",
        .unknown_tool, .unknown_tool_id => "unknown_tool",
        .missing_schema => "missing_schema",
        .missing_command_argument => "missing_argument",
        .command_file_io => "command_file_io",
    };
}

/// 从统一模型解析参数；失败载荷由 `nz-arg` 返回。
pub fn parseArguments(
    allocator: std.mem.Allocator,
    io: std.Io,
    selector: []const u8,
    tool_arguments: []const []const u8,
    failure: ?*nz_arg.ParseFailure,
) anyerror!nz_arg.ParseOutcome {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const command = (try tool_model.findModernCommand(
        scratch.allocator(),
        selector,
    )) orelse
        return error.UnknownTool;
    if (command.visibility == .restricted) return error.AuthorizationRequired;
    const descriptor = tool_model.descriptorForCommand(command) orelse
        return error.NotImplemented;
    const schema = descriptor.schema orelse return error.MissingSchema;
    return nz_arg.parse(
        allocator,
        io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    );
}

test "m3_machine_api_cannot_bypass_policy" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const default_call = try call(allocator, std.testing.io, "sniff", &.{});
    switch (default_call) {
        .failure => |failure| {
            try std.testing.expectEqualStrings(
                "capability_profile_denied",
                failure.code,
            );
            try std.testing.expect(failure.receipt != null);
        },
        .success => return error.TestUnexpectedResult,
    }

    const default_by_id = try callById(allocator, std.testing.io, 7, &.{});
    switch (default_by_id) {
        .failure => |failure| {
            try std.testing.expectEqualStrings(
                "capability_profile_denied",
                failure.code,
            );
            try std.testing.expect(failure.receipt != null);
        },
        .success => return error.TestUnexpectedResult,
    }

    const explicit = try callByIdWithPolicy(
        allocator,
        std.testing.io,
        7,
        &.{ "--device", "eth0" },
        .{
            .profile = .privileged,
            .authorized_targets = &.{"device:eth0"},
            .dry_run = true,
        },
    );
    switch (explicit) {
        .success => |success| try std.testing.expectEqualStrings(
            "dry_run",
            success.receipt.?.result.text(),
        ),
        .failure => return error.TestUnexpectedResult,
    }
}

test "m3_dry_run_no_side_effects" {
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const allocator = std.testing.allocator;
    const input_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dry-input.txt" },
    );
    defer allocator.free(input_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = input_path,
        .data = "41 42 43 44\n",
    });
    const output_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "dry-output.bin" },
    );
    defer allocator.free(output_path);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const outcome = try callWithPolicy(
        arena.allocator(),
        std.testing.io,
        "mixed-to-bin",
        &.{ "-i", input_path, "-o", output_path },
        .{ .dry_run = true, .now_ms = 42 },
    );
    switch (outcome) {
        .success => |success| {
            try std.testing.expect(std.meta.activeTag(success.output) == .dry_run);
            try std.testing.expectEqual(
                contract.ReceiptResult.dry_run,
                success.receipt.?.result,
            );
            try std.testing.expectEqual(@as(u64, 42), success.receipt.?.time_ms);
        },
        .failure => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().readFileAlloc(
            std.testing.io,
            output_path,
            allocator,
            .limited(16),
        ),
    );
}
