//! modern profile 的进程内 API。
//!
//! 调用方不启动 `nz` 进程即可解析工具描述并执行同一份工具实现。M1 先提供
//! 一次性调用与类型化结果；流式会话、取消和背压由 M2 在同一模型上扩展。

const std = @import("std");
const nz_arg = @import("nz_arg");
const contract = @import("contract.zig");
const runtime = @import("runtime.zig");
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
};

/// 成功调用。
pub const ExecutionSuccess = struct {
    /// 被调工具的规范描述。
    descriptor: contract.ToolDescriptor,
    /// 类型化结果。
    output: ToolOutput,
    /// 现代 human 视图文本（不含 CLI 追加的尾随换行）。
    human_output: []const u8,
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
    if (command.visibility == .restricted) {
        return .{
            .failure = .{
                .tool_id = command.primary_id,
                .tool_name = command.name,
                .code = "authorization_required",
                .message = try allocator.print(
                    "tool {s} requires the M3 authorization boundary and cannot run in M1 modern profile",
                    .{command.name},
                ),
            },
        };
    }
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
    return callDescriptor(allocator, io, descriptor, tool_arguments);
}

/// 按第一阶段工具号执行工具，供库消费者和模型测试使用。
pub fn callById(
    allocator: std.mem.Allocator,
    io: std.Io,
    tool_id: u32,
    tool_arguments: []const []const u8,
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
    return callDescriptor(allocator, io, descriptor, tool_arguments);
}

/// 使用已取得的规范描述执行工具。
pub fn callDescriptor(
    allocator: std.mem.Allocator,
    io: std.Io,
    descriptor: contract.ToolDescriptor,
    tool_arguments: []const []const u8,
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
    if (descriptor.disposition == .restricted) {
        return .{
            .failure = .{
                .tool_id = descriptor.id,
                .tool_name = descriptor.name,
                .code = "authorization_required",
                .message = try allocator.print(
                    "tool {s} requires the M3 authorization boundary and cannot run in M1 modern profile",
                    .{descriptor.name},
                ),
            },
        };
    }
    if (!tool_model.isExecutablePrimary(descriptor)) {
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
