//! CLI 结构化失败负载与渲染。
//!
//! `Fail` 是 `union(enum)`，只携带分类及借用切片，不拥有固定长度文案缓冲。
//! 生命周期由 argv、schema、命令级 arena 或静态字面量保证。

const std = @import("std");
const nz_arg = @import("nz_arg");

/// 文件/通道操作名称。
pub const IoOperation = enum {
    open,
    read,
    write,
    delete,
    inspect,
    send,
    select,
    split,
    reorder,

    fn text(self: IoOperation) []const u8 {
        return switch (self) {
            .open => "open",
            .read => "read",
            .write => "write",
            .delete => "delete",
            .inspect => "inspect",
            .send => "send",
            .select => "select",
            .split => "split",
            .reorder => "reorder",
        };
    }
};

/// CLI 失败负载。
pub const Fail = union(enum) {
    /// 未记录失败。
    none,
    /// 参数解析失败。
    parse: nz_arg.ParseFailure,
    /// 命令文件分词失败。
    command_file_parse: nz_arg.ParseFailure,
    /// 工具 0 formupdate 参数解析失败。
    formupdate_parse: nz_arg.ParseFailure,
    /// `invalid {field}: {value}`。
    invalid_value: struct {
        field: []const u8,
        value: []const u8,
    },
    /// `invalid {subject}`（无用户值可展示）。
    invalid_argument: []const u8,
    /// `{subject} are mutually exclusive`。
    conflict: []const u8,
    /// `{subject} not supported [on this platform]`。
    unsupported: struct {
        subject: []const u8,
        platform: bool = false,
    },
    /// `{subject} not implemented yet`。
    not_implemented: []const u8,
    /// DLT 转换未实现。
    conversion_not_implemented: struct {
        from: []const u8,
        to: []const u8,
    },
    /// `cannot {operation} {subject}[: {path}]`。
    io_failure: struct {
        operation: IoOperation,
        subject: []const u8,
        path: ?[]const u8 = null,
    },
    /// 包转换失败。
    conversion_failed: struct {
        from: []const u8,
        to: []const u8,
    },
    /// `{subject} failed`。
    operation_failed: []const u8,
    /// `{subject} {detail}`。
    invalid_state: struct {
        subject: []const u8,
        detail: []const u8,
    },
    /// `{subject} overflow`。
    overflow: []const u8,
    /// `{subject} not found: {path}`。
    not_found: struct {
        subject: []const u8,
        path: []const u8,
    },
    /// `{left_label} {left_value} must match {right_label} ({right_value})`。
    mismatch: struct {
        left_label: []const u8,
        left_value: []const u8,
        right_label: []const u8,
        right_value: []const u8,
    },
    /// `unknown tool: {selector}`。
    unknown_tool: []const u8,
    /// `unknown tool id {tool_id}`。
    unknown_tool_id: u32,
    /// `tool {tool_id} has no argument schema for formupdate`。
    missing_schema: u32,
    /// `{command} requires {argument}`。
    missing_command_argument: struct {
        command: []const u8,
        argument: []const u8,
    },
    /// 命令文件 IO 失败。
    command_file_io: struct {
        path: []const u8,
        after_read: bool = false,
    },

    /// 写入任意 writer；不分配、不截断。
    pub fn write(self: *const Fail, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.*) {
            .none => {},
            .parse => |parse_failure| try parse_failure.write(writer),
            .command_file_parse => |parse_failure| {
                try writer.writeAll("command file tokenize: ");
                try parse_failure.write(writer);
            },
            .formupdate_parse => |parse_failure| {
                try writer.writeAll("formupdate parse failed: ");
                try parse_failure.write(writer);
            },
            .invalid_value => |invalid| try writer.print(
                "invalid {s}: {s}",
                .{ invalid.field, invalid.value },
            ),
            .invalid_argument => |subject| try writer.print("invalid {s}", .{subject}),
            .conflict => |subject| try writer.print(
                "{s} are mutually exclusive",
                .{subject},
            ),
            .unsupported => |unsupported| {
                if (unsupported.platform) {
                    try writer.print(
                        "{s} not supported on this platform",
                        .{unsupported.subject},
                    );
                } else {
                    try writer.print("{s} not supported", .{unsupported.subject});
                }
            },
            .not_implemented => |subject| try writer.print(
                "{s} not implemented yet",
                .{subject},
            ),
            .conversion_not_implemented => |conversion| try writer.print(
                "dlt conversion not implemented: {s} -> {s}",
                .{ conversion.from, conversion.to },
            ),
            .io_failure => |io_failure| {
                try writer.print(
                    "cannot {s} {s}",
                    .{ io_failure.operation.text(), io_failure.subject },
                );
                if (io_failure.path) |path| {
                    try writer.print(": {s}", .{path});
                }
            },
            .conversion_failed => |conversion| try writer.print(
                "cannot convert packet for dlt {s} -> {s}",
                .{ conversion.from, conversion.to },
            ),
            .operation_failed => |subject| try writer.print(
                "{s} failed",
                .{subject},
            ),
            .invalid_state => |state| try writer.print(
                "{s} {s}",
                .{ state.subject, state.detail },
            ),
            .overflow => |subject| try writer.print(
                "{s} overflow",
                .{subject},
            ),
            .not_found => |missing| try writer.print(
                "{s} not found: {s}",
                .{ missing.subject, missing.path },
            ),
            .mismatch => |mismatch| try writer.print(
                "{s} {s} must match {s} ({s})",
                .{
                    mismatch.left_label,
                    mismatch.left_value,
                    mismatch.right_label,
                    mismatch.right_value,
                },
            ),
            .unknown_tool => |selector| try writer.print(
                "unknown tool: {s}",
                .{selector},
            ),
            .unknown_tool_id => |tool_id| try writer.print(
                "unknown tool id {d}",
                .{tool_id},
            ),
            .missing_schema => |tool_id| try writer.print(
                "tool {d} has no argument schema for formupdate",
                .{tool_id},
            ),
            .missing_command_argument => |missing| try writer.print(
                "{s} requires {s}",
                .{ missing.command, missing.argument },
            ),
            .command_file_io => |file_io| {
                if (file_io.after_read) {
                    try writer.print(
                        "command file '{s}': read ok but delete failed",
                        .{file_io.path},
                    );
                } else {
                    try writer.print(
                        "command file '{s}': failed to read",
                        .{file_io.path},
                    );
                }
            },
        }
    }

    /// 渲染为 allocator 拥有的字符串（供测试与上下层边界使用）。
    pub fn renderAlloc(
        self: *const Fail,
        allocator: std.mem.Allocator,
    ) error{OutOfMemory}![]u8 {
        var allocating: std.Io.Writer.Allocating = .init(allocator);
        errdefer allocating.deinit();
        self.write(&allocating.writer) catch return error.OutOfMemory;
        return allocating.toOwnedSlice();
    }
};

/// CLI 参数解析包装：把 `nz_arg.ParseFailure` 装入 CLI 统一失败负载。
pub fn parseArgs(
    allocator: std.mem.Allocator,
    io: std.Io,
    schema: *const nz_arg.ArgSchema,
    args: []const []const u8,
    mode: nz_arg.ParseMode,
    failure: ?*Fail,
) nz_arg.ParseError!nz_arg.ParseOutcome {
    var parse_failure: nz_arg.ParseFailure = .out_of_memory;
    return nz_arg.parse(
        allocator,
        io,
        schema,
        args,
        mode,
        &parse_failure,
    ) catch |parse_error| {
        if (failure) |target| {
            target.* = .{ .parse = parse_failure };
        }
        return parse_error;
    };
}

test "fail_render_structured_variants" {
    const allocator = std.testing.allocator;
    const cases = [_]struct {
        value: Fail,
        expected: []const u8,
    }{
        .{
            .value = .{ .invalid_value = .{ .field = "ips", .value = "bad" } },
            .expected = "invalid ips: bad",
        },
        .{
            .value = .{ .conflict = "search options" },
            .expected = "search options are mutually exclusive",
        },
        .{
            .value = .{ .io_failure = .{
                .operation = .open,
                .subject = "input record",
                .path = "in.pcap",
            } },
            .expected = "cannot open input record: in.pcap",
        },
        .{
            .value = .{ .unsupported = .{ .subject = "sniff", .platform = true } },
            .expected = "sniff not supported on this platform",
        },
        .{
            .value = .{ .not_implemented = "rawip" },
            .expected = "rawip not implemented yet",
        },
        .{
            .value = .{ .unknown_tool = "224" },
            .expected = "unknown tool: 224",
        },
        .{
            .value = .{ .unknown_tool_id = 224 },
            .expected = "unknown tool id 224",
        },
    };
    var failure: Fail = .none;
    for (cases) |case| {
        failure = case.value;
        const text = try failure.renderAlloc(allocator);
        defer allocator.free(text);
        try std.testing.expectEqualStrings(case.expected, text);
    }
}

test "parseArgs_wraps_structured_parse_failure" {
    const allocator = std.testing.allocator;
    const specs = [_]nz_arg.ArgSpec{
        nz_arg.ArgSpec.optionalBool('t', "tools", "t"),
    };
    const schema = try nz_arg.ArgSchema.tryFromSpecs(&specs, null);
    var failure: Fail = .none;
    const result = parseArgs(
        allocator,
        std.testing.io,
        &schema,
        &.{"--unknown"},
        .cli,
        &failure,
    );
    try std.testing.expectError(nz_arg.ParseError.UnknownOption, result);
    try std.testing.expect(failure == .parse);
    const text = try failure.renderAlloc(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("unknown option: --unknown", text);
}
