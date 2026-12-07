//! 工具 0 信息面结构与行协议渲染。
//!
//! 所有字符串在调用方 arena 上分配；渲染按「行间 `\n`、无尾随换行」连接。

const std = @import("std");
const nz_arg = @import("nz_arg");
const registry = @import("registry.zig");

const ArgClass = nz_arg.ArgClass;
const ValueKind = nz_arg.ValueKind;
const ArgSchema = nz_arg.ArgSchema;
const ParsedArgs = nz_arg.ParsedArgs;

/// `--tools` 一条工具。
pub const ToolListEntry = struct {
    /// 工具号。
    id: u32,
    /// 标题。
    title: []const u8,
    /// 建议名。
    suggested_name: []const u8,
};

/// 同义词：工具号 + 标题里的字母数字 token。
pub const Synonym = struct {
    /// 工具号。
    id: u32,
    /// 小写 token。
    token: []const u8,
};

/// `--tools` 信息面。
pub const ToolsSurface = struct {
    /// 最大已发布工具号。
    max_id: u32,
    /// 已发布条数。
    count: u32,
    /// 排序表。
    tools: []const ToolListEntry,
    /// 同义词。
    synonyms: []const Synonym,
    /// 需要 stdin 的号。
    stdin: []const u32,
    /// 需要 backspace 的号。
    backspace: []const u32,
    /// 分类树（根为 `main`；已剪去无已发布工具的空枝）。
    tree: []const registry.SearchTreeNode,
};

/// `--version` 信息面。
pub const VersionSurface = struct {
    /// 主版本。
    major: u32,
    /// 次版本。
    minor: u32,
    /// 补丁版本。
    micro: u32,
};

/// `--error` 信息面。
pub const ErrorSurface = struct {
    /// 输入码。
    code: u32,
    /// 可读文本。
    text: []const u8,
};

/// form 里一条参数描述。
pub const FormField = struct {
    /// 短键。
    key: u8,
    /// 长名。
    long_name: []const u8,
    /// 类型标签。
    value_kind: []const u8,
    /// 默认（若有）。
    default: ?[]const u8,
    /// 是否 Advanced。
    advanced: bool,
    /// 是否必填。
    required: bool,
    /// 说明。
    help: []const u8,
};

/// schema 拆出的 form 字段（普通 + Advanced）。
pub const FormFields = struct {
    /// 普通参数。
    normal: []const FormField,
    /// Advanced 参数。
    advanced: []const FormField,
};

/// `--toolhelp` 信息面。
pub const ToolHelpSurface = struct {
    /// 工具号。
    tool_id: u32,
    /// 标题。
    title: []const u8,
    /// 帮助正文。
    help: []const u8,
    /// 示例。
    example: []const u8,
    /// Usage。
    usage: []const u8,
    /// 是否挂了 `ArgSchema`。
    has_schema: bool,
    /// 普通参数。
    form: []const FormField,
    /// Advanced 参数。
    form_advanced: []const FormField,
};

/// `--formupdate` 回填一项。
pub const FormUpdateItem = struct {
    /// 短键；多余位置参数用 `-`。
    key: u8,
    /// 字符串化的值。
    value: []const u8,
};

/// `--formupdate` 信息面。
pub const FormUpdateSurface = struct {
    /// 目标工具号。
    tool_id: u32,
    /// 用户显式项。
    items: []const FormUpdateItem,
};

/// `--run` / `--run-key` 结果。
pub const RunSurface = struct {
    /// 被调工具退出码。
    exit_code: i32,
    /// 是否等待过按键。
    waited_for_key: bool,
    /// 若子工具为工具 0，为其渲染文本；否则可空。
    child_output: []const u8,
};

/// `--kill` 结果。
pub const KillSurface = struct {
    /// 目标 PID。
    pid: u32,
    /// 睡眠毫秒。
    sleep_ms: u32,
    /// 始终视为成功（目标已死也忽略）。
    ignored_missing: bool,
};

/// `--conf` 信息面（假或真配置的四表摘要）。
pub const ConfSurface = struct {
    /// `device:<num>:<easy>:<real>:<mtu>`
    devices: []const []const u8,
    /// `ip:<dev>:<addr>:<mask>`
    ips: []const []const u8,
    /// `arp:<dev>:<eth>:<ip>`
    arps: []const []const u8,
    /// `route:<dev>:<dst>:<mask>:<src>:<gw>:<metric>`
    routes: []const []const u8,
};

/// 从 schema 拆分 form 字段。
pub fn formFieldsFromSchema(allocator: std.mem.Allocator, schema: *const ArgSchema) !FormFields {
    var normal: std.ArrayList(FormField) = .empty;
    var advanced: std.ArrayList(FormField) = .empty;
    for (schema.specs) |*spec| {
        const field = formFieldFromSpec(spec);
        if (field.advanced) {
            try advanced.append(allocator, field);
        } else {
            try normal.append(allocator, field);
        }
    }
    return .{
        .normal = try normal.toOwnedSlice(allocator),
        .advanced = try advanced.toOwnedSlice(allocator),
    };
}

fn formFieldFromSpec(spec: *const nz_arg.ArgSpec) FormField {
    return .{
        .key = spec.key,
        .long_name = spec.long_name,
        .value_kind = switch (spec.value_kind) {
            .boolean => "bool",
            .string => "string",
            .uint32 => "u32",
        },
        .default = spec.default,
        .advanced = spec.advanced,
        .required = spec.class == .required,
        .help = spec.help,
    };
}

/// 从解析结果收集显式设置项（含 MORE → 键 `-`）。
pub fn formUpdateItems(
    allocator: std.mem.Allocator,
    schema: *const ArgSchema,
    parsed: *const ParsedArgs,
) ![]FormUpdateItem {
    var items: std.ArrayList(FormUpdateItem) = .empty;
    for (schema.specs) |*spec| {
        if (!parsed.isset(spec.key)) continue;
        const value: []const u8 = switch (spec.value_kind) {
            .boolean => if (parsed.getBool(spec.key) == true) "1" else "0",
            .string => parsed.getString(spec.key) orelse "",
            .uint32 => blk: {
                if (parsed.getU32(spec.key)) |n| {
                    break :blk try std.fmt.allocPrint(allocator, "{d}", .{n});
                }
                break :blk "";
            },
        };
        try items.append(allocator, .{ .key = spec.key, .value = value });
    }
    const more = parsed.moreTokens();
    if (more.len > 0) {
        var more_buf = memfmt.Buf.init(allocator);
        defer more_buf.deinit();
        for (more, 0..) |token, index| {
            if (index > 0) try more_buf.writeByte(' ');
            try more_buf.writeAll(token);
        }
        try items.append(allocator, .{ .key = '-', .value = try more_buf.toOwned() });
    }
    return items.toOwnedSlice(allocator);
}

/// 渲染 `section:tools`。
pub fn formatTools(allocator: std.mem.Allocator, surface: *const ToolsSurface) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("section:tools\nmax_id:{d}\ncount:{d}", .{ surface.max_id, surface.count });
    for (surface.tools) |tool| {
        try buf.print("\ntool:{d}:{s}:{s}", .{ tool.id, tool.title, tool.suggested_name });
    }
    for (surface.synonyms) |synonym| {
        try buf.print("\nsynonym:{d}:{s}", .{ synonym.id, synonym.token });
    }
    for (surface.stdin) |id| {
        try buf.print("\nstdin:{d}", .{id});
    }
    for (surface.backspace) |id| {
        try buf.print("\nbackspace:{d}", .{id});
    }
    const root_id = if (surface.tree.len > 0) surface.tree[0].id else "main";
    try buf.print("\ntree_root:{s}", .{root_id});
    for (surface.tree) |node| {
        try buf.print("\ntree_node:{s}:{s}", .{ node.id, node.label });
        for (node.child_categories) |child| {
            try buf.print("\ntree_child_cat:{s}:{s}", .{ node.id, child });
        }
        for (node.child_tools) |tool_id| {
            try buf.print("\ntree_child_tool:{s}:{d}", .{ node.id, tool_id });
        }
    }
    return buf.toOwned();
}

/// 渲染 `section:version`。
pub fn formatVersion(allocator: std.mem.Allocator, surface: VersionSurface) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "section:version\nmajor:{d}\nminor:{d}\nmicro:{d}",
        .{ surface.major, surface.minor, surface.micro },
    );
}

/// 渲染 `section:error`。
pub fn formatError(allocator: std.mem.Allocator, surface: ErrorSurface) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "section:error\ncode:{d}\ntext:{s}",
        .{ surface.code, surface.text },
    );
}

/// 渲染 `section:toolhelp`。
pub fn formatToolhelp(allocator: std.mem.Allocator, surface: *const ToolHelpSurface) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print(
        "section:toolhelp\ntool_id:{d}\ntitle:{s}\nhelp:{s}\nexample:{s}\nusage:{s}\nhas_schema:{d}",
        .{ surface.tool_id, surface.title, surface.help, surface.example, surface.usage, @intFromBool(surface.has_schema) },
    );
    for (surface.form) |field| {
        try formatFormField(&buf, "form", field);
    }
    for (surface.form_advanced) |field| {
        try formatFormField(&buf, "form_advanced", field);
    }
    return buf.toOwned();
}

fn formatFormField(buf: *memfmt.Buf, prefix: []const u8, field: FormField) !void {
    try buf.print("\n{s}:{c}:{s}:{s}:{s}:{d}:{d}:{s}", .{
        prefix,
        field.key,
        field.long_name,
        field.value_kind,
        field.default orelse "",
        @intFromBool(field.advanced),
        @intFromBool(field.required),
        field.help,
    });
}

/// 渲染 `section:formupdate`。
pub fn formatFormupdate(allocator: std.mem.Allocator, surface: *const FormUpdateSurface) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("section:formupdate\ntool_id:{d}", .{surface.tool_id});
    for (surface.items) |item| {
        try buf.print("\nset:{c}:{s}", .{ item.key, item.value });
    }
    return buf.toOwned();
}

/// 渲染 `section:run`。
pub fn formatRun(allocator: std.mem.Allocator, surface: *const RunSurface) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("section:run\nexit_code:{d}\nwaited_for_key:{d}", .{
        surface.exit_code,
        @intFromBool(surface.waited_for_key),
    });
    if (surface.child_output.len > 0) {
        try buf.print("\n{s}", .{surface.child_output});
    }
    return buf.toOwned();
}

/// 渲染 `section:kill`。
pub fn formatKill(allocator: std.mem.Allocator, surface: KillSurface) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "section:kill\npid:{d}\nsleep_ms:{d}\nignored_missing:{d}",
        .{ surface.pid, surface.sleep_ms, @intFromBool(surface.ignored_missing) },
    );
}

/// 渲染 `section:conf`。
pub fn formatConf(allocator: std.mem.Allocator, surface: *const ConfSurface) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.writeAll("section:conf");
    for (surface.devices) |line| {
        try buf.print("\ndevice:{s}", .{line});
    }
    for (surface.ips) |line| {
        try buf.print("\nip:{s}", .{line});
    }
    for (surface.arps) |line| {
        try buf.print("\narp:{s}", .{line});
    }
    for (surface.routes) |line| {
        try buf.print("\nroute:{s}", .{line});
    }
    return buf.toOwned();
}

const harness = @import("test_harness.zig");

fn advSpec(base: nz_arg.ArgSpec) nz_arg.ArgSpec {
    var copy = base;
    copy.advanced = true;
    return copy;
}
const memfmt = @import("memfmt.zig");

// 覆盖 Advanced 分组拆分（工具 0 验收仍依赖此行为）。
test "form_fields_split_advanced" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const specs = [_]nz_arg.ArgSpec{
        nz_arg.ArgSpec.optionalBool('d', "devices", "devices"),
        advSpec(nz_arg.ArgSpec.optionalString('a', "advnote", "note", null)),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    const fields = try formFieldsFromSchema(t.ctx.allocator, &schema);
    var normal_hit = false;
    for (fields.normal) |field| {
        if (field.key == 'd' and !field.advanced) normal_hit = true;
    }
    var advanced_hit = false;
    for (fields.advanced) |field| {
        if (field.key == 'a' and field.advanced) advanced_hit = true;
    }
    try std.testing.expect(normal_hit);
    try std.testing.expect(advanced_hit);
}
