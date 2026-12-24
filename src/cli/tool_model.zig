//! 单一规范工具模型：目录、schema、帮助、文档、补全、表单与安全元数据。
//!
//! 所有 modern/profile 派生视图都从本模块读取同一组 `ToolDescriptor`，
//! 禁止在 CLI、未来 GUI 或机器接口中维护第二份参数事实源。

const std = @import("std");
const build_options = @import("build_options");
const contract = @import("contract.zig");
const nz_arg = @import("nz_arg");
const registry = @import("registry.zig");
const tool_schemas = @import("tool_schemas.zig");
const tool_security = @import("tool_security.zig");
const tool_disposition = @import("tool_disposition.zig");

const ToolEntry = registry.ToolEntry;
const ArgSpec = nz_arg.ArgSpec;
const ToolDescriptor = contract.ToolDescriptor;

/// 返回模型覆盖的工具数量（第一阶段为 224）。
pub fn count() usize {
    return registry.ALL_TOOL_ENTRIES.len;
}

/// 按固定顺序取第 `index` 个工具描述。
pub fn descriptorAt(index: usize) ?ToolDescriptor {
    if (index >= registry.ALL_TOOL_ENTRIES.len) return null;
    return descriptorFromEntry(registry.ALL_TOOL_ENTRIES[index]);
}

/// 按第一阶段工具号取规范描述。
pub fn descriptorById(tool_id: u32) ?ToolDescriptor {
    for (registry.ALL_TOOL_ENTRIES) |entry| {
        if (entry.id == tool_id) return descriptorFromEntry(entry);
    }
    return null;
}

/// 按第一阶段建议名取规范描述（仅用于模型自省，不执行 M0 准入）。
pub fn descriptorByName(name: []const u8) ?ToolDescriptor {
    for (registry.ALL_TOOL_ENTRIES) |entry| {
        const modern_name = modernName(entry);
        if (std.mem.eql(u8, modern_name, name)) return descriptorFromEntry(entry);
    }
    return null;
}

/// M0 去向中归入同一现代命令的一条第一阶段来源。
pub const CommandSource = struct {
    /// 第一阶段工具号。
    id: u32,
    /// 第一阶段建议名。
    name: []const u8,
    /// 该来源的 M0 处置。
    disposition: contract.Disposition,
    /// 现代去向；`compat_only`/`remove` 为空。
    destination: ?[]const u8,
};

/// 从 M0 去向表派生的现代命令视图。
///
/// 一个现代命令可以聚合多个第一阶段 ID；只有存在唯一主入口时才可直接
/// 映射到单个 `ToolDescriptor`。`sources` 由调用方 allocator 拥有。
pub const ModernCommand = struct {
    /// 现代命令名（去向首 token）。
    name: []const u8,
    /// 目录标题（取首个目标来源）。
    title: []const u8,
    /// 现代目录可见性；仅 `listed` 或 `restricted`。
    visibility: contract.ModernVisibility,
    /// 当前构建是否可发现（restricted 受构建开关控制）。
    available: bool,
    /// 是否已有单一主入口可直接执行。
    implemented: bool,
    /// 唯一主入口的工具号；聚合命令或复合模式为空。
    primary_id: ?u32,
    /// 来源中的最高风险等级。
    risk: contract.RiskLevel,
    /// 按工具号排序的来源列表。
    sources: []const CommandSource,
};

/// 聚合 224 项 M0 去向，派生现代命令列表。
///
/// 只含 `keep`、`rewrite`、`restricted` 目标的命令会产生条目；`merge`
/// 来源仅在目标命令已存在时附加到该命令，不会单独生成命令。
pub fn collectCommands(allocator: std.mem.Allocator) ![]ModernCommand {
    const TempCommand = struct {
        name: []const u8,
        title: []const u8,
        visibility: contract.ModernVisibility,
        source_count: usize = 0,
        cursor: usize = 0,
        sources: []CommandSource = &.{},
        primary_id: ?u32 = null,
        primary_count: usize = 0,
        risk: contract.RiskLevel = .low,
    };

    var commands: std.ArrayList(TempCommand) = .empty;
    defer commands.deinit(allocator);
    var by_name: std.StringHashMapUnmanaged(usize) = .empty;
    defer by_name.deinit(allocator);

    var index: usize = 0;
    while (descriptorAt(index)) |descriptor| : (index += 1) {
        if (descriptor.id == 0) continue;
        if (descriptor.disposition == .merge or
            descriptor.disposition == .compat_only or
            descriptor.disposition == .remove)
        {
            continue;
        }
        const command_name = baseCommandName(descriptor) orelse continue;
        const gop = try by_name.getOrPut(allocator, command_name);
        if (!gop.found_existing) {
            const command_index = commands.items.len;
            gop.value_ptr.* = command_index;
            const visibility: contract.ModernVisibility = if (descriptor.disposition == .restricted)
                .restricted
            else
                .listed;
            try commands.append(allocator, .{
                .name = command_name,
                .title = descriptor.title,
                .visibility = visibility,
            });
        }
    }

    index = 0;
    while (descriptorAt(index)) |descriptor| : (index += 1) {
        if (descriptor.id == 0) continue;
        const command_name = baseCommandName(descriptor) orelse continue;
        const command_index = by_name.get(command_name) orelse continue;
        const command = &commands.items[command_index];
        command.source_count += 1;
        command.risk = maxRisk(command.risk, descriptor.safety.risk);
        if (isPrimaryCandidate(descriptor, command_name)) {
            command.primary_count += 1;
            command.primary_id = descriptor.id;
        }
    }

    for (commands.items) |*command| {
        command.sources = try allocator.alloc(CommandSource, command.source_count);
    }
    index = 0;
    while (descriptorAt(index)) |descriptor| : (index += 1) {
        if (descriptor.id == 0) continue;
        const command_name = baseCommandName(descriptor) orelse continue;
        const command_index = by_name.get(command_name) orelse continue;
        const command = &commands.items[command_index];
        command.sources[command.cursor] = .{
            .id = descriptor.id,
            .name = descriptor.name,
            .disposition = descriptor.disposition,
            .destination = descriptor.modern_destination,
        };
        command.cursor += 1;
    }

    const result = try allocator.alloc(ModernCommand, commands.items.len);
    for (commands.items, 0..) |command, command_index| {
        const available = command.visibility != .restricted or
            build_options.enable_deferred_tools;
        const primary_id: ?u32 = if (command.primary_count == 1)
            command.primary_id
        else
            null;
        result[command_index] = .{
            .name = command.name,
            .title = command.title,
            .visibility = command.visibility,
            .available = available,
            .implemented = primary_id != null,
            .primary_id = primary_id,
            .risk = command.risk,
            .sources = command.sources,
        };
    }
    return result;
}

/// 解析 modern profile 的 `<selector>` 为同准入过滤后的现代命令。
///
/// 返回值的 `sources` 分配在 `allocator` 上；CLI 使用命令级 arena。
pub fn findModernCommand(
    allocator: std.mem.Allocator,
    selector: []const u8,
) !?ModernCommand {
    const commands = try collectCommands(allocator);
    for (commands) |command| {
        if (!command.available) continue;
        if (std.mem.eql(u8, command.name, selector)) return command;
    }
    return null;
}

/// 取现代命令的唯一主入口描述。
pub fn descriptorForCommand(command: ModernCommand) ?ToolDescriptor {
    const tool_id = command.primary_id orelse return null;
    return descriptorById(tool_id);
}

/// 当前 M1 能否把该主入口作为独立单命令执行。
///
/// `restricted` 即使由构建开关开放发现，也必须等 M3 授权层，M1 不执行。
pub fn isExecutablePrimary(descriptor: ToolDescriptor) bool {
    return switch (descriptor.disposition) {
        .keep => descriptor.available_in_current_build,
        .rewrite => descriptor.available_in_current_build and
            if (descriptor.modern_destination) |destination|
                std.mem.eql(u8, destination, descriptor.name)
            else
                false,
        .merge, .restricted, .compat_only, .remove => false,
    };
}

fn baseCommandName(descriptor: ToolDescriptor) ?[]const u8 {
    return switch (descriptor.disposition) {
        .keep, .restricted => descriptor.name,
        .rewrite, .merge => firstCommandToken(
            descriptor.modern_destination orelse return null,
        ),
        .compat_only, .remove => null,
    };
}

fn firstCommandToken(destination: []const u8) []const u8 {
    const end = std.mem.indexOfAny(u8, destination, " \t") orelse destination.len;
    return destination[0..end];
}

fn isPrimaryCandidate(descriptor: ToolDescriptor, command_name: []const u8) bool {
    return switch (descriptor.disposition) {
        .keep, .restricted => std.mem.eql(u8, descriptor.name, command_name),
        .rewrite => if (descriptor.modern_destination) |destination|
            std.mem.eql(u8, destination, command_name)
        else
            false,
        .merge, .compat_only, .remove => false,
    };
}

fn maxRisk(left: contract.RiskLevel, right: contract.RiskLevel) contract.RiskLevel {
    return if (@backingInt(left) >= @backingInt(right)) left else right;
}

fn modernName(entry: ToolEntry) []const u8 {
    return if (entry.id == 0) "builtins" else entry.suggested_name;
}

fn availabilityOf(entry: ToolEntry) contract.Availability {
    return switch (entry.publish) {
        .release => .release,
        .deferred => .deferred,
        .hidden => .hidden,
    };
}

fn enabledInBuild(availability: contract.Availability) bool {
    return availability != .deferred or build_options.enable_deferred_tools;
}

fn descriptorFromEntry(entry: ToolEntry) ?ToolDescriptor {
    const availability = availabilityOf(entry);
    const disposition = tool_disposition.forTool(entry.id) orelse return null;
    const deprecation: ?contract.Deprecation = if (entry.id == 0) .{
        .since = "0.2.0",
        .remove_after = "M3",
        .replacement = "catalog/schema/doc/complete/form/run",
        .reason = "phase-1 GUI driver is replaced by model-derived builtins",
    } else null;
    return .{
        .id = entry.id,
        .name = modernName(entry),
        .title = entry.title,
        .availability = availability,
        .available_in_current_build = enabledInBuild(availability),
        .structured_result = entry.id == 27 or entry.id == 29,
        .disposition = disposition.disposition,
        .modern_destination = disposition.destination,
        .modern_visibility = disposition.modern_visibility,
        .compat_available = disposition.compat_available,
        .schema = tool_schemas.schemaForTool(entry.id),
        .text = tool_schemas.textMetaForTool(entry.id),
        .safety = tool_security.forTool(entry.id) orelse return null,
        .deprecation = deprecation,
    };
}

/// 渲染人类目录。默认只列当前构建可执行项。
pub fn catalogText(
    allocator: std.mem.Allocator,
    include_disabled: bool,
) ![]u8 {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const commands = try collectCommands(scratch.allocator());
    var buf: std.Io.Writer.Allocating = .init(allocator);
    defer buf.deinit();
    var first = true;
    for (commands) |command| {
        if (!include_disabled and !command.available) continue;
        if (!first) try buf.writer.writeByte('\n');
        first = false;
        if (include_disabled) {
            try buf.writer.print(
                "{s}\t{s}\t[{s}; available={}; implemented={}]",
                .{
                    command.name,
                    command.title,
                    command.visibility.text(),
                    command.available,
                    command.implemented,
                },
            );
        } else {
            try buf.writer.print("{s}\t{s}", .{ command.name, command.title });
        }
    }
    return buf.toOwnedSlice();
}

/// 渲染 compat profile 仍提供的入口（M0 `remove` 不再列出）。
pub fn compatCatalogText(allocator: std.mem.Allocator) ![]u8 {
    var buf: std.Io.Writer.Allocating = .init(allocator);
    defer buf.deinit();
    try buf.writer.writeAll("nz compat tools:");
    for (registry.ALL_TOOL_ENTRIES) |entry| {
        const disposition = tool_disposition.forTool(entry.id) orelse continue;
        if (!disposition.compat_available) continue;
        if (entry.publish == .deferred and !build_options.enable_deferred_tools) continue;
        try buf.writer.print(
            "\n  {d:>3}  {s}  ({s})",
            .{ entry.id, entry.title, entry.suggested_name },
        );
    }
    return buf.toOwnedSlice();
}

/// 渲染 `nz.catalog.v1` JSON；列出通过 M0 准入的现代命令及其来源。
pub fn catalogJson(allocator: std.mem.Allocator) ![]u8 {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const commands = try collectCommands(scratch.allocator());
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.catalog_contract);
    try json.objectField("api_version");
    try json.write(contract.api_version);
    try json.objectField("profile");
    try json.write(contract.Profile.modern.text());
    try json.objectField("tools");
    try json.beginArray();
    for (commands) |command| {
        if (!command.available) continue;
        try writeCatalogEntry(&json, command);
    }
    try json.endArray();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeCatalogEntry(json: *std.json.Stringify, command: ModernCommand) !void {
    try json.beginObject();
    try json.objectField("name");
    try json.write(command.name);
    try json.objectField("title");
    try json.write(command.title);
    try json.objectField("visibility");
    try json.write(command.visibility.text());
    try json.objectField("available");
    try json.write(command.available);
    try json.objectField("implemented");
    try json.write(command.implemented);
    try json.objectField("primary_id");
    if (command.primary_id) |primary_id| {
        try json.write(primary_id);
    } else {
        try json.write(null);
    }
    try json.objectField("risk");
    try json.write(command.risk.text());
    try json.objectField("sources");
    try json.beginArray();
    for (command.sources) |source| {
        try json.beginObject();
        try json.objectField("id");
        try json.write(source.id);
        try json.objectField("phase1_name");
        try json.write(source.name);
        try json.objectField("disposition");
        try json.write(source.disposition.text());
        try json.objectField("destination");
        if (source.destination) |destination| {
            try json.write(destination);
        } else {
            try json.write(null);
        }
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
}

fn writeDescriptorFlags(json: *std.json.Stringify, descriptor: ToolDescriptor) !void {
    try json.objectField("availability");
    try json.write(descriptor.availability.text());
    try json.objectField("enabled");
    try json.write(descriptor.available_in_current_build);
    try json.objectField("structured_result");
    try json.write(descriptor.structured_result);
    try json.objectField("disposition");
    try json.write(descriptor.disposition.text());
    try json.objectField("modern_destination");
    if (descriptor.modern_destination) |destination| {
        try json.write(destination);
    } else {
        try json.write(null);
    }
    try json.objectField("modern_visibility");
    try json.write(descriptor.modern_visibility.text());
    try json.objectField("compat_available");
    try json.write(descriptor.compat_available);
    try writeSafety(json, descriptor.safety);
    try json.objectField("deprecation");
    if (descriptor.deprecation) |deprecation| {
        try json.beginObject();
        try json.objectField("since");
        try json.write(deprecation.since);
        try json.objectField("remove_after");
        try json.write(deprecation.remove_after);
        try json.objectField("replacement");
        try json.write(deprecation.replacement);
        try json.objectField("reason");
        try json.write(deprecation.reason);
        try json.endObject();
    } else {
        try json.write(null);
    }
}

fn writeSafety(json: *std.json.Stringify, safety: contract.ToolSafety) !void {
    try json.objectField("risk");
    try json.write(safety.risk.text());
    try json.objectField("effects");
    try writeEffects(json, safety.effects);
    try json.objectField("target_scopes");
    try writeScopes(json, safety.target_scopes);
    try json.objectField("requires_privileged");
    try json.write(safety.requires_privileged);
    try json.objectField("secrets");
    try writeStringArray(json, safety.secrets);
    try json.objectField("data_sensitivity");
    try json.write(safety.data_sensitivity.text());
    try json.objectField("cancellation");
    try json.write(safety.cancellation.text());
    try json.objectField("requires_explicit_enable");
    try json.write(safety.requires_explicit_enable);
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

fn writeStringArray(json: *std.json.Stringify, values: []const []const u8) !void {
    try json.beginArray();
    for (values) |value| try json.write(value);
    try json.endArray();
}

/// 渲染 `nz.tool.v1` JSON（参数 schema、安全与执行特征）。
pub fn schemaJson(
    allocator: std.mem.Allocator,
    descriptor: ToolDescriptor,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.tool_contract);
    try json.objectField("api_version");
    try json.write(contract.api_version);
    try json.objectField("tool");
    try writeFullDescriptor(&json, descriptor);
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeFullDescriptor(json: *std.json.Stringify, descriptor: ToolDescriptor) !void {
    try json.beginObject();
    try json.objectField("id");
    try json.write(descriptor.id);
    try json.objectField("name");
    try json.write(descriptor.name);
    try json.objectField("title");
    try json.write(descriptor.title);
    try writeDescriptorFlags(json, descriptor);
    try json.objectField("help");
    try json.write(if (descriptor.text) |text| text.help else descriptor.title);
    try json.objectField("usage");
    try json.write(if (descriptor.text) |text| text.usage else descriptor.name);
    try json.objectField("example");
    try json.write(if (descriptor.text) |text| text.example else descriptor.name);
    try json.objectField("args");
    try json.beginArray();
    if (descriptor.schema) |schema| {
        for (schema.specs) |spec| try writeArg(json, spec);
    }
    try json.endArray();
    try json.endObject();
}

fn writeArg(json: *std.json.Stringify, spec: ArgSpec) !void {
    try json.beginObject();
    try json.objectField("key");
    const key_slice = [_]u8{spec.key};
    try json.write(key_slice[0..]);
    try json.objectField("long_name");
    try json.write(spec.long_name);
    try json.objectField("class");
    try json.write(switch (spec.class) {
        .optional => "optional",
        .required => "required",
        .more => "more",
    });
    try json.objectField("value_kind");
    try json.write(switch (spec.value_kind) {
        .boolean => "bool",
        .string => "string",
        .uint32 => "u32",
    });
    try json.objectField("advanced");
    try json.write(spec.advanced);
    try json.objectField("default");
    if (spec.default) |default_value| {
        try json.write(default_value);
    } else if (spec.default_u32) |default_u32| {
        try json.write(default_u32);
    } else {
        try json.write(null);
    }
    try json.objectField("required");
    try json.write(spec.class == .required);
    try json.objectField("help");
    try json.write(spec.help);
    try json.endObject();
}

/// 从模型渲染单工具帮助；与旧工具手写帮助分离，不把二者混为同一接口。
pub fn helpText(
    allocator: std.mem.Allocator,
    descriptor: ToolDescriptor,
    include_advanced: bool,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const meta = descriptor.text orelse contract.TextMeta{
        .help = descriptor.title,
        .example = descriptor.name,
        .usage = descriptor.name,
    };
    try out.writer.print("Usage: {s}\n{s}\n", .{ meta.usage, meta.help });
    try out.writer.print(
        "Risk: {s}; effects/privacy metadata: run `nz schema {s} --json`.\n",
        .{ descriptor.safety.risk.text(), descriptor.name },
    );
    if (descriptor.deprecation) |deprecation| {
        try out.writer.print(
            "Deprecated since {s}; remove after {s}; use {s}.\n",
            .{ deprecation.since, deprecation.remove_after, deprecation.replacement },
        );
    }
    try out.writer.writeAll("Options:\n");
    if (descriptor.schema) |schema| {
        for (schema.specs) |spec| {
            if (!include_advanced and spec.advanced) continue;
            if (spec.class == .more) {
                try out.writer.print("  ... {s}\n", .{spec.long_name});
                continue;
            }
            const value_hint = switch (spec.value_kind) {
                .boolean => "",
                .string => " <str>",
                .uint32 => " <u32>",
            };
            try out.writer.print(
                "  -{c}, --{s}{s}  {s}{s}\n",
                .{
                    spec.key,
                    spec.long_name,
                    value_hint,
                    spec.help,
                    if (spec.class == .required) " (required)" else "",
                },
            );
        }
    }
    try out.writer.print("Example: {s}\n", .{meta.example});
    return out.toOwnedSlice();
}

/// 从模型生成 Markdown 工具文档。
pub fn docsMarkdown(
    allocator: std.mem.Allocator,
    descriptor: ToolDescriptor,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const meta = descriptor.text orelse contract.TextMeta{
        .help = descriptor.title,
        .example = descriptor.name,
        .usage = descriptor.name,
    };
    try out.writer.print("# `{s}`\n\n", .{descriptor.name});
    try out.writer.print("{s}\n\n", .{meta.help});
    try out.writer.print("- Contract: `{s}`\n", .{contract.tool_contract});
    try out.writer.print("- Tool ID: `{d}`\n", .{descriptor.id});
    try out.writer.print("- Risk: `{s}`\n", .{descriptor.safety.risk.text()});
    try out.writer.print("- Data sensitivity: `{s}`\n", .{descriptor.safety.data_sensitivity.text()});
    if (descriptor.deprecation) |deprecation| {
        try out.writer.print(
            "- Deprecated since `{s}`; remove after `{s}`; replacement: `{s}`\n",
            .{ deprecation.since, deprecation.remove_after, deprecation.replacement },
        );
    }
    try out.writer.print("- Usage: `{s}`\n\n", .{meta.usage});
    try out.writer.writeAll("## Parameters\n\n");
    if (descriptor.schema) |schema| {
        for (schema.specs) |spec| {
            try out.writer.print(
                "- `--{s}` (`{s}`, {s}): {s}\n",
                .{
                    spec.long_name,
                    switch (spec.value_kind) {
                        .boolean => "bool",
                        .string => "string",
                        .uint32 => "u32",
                    },
                    if (spec.class == .required) "required" else "optional",
                    spec.help,
                },
            );
        }
    }
    try out.writer.print("\nExample: `{s}`\n", .{meta.example});
    return out.toOwnedSlice();
}

/// 从 schema 生成单工具补全 token（每行一个）。
pub fn completionText(
    allocator: std.mem.Allocator,
    descriptor: ToolDescriptor,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try out.writer.print("{s}\n", .{descriptor.name});
    if (descriptor.schema) |schema| {
        for (schema.specs) |spec| {
            if (spec.class == .more) continue;
            try out.writer.print("-{c}\n--{s}\n", .{ spec.key, spec.long_name });
        }
    }
    return out.toOwnedSlice();
}

/// 从 schema 生成表单字段表（tab 分隔，正常/Advanced 全部包含）。
pub fn formText(
    allocator: std.mem.Allocator,
    descriptor: ToolDescriptor,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    if (descriptor.schema) |schema| {
        for (schema.specs) |spec| {
            if (spec.class == .more) continue;
            try out.writer.print(
                "-{c}\t--{s}\t{s}\t{s}\t{s}\t{s}\t{s}\n",
                .{
                    spec.key,
                    spec.long_name,
                    switch (spec.value_kind) {
                        .boolean => "bool",
                        .string => "string",
                        .uint32 => "u32",
                    },
                    if (spec.class == .required) "required" else "optional",
                    if (spec.advanced) "advanced" else "normal",
                    spec.default orelse "",
                    spec.help,
                },
            );
        }
    }
    return out.toOwnedSlice();
}

test "m1_catalog_json_matches_model" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const commands = try collectCommands(allocator);
    const json_text = try catalogJson(allocator);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqual(@as(i64, 1), root.get("schema_version").?.integer);
    try std.testing.expectEqualStrings(
        contract.catalog_contract,
        root.get("contract").?.string,
    );
    const tools = root.get("tools").?.array.items;
    var visible_count: usize = 0;
    for (commands) |command| {
        if (command.available) visible_count += 1;
    }
    try std.testing.expectEqual(visible_count, tools.len);
    var disposition_counts: [6]usize = @splat(0);
    var tool_index: usize = 0;
    for (commands) |command| {
        if (!command.available) continue;
        const value = tools[tool_index];
        tool_index += 1;
        const item = value.object;
        try std.testing.expectEqualStrings(command.name, item.get("name").?.string);
        try std.testing.expectEqualStrings(command.title, item.get("title").?.string);
        try std.testing.expectEqualStrings(
            command.visibility.text(),
            item.get("visibility").?.string,
        );
        try std.testing.expectEqualStrings(
            command.risk.text(),
            item.get("risk").?.string,
        );
        try std.testing.expectEqual(
            command.implemented,
            item.get("implemented").?.bool,
        );
        try std.testing.expectEqual(
            command.sources.len,
            item.get("sources").?.array.items.len,
        );
    }
    for (tool_disposition.entries) |entry| {
        disposition_counts[@backingInt(entry.disposition)] += 1;
    }
    try std.testing.expectEqual(@as(usize, 15), disposition_counts[@backingInt(contract.Disposition.keep)]);
    try std.testing.expectEqual(@as(usize, 17), disposition_counts[@backingInt(contract.Disposition.rewrite)]);
    try std.testing.expectEqual(@as(usize, 102), disposition_counts[@backingInt(contract.Disposition.merge)]);
    try std.testing.expectEqual(@as(usize, 19), disposition_counts[@backingInt(contract.Disposition.restricted)]);
    try std.testing.expectEqual(@as(usize, 55), disposition_counts[@backingInt(contract.Disposition.compat_only)]);
    try std.testing.expectEqual(@as(usize, 16), disposition_counts[@backingInt(contract.Disposition.remove)]);
}

test "m1_disposition_visibility_and_merge" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const commands = try collectCommands(allocator);

    var sniff: ?ModernCommand = null;
    var dns: ?ModernCommand = null;
    for (commands) |command| {
        if (std.mem.eql(u8, command.name, "sniff")) sniff = command;
        if (std.mem.eql(u8, command.name, "dns")) dns = command;
    }
    const sniff_command = sniff orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 5), sniff_command.sources.len);
    try std.testing.expectEqual(@as(?u32, 7), sniff_command.primary_id);
    try std.testing.expect(sniff_command.implemented);
    var saw_port_view = false;
    for (sniff_command.sources) |source| {
        if (source.id == 8 and source.disposition == .merge) saw_port_view = true;
    }
    try std.testing.expect(saw_port_view);

    const dns_command = dns orelse return error.TestUnexpectedResult;
    try std.testing.expect(!dns_command.implemented);
    try std.testing.expect(dns_command.primary_id == null);
    try std.testing.expect(dns_command.sources.len >= 4);

    try std.testing.expect((try findModernCommand(allocator, "conv-num")) == null);
    try std.testing.expect((try findModernCommand(allocator, "ftp-ls")) == null);
    try std.testing.expect((try findModernCommand(allocator, "packet-send")) == null);
    const file_md5 = (try findModernCommand(allocator, "file-md5")).?;
    try std.testing.expectEqual(@as(?u32, 27), file_md5.primary_id);
    try std.testing.expect(isExecutablePrimary(descriptorForCommand(file_md5).?));

    const restricted = try findModernCommand(allocator, "simulate-presence");
    if (build_options.enable_deferred_tools) {
        const restricted_command = restricted orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(contract.ModernVisibility.restricted, restricted_command.visibility);
        const restricted_descriptor = descriptorForCommand(restricted_command) orelse
            return error.TestUnexpectedResult;
        try std.testing.expectEqual(contract.Disposition.restricted, restricted_descriptor.disposition);
        try std.testing.expect(!isExecutablePrimary(restricted_descriptor));
    } else {
        try std.testing.expect(restricted == null);
    }

    try std.testing.expect(!tool_disposition.forTool(21).?.compat_available);
    try std.testing.expect(!tool_disposition.forTool(93).?.compat_available);
}

test "m1_schema_json_matches_model" {
    const allocator = std.testing.allocator;
    const descriptor = descriptorByName("file-md5").?;
    const json_text = try schemaJson(allocator, descriptor);
    defer allocator.free(json_text);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings(contract.tool_contract, root.get("contract").?.string);
    const tool = root.get("tool").?.object;
    try std.testing.expectEqual(@as(i64, 27), tool.get("id").?.integer);
    try std.testing.expectEqualStrings("file-md5", tool.get("name").?.string);
    try std.testing.expectEqual(@as(usize, 1), tool.get("args").?.array.items.len);
    try std.testing.expectEqualStrings(
        "src-file",
        tool.get("args").?.array.items[0].object.get("long_name").?.string,
    );
}

test "m1_model_views_are_derived" {
    const allocator = std.testing.allocator;
    const descriptor = descriptorByName("file-md5").?;
    const help = try helpText(allocator, descriptor, false);
    defer allocator.free(help);
    const docs = try docsMarkdown(allocator, descriptor);
    defer allocator.free(docs);
    const completion = try completionText(allocator, descriptor);
    defer allocator.free(completion);
    const form = try formText(allocator, descriptor);
    defer allocator.free(form);
    try std.testing.expect(std.mem.indexOf(u8, help, "--src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, docs, "`--src-file`") != null);
    try std.testing.expect(std.mem.indexOf(u8, completion, "--src-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, form, "--src-file") != null);
}

test "m1_api_compatibility_snapshot" {
    const allocator = std.testing.allocator;
    const json_text = try catalogJson(allocator);
    defer allocator.free(json_text);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
    defer parsed.deinit();
    var keys: [5][]const u8 = undefined;
    var count_keys: usize = 0;
    var iterator = parsed.value.object.iterator();
    while (iterator.next()) |entry| {
        keys[count_keys] = entry.key_ptr.*;
        count_keys += 1;
    }
    std.mem.sort([]const u8, keys[0..count_keys], {}, struct {
        fn lessThan(_: void, left: []const u8, right: []const u8) bool {
            return std.mem.order(u8, left, right) == .lt;
        }
    }.lessThan);
    const expected_keys = [_][]const u8{
        "api_version",
        "contract",
        "profile",
        "schema_version",
        "tools",
    };
    try std.testing.expectEqual(expected_keys.len, count_keys);
    for (expected_keys, keys[0..count_keys]) |expected, actual| {
        try std.testing.expectEqualStrings(expected, actual);
    }
    try std.testing.expectEqualStrings("1.0.0", parsed.value.object.get("api_version").?.string);

    const builtins = descriptorById(0).?;
    const deprecation = builtins.deprecation orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("M3", deprecation.remove_after);
    try std.testing.expectEqualStrings(
        "catalog/schema/doc/complete/form/run",
        deprecation.replacement,
    );
    try std.testing.expect(descriptorByName("file-md5").?.deprecation == null);
}
