//! 解析结果存储。

const std = @import("std");
const error_mod = @import("error.zig");
const schema_mod = @import("schema.zig");

const ParseFailure = error_mod.ParseFailure;
const fail = error_mod.fail;
const ParseError = error_mod.ParseError;
const ArgSchema = schema_mod.ArgSchema;
const ValueKind = schema_mod.ValueKind;

/// 已解析的参数值。
pub const ArgValue = union(enum) {
    /// 布尔。
    boolean: bool,
    /// 字符串（引用 token 或默认值切片，不拥有）。
    string: []const u8,
    /// `u32`。
    uint32: u32,
};

/// 单槽状态。
const Slot = struct {
    occupied: bool = false,
    set_by_user: bool = false,
    value: ArgValue = .{ .boolean = false },
};

/// 一次成功解析的结果。
///
/// 值切片引用调用方 token / schema 数据；配合 arena 使用。
pub const ParsedArgs = struct {
    slots: [256]Slot = @splat(.{}),
    more: std.ArrayList([]const u8) = .empty,

    /// 从 schema 初始化默认值。
    pub fn initFromSchema(
        self: *ParsedArgs,
        schema: *const ArgSchema,
        failure: ?*ParseFailure,
    ) ParseError!void {
        for (schema.specs) |*spec| {
            if (spec.class == .more) continue;
            var value: ArgValue = undefined;
            if (spec.default_u32) |number| {
                value = .{ .uint32 = number };
            } else if (spec.default) |raw| {
                value = try parseRaw(spec.value_kind, spec.key, spec.long_name, raw, failure);
            } else {
                value = switch (spec.value_kind) {
                    .boolean => .{ .boolean = false },
                    .string => .{ .string = "" },
                    .uint32 => .{ .uint32 = 0 },
                };
            }
            self.slots[spec.key] = .{ .occupied = true, .set_by_user = false, .value = value };
        }
    }

    /// 释放 MORE 列表内存。
    pub fn deinit(self: *ParsedArgs, allocator: std.mem.Allocator) void {
        self.more.deinit(allocator);
    }

    /// 供解析器写入原始值（包内协作接口）。
    pub fn setRaw(
        self: *ParsedArgs,
        schema: *const ArgSchema,
        key: u8,
        raw: []const u8,
        failure: ?*ParseFailure,
    ) ParseError!void {
        const spec = schema.findByKey(key) orelse {
            return fail(failure, .{ .unknown_option = .{ .short = key } });
        };
        const value = try parseRaw(spec.value_kind, spec.key, spec.long_name, raw, failure);
        self.slots[key] = .{ .occupied = true, .set_by_user = true, .value = value };
    }

    pub fn setBoolean(self: *ParsedArgs, key: u8, on: bool, failure: ?*ParseFailure) ParseError!void {
        if (!self.slots[key].occupied) {
            return fail(failure, .{ .unknown_option = .{ .short = key } });
        }
        self.slots[key] = .{ .occupied = true, .set_by_user = true, .value = .{ .boolean = on } };
    }

    pub fn pushMore(self: *ParsedArgs, allocator: std.mem.Allocator, token: []const u8) ParseError!void {
        try self.more.append(allocator, token);
    }

    pub fn firstUnsetRequiredKey(self: *const ParsedArgs, schema: *const ArgSchema) ?u8 {
        for (schema.specs) |*spec| {
            if (spec.class != .required) continue;
            const slot = self.slots[spec.key];
            if (slot.occupied and !slot.set_by_user) return spec.key;
        }
        return null;
    }

    pub fn checkRequired(self: *const ParsedArgs, schema: *const ArgSchema, failure: ?*ParseFailure) ParseError!void {
        for (schema.specs) |*spec| {
            if (spec.class != .required) continue;
            const slot = self.slots[spec.key];
            // 必选键在 initFromSchema 时必然已占位。
            if (!slot.set_by_user and spec.default == null and spec.default_u32 == null) {
                return fail(failure, .{
                    .missing_required = .{
                        .key = spec.key,
                        .long_name = spec.long_name,
                    },
                });
            }
        }
    }

    /// 用户是否显式设置过该短键。
    pub fn isset(self: *const ParsedArgs, key: u8) bool {
        return self.slots[key].occupied and self.slots[key].set_by_user;
    }

    /// 读取布尔；键不存在或类型不符时返回 null。
    pub fn getBool(self: *const ParsedArgs, key: u8) ?bool {
        const slot = self.slots[key];
        if (!slot.occupied) return null;
        return switch (slot.value) {
            .boolean => |value| value,
            else => null,
        };
    }

    /// 读取字符串。
    pub fn getString(self: *const ParsedArgs, key: u8) ?[]const u8 {
        const slot = self.slots[key];
        if (!slot.occupied) return null;
        return switch (slot.value) {
            .string => |value| value,
            else => null,
        };
    }

    /// 读取 `u32`。
    pub fn getU32(self: *const ParsedArgs, key: u8) ?u32 {
        const slot = self.slots[key];
        if (!slot.occupied) return null;
        return switch (slot.value) {
            .uint32 => |value| value,
            else => null,
        };
    }

    /// MORE 尾部参数。
    pub fn moreTokens(self: *const ParsedArgs) []const []const u8 {
        return self.more.items;
    }
};

fn parseRaw(
    kind: ValueKind,
    key: u8,
    long_name: []const u8,
    raw: []const u8,
    failure: ?*ParseFailure,
) ParseError!ArgValue {
    switch (kind) {
        .boolean => {
            if (std.mem.eql(u8, raw, "1") or std.mem.eql(u8, raw, "true") or
                std.mem.eql(u8, raw, "yes") or std.mem.eql(u8, raw, "on"))
            {
                return .{ .boolean = true };
            }
            if (std.mem.eql(u8, raw, "0") or std.mem.eql(u8, raw, "false") or
                std.mem.eql(u8, raw, "no") or std.mem.eql(u8, raw, "off"))
            {
                return .{ .boolean = false };
            }
            return fail(failure, .{
                .invalid_value = .{
                    .option = .{ .key = key, .long_name = long_name },
                    .raw = raw,
                },
            });
        },
        .string => return .{ .string = raw },
        .uint32 => {
            const value = std.fmt.parseInt(u32, raw, 10) catch {
                return fail(failure, .{
                    .invalid_value = .{
                        .option = .{ .key = key, .long_name = long_name },
                        .raw = raw,
                    },
                });
            };
            return .{ .uint32 = value };
        },
    }
}
