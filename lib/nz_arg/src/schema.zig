//! 参数描述表。

const std = @import("std");
const error_mod = @import("error.zig");

const ParseFailure = error_mod.ParseFailure;
const fail = error_mod.fail;
const ParseError = error_mod.ParseError;

/// 参数类：可选、必选、或 MORE 尾部开关。
pub const ArgClass = enum {
    /// 可选。
    optional,
    /// 必选（Cli 模式结束时必须有用户值或默认）。
    required,
    /// 打开 MORE 收集；本身不占短键表。
    more,
};

/// MVP 支持的值类型。
pub const ValueKind = enum {
    /// 布尔三态语法。
    boolean,
    /// 任意字符串。
    string,
    /// 无符号十进制 `u32`。
    uint32,
};

/// 单条参数描述（对齐 `netwox_toolarg` 字段语义）。
pub const ArgSpec = struct {
    /// 短选项字符；`.more` 类时忽略。
    key: u8,
    /// 长名（不含 `--`）。
    long_name: []const u8,
    /// 可选 / 必选 / MORE。
    class: ArgClass,
    /// 值类型。
    value_kind: ValueKind,
    /// 是否 Advanced（仅影响帮助分组元数据）。
    advanced: bool = false,
    /// 默认值文本（布尔/字符串用，如 `"0"`/`"1"`/`"def"`）。
    default: ?[]const u8 = null,
    /// 默认值 `u32`（uint32 用；优先于 `default` 文本）。
    default_u32: ?u32 = null,
    /// 说明文字。
    help: []const u8,

    /// 可选布尔。
    pub fn optionalBool(key: u8, long_name: []const u8, help: []const u8) ArgSpec {
        return .{
            .key = key,
            .long_name = long_name,
            .class = .optional,
            .value_kind = .boolean,
            .advanced = false,
            .default = "0",
            .help = help,
        };
    }

    /// 可选字符串。
    pub fn optionalString(
        key: u8,
        long_name: []const u8,
        help: []const u8,
        default: ?[]const u8,
    ) ArgSpec {
        return .{
            .key = key,
            .long_name = long_name,
            .class = .optional,
            .value_kind = .string,
            .advanced = false,
            .default = default,
            .help = help,
        };
    }

    /// 必选字符串。
    pub fn requiredString(key: u8, long_name: []const u8, help: []const u8) ArgSpec {
        return .{
            .key = key,
            .long_name = long_name,
            .class = .required,
            .value_kind = .string,
            .advanced = false,
            .default = null,
            .help = help,
        };
    }

    /// 可选 `u32`。
    pub fn optionalU32(key: u8, long_name: []const u8, help: []const u8, default: ?u32) ArgSpec {
        return .{
            .key = key,
            .long_name = long_name,
            .class = .optional,
            .value_kind = .uint32,
            .advanced = false,
            .default = null,
            .default_u32 = default,
            .help = help,
        };
    }

    /// 必选 `u32`。
    pub fn requiredU32(key: u8, long_name: []const u8, help: []const u8) ArgSpec {
        return .{
            .key = key,
            .long_name = long_name,
            .class = .required,
            .value_kind = .uint32,
            .advanced = false,
            .default = null,
            .help = help,
        };
    }

    /// MORE 描述项（打开尾部收集）。
    pub fn more(name: []const u8, help: []const u8) ArgSpec {
        return .{
            .key = '_',
            .long_name = name,
            .class = .more,
            .value_kind = .string,
            .advanced = false,
            .default = null,
            .help = help,
        };
    }

    /// 标记为 Advanced。
    pub fn advanced_(self: ArgSpec) ArgSpec {
        var copy = self;
        copy.advanced = true;
        return copy;
    }
};

/// 校验后的参数表。
pub const ArgSchema = struct {
    specs: []const ArgSpec,
    allow_more_flag: bool = false,
    more_help_text: ?[]const u8 = null,

    /// 从描述列表构建；失败时返回 `InvalidSchema`。
    ///
    /// 重复短键/长名、保留长名、非法短键 `-` 时失败。
    /// `specs` 由调用方持有（schema 仅借用）；MORE 项被识别但不进入短键表，
    /// 查询接口会跳过它们。
    pub fn tryFromSpecs(specs: []const ArgSpec, failure: ?*ParseFailure) ParseError!ArgSchema {
        var allow_more = false;
        var more_help: ?[]const u8 = null;

        for (specs, 0..) |spec, index| {
            if (spec.class == .more) {
                allow_more = true;
                more_help = spec.help;
                continue;
            }
            if (spec.key == '-') {
                return fail(failure, .{
                    .invalid_schema = .{ .invalid_key = spec.key },
                });
            }
            for (specs[0..index]) |previous| {
                if (previous.class == .more) continue;
                if (previous.key == spec.key) {
                    return fail(failure, .{
                        .invalid_schema = .{ .duplicate_key = spec.key },
                    });
                }
                if (std.mem.eql(u8, previous.long_name, spec.long_name)) {
                    return fail(failure, .{
                        .invalid_schema = .{ .duplicate_long = spec.long_name },
                    });
                }
            }
            if (spec.long_name.len == 0) {
                return fail(failure, .{
                    .invalid_schema = .{ .empty_long = spec.key },
                });
            }
            if (std.mem.eql(u8, spec.long_name, "help") or
                std.mem.eql(u8, spec.long_name, "kbd") or
                std.mem.eql(u8, spec.long_name, "argfile"))
            {
                return fail(failure, .{
                    .invalid_schema = .{
                        .reserved_long = .{
                            .key = spec.key,
                            .name = spec.long_name,
                        },
                    },
                });
            }
        }

        return .{
            .specs = specs,
            .allow_more_flag = allow_more,
            .more_help_text = more_help,
        };
    }

    /// 是否允许 MORE。
    pub fn allowsMore(self: *const ArgSchema) bool {
        return self.allow_more_flag;
    }

    /// MORE 帮助文案（若有）。
    pub fn moreHelp(self: *const ArgSchema) ?[]const u8 {
        return self.more_help_text;
    }

    /// 全部非 MORE 描述。
    ///
    /// 注意：`specs` 直接借用调用方切片；MORE 项未被剔除时由调用方保证
    /// 传入前已分离（与 Rust 期 `try_from_specs` 过滤行为一致，此处通过
    /// `filteredSpecs` 提供）。
    pub fn filteredSpecs(self: *const ArgSchema, allocator: std.mem.Allocator) ![]const ArgSpec {
        var out: std.ArrayList(ArgSpec) = .empty;
        errdefer out.deinit(allocator);
        for (self.specs) |spec| {
            if (spec.class == .more) continue;
            try out.append(allocator, spec);
        }
        return out.toOwnedSlice(allocator);
    }

    /// 按短键查找。
    pub fn findByKey(self: *const ArgSchema, key: u8) ?*const ArgSpec {
        for (self.specs) |*spec| {
            if (spec.key == key and spec.class != .more) return spec;
        }
        return null;
    }

    /// 按长名精确或无冲突前缀查找。
    ///
    /// 未知或歧义前缀时失败。
    pub fn resolveLongName(
        self: *const ArgSchema,
        name: []const u8,
        failure: ?*ParseFailure,
    ) ParseError!*const ArgSpec {
        var exact: ?*const ArgSpec = null;
        var partial: ?*const ArgSpec = null;
        for (self.specs) |*spec| {
            if (std.mem.eql(u8, spec.long_name, name)) {
                exact = spec;
                break;
            }
            if (std.mem.startsWith(u8, spec.long_name, name)) {
                if (partial) |previous| {
                    return fail(failure, .{
                        .ambiguous_prefix = .{
                            .prefix = name,
                            .first = previous.long_name,
                            .second = spec.long_name,
                        },
                    });
                }
                partial = spec;
            }
        }
        if (exact orelse partial) |spec| {
            return spec;
        }
        return fail(failure, .{
            .unknown_option = .{ .long_name = name },
        });
    }
};

test "schema_rejects_duplicate_keys" {
    const specs = [_]ArgSpec{
        ArgSpec.optionalBool('t', "tools", "a"),
        ArgSpec.optionalBool('t', "other", "b"),
    };
    try std.testing.expectError(ParseError.InvalidSchema, ArgSchema.tryFromSpecs(&specs, null));
}

test "schema_rejects_reserved_long_names" {
    const specs = [_]ArgSpec{ArgSpec.optionalBool('h', "help", "no")};
    try std.testing.expectError(ParseError.InvalidSchema, ArgSchema.tryFromSpecs(&specs, null));
}

test "schema_edge_rejects_dash_and_duplicates" {
    const bad_key = [_]ArgSpec{ArgSpec.optionalBool('-', "x", "bad")};
    try std.testing.expectError(ParseError.InvalidSchema, ArgSchema.tryFromSpecs(&bad_key, null));

    const empty_name = [_]ArgSpec{ArgSpec.optionalBool('a', "", "h")};
    try std.testing.expectError(ParseError.InvalidSchema, ArgSchema.tryFromSpecs(&empty_name, null));

    const dup_name = [_]ArgSpec{
        ArgSpec.optionalBool('a', "same", "h"),
        ArgSpec.optionalBool('b', "same", "h"),
    };
    try std.testing.expectError(ParseError.InvalidSchema, ArgSchema.tryFromSpecs(&dup_name, null));
}

test "schema_helpers_and_advanced" {
    const allocator = std.testing.allocator;
    const specs = [_]ArgSpec{
        ArgSpec.optionalU32('u', "uint", "n", 7).advanced_(),
        ArgSpec.requiredU32('c', "count", "c"),
        ArgSpec.optionalString('s', "str", "s", "def"),
        ArgSpec.more("rest", "more files"),
    };
    const schema = try ArgSchema.tryFromSpecs(&specs, null);
    try std.testing.expect(schema.allowsMore());
    try std.testing.expectEqualStrings("more files", schema.moreHelp().?);
    const filtered = try schema.filteredSpecs(allocator);
    defer allocator.free(filtered);
    try std.testing.expectEqual(@as(usize, 3), filtered.len);
    try std.testing.expect(filtered[0].advanced);
    try std.testing.expectEqual(ValueKind.uint32, schema.findByKey('u').?.value_kind);
}
