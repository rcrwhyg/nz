//! 工具 213：展开 IP 集合为可解析列表（ip-list）。
//!
//! 对照 `spec/netwox/info/213.md` 与 `tools/000213.c`：`IPS_SU`（排序且
//! 去重）展开；`--separator` 未给逐行输出，给了拼成一行（项间插串，
//! 末尾不加换行）。`all` 不枚举全空间（与库 iterator 同口径）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 213 失败。
pub const IpListError = error{
    /// 参数或 IP 列表解析失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runIpList(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) IpListError![]u8 {
    const schema = tool_schemas.tool213Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return IpListError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            var address_set = nz_net.net.ip_set.IpAddressSet.parse(ctx.allocator, ips_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "ips",
                            .value = ips_text,
                        },
                    };
                }
                return IpListError.Parse;
            };
            defer address_set.deinit(ctx.allocator);
            // 对照 C `netwox_arg_isset`：未给 `--separator`（占位空串）≠ 给了空串。
            const separator: ?[]const u8 = if (values.isset('s')) values.getString('s') else null;
            const addresses = address_set.expandSortedUnique(ctx.allocator) catch return error.OutOfMemory;

            var buf = memfmt.Buf.init(ctx.allocator);
            defer buf.deinit();
            for (addresses, 0..) |address, index| {
                const text = try address.textAlloc(ctx.allocator);
                defer ctx.allocator.free(text);
                if (separator) |sep| {
                    if (index > 0) try buf.writeAll(sep);
                    try buf.writeAll(text);
                } else {
                    try buf.print("{s}\n", .{text});
                }
            }
            return buf.toOwned();
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(213).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips         list of addresses to display (required)");
    try buf.writeAll("\n  -s|--separator   separator to use (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t213_help_parses`
test "t213_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpList(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "separator") != null);
}

// spec `t213_missing_ips_fails`
test "t213_missing_ips_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runIpList(&t.ctx, &.{}, &failure);
    try std.testing.expectError(IpListError.Parse, result);
    const missing_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, missing_message, "ips") != null);
}

// spec `t213_range_lines`：范围逐行输出
test "t213_range_lines" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpList(&t.ctx, &.{ "-i", "1.2.3.4-1.2.3.6" }, null);
    try std.testing.expectEqualStrings("1.2.3.4\n1.2.3.5\n1.2.3.6\n", output);
}

// spec `t213_comma_join`：separator 拼一行，末尾不加换行
test "t213_comma_join" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpList(&t.ctx, &.{ "-i", "1.2.3.4-1.2.3.6", "-s", "," }, null);
    try std.testing.expectEqualStrings("1.2.3.4,1.2.3.5,1.2.3.6", output);
}

// spec `t213_percent_excludes_ends`：`%24` 不含网络/广播端点
test "t213_percent_excludes_ends" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpList(&t.ctx, &.{ "-i", "1.2.3.0%24" }, null);
    var line_count: usize = 0;
    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, output, "\n"), '\n');
    var first: ?[]const u8 = null;
    var last: ?[]const u8 = null;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (first == null) first = line;
        last = line;
        line_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 254), line_count);
    try std.testing.expectEqualStrings("1.2.3.1", first.?);
    try std.testing.expectEqualStrings("1.2.3.254", last.?);
}

// 排序且去重：乱序输入与重叠范围（IPS_SU 语义）
test "t213_sorted_unique" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpList(&t.ctx, &.{ "-i", "1.2.3.5,1.2.3.4,1.2.3.4-1.2.3.5" }, null);
    try std.testing.expectEqualStrings("1.2.3.4\n1.2.3.5\n", output);
}

// 非法列表报参数错误且带上下文
test "t213_invalid_ips_fails_with_context" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runIpList(&t.ctx, &.{ "-i", "not-an-ip" }, &failure);
    try std.testing.expectError(IpListError.Parse, result);
    const invalid_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, invalid_message, "not-an-ip") != null);
}
