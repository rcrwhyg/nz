//! 工具 2：打印排障用调试信息。
//!
//! 对照 `spec/netwox/info/002.md` 与 `tools/000002.c`：
//! 版本三元组、平台相关定义、conf 如何取得，并以 `END` 收尾。

const std = @import("std");
const builtin = @import("builtin");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const version = @import("../../version.zig");
const net_conf = @import("net_conf.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 2 失败。
pub const DebugInfoError = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// 运行工具 2（无业务参数；帮助文本也作为成功返回）。
pub fn runDebugInfo(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) DebugInfoError![]u8 {
    const schema = tool_schemas.tool2Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DebugInfoError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => return renderDebugReport(ctx),
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(2).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions: (none)", .{ meta.usage, meta.help });
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn renderDebugReport(ctx: *RunCtx) ![]u8 {
    var buf = memfmt.Buf.init(ctx.allocator);
    defer buf.deinit();

    try buf.print("nz toolbox version {s}.\n", .{version.version});
    try buf.print("nz-net library version {s}.\n", .{version.version});
    try buf.writeAll("\n####****####****####****####****####\n## platform");
    try buf.print("\nos={s}", .{@tagName(builtin.os.tag)});
    try buf.print("\narch={s}", .{@tagName(builtin.cpu.arch)});
    const family: []const u8 = if (builtin.os.tag == .windows) "windows" else "unix";
    try buf.print("\nfamily={s}", .{family});
    try buf.print("\npointer_width={d}", .{@sizeOf(usize) * 8});
    try buf.writeAll("\n\n####****####****####****####****####\n## conf");

    const separator = "\n####****####****####****####****####\n## conf_debug";
    if (nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io)) |snapshot| {
        defer snapshot.deinit();
        try buf.writeAll("\nconf_source=system-inventory");
        try buf.writeAll(separator);
        try buf.writeAll("\nNetwork configuration is read from the live host via if-addrs.");
        try buf.writeAll("\nOn Linux, ARP and routes also come from /proc/net/arp and /proc/net/route.");
        try appendConfDump(ctx, &buf, snapshot);
    } else |system_error| {
        try buf.writeAll("\nconf_source=fake-sample");
        try buf.print("\nsystem_inventory_error={s}", .{nz_net.err.describe(system_error)});
        try buf.writeAll(separator);
        try buf.writeAll("\nLive inventory failed; using FakeLocalConfiguration.sample().");
        var fake = nz_net.net.conf.FakeLocalConfiguration.sample();
        try appendConfDump(ctx, &buf, &fake);
    }

    try buf.writeAll("\n\n####****####****####****####****####\nEND");
    return buf.toOwned();
}

/// conf 段失败时按 Rust 期 `unwrap_or_default` 语义留空（文案不外抛）。
fn appendConfDump(ctx: *RunCtx, buf: *memfmt.Buf, configuration: anytype) !void {
    const dump = net_conf.runNetConfWith(ctx, &.{}, configuration, null) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => "",
    };
    if (dump.len > 0) {
        try buf.print("\n{s}", .{dump});
    }
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t002_help_parses`
test "t002_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDebugInfo(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "(none)") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "debugging") != null or
        std.mem.indexOf(u8, output, "Debug") != null or
        std.mem.indexOf(u8, output, "debug") != null);
}

// spec `t002_prints_version_and_end`
test "t002_prints_version_and_end" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDebugInfo(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, version.version) != null);
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, output, " \t\r\n"), "END"));
}

// spec `t002_prints_conf_debug_section`
test "t002_prints_conf_debug_section" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runDebugInfo(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## conf_debug") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "conf_source=system-inventory") != null or
        std.mem.indexOf(u8, output, "conf_source=fake-sample") != null);
}
