//! 工具 1：显示本机网络配置。
//!
//! 对照 `spec/netwox/info/001.md` 与 `tools/000001.c`：
//! 显示类布尔全关（或未开）则四块都打；任一开启则只打开启块。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 1 失败。
pub const NetConfError = error{
    /// 参数解析失败。
    Parse,
    /// 读配置失败。
    Conf,
} || error{OutOfMemory};

/// 四块显示开关（解析后；「全关」表示打全部）。
const DisplayFlags = struct {
    devices: bool,
    ip: bool,
    arpcache: bool,
    routes: bool,

    fn fromParsed(values: *const nz_arg.ParsedArgs) DisplayFlags {
        return .{
            .devices = values.getBool('d') == true,
            .ip = values.getBool('i') == true,
            .arpcache = values.getBool('a') == true,
            .routes = values.getBool('r') == true,
        };
    }

    /// 任一开启则只打开启块；否则四块全打（对齐原版 `!disp`）。
    fn effective(self: DisplayFlags) DisplayFlags {
        if (self.devices or self.ip or self.arpcache or self.routes) return self;
        return .{ .devices = true, .ip = true, .arpcache = true, .routes = true };
    }
};

/// 使用自动后端（真系统优先，失败回落假表）运行工具 1。
///
/// `tool_arguments` 为跳过程序名与工具选择后的参数。帮助文本也作为成功返回。
pub fn runNetConf(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) NetConfError![]u8 {
    if (nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io)) |snapshot| {
        defer snapshot.deinit();
        return runNetConfWith(ctx, tool_arguments, snapshot, failure);
    } else |_| {
        var fake = nz_net.net.conf.FakeLocalConfiguration.sample();
        return runNetConfWith(ctx, tool_arguments, &fake, failure);
    }
}

/// 使用给定配置后端运行工具 1（测试注入假表）。
pub fn runNetConfWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    configuration: anytype,
    failure: ?*Fail,
) NetConfError![]u8 {
    const schema = tool_schemas.tool1Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return NetConfError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const flags = DisplayFlags.fromParsed(values).effective();
            return renderSections(ctx, configuration, flags, failure);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(1).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--devices     display devices");
    try buf.writeAll("\n  -i|--ip          display ip addresses");
    try buf.writeAll("\n  -a|--arpcache    display arp cache and neighbors");
    try buf.writeAll("\n  -r|--routes      display routes");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn renderSections(
    ctx: *RunCtx,
    configuration: anytype,
    flags: DisplayFlags,
    failure: ?*Fail,
) NetConfError![]u8 {
    var buf = memfmt.Buf.init(ctx.allocator);
    defer buf.deinit();

    if (flags.devices) {
        const devices = configuration.listDevices(ctx.allocator) catch {
            if (failure) |f| f.* = .{ .operation_failed = "list devices" };
            return NetConfError.Conf;
        };
        try formatDevices(ctx.allocator, &buf, devices);
    }
    if (flags.ip) {
        const ips = configuration.listIpAddresses(ctx.allocator) catch {
            if (failure) |f| f.* = .{ .operation_failed = "list ip addresses" };
            return NetConfError.Conf;
        };
        try formatIps(ctx.allocator, &buf, ips);
    }
    if (flags.arpcache) {
        const arps = configuration.listArpEntries(ctx.allocator) catch {
            if (failure) |f| f.* = .{ .operation_failed = "list arp entries" };
            return NetConfError.Conf;
        };
        try formatArp(ctx.allocator, &buf, arps);
    }
    if (flags.routes) {
        const routes = configuration.listRoutes(ctx.allocator) catch {
            if (failure) |f| f.* = .{ .operation_failed = "list routes" };
            return NetConfError.Conf;
        };
        try formatRoutes(ctx.allocator, &buf, routes);
    }
    return buf.toOwned();
}

fn formatDevices(allocator: std.mem.Allocator, buf: *memfmt.Buf, devices: []const nz_net.net.Device) !void {
    try buf.writeAll("\n## devices");
    for (devices) |dev| {
        const eth_or_hw: []const u8 = if (dev.ethernet_address) |address|
            try address.textAlloc(allocator)
        else
            dev.hardware_type.asText();
        try buf.print(
            "\nnu={d} easy={s} eth_hw={s} mtu={d} real_dev={s}",
            .{ dev.number, dev.easy_name, eth_or_hw, dev.mtu, dev.real_name },
        );
    }
}

fn formatIps(allocator: std.mem.Allocator, buf: *memfmt.Buf, ips: []const nz_net.net.conf.IpOnDevice) !void {
    try buf.writeAll("\n## ip");
    for (ips) |entry| {
        const peer: []const u8 = if (entry.ppp_peer) |address|
            try address.textAlloc(allocator)
        else
            "-";
        const address_text = try entry.address.textAlloc(allocator);
        const netmask_text = try entry.netmask.textAlloc(allocator);
        try buf.print(
            "\nnu={d} ip={s} netmask={s} ppp={d} ppp_with={s}",
            .{ entry.device_number, address_text, netmask_text, @intFromBool(entry.is_ppp), peer },
        );
    }
}

fn formatArp(allocator: std.mem.Allocator, buf: *memfmt.Buf, arps: []const nz_net.net.conf.ArpEntry) !void {
    try buf.writeAll("\n## arpcache");
    for (arps) |entry| {
        const eth_text = try entry.ethernet_address.textAlloc(allocator);
        const ip_text = try entry.ip.textAlloc(allocator);
        try buf.print("\nnu={d} eth={s} ip={s}", .{ entry.device_number, eth_text, ip_text });
    }
}

fn formatRoutes(allocator: std.mem.Allocator, buf: *memfmt.Buf, routes: []const nz_net.net.conf.Route) !void {
    try buf.writeAll("\n## routes");
    for (routes) |route| {
        const source: []const u8 = switch (route.source) {
            .local => "local",
            .address => |address| try address.textAlloc(allocator),
        };
        const destination_text = try route.destination.textAlloc(allocator);
        const netmask_text = try route.netmask.textAlloc(allocator);
        const gateway: []const u8 = if (route.gateway) |address|
            try address.textAlloc(allocator)
        else
            "-";
        try buf.print(
            "\nnu={d} destination={s} netmask={s} source={s} gateway={s} metric={d}",
            .{ route.device_number, destination_text, netmask_text, source, gateway, route.metric },
        );
    }
}
const FakeLocalConfiguration = nz_net.net.conf.FakeLocalConfiguration;
const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t001_help_parses`
test "t001_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeLocalConfiguration.sample();
    const output = try runNetConfWith(&t.ctx, &.{"--help"}, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "devices") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "arpcache") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "routes") != null);
}

// spec `t001_no_flags_prints_all`
test "t001_no_flags_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeLocalConfiguration.sample();
    const output = try runNetConfWith(&t.ctx, &.{}, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## devices") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## arpcache") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## routes") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "easy=Eth0") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "netmask=") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "gateway=") != null);
}

// spec `t001_devices_only`
test "t001_devices_only" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeLocalConfiguration.sample();
    const output = try runNetConfWith(&t.ctx, &.{"-d"}, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## devices") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## routes") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## ip") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## arpcache") == null);
}

// spec `t001_all_closed_prints_all`
test "t001_all_closed_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeLocalConfiguration.sample();
    const output = try runNetConfWith(&t.ctx, &.{ "+d", "+i", "+a", "+r" }, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## devices") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## arpcache") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "## routes") != null);
}

test "effective_flags_any_open_keeps_subset" {
    const base = DisplayFlags{ .devices = true, .ip = false, .arpcache = false, .routes = false };
    const flags = base.effective();
    try std.testing.expect(flags.devices);
    try std.testing.expect(!flags.ip);
}
