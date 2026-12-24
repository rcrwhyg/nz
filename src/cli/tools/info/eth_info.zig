//! 工具 4：由 Ethernet 地址反查 IP / 主机名。
//!
//! 对照 `spec/netwox/info/004.md` 与 `tools/000004.c`。假 ARP 表，不对公网。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const host_info = @import("host_info.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const EthernetAddress = nz_net.net.EthernetAddress;
const FakeLocalConfiguration = nz_net.net.conf.FakeLocalConfiguration;

/// 工具 4 失败。
pub const EthInfoError = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// Ethernet → IP 反查后端（假表）。
pub const FakeEthResolver = struct {
    /// ARP 表来源（只读 `arp_entries` 字段）。
    arp_table: FakeLocalConfiguration,

    /// 使用样例 ARP 表。
    pub fn sample() FakeEthResolver {
        return .{ .arp_table = FakeLocalConfiguration.sample() };
    }

    /// 由 MAC 查 IP。
    pub fn resolveIp(self: *const FakeEthResolver, ethernet: EthernetAddress) ?IpAddress {
        for (self.arp_table.arp_entries) |entry| {
            if (entry.ethernet_address.eql(ethernet)) return entry.ip;
        }
        return null;
    }
};

/// 四个显示开关（解析后）。
const DisplayFlags = struct {
    title: bool,
    ip: bool,
    host: bool,
    hosts: bool,

    fn fromParsed(values: *const nz_arg.ParsedArgs) DisplayFlags {
        return .{
            .title = values.getBool('t') == true,
            .ip = values.getBool('i') == true,
            .host = values.getBool('h') == true,
            .hosts = values.getBool('H') == true,
        };
    }

    fn effective(self: DisplayFlags) DisplayFlags {
        if (!self.title and !self.ip and !self.host and !self.hosts) {
            return .{ .title = true, .ip = true, .host = true, .hosts = true };
        }
        return self;
    }
};

/// 默认假表入口。
pub fn runEthInfo(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) EthInfoError![]u8 {
    var eth_resolver = FakeEthResolver.sample();
    var host_resolver = host_info.FakeHostResolver.sample();
    return runEthInfoWith(ctx, tool_arguments, &eth_resolver, &host_resolver, failure);
}

/// 注入 ARP / 主机名后端。
pub fn runEthInfoWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    eth_resolver: anytype,
    host_resolver: anytype,
    failure: ?*Fail,
) EthInfoError![]u8 {
    const schema = tool_schemas.tool4Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return EthInfoError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            // required 由 schema 在 parse 内校验；未设不可能走到这里。
            const eth_text = values.getString('e').?;
            const ethernet = nz_net.net.ethernet.parseEthernetAddress(eth_text) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "ethernet address",
                            .value = eth_text,
                        },
                    };
                }
                return EthInfoError.Parse;
            };
            const flags = DisplayFlags.fromParsed(values).effective();
            return renderReport(ctx.allocator, ethernet, flags, eth_resolver, host_resolver);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(4).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -e|--eth     Ethernet address (required)");
    try buf.writeAll("\n  -t|--title   display titles (advanced)");
    try buf.writeAll("\n  -i|--ip      obtain IP address (advanced)");
    try buf.writeAll("\n  -h|--host    obtain hostname (advanced)");
    try buf.writeAll("\n  -H|--hosts   obtain hostnames (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn renderReport(
    allocator: std.mem.Allocator,
    ethernet: EthernetAddress,
    flags: DisplayFlags,
    eth_resolver: anytype,
    host_resolver: anytype,
) ![]u8 {
    const address = eth_resolver.resolveIp(ethernet);
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    var first = true;
    if (flags.ip) {
        const value: ?[]const u8 = if (address) |ip| try ip.textAlloc(allocator) else null;
        try writeField(&buf, &first, flags.title, "IP address:  ", value);
    }
    if (flags.host) {
        const hostname = if (address) |ip| host_resolver.resolveHostname(ip) else null;
        try writeField(&buf, &first, flags.title, "Hostname:    ", hostname);
    }
    if (flags.hosts) {
        const hostnames = if (address) |ip| host_resolver.resolveHostnames(ip) else &[_][]const u8{};
        if (hostnames.len > 0) {
            var joined = memfmt.Buf.init(allocator);
            defer joined.deinit();
            for (hostnames, 0..) |name, index| {
                if (index > 0) try joined.writeByte(' ');
                try joined.writeAll(name);
            }
            try writeField(&buf, &first, flags.title, "Hostnames:   ", joined.slice());
        } else {
            try writeField(&buf, &first, flags.title, "Hostnames:   ", null);
        }
    }
    return buf.toOwned();
}

fn writeField(
    buf: *memfmt.Buf,
    first: *bool,
    with_title: bool,
    title: []const u8,
    value: ?[]const u8,
) !void {
    if (!first.*) try buf.writeByte('\n');
    first.* = false;
    const body = value orelse "unresolved";
    if (with_title) {
        try buf.print("{s}{s}", .{ title, body });
    } else {
        try buf.writeAll(body);
    }
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn backends() struct { eth: FakeEthResolver, host: host_info.FakeHostResolver } {
    return .{
        .eth = FakeEthResolver.sample(),
        .host = host_info.FakeHostResolver.sample(),
    };
}

// spec `t004_help_parses`
test "t004_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backends();
    const output = try runEthInfoWith(&t.ctx, &.{"--help"}, &b.eth, &b.host, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "eth") != null);
}

// spec `t004_missing_eth_fails`
test "t004_missing_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const b = backends();
    const result = runEthInfoWith(&t.ctx, &.{}, &b.eth, &b.host, &failure);
    try std.testing.expectError(EthInfoError.Parse, result);
    const text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, text, "eth") != null or
        std.mem.indexOf(u8, text, "required") != null or
        std.mem.indexOf(u8, text, "missing") != null);
}

// spec `t004_all_off_prints_all`
test "t004_all_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backends();
    const output = try runEthInfoWith(
        &t.ctx,
        &.{ "-e", "aa:bb:cc:dd:ee:01" },
        &b.eth,
        &b.host,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "IP address:") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.168.1.10") != null);
}

// spec `t004_unresolved_literal`
test "t004_unresolved_literal" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const b = backends();
    const output = try runEthInfoWith(
        &t.ctx,
        &.{ "-e", "00:00:00:00:00:00" },
        &b.eth,
        &b.host,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "unresolved") != null);
}
