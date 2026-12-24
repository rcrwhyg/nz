//! 工具 3：查询 IP / 主机名信息。
//!
//! 对照 `spec/netwox/info/003.md` 与 `tools/000003.c`。
//! CI 使用可注入的假解析器，不对公网。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const EthernetAddress = nz_net.net.EthernetAddress;
const FakeLocalConfiguration = nz_net.net.conf.FakeLocalConfiguration;

/// 工具 3 失败。
pub const HostInfoError = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// CI / 本地假解析：回环、样例 ARP 邻居、显式失败名。
///
/// 表数据为静态样例，按值持有即可（切片指向容器级常量）。
pub const FakeHostResolver = struct {
    /// ARP 表来源（只读 `arp_entries` 字段）。
    arp_table: FakeLocalConfiguration,

    /// 使用 `FakeLocalConfiguration.sample` 的 ARP 表。
    pub fn sample() FakeHostResolver {
        return .{ .arp_table = FakeLocalConfiguration.sample() };
    }

    /// 将查询解析为第一个 IP；失败返回 `null`。
    pub fn resolveFirstIp(self: *const FakeHostResolver, query: []const u8) ?IpAddress {
        _ = self;
        if (IpAddress.parse(query)) |address| {
            return address;
        } else |_| {}
        if (std.mem.eql(u8, query, "localhost") or std.mem.eql(u8, query, "localhost.")) {
            return .{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) };
        }
        return null;
    }

    /// 主主机名。
    pub fn resolveHostname(self: *const FakeHostResolver, address: IpAddress) ?[]const u8 {
        _ = self;
        if (address.eql(.{ .v4 = nz_net.net.Ipv4Address.fromBytes(.{ 127, 0, 0, 1 }) })) {
            return "localhost";
        }
        return null;
    }

    /// 全部主机名。
    pub fn resolveHostnames(self: *const FakeHostResolver, address: IpAddress) []const []const u8 {
        if (self.resolveHostname(address)) |_| {
            return &.{"localhost"};
        }
        return &.{};
    }

    /// Ethernet；失败返回 `null`。
    pub fn resolveEthernet(self: *const FakeHostResolver, address: IpAddress) ?EthernetAddress {
        for (self.arp_table.arp_entries) |entry| {
            if (entry.ip.eql(address)) return entry.ethernet_address;
        }
        return null;
    }
};

/// 五个显示开关 + all（解析后）。
const DisplayFlags = struct {
    title: bool,
    ip: bool,
    host: bool,
    hosts: bool,
    eth: bool,
    expand_all: bool,

    fn fromParsed(values: *const nz_arg.ParsedArgs) DisplayFlags {
        return .{
            .title = values.getBool('t') == true,
            .ip = values.getBool('i') == true,
            .host = values.getBool('h') == true,
            .hosts = values.getBool('H') == true,
            .eth = values.getBool('e') == true,
            .expand_all = values.getBool('a') == true,
        };
    }

    fn effectiveDisplay(self: DisplayFlags) DisplayFlags {
        if (!self.title and !self.ip and !self.host and !self.hosts and !self.eth) {
            return .{
                .title = true,
                .ip = true,
                .host = true,
                .hosts = true,
                .eth = true,
                .expand_all = self.expand_all,
            };
        }
        return self;
    }
};

/// 使用 `FakeHostResolver.sample` 运行（默认入口）。
pub fn runHostInfo(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) HostInfoError![]u8 {
    var resolver = FakeHostResolver.sample();
    return runHostInfoWith(ctx, tool_arguments, &resolver, failure);
}

/// 注入解析后端运行工具 3。
pub fn runHostInfoWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    failure: ?*Fail,
) HostInfoError![]u8 {
    const schema = tool_schemas.tool3Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return HostInfoError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            // required 由 schema 在 parse 内校验；未设不可能走到这里。
            const query = values.getString('q').?;
            const flags = DisplayFlags.fromParsed(values).effectiveDisplay();
            return renderReport(ctx.allocator, query, flags, resolver);
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(3).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -q|--query   IP address or hostname (required)");
    try buf.writeAll("\n  -t|--title   display titles (advanced)");
    try buf.writeAll("\n  -i|--ip      obtain IP address (advanced)");
    try buf.writeAll("\n  -h|--host    obtain hostname (advanced)");
    try buf.writeAll("\n  -H|--hosts   obtain hostnames (advanced)");
    try buf.writeAll("\n  -e|--eth     obtain Ethernet address (advanced)");
    try buf.writeAll("\n  -a|--all     expand IP list/CIDR (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn renderReport(
    allocator: std.mem.Allocator,
    query: []const u8,
    flags: DisplayFlags,
    resolver: anytype,
) ![]u8 {
    var addresses: std.ArrayList(?IpAddress) = .empty;
    if (flags.expand_all) {
        if (nz_net.net.ip_set.IpAddressSet.parse(allocator, query)) |set| {
            var it = set.iterator();
            while (it.next()) |address| {
                try addresses.append(allocator, address);
            }
            if (addresses.items.len == 0) {
                try addresses.append(allocator, null);
            }
        } else |_| {
            try addresses.append(allocator, resolver.resolveFirstIp(query));
        }
    } else {
        try addresses.append(allocator, resolver.resolveFirstIp(query));
    }

    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    for (addresses.items, 0..) |address, index| {
        if (index > 0) try buf.writeByte('\n');
        try formatOne(allocator, &buf, address, flags, resolver);
    }
    return buf.toOwned();
}

fn formatOne(
    allocator: std.mem.Allocator,
    buf: *memfmt.Buf,
    address: ?IpAddress,
    flags: DisplayFlags,
    resolver: anytype,
) !void {
    var first = true;
    if (flags.ip) {
        const value: ?[]const u8 = if (address) |ip| try ip.textAlloc(allocator) else null;
        try writeField(buf, &first, flags.title, "IP address:  ", value);
    }
    if (flags.host) {
        const hostname = if (address) |ip| resolver.resolveHostname(ip) else null;
        try writeField(buf, &first, flags.title, "Hostname:    ", hostname);
    }
    if (flags.hosts) {
        const hostnames = if (address) |ip| resolver.resolveHostnames(ip) else &[_][]const u8{};
        if (hostnames.len > 0) {
            var joined = memfmt.Buf.init(allocator);
            defer joined.deinit();
            for (hostnames, 0..) |name, index| {
                if (index > 0) try joined.writeByte(' ');
                try joined.writeAll(name);
            }
            try writeField(buf, &first, flags.title, "Hostnames:   ", joined.slice());
        } else {
            try writeField(buf, &first, flags.title, "Hostnames:   ", null);
        }
    }
    if (flags.eth) {
        const ethernet = if (address) |ip| resolver.resolveEthernet(ip) else null;
        const value: ?[]const u8 = if (ethernet) |mac| try mac.textAlloc(allocator) else null;
        try writeField(buf, &first, flags.title, "Eth address: ", value);
    }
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

fn sampleResolver() struct { r: FakeHostResolver } {
    return .{ .r = FakeHostResolver.sample() };
}

// spec `t003_help_parses`
test "t003_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrap = sampleResolver();
    const output = try runHostInfoWith(&t.ctx, &.{"--help"}, &wrap.r, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "query") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "title") != null);
}

// spec `t003_missing_query_fails`
test "t003_missing_query_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const wrap = sampleResolver();
    const result = runHostInfoWith(&t.ctx, &.{}, &wrap.r, &failure);
    try std.testing.expectError(HostInfoError.Parse, result);
    const text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, text, "query") != null or
        std.mem.indexOf(u8, text, "required") != null or
        std.mem.indexOf(u8, text, "missing") != null);
}

// spec `t003_all_flags_off_prints_all`
test "t003_all_flags_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrap = sampleResolver();
    const output = try runHostInfoWith(&t.ctx, &.{ "-q", "127.0.0.1" }, &wrap.r, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "IP address:") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "127.0.0.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Hostname:") != null);
}

// spec `t003_ip_only`
test "t003_ip_only" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrap = sampleResolver();
    const output = try runHostInfoWith(
        &t.ctx,
        &.{ "-q", "127.0.0.1", "--ip", "--no-title" },
        &wrap.r,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "127.0.0.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Hostname:") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, "IP address:") == null);
}

// spec `t003_unresolved_literal`
test "t003_unresolved_literal" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrap = sampleResolver();
    const output = try runHostInfoWith(&t.ctx, &.{ "-q", "unresolved.host" }, &wrap.r, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "unresolved") != null);
}

// spec `t003_all_expands_cidr`
test "t003_all_expands_cidr" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrap = sampleResolver();
    const output = try runHostInfoWith(
        &t.ctx,
        &.{ "-a", "-q", "10.0.0.0/30", "--ip", "--no-title" },
        &wrap.r,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "10.0.0.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "10.0.0.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "10.0.0.2") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "10.0.0.3") != null);
    var count: usize = 0;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, output, cursor, "10.0.0.")) |found| {
        count += 1;
        cursor = found + 1;
    }
    try std.testing.expect(count >= 4);
}
