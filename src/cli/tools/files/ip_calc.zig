//! 工具 24：IP 地址范围转换（ip-calc）。
//!
//! 对照 `spec/netwox/files/024.md` 与 `tools/000024.c`：输入 IP 集合规范化为
//! 排序去重区间，再按开关输出 ip-ip、ip/num、ip/mask 与主机名范围。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const host_info = @import("../info/host_info.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.IpAddress;
const Ipv4Address = nz_net.net.Ipv4Address;
const IpAddressRange = nz_net.net.IpAddressRange;

/// 工具 24 失败。
pub const IpCalcError = error{Parse} || error{OutOfMemory};

const DisplayFlags = struct {
    hnrange: bool,
    iprange: bool,
    ipnumber: bool,
    ipmask: bool,

    fn fromParsed(values: *const nz_arg.ParsedArgs) DisplayFlags {
        return .{
            .hnrange = values.getBool('h') == true,
            .iprange = values.getBool('r') == true,
            .ipnumber = values.getBool('n') == true,
            .ipmask = values.getBool('m') == true,
        };
    }

    fn effective(self: DisplayFlags) DisplayFlags {
        if (!self.hnrange and !self.iprange and !self.ipnumber and !self.ipmask) {
            return .{
                .hnrange = true,
                .iprange = true,
                .ipnumber = true,
                .ipmask = true,
            };
        }
        return self;
    }
};

const NumericEncoding = enum { range, number, mask };

/// 默认入口（使用与工具 3 相同的确定性假解析器，不访问公网）。
pub fn runIpCalc(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IpCalcError![]u8 {
    var resolver = host_info.FakeHostResolver.sample();
    return runIpCalcWith(ctx, tool_arguments, &resolver, failure);
}

/// 注入主机名解析后端运行工具 24。
pub fn runIpCalcWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    failure: ?*Fail,
) IpCalcError![]u8 {
    const schema = tool_schemas.tool24Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return IpCalcError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            var address_set = nz_net.net.ip_set.IpAddressSet.parse(
                ctx.allocator,
                ips_text,
            ) catch {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "ips",
                            .value = ips_text,
                        },
                    };
                }
                return IpCalcError.Parse;
            };
            defer address_set.deinit(ctx.allocator);

            const ranges = try address_set.canonicalRanges(ctx.allocator);
            defer ctx.allocator.free(ranges);
            const flags = DisplayFlags.fromParsed(values).effective();

            var output = memfmt.Buf.init(ctx.allocator);
            defer output.deinit();
            if (flags.iprange) {
                try renderNumericRanges(
                    ctx.allocator,
                    &output,
                    ranges,
                    .range,
                );
                try output.writeByte('\n');
            }
            if (flags.ipnumber) {
                try renderNumericRanges(
                    ctx.allocator,
                    &output,
                    ranges,
                    .number,
                );
                try output.writeByte('\n');
            }
            if (flags.ipmask) {
                try renderNumericRanges(
                    ctx.allocator,
                    &output,
                    ranges,
                    .mask,
                );
                try output.writeByte('\n');
            }
            if (flags.hnrange) {
                try renderHostnameRanges(ctx.allocator, &output, ranges, resolver);
                try output.writeByte('\n');
            }
            return output.toOwned();
        },
    }
}

fn renderNumericRanges(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    ranges: []const IpAddressRange,
    encoding: NumericEncoding,
) error{OutOfMemory}!void {
    for (ranges, 0..) |range, index| {
        if (index > 0) try output.writeByte(',');
        try renderNumericRange(allocator, output, range, encoding);
    }
}

fn renderNumericRange(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    range: IpAddressRange,
    encoding: NumericEncoding,
) error{OutOfMemory}!void {
    if (range.start.eql(range.end)) {
        return writeAddress(allocator, output, range.start);
    }
    switch (encoding) {
        .range => return writeRange(allocator, output, range),
        .number => {
            if (ipv4CidrPrefix(range)) |prefix| {
                try writeAddress(allocator, output, range.start);
                try output.print("/{d}", .{prefix});
                return;
            }
            return writeRange(allocator, output, range);
        },
        .mask => {
            if (ipv4CidrPrefix(range)) |prefix| {
                try writeAddress(allocator, output, range.start);
                try output.writeByte('/');
                try writeAddress(
                    allocator,
                    output,
                    .{ .v4 = Ipv4Address.fromU32(ipv4Mask(prefix)) },
                );
                return;
            }
            return writeRange(allocator, output, range);
        },
    }
}

fn renderHostnameRanges(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    ranges: []const IpAddressRange,
    resolver: anytype,
) error{OutOfMemory}!void {
    for (ranges, 0..) |range, index| {
        if (index > 0) try output.writeByte(',');
        if (range.start.eql(range.end)) {
            try writeHostname(allocator, output, range.start, resolver);
        } else {
            try writeHostname(allocator, output, range.start, resolver);
            try output.writeByte('=');
            try writeHostname(allocator, output, range.end, resolver);
        }
    }
}

fn writeHostname(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    address: IpAddress,
    resolver: anytype,
) error{OutOfMemory}!void {
    if (resolver.resolveHostname(address)) |hostname| {
        try output.writeAll(hostname);
    } else {
        try writeAddress(allocator, output, address);
    }
}

fn writeRange(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    range: IpAddressRange,
) error{OutOfMemory}!void {
    try writeAddress(allocator, output, range.start);
    try output.writeByte('-');
    try writeAddress(allocator, output, range.end);
}

fn writeAddress(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    address: IpAddress,
) error{OutOfMemory}!void {
    const text = try address.textAlloc(allocator);
    defer allocator.free(text);
    try output.writeAll(text);
}

fn ipv4CidrPrefix(range: IpAddressRange) ?u8 {
    const start = switch (range.start) {
        .v4 => |address| address,
        .v6 => return null,
    };
    const end = switch (range.end) {
        .v4 => |address| address,
        .v6 => return null,
    };
    return ipv4BlockPrefix(start.toU32(), end.toU32());
}

fn ipv4BlockPrefix(start: u32, end: u32) ?u8 {
    var prefix: u8 = 32;
    while (true) {
        const mask = ipv4Mask(prefix);
        const host_mask = ~mask;
        if ((start & mask) == (end & mask)) {
            if ((start & host_mask) == 0) {
                if ((end & host_mask) == host_mask) return prefix;
            }
        }
        if (prefix == 0) return null;
        prefix -= 1;
    }
}

fn ipv4Mask(prefix: u8) u32 {
    if (prefix == 0) return 0;
    return ~@as(u32, 0) << @intCast(32 - prefix);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(24).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips     IP list/range to convert (required)");
    try buf.writeAll("\n  -h|--hnrange display hostname range (advanced)");
    try buf.writeAll("\n  -r|--iprange display ip-ip (advanced)");
    try buf.writeAll("\n  -n|--ipnumber display ip/prefix (advanced)");
    try buf.writeAll("\n  -m|--ipmask  display ip/mask (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t024_help_parses`
test "t024_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ip-calc") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ips") != null);
}

// spec `t024_slash27_range_and_mask`
test "t024_slash27_range_and_mask" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(
        &t.ctx,
        &.{
            "--ips",
            "192.168.1.128/27",
            "--iprange",
            "--ipnumber",
            "--ipmask",
        },
        null,
    );
    try std.testing.expectEqualStrings(
        "192.168.1.128-192.168.1.159\n" ++
            "192.168.1.128/27\n" ++
            "192.168.1.128/255.255.255.224\n",
        output,
    );
}

// spec `t024_all_off_prints_all`
test "t024_all_off_prints_all" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(&t.ctx, &.{ "-i", "192.168.1.128/27" }, null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "192.168.1.128-192.168.1.159\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.168.1.128/27\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "192.168.1.128/255.255.255.224\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "192.168.1.128=192.168.1.159\n",
    ) != null);
}

test "t024_sort_merge_and_exclude" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(
        &t.ctx,
        &.{
            "-i",
            "1.2.3.5,1.2.3.4,1.2.3.4-1.2.3.6,!1.2.3.5",
            "--iprange",
        },
        null,
    );
    try std.testing.expectEqualStrings("1.2.3.4,1.2.3.6\n", output);
}

test "t024_non_block_range_falls_back" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(
        &t.ctx,
        &.{ "-i", "10.0.0.1-10.0.0.6", "--ipnumber", "--ipmask" },
        null,
    );
    try std.testing.expectEqualStrings(
        "10.0.0.1-10.0.0.6\n10.0.0.1-10.0.0.6\n",
        output,
    );
}

test "t024_dotted_mask_input" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(
        &t.ctx,
        &.{ "-i", "10.0.0.0/255.255.255.0", "--ipnumber" },
        null,
    );
    try std.testing.expectEqualStrings("10.0.0.0/24\n", output);
}

test "t024_ipv6_uses_range_form" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runIpCalc(
        &t.ctx,
        &.{ "-i", "2001:db8::/126", "--iprange", "--ipnumber" },
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::-2001:db8::3\n2001:db8::-2001:db8::3\n",
        output,
    );
}

test "t024_hnrange_uses_resolver_and_falls_back" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = try runIpCalc(&t.ctx, &.{ "-i", "127.0.0.1", "--hnrange" }, null);
    try std.testing.expectEqualStrings("localhost\n", local);
    const range = try runIpCalc(
        &t.ctx,
        &.{ "-i", "127.0.0.1-127.0.0.2", "--hnrange" },
        null,
    );
    try std.testing.expectEqualStrings("localhost=127.0.0.2\n", range);
}

test "t024_invalid_ips_fails_with_context" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runIpCalc(&t.ctx, &.{ "-i", "not-an-ip" }, &failure);
    try std.testing.expectError(IpCalcError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "not-an-ip") != null);
}
