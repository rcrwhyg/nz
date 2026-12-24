//! 工具 13：报告各网卡 sniff/spoof 的 DLT 支持（dlt-info）。
//!
//! 对照 `spec/netwox/info/013.md` 与 `tools/000013.c`：三段输出——
//! raw IPv4 spoof 支持、raw IPv6 spoof 支持、逐网卡 hwtype 与
//! sniff/spoof 通道探测。通道打不开时区分「不支持」（NotImplemented/
//! NotAvailable → `not supported`）与其它错误（打印错误文本）。
//! CI 默认走假后端；真探测需 CAP_NET_RAW/root。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Device = nz_net.net.Device;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 13 失败。
pub const DltInfoError = error{
    /// 参数解析失败。
    Parse,
    /// 设备列举失败。
    Query,
} || error{OutOfMemory};

/// 单通道探测结果。
pub const ChannelProbe = union(enum) {
    /// 通道可用，DLT 如下。
    supported: Dlt,
    /// 平台或环境不支持。
    not_supported,
    /// 其它错误（文本挂命令级 arena）。
    failed: []const u8,
};

/// 按设备名记录的探测结果（假后端注入用）。
pub const NamedProbe = struct {
    /// 设备真实名。
    real_name: []const u8,
    /// 探测结果。
    probe: ChannelProbe,
};

/// 假探测后端（CI 注入；未列出的设备视为不支持）。
pub const FakeDltProvider = struct {
    /// 设备表。
    devices: nz_net.net.FakeDeviceInventory,
    /// raw IPv4/IPv6 spoof 是否支持。
    raw_spoof: bool = false,
    /// sniff 探测结果。
    sniff_results: []const NamedProbe = &.{},
    /// spoof（链路）探测结果。
    spoof_results: []const NamedProbe = &.{},

    /// 样例：ether 网卡双通道可用，raw spoof 支持。
    pub fn sample() FakeDltProvider {
        const ether_probe = NamedProbe{ .real_name = "en0", .probe = .{ .supported = .ether } };
        return .{
            .devices = nz_net.net.FakeDeviceInventory.sample(),
            .raw_spoof = true,
            .sniff_results = &[_]NamedProbe{ether_probe},
            .spoof_results = &[_]NamedProbe{ether_probe},
        };
    }

    /// 列出设备。
    pub fn listDevices(self: *const FakeDltProvider, allocator: std.mem.Allocator) ![]const Device {
        return self.devices.listDevices(allocator);
    }

    /// raw spoof 支持与否。
    pub fn probeRawSpoof(self: *const FakeDltProvider, comptime ipv6: bool) ChannelProbe {
        _ = ipv6;
        return if (self.raw_spoof) .{ .supported = .raw } else .not_supported;
    }

    /// sniff 通道探测。
    pub fn probeSniff(self: *const FakeDltProvider, device: []const u8) ChannelProbe {
        return lookupProbe(self.sniff_results, device);
    }

    /// spoof（链路）通道探测。
    pub fn probeSpoofLink(self: *const FakeDltProvider, device: []const u8) ChannelProbe {
        return lookupProbe(self.spoof_results, device);
    }
};

/// 系统探测后端（真通道；需权限）。
pub const SystemDltProvider = struct {
    /// 系统配置快照（调用方持有生命周期）。
    snapshot: *nz_net.net.system_inventory.SystemLocalConfiguration,
    /// 打开通道用的 Io。
    io: std.Io,
    /// 分配器（macOS BPF 读缓冲）。
    allocator: std.mem.Allocator,

    /// 列出设备。
    pub fn listDevices(self: *const SystemDltProvider, allocator: std.mem.Allocator) ![]const Device {
        return self.snapshot.listDevices(allocator);
    }

    /// raw spoof 支持与否：真实打开并立即关闭对应版本的 raw 套接字。
    pub fn probeRawSpoof(self: *const SystemDltProvider, comptime ipv6: bool) ChannelProbe {
        var raw = if (ipv6)
            nz_net.net.spoof.RawIpSpoof.openIpv6(self.io) catch |e|
                return probeFromError(e)
        else
            nz_net.net.spoof.RawIpSpoof.openIpv4(self.io) catch |e|
                return probeFromError(e);
        defer raw.close();
        return .{ .supported = .raw };
    }

    /// sniff 通道探测（打开即关）。
    pub fn probeSniff(self: *const SystemDltProvider, device: []const u8) ChannelProbe {
        var channel = nz_net.net.sniff.Sniff.open(self.io, self.allocator, device, null) catch |e| return probeFromError(e);
        defer channel.close();
        return .{ .supported = channel.dlt() };
    }

    /// spoof（链路）通道探测（打开即关）。
    pub fn probeSpoofLink(self: *const SystemDltProvider, device: []const u8) ChannelProbe {
        var channel = nz_net.net.spoof.LinkSpoof.open(self.io, device) catch |e| return probeFromError(e);
        defer channel.close();
        // 链路通道即以太网 DLT（spec：工具 32–37 要求 DLT ether）。
        return .{ .supported = .ether };
    }
};

/// 系统查询失败时的空后端：无设备、恒不支持。
pub const EmptyDltProvider = struct {
    /// 空设备表。
    pub fn listDevices(self: *const EmptyDltProvider, allocator: std.mem.Allocator) ![]const Device {
        _ = self;
        _ = allocator;
        return &[_]Device{};
    }

    /// 恒不支持。
    pub fn probeRawSpoof(self: *const EmptyDltProvider, comptime ipv6: bool) ChannelProbe {
        _ = self;
        _ = ipv6;
        return .not_supported;
    }

    /// 恒不支持。
    pub fn probeSniff(self: *const EmptyDltProvider, device: []const u8) ChannelProbe {
        _ = self;
        _ = device;
        return .not_supported;
    }

    /// 恒不支持。
    pub fn probeSpoofLink(self: *const EmptyDltProvider, device: []const u8) ChannelProbe {
        _ = self;
        _ = device;
        return .not_supported;
    }
};

fn lookupProbe(results: []const NamedProbe, device: []const u8) ChannelProbe {
    for (results) |named| {
        if (std.mem.eql(u8, named.real_name, device)) return named.probe;
    }
    return .not_supported;
}

fn probeFromError(value: nz_net.err.Error) ChannelProbe {
    return switch (value) {
        error.NotImplemented, error.NotAvailable => .not_supported,
        else => .{ .failed = nz_net.err.describe(value) },
    };
}

/// 默认入口：系统设备表；查询失败按空后端处理。
pub fn runDltInfo(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) DltInfoError![]u8 {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io) catch {
        var empty = EmptyDltProvider{};
        return runDltInfoWith(ctx, tool_arguments, &empty, failure);
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    var provider = SystemDltProvider{ .snapshot = snapshot, .io = ctx.io, .allocator = ctx.allocator };
    return runDltInfoWith(ctx, tool_arguments, &provider, failure);
}

/// 注入探测后端运行（测试与未来的平台后端都走这里）。
pub fn runDltInfoWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    provider: anytype,
    failure: ?*Fail,
) DltInfoError![]u8 {
    const schema = tool_schemas.tool13Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DltInfoError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => return renderReport(ctx.allocator, provider),
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(13).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n(no options)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn renderReport(allocator: std.mem.Allocator, provider: anytype) DltInfoError![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();

    try writeRawSpoofLine(&buf, provider, false);
    try writeRawSpoofLine(&buf, provider, true);

    const devices = provider.listDevices(allocator) catch {
        return DltInfoError.Query;
    };
    for (devices) |dev| {
        try buf.print("Dev {s} of hwtype={d}={s} :\n", .{
            dev.real_name,
            dev.hardware_type.asNumber(),
            dev.hardware_type.asText(),
        });
        switch (provider.probeSniff(dev.real_name)) {
            .supported => |d| try buf.print(" sniff dlt={s}\n", .{d.asText()}),
            .not_supported => try buf.writeAll(" sniff not supported\n"),
            .failed => |text| try buf.print(" sniff error: {s}\n", .{text}),
        }
        switch (provider.probeSpoofLink(dev.real_name)) {
            .supported => |d| try buf.print(" spoof dlt={s}\n", .{d.asText()}),
            .not_supported => try buf.writeAll(" spoof not supported\n"),
            .failed => |text| try buf.print(" spoof error: {s}\n", .{text}),
        }
    }
    return buf.toOwned();
}

fn writeRawSpoofLine(buf: *memfmt.Buf, provider: anytype, comptime ipv6: bool) !void {
    const label = if (ipv6) "Spoof ip6" else "Spoof ip4";
    switch (provider.probeRawSpoof(ipv6)) {
        .supported => |d| try buf.print("{s} supported (dlt={s})\n", .{ label, d.asText() }),
        .not_supported => try buf.print("{s} not supported\n", .{label}),
        .failed => |text| try buf.print("{s} error: {s}\n", .{ label, text }),
    }
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t013_help_parses`
test "t013_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var provider = FakeDltProvider.sample();
    const output = try runDltInfoWith(&t.ctx, &.{"--help"}, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "nz 13") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "no options") != null);
}

// spec `t013_reports_raw_ip_spoof_flags`：ip4/ip6 spoof 支持与否
test "t013_reports_raw_ip_spoof_flags" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var supported = FakeDltProvider.sample();
    const output = try runDltInfoWith(&t.ctx, &.{}, &supported, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Spoof ip4 supported (dlt=raw)\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Spoof ip6 supported (dlt=raw)\n") != null);

    var unsupported = FakeDltProvider.sample();
    unsupported.raw_spoof = false;
    const output2 = try runDltInfoWith(&t.ctx, &.{}, &unsupported, null);
    try std.testing.expect(std.mem.indexOf(u8, output2, "Spoof ip4 not supported\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output2, "Spoof ip6 not supported\n") != null);
}

// spec `t013_per_device_sniff_spoof_dlt`：ether 网卡有 sniff/spoof DLT 名
test "t013_per_device_sniff_spoof_dlt" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var provider = FakeDltProvider.sample();
    const output = try runDltInfoWith(&t.ctx, &.{}, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Dev en0 of hwtype=2=ether :\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " sniff dlt=ether\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " spoof dlt=ether\n") != null);
    // 样例第二块网卡：环回，未注入探测结果 → 不支持。
    try std.testing.expect(std.mem.indexOf(u8, output, "Dev lo0 of hwtype=3=loopback :\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " sniff not supported\n") != null);
}

// spec `t013_unsupported_is_literal`：不支持时出现 not supported 标记
test "t013_unsupported_is_literal" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var provider = FakeDltProvider.sample();
    provider.raw_spoof = false;
    provider.sniff_results = &.{};
    provider.spoof_results = &.{};
    const output = try runDltInfoWith(&t.ctx, &.{}, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, " sniff not supported\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " spoof not supported\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " sniff dlt=") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, " spoof dlt=") == null);
}

// 其它错误打印错误文本（区别于 not supported）
test "t013_failed_probe_shows_error_text" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const failing = [_]NamedProbe{.{ .real_name = "en0", .probe = .{ .failed = "system error" } }};
    var provider = FakeDltProvider{
        .devices = nz_net.net.FakeDeviceInventory.sample(),
        .sniff_results = &failing,
        .spoof_results = &.{},
    };
    const output = try runDltInfoWith(&t.ctx, &.{}, &provider, null);
    try std.testing.expect(std.mem.indexOf(u8, output, " sniff error: system error\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, " spoof not supported\n") != null);
}
