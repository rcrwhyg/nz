//! 工具 148：通过 ICMPv6 Neighbor Solicitation 探测单个 IPv6 主机。
//!
//! 对照 `spec/netwox/diagnose/148.md` 与 `modules/ping.c` 的
//! `ICMP6ND` 路径：按本机路由取得出接口、源 IPv6 与源 MAC，发送完整
//! Ethernet+IPv6+NS 探针，匹配目标一致的 Neighbor Advertisement 后输出
//! `Ok`（或 `--display01` 的 `1`/`0`）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_nsolic = @import("scan_nsolic.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 148 失败。
pub const PingNsolicError = ping_icmp.PingError;

const Options = struct {
    destination: Ipv6Address,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// Neighbor Solicitation Ping 的 Probe 适配器。
/// Neighbor Solicitation Ping 的 Probe 适配器。
pub const NsolicProbe = struct {
    source_ethernet: EthernetAddress,

    /// 构造一次 Ethernet+IPv6+NS 探针。
    pub fn buildRequest(
        self: *NsolicProbe,
        allocator: std.mem.Allocator,
        config: ping_icmp.LoopConfig,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) PingNsolicError![]u8 {
        _ = id;
        _ = random;
        const source = switch (config.source) {
            .v6 => |address| address,
            .v4 => {
                setOperationFailure(failure, "source family");
                return PingNsolicError.Encode;
            },
        };
        const destination = switch (config.destination) {
            .v6 => |address| address,
            .v4 => {
                setOperationFailure(failure, "destination family");
                return PingNsolicError.Encode;
            },
        };
        return scan_nsolic.buildNeighborSolicitation(
            allocator,
            source,
            self.source_ethernet,
            destination,
            failure,
        );
    }

    /// 判断嗅探帧是否为目标一致的 Neighbor Advertisement。
    pub fn matchesReply(
        _: *const NsolicProbe,
        config: ping_icmp.LoopConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) bool {
        _ = id;
        const destination = switch (config.destination) {
            .v6 => |address| address,
            .v4 => return false,
        };
        const reply = scan_nsolic.decodeNeighborAdvertisement(
            dlt,
            frame,
        ) orelse return false;
        return reply.target.eql(destination);
    }
};

/// 默认入口：按本机路由选择 IPv6 端点并打开 Ethernet 嗅探/发送通道。
pub fn runPingNsolic(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingNsolicError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
                ctx.allocator,
                ctx.io,
            ) catch |query_error| switch (query_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "route reach");
                    return PingNsolicError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            const reach = snapshot.reach(.{ .v6 = options.destination }) catch {
                setOperationFailure(failure, "route reach");
                return PingNsolicError.Channel;
            };
            const endpoint = try scan_nsolic.selectLocalEndpoint(
                snapshot.devices,
                reach,
                failure,
            );

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                endpoint.device_name,
                "icmp6",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return PingNsolicError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", endpoint.device_name);
                    return PingNsolicError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, endpoint.device_name) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingNsolicError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", endpoint.device_name);
                        return PingNsolicError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannels(
                ctx,
                options,
                endpoint.source_ip,
                endpoint.source_ethernet,
                &sniff,
                &spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入源端点、嗅探与发送通道运行（测试/回放）。
pub fn runPingNsolicWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source_ip: Ipv6Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingNsolicError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runWithChannels(
                ctx,
                options,
                source_ip,
                source_ethernet,
                sniff,
                spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runWithChannels(
    ctx: *RunCtx,
    options: Options,
    source_ip: Ipv6Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingNsolicError!void {
    var probe = NsolicProbe{ .source_ethernet = source_ethernet };
    try ping_icmp.runLoopWithProbe(
        NsolicProbe,
        ctx,
        options.loop,
        .{
            .source = .{ .v6 = source_ip },
            .destination = .{ .v6 = options.destination },
            .expected_destination_ethernet = source_ethernet,
        },
        &probe,
        sniff,
        spoof,
        random,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingNsolicError!ParseOutcome {
    const schema = tool_schemas.tool148Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingNsolicError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = switch (IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingNsolicError.Parse;
            }) {
                .v6 => |address| address,
                .v4 => {
                    setInvalid(failure, "dst-ip", destination_text);
                    return PingNsolicError.Parse;
                },
            };
            return .{ .options = .{
                .destination = destination,
                .loop = .{
                    .max_count = values.getU32('c') orelse std.math.maxInt(u32),
                    .max_ms = values.getU32('m') orelse 1000,
                    .beep = values.getBool('b') orelse false,
                    .display01 = values.getBool('1') orelse false,
                },
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) PingNsolicError!void {
    if (dlt == .ether) return;
    if (failure) |f| {
        f.* = .{
            .mismatch = .{
                .left_label = label,
                .left_value = dlt.asText(),
                .right_label = "required dlt",
                .right_value = "ether",
            },
        };
    }
    return PingNsolicError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(148).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IPv6 (required)");
    try buf.writeAll("\n  -c|--max-count       max requests (default: 4294967295, 0=infinite)");
    try buf.writeAll("\n  -m|--max-ms          max millisecond wait (default: 1000)");
    try buf.writeAll("\n  -b|--beep            beep if reached");
    try buf.writeAll("\n  -1|--display01       display only 0 or 1");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .unsupported = .{
                .subject = subject,
                .platform = true,
            },
        };
    }
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: []const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

const harness = @import("../../test_harness.zig");

const test_source_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_target_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_source_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_v6 = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

fn buildNeighborAdvertisementFrame(
    allocator: std.mem.Allocator,
    target: Ipv6Address,
) ![]u8 {
    var link_option: [8]u8 = .{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(link_option[2..8], &test_target_eth.octets);
    const icmp = Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .solicited = true,
            .override = true,
            .target = target,
            .options = &link_option,
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        target,
        test_source_v6,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = target,
        .destination = test_source_v6,
        .payload = icmp_bytes,
        .payload_length = null,
    }).encode(allocator);
    defer allocator.free(ip);
    return (EthernetFrame{
        .destination = test_source_eth,
        .source = test_target_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip);
}

// spec `t148_help_parses`
test "t148_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingNsolicWith(
        &t.ctx,
        &.{"--help"},
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-nsolic") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--max-count") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t148_na_ok`
test "t148_na_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(
        t.ctx.allocator,
        test_target_v6,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--max-count", "1",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0xff, 0, 0, 0x20 },
    )));
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
    const ip = try Ipv6Packet.decode(sent.payload);
    try std.testing.expectEqual(@as(u8, 255), ip.packet.hop_limit);
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp6Type.neighbor_solicitation, icmp.kind);
    try std.testing.expect(icmp.message.neighbor_solicitation.target.eql(test_target_v6));
}

// spec `t148_v4_dst_fails`
test "t148_v4_dst_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingNsolicError.Parse,
        runPingNsolicWith(
            &t.ctx,
            &.{ "--dst-ip", "192.0.2.20" },
            test_source_v6,
            test_source_eth,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t148_display01_reached_and_unreached" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(
        t.ctx.allocator,
        test_target_v6,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--max-ms",    "0",
            "--display01",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("1\n", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runPingNsolicWith(
        &t2.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--max-ms",    "0",
            "--display01",
        },
        test_source_v6,
        test_source_eth,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings("0\n", t2.stdoutText());
}

test "t148_wrong_target_na_ignored" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrong_target = Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x21 },
    );
    const reply = try buildNeighborAdvertisementFrame(
        t.ctx.allocator,
        wrong_target,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--max-ms",    "0",
            "--display01",
        },
        test_source_v6,
        test_source_eth,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("0\n", t.stdoutText());
}
