//! 工具 149：通过显式 Ethernet/IP 字段执行 ICMPv6 Neighbor Discovery Ping。
//!
//! 对照 `spec/netwox/diagnose/149.md` 与 `modules/ping.c` 的
//! `ICMP6ND_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip；
//! `--dst-eth` 可省略，即使给定也不影响 NS 使用 solicited-node 多播地址。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const ping_nsolic = @import("ping_nsolic.zig");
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

/// 工具 149 失败。
pub const PingNsolicEthError = ping_icmp.PingError;

const Options = struct {
    destination: Ipv6Address,
    device: []const u8,
    source_ethernet: EthernetAddress,
    source_ip: Ipv6Address,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runPingNsolicEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingNsolicEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                "icmp6",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return PingNsolicEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return PingNsolicEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingNsolicEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return PingNsolicEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannels(ctx, options, &sniff, &spoof, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探与链路发送通道运行（测试/回放）。
pub fn runPingNsolicEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingNsolicEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runWithChannels(ctx, options, sniff, spoof, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runWithChannels(
    ctx: *RunCtx,
    options: Options,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingNsolicEthError!void {
    var probe = ping_nsolic.NsolicProbe{
        .source_ethernet = options.source_ethernet,
    };
    try ping_icmp.runLoopWithProbe(
        ping_nsolic.NsolicProbe,
        ctx,
        options.loop,
        .{
            .source = .{ .v6 = options.source_ip },
            .destination = .{ .v6 = options.destination },
            .expected_destination_ethernet = options.source_ethernet,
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
) PingNsolicEthError!ParseOutcome {
    const schema = tool_schemas.tool149Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingNsolicEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination = try parseIpv6Option(
                values,
                'i',
                "dst-ip",
                failure,
            );
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return PingNsolicEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return PingNsolicEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (values.isset('e')) {
                // C 解析该字段以保持 CLI 兼容，但 NS 固定使用 solicited-node 多播。
                _ = try parseEthernetOption(values, 'e', "dst-eth", failure);
            }
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return PingNsolicEthError.Parse;
            }
            const source_ip = try parseIpv6Option(
                values,
                'I',
                "src-ip",
                failure,
            );
            return .{ .options = .{
                .destination = destination,
                .device = device,
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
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

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PingNsolicEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return PingNsolicEthError.Parse;
    };
}

fn parseIpv6Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PingNsolicEthError!Ipv6Address {
    const text = values.getString(key) orelse "";
    return switch (IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return PingNsolicEthError.Parse;
    }) {
        .v6 => |address| address,
        .v4 => {
            setInvalid(failure, field, text);
            return PingNsolicEthError.Parse;
        },
    };
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) PingNsolicEthError!void {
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
    return PingNsolicEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(149).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IPv6 (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (optional; NS uses multicast)");
    try buf.writeAll("\n  -I|--src-ip          source IPv6 (required at runtime)");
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

fn setMissing(failure: ?*Fail, message: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = message };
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
const test_other_eth = EthernetAddress.fromBytes(.{ 0, 9, 9, 9, 9, 9 });
const test_source_ip = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_ip = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

fn buildNeighborAdvertisementFrame(allocator: std.mem.Allocator) ![]u8 {
    var link_option: [8]u8 = .{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(link_option[2..8], &test_target_eth.octets);
    const icmp = Icmp6Packet{
        .kind = .neighbor_advertisement,
        .code = 0,
        .checksum = null,
        .message = .{ .neighbor_advertisement = .{
            .solicited = true,
            .override = true,
            .target = test_target_ip,
            .options = &link_option,
        } },
    };
    const icmp_bytes = try icmp.encodeWithIpv6Pseudo(
        allocator,
        test_target_ip,
        test_source_ip,
    );
    defer allocator.free(icmp_bytes);
    const ip = try (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 255,
        .source = test_target_ip,
        .destination = test_source_ip,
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

// spec `t149_help_parses`
test "t149_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingNsolicEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-nsolic-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t149_no_dst_eth_ok`
test "t149_no_dst_eth_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--src-ip",    "2001:db8::10",
            "--max-count", "1",
            "--max-ms",    "0",
            "--display01",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("0\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0xff, 0, 0, 0x20 },
    )));
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
}

// spec `t149_na_ok`
test "t149_na_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--src-ip",    "2001:db8::10",
            "--max-count", "1",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    const ip = try Ipv6Packet.decode(sent.payload);
    const icmp = try Icmp6Packet.decode(ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp6Type.neighbor_solicitation, icmp.kind);
    try std.testing.expect(icmp.message.neighbor_solicitation.target.eql(test_target_ip));
}

test "t149_optional_dst_eth_ignored" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingNsolicEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:9:9:9:9:9",
            "--src-ip",    "2001:db8::10",
            "--max-count", "1",
            "--max-ms",    "0",
            "--display01",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(!sent.frame.destination.eql(test_other_eth));
    try std.testing.expect(sent.frame.destination.eql(EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0xff, 0, 0, 0x20 },
    )));
    try std.testing.expectError(
        PingNsolicEthError.Parse,
        runPingNsolicEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "2001:db8::20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "not-an-ethernet",
                "--src-ip",  "2001:db8::10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t149_missing_src_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingNsolicEthError.Parse,
        runPingNsolicEthWith(
            &t.ctx,
            &.{
                "--dst-ip", "2001:db8::20",
                "--device", "eth0",
                "--src-ip", "2001:db8::10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t149_ipv4_dst_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingNsolicEthError.Parse,
        runPingNsolicEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--src-ip",  "2001:db8::10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
