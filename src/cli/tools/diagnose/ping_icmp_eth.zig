//! 工具 50：通过显式 Ethernet + IP 伪造探测 ICMP Echo
//! （ping-icmp-eth）。
//!
//! 对照 `spec/netwox/diagnose/050.md` 与 `modules/ping.c` 的
//! `PING_ETHIPSPOOF` 路径：运行时强制 device/src-eth/dst-eth/src-ip，
//! 在 IP 报文外封装 Ethernet 后经 LinkSpoof 发送，并只接受目的 MAC 为
//! src-eth 的 Echo Reply。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;

const ping_data = ping_icmp.ping_data;

/// 工具 50 失败。
pub const PingIcmpEthError = ping_icmp.PingIcmpError;

const Options = struct {
    destination: IpAddress,
    device: []const u8,
    source_ethernet: EthernetAddress,
    destination_ethernet: EthernetAddress,
    source_ip: IpAddress,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP spoof + sniff 通道。
pub fn runPingIcmpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingIcmpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const filter = try ping_icmp.captureFilter(
                ctx.allocator,
                options.destination,
            );
            defer if (filter) |owned| ctx.allocator.free(owned);

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                filter,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return PingIcmpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return PingIcmpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateEtherDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingIcmpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return PingIcmpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateEtherDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runWithChannels(ctx, options, &sniff, &spoof, &random, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道运行（测试/回放）。
pub fn runPingIcmpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingIcmpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var random = spoof_common.FixedRandom{};
            try validateEtherDlt(sniff.dlt(), "sniff dlt", failure);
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
) PingIcmpEthError!void {
    const link_frame = EthernetFrame{
        .destination = options.destination_ethernet,
        .source = options.source_ethernet,
        .ether_type = null,
    };
    try ping_icmp.runLoop(
        ctx,
        options.loop,
        .{
            .source = options.source_ip,
            .destination = options.destination,
            .link_frame = link_frame,
            .expected_destination_ethernet = options.source_ethernet,
        },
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
) PingIcmpEthError!ParseOutcome {
    const schema = tool_schemas.tool50Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingIcmpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingIcmpEthError.Parse;
            };
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return PingIcmpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return PingIcmpEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (!values.isset('e')) {
                setMissing(failure, "dst-eth must be set");
                return PingIcmpEthError.Parse;
            }
            const destination_ethernet = try parseEthernetOption(
                values,
                'e',
                "dst-eth",
                failure,
            );
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return PingIcmpEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return PingIcmpEthError.Parse;
            };
            return .{ .options = .{
                .destination = destination,
                .device = device,
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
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
) PingIcmpEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return PingIcmpEthError.Parse;
    };
}

fn validateEtherDlt(
    dlt: nz_net.net.sniff.Dlt,
    label: []const u8,
    failure: ?*Fail,
) PingIcmpEthError!void {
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
    return PingIcmpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(50).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IP (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          IP src (required at runtime)");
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

const test_src_eth = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_dst_eth = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });

fn buildReplyV4(
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv4Address,
    destination: nz_net.net.ip.Ipv4Address,
) ![]u8 {
    const icmp = nz_net.pkt.Icmp4Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{} },
    };
    const payload = try icmp.encode(allocator);
    defer allocator.free(payload);
    const packet = nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 128,
        .protocol = .icmp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return packet.encodeWithPayload(allocator, payload);
}

fn wrapReply(
    allocator: std.mem.Allocator,
    reply: []const u8,
    ether_type: nz_net.pkt.EthernetType,
) ![]u8 {
    const frame = EthernetFrame{
        .destination = test_src_eth,
        .source = test_dst_eth,
        .ether_type = ether_type,
    };
    return frame.encodeWithPayload(allocator, reply);
}

// spec `t050_help_parses`
test "t050_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingIcmpEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-icmp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t050_missing_src_eth_fails`
test "t050_missing_src_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        PingIcmpEthError.Parse,
        runPingIcmpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--dst-eth", "0:8:9:a:b:c",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t050_echo_on_fake_link`
test "t050_echo_on_fake_link" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const remote = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    const reply_ip = try buildReplyV4(t.ctx.allocator, remote, local);
    defer t.ctx.allocator.free(reply_ip);
    const reply_frame = try wrapReply(t.ctx.allocator, reply_ip, .ipv4);
    defer t.ctx.allocator.free(reply_frame);
    var frames = [_][]const u8{reply_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:8:9:a:b:c",
            "--src-ip",    "192.0.2.10",
            "--max-count", "1",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.source.eql(test_src_eth));
    try std.testing.expect(sent.frame.destination.eql(test_dst_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv4, sent.frame.ether_type.?);
    const request = try nz_net.pkt.Ipv4Packet.decode(sent.payload);
    try std.testing.expect(request.packet.source.eql(local));
    try std.testing.expect(request.packet.destination.eql(remote));
    const icmp = try nz_net.pkt.Icmp4Packet.decode(request.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp4Type.echo_request, icmp.kind);
    try std.testing.expectEqualStrings(ping_data, icmp.message.echo.data);
}

test "t050_ipv6_display01_and_non_ether_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const local = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
    );
    const remote = nz_net.net.ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
    );
    const icmp = nz_net.pkt.Icmp6Packet{
        .kind = .echo_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{} },
    };
    const payload = try icmp.encodeWithIpv6Pseudo(t.ctx.allocator, remote, local);
    defer t.ctx.allocator.free(payload);
    const reply_ip = try (nz_net.pkt.Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 58,
        .hop_limit = 128,
        .source = remote,
        .destination = local,
        .payload = payload,
        .payload_length = null,
    }).encode(t.ctx.allocator);
    defer t.ctx.allocator.free(reply_ip);
    const reply_frame = try wrapReply(t.ctx.allocator, reply_ip, .ipv6);
    defer t.ctx.allocator.free(reply_frame);
    var frames = [_][]const u8{reply_frame};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingIcmpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "2001:db8::20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--dst-eth",   "0:8:9:a:b:c",
            "--src-ip",    "2001:db8::10",
            "--display01",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("1\n", t.stdoutText());
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(nz_net.pkt.EthernetType.ipv6, sent.frame.ether_type.?);

    var raw_sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var raw_spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer raw_spoof.deinit();
    try std.testing.expectError(
        PingIcmpEthError.InvalidDlt,
        runPingIcmpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "0:8:9:a:b:c",
                "--src-ip",  "192.0.2.10",
            },
            &raw_sniff,
            &raw_spoof,
            null,
        ),
    );
}
