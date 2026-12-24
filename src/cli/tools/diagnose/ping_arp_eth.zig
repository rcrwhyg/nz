//! 工具 56：通过显式 Ethernet/IP 字段执行 ARP Ping（ping-arp-eth）。
//!
//! 对照 `spec/netwox/diagnose/056.md` 与 `modules/ping.c` 的
//! `ARP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip；
//! `--dst-eth` 可省略且不影响广播 ARP Request。复用工具 55 的 ARP Probe
//! 与共享 Ping 循环。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const ping_arp = @import("ping_arp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ArpPacket = nz_net.pkt.ArpPacket;
const ArpOperation = nz_net.pkt.ArpOperation;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 56 失败。
pub const PingArpEthError = ping_icmp.PingError;

const broadcast_ethernet = EthernetAddress.fromBytes(.{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
});
const zero_ethernet = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });

const Options = struct {
    destination: Ipv4Address,
    device: []const u8,
    source_ethernet: EthernetAddress,
    source_ip: Ipv4Address,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：显式 Ethernet/IP 字段 + sniff/link spoof 通道。
pub fn runPingArpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingArpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                "arp",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return PingArpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return PingArpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingArpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return PingArpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try ping_arp.runArpLoop(
                ctx,
                options.loop,
                options.source_ip,
                options.source_ethernet,
                options.destination,
                &sniff,
                &spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入嗅探/链路发送通道运行（测试/回放）。
pub fn runPingArpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingArpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try ping_arp.runArpLoop(
                ctx,
                options.loop,
                options.source_ip,
                options.source_ethernet,
                options.destination,
                sniff,
                spoof,
                &random,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingArpEthError!ParseOutcome {
    const schema = tool_schemas.tool56Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingArpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination = try parseIpv4Option(
                values,
                'i',
                "dst-ip",
                failure,
            );
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return PingArpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return PingArpEthError.Parse;
            }
            const source_ethernet = try parseEthernetOption(
                values,
                'E',
                "src-eth",
                failure,
            );
            if (values.isset('e')) {
                // C 解析该字段以保持 CLI 兼容，但 ARP 请求固定使用广播地址。
                _ = try parseEthernetOption(values, 'e', "dst-eth", failure);
            }
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return PingArpEthError.Parse;
            }
            const source_ip = try parseIpv4Option(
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
) PingArpEthError!EthernetAddress {
    const text = values.getString(key) orelse "";
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return PingArpEthError.Parse;
    };
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PingArpEthError!Ipv4Address {
    const text = values.getString(key) orelse "";
    const parsed = IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return PingArpEthError.Parse;
    };
    return switch (parsed) {
        .v4 => |address| address,
        .v6 => {
            setInvalid(failure, field, text);
            return PingArpEthError.Parse;
        },
    };
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) PingArpEthError!void {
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
    return PingArpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(56).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IPv4 (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -e|--dst-eth         Ethernet dst (optional; ARP uses broadcast)");
    try buf.writeAll("\n  -I|--src-ip          source IPv4 (required at runtime)");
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
const test_src_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_dst_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });

fn buildArpReplyFrame(allocator: std.mem.Allocator) ![]u8 {
    const packet = ArpPacket{
        .operation = .reply,
        .sender_hardware = test_dst_eth,
        .sender_protocol = test_dst_ip,
        .target_hardware = test_src_eth,
        .target_protocol = test_src_ip,
    };
    const payload = try packet.encode(allocator);
    defer allocator.free(payload);
    const frame = EthernetFrame{
        .destination = test_src_eth,
        .source = test_dst_eth,
        .ether_type = .arp,
    };
    return frame.encodeWithPayload(allocator, payload);
}

// spec `t056_help_parses`
test "t056_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingArpEthWith(
        &t.ctx,
        &.{"--help"},
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-arp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-eth") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t056_no_dst_eth_ok`：未给 --dst-eth 仍可运行并发送广播 ARP Request
test "t056_no_dst_eth_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingArpEthWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--device",    "eth0",
            "--src-eth",   "0:2:3:4:5:6",
            "--src-ip",    "192.0.2.10",
            "--max-count", "1",
            "--max-ms",    "0",
        },
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(broadcast_ethernet));
    try std.testing.expect(sent.frame.source.eql(test_src_eth));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.arp, sent.frame.ether_type.?);
    const request = try ArpPacket.decode(sent.payload);
    try std.testing.expectEqual(ArpOperation.request, request.operation);
    try std.testing.expect(request.sender_hardware.eql(test_src_eth));
    try std.testing.expect(request.sender_protocol.eql(test_src_ip));
    try std.testing.expect(request.target_hardware.eql(zero_ethernet));
    try std.testing.expect(request.target_protocol.eql(test_dst_ip));
}

// spec `t056_arp_reply_ok`
test "t056_arp_reply_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildArpReplyFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingArpEthWith(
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
    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(broadcast_ethernet));
}

test "t056_missing_src_ip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingArpEthError.Parse,
        runPingArpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t056_ipv6_and_invalid_dst_eth_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingArpEthError.Parse,
        runPingArpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "2001:db8::20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectError(
        PingArpEthError.Parse,
        runPingArpEthWith(
            &t.ctx,
            &.{
                "--dst-ip",  "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--dst-eth", "not-an-ethernet",
                "--src-ip",  "192.0.2.10",
            },
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
