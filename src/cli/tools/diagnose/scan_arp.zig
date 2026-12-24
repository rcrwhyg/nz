//! 工具 71：通过广播 ARP Request 扫描 IPv4 主机（scan-arp）。
//!
//! 对照 `spec/netwox/diagnose/071.md` 与 `modules/scan.c` 的 ARP 路径：
//! 按首个目标从本机路由取得出接口、源 IP 与源 MAC，最多使用 200 个
//! 并发槽位；命中 ARP Reply 打印 `{ip} : {eth}`，超时默认打印
//! `{ip} : unreached`（`--disp-useful` 时隐藏超时）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_arp = @import("ping_arp.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const spoof_common = @import("../common/spoof_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 71 失败。
pub const ScanArpError = ping_icmp.PingError;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
    min_ms: u32,
    max_ms: u32,
    only_useful: bool,
    num_targets: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const ScanTarget = struct {
    in_use: bool,
    destination: Ipv4Address,
    expire_at: std.Io.Clock.Timestamp,
};

/// 默认入口：按首个目标解析本机路由并打开 Ethernet 嗅探/发送通道。
pub fn runScanArp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanArpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var first_iterator = options.addresses.iterator();
            const first = first_iterator.next().?;
            const first_v4 = switch (first) {
                .v4 => |address| address,
                .v6 => {
                    setOperationFailure(failure, "ARP method is not valid for IPv6");
                    return ScanArpError.Parse;
                },
            };

            const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
                ctx.allocator,
                ctx.io,
            ) catch |query_error| switch (query_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "route reach");
                    return ScanArpError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            const reach = snapshot.reach(.{ .v4 = first_v4 }) catch {
                setOperationFailure(failure, "route reach");
                return ScanArpError.Channel;
            };
            const endpoint = try ping_arp.selectLocalEndpoint(
                snapshot.devices,
                reach,
                failure,
            );

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                endpoint.device_name,
                "arp",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return ScanArpError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", endpoint.device_name);
                    return ScanArpError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, endpoint.device_name) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanArpError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", endpoint.device_name);
                        return ScanArpError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            try runScan(
                ctx,
                options,
                endpoint.source_ip,
                endpoint.source_ethernet,
                &sniff,
                &spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入本机端点、嗅探与发送通道运行（测试/回放）。
pub fn runScanArpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanArpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            try runScan(
                ctx,
                options,
                source_ip,
                source_ethernet,
                sniff,
                spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runScan(
    ctx: *RunCtx,
    options: Options,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanArpError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    const target_limit = scan_icmp.effectiveTargetCount(options.num_targets);
    if (target_limit == 0) return;

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..target_limit]) |*slot| slot.in_use = false;

    var iterator = options.addresses.iterator();
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..target_limit]) |*slot| {
            if (!slot.in_use) continue;
            if (!now.compare(.gte, slot.expire_at)) continue;
            slot.in_use = false;
            if (!options.only_useful) {
                try scan_icmp.printStatus(
                    ctx,
                    .{ .v4 = slot.destination },
                    "unreached",
                    failure,
                );
            }
        }

        if (!last_target_tried) {
            var needs_expiry: [scan_icmp.max_simultaneous_targets]bool = @splat(false);
            var filled_any = false;
            for (slots[0..target_limit], 0..) |*slot, index| {
                if (slot.in_use) continue;
                const address = iterator.next() orelse {
                    last_target_tried = true;
                    break;
                };
                const destination = switch (address) {
                    .v4 => |value| value,
                    .v6 => {
                        setOperationFailure(failure, "ARP method is not valid for IPv6");
                        return ScanArpError.Encode;
                    },
                };
                if (options.min_ms > 0) {
                    try waitForSendSlot(ctx, &next_allowed, failure);
                }
                {
                    const request = try ping_arp.buildArpRequest(
                        ctx.allocator,
                        source_ip,
                        source_ethernet,
                        destination,
                        failure,
                    );
                    defer ctx.allocator.free(request);
                    spoof.send(request) catch |send_error| switch (send_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.NotImplemented => {
                            setUnsupported(failure, "link spoof is");
                            return ScanArpError.Unsupported;
                        },
                        else => {
                            setOperationFailure(failure, "send scan request");
                            return ScanArpError.Channel;
                        },
                    };
                }
                slot.* = .{
                    .in_use = true,
                    .destination = destination,
                    .expire_at = undefined,
                };
                needs_expiry[index] = true;
                filled_any = true;
                if (options.min_ms > 0) {
                    next_allowed = std.Io.Clock.Timestamp.now(
                        ctx.io,
                        .awake,
                    ).addDuration(.{
                        .clock = .awake,
                        .raw = std.Io.Duration.fromMilliseconds(
                            @intCast(options.min_ms),
                        ),
                    });
                }
            }
            if (filled_any) {
                const expire_at = std.Io.Clock.Timestamp.now(
                    ctx.io,
                    .awake,
                ).addDuration(.{
                    .clock = .awake,
                    .raw = std.Io.Duration.fromMilliseconds(
                        @intCast(options.max_ms),
                    ),
                });
                for (slots[0..target_limit], needs_expiry[0..target_limit]) |*slot, need| {
                    if (need) slot.expire_at = expire_at;
                }
            }
        }

        var earliest: ?std.Io.Clock.Timestamp = null;
        for (slots[0..target_limit]) |slot| {
            if (!slot.in_use) continue;
            if (earliest) |current| {
                if (slot.expire_at.compare(.lt, current)) earliest = slot.expire_at;
            } else {
                earliest = slot.expire_at;
            }
        }
        const deadline = earliest orelse break;
        var timeout_ms = remainingMilliseconds(ctx.io, deadline);
        while (true) {
            const captured = sniff.read(capture, timeout_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setOperationFailure(failure, "read scan reply");
                        return ScanArpError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..target_limit],
                source_ip,
                source_ethernet,
                dlt,
                frame,
                failure,
            );
            timeout_ms = 0;
        }
    }
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    dlt: Dlt,
    frame: []const u8,
    failure: ?*Fail,
) ScanArpError!void {
    const reply = ping_arp.decodeArpReply(
        source_ip,
        source_ethernet,
        dlt,
        frame,
    ) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.sender_protocol)) continue;
        slot.in_use = false;
        try printReply(ctx, slot.destination, reply.sender_hardware, failure);
        return;
    }
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanArpError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanArpError.Channel;
    };
}

fn remainingMilliseconds(
    io: std.Io,
    deadline: std.Io.Clock.Timestamp,
) u32 {
    const now = std.Io.Clock.Timestamp.now(io, .awake);
    if (now.compare(.gte, deadline)) return 0;
    const duration = now.durationTo(deadline);
    const milliseconds = duration.raw.toMilliseconds();
    if (milliseconds <= 0) return 0;
    if (milliseconds >= std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(milliseconds);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanArpError!ParseOutcome {
    const schema = tool_schemas.tool71Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanArpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanArpError.Parse;
            };
            var ip_check = addresses.iterator();
            const first = ip_check.next() orelse {
                setInvalid(failure, "ips", ips_text);
                return ScanArpError.Parse;
            };
            switch (first) {
                .v4 => {},
                .v6 => {
                    setInvalid(failure, "ips", ips_text);
                    return ScanArpError.Parse;
                },
            }
            return .{ .options = .{
                .addresses = addresses,
                .min_ms = values.getU32('m') orelse 0,
                .max_ms = values.getU32('M') orelse 5000,
                .only_useful = values.getBool('u') orelse false,
                .num_targets = values.getU32('n') orelse 20,
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanArpError!void {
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
    return ScanArpError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(71).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPv4 addresses (required)");
    try buf.writeAll("\n  -m|--min-ms         min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms         max wait for answers (default: 5000)");
    try buf.writeAll("\n  -u|--disp-useful    only display useful info");
    try buf.writeAll("\n  -n|--numtargets     simultaneous targets (default: 20, max: 200)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

/// 输出 `{ip} : {eth}` 单行并刷新。
pub fn printReply(
    ctx: *RunCtx,
    destination: Ipv4Address,
    ethernet: EthernetAddress,
    failure: ?*Fail,
) ScanArpError!void {
    const ip_text = destination.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(ip_text);
    const ethernet_text = ethernet.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(ethernet_text);
    var line = memfmt.Buf.init(ctx.allocator);
    defer line.deinit();
    try line.print("{s} : {s}\n", .{ ip_text, ethernet_text });
    ctx.stdout.writeAll(line.slice()) catch {
        setOperationFailure(failure, "packet display");
        return ScanArpError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return ScanArpError.Output;
    };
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

const test_local_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_remote_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_local_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_remote_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_other_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 21 });

fn buildArpReplyFrame(
    allocator: std.mem.Allocator,
    sender_ip: Ipv4Address,
) ![]u8 {
    const packet = nz_net.pkt.ArpPacket{
        .operation = .reply,
        .sender_hardware = test_remote_mac,
        .sender_protocol = sender_ip,
        .target_hardware = test_local_mac,
        .target_protocol = test_local_ip,
    };
    const payload = try packet.encode(allocator);
    defer allocator.free(payload);
    return (nz_net.pkt.EthernetFrame{
        .destination = test_local_mac,
        .source = test_remote_mac,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

// spec `t071_help_parses`
test "t071_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runScanArpWith(
        &t.ctx,
        &.{"--help"},
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-arp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t071_reply_prints_eth`
test "t071_reply_prints_eth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildArpReplyFrame(t.ctx.allocator, test_remote_ip);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanArpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 : 00:08:09:0a:0b:0c\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(
        EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
    ));
    try std.testing.expect(sent.frame.source.eql(test_local_mac));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.arp, sent.frame.ether_type.?);
    const request = try nz_net.pkt.ArpPacket.decode(sent.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.request, request.operation);
    try std.testing.expect(request.sender_hardware.eql(test_local_mac));
    try std.testing.expect(request.sender_protocol.eql(test_local_ip));
    try std.testing.expect(request.target_hardware.eql(
        EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
    ));
    try std.testing.expect(request.target_protocol.eql(test_remote_ip));
}

test "t071_timeout_unreached" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanArpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 : unreached\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
}

test "t071_useful_hides_unreached_but_keeps_reply" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanArpWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    const reply = try buildArpReplyFrame(t2.ctx.allocator, test_remote_ip);
    defer t2.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanArpWith(
        &t2.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--max-ms",      "0",
            "--numtargets",  "1",
            "--disp-useful",
        },
        test_local_ip,
        test_local_mac,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 : 00:08:09:0a:0b:0c\n",
        t2.stdoutText(),
    );
}

test "t071_ipv6_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        ScanArpError.Parse,
        runScanArpWith(
            &t.ctx,
            &.{ "--ips", "2001:db8::20" },
            test_local_ip,
            test_local_mac,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t071_wrong_reply_ignored" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildArpReplyFrame(t.ctx.allocator, test_other_ip);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runScanArpWith(
        &t.ctx,
        &.{
            "--ips",        "192.0.2.20",
            "--max-ms",     "0",
            "--numtargets", "1",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 : unreached\n",
        t.stdoutText(),
    );
}

test "t071_invalid_dlt_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        ScanArpError.InvalidDlt,
        runScanArpWith(
            &t.ctx,
            &.{ "--ips", "192.0.2.20" },
            test_local_ip,
            test_local_mac,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
