//! 工具 72：通过显式 Ethernet/IP 字段执行 IPv4 ARP 扫描（scan-arp-eth）。
//!
//! 对照 `spec/netwox/diagnose/072.md` 与 `modules/scan.c` 的
//! `ARP_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip，无
//! `--numtargets`，内部固定 20 个并发槽位；发送前从邻居表解析目标 MAC
//! （未知则告警跳过），实际 ARP Request 仍按协议广播。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_arp = @import("ping_arp.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_arp = @import("scan_arp.zig");
const scan_icmp = @import("scan_icmp.zig");
const scan_icmp_eth = @import("scan_icmp_eth.zig");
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

/// 工具 72 失败。
pub const ScanArpEthError = ping_icmp.PingError;

/// 工具 72 内部固定并发槽位数（CLI 不暴露 `--numtargets`）。
pub const internal_target_limit: usize = 20;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
    device: []const u8,
    source_ethernet: EthernetAddress,
    source_ip: Ipv4Address,
    min_ms: u32,
    max_ms: u32,
    only_useful: bool,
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

/// 默认入口：显式 EthIP 字段、邻居表与 sniff/link spoof 通道。
pub fn runScanArpEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanArpEthError![]u8 {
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
                    setOperationFailure(failure, "neighbor table");
                    return ScanArpEthError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            var resolver = scan_icmp_eth.SystemNeighborResolver{ .snapshot = snapshot };

            var sniff = Sniff.open(
                ctx.io,
                ctx.allocator,
                options.device,
                "arp",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return ScanArpEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return ScanArpEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanArpEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return ScanArpEthError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            try runScanEth(
                ctx,
                options,
                &resolver,
                &sniff,
                &spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入邻居解析、嗅探与发送通道运行（测试/回放）。
pub fn runScanArpEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanArpEthError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            try runScanEth(
                ctx,
                options,
                resolver,
                sniff,
                spoof,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runScanEth(
    ctx: *RunCtx,
    options: Options,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanArpEthError!void {
    const capture = ctx.allocator.alloc(u8, capture_buffer_len) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(capture);

    var slots: [scan_icmp.max_simultaneous_targets]ScanTarget = undefined;
    for (slots[0..internal_target_limit]) |*slot| slot.in_use = false;

    var iterator = options.addresses.iterator();
    var last_target_tried = false;
    var next_allowed: ?std.Io.Clock.Timestamp = null;
    const dlt = sniff.dlt();

    while (true) {
        const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
        for (slots[0..internal_target_limit]) |*slot| {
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
            fill_slots: {
                for (slots[0..internal_target_limit], 0..) |*slot, index| {
                    if (slot.in_use) continue;
                    while (true) {
                        const address = iterator.next() orelse {
                            last_target_tried = true;
                            break :fill_slots;
                        };
                        const destination = switch (address) {
                            .v4 => |value| value,
                            .v6 => {
                                setOperationFailure(failure, "ARP method is not valid for IPv6");
                                return ScanArpEthError.Encode;
                            },
                        };
                        const destination_ip: IpAddress = .{ .v4 = destination };
                        _ = resolver.resolve(destination_ip) orelse {
                            try scan_icmp_eth.printNeighborWarning(
                                ctx,
                                destination_ip,
                                failure,
                            );
                            continue;
                        };
                        if (options.min_ms > 0) {
                            try waitForSendSlot(ctx, &next_allowed, failure);
                        }
                        {
                            const request = try ping_arp.buildArpRequest(
                                ctx.allocator,
                                options.source_ip,
                                options.source_ethernet,
                                destination,
                                failure,
                            );
                            defer ctx.allocator.free(request);
                            spoof.send(request) catch |send_error| switch (send_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                error.NotImplemented => {
                                    setUnsupported(failure, "link spoof is");
                                    return ScanArpEthError.Unsupported;
                                },
                                else => {
                                    setOperationFailure(failure, "send scan request");
                                    return ScanArpEthError.Channel;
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
                        break;
                    }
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
                for (
                    slots[0..internal_target_limit],
                    needs_expiry[0..internal_target_limit],
                ) |*slot, need| {
                    if (need) slot.expire_at = expire_at;
                }
            }
        }

        var earliest: ?std.Io.Clock.Timestamp = null;
        for (slots[0..internal_target_limit]) |slot| {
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
                        return ScanArpEthError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(
                ctx,
                slots[0..internal_target_limit],
                options.source_ip,
                options.source_ethernet,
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
) ScanArpEthError!void {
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
        try scan_arp.printReply(ctx, slot.destination, reply.sender_hardware, failure);
        return;
    }
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanArpEthError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanArpEthError.Channel;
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
) ScanArpEthError!ParseOutcome {
    const schema = tool_schemas.tool72Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanArpEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanArpEthError.Parse;
            };
            var ip_check = addresses.iterator();
            const first = ip_check.next() orelse {
                setInvalid(failure, "ips", ips_text);
                return ScanArpEthError.Parse;
            };
            switch (first) {
                .v4 => {},
                .v6 => {
                    setInvalid(failure, "ips", ips_text);
                    return ScanArpEthError.Parse;
                },
            }
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return ScanArpEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return ScanArpEthError.Parse;
            }
            const source_ethernet_text = values.getString('E').?;
            const source_ethernet = nz_net.net.ethernet.parseEthernetAddress(
                source_ethernet_text,
            ) catch {
                setInvalid(failure, "src-eth", source_ethernet_text);
                return ScanArpEthError.Parse;
            };
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return ScanArpEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = switch (IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return ScanArpEthError.Parse;
            }) {
                .v4 => |address| address,
                .v6 => {
                    setInvalid(failure, "src-ip", source_ip_text);
                    return ScanArpEthError.Parse;
                },
            };
            return .{ .options = .{
                .addresses = addresses,
                .device = device,
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .min_ms = values.getU32('m') orelse 0,
                .max_ms = values.getU32('M') orelse 5000,
                .only_useful = values.getBool('u') orelse false,
            } };
        },
    }
}

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanArpEthError!void {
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
    return ScanArpEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(72).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPv4 addresses (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IPv4 (required at runtime)");
    try buf.writeAll("\n  -m|--min-ms          min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms          max wait for answers (default: 5000)");
    try buf.writeAll("\n  -u|--disp-useful     only display useful info");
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
const test_source_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_target_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });

const NeighborMapping = struct {
    address: IpAddress,
    ethernet: EthernetAddress,
};

const FakeNeighborResolver = struct {
    mappings: []const NeighborMapping = &.{},

    pub fn resolve(self: *const FakeNeighborResolver, address: IpAddress) ?EthernetAddress {
        for (self.mappings) |mapping| {
            if (mapping.address.eql(address)) return mapping.ethernet;
        }
        return null;
    }
};

const AlwaysNeighborResolver = struct {
    pub fn resolve(_: *const AlwaysNeighborResolver, _: IpAddress) ?EthernetAddress {
        return test_target_eth;
    }
};

const ObservingSniff = struct {
    spoof: *nz_net.net.spoof.FakeSpoof,
    first_batch_len: *usize,
    reads: usize = 0,

    pub fn dlt(_: *const ObservingSniff) Dlt {
        return .ether;
    }

    pub fn read(self: *ObservingSniff, buffer: []u8, timeout_ms: u32) !?[]u8 {
        _ = buffer;
        _ = timeout_ms;
        if (self.reads == 0) self.first_batch_len.* = self.spoof.sent.items.len;
        self.reads += 1;
        return null;
    }
};

fn buildArpReplyFrame(allocator: std.mem.Allocator) ![]u8 {
    const packet = nz_net.pkt.ArpPacket{
        .operation = .reply,
        .sender_hardware = test_target_eth,
        .sender_protocol = test_target_ip,
        .target_hardware = test_source_eth,
        .target_protocol = test_source_ip,
    };
    const payload = try packet.encode(allocator);
    defer allocator.free(payload);
    return (nz_net.pkt.EthernetFrame{
        .destination = test_source_eth,
        .source = test_target_eth,
        .ether_type = .arp,
    }).encodeWithPayload(allocator, payload);
}

// spec `t072_help_parses`
test "t072_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanArpEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-arp-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-ip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t072_no_numtargets_flag`
test "t072_no_numtargets_flag" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanArpEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") == null);
    try std.testing.expectError(
        ScanArpEthError.Parse,
        runScanArpEthWith(
            &t.ctx,
            &.{
                "--ips",        "192.0.2.20",
                "--device",     "eth0",
                "--src-eth",    "0:2:3:4:5:6",
                "--src-ip",     "192.0.2.10",
                "--numtargets", "1",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t072_internal_concurrency_20`：首次读取前恰好发出 20 个并发请求
test "t072_internal_concurrency_20" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    var first_batch: usize = 0;
    var sniff = ObservingSniff{
        .spoof = &spoof,
        .first_batch_len = &first_batch,
    };
    const resolver = AlwaysNeighborResolver{};
    _ = try runScanArpEthWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.1-192.0.2.21",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "192.0.2.10",
            "--max-ms",      "0",
            "--disp-useful",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqual(internal_target_limit, first_batch);
    try std.testing.expectEqual(@as(usize, 21), spoof.sent.items.len);
    try std.testing.expectEqualStrings("", t.stdoutText());
}

// spec `t072_reply_prints_eth`
test "t072_reply_prints_eth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildArpReplyFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_ip },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanArpEthWith(
        &t.ctx,
        &.{
            "--ips",     "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--src-ip",  "192.0.2.10",
            "--max-ms",  "0",
        },
        &resolver,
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
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
    const request = try nz_net.pkt.ArpPacket.decode(sent.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.request, request.operation);
    try std.testing.expect(request.sender_hardware.eql(test_source_eth));
    try std.testing.expect(request.sender_protocol.eql(test_source_ip));
    try std.testing.expect(request.target_protocol.eql(test_target_ip));
}

test "t072_missing_src_ip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanArpEthError.Parse,
        runScanArpEthWith(
            &t.ctx,
            &.{
                "--ips",     "192.0.2.20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t072_unknown_neighbor_warns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    _ = try runScanArpEthWith(
        &t.ctx,
        &.{
            "--ips",     "192.0.2.20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--src-ip",  "192.0.2.10",
            "--max-ms",  "0",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "Warning : Eth address needed to reach 192.0.2.20 is unknown\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t072_useful_hides_unreached_but_keeps_reply" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v4 = test_target_ip },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanArpEthWith(
        &t.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "192.0.2.10",
            "--max-ms",      "0",
            "--disp-useful",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());

    const t2 = try harness.TestHarness.init();
    defer t2.deinit();
    const reply = try buildArpReplyFrame(t2.ctx.allocator);
    defer t2.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanArpEthWith(
        &t2.ctx,
        &.{
            "--ips",         "192.0.2.20",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "192.0.2.10",
            "--max-ms",      "0",
            "--disp-useful",
        },
        &resolver,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "192.0.2.20 : 00:08:09:0a:0b:0c\n",
        t2.stdoutText(),
    );
}

test "t072_ipv6_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanArpEthError.Parse,
        runScanArpEthWith(
            &t.ctx,
            &.{
                "--ips",     "2001:db8::20",
                "--device",  "eth0",
                "--src-eth", "0:2:3:4:5:6",
                "--src-ip",  "192.0.2.10",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}
