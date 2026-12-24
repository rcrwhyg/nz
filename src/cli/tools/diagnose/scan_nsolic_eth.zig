//! 工具 151：通过显式 Ethernet/IP 字段执行 ICMPv6 Neighbor Discovery 扫描。
//!
//! 对照 `spec/netwox/diagnose/151.md` 与 `modules/scan.c` 的
//! `ICMP6ND_ETHIPSPOOF` 路径：运行时强制 device/src-eth/src-ip，无
//! `--numtargets`，内部固定 20 个并发槽位；发送前从邻居表解析目标 MAC
//! 作为门槛，实际 NS 仍发往目标的 solicited-node 多播 Ethernet/IPv6 地址。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const scan_icmp = @import("scan_icmp.zig");
const scan_icmp_eth = @import("scan_icmp_eth.zig");
const scan_nsolic = @import("scan_nsolic.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const Sniff = nz_net.net.sniff.Sniff;
const Dlt = nz_net.net.sniff.Dlt;

/// 工具 151 失败。
pub const ScanNsolicEthError = ping_icmp.PingError;

/// 工具 151 内部固定并发槽位数（CLI 不暴露 `--numtargets`）。
pub const internal_target_limit: usize = 20;

const capture_buffer_len: usize = 65550;

const Options = struct {
    addresses: IpAddressSet,
    device: []const u8,
    source_ethernet: EthernetAddress,
    source_ip: Ipv6Address,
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
    destination: Ipv6Address,
    expire_at: std.Io.Clock.Timestamp,
};

/// 默认入口：显式 EthIP 字段、邻居表与 sniff/link spoof 通道。
pub fn runScanNsolicEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ScanNsolicEthError![]u8 {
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
                    return ScanNsolicEthError.Channel;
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
                "icmp6",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "sniff is");
                    return ScanNsolicEthError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", options.device);
                    return ScanNsolicEthError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, options.device) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return ScanNsolicEthError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", options.device);
                        return ScanNsolicEthError.Channel;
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
pub fn runScanNsolicEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    resolver: anytype,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) ScanNsolicEthError![]u8 {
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
) ScanNsolicEthError!void {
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
                    .{ .v6 = slot.destination },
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
                            .v6 => |value| value,
                            .v4 => {
                                setOperationFailure(failure, "ICMP6 ND method is not valid for IPv4");
                                return ScanNsolicEthError.Encode;
                            },
                        };
                        const destination_ip: IpAddress = .{ .v6 = destination };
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
                            const request = try scan_nsolic.buildNeighborSolicitation(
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
                                    return ScanNsolicEthError.Unsupported;
                                },
                                else => {
                                    setOperationFailure(failure, "send scan request");
                                    return ScanNsolicEthError.Channel;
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
                        return ScanNsolicEthError.Channel;
                    },
                };
            const frame = captured orelse break;
            try handleReply(ctx, slots[0..internal_target_limit], dlt, frame, failure);
            timeout_ms = 0;
        }
    }
}

fn handleReply(
    ctx: *RunCtx,
    slots: []ScanTarget,
    dlt: Dlt,
    frame: []const u8,
    failure: ?*Fail,
) ScanNsolicEthError!void {
    const reply = scan_nsolic.decodeNeighborAdvertisement(dlt, frame) orelse return;
    for (slots) |*slot| {
        if (!slot.in_use) continue;
        if (!slot.destination.eql(reply.target)) continue;
        slot.in_use = false;
        try scan_nsolic.printReply(
            ctx,
            slot.destination,
            reply.target_link_layer,
            failure,
        );
        return;
    }
}

fn waitForSendSlot(
    ctx: *RunCtx,
    next_allowed: *?std.Io.Clock.Timestamp,
    failure: ?*Fail,
) ScanNsolicEthError!void {
    const deadline = next_allowed.* orelse return;
    const now = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    if (now.compare(.gte, deadline)) return;
    const duration = now.durationTo(deadline);
    duration.sleep(ctx.io) catch {
        setOperationFailure(failure, "scan packet interval");
        return ScanNsolicEthError.Channel;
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
) ScanNsolicEthError!ParseOutcome {
    const schema = tool_schemas.tool151Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ScanNsolicEthError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return ScanNsolicEthError.Parse;
            };
            var ip_check = addresses.iterator();
            const first = ip_check.next() orelse {
                setInvalid(failure, "ips", ips_text);
                return ScanNsolicEthError.Parse;
            };
            switch (first) {
                .v6 => {},
                .v4 => {
                    setInvalid(failure, "ips", ips_text);
                    return ScanNsolicEthError.Parse;
                },
            }
            const device = values.getString('d') orelse "";
            if (device.len == 0) {
                setMissing(failure, "device must be set");
                return ScanNsolicEthError.Parse;
            }
            if (!values.isset('E')) {
                setMissing(failure, "src-eth must be set");
                return ScanNsolicEthError.Parse;
            }
            const source_ethernet_text = values.getString('E').?;
            const source_ethernet = nz_net.net.ethernet.parseEthernetAddress(
                source_ethernet_text,
            ) catch {
                setInvalid(failure, "src-eth", source_ethernet_text);
                return ScanNsolicEthError.Parse;
            };
            if (!values.isset('I')) {
                setMissing(failure, "src-ip must be set");
                return ScanNsolicEthError.Parse;
            }
            const source_ip_text = values.getString('I').?;
            const source_ip = switch (IpAddress.parse(source_ip_text) catch {
                setInvalid(failure, "src-ip", source_ip_text);
                return ScanNsolicEthError.Parse;
            }) {
                .v6 => |address| address,
                .v4 => {
                    setInvalid(failure, "src-ip", source_ip_text);
                    return ScanNsolicEthError.Parse;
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

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) ScanNsolicEthError!void {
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
    return ScanNsolicEthError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(151).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPv6 addresses (required)");
    try buf.writeAll("\n  -d|--device          spoof device (required at runtime)");
    try buf.writeAll("\n  -E|--src-eth         Ethernet src (required at runtime)");
    try buf.writeAll("\n  -I|--src-ip          source IPv6 (required at runtime)");
    try buf.writeAll("\n  -u|--disp-useful     only display useful info");
    try buf.writeAll("\n  -m|--min-ms          min delay between packets (default: 0)");
    try buf.writeAll("\n  -M|--max-ms          max wait for answers (default: 5000)");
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
const test_source_ip = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10 },
);
const test_target_ip = Ipv6Address.fromGroups(
    .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20 },
);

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

fn buildNeighborAdvertisementFrame(allocator: std.mem.Allocator) ![]u8 {
    var link_option: [8]u8 = .{ 2, 1, 0, 0, 0, 0, 0, 0 };
    @memcpy(link_option[2..8], &test_target_eth.octets);
    const icmp = nz_net.pkt.Icmp6Packet{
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
    const ip = try (nz_net.pkt.Ipv6Packet{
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
    return (nz_net.pkt.EthernetFrame{
        .destination = test_source_eth,
        .source = test_target_eth,
        .ether_type = .ipv6,
    }).encodeWithPayload(allocator, ip);
}

// spec `t151_help_parses`
test "t151_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanNsolicEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "scan-nsolic-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-eth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-ip") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t151_no_numtargets_flag`
test "t151_no_numtargets_flag" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    const output = try runScanNsolicEthWith(
        &t.ctx,
        &.{"--help"},
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "--numtargets") == null);
    try std.testing.expectError(
        ScanNsolicEthError.Parse,
        runScanNsolicEthWith(
            &t.ctx,
            &.{
                "--ips",        "2001:db8::20",
                "--device",     "eth0",
                "--src-eth",    "0:2:3:4:5:6",
                "--src-ip",     "2001:db8::10",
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

// spec `t151_missing_src_eth_fails`
test "t151_missing_src_eth_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanNsolicEthError.Parse,
        runScanNsolicEthWith(
            &t.ctx,
            &.{
                "--ips",    "2001:db8::20",
                "--device", "eth0",
                "--src-ip", "2001:db8::10",
            },
            &resolver,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t151_internal_concurrency_20" {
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
    _ = try runScanNsolicEthWith(
        &t.ctx,
        &.{
            "--ips",         "2001:db8::1,2001:db8::2,2001:db8::3,2001:db8::4,2001:db8::5,2001:db8::6,2001:db8::7,2001:db8::8,2001:db8::9,2001:db8::a,2001:db8::b,2001:db8::c,2001:db8::d,2001:db8::e,2001:db8::f,2001:db8::10,2001:db8::11,2001:db8::12,2001:db8::13,2001:db8::14,2001:db8::15",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "2001:db8::10",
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

test "t151_na_prints_eth" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildNeighborAdvertisementFrame(t.ctx.allocator);
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v6 = test_target_ip },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanNsolicEthWith(
        &t.ctx,
        &.{
            "--ips",     "2001:db8::20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--src-ip",  "2001:db8::10",
            "--max-ms",  "0",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : 00:08:09:0a:0b:0c\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const sent = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(EthernetAddress.fromBytes(
        .{ 0x33, 0x33, 0xff, 0, 0, 0x20 },
    )));
    try std.testing.expect(sent.frame.source.eql(test_source_eth));
}

test "t151_unknown_neighbor_warns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    _ = try runScanNsolicEthWith(
        &t.ctx,
        &.{
            "--ips",     "2001:db8::20",
            "--device",  "eth0",
            "--src-eth", "0:2:3:4:5:6",
            "--src-ip",  "2001:db8::10",
            "--max-ms",  "0",
        },
        &resolver,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings(
        "Warning : Eth address needed to reach 2001:db8::20 is unknown\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t151_useful_hides_unreached_but_keeps_na" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const mappings = [_]NeighborMapping{.{
        .address = .{ .v6 = test_target_ip },
        .ethernet = test_target_eth,
    }};
    const resolver = FakeNeighborResolver{ .mappings = &mappings };
    _ = try runScanNsolicEthWith(
        &t.ctx,
        &.{
            "--ips",         "2001:db8::20",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "2001:db8::10",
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
    const reply = try buildNeighborAdvertisementFrame(t2.ctx.allocator);
    defer t2.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff2 = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof2 = nz_net.net.spoof.FakeSpoof.init(t2.ctx.allocator);
    defer spoof2.deinit();
    _ = try runScanNsolicEthWith(
        &t2.ctx,
        &.{
            "--ips",         "2001:db8::20",
            "--device",      "eth0",
            "--src-eth",     "0:2:3:4:5:6",
            "--src-ip",      "2001:db8::10",
            "--max-ms",      "0",
            "--disp-useful",
        },
        &resolver,
        &sniff2,
        &spoof2,
        null,
    );
    try std.testing.expectEqualStrings(
        "2001:db8::20 : 00:08:09:0a:0b:0c\n",
        t2.stdoutText(),
    );
}

test "t151_ipv4_source_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = FakeNeighborResolver{};
    try std.testing.expectError(
        ScanNsolicEthError.Parse,
        runScanNsolicEthWith(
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
