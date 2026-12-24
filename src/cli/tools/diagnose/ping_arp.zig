//! 工具 55：通过 ARP Request / Reply 探测 IPv4 主机（ping-arp）。
//!
//! 对照 `spec/netwox/diagnose/055.md` 与 `modules/ping.c` 的 ARP 路径：
//! 按本机路由选择出接口、源 IP 与源 MAC，发送广播 ARP Request；仅当
//! Ethernet 目的 MAC 与 ARP Reply 的目标硬件/协议地址都匹配时判定 reached。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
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

/// 工具 55 失败。
pub const PingArpError = ping_icmp.PingError;

const broadcast_ethernet = EthernetAddress.fromBytes(.{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
});
const zero_ethernet = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });

const Options = struct {
    destination: Ipv4Address,
    loop: ping_icmp.LoopOptions,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 本机路由选出的 Ethernet 端点。
pub const LocalEndpoint = struct {
    device_name: []const u8,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
};

/// 从 Ethernet 帧中解码出的 ARP Reply 地址对。
pub const ArpReply = struct {
    sender_protocol: Ipv4Address,
    sender_hardware: EthernetAddress,
};

const ArpProbe = struct {
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    destination_ip: Ipv4Address,

    /// 构造完整 Ethernet+ARP Request；共享循环的 `link_frame` 为空时原样发送。
    pub fn buildRequest(
        self: *ArpProbe,
        allocator: std.mem.Allocator,
        config: ping_icmp.LoopConfig,
        id: u32,
        random: anytype,
        failure: ?*Fail,
    ) PingArpError![]u8 {
        _ = config;
        _ = id;
        _ = random;
        return buildArpRequest(
            allocator,
            self.source_ip,
            self.source_ethernet,
            self.destination_ip,
            failure,
        );
    }

    /// 匹配目的 MAC、操作码、ARP 目标地址与发送方协议地址。
    pub fn matchesReply(
        self: *const ArpProbe,
        config: ping_icmp.LoopConfig,
        id: u32,
        dlt: Dlt,
        frame: []const u8,
    ) bool {
        _ = id;
        const expected_destination = config.expected_destination_ethernet orelse
            return false;
        const reply = decodeArpReply(
            self.source_ip,
            expected_destination,
            dlt,
            frame,
        ) orelse return false;
        return reply.sender_protocol.eql(self.destination_ip);
    }
};

/// 构造一次广播 ARP Request。
pub fn buildArpRequest(
    allocator: std.mem.Allocator,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    destination_ip: Ipv4Address,
    failure: ?*Fail,
) PingArpError![]u8 {
    const packet = ArpPacket{
        .operation = .request,
        .sender_hardware = source_ethernet,
        .sender_protocol = source_ip,
        .target_hardware = zero_ethernet,
        .target_protocol = destination_ip,
    };
    const payload = packet.encode(allocator) catch {
        setOperationFailure(failure, "packet encode");
        return PingArpError.Encode;
    };
    defer allocator.free(payload);
    const frame = EthernetFrame{
        .destination = broadcast_ethernet,
        .source = source_ethernet,
        .ether_type = .arp,
    };
    return frame.encodeWithPayload(allocator, payload) catch {
        setOperationFailure(failure, "packet encode");
        return PingArpError.Encode;
    };
}

/// 校验发往本机端点的 ARP Reply，并返回发送方地址对。
pub fn decodeArpReply(
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    dlt: Dlt,
    frame: []const u8,
) ?ArpReply {
    if (dlt != .ether) return null;
    const link = EthernetFrame.decode(frame) catch return null;
    if (!link.frame.resolvedEtherType().eql(.arp)) return null;
    if (!link.frame.destination.eql(source_ethernet)) return null;
    const reply = ArpPacket.decode(link.payload) catch return null;
    if (reply.operation != .reply) return null;
    if (!reply.target_protocol.eql(source_ip)) return null;
    if (!reply.target_hardware.eql(source_ethernet)) return null;
    return .{
        .sender_protocol = reply.sender_protocol,
        .sender_hardware = reply.sender_hardware,
    };
}

/// 默认入口：解析本机路由并打开 Ethernet sniff/spoof 通道。
pub fn runPingArp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingArpError![]u8 {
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
                    return PingArpError.Channel;
                },
            };
            defer {
                snapshot.deinit();
                ctx.allocator.destroy(snapshot);
            }
            const reach = snapshot.reach(.{ .v4 = options.destination }) catch {
                setOperationFailure(failure, "route reach");
                return PingArpError.Channel;
            };
            const endpoint = try selectLocalEndpoint(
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
                    return PingArpError.Unsupported;
                },
                else => {
                    setOpenFailure(failure, "sniff channel", endpoint.device_name);
                    return PingArpError.Channel;
                },
            };
            defer sniff.close();
            try validateDlt(sniff.dlt(), "sniff dlt", failure);

            var spoof = LinkSpoof.open(ctx.io, endpoint.device_name) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "link spoof is");
                        return PingArpError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof channel", endpoint.device_name);
                        return PingArpError.Channel;
                    },
                };
            defer spoof.close();
            try validateDlt(spoof.dlt(), "spoof dlt", failure);

            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runArpLoop(
                ctx,
                options.loop,
                endpoint.source_ip,
                endpoint.source_ethernet,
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
pub fn runPingArpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    sniff: anytype,
    spoof: anytype,
    failure: ?*Fail,
) PingArpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try validateDlt(sniff.dlt(), "sniff dlt", failure);
            try validateDlt(spoof.dlt(), "spoof dlt", failure);
            var random = spoof_common.FixedRandom{};
            try runArpLoop(
                ctx,
                options.loop,
                source_ip,
                source_ethernet,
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

/// 以 ARP Probe 执行共享 Ping 循环；路由与显式 EthIP 路径共用。
pub fn runArpLoop(
    ctx: *RunCtx,
    loop_options: ping_icmp.LoopOptions,
    source_ip: Ipv4Address,
    source_ethernet: EthernetAddress,
    destination_ip: Ipv4Address,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    failure: ?*Fail,
) PingArpError!void {
    var probe = ArpProbe{
        .source_ip = source_ip,
        .source_ethernet = source_ethernet,
        .destination_ip = destination_ip,
    };
    try ping_icmp.runLoopWithProbe(
        ArpProbe,
        ctx,
        loop_options,
        .{
            .source = .{ .v4 = source_ip },
            .destination = .{ .v4 = destination_ip },
            .expected_destination_ethernet = source_ethernet,
        },
        &probe,
        sniff,
        spoof,
        random,
        failure,
    );
}

/// 将路由可达性转换为本机 Ethernet 设备、源 IP 与源 MAC。
pub fn selectLocalEndpoint(
    devices: []const nz_net.net.Device,
    reach: nz_net.net.conf.Reachability,
    failure: ?*Fail,
) PingArpError!LocalEndpoint {
    if (reach.unresolved) {
        setOperationFailure(failure, "route reach");
        return PingArpError.Channel;
    }
    const device_number = reach.device_number orelse {
        setOperationFailure(failure, "route device");
        return PingArpError.Channel;
    };
    var device_name: ?[]const u8 = null;
    for (devices) |device| {
        if (device.number == device_number and device.hardware_type == .ethernet) {
            device_name = device.real_name;
            break;
        }
    }
    const resolved_device = device_name orelse {
        setOperationFailure(failure, "route device");
        return PingArpError.Channel;
    };
    const source_address = reach.source_ip orelse {
        setOperationFailure(failure, "route source");
        return PingArpError.Channel;
    };
    const source_ip = switch (source_address) {
        .v4 => |address| address,
        .v6 => {
            setOperationFailure(failure, "route family");
            return PingArpError.Channel;
        },
    };
    const source_ethernet = reach.source_ethernet orelse {
        setOperationFailure(failure, "route source-eth");
        return PingArpError.Channel;
    };
    return .{
        .device_name = resolved_device,
        .source_ip = source_ip,
        .source_ethernet = source_ethernet,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PingArpError!ParseOutcome {
    const schema = tool_schemas.tool55Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return PingArpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const parsed_destination = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return PingArpError.Parse;
            };
            const destination = switch (parsed_destination) {
                .v4 => |address| address,
                .v6 => {
                    setInvalid(failure, "dst-ip", destination_text);
                    return PingArpError.Parse;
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

fn validateDlt(dlt: Dlt, label: []const u8, failure: ?*Fail) PingArpError!void {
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
    return PingArpError.InvalidDlt;
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(55).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip          destination IPv4 (required)");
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

const test_local_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
const test_remote_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
const test_local_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_remote_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });

fn buildArpReplyFrame(
    allocator: std.mem.Allocator,
    destination_mac: EthernetAddress,
    destination_ip: Ipv4Address,
    sender_mac: EthernetAddress,
    sender_ip: Ipv4Address,
) ![]u8 {
    const packet = ArpPacket{
        .operation = .reply,
        .sender_hardware = sender_mac,
        .sender_protocol = sender_ip,
        .target_hardware = destination_mac,
        .target_protocol = destination_ip,
    };
    const payload = try packet.encode(allocator);
    defer allocator.free(payload);
    const frame = EthernetFrame{
        .destination = destination_mac,
        .source = sender_mac,
        .ether_type = .arp,
    };
    return frame.encodeWithPayload(allocator, payload);
}

// spec `t055_help_parses`
test "t055_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const output = try runPingArpWith(
        &t.ctx,
        &.{"--help"},
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ping-arp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--display01") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t055_arp_reply_ok`：ARP Reply 命中并输出 Ok
test "t055_arp_reply_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const reply = try buildArpReplyFrame(
        t.ctx.allocator,
        test_local_mac,
        test_local_ip,
        test_remote_mac,
        test_remote_ip,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingArpWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--max-count", "1",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("Ok\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);

    const sent = try EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(sent.frame.destination.eql(broadcast_ethernet));
    try std.testing.expect(sent.frame.source.eql(test_local_mac));
    try std.testing.expectEqual(nz_net.pkt.EthernetType.arp, sent.frame.ether_type.?);
    const request = try ArpPacket.decode(sent.payload);
    try std.testing.expectEqual(ArpOperation.request, request.operation);
    try std.testing.expect(request.sender_hardware.eql(test_local_mac));
    try std.testing.expect(request.sender_protocol.eql(test_local_ip));
    try std.testing.expect(request.target_hardware.eql(zero_ethernet));
    try std.testing.expect(request.target_protocol.eql(test_remote_ip));
}

test "t055_ipv6_rejected" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        PingArpError.Parse,
        runPingArpWith(
            &t.ctx,
            &.{ "--dst-ip", "2001:db8::20" },
            test_local_ip,
            test_local_mac,
            &sniff,
            &spoof,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t055_wrong_reply_not_matched" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrong_mac = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 1 });
    const reply = try buildArpReplyFrame(
        t.ctx.allocator,
        wrong_mac,
        test_local_ip,
        test_remote_mac,
        test_remote_ip,
    );
    defer t.ctx.allocator.free(reply);
    var frames = [_][]const u8{reply};
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .ether);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runPingArpWith(
        &t.ctx,
        &.{
            "--dst-ip",    "192.0.2.20",
            "--max-ms",    "0",
            "--display01",
        },
        test_local_ip,
        test_local_mac,
        &sniff,
        &spoof,
        null,
    );
    try std.testing.expectEqualStrings("0\n", t.stdoutText());
}

test "t055_select_local_endpoint" {
    const configuration = nz_net.net.conf.FakeLocalConfiguration.sample();
    const reach = try configuration.reach(.{ .v4 = test_remote_ip });
    const endpoint = try selectLocalEndpoint(
        configuration.devices.devices,
        reach,
        null,
    );
    try std.testing.expectEqualStrings("en0", endpoint.device_name);
    try std.testing.expectEqual(
        Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        endpoint.source_ip,
    );
    try std.testing.expect(endpoint.source_ethernet.eql(
        EthernetAddress.fromBytes(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }),
    ));
}
