//! 工具 179：发送 DHCP INFORM 并显示 ACK（dhcp-inform）。
//!
//! 对照 `spec/netwox/dhcp/179.md` 与 `tools/000179.c`：
//! 使用已有客户端 IP 发送一次 INFORM，等待匹配 ACK 并 dump 选项；
//! 不重发、不进入 stdin 续租循环。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const SystemLocalConfiguration =
    nz_net.net.system_inventory.SystemLocalConfiguration;
const dhcp = nz_net.net.dhcp;
const dhcp_pkt = nz_net.pkt.dhcp;
const pkt = nz_net.pkt;

/// 工具 179 失败。
pub const DhcpInformError = dhcp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 平台或虚拟通道不受支持。
    Unsupported,
};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    client_ip: ?Ipv4Address,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const RealEndpoint = struct {
    device: []const u8,
    client_ethernet: EthernetAddress,
    client_ip: Ipv4Address,
};

/// 默认入口：真实设备嗅探+链路发送。
pub fn runDhcpInform(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DhcpInformError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const endpoint = try resolveRealEndpoint(
                ctx,
                options,
                failure,
            );
            var transport = dhcp.RealTransport.open(
                ctx.io,
                ctx.allocator,
                endpoint.device,
                "udp and (port 67 or port 68)",
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "DHCP sniff/spoof");
                    return error.Unsupported;
                },
                else => {
                    setOperationFailure(failure, "DHCP channel");
                    return error.Channel;
                },
            };
            defer transport.close();
            dhcp.runInformClient(
                ctx.allocator,
                ctx.io,
                &transport,
                .{
                    .client_ethernet = endpoint.client_ethernet,
                    .timeout_ms = options.timeout_ms,
                    .trace = ctx.stdout,
                },
                endpoint.client_ip,
            ) catch |client_error| return failClient(
                client_error,
                failure,
            );
            ctx.stdout.flush() catch {
                setOperationFailure(failure, "DHCP output");
                return error.Output;
            };
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入嗅探/发送通道运行（测试/回放）。
pub fn runDhcpInformWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    failure: ?*Fail,
) DhcpInformError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const source_ethernet = options.source_ethernet orelse {
                setOperationFailure(failure, "DHCP client Ethernet");
                return error.Parse;
            };
            const client_ip = options.client_ip orelse {
                setOperationFailure(failure, "DHCP client IP");
                return error.Parse;
            };
            dhcp.runInformClient(
                ctx.allocator,
                ctx.io,
                transport,
                .{
                    .client_ethernet = source_ethernet,
                    .timeout_ms = options.timeout_ms,
                    .trace = ctx.stdout,
                    .xid_seed = 0x6600,
                },
                client_ip,
            ) catch |client_error| return failClient(
                client_error,
                failure,
            );
            ctx.stdout.flush() catch {
                setOperationFailure(failure, "DHCP output");
                return error.Output;
            };
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn resolveRealEndpoint(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) DhcpInformError!RealEndpoint {
    const device = options.device orelse sniff_common.defaultDevice(
        ctx,
    ) catch |device_error| switch (device_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "DHCP default device");
            return error.Channel;
        },
    };
    if (options.source_ethernet != null and options.client_ip != null) {
        return .{
            .device = device,
            .client_ethernet = options.source_ethernet.?,
            .client_ip = options.client_ip.?,
        };
    }

    const snapshot = SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch |query_error| switch (query_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "DHCP device inventory");
            return error.Channel;
        },
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }

    var device_number: ?u32 = null;
    var client_ethernet = options.source_ethernet;
    for (snapshot.devices) |entry| {
        if (!std.mem.eql(u8, entry.real_name, device)) continue;
        device_number = entry.number;
        if (client_ethernet == null) {
            client_ethernet = entry.ethernet_address orelse {
                setOperationFailure(failure, "DHCP device MAC");
                return error.Channel;
            };
        }
        break;
    }
    if (device_number == null) {
        setOperationFailure(failure, "DHCP device");
        return error.Channel;
    }

    var client_ip = options.client_ip;
    if (client_ip == null) {
        addresses: for (snapshot.ip_addresses) |entry| {
            if (entry.device_number != device_number.?) continue;
            switch (entry.address) {
                .v4 => |address| {
                    client_ip = address;
                    break :addresses;
                },
                .v6 => {},
            }
        }
    }
    if (client_ip == null) {
        setOperationFailure(failure, "DHCP client IP");
        return error.Channel;
    }
    return .{
        .device = device,
        .client_ethernet = client_ethernet.?,
        .client_ip = client_ip.?,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DhcpInformError!ParseOutcome {
    const schema = tool_schemas.tool179Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_ethernet: ?EthernetAddress = if (values.isset('e')) blk: {
                const text = values.getString('e').?;
                break :blk nz_net.net.ethernet.parseEthernetAddress(
                    text,
                ) catch {
                    setInvalid(failure, "eth-src", text);
                    return error.Parse;
                };
            } else null;
            const client_ip: ?Ipv4Address = if (values.isset('i')) blk: {
                const text = values.getString('i').?;
                const address = IpAddress.parse(text) catch {
                    setInvalid(failure, "ip-src", text);
                    return error.Parse;
                };
                switch (address) {
                    .v4 => |value| break :blk value,
                    .v6 => {
                        setInvalid(failure, "ip-src", text);
                        return error.Parse;
                    },
                }
            } else null;
            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .client_ip = client_ip,
                .timeout_ms = values.getU32('T') orelse
                    dhcp.default_timeout_ms,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(179).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll(
        "\n  -d|--device        device for sniff/spoof (default: first Ethernet)",
    );
    try buf.writeAll(
        "\n  -e|--eth-src       client Ethernet address (default: device MAC)",
    );
    try buf.writeAll(
        "\n  -i|--ip-src        existing client IPv4 address (default: device IPv4)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       ACK timeout in milliseconds (advanced, default: 30000)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn failClient(
    value: dhcp.Error,
    failure: ?*Fail,
) DhcpInformError {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "DHCP inform");
            return error.InvalidParameter;
        },
        error.Timeout => {
            setOperationFailure(failure, "DHCP timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "DHCP channel");
            return error.Channel;
        },
        error.Output => {
            setOperationFailure(failure, "DHCP output");
            return error.Output;
        },
        error.KeyInput => {
            setOperationFailure(failure, "DHCP keyboard");
            return error.KeyInput;
        },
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

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject, .platform = true } };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

const harness = @import("../../test_harness.zig");
const registry_entries = @import("../../registry_entries.zig");

fn makeInformAckFrame(
    allocator: std.mem.Allocator,
    xid: u32,
    server_mac: EthernetAddress,
    server_ip: Ipv4Address,
    client_ip: Ipv4Address,
    client_mac: EthernetAddress,
) ![]u8 {
    const ack_type: dhcp_pkt.MessageType = .ack;
    const message_type = [_]u8{ack_type.asU8()};
    const server_id = server_ip.octets;
    const gateways = [_]u8{ 192, 0, 2, 1 };
    const dns = [_]u8{ 192, 0, 2, 53 };
    const options = [_]dhcp_pkt.Option{
        .{ .code = 53, .data = &message_type },
        .{ .code = 54, .data = &server_id },
        .{ .code = 3, .data = &gateways },
        .{ .code = 6, .data = &dns },
    };
    const dhcp_bytes = try dhcp_pkt.encode(allocator, .{
        .opcode = .reply,
        .xid = xid,
        .your_ip = client_ip,
        .server_ip = server_ip,
        .client_ethernet = client_mac,
    }, &options);
    defer allocator.free(dhcp_bytes);
    const stack = pkt.EthernetIpv4Udp{
        .ethernet = .{
            .destination = EthernetAddress.fromBytes(.{
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            }),
            .source = server_mac,
            .ether_type = .ipv4,
        },
        .ipv4 = .{
            .type_of_service = 0,
            .identification = 0,
            .dont_fragment = false,
            .more_fragments = false,
            .fragment_offset = 0,
            .time_to_live = 128,
            .protocol = .udp,
            .header_checksum = null,
            .source = server_ip,
            .destination = Ipv4Address.fromBytes(.{
                255, 255, 255, 255,
            }),
            .options = &.{},
            .total_length = null,
            .internet_header_length = null,
        },
        .udp = .{
            .source_port = 67,
            .destination_port = 68,
            .length = null,
            .checksum = null,
            .payload = dhcp_bytes,
        },
    };
    return stack.encode(allocator);
}

fn decodeSentInform(
    allocator: std.mem.Allocator,
    frame: []const u8,
) !struct {
    stack: pkt.DecodedEthernetIpv4Udp,
    packet: dhcp_pkt.DecodedPacket,
} {
    const stack = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    const payload = @constCast(stack.stack.udp.payload);
    const packet = try dhcp_pkt.decode(allocator, payload);
    return .{ .stack = stack, .packet = packet };
}

// spec `t179_help_parses`
test "t179_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    const output = try runDhcpInformWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "dhcp-inform") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip-src") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--eth-src") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
}

// spec `t179_sends_inform_with_ip_src`
test "t179_sends_inform_with_ip_src" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const ack = try makeInformAckFrame(
        t.ctx.allocator,
        0x6600,
        server_mac,
        server_ip,
        client_ip,
        client_mac,
    );
    const incoming = [_][]const u8{ack};
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    _ = try runDhcpInformWith(
        &t.ctx,
        &.{
            "-e", "00:02:03:04:05:06",
            "-i", "192.0.2.10",
        },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    var decoded = try decodeSentInform(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer {
        decoded.packet.deinit();
        t.ctx.allocator.free(@constCast(decoded.stack.stack.udp.payload));
    }
    try std.testing.expect(decoded.stack.stack.ethernet.source.eql(client_mac));
    try std.testing.expect(decoded.stack.stack.ethernet.destination.eql(
        EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
    ));
    try std.testing.expect(decoded.stack.stack.ipv4.source.eql(client_ip));
    try std.testing.expect(decoded.stack.stack.ipv4.destination.eql(
        Ipv4Address.fromBytes(.{ 255, 255, 255, 255 }),
    ));
    try std.testing.expectEqual(@as(u16, 68), decoded.stack.stack.udp.source_port);
    try std.testing.expectEqual(@as(u16, 67), decoded.stack.stack.udp.destination_port);
    try std.testing.expect(decoded.packet.header.client_ip.eql(client_ip));
    try std.testing.expect(decoded.packet.messageType().?.eql(.inform));
}

// spec `t179_displays_ack_options`
test "t179_displays_ack_options" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const ack = try makeInformAckFrame(
        t.ctx.allocator,
        0x6600,
        server_mac,
        server_ip,
        client_ip,
        client_mac,
    );
    const incoming = [_][]const u8{ack};
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    _ = try runDhcpInformWith(
        &t.ctx,
        &.{
            "-e", "00:02:03:04:05:06",
            "-i", "192.0.2.10",
        },
        &transport,
        null,
    );
    const output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "Server sent us this ACK:",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "gateways=192.0.2.1",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "dns=192.0.2.53",
    ) != null);
}

// spec `t179_timeout_no_ack`
test "t179_timeout_no_ack" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Timeout,
        runDhcpInformWith(
            &t.ctx,
            &.{
                "-e", "00:02:03:04:05:06",
                "-i", "192.0.2.10",
            },
            &transport,
            &failure,
        ),
    );
    try std.testing.expect(failure == .operation_failed);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
}

// spec `t179_no_stdin_loop`
test "t179_no_stdin_loop" {
    var found = false;
    for (registry_entries.TOOL_ENTRIES) |entry| {
        if (entry.id != 179) continue;
        found = true;
        try std.testing.expect(!entry.needs_stdin);
        break;
    }
    try std.testing.expect(found);

    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const ack = try makeInformAckFrame(
        t.ctx.allocator,
        0x6600,
        server_mac,
        server_ip,
        client_ip,
        client_mac,
    );
    const incoming = [_][]const u8{ack};
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    _ = try runDhcpInformWith(
        &t.ctx,
        &.{
            "-e", "00:02:03:04:05:06",
            "-i", "192.0.2.10",
        },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
}

test "t179_default_timeout_and_requires_ip_src" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u32, 30_000), options.timeout_ms);
            try std.testing.expect(options.client_ip == null);
        },
    }

    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Parse,
        runDhcpInformWith(
            &t.ctx,
            &.{ "-e", "00:02:03:04:05:06" },
            &transport,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), transport.sent.items.len);
}
