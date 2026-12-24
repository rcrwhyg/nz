//! 工具 171：DHCP 客户端（dhcp-client）。
//!
//! 对照 `spec/netwox/dhcp/171.md`、`tools/000171.c`：
//! DISCOVER → 首个 OFFER → REQUEST → ACK → 周期续租 → 按 q RELEASE。
//! 嗅探与发送仅针对授权的本机/实验室网络。

const std = @import("std");
const builtin = @import("builtin");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const SystemLocalConfiguration =
    nz_net.net.system_inventory.SystemLocalConfiguration;
const dhcp = nz_net.net.dhcp;
const dhcp_pkt = nz_net.pkt.dhcp;
const pkt = nz_net.pkt;

/// 工具 171 失败。
pub const DhcpClientError = dhcp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 平台或虚拟通道不受支持。
    Unsupported,
};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const RealEndpoint = struct {
    device: []const u8,
    client_ethernet: EthernetAddress,
};

/// 默认入口：真实设备嗅探+链路发送。
pub fn runDhcpClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DhcpClientError![]u8 {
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
            var keys = RealKeyPress{};
            _ = dhcp.runDiscoverClient(
                ctx.allocator,
                ctx.io,
                &transport,
                .{
                    .client_ethernet = endpoint.client_ethernet,
                    .timeout_ms = options.timeout_ms,
                    .trace = ctx.stdout,
                },
                &keys,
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

/// 注入嗅探/发送通道与按键源运行（测试/回放）。
pub fn runDhcpClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    keys: anytype,
    failure: ?*Fail,
) DhcpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const client_ethernet = options.source_ethernet orelse {
                setOperationFailure(failure, "DHCP client Ethernet");
                return error.Parse;
            };
            _ = dhcp.runDiscoverClient(
                ctx.allocator,
                ctx.io,
                transport,
                .{
                    .client_ethernet = client_ethernet,
                    .timeout_ms = options.timeout_ms,
                    .trace = ctx.stdout,
                    .xid_seed = 0x5500,
                },
                keys,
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
) DhcpClientError!RealEndpoint {
    const device = options.device orelse sniff_common.defaultDevice(
        ctx,
    ) catch |device_error| switch (device_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOperationFailure(failure, "DHCP default device");
            return error.Channel;
        },
    };
    if (options.source_ethernet) |address| {
        return .{
            .device = device,
            .client_ethernet = address,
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
    for (snapshot.devices) |entry| {
        if (!std.mem.eql(u8, entry.real_name, device)) continue;
        const address = entry.ethernet_address orelse {
            setOperationFailure(failure, "DHCP device MAC");
            return error.Channel;
        };
        return .{
            .device = device,
            .client_ethernet = address,
        };
    }
    setOperationFailure(failure, "DHCP device");
    return error.Channel;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DhcpClientError!ParseOutcome {
    const schema = tool_schemas.tool171Schema();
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
            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .timeout_ms = values.getU32('T') orelse
                    dhcp.default_timeout_ms,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(171).?;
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
        "\n  -T|--timeout       OFFER/ACK timeout in milliseconds (advanced, default: 30000)",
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
) DhcpClientError {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "DHCP packet");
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

/// 生产按键源：带超时轮询 stdin，识别 q/Q。
const RealKeyPress = struct {
    pub fn wait(self: *RealKeyPress, timeout_ms: u32) dhcp.Error!dhcp.KeyResult {
        _ = self;
        if (comptime builtin.target.os.tag == .windows) return .timeout;
        const stdin = std.Io.File.stdin();
        var poll_fds = [_]std.posix.pollfd{.{
            .fd = stdin.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const poll_timeout: i32 = @intCast(@min(
            timeout_ms,
            @as(u32, std.math.maxInt(i32)),
        ));
        const ready = std.posix.poll(
            &poll_fds,
            poll_timeout,
        ) catch return error.KeyInput;
        if (ready == 0) return .timeout;
        var byte: [1]u8 = undefined;
        const count = std.posix.read(
            stdin.handle,
            &byte,
        ) catch return error.KeyInput;
        if (count != 1) return .timeout;
        return if (byte[0] == 'q' or byte[0] == 'Q')
            .quit
        else
            .other_key;
    }
};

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

const FakeKeys = struct {
    results: []const dhcp.KeyResult,
    index: usize = 0,
    wait_timeouts: [8]u32 = @splat(0),
    wait_count: usize = 0,

    pub fn wait(self: *FakeKeys, timeout_ms: u32) dhcp.Error!dhcp.KeyResult {
        if (self.wait_count < self.wait_timeouts.len) {
            self.wait_timeouts[self.wait_count] = timeout_ms;
        }
        self.wait_count += 1;
        if (self.index >= self.results.len) return .quit;
        const result = self.results[self.index];
        self.index += 1;
        return result;
    }
};

fn makeReplyFrame(
    allocator: std.mem.Allocator,
    xid: u32,
    server_mac: EthernetAddress,
    server_ip: Ipv4Address,
    client_ip: Ipv4Address,
    message_type: dhcp_pkt.MessageType,
    lease_seconds: u32,
    client_mac: EthernetAddress,
) ![]u8 {
    const message_type_byte = [_]u8{message_type.asU8()};
    const server_id = server_ip.octets;
    var lease_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &lease_bytes, lease_seconds, .big);
    const options = [_]dhcp_pkt.Option{
        .{ .code = 53, .data = &message_type_byte },
        .{ .code = 54, .data = &server_id },
        .{ .code = 51, .data = &lease_bytes },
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

const DecodedSent = struct {
    stack_payload: []u8,
    packet: dhcp_pkt.DecodedPacket,
    allocator: std.mem.Allocator,

    fn deinit(self: *DecodedSent) void {
        self.packet.deinit();
        self.allocator.free(self.stack_payload);
    }
};

fn decodeSentFrame(
    allocator: std.mem.Allocator,
    frame: []const u8,
) !DecodedSent {
    const decoded = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    const payload = @constCast(decoded.stack.udp.payload);
    const packet = try dhcp_pkt.decode(allocator, payload);
    return .{
        .stack_payload = payload,
        .packet = packet,
        .allocator = allocator,
    };
}

// spec `t171_help_parses`
test "t171_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{} };
    const output = try runDhcpClientWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        &keys,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "dhcp-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--device") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--eth-src") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
}

// spec `t171_discover_then_first_offer`
test "t171_discover_then_first_offer" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server1_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server2_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 13 });
    const server1_ip = try Ipv4Address.parse("192.0.2.1");
    const server2_ip = try Ipv4Address.parse("192.0.2.2");
    const client1_ip = try Ipv4Address.parse("192.0.2.10");
    const client2_ip = try Ipv4Address.parse("192.0.2.20");
    const offer1 = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server1_mac,
        server1_ip,
        client1_ip,
        .offer,
        120,
        client_mac,
    );
    const offer2 = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server2_mac,
        server2_ip,
        client2_ip,
        .offer,
        60,
        client_mac,
    );
    const ack = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server1_mac,
        server1_ip,
        client1_ip,
        .ack,
        120,
        client_mac,
    );
    const incoming = [_][]const u8{ offer1, offer2, ack };
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{.quit} };
    _ = try runDhcpClientWith(
        &t.ctx,
        &.{ "-e", "00:02:03:04:05:06" },
        &transport,
        &keys,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    try std.testing.expect(std.mem.indexOf(
        u8,
        t.stdoutText(),
        "proposes address 192.0.2.10",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        t.stdoutText(),
        "gave address 192.0.2.10",
    ) != null);
    var request = try decodeSentFrame(
        t.ctx.allocator,
        transport.sent.items[1],
    );
    defer request.deinit();
    try std.testing.expectEqual(@as(u32, 0x5500), request.packet.header.xid);
    try std.testing.expectEqualSlices(
        u8,
        &server1_ip.octets,
        request.packet.findOption(54).?,
    );
}

// spec `t171_release_on_q`
test "t171_release_on_q" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const offer = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server_mac,
        server_ip,
        client_ip,
        .offer,
        60,
        client_mac,
    );
    const ack = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        60,
        client_mac,
    );
    const incoming = [_][]const u8{ offer, ack };
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{.quit} };
    _ = try runDhcpClientWith(
        &t.ctx,
        &.{ "-e", "00:02:03:04:05:06" },
        &transport,
        &keys,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    var release = try decodeSentFrame(
        t.ctx.allocator,
        transport.sent.items[2],
    );
    defer release.deinit();
    try std.testing.expect(release.packet.messageType().?.eql(.release));
    try std.testing.expect(release.packet.header.client_ip.eql(client_ip));
}

// spec `t171_registry_stdin`
test "t171_registry_stdin" {
    for (registry_entries.TOOL_ENTRIES) |entry| {
        if (entry.id == 171) {
            try std.testing.expect(entry.needs_stdin);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

// spec `t171_timeout_when_no_offer`
test "t171_timeout_when_no_offer" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &.{});
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{} };
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Timeout,
        runDhcpClientWith(
            &t.ctx,
            &.{ "-e", "00:02:03:04:05:06" },
            &transport,
            &keys,
            &failure,
        ),
    );
    try std.testing.expect(failure == .operation_failed);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
}

// spec `t171_extend_lease_interval`
test "t171_extend_lease_interval" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const client_mac = EthernetAddress.fromBytes(.{ 0, 2, 3, 4, 5, 6 });
    const server_mac = EthernetAddress.fromBytes(.{ 0, 8, 9, 10, 11, 12 });
    const server_ip = try Ipv4Address.parse("192.0.2.1");
    const client_ip = try Ipv4Address.parse("192.0.2.10");
    const offer = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server_mac,
        server_ip,
        client_ip,
        .offer,
        120,
        client_mac,
    );
    const ack = try makeReplyFrame(
        t.ctx.allocator,
        0x5500,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        120,
        client_mac,
    );
    const renew_ack = try makeReplyFrame(
        t.ctx.allocator,
        0x5501,
        server_mac,
        server_ip,
        client_ip,
        .ack,
        90,
        client_mac,
    );
    const incoming = [_][]const u8{ offer, ack, renew_ack };
    var transport = dhcp.FakeTransport.init(t.ctx.allocator, &incoming);
    defer transport.deinit();
    var keys = FakeKeys{ .results = &.{ .timeout, .quit } };
    _ = try runDhcpClientWith(
        &t.ctx,
        &.{ "-e", "00:02:03:04:05:06" },
        &transport,
        &keys,
        null,
    );
    try std.testing.expectEqual(@as(u32, 40_000), keys.wait_timeouts[0]);
    try std.testing.expectEqual(@as(u32, 30_000), keys.wait_timeouts[1]);
    try std.testing.expectEqual(@as(usize, 4), transport.sent.items.len);
    var renew = try decodeSentFrame(
        t.ctx.allocator,
        transport.sent.items[2],
    );
    defer renew.deinit();
    try std.testing.expectEqual(@as(u32, 0x5501), renew.packet.header.xid);
    try std.testing.expect(renew.packet.messageType().?.eql(.request));
}

test "t171_default_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u32, 30_000), options.timeout_ms);
        },
    }
}
