//! 工具 158：性能测量 UDP 客户端（perf-udp-client）。
//!
//! 对照 `spec/netwox/transport/158.md`、`tools/000158.c` 与
//! `modules/perf.c`：发送 HELLO，接收 DATA 并计算吞吐/jitter，响应 BYE。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const perf = nz_net.net.perf;

/// 工具 158 失败。
pub const PerfUdpClientError = perf.ClientError || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端或 IP 选项尚未实现。
    NotImplemented,
};

const Options = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    chunk_size: u32,
    duration_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 将 UDP 数据报接口适配为 perf 流式通道，并过滤非目标服务端来源。
fn DatagramClient(comptime Client: type) type {
    return struct {
        io: std.Io,
        client: Client,
        destination_ip: IpAddress,
        destination_port: u16,
        receive_buffer: [65535]u8 = undefined,

        pub fn write(self: *@This(), bytes: []const u8) nz_net.err.Error!void {
            return self.client.send(bytes);
        }

        pub fn read(
            self: *@This(),
            _: []u8,
            timeout_ms: ?u32,
        ) nz_net.err.Error!client_socket.TcpReadResult {
            const timeout = timeout_ms orelse std.math.maxInt(u32);
            const deadline = std.Io.Clock.Timestamp.fromNow(self.io, .{
                .clock = .awake,
                .raw = std.Io.Duration.fromMilliseconds(timeout),
            });
            while (true) {
                const remaining =
                    deadline.durationFromNow(self.io).raw.nanoseconds;
                const wait_ms: u32 = if (remaining <= 0)
                    0
                else
                    @intCast(@min(
                        @divCeil(remaining, @as(i96, std.time.ns_per_ms)),
                        @as(i96, std.math.maxInt(u32)),
                    ));
                const received = (try self.client.receive(
                    &self.receive_buffer,
                    wait_ms,
                )) orelse return .timeout;
                if (received.source.eql(self.destination_ip) and
                    received.source_port == self.destination_port)
                {
                    return .{ .data = received.data };
                }
                if (remaining <= 0) return .timeout;
            }
        }
    };
}

/// 默认入口：真实 UDP 性能客户端。
pub fn runPerfUdpClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PerfUdpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var client = client_socket.openUdpClient(
                ctx.io,
                buildSockInfo(options),
            ) catch |open_error| return mapOpenError(open_error, failure);
            defer client.close();
            try execute(
                ctx,
                options,
                &client,
                perf.TimeSource.real(),
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runPerfUdpClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) PerfUdpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try execute(
                ctx,
                options,
                client,
                perf.TimeSource.real(),
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    clock: perf.TimeSource,
    failure: ?*Fail,
) PerfUdpClientError!void {
    var transport = DatagramClient(@TypeOf(client)){
        .io = ctx.io,
        .client = client,
        .destination_ip = options.destination_ip,
        .destination_port = options.destination_port,
    };
    perf.runUdpClientWithClock(
        ctx.allocator,
        ctx.io,
        &transport,
        ctx.stdout,
        .{
            .chunk_size = options.chunk_size,
            .duration_ms = options.duration_ms,
        },
        clock,
    ) catch |perf_error| return mapPerfError(perf_error, failure);
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "perf output");
        return error.Output;
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) PerfUdpClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual UDP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_client,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) PerfUdpClientError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "UDP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "UDP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP client socket");
            return error.Channel;
        },
    };
}

fn mapPerfError(
    perf_error: perf.ClientError,
    failure: ?*Fail,
) PerfUdpClientError {
    return switch (perf_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "perf protocol");
            return error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, "perf protocol");
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "perf timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "perf channel");
            return error.Channel;
        },
        error.Output => {
            setOperationFailure(failure, "perf output");
            return error.Output;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) PerfUdpClientError!ParseOutcome {
    const schema = tool_schemas.tool158Schema();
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
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return error.Parse;
            };
            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = try parseRequiredPort(
                    values,
                    'p',
                    "dst-port",
                    failure,
                ),
                .source_ip = try parseOptionalIp(values, failure),
                .source_port = try parseOptionalPort(
                    values,
                    'P',
                    "src-port",
                    failure,
                ),
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(
                    values,
                    'E',
                    "src-eth",
                    failure,
                ),
                .destination_ethernet = try parseOptionalEthernet(
                    values,
                    'e',
                    "dst-eth",
                    failure,
                ),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .chunk_size = values.getU32('s') orelse 500,
                .duration_ms = values.getU32('u') orelse 5000,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(158).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (required)");
    try buf.writeAll("\n  -s|--chunksize     DATA chunk size (advanced, default: 500)");
    try buf.writeAll("\n  -u|--duration      test duration in ms (advanced, default: 5000)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn parseRequiredPort(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PerfUdpClientError!u16 {
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalPort(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PerfUdpClientError!u16 {
    if (!values.isset(key)) return 0;
    return parseRequiredPort(values, key, field, failure);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    failure: ?*Fail,
) PerfUdpClientError!?IpAddress {
    if (!values.isset('I')) return null;
    const text = values.getString('I').?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, "src-ip", text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) PerfUdpClientError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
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

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

const harness = @import("../test_harness.zig");
const FakeUdpClient = client_socket.FakeUdpClient;
const FakeResponse = client_socket.FakeResponse;

const connect_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--dst-port",
    "5001",
};

const FakeClock = struct {
    values: []const i96,
    index: usize = 0,
    last: i96 = 0,

    fn now(context: ?*anyopaque, _: std.Io) i96 {
        const self: *FakeClock = @ptrCast(@alignCast(context.?));
        if (self.index < self.values.len) {
            self.last = self.values[self.index];
            self.index += 1;
        }
        return self.last;
    }

    fn source(self: *FakeClock) perf.TimeSource {
        return .{
            .context = @ptrCast(self),
            .now_ns = now,
        };
    }
};

// spec `t158_help_parses`
test "t158_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runPerfUdpClientWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "perf-udp-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--chunksize") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--duration") != null);
}

// spec `t158_udp_bye_loss_message`
test "t158_udp_bye_loss_message" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const destination = try IpAddress.parse("192.0.2.1");
    const data = try perf.encode(t.ctx.allocator, .{ .data = .{
        .total_size = 500,
        .send_time = .{ .sec = 1_700_000_000 },
    } });
    defer t.ctx.allocator.free(data);
    const responses = [_]FakeResponse{.{
        .source = destination,
        .source_port = 5001,
        .payload = data,
    }};
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();
    const base_ns: i96 =
        @as(i96, 1_700_000_000) * std.time.ns_per_s;
    var clock = FakeClock{ .values = &.{base_ns} };
    const parsed = try parseOptions(&t.ctx, &connect_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };

    try execute(&t.ctx, options, &fake, clock.source(), null);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqual(@as(usize, 20), fake.sent.items[0].len);
    try std.testing.expectEqualStrings(
        "No packet received during last second: " ++
            "the BYE packet was perhaps lost.\n" ++
            "Packets sent by server: unknown (no BYE packet)\n" ++
            "Packets recv by client: 1\n",
        t.stdoutText(),
    );
}

test "t158_udp_summary_after_bye" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const destination = try IpAddress.parse("192.0.2.1");
    const data = try perf.encode(t.ctx.allocator, .{ .data = .{
        .total_size = 500,
        .send_time = .{ .sec = 1_700_000_000 },
    } });
    defer t.ctx.allocator.free(data);
    const bye = try perf.encode(t.ctx.allocator, .{ .bye = .{
        .num_data_sent = 7,
    } });
    defer t.ctx.allocator.free(bye);
    const responses = [_]FakeResponse{
        .{ .source = destination, .source_port = 5001, .payload = data },
        .{ .source = destination, .source_port = 5001, .payload = bye },
    };
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();
    const base_ns: i96 =
        @as(i96, 1_700_000_000) * std.time.ns_per_s;
    var clock = FakeClock{ .values = &.{base_ns} };
    const parsed = try parseOptions(&t.ctx, &connect_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };

    try execute(&t.ctx, options, &fake, clock.source(), null);
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "\x00\x00\x00\x08\x00\x00\x00\x04",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "Packets sent by server: 7\n" ++
            "Packets recv by client: 1\n",
        t.stdoutText(),
    );
}

test "t158_udp_filters_foreign_source" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const destination = try IpAddress.parse("192.0.2.1");
    const data = try perf.encode(t.ctx.allocator, .{ .data = .{
        .total_size = 500,
        .send_time = .{ .sec = 1_700_000_000 },
    } });
    defer t.ctx.allocator.free(data);
    const bye = try perf.encode(t.ctx.allocator, .{ .bye = .{
        .num_data_sent = 1,
    } });
    defer t.ctx.allocator.free(bye);
    const responses = [_]FakeResponse{
        .{ .source = destination, .source_port = 4000, .payload = bye },
        .{ .source = destination, .source_port = 5001, .payload = data },
        .{ .source = destination, .source_port = 5001, .payload = bye },
    };
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();
    const base_ns: i96 =
        @as(i96, 1_700_000_000) * std.time.ns_per_s;
    var clock = FakeClock{ .values = &.{base_ns} };
    const parsed = try parseOptions(&t.ctx, &connect_arguments, null);
    const options = switch (parsed) {
        .options => |value| value,
        .help => return error.TestUnexpectedResult,
    };

    try execute(&t.ctx, options, &fake, clock.source(), null);
    try std.testing.expectEqualStrings(
        "Packets sent by server: 1\n" ++
            "Packets recv by client: 1\n",
        t.stdoutText(),
    );
}
