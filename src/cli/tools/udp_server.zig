//! 工具 90：UDP 单客户服务端（udp-server）。
//!
//! 对照 `spec/netwox/transport/090.md`、`modules/io.c::netwox_io_kbd_loop`
//! 与 netwib UDP 单服务端：监听指定端口，首个入站数据报的来源成为固定对端，
//! 之后键盘数据回写给该对端；复用共享键盘/数据显示循环。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const client_common = @import("transport_client_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;

/// 工具 90 失败。
pub const UdpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 监听、收发或键盘通道失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    codec: client_common.Codec,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const loop_labels = client_common.Labels{
    .send = "UDP send",
    .receive = "UDP receive",
    .input = "UDP keyboard input",
    .output = "UDP output",
};

/// 将 UDP 单服务端首个来源学习为固定对端，并适配共享循环的 read/write 形状。
fn SingleUdpPeer(comptime Server: type) type {
    return struct {
        server: Server,
        peer_ip: ?IpAddress = null,
        peer_port: u16 = 0,

        pub fn write(self: *@This(), bytes: []const u8) nz_net.err.Error!void {
            const peer_ip = self.peer_ip orelse
                return error.InvalidParameter;
            if (self.peer_port == 0) return error.InvalidParameter;
            return self.server.sendTo(peer_ip, self.peer_port, bytes);
        }

        pub fn read(
            self: *@This(),
            buffer: []u8,
            timeout_ms: ?u32,
        ) nz_net.err.Error!client_socket.TcpReadResult {
            const timeout = timeout_ms orelse std.math.maxInt(u32);
            const received = (try self.server.receive(buffer, timeout)) orelse
                return .timeout;
            if (self.peer_ip) |peer_ip| {
                if (!peer_ip.eql(received.source) or
                    self.peer_port != received.source_port)
                {
                    return .timeout;
                }
            } else {
                self.peer_ip = received.source;
                self.peer_port = received.source_port;
            }
            return .{ .data = received.data };
        }
    };
}

/// 默认入口：真实 UDP 监听与 stdin。
pub fn runUdpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UdpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var server = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer server.close();
            var transport = SingleUdpPeer(@TypeOf(&server)){
                .server = &server,
            };
            var stdin_buffer: [4096]u8 = undefined;
            var input = client_common.LineInput.init(ctx.io, &stdin_buffer);
            try client_common.execute(
                ctx,
                options.codec,
                &transport,
                &input,
                loop_labels,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 服务端与键盘输入源运行（测试/回放）。
pub fn runUdpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    input: anytype,
    failure: ?*Fail,
) UdpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var transport = SingleUdpPeer(@TypeOf(server)){ .server = server };
            try client_common.execute(
                ctx,
                options.codec,
                &transport,
                input,
                loop_labels,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) UdpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_server,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UdpServerError!ParseOutcome {
    const schema = tool_schemas.tool90Schema();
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
            const source_port = try parseRequiredPortOption(
                values,
                'P',
                "src-port",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype_text, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype_text, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype_text);
                    return error.Parse;
                };
            const codec = try client_common.parseCodec(values, failure);
            return .{ .options = .{
                .source_ip = try parseOptionalIp(
                    values,
                    'I',
                    "src-ip",
                    failure,
                ),
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = try parseOptionalEthernet(
                    values,
                    'E',
                    "src-eth",
                    failure,
                ),
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .codec = codec,
            } };
        },
    }
}

fn parseRequiredPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) UdpServerError!u16 {
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) UdpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) UdpServerError!?EthernetAddress {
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

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) UdpServerError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "UDP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "UDP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP server socket");
            return error.Channel;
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

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(90).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listening port (required)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset (advanced, default: ip4)",
    );
    try buf.writeAll("\n  -k|--decode        keyboard input encoding (advanced, default: data)");
    try buf.writeAll("\n  -n|--encode        network output encoding (advanced, default: data)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeUdpServer = client_socket.FakeUdpServer;

const ScriptedInput = struct {
    chunks: []const []const u8,
    index: usize = 0,

    pub fn read(self: *ScriptedInput) !?[]const u8 {
        if (self.index >= self.chunks.len) return null;
        const chunk = self.chunks[self.index];
        self.index += 1;
        return chunk;
    }
};

// spec `t090_help_parses`
test "t090_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{} };

    const output = try runUdpServerWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &input,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "udp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--iptype") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--decode") != null);
}

// spec `t090_binds_udp`
test "t090_binds_udp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "9999" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            const info = buildSockInfo(options);
            try std.testing.expectEqual(
                client_socket.SocketType.udp_server,
                info.socket_type,
            );
            try std.testing.expectEqual(
                client_socket.InitMode.real_easy,
                info.init_mode,
            );
            try std.testing.expectEqual(@as(u16, 9999), info.local_port);
            try std.testing.expectEqual(AddressFamily.ip4, info.address_family);
        },
    }
}

test "t090_learns_first_peer_and_replies" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const peer = try IpAddress.parse("192.0.2.10");
    const incoming = [_]FakeIncomingDatagram{.{
        .source = peer,
        .source_port = 40000,
        .payload = "request",
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{"reply"} };

    _ = try runUdpServerWith(
        &t.ctx,
        &.{ "--src-port", "9999" },
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqualStrings("request", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    const sent = fake.sent.items[0];
    try std.testing.expect(sent.destination.eql(peer));
    try std.testing.expectEqual(@as(u16, 40000), sent.destination_port);
    try std.testing.expectEqualStrings("reply\n", sent.payload);
}

// spec `t090_registry_stdin`
test "t090_registry_stdin" {
    const registry = @import("../registry.zig");
    try std.testing.expect(std.mem.indexOfScalar(
        u32,
        registry.stdinToolIds(),
        90,
    ) != null);
}
