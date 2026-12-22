//! 工具 92：UDP 多客户回显服务端（udp-mulser）。
//!
//! 对照 `spec/netwox/transport/092.md` 与 `netwox_io_showecho`：监听 UDP
//! 端口，每个数据报可按 `--showscreen` 原样显示到标准输出，并按
//! `--echoback`（缺省开）回写给该数据报的源端点。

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
const AddressFamily = client_socket.AddressFamily;

/// 接收轮询间隔，供真实服务端定期检查退出条件。
const receive_poll_ms: u32 = 1000;

/// 工具 92 失败。
pub const UdpMulserError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 监听、接收或回写失败。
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
    showscreen: bool,
    echoback: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 多客户服务端。
pub fn runUdpMulser(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UdpMulserError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer listener.close();
            try serve(ctx, options, &listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 服务端运行（测试/回放）。
pub fn runUdpMulserWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    failure: ?*Fail,
) UdpMulserError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, server, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) UdpMulserError!void {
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
        .socket_type = .udp_mulser,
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

fn serve(
    ctx: *RunCtx,
    options: Options,
    server: anytype,
    failure: ?*Fail,
) UdpMulserError!void {
    var buffer: [65536]u8 = undefined;
    while (true) {
        const received = server.receive(
            &buffer,
            receive_poll_ms,
        ) catch |receive_error| switch (receive_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => {
                setNotImplemented(failure, "UDP receive");
                return error.NotImplemented;
            },
            else => {
                setOperationFailure(failure, "UDP receive");
                return error.Channel;
            },
        };
        const datagram = received orelse {
            if (server.ended()) break;
            continue;
        };
        if (datagram.truncated) continue;
        if (options.showscreen) {
            try writeScreen(ctx, datagram.data, failure);
        }
        if (options.echoback) {
            try sendToSource(
                server,
                datagram.source,
                datagram.source_port,
                datagram.data,
                failure,
            );
        }
    }
}

fn writeScreen(
    ctx: *RunCtx,
    data: []const u8,
    failure: ?*Fail,
) UdpMulserError!void {
    ctx.stdout.writeAll(data) catch {
        setOperationFailure(failure, "UDP output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "UDP output");
        return error.Output;
    };
}

fn sendToSource(
    server: anytype,
    destination_ip: IpAddress,
    destination_port: u16,
    payload: []const u8,
    failure: ?*Fail,
) UdpMulserError!void {
    server.sendTo(
        destination_ip,
        destination_port,
        payload,
    ) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "UDP send");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP send");
            return error.Channel;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UdpMulserError!ParseOutcome {
    const schema = tool_schemas.tool92Schema();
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
                .showscreen = values.getBool('s') orelse false,
                .echoback = values.getBool('b') orelse true,
            } };
        },
    }
}

fn parseRequiredPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) UdpMulserError!u16 {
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
) UdpMulserError!?IpAddress {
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
) UdpMulserError!?EthernetAddress {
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
) UdpMulserError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "UDP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "UDP mulser");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP mulser socket");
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
    const meta = tool_schemas.textMetaForTool(92).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listening port (required)");
    try buf.writeAll("\n  -s|--showscreen    show data to screen (default: off)");
    try buf.writeAll("\n  -b|--echoback      echo data back to client (default: on)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset (advanced, default: ip4)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeUdpServer = client_socket.FakeUdpServer;

// spec `t092_help_parses`
test "t092_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runUdpMulserWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "udp-mulser") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--showscreen") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--echoback") != null);
}

// spec `t092_echoback_default_on`
test "t092_echoback_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();

    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "9999" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(options.echoback);
            try std.testing.expect(!options.showscreen);
        },
    }
    const disabled = try parseOptions(
        &t.ctx,
        &.{ "--src-port", "9999", "+b" },
        null,
    );
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(!options.echoback),
    }
}

test "t092_replies_to_each_source" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const first_ip = try IpAddress.parse("192.0.2.10");
    const second_ip = try IpAddress.parse("192.0.2.11");
    const incoming = [_]FakeIncomingDatagram{
        .{
            .source = first_ip,
            .source_port = 40000,
            .payload = "one",
        },
        .{
            .source = second_ip,
            .source_port = 40001,
            .payload = "two",
        },
    };
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runUdpMulserWith(
        &t.ctx,
        &.{ "--src-port", "9999" },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    const first = fake.sent.items[0];
    try std.testing.expect(first.destination.eql(first_ip));
    try std.testing.expectEqual(@as(u16, 40000), first.destination_port);
    try std.testing.expectEqualStrings("one", first.payload);
    const second = fake.sent.items[1];
    try std.testing.expect(second.destination.eql(second_ip));
    try std.testing.expectEqual(@as(u16, 40001), second.destination_port);
    try std.testing.expectEqualStrings("two", second.payload);
}

test "t092_showscreen_without_echoback" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40000,
        .payload = "visible\n",
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runUdpMulserWith(
        &t.ctx,
        &.{ "--src-port", "9999", "--showscreen", "+b" },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("visible\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}
