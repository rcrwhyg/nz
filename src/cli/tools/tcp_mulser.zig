//! 工具 91：TCP 多客户回显服务端（tcp-mulser）。
//!
//! 对照 `spec/netwox/transport/091.md`、`netwox_io_showecho`：
//! 监听 TCP 端口并并行处理连接；每个连接读取的每个数据块可按 `--showscreen`
//! 原样显示到标准输出，并按 `--echoback`（缺省开）回写给同一客户端。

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

/// 工具 91 失败。
pub const TcpMulserError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或收发失败。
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

/// 默认入口：真实 TCP mulser 监听。
pub fn runTcpMulser(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpMulserError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const info = buildSockInfo(options);
            var listener = client_socket.openTcpServer(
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

/// 注入 TCP 多客户监听器运行（测试/回放）。
pub fn runTcpMulserWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    failure: ?*Fail,
) TcpMulserError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try serve(ctx, options, listener, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_mulser,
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
    listener: anytype,
    failure: ?*Fail,
) TcpMulserError!void {
    const AcceptResult = @TypeOf(listener.accept());
    const Transport = switch (@typeInfo(AcceptResult)) {
        .error_union => |info| info.payload,
        else => AcceptResult,
    };
    var output_mutex: std.Io.Mutex = .init;
    var group: std.Io.Group = .init;
    var failure_code = std.atomic.Value(u8).init(0);

    const Worker = struct {
        fn run(
            worker_ctx: *RunCtx,
            worker_options: Options,
            transport: Transport,
            mutex: *std.Io.Mutex,
            shared_failure: *std.atomic.Value(u8),
        ) void {
            var client = transport;
            serveClient(
                worker_ctx,
                worker_options,
                &client,
                null,
                mutex,
            ) catch |err| {
                const code: u8 = switch (err) {
                    error.OutOfMemory => 1,
                    error.NotImplemented => 2,
                    error.Output => 4,
                    else => 3,
                };
                _ = shared_failure.cmpxchgStrong(
                    0,
                    code,
                    .acq_rel,
                    .acquire,
                );
            };
            client.close();
        }
    };

    while (true) {
        const client = listener.accept() catch |accept_error| switch (accept_error) {
            error.DataEnded => break,
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => {
                group.cancel(ctx.io);
                setNotImplemented(failure, "TCP accept");
                return error.NotImplemented;
            },
            else => {
                group.cancel(ctx.io);
                setOperationFailure(failure, "TCP accept");
                return error.Channel;
            },
        };
        group.concurrent(
            ctx.io,
            Worker.run,
            .{ ctx, options, client, &output_mutex, &failure_code },
        ) catch {
            Worker.run(
                ctx,
                options,
                client,
                &output_mutex,
                &failure_code,
            );
        };
    }
    group.await(ctx.io) catch return error.Channel;
    switch (failure_code.load(.acquire)) {
        0 => return,
        1 => return error.OutOfMemory,
        2 => {
            setNotImplemented(failure, "TCP client");
            return error.NotImplemented;
        },
        4 => {
            setOperationFailure(failure, "TCP output");
            return error.Output;
        },
        else => {
            setOperationFailure(failure, "TCP client");
            return error.Channel;
        },
    }
}

fn serveClient(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
    output_mutex: *std.Io.Mutex,
) TcpMulserError!void {
    var buffer: [4096]u8 = undefined;
    while (true) {
        const read_result = readClient(client, &buffer, failure);
        const resolved = try read_result;
        switch (resolved) {
            .timeout => continue,
            .ended => break,
            .data => |data| {
                if (options.showscreen) {
                    try writeScreen(ctx, data, failure, output_mutex);
                }
                if (options.echoback) {
                    try writeClient(client, data, failure);
                }
            },
        }
    }
}

fn writeScreen(
    ctx: *RunCtx,
    data: []const u8,
    failure: ?*Fail,
    output_mutex: *std.Io.Mutex,
) TcpMulserError!void {
    output_mutex.lock(ctx.io) catch return error.Output;
    defer output_mutex.unlock(ctx.io);
    ctx.stdout.writeAll(data) catch {
        setOperationFailure(failure, "TCP output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TCP output");
        return error.Output;
    };
}

fn readClient(
    client: anytype,
    buffer: []u8,
    failure: ?*Fail,
) TcpMulserError!client_socket.TcpReadResult {
    return client.read(buffer, null) catch |read_error| switch (read_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP receive");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP receive");
            return error.Channel;
        },
    };
}

fn writeClient(
    client: anytype,
    data: []const u8,
    failure: ?*Fail,
) TcpMulserError!void {
    client.write(data) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP send");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP send");
            return error.Channel;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpMulserError!ParseOutcome {
    const schema = tool_schemas.tool91Schema();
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
) TcpMulserError!u16 {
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
) TcpMulserError!?IpAddress {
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
) TcpMulserError!?EthernetAddress {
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
) TcpMulserError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP mulser");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP mulser socket");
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
    const meta = tool_schemas.textMetaForTool(91).?;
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
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

// spec `t091_help_parses`
test "t091_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});

    const output = try runTcpMulserWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tcp-mulser") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--showscreen") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--echoback") != null);
}

// spec `t091_echoback_default_on`
test "t091_echoback_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();

    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "8080" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(options.echoback);
            try std.testing.expect(!options.showscreen);
        },
    }
    const disabled = try parseOptions(
        &t.ctx,
        &.{ "--src-port", "8080", "+b" },
        null,
    );
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(!options.echoback),
    }
}

// spec `t091_mulser_accepts_two`
test "t091_mulser_accepts_two" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events1 = [_]FakeTcpEvent{
        .{ .data = "one" },
        .ended,
    };
    const events2 = [_]FakeTcpEvent{
        .{ .data = "two" },
        .ended,
    };
    var client1 = FakeTcpClient.init(t.ctx.allocator, &events1);
    defer client1.deinit();
    var client2 = FakeTcpClient.init(t.ctx.allocator, &events2);
    defer client2.deinit();
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runTcpMulserWith(
        &t.ctx,
        &.{ "--src-port", "8080" },
        &listener,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), client1.sent.items.len);
    try std.testing.expectEqualStrings("one", client1.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 1), client2.sent.items.len);
    try std.testing.expectEqualStrings("two", client2.sent.items[0]);
    try std.testing.expect(client1.closed);
    try std.testing.expect(client2.closed);
}

test "t091_showscreen_without_echoback" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "visible\n" },
        .ended,
    };
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);

    _ = try runTcpMulserWith(
        &t.ctx,
        &.{ "--src-port", "8080", "--showscreen", "+b" },
        &listener,
        null,
    );
    try std.testing.expectEqualStrings("visible\n", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
}
