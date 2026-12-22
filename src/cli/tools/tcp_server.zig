//! 工具 89：单客户 TCP 服务端（tcp-server）。
//!
//! 对照 `spec/netwox/transport/089.md`、`netwox_io_kbd_loop`：
//! 监听指定端口，接受一个 TCP 客户端后，在其连接上复用共享键盘/套接字
//! 双向循环；`--iptype` 仅在未给 `--src-ip` 时决定监听地址族。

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

/// 工具 89 失败。
pub const TcpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或键盘通道失败。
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
    .send = "TCP send",
    .receive = "TCP receive",
    .input = "TCP keyboard input",
    .output = "TCP output",
};

/// 默认入口：真实 TCP 单客户监听与 stdin。
pub fn runTcpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer listener.close();
            var stdin_buffer: [4096]u8 = undefined;
            var input = client_common.LineInput.init(ctx.io, &stdin_buffer);
            try serve(ctx, options, &listener, &input, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 监听器与键盘输入源运行（测试/回放）。
pub fn runTcpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    input: anytype,
    failure: ?*Fail,
) TcpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, input, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TcpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_server,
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
    input: anytype,
    failure: ?*Fail,
) TcpServerError!void {
    var client = listener.accept() catch |accept_error| switch (accept_error) {
        error.DataEnded => return,
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "TCP server accept");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP accept");
            return error.Channel;
        },
    };
    defer client.close();
    try client_common.execute(
        ctx,
        options.codec,
        &client,
        input,
        loop_labels,
        failure,
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpServerError!ParseOutcome {
    const schema = tool_schemas.tool89Schema();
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
) TcpServerError!u16 {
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
) TcpServerError!?IpAddress {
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
) TcpServerError!?EthernetAddress {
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
) TcpServerError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP server");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP server socket");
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
    const meta = tool_schemas.textMetaForTool(89).?;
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
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const FakeTcpServer = client_socket.FakeTcpServer;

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

// spec `t089_help_parses`
test "t089_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var input = ScriptedInput{ .chunks = &.{} };

    const output = try runTcpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &input,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tcp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--iptype") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--decode") != null);
}

// spec `t089_binds_src_port`
test "t089_binds_src_port" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "8080" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            const info = buildSockInfo(options);
            try std.testing.expectEqual(
                client_socket.SocketType.tcp_server,
                info.socket_type,
            );
            try std.testing.expectEqual(
                client_socket.InitMode.real_easy,
                info.init_mode,
            );
            try std.testing.expectEqual(@as(u16, 8080), info.local_port);
        },
    }
}

// spec `t089_iptype_default_ip4`
test "t089_iptype_default_ip4" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{ "--src-port", "8080" }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expectEqual(
            AddressFamily.ip4,
            options.address_family,
        ),
    }
}

test "t089_accepts_and_forwards" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "reply" },
        .timeout,
    };
    var connection = FakeTcpClient.init(t.ctx.allocator, &events);
    defer connection.deinit();
    const connections = [_]*FakeTcpClient{&connection};
    var listener = FakeTcpServer.init(&connections);
    var input = ScriptedInput{ .chunks = &.{"hello"} };

    _ = try runTcpServerWith(
        &t.ctx,
        &.{ "--src-port", "8080" },
        &listener,
        &input,
        null,
    );
    try std.testing.expectEqualStrings("reply", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), connection.sent.items.len);
    try std.testing.expectEqualStrings("hello\n", connection.sent.items[0]);
}

// spec `t089_registry_stdin`
test "t089_registry_stdin" {
    const registry = @import("../registry.zig");
    try std.testing.expect(std.mem.indexOfScalar(
        u32,
        registry.stdinToolIds(),
        89,
    ) != null);
}
