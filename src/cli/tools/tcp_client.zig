//! 工具 87：通用 TCP 客户端（tcp-client）。
//!
//! 对照 `spec/netwox/transport/087.md`、`netwox_io_kbd_loop`：
//! 连接远端 TCP 端点，键盘输入按 `--decode` 解码后送入套接字，套接字
//! 返回的数据按 `--encode` 编码显示到标准输出。缺省均为 `data`，且行
//! 输入为 `data` 时补一个换行符以对齐原版键盘行模式。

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

/// 工具 87 失败。
pub const TcpClientError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 套接字或键盘输入通道失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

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

/// 默认入口：真实 TCP 客户端与 stdin。
pub fn runTcpClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var client = client_socket.openTcpClient(
                ctx.io,
                info,
            ) catch |open_error| return mapOpenError(
                open_error,
                failure,
            );
            defer client.close();
            var stdin_buffer: [4096]u8 = undefined;
            var input = client_common.LineInput.init(ctx.io, &stdin_buffer);
            try client_common.execute(
                ctx,
                options.codec,
                &client,
                &input,
                loop_labels,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 客户端与键盘输入源运行（测试/回放）。
pub fn runTcpClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    input: anytype,
    failure: ?*Fail,
) TcpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try client_common.execute(
                ctx,
                options.codec,
                client,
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
) TcpClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .tcp_client,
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
) TcpClientError {
    return switch (open_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "TCP client socket");
            return error.Channel;
        },
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpClientError!ParseOutcome {
    const schema = tool_schemas.tool87Schema();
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
            const codec = try client_common.parseCodec(values, failure);
            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = try parseRequiredPortOption(
                    values,
                    'p',
                    "dst-port",
                    failure,
                ),
                .source_ip = try parseOptionalIp(
                    values,
                    'I',
                    "src-ip",
                    failure,
                ),
                .source_port = try parseOptionalPortOption(
                    values,
                    'P',
                    "src-port",
                    0,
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
) TcpClientError!u16 {
    const raw = values.getU32(key).?;
    if (raw == 0 or raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 1-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalPortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) TcpClientError!u16 {
    if (!values.isset(key)) return fallback_port;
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
) TcpClientError!?IpAddress {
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
) TcpClientError!?EthernetAddress {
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

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(87).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (required)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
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

const connect_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--dst-port",
    "8080",
};

// spec `t087_help_parses`
test "t087_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{} };

    const output = try runTcpClientWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &input,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tcp-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--decode") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--encode") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t087_connects_dst`
test "t087_connects_dst" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &connect_arguments, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            const info = buildSockInfo(options);
            try std.testing.expectEqual(
                client_socket.SocketType.tcp_client,
                info.socket_type,
            );
            try std.testing.expectEqual(
                client_socket.InitMode.real,
                info.init_mode,
            );
            try std.testing.expect(info.remote_ip.?.eql(options.destination_ip));
            try std.testing.expectEqual(@as(u16, 8080), info.remote_port);
        },
    }
}

// spec `t087_decode_encode_default_data`
test "t087_decode_encode_default_data" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "reply" },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{"hello"} };

    _ = try runTcpClientWith(
        &t.ctx,
        &connect_arguments,
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqualStrings("reply", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("hello\n", fake.sent.items[0]);
}

test "t087_explicit_hexa_decode_encode" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = "AB" },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{"4142"} };
    const args = connect_arguments ++ [_][]const u8{
        "--decode",
        "hexa",
        "--encode",
        "hexa",
    };

    _ = try runTcpClientWith(&t.ctx, &args, &fake, &input, null);
    try std.testing.expectEqualStrings("41 42", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqualStrings("AB", fake.sent.items[0]);
}

// spec `t087_registry_stdin`
test "t087_registry_stdin" {
    const registry = @import("../registry.zig");
    try std.testing.expect(std.mem.indexOfScalar(
        u32,
        registry.stdinToolIds(),
        87,
    ) != null);
}
