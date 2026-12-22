//! 工具 99：交互式 TELNET 客户端。
//!
//! 对照 `spec/netwox/telnet/099.md`、`tools/000099.c`：
//! 默认字符模式（协商服务器 ECHO）；`-L/--line-by-line` 请求本地行模式。
//! 键盘数据经 IAC 转义与 CRLF 规范化后发送，服务器 IAC 命令在显示前剥离。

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
const telnet = nz_net.net.telnet;

/// TELNET 缺省 TCP 目的端口。
pub const default_port: u16 = 23;

/// 工具 99 失败。
pub const TelnetClientError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 或输入输出通道失败。
    Channel,
    /// TELNET 数据或状态非法。
    Protocol,
    /// 屏幕输出失败。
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
    line_by_line: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const StdinInput = struct {
    reader: std.Io.File.Reader,
    byte: [1]u8 = undefined,

    fn read(
        self: *StdinInput,
        _: []u8,
        line_by_line: bool,
    ) !?[]const u8 {
        if (line_by_line) {
            const line = try self.reader.interface.takeDelimiter('\n');
            return line;
        }
        const byte = self.reader.interface.takeByte() catch |input_error|
            switch (input_error) {
                error.EndOfStream => return null,
                else => return input_error,
            };
        self.byte[0] = byte;
        return self.byte[0..1];
    }
};

/// 默认入口：真实 TCP 客户端与 stdin。
pub fn runTelnetClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetClientError![]u8 {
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
            var input = StdinInput{
                .reader = std.Io.File.stdin().reader(ctx.io, &stdin_buffer),
            };
            return execute(ctx, options, &client, &input, failure);
        },
    }
}

/// 注入 TCP 客户端与键盘输入源运行（测试/回放）。
pub fn runTelnetClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    input: anytype,
    failure: ?*Fail,
) TelnetClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            return execute(ctx, options, client, input, failure);
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TelnetClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TELNET client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TELNET IP options");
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetClientError!ParseOutcome {
    const schema = tool_schemas.tool99Schema();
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
                .destination_port = try parsePortOption(
                    values,
                    'p',
                    "dst-port",
                    default_port,
                    failure,
                ),
                .source_ip = try parseOptionalIp(
                    values,
                    'I',
                    "src-ip",
                    failure,
                ),
                .source_port = try parsePortOption(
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
                .line_by_line = values.getBool('L') orelse false,
            } };
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    input: anytype,
    failure: ?*Fail,
) TelnetClientError![]u8 {
    var decoder = telnet.Decoder.initClient(ctx.allocator);
    defer decoder.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(ctx.allocator);
    const wanted: telnet.Mode = if (options.line_by_line)
        .line
    else
        .character;
    decoder.beginNegotiation(wanted, &wire) catch |negotiate_error|
        return mapProtocolError(negotiate_error, failure);
    try writeAll(client, wire.items, failure);
    wire.clearRetainingCapacity();

    var network_buffer: [4096]u8 = undefined;
    if (wanted == .character) {
        while (decoder.state.mode == .none and
            decoder.state.insist_count <= telnet.insist_limit)
        {
            const read_result = try readTcp(
                client,
                &network_buffer,
                null,
                failure,
            );
            switch (read_result) {
                .timeout => break,
                .ended => return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory,
                .data => |data| {
                    try processServerBytes(
                        ctx,
                        client,
                        &decoder,
                        data,
                        failure,
                    );
                },
            }
        }
        if (decoder.state.mode == .none) {
            decoder.beginNegotiation(.line, &wire) catch |negotiate_error|
                return mapProtocolError(negotiate_error, failure);
            try writeAll(client, wire.items, failure);
            wire.clearRetainingCapacity();
        }
    }

    if (decoder.state.mode == .character and options.line_by_line) {
        try writeScreen(
            ctx,
            "Warning: we wanted line-by-line but obtained char-by-char\n",
            failure,
        );
    } else if (decoder.state.mode == .line and !options.line_by_line) {
        try writeScreen(
            ctx,
            "Warning: we wanted char-by-char but obtained line-by-line\n",
            failure,
        );
    } else if (decoder.state.mode == .none) {
        try writeScreen(
            ctx,
            "Warning: we could not negotiate a mode\n",
            failure,
        );
    }

    var input_buffer: [4096]u8 = undefined;
    while (true) {
        if (try drainNetwork(
            ctx,
            client,
            &decoder,
            &network_buffer,
            failure,
        )) break;
        const line_mode = decoder.state.mode == .line;
        const chunk_optional = input.read(
            &input_buffer,
            line_mode,
        ) catch |input_error| return mapInputError(
            input_error,
            failure,
        );
        const chunk = chunk_optional orelse break;
        var outgoing: std.ArrayList(u8) = .empty;
        defer outgoing.deinit(ctx.allocator);
        try outgoing.appendSlice(ctx.allocator, chunk);
        if (line_mode) {
            try outgoing.append(ctx.allocator, '\n');
        }
        const encoded = telnet.encodeUserData(
            ctx.allocator,
            outgoing.items,
        ) catch |encode_error| return mapProtocolError(
            encode_error,
            failure,
        );
        defer ctx.allocator.free(encoded);
        try writeAll(client, encoded, failure);
    }
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TELNET output");
        return error.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn drainNetwork(
    ctx: *RunCtx,
    client: anytype,
    decoder: *telnet.Decoder,
    buffer: *[4096]u8,
    failure: ?*Fail,
) TelnetClientError!bool {
    while (true) {
        const read_result = try readTcp(client, buffer, 0, failure);
        switch (read_result) {
            .timeout => return false,
            .ended => return true,
            .data => |data| try processServerBytes(
                ctx,
                client,
                decoder,
                data,
                failure,
            ),
        }
    }
}

fn processServerBytes(
    ctx: *RunCtx,
    client: anytype,
    decoder: *telnet.Decoder,
    data: []const u8,
    failure: ?*Fail,
) TelnetClientError!void {
    var replies: std.ArrayList(u8) = .empty;
    defer replies.deinit(ctx.allocator);
    decoder.process(data, &replies) catch |protocol_error|
        return mapProtocolError(protocol_error, failure);
    if (replies.items.len != 0) {
        try writeAll(client, replies.items, failure);
    }
    if (decoder.ready.items.len != 0) {
        ctx.stdout.writeAll(decoder.ready.items) catch {
            setOperationFailure(failure, "TELNET output");
            return error.Output;
        };
        ctx.stdout.flush() catch {
            setOperationFailure(failure, "TELNET output");
            return error.Output;
        };
        decoder.clearReady();
    }
}

fn writeAll(
    client: anytype,
    bytes: []const u8,
    failure: ?*Fail,
) TelnetClientError!void {
    client.write(bytes) catch |write_error| switch (write_error) {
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

fn readTcp(
    client: anytype,
    buffer: []u8,
    timeout_ms: ?u32,
    failure: ?*Fail,
) TelnetClientError!client_socket.TcpReadResult {
    return client.read(buffer, timeout_ms) catch |read_error|
        switch (read_error) {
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

fn writeScreen(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) TelnetClientError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "TELNET output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TELNET output");
        return error.Output;
    };
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) TelnetClientError {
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

fn mapInputError(
    input_error: anyerror,
    failure: ?*Fail,
) TelnetClientError {
    if (input_error == error.OutOfMemory) return error.OutOfMemory;
    setOperationFailure(failure, "TELNET input");
    return error.Channel;
}

fn mapProtocolError(
    protocol_error: nz_net.err.Error,
    failure: ?*Fail,
) TelnetClientError {
    if (protocol_error == error.OutOfMemory) return error.OutOfMemory;
    setOperationFailure(failure, "TELNET protocol");
    return error.Protocol;
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) TelnetClientError!u16 {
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
) TelnetClientError!?IpAddress {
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
) TelnetClientError!?EthernetAddress {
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
    const meta = tool_schemas.textMetaForTool(99).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 23)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -L|--line-by-line  line by line mode (advanced, default: off)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;

const ScriptedInput = struct {
    chunks: []const []const u8,
    index: usize = 0,

    fn read(
        self: *ScriptedInput,
        _: []u8,
        _: bool,
    ) !?[]const u8 {
        if (self.index >= self.chunks.len) return null;
        const chunk = self.chunks[self.index];
        self.index += 1;
        return chunk;
    }
};

// spec `t099_help_parses`
test "t099_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{} };

    const output = try runTelnetClientWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &input,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "telnet-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--line-by-line") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t099_registry_stdin`
test "t099_registry_stdin" {
    const registry = @import("../registry.zig");
    try std.testing.expect(std.mem.indexOfScalar(
        u32,
        registry.stdinToolIds(),
        99,
    ) != null);
}

// spec `t099_line_by_line_mode`
test "t099_line_by_line_mode" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{ .timeout, .timeout };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{"hello"} };

    _ = try runTelnetClientWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.1", "--line-by-line" },
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, telnet.cmd_dont, telnet.opt_echo,
            0xFF, telnet.cmd_dont, telnet.opt_sga,
        },
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings("hello\r\n", fake.sent.items[1]);
}

// spec `t099_character_mode_default`
test "t099_character_mode_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = &.{
            0xFF, telnet.cmd_will, telnet.opt_echo,
        } },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{"a"} };

    _ = try runTelnetClientWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.1" },
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), fake.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, telnet.cmd_do, telnet.opt_echo,
            0xFF, telnet.cmd_do, telnet.opt_sga,
        },
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings("a", fake.sent.items[1]);
}
