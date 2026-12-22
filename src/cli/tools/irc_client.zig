//! 工具 152：交互式 IRC 客户端（irc-client）。
//!
//! 对照 `spec/netwox/irc/152.md`、`tools/000152.c` 与 `modules/irc/`：
//! PASS/NICK/USER 注册后处理服务端 PING 与本地 `/join`、`/part`、普通消息。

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
const irc = nz_net.net.irc;
const network_poll_timeout_ms: u32 = 1;

/// 工具 152 失败。
pub const IrcClientError = irc.Error || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟客户端、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// 标准输出失败。
    Output,
};

const ConnectionOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
};

const Options = struct {
    connection: ConnectionOptions,
    nickname: []const u8,
    username: []const u8,
    password: []const u8,
    realname: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP IRC 客户端与 stdin。
pub fn runIrcClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options.connection, failure);
            var client = try openTcp(ctx, options.connection, failure);
            defer client.close();
            const local_ip = client.localIp() orelse {
                setOperationFailure(failure, "IRC local address");
                return error.Channel;
            };
            const remote_ip = client.remoteIp() orelse
                options.connection.destination_ip;
            var stdin_buffer: [4096]u8 = undefined;
            var input = client_common.LineInput.init(ctx.io, &stdin_buffer);
            try execute(
                ctx,
                options,
                &client,
                local_ip,
                remote_ip,
                &input,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端与键盘输入源运行（测试/回放）。
pub fn runIrcClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    input: anytype,
    failure: ?*Fail,
) IrcClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options.connection, failure);
            const local_ip = client.localIp() orelse {
                setOperationFailure(failure, "IRC local address");
                return error.Channel;
            };
            const remote_ip = client.remoteIp() orelse
                options.connection.destination_ip;
            try execute(
                ctx,
                options,
                client,
                local_ip,
                remote_ip,
                input,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn emptyResult(ctx: *RunCtx) IrcClientError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    local_ip: IpAddress,
    remote_ip: IpAddress,
    input: anytype,
    failure: ?*Fail,
) IrcClientError!void {
    var session = irc.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
    );
    defer session.deinit();
    session.register(
        options.password,
        options.nickname,
        options.username,
        options.realname,
        local_ip,
        remote_ip,
    ) catch |session_error|
        return mapIrcError(session_error, failure, "IRC registration");
    try interactiveLoop(ctx, &session, input, failure);
}

fn interactiveLoop(
    ctx: *RunCtx,
    session: anytype,
    input: anytype,
    failure: ?*Fail,
) IrcClientError!void {
    var channel: ?[]u8 = null;
    defer if (channel) |name| ctx.allocator.free(name);

    while (true) {
        if (try drainNetwork(ctx, session, failure)) break;
        const line_optional = input.read() catch |input_error|
            return mapInputError(input_error, failure);
        const line = line_optional orelse break;
        try handleKeyboardLine(ctx, session, &channel, line, failure);
    }
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "IRC output");
        return error.Output;
    };
}

fn drainNetwork(
    ctx: *RunCtx,
    session: anytype,
    failure: ?*Fail,
) IrcClientError!bool {
    while (true) {
        const event = session.readLine(network_poll_timeout_ms) catch |read_error|
            return mapIrcError(read_error, failure, "IRC receive");
        switch (event) {
            .timeout => return false,
            .ended => return true,
            .line => |line| try handleServerLine(
                ctx,
                session,
                line,
                failure,
            ),
        }
    }
}

fn handleServerLine(
    ctx: *RunCtx,
    session: anytype,
    line: []const u8,
    failure: ?*Fail,
) IrcClientError!void {
    try writeDisplayLine(ctx, line, failure);
    const parsed = irc.parseLine(line) catch |protocol_error|
        return mapIrcError(protocol_error, failure, "IRC protocol");
    switch (parsed.command) {
        .ping => {
            try writeScreen(ctx, "I answered to this ping\n", failure);
            session.pong(parsed.parameters) catch |send_error|
                return mapIrcError(send_error, failure, "IRC send");
        },
        else => {},
    }
}

fn handleKeyboardLine(
    ctx: *RunCtx,
    session: anytype,
    channel: *?[]u8,
    line: []const u8,
    failure: ?*Fail,
) IrcClientError!void {
    if (line.len == 0) {
        try writeScreen(
            ctx,
            "Enter message or command_starting_with_'/. For example :\n" ++
                "\"/join #chan\", \"hello\", \"/part #chan\", \"/quit\"\n",
            failure,
        );
        return;
    }
    if (line[0] == '/') {
        const command_text = line[1..];
        const parsed = irc.parseLine(command_text) catch |protocol_error|
            return mapIrcError(protocol_error, failure, "IRC protocol");
        switch (parsed.command) {
            .join => try replaceChannel(
                ctx,
                channel,
                parsed.parameters,
            ),
            .part => clearChannel(ctx, channel),
            else => {},
        }
        session.sendRaw(command_text) catch |send_error|
            return mapIrcError(send_error, failure, "IRC send");
        return;
    }
    if (channel.*) |name| {
        session.privmsg(name, line) catch |send_error|
            return mapIrcError(send_error, failure, "IRC send");
    } else {
        try writeScreen(
            ctx,
            "You must join a channel with \"/join #chan\" before writing.\n",
            failure,
        );
    }
}

fn replaceChannel(
    ctx: *RunCtx,
    channel: *?[]u8,
    name: []const u8,
) IrcClientError!void {
    clearChannel(ctx, channel);
    if (name.len == 0) return;
    channel.* = ctx.allocator.dupe(u8, name) catch return error.OutOfMemory;
}

fn clearChannel(ctx: *RunCtx, channel: *?[]u8) void {
    if (channel.*) |name| {
        ctx.allocator.free(name);
        channel.* = null;
    }
}

fn writeDisplayLine(
    ctx: *RunCtx,
    line: []const u8,
    failure: ?*Fail,
) IrcClientError!void {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(ctx.allocator);
    for (line) |byte| {
        const printable = (byte >= 0x20 and byte <= 0x7e) or
            byte == '\t' or byte == '\r' or byte == '\n';
        output.append(
            ctx.allocator,
            if (printable) byte else '.',
        ) catch return error.OutOfMemory;
    }
    output.append(ctx.allocator, '\n') catch return error.OutOfMemory;
    ctx.stdout.writeAll(output.items) catch {
        setOperationFailure(failure, "IRC output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "IRC output");
        return error.Output;
    };
}

fn writeScreen(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) IrcClientError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "IRC output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "IRC output");
        return error.Output;
    };
}

fn ensureTransportSupported(
    options: ConnectionOptions,
    failure: ?*Fail,
) IrcClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual IRC client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "IRC IP options");
        return error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "IRC TCP local binding");
        return error.NotImplemented;
    }
}

fn openTcp(
    ctx: *RunCtx,
    options: ConnectionOptions,
    failure: ?*Fail,
) IrcClientError!client_socket.TcpClient {
    const info: SockInfo = .{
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
    return client_socket.openTcpClient(ctx.io, info) catch |open_error|
        switch (open_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidParameter => {
                setInvalid(failure, "IRC endpoint", "invalid");
                return error.Parse;
            },
            error.NotImplemented => {
                setNotImplemented(failure, "IRC TCP client");
                return error.NotImplemented;
            },
            else => {
                setOperationFailure(failure, "IRC TCP client");
                return error.Channel;
            },
        };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcClientError!ParseOutcome {
    const schema = tool_schemas.tool152Schema();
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
            return .{ .options = .{
                .connection = try parseConnectionOptions(values, failure),
                .nickname = values.getString('n').?,
                .username = values.getString('u').?,
                .password = values.getString('w') orelse "",
                .realname = values.getString('r') orelse "",
            } };
        },
    }
}

fn parseConnectionOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) IrcClientError!ConnectionOptions {
    const destination_text = values.getString('i').?;
    const destination_ip = IpAddress.parse(destination_text) catch {
        setInvalid(failure, "dst-ip", destination_text);
        return error.Parse;
    };
    return .{
        .destination_ip = destination_ip,
        .destination_port = try parsePortOption(
            values,
            'p',
            "dst-port",
            irc.default_port,
            failure,
        ),
        .source_ip = try parseOptionalIp(values, 'I', "src-ip", failure),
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
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(152).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        IRC server address (required)");
    try buf.writeAll("\n  -p|--dst-port      IRC server port (advanced, default: 6667)");
    try buf.writeAll("\n  -n|--nickname      nickname (required)");
    try buf.writeAll("\n  -u|--username      username (required)");
    try buf.writeAll("\n  -w|--password      server password");
    try buf.writeAll("\n  -r|--realname      real name");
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

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) IrcClientError!u16 {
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
) IrcClientError!?IpAddress {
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
) IrcClientError!?EthernetAddress {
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

fn mapIrcError(
    value: irc.Error,
    failure: ?*Fail,
    operation: []const u8,
) IrcClientError {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, operation);
            return error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, operation);
            return error.Protocol;
        },
        error.Timeout => {
            setOperationFailure(failure, "IRC timeout");
            return error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, operation);
            return error.Channel;
        },
    };
}

fn mapInputError(input_error: anyerror, failure: ?*Fail) IrcClientError {
    if (input_error == error.OutOfMemory) return error.OutOfMemory;
    setOperationFailure(failure, "IRC input");
    return error.Channel;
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
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;

const ScriptedInput = struct {
    chunks: []const []const u8,
    index: usize = 0,

    fn read(self: *ScriptedInput) !?[]const u8 {
        if (self.index >= self.chunks.len) return null;
        const chunk = self.chunks[self.index];
        self.index += 1;
        return chunk;
    }
};

const base_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--nickname",
    "alice",
    "--username",
    "user",
};

// spec `t152_help_parses`
test "t152_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var input = ScriptedInput{ .chunks = &.{} };

    const output = try runIrcClientWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        &input,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "irc-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--nickname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--username") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--realname") != null);
}

// spec `t152_registry_stdin`
test "t152_registry_stdin" {
    const registry = @import("../registry.zig");
    try std.testing.expect(std.mem.indexOfScalar(
        u32,
        registry.stdinToolIds(),
        152,
    ) != null);
}

// spec `t152_nick_user_registration`
test "t152_nick_user_registration" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.timeout};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    fake.local_ip = try IpAddress.parse("192.0.2.10");
    fake.peer_ip = try IpAddress.parse("192.0.2.20");
    var input = ScriptedInput{ .chunks = &.{} };
    const args = base_arguments ++ [_][]const u8{
        "--password",
        "secret",
        "--realname",
        "Alice A",
    };

    const output = try runIrcClientWith(
        &t.ctx,
        &args,
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "PASS secret\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "NICK alice\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "USER user 192.0.2.10 192.0.2.20 :Alice A\r\n",
        fake.sent.items[2],
    );
}

test "t152_answers_ping" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = ":server PING :token\r\n" },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    fake.local_ip = try IpAddress.parse("192.0.2.10");
    fake.peer_ip = try IpAddress.parse("192.0.2.20");
    var input = ScriptedInput{ .chunks = &.{} };

    _ = try runIrcClientWith(
        &t.ctx,
        &base_arguments,
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqualStrings(
        ":server PING :token\nI answered to this ping\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 3), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "PONG :token\r\n",
        fake.sent.items[2],
    );
}

test "t152_join_privmsg_and_part" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{ .timeout, .timeout, .timeout };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    fake.local_ip = try IpAddress.parse("192.0.2.10");
    fake.peer_ip = try IpAddress.parse("192.0.2.20");
    var input = ScriptedInput{
        .chunks = &.{ "/join #chan", "hello", "/part #chan" },
    };

    _ = try runIrcClientWith(
        &t.ctx,
        &base_arguments,
        &fake,
        &input,
        null,
    );
    try std.testing.expectEqual(@as(usize, 5), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "join #chan\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "PRIVMSG #chan :hello\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "part #chan\r\n",
        fake.sent.items[4],
    );
}
