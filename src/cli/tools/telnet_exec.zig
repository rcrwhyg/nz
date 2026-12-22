//! 工具 100：自动登录 TELNET 服务器并依次执行命令。
//!
//! 对照 `spec/netwox/telnet/100.md`、`tools/000100.c` 与 `telnetses.c`：
//! 使用字符协商，登录提示为 login/username、密码提示为 password，
//! shell 提示符为 `[$%#>] $` 结尾；逐命令等待提示符并裁剪命令回显/提示符。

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
/// 登录和每条命令的缺省等待时限。
pub const default_timeout_ms: u32 = 60_000;

/// 工具 100 失败。
pub const TelnetExecError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字、本地绑定或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 或 TELNET 通道失败。
    Channel,
    /// 在时限内未匹配到期望提示符。
    Timeout,
    /// 认证失败、提示符协议不匹配或 TELNET 数据非法。
    Protocol,
    /// 命令输出写入标准输出失败。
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
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
    commands: []const []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const ExpectKind = enum {
    login_name,
    password,
    after_password,
    prompt,
};

const PromptMatch = enum {
    login,
    username,
    password,
    prompt,
    bad_login,
};

const Deadline = std.Io.Clock.Timestamp;

fn ExecSession(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        client: Transport,
        decoder: telnet.Decoder,
        buffer: [4096]u8 = undefined,

        fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            client: Transport,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .client = client,
                .decoder = telnet.Decoder.initClient(allocator),
            };
        }

        fn deinit(self: *@This()) void {
            self.decoder.deinit();
        }

        fn negotiate(self: *@This(), failure: ?*Fail) TelnetExecError!void {
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(self.allocator);
            self.decoder.beginNegotiation(.character, &wire) catch |protocol_error|
                return mapProtocolError(
                    protocol_error,
                    failure,
                );
            try self.sendRaw(wire.items, failure);

            while (self.decoder.state.mode == .none and
                self.decoder.state.insist_count <= telnet.insist_limit)
            {
                const read_result = self.client.read(
                    &self.buffer,
                    null,
                ) catch |read_error| return mapReadError(
                    read_error,
                    failure,
                );
                switch (read_result) {
                    .timeout => break,
                    .ended => {
                        setOperationFailure(
                            failure,
                            "TELNET negotiation",
                        );
                        return error.Channel;
                    },
                    .data => |data| try self.processServerBytes(
                        data,
                        failure,
                    ),
                }
            }
            if (self.decoder.state.mode == .none) {
                wire.clearRetainingCapacity();
                self.decoder.beginNegotiation(.line, &wire) catch |protocol_error|
                    return mapProtocolError(
                        protocol_error,
                        failure,
                    );
                try self.sendRaw(wire.items, failure);
            }
        }

        fn sendLine(
            self: *@This(),
            text: []const u8,
            failure: ?*Fail,
        ) TelnetExecError!void {
            var raw: std.ArrayList(u8) = .empty;
            defer raw.deinit(self.allocator);
            raw.appendSlice(self.allocator, text) catch
                return error.OutOfMemory;
            raw.append(self.allocator, '\n') catch
                return error.OutOfMemory;
            const encoded = telnet.encodeUserData(
                self.allocator,
                raw.items,
            ) catch |protocol_error| return mapProtocolError(
                protocol_error,
                failure,
            );
            defer self.allocator.free(encoded);
            try self.sendRaw(encoded, failure);
        }

        fn sendRaw(
            self: *@This(),
            bytes: []const u8,
            failure: ?*Fail,
        ) TelnetExecError!void {
            self.client.write(bytes) catch |write_error|
                return mapWriteError(write_error, failure);
        }

        fn processServerBytes(
            self: *@This(),
            data: []const u8,
            failure: ?*Fail,
        ) TelnetExecError!void {
            var replies: std.ArrayList(u8) = .empty;
            defer replies.deinit(self.allocator);
            self.decoder.process(data, &replies) catch |protocol_error|
                return mapProtocolError(protocol_error, failure);
            if (replies.items.len != 0) {
                try self.sendRaw(replies.items, failure);
            }
        }

        fn expect(
            self: *@This(),
            deadline: Deadline,
            kind: ExpectKind,
            capture: *std.ArrayList(u8),
            failure: ?*Fail,
        ) TelnetExecError!PromptMatch {
            capture.clearRetainingCapacity();
            if (self.decoder.ready.items.len != 0) {
                capture.appendSlice(
                    self.allocator,
                    self.decoder.ready.items,
                ) catch return error.OutOfMemory;
                self.decoder.clearReady();
            }
            while (true) {
                if (matchPrompt(kind, capture.items)) |matched| {
                    return matched;
                }
                const remaining = remainingTimeout(
                    self.io,
                    deadline,
                ) orelse {
                    setOperationFailure(failure, "TELNET timeout");
                    return error.Timeout;
                };
                const read_result = self.client.read(
                    &self.buffer,
                    remaining,
                ) catch |read_error| return mapReadError(
                    read_error,
                    failure,
                );
                switch (read_result) {
                    .timeout => {
                        setOperationFailure(failure, "TELNET timeout");
                        return error.Timeout;
                    },
                    .ended => {
                        setOperationFailure(
                            failure,
                            "TELNET connection ended",
                        );
                        return error.Channel;
                    },
                    .data => |data| {
                        try self.processServerBytes(data, failure);
                        if (self.decoder.ready.items.len != 0) {
                            capture.appendSlice(
                                self.allocator,
                                self.decoder.ready.items,
                            ) catch return error.OutOfMemory;
                            self.decoder.clearReady();
                        }
                    },
                }
            }
        }
    };
}

/// 默认入口：真实 TCP 客户端。
pub fn runTelnetExec(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetExecError![]u8 {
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
            return execute(ctx, options, &client, failure);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runTelnetExecWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) TelnetExecError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            return execute(ctx, options, client, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) TelnetExecError![]u8 {
    var session = ExecSession(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
    );
    defer session.deinit();
    try session.negotiate(failure);

    var capture: std.ArrayList(u8) = .empty;
    defer capture.deinit(ctx.allocator);
    const login_deadline = makeDeadline(ctx.io, options.timeout_ms);
    _ = try session.expect(
        login_deadline,
        .login_name,
        &capture,
        failure,
    );
    try session.sendLine(options.login, failure);
    _ = try session.expect(
        login_deadline,
        .password,
        &capture,
        failure,
    );
    try session.sendLine(options.password, failure);
    const after_password = try session.expect(
        login_deadline,
        .after_password,
        &capture,
        failure,
    );
    if (after_password != .prompt) {
        setOperationFailure(failure, "TELNET authentication");
        return error.Protocol;
    }

    for (options.commands) |command| {
        const command_deadline = makeDeadline(
            ctx.io,
            options.timeout_ms,
        );
        try session.sendLine(command, failure);
        _ = try session.expect(
            command_deadline,
            .prompt,
            &capture,
            failure,
        );
        const output = commandOutput(capture.items);
        ctx.stdout.writeAll(output) catch {
            setOperationFailure(failure, "TELNET output");
            return error.Output;
        };
        ctx.stdout.flush() catch {
            setOperationFailure(failure, "TELNET output");
            return error.Output;
        };
    }
    try session.sendLine("logout", failure);
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn commandOutput(captured: []const u8) []const u8 {
    var prefix_len = captured.len;
    var found_last = false;
    while (prefix_len > 0) {
        prefix_len -= 1;
        if (captured[prefix_len] == '\n') {
            prefix_len += 1;
            found_last = true;
            break;
        }
    }
    if (!found_last) prefix_len = 0;
    const body = captured[0..prefix_len];
    if (std.mem.indexOfScalar(u8, body, '\n')) |first| {
        return body[first + 1 ..];
    }
    return body;
}

fn matchPrompt(kind: ExpectKind, bytes: []const u8) ?PromptMatch {
    return switch (kind) {
        .login_name => if (endsWithPromptWord(bytes, "login"))
            .login
        else if (endsWithPromptWord(bytes, "username"))
            .username
        else
            null,
        .password => if (endsWithPromptWord(bytes, "password"))
            .password
        else
            null,
        .after_password => if (endsWithShellPrompt(bytes))
            .prompt
        else if (std.ascii.findIgnoreCase(bytes, "login incorrect") != null)
            .bad_login
        else if (endsWithPromptWord(bytes, "login"))
            .login
        else if (endsWithPromptWord(bytes, "username"))
            .username
        else
            null,
        .prompt => if (endsWithShellPrompt(bytes))
            .prompt
        else
            null,
    };
}

fn endsWithPromptWord(bytes: []const u8, word: []const u8) bool {
    var end = bytes.len;
    while (end > 0 and (bytes[end - 1] == ' ' or bytes[end - 1] == ':')) {
        end -= 1;
    }
    if (end < word.len) return false;
    return std.ascii.eqlIgnoreCase(bytes[end - word.len .. end], word);
}

fn endsWithShellPrompt(bytes: []const u8) bool {
    if (bytes.len < 2 or bytes[bytes.len - 1] != ' ') return false;
    return switch (bytes[bytes.len - 2]) {
        '$', '%', '#', '>' => true,
        else => false,
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TelnetExecError!void {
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
) TelnetExecError!ParseOutcome {
    const schema = tool_schemas.tool100Schema();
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
                .login = values.getString('l').?,
                .password = values.getString('w').?,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .commands = values.moreTokens(),
            } };
        },
    }
}

fn makeDeadline(io: std.Io, timeout_ms: u32) Deadline {
    return Deadline.fromNow(io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(@intCast(timeout_ms)),
    });
}

fn remainingTimeout(io: std.Io, deadline: Deadline) ?u32 {
    const remaining = deadline.durationFromNow(io);
    if (remaining.raw.nanoseconds <= 0) return null;
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(
        milliseconds,
        @as(i96, std.math.maxInt(u32)),
    ));
}

fn mapOpenError(
    open_error: nz_net.err.Error,
    failure: ?*Fail,
) TelnetExecError {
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

fn mapWriteError(
    write_error: anyerror,
    failure: ?*Fail,
) TelnetExecError {
    if (write_error == error.OutOfMemory) return error.OutOfMemory;
    if (write_error == error.NotImplemented) {
        setNotImplemented(failure, "TCP send");
        return error.NotImplemented;
    }
    setOperationFailure(failure, "TCP send");
    return error.Channel;
}

fn mapReadError(
    read_error: anyerror,
    failure: ?*Fail,
) TelnetExecError {
    if (read_error == error.OutOfMemory) return error.OutOfMemory;
    if (read_error == error.NotImplemented) {
        setNotImplemented(failure, "TCP receive");
        return error.NotImplemented;
    }
    setOperationFailure(failure, "TCP receive");
    return error.Channel;
}

fn mapProtocolError(
    protocol_error: nz_net.err.Error,
    failure: ?*Fail,
) TelnetExecError {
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
) TelnetExecError!u16 {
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
) TelnetExecError!?IpAddress {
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
) TelnetExecError!?EthernetAddress {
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
    const meta = tool_schemas.textMetaForTool(100).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -l|--login         login name (required)");
    try buf.writeAll("\n  -w|--password      password (required)");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 60000)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 23)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -- cmd1 cmd2 ...    command list (MORE)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;

fn loginEvents() [5]FakeTcpEvent {
    return .{
        .{ .data = &.{
            0xFF, telnet.cmd_will, telnet.opt_echo,
            'l',  'o',             'g',
            'i',  'n',             ':',
            ' ',
        } },
        .{ .data = "Password: " },
        .{ .data = "$ " },
        .{ .data = "whoami\r\nroot\r\n$ " },
        .{ .data = "ls\r\nfile1\r\n$ " },
    };
}

const base_args = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--login",
    "root",
    "--password",
    "pass",
};

// spec `t100_help_parses`
test "t100_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runTelnetExecWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "telnet-exec") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--login") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t100_executes_commands_sequentially`
test "t100_executes_commands_sequentially" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = loginEvents();
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    const args = base_args ++ [_][]const u8{ "--", "whoami", "ls" };

    _ = try runTelnetExecWith(&t.ctx, &args, &fake, null);
    try std.testing.expectEqualStrings(
        "root\r\nfile1\r\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    try std.testing.expectEqualStrings("root\r\n", fake.sent.items[1]);
    try std.testing.expectEqualStrings("pass\r\n", fake.sent.items[2]);
    try std.testing.expectEqualStrings("whoami\r\n", fake.sent.items[3]);
    try std.testing.expectEqualStrings("ls\r\n", fake.sent.items[4]);
    try std.testing.expectEqualStrings("logout\r\n", fake.sent.items[5]);
}

// spec `t100_login_then_logout`
test "t100_login_then_logout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = &.{
            0xFF, telnet.cmd_will, telnet.opt_echo,
            'u',  's',             'e',
            'r',  'n',             'a',
            'm',  'e',             ':',
            ' ',
        } },
        .{ .data = "password: " },
        .{ .data = "root@host# " },
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();

    _ = try runTelnetExecWith(&t.ctx, &base_args, &fake, null);
    try std.testing.expectEqual(@as(usize, 4), fake.sent.items.len);
    try std.testing.expectEqualStrings("root\r\n", fake.sent.items[1]);
    try std.testing.expectEqualStrings("pass\r\n", fake.sent.items[2]);
    try std.testing.expectEqualStrings("logout\r\n", fake.sent.items[3]);
}

// spec `t100_timeout_default_60000`
test "t100_timeout_default_60000" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &base_args, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expectEqual(
            @as(u32, 60_000),
            options.timeout_ms,
        ),
    }
}

test "t100_timeout_returns_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = &.{
            0xFF, telnet.cmd_will, telnet.opt_echo,
            'l',  'o',             'g',
            'i',  'n',             ':',
            ' ',
        } },
        .timeout,
    };
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        TelnetExecError.Timeout,
        runTelnetExecWith(&t.ctx, &base_args, &fake, &failure),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "TELNET timeout") != null);
}
