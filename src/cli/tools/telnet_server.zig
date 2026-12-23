//! 工具 170：TELNET 多客户服务端。
//!
//! 对照 `spec/netwox/telnet/170.md`、`tools/000170.c` 与
//! `telnetserver.c`：TCP mulser 缺省 23，可选登录/密码、客户端过滤、
//! 字符/行协商；登录后提供简化 shell，按行执行命令直到 exit/logout。

const std = @import("std");
const builtin = @import("builtin");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;
const telnet = nz_net.net.telnet;

/// TELNET 服务端缺省监听端口。
pub const default_port: u16 = 23;
/// 单次会话读取缺省等待时限。
pub const default_timeout_ms: u32 = 180_000;

/// 工具 170 失败。
pub const TelnetServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或会话通道失败。
    Channel,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
    line_by_line: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const Deadline = std.Io.Clock.Timestamp;

const RealRunner = struct {
    io: std.Io,

    fn run(
        self: *RealRunner,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) ![]u8 {
        const argv: []const []const u8 = if (builtin.target.os.tag == .windows)
            &.{ "cmd.exe", "/C", command }
        else
            &.{ "/bin/sh", "-c", command };
        const result = try std.process.run(allocator, self.io, .{
            .argv = argv,
        });
        allocator.free(result.stderr);
        return result.stdout;
    }
};

fn ServerSession(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        client: Transport,
        decoder: telnet.Decoder,
        pending: std.ArrayList(u8) = .empty,
        buffer: [4096]u8 = undefined,
        timeout_ms: u32 = default_timeout_ms,

        fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            client: Transport,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .client = client,
                .decoder = telnet.Decoder.initServer(allocator),
            };
        }

        fn deinit(self: *@This()) void {
            self.decoder.deinit();
            self.pending.deinit(self.allocator);
            self.pending = .empty;
        }

        fn negotiate(
            self: *@This(),
            wanted: telnet.Mode,
            failure: ?*Fail,
        ) TelnetServerError!void {
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(self.allocator);
            self.decoder.beginNegotiation(wanted, &wire) catch |protocol_error|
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
                    .ended => return,
                    .data => |data| try self.processInput(data, failure),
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

        fn sendRaw(
            self: *@This(),
            bytes: []const u8,
            failure: ?*Fail,
        ) TelnetServerError!void {
            self.client.write(bytes) catch |write_error|
                return mapWriteError(write_error, failure);
        }

        fn sendText(
            self: *@This(),
            text: []const u8,
            failure: ?*Fail,
        ) TelnetServerError!void {
            const encoded = telnet.encodeUserData(
                self.allocator,
                text,
            ) catch |protocol_error| return mapProtocolError(
                protocol_error,
                failure,
            );
            defer self.allocator.free(encoded);
            try self.sendRaw(encoded, failure);
        }

        fn processInput(
            self: *@This(),
            data: []const u8,
            failure: ?*Fail,
        ) TelnetServerError!void {
            var replies: std.ArrayList(u8) = .empty;
            defer replies.deinit(self.allocator);
            self.decoder.process(data, &replies) catch |protocol_error|
                return mapProtocolError(protocol_error, failure);
            if (replies.items.len != 0) {
                try self.sendRaw(replies.items, failure);
            }
            try self.absorbReady();
        }

        fn absorbReady(self: *@This()) TelnetServerError!void {
            if (self.decoder.ready.items.len == 0) return;
            self.pending.appendSlice(
                self.allocator,
                self.decoder.ready.items,
            ) catch return error.OutOfMemory;
            self.decoder.clearReady();
        }

        fn readLine(
            self: *@This(),
            echo: bool,
            failure: ?*Fail,
        ) TelnetServerError!?[]u8 {
            var line: std.ArrayList(u8) = .empty;
            errdefer line.deinit(self.allocator);
            self.decoder.state.server.ctrl_d = false;
            const deadline = makeDeadline(self.io, self.timeout_ms);
            while (true) {
                if (self.decoder.state.mode == .line) {
                    if (findLineEnd(self.pending.items)) |end_index| {
                        line.appendSlice(
                            self.allocator,
                            self.pending.items[0..end_index],
                        ) catch return error.OutOfMemory;
                        var consume = end_index + 1;
                        if (self.pending.items[end_index] == '\r' and
                            consume < self.pending.items.len and
                            self.pending.items[consume] == '\n')
                        {
                            consume += 1;
                        }
                        self.consumePending(consume);
                        return line.toOwnedSlice(self.allocator) catch
                            return error.OutOfMemory;
                    }
                    if (self.pending.items.len != 0) {
                        line.appendSlice(
                            self.allocator,
                            self.pending.items,
                        ) catch return error.OutOfMemory;
                        self.pending.clearRetainingCapacity();
                    }
                } else {
                    while (self.pending.items.len != 0) {
                        const byte = self.pending.items[0];
                        self.consumePending(1);
                        if (byte == '\r' or byte == '\n') {
                            if (byte == '\r' and self.pending.items.len != 0 and
                                self.pending.items[0] == '\n')
                            {
                                self.consumePending(1);
                            }
                            try self.sendText("\r\n", failure);
                            return line.toOwnedSlice(self.allocator) catch
                                return error.OutOfMemory;
                        }
                        if (byte == 0x08 or byte == 0x7F) {
                            if (line.items.len != 0) {
                                _ = line.pop();
                                if (echo) try self.sendText("\x08 \x08", failure);
                            }
                            continue;
                        }
                        line.append(self.allocator, byte) catch
                            return error.OutOfMemory;
                        if (echo) {
                            const echoed = [_]u8{byte};
                            try self.sendText(&echoed, failure);
                        }
                    }
                }

                const remaining = remainingTimeout(
                    self.io,
                    deadline,
                ) orelse {
                    try self.sendText("Timeout\n", failure);
                    return null;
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
                        try self.sendText("Timeout\n", failure);
                        return null;
                    },
                    .ended => return null,
                    .data => |data| {
                        try self.processInput(data, failure);
                        if (self.decoder.state.server.ctrl_d) return null;
                    },
                }
            }
        }

        fn consumePending(self: *@This(), count: usize) void {
            if (count >= self.pending.items.len) {
                self.pending.clearRetainingCapacity();
                return;
            }
            const remaining = self.pending.items.len - count;
            std.mem.copyForwards(
                u8,
                self.pending.items[0..remaining],
                self.pending.items[count..],
            );
            self.pending.shrinkRetainingCapacity(remaining);
        }
    };
}

/// 默认入口：真实 TCP 多客户监听。
pub fn runTelnetServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetServerError![]u8 {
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
            var runner = RealRunner{ .io = ctx.io };
            try serve(ctx, options, &listener, &runner, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 TCP 服务端与命令执行器运行（测试/回放）。
pub fn runTelnetServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    runner: anytype,
    failure: ?*Fail,
) TelnetServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, runner, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    runner: anytype,
    failure: ?*Fail,
) TelnetServerError!void {
    while (true) {
        var client = listener.accept() catch |accept_error| switch (accept_error) {
            error.DataEnded => break,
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
        try serveClient(ctx, options, &client, runner, failure);
    }
}

fn serveClient(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    runner: anytype,
    failure: ?*Fail,
) TelnetServerError!void {
    var session = ServerSession(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
    );
    defer session.deinit();
    session.timeout_ms = options.timeout_ms;
    const wanted: telnet.Mode = if (options.line_by_line)
        .line
    else
        .character;
    try session.negotiate(wanted, failure);

    const remote_ip = client.remoteIp() orelse {
        setOperationFailure(failure, "TELNET remote address");
        return error.Channel;
    };
    const remote_text = remote_ip.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(remote_text);

    if (options.allowed_clients) |*allowed| {
        if (!allowed.contains(remote_ip)) {
            var message = memfmt.Buf.init(ctx.allocator);
            defer message.deinit();
            try message.print(
                "IP address {s} is not allowed\n",
                .{remote_text},
            );
            try session.sendText(message.slice(), failure);
            return;
        }
    }
    var welcome = memfmt.Buf.init(ctx.allocator);
    defer welcome.deinit();
    try welcome.print("Welcome {s}\n", .{remote_text});
    try session.sendText(welcome.slice(), failure);

    if (options.login.len != 0) {
        try session.sendText("Login: ", failure);
        const login_line = (try session.readLine(true, failure)) orelse return;
        defer ctx.allocator.free(login_line);
        if (!std.mem.eql(u8, login_line, options.login)) {
            try session.sendText("Login incorrect\n", failure);
            return;
        }
    }
    if (options.password.len != 0) {
        try session.sendText("Password: ", failure);
        const password_line = (try session.readLine(false, failure)) orelse
            return;
        defer ctx.allocator.free(password_line);
        if (!std.mem.eql(u8, password_line, options.password)) {
            try session.sendText("Login incorrect\n", failure);
            return;
        }
    }
    try session.sendText(
        "\nYou can enter a command.\n" ++
            "Examples: /bin/ls, /bin/sh -c \"pwd;ls\", cmd /c dir c:, /bin/bash -i\n" ++
            "Note: full path has to be specified\n" ++
            "Note: cannot use 'prog1 | prog2', 'program > file' or 'program < file'\n",
        failure,
    );

    while (true) {
        try session.sendText("$ ", failure);
        const line = (try session.readLine(true, failure)) orelse break;
        defer ctx.allocator.free(line);
        if (std.mem.eql(u8, line, "exit") or
            std.mem.eql(u8, line, "logout"))
        {
            break;
        }
        if (line.len == 0) continue;
        const output = runner.run(ctx.allocator, line) catch |run_error| {
            if (run_error == error.OutOfMemory) return error.OutOfMemory;
            try session.sendText("Could not run this command\n", failure);
            continue;
        };
        defer ctx.allocator.free(output);
        try session.sendText(output, failure);
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TelnetServerError!void {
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetServerError!ParseOutcome {
    const schema = tool_schemas.tool170Schema();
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
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_port,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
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
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(ctx.allocator, text) catch |set_error|
                    switch (set_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            setInvalid(failure, "allowed-clients", text);
                            return error.Parse;
                        },
                    };
                break :blk set;
            } else null;
            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .login = values.getString('l') orelse "",
                .password = values.getString('w') orelse "",
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
                .line_by_line = values.getBool('L') orelse false,
            } };
        },
    }
}

fn findLineEnd(bytes: []const u8) ?usize {
    for (bytes, 0..) |byte, index| {
        if (byte == '\r' or byte == '\n') return index;
    }
    return null;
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
) TelnetServerError {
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
            setOperationFailure(failure, "TCP TELNET server");
            return error.Channel;
        },
    };
}

fn mapWriteError(
    write_error: anyerror,
    failure: ?*Fail,
) TelnetServerError {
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
) TelnetServerError {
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
) TelnetServerError {
    if (protocol_error == error.OutOfMemory) return error.OutOfMemory;
    setOperationFailure(failure, "TELNET protocol");
    return error.Channel;
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) TelnetServerError!u16 {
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
) TelnetServerError!?IpAddress {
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
) TelnetServerError!?EthernetAddress {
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
    const meta = tool_schemas.textMetaForTool(170).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 23)");
    try buf.writeAll("\n  -l|--login         login needed to access");
    try buf.writeAll("\n  -w|--password      password needed to access");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (advanced, default: 180000)",
    );
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced, default: all)",
    );
    try buf.writeAll("\n  -L|--line-by-line  line by line mode (advanced, default: off)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -t|--iptype        IP type when src-ip unset (advanced, default: ip4)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;
const FakeTcpServer = nz_net.net.sock.FakeTcpServer;

const FakeRunner = struct {
    allocator: std.mem.Allocator,
    commands: std.ArrayList([]u8) = .empty,

    fn deinit(self: *FakeRunner) void {
        for (self.commands.items) |command| self.allocator.free(command);
        self.commands.deinit(self.allocator);
    }

    fn run(
        self: *FakeRunner,
        allocator: std.mem.Allocator,
        command: []const u8,
    ) ![]u8 {
        const copy = allocator.dupe(u8, command) catch
            return error.OutOfMemory;
        self.commands.append(self.allocator, copy) catch {
            allocator.free(copy);
            return error.OutOfMemory;
        };
        return allocator.print("ran:{s}\n", .{command});
    }
};

fn setClientPeer(
    client: *FakeTcpClient,
    text: []const u8,
) !void {
    client.peer_ip = try IpAddress.parse(text);
}

fn joinSent(allocator: std.mem.Allocator, client: *FakeTcpClient) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (client.sent.items) |part| try out.appendSlice(allocator, part);
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

// spec `t170_help_parses`
test "t170_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeTcpServer.init(&.{});
    var runner = FakeRunner{ .allocator = t.ctx.allocator };
    defer runner.deinit();

    const output = try runTelnetServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &runner,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "telnet-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--line-by-line") != null);
}

// spec `t170_serve_mulser`
test "t170_serve_mulser" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events1 = [_]FakeTcpEvent{.{
        .data = &.{
            0xFF, telnet.cmd_do, telnet.opt_echo,
            0xFF, telnet.cmd_do, telnet.opt_sga,
            'e',  'x',           'i',
            't',  '\r',          '\n',
        },
    }};
    const events2 = [_]FakeTcpEvent{.{
        .data = &.{
            0xFF, telnet.cmd_do, telnet.opt_echo,
            0xFF, telnet.cmd_do, telnet.opt_sga,
            'w',  'h',           'o',
            'a',  'm',           'i',
            '\r', '\n',          'e',
            'x',  'i',           't',
            '\r', '\n',
        },
    }};
    var client1 = FakeTcpClient.init(t.ctx.allocator, &events1);
    defer client1.deinit();
    try setClientPeer(&client1, "192.0.2.10");
    var client2 = FakeTcpClient.init(t.ctx.allocator, &events2);
    defer client2.deinit();
    try setClientPeer(&client2, "192.0.2.11");
    const connections = [_]*FakeTcpClient{ &client1, &client2 };
    var listener = FakeTcpServer.init(connections[0..]);
    var runner = FakeRunner{ .allocator = t.ctx.allocator };
    defer runner.deinit();

    _ = try runTelnetServerWith(&t.ctx, &.{}, &listener, &runner, null);
    const sent1 = try joinSent(t.ctx.allocator, &client1);
    const sent2 = try joinSent(t.ctx.allocator, &client2);
    try std.testing.expect(std.mem.indexOf(u8, sent1, "Welcome 192.0.2.10\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sent2, "Welcome 192.0.2.11\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sent2, "ran:whoami\r\n") != null);
    try std.testing.expectEqual(@as(usize, 1), runner.commands.items.len);
    try std.testing.expectEqualStrings("whoami", runner.commands.items[0]);
}

// spec `t170_ctrl_d_ends_session`
test "t170_ctrl_d_ends_session" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{
        .{ .data = &.{
            0xFF, telnet.cmd_do, telnet.opt_echo,
            0xFF, telnet.cmd_do, telnet.opt_sga,
        } },
        .{ .data = &.{0x04} },
    };
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    try setClientPeer(&client, "192.0.2.10");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var runner = FakeRunner{ .allocator = t.ctx.allocator };
    defer runner.deinit();

    _ = try runTelnetServerWith(&t.ctx, &.{}, &listener, &runner, null);
    const sent = try joinSent(t.ctx.allocator, &client);
    try std.testing.expect(std.mem.indexOf(
        u8,
        sent,
        "Welcome 192.0.2.10\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, sent, "$ ") != null);
    try std.testing.expectEqual(@as(usize, 0), runner.commands.items.len);
}

// spec `t170_allowed_clients_reject`
test "t170_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{
        .data = &.{
            0xFF, telnet.cmd_do, telnet.opt_echo,
            0xFF, telnet.cmd_do, telnet.opt_sga,
        },
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    try setClientPeer(&client, "192.0.2.10");
    const connections = [_]*FakeTcpClient{&client};
    var listener = FakeTcpServer.init(connections[0..]);
    var runner = FakeRunner{ .allocator = t.ctx.allocator };
    defer runner.deinit();

    _ = try runTelnetServerWith(
        &t.ctx,
        &.{ "--allowed-clients", "192.0.2.11" },
        &listener,
        &runner,
        null,
    );
    const sent = try joinSent(t.ctx.allocator, &client);
    try std.testing.expect(std.mem.indexOf(
        u8,
        sent,
        "IP address 192.0.2.10 is not allowed\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, sent, "Welcome") == null);
}

// spec `t170_timeout_180000`
test "t170_timeout_180000" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expectEqual(
            @as(u32, 180_000),
            options.timeout_ms,
        ),
    }
}
