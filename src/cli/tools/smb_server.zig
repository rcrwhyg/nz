//! 工具 217：SMB/CIFS 服务端（smb-server）。
//!
//! 对照 `spec/netwox/smb/217.md`、`tools/000217.c` 与
//! `modules/smb/smbserver.c`：监听 TCP/139 的 NetBIOS 会话或非 139
//! 端口的裸 4 字节长度前缀，按可选 `--allowed-clients` 过滤来源 IP，
//! 并把 `--share` 映射到本地 `--rootdir`。测试注入假 TCP 服务端。

const std = @import("std");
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
const smb_server = nz_net.net.smb_server;

const default_smb_port: u16 = 139;
const default_timeout_ms: u32 = 600_000;
const default_share = "share";

/// 工具 217 失败。
pub const SmbServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟服务端或 IP 选项尚未实现。
    NotImplemented,
    /// TCP 监听、接受连接或会话循环失败。
    Channel,
    /// 服务端输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    share: []const u8,
    rootdir: ?[]const u8,
    user: []const u8,
    password: []const u8,
    timeout_ms: u32,
    allowed_clients: ?IpAddressSet,
    allow_put: bool,
    verbose: bool,
    debug: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 多客户监听。
pub fn runSmbServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var server = client_socket.openTcpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "TCP endpoint", "invalid");
                    return SmbServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "TCP server");
                    return SmbServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "TCP mulser socket", null);
                    return SmbServerError.Channel;
                },
            };
            defer server.close();
            try serve(ctx, options, &server, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 TCP 服务端运行（测试/回放）。
pub fn runSmbServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    failure: ?*Fail,
) SmbServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, server, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SmbServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual TCP server");
        return SmbServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return SmbServerError.NotImplemented;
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
    transport: anytype,
    failure: ?*Fail,
) SmbServerError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    const config = smb_server.Config{
        .share = options.share,
        .rootdir = options.rootdir orelse ".",
        .user = options.user,
        .password = options.password,
        .timeout_ms = options.timeout_ms,
        .allow_put = options.allow_put,
        .verbose = options.verbose,
        .debug = options.debug,
        .is_naked = options.source_port != default_smb_port,
        .trace = ctx.stdout,
        .allowed_clients = allowed_ptr,
    };
    var server = smb_server.Server.init(ctx.allocator, config);
    server.serve(ctx.io, transport) catch |serve_error| switch (serve_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Channel => {
            setOperationFailure(failure, "SMB server");
            return SmbServerError.Channel;
        },
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "SMB server output");
        return SmbServerError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbServerError!ParseOutcome {
    const schema = tool_schemas.tool217Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SmbServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_smb_port,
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
            const address_family: AddressFamily = if (std.mem.eql(
                u8,
                iptype_text,
                "ip4",
            ))
                .ip4
            else if (std.mem.eql(u8, iptype_text, "ip6"))
                .ip6
            else {
                setInvalid(failure, "iptype", iptype_text);
                return SmbServerError.Parse;
            };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(
                    ctx.allocator,
                    text,
                ) catch |set_error| switch (set_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setInvalid(failure, "allowed-clients", text);
                        return SmbServerError.Parse;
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
                .share = values.getString('s') orelse default_share,
                .rootdir = optionalNonEmpty(values.getString('r')),
                .user = values.getString('u') orelse "",
                .password = values.getString('w') orelse "",
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .allowed_clients = allowed_clients,
                .allow_put = values.getBool('U') orelse true,
                .verbose = values.getBool('V') orelse false,
                .debug = values.getBool('D') orelse false,
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) SmbServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SmbServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmbServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SmbServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmbServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SmbServerError.Parse;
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

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(217).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      listening port (advanced, default: 139)");
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll("\n  -s|--share         shared directory name (default: share)");
    try buf.writeAll("\n  -r|--rootdir       local root directory");
    try buf.writeAll("\n  -u|--user          username needed to access");
    try buf.writeAll("\n  -w|--password      password needed to access");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 600000)",
    );
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced)",
    );
    try buf.writeAll("\n  -U|--allow-put     allow put/write on server (default: on)");
    try buf.writeAll("\n  -V|--verbose       display SMB trace");
    try buf.writeAll("\n  -D|--debug         display SMB packets");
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

// spec `t217_help_parses`
test "t217_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var server = FakeTcpServer.init(&.{});

    const output = try runSmbServerWith(
        &t.ctx,
        &.{"--help"},
        &server,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allow-put") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
}

// spec `t217_serve_mulser`
test "t217_serve_mulser" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(t.ctx.allocator);
    try appendNetbiosSessionRequest(&exchange, t.ctx.allocator);
    try appendNegotiateRequest(&exchange, t.ctx.allocator);

    const events = [_]FakeTcpEvent{.{ .data = exchange.items }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var connections = [_]*FakeTcpClient{&client};
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runSmbServerWith(&t.ctx, &.{}, &server, null);
    try std.testing.expectEqual(@as(usize, 2), client.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x82, 0, 0, 0 },
        client.sent.items[0],
    );
    try std.testing.expectEqual(@as(u32, 0), smbStatus(client.sent.items[1]));
    try std.testing.expectEqual(@as(u8, 0x72), client.sent.items[1][8]);
    try std.testing.expect(client.closed);
}

// spec `t217_allow_put_default_on`
test "t217_allow_put_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();

    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(options.allow_put),
    }
    const disabled = try parseOptions(&t.ctx, &.{"+U"}, null);
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(!options.allow_put),
    }
    const enabled = try parseOptions(&t.ctx, &.{"-U"}, null);
    switch (enabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| try std.testing.expect(options.allow_put),
    }
}

// spec `t217_allowed_clients_reject`
test "t217_allowed_clients_reject" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const denied_ip = try IpAddress.parse("192.0.2.10");
    const allowed_ip = try IpAddress.parse("192.0.2.11");
    var denied = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer denied.deinit();
    denied.peer_ip = denied_ip;
    var allowed = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer allowed.deinit();
    allowed.peer_ip = allowed_ip;
    var connections = [_]*FakeTcpClient{ &denied, &allowed };
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runSmbServerWith(
        &t.ctx,
        &.{ "-c", "192.0.2.11" },
        &server,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), denied.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), denied.timeout_requests.items.len);
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        t.stdoutText(),
    );
    try std.testing.expect(allowed.closed);
}

// spec `t217_share_default_share`
test "t217_share_default_share" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(t.ctx.allocator);
    try appendNetbiosSessionRequest(&exchange, t.ctx.allocator);
    try appendNegotiateRequest(&exchange, t.ctx.allocator);
    try appendSessionSetupRequest(&exchange, t.ctx.allocator);
    try appendTreeConnectRequest(
        &exchange,
        t.ctx.allocator,
        "\\\\server\\share",
    );

    const events = [_]FakeTcpEvent{.{ .data = exchange.items }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var connections = [_]*FakeTcpClient{&client};
    var server = FakeTcpServer.init(connections[0..]);

    _ = try runSmbServerWith(&t.ctx, &.{}, &server, null);
    try std.testing.expectEqual(@as(usize, 4), client.sent.items.len);
    const tree_reply = client.sent.items[3];
    try std.testing.expectEqual(@as(u32, 0), smbStatus(tree_reply));
    try std.testing.expectEqual(@as(u16, 2), readU16Le(tree_reply, 4 + 24));
}

test "t217_defaults_and_socket_info" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 139), options.source_port);
            try std.testing.expectEqual(@as(u32, 600_000), options.timeout_ms);
            try std.testing.expectEqualStrings("share", options.share);
            try std.testing.expect(options.rootdir == null);
            try std.testing.expect(options.allowed_clients == null);
            try std.testing.expectEqual(AddressFamily.ip4, options.address_family);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(
                client_socket.SocketType.tcp_mulser,
                info.socket_type,
            );
            try std.testing.expectEqual(
                client_socket.InitMode.real_easy,
                info.init_mode,
            );
            try std.testing.expectEqual(@as(u16, 139), info.local_port);
        },
    }
}

test "t217_rejects_unsupported_transport_and_invalid_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var server = FakeTcpServer.init(&.{});
    var failure: Fail = .none;

    try std.testing.expectError(
        SmbServerError.Parse,
        runSmbServerWith(
            &t.ctx,
            &.{ "-P", "70000" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        SmbServerError.Parse,
        runSmbServerWith(
            &t.ctx,
            &.{ "-t", "ipx" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        SmbServerError.Parse,
        runSmbServerWith(
            &t.ctx,
            &.{ "-c", "not-an-ip" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        SmbServerError.NotImplemented,
        runSmbServerWith(
            &t.ctx,
            &.{ "-d", "eth0" },
            &server,
            &failure,
        ),
    );
    try std.testing.expectError(
        SmbServerError.NotImplemented,
        runSmbServerWith(
            &t.ctx,
            &.{ "-o", "00" },
            &server,
            &failure,
        ),
    );
}

fn appendNetbiosSessionRequest(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
) !void {
    var request: [72]u8 = @splat(0);
    request[0] = 0x81;
    request[3] = 68;
    try output.appendSlice(allocator, &request);
}

fn appendNegotiateRequest(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
) !void {
    const data = [_]u8{ 0x02, 'N', 'T', ' ', 'L', 'M', ' ', '0', '.', '1', '2', 0 };
    try appendSmbRequest(
        output,
        allocator,
        0x72,
        0x0041,
        0,
        0,
        &.{},
        &data,
    );
}

fn appendSessionSetupRequest(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&words, allocator, 0xffff);
    try appendU16Le(&words, allocator, 1);
    try appendU16Le(&words, allocator, 0);
    try appendU32Le(&words, allocator, 1);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try words.appendNTimes(allocator, 0, 4);
    try appendU32Le(&words, allocator, 0x0000_c05c);
    try appendSmbRequest(
        output,
        allocator,
        0x73,
        0x8041,
        0,
        0,
        words.items,
        &.{},
    );
}

fn appendTreeConnectRequest(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    path: []const u8,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 1);

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    try data.append(allocator, 0);
    for (path) |byte| {
        try data.append(allocator, byte);
        try data.append(allocator, 0);
    }
    try data.appendSlice(allocator, &.{ 0, 0, 'A', ':', 0 });
    try appendSmbRequest(
        output,
        allocator,
        0x75,
        0x8041,
        0,
        1,
        words.items,
        data.items,
    );
}

fn appendSmbRequest(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    flags2: u16,
    tree_id: u16,
    user_id: u16,
    words: []const u8,
    data: []const u8,
) !void {
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(allocator);
    try message.appendSlice(allocator, &.{ 0xff, 'S', 'M', 'B' });
    try message.append(allocator, command);
    try appendU32Be(&message, allocator, 0);
    try message.append(allocator, 0x18);
    try appendU16Le(&message, allocator, flags2);
    try appendU16Le(&message, allocator, 0);
    try message.appendNTimes(allocator, 0, 10);
    try appendU16Le(&message, allocator, tree_id);
    try appendU16Le(&message, allocator, 0x1234);
    try appendU16Le(&message, allocator, user_id);
    try appendU16Le(&message, allocator, 0x5678);
    try message.append(allocator, @intCast(words.len / 2));
    try message.appendSlice(allocator, words);
    try appendU16Le(&message, allocator, @intCast(data.len));
    try message.appendSlice(allocator, data);

    try appendU32Be(output, allocator, @intCast(message.items.len));
    try output.appendSlice(allocator, message.items);
}

fn smbStatus(wire_frame: []const u8) u32 {
    return std.mem.readInt(u32, wire_frame[9..13], .big);
}

fn readU16Le(bytes: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, bytes[offset..][0..2], .little);
}

fn appendU16Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u16,
) !void {
    var buffer: [2]u8 = undefined;
    std.mem.writeInt(u16, &buffer, value, .little);
    try list.appendSlice(allocator, &buffer);
}

fn appendU32Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) !void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .little);
    try list.appendSlice(allocator, &buffer);
}

fn appendU32Be(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) !void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .big);
    try list.appendSlice(allocator, &buffer);
}
