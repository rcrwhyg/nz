//! 工具 198：通过 SMB/CIFS IPC$ 列举服务器共享（smb-shares）。
//!
//! 对照 `spec/netwox/smb/198.md`、`tools/000198.c` 与
//! `modules/smb/smbcli.c`：连接 TCP/139（由 `--dst-port` 可改为裸 SMB
//! 端口，如 445），完成 NetBIOS、SMBv1 协商、会话认证、IPC$ 树连接和
//! Transaction NetShareEnum，按原版块格式输出共享信息。测试注入假 SMB
//! 会话，不访问网络。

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
const smb = nz_net.net.smb;

/// SMB 会话服务缺省 TCP 端口。
pub const default_port: u16 = 139;
/// SMB 查询与等待响应缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 60_000;

const windows_epoch_offset: u64 = 116_444_736_000_000_000;

/// 工具 198 失败。
pub const SmbSharesError = smb.Error || error{
    /// 参数解析失败。
    Parse,
    /// 共享列表输出失败。
    Output,
};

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
    user: []const u8,
    password: []const u8,
    auth_version: smb.AuthVersion,
    timeout_ms: u32,
    verbose: bool,
    debug: bool,
    netbios_name: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbShares(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            var transport = try openClient(
                ctx.io,
                buildSockInfo(options),
                failure,
            );
            defer transport.close();
            var session = TcpSmbSession{
                .ctx = ctx,
                .transport = &transport,
            };
            return execute(ctx, options, &session, failure);
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbSharesWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            return execute(ctx, options, session, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    failure: ?*Fail,
) SmbSharesError![]u8 {
    const config = buildConfig(ctx, options);
    session.begin(config) catch |session_error| {
        return failSmb(session_error, failure, "SMB session");
    };
    const shares = session.listShares(ctx.allocator) catch |session_error| {
        return failSmb(session_error, failure, "SMB shares");
    };
    defer smb.freeShares(ctx.allocator, shares);

    for (shares) |share| {
        ctx.stdout.print(
            "share={s}\ncomment={s}\nsharetype={d}\n\n",
            .{ share.name, share.comment, share.share_type },
        ) catch {
            setOperationFailure(failure, "SMB output");
            return SmbSharesError.Output;
        };
    }
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "SMB output");
        return SmbSharesError.Output;
    };
    session.end() catch |session_error| {
        return failSmb(session_error, failure, "SMB disconnect");
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "SMB output");
        return SmbSharesError.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn buildConfig(ctx: *RunCtx, options: Options) smb.Config {
    return .{
        .server_ip = options.destination_ip,
        .is_naked = options.destination_port != default_port,
        .is_ipc = true,
        .netbios_name = options.netbios_name,
        .share = "",
        .user = options.user,
        .password = options.password,
        .auth_version = options.auth_version,
        .timeout_ms = options.timeout_ms,
        .verbose = options.verbose,
        .debug = options.debug,
        .trace = if (options.verbose or options.debug) ctx.stdout else null,
        .ntlmv2_timestamp = ntlmV2Timestamp(ctx.io),
        .ntlmv2_client_challenge = randomChallenge(ctx.io),
    };
}

fn ntlmV2Timestamp(io: std.Io) u64 {
    const unix_nanoseconds = std.Io.Timestamp.now(io, .real).nanoseconds;
    if (unix_nanoseconds <= 0) return windows_epoch_offset;
    const hundred_nanoseconds: u64 = @intCast(
        @divTrunc(unix_nanoseconds, 100),
    );
    return std.math.add(
        u64,
        windows_epoch_offset,
        hundred_nanoseconds,
    ) catch std.math.maxInt(u64);
}

fn randomChallenge(io: std.Io) [8]u8 {
    var challenge: [8]u8 = undefined;
    io.random(&challenge);
    return challenge;
}

fn nextProcessId(io: std.Io) u32 {
    var bytes: [2]u8 = undefined;
    io.random(&bytes);
    return 1 + @as(u32, std.mem.readInt(u16, &bytes, .big)) %
        std.math.maxInt(u16);
}

const TcpSmbSession = struct {
    ctx: *RunCtx,
    transport: *client_socket.TcpClient,
    client: ?smb.Client = null,

    fn begin(self: *TcpSmbSession, config: smb.Config) smb.Error!void {
        self.client = smb.Client.init(
            self.ctx.allocator,
            config,
            nextProcessId(self.ctx.io),
        );
        const client = try self.activeClient();
        return client.begin(self.ctx.io, self.transport);
    }

    fn listShares(
        self: *TcpSmbSession,
        allocator: std.mem.Allocator,
    ) smb.Error![]smb.Share {
        const client = try self.activeClient();
        return client.listShares(self.ctx.io, self.transport, allocator);
    }

    fn end(self: *TcpSmbSession) smb.Error!void {
        const client = try self.activeClient();
        return client.end(self.ctx.io, self.transport);
    }

    fn activeClient(self: *TcpSmbSession) smb.Error!*smb.Client {
        if (self.client) |*client| return client;
        return smb.Error.InvalidParameter;
    }
};

fn openClient(
    io: std.Io,
    info: SockInfo,
    failure: ?*Fail,
) SmbSharesError!client_socket.TcpClient {
    return client_socket.openTcpClient(
        io,
        info,
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return SmbSharesError.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP client");
            return SmbSharesError.NotImplemented;
        },
        else => {
            setOpenFailure(failure, "TCP client socket");
            return SmbSharesError.Channel;
        },
    };
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SmbSharesError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return SmbSharesError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return SmbSharesError.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return SmbSharesError.NotImplemented;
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
) SmbSharesError!ParseOutcome {
    const schema = tool_schemas.tool198Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SmbSharesError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return SmbSharesError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                default_port,
                failure,
            );
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                0,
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
            const destination_ethernet = try parseOptionalEthernet(
                values,
                'e',
                "dst-eth",
                failure,
            );
            const auth_version = try parseAuthVersion(values, failure);

            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = destination_port,
                .source_ip = source_ip,
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .user = values.getString('u') orelse "",
                .password = values.getString('w') orelse "",
                .auth_version = auth_version,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .verbose = values.getBool('V') orelse false,
                .debug = values.getBool('D') orelse false,
                .netbios_name = values.getString('N') orelse "",
            } };
        },
    }
}

fn parseAuthVersion(
    values: *const ParsedArgs,
    failure: ?*Fail,
) SmbSharesError!smb.AuthVersion {
    if (!values.isset('v')) return .unset;
    return switch (values.getU32('v').?) {
        0 => .lm,
        1 => .ntlmv1,
        2 => .ntlmv2,
        3 => .unset,
        else => {
            setInvalid(failure, "authversion", "expected 0-3");
            return SmbSharesError.Parse;
        },
    };
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) SmbSharesError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SmbSharesError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmbSharesError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SmbSharesError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SmbSharesError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SmbSharesError.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn failSmb(
    session_error: smb.Error,
    failure: ?*Fail,
    operation: []const u8,
) SmbSharesError {
    switch (session_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "SMB configuration", "invalid");
            return SmbSharesError.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, "SMB protocol");
            return SmbSharesError.Protocol;
        },
        error.Authentication => {
            setOperationFailure(failure, "SMB authentication");
            return SmbSharesError.Authentication;
        },
        error.Timeout => {
            setOperationFailure(failure, operation);
            return SmbSharesError.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "SMB channel");
            return SmbSharesError.Channel;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "SMB client");
            return SmbSharesError.NotImplemented;
        },
    }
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

fn setOpenFailure(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = null,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(198).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        server IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMB port (advanced, default: 139)");
    try buf.writeAll("\n  -u|--user          username");
    try buf.writeAll("\n  -w|--password      password");
    try buf.writeAll(
        "\n  -v|--authversion   auth version " ++
            "(advanced, 0=Lanman, 1=NTLMv1, 2=NTLMv2, 3=best)",
    );
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll("\n  -V|--verbose       display SMB trace (advanced)");
    try buf.writeAll("\n  -D|--debug         display SMB packets (advanced)");
    try buf.writeAll(
        "\n  -N|--netbiosname   server NetBIOS name (advanced)",
    );
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll(
        "\n  -E|--src-eth       virtual client source Ethernet (advanced)",
    );
    try buf.writeAll(
        "\n  -e|--dst-eth       virtual client destination Ethernet " ++
            "(advanced)",
    );
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");

const SeedShare = struct {
    name: []const u8,
    comment: []const u8,
    share_type: u16,
};

const FakeSmbSession = struct {
    seeds: []const SeedShare = &.{},
    config: ?smb.Config = null,
    ended: bool = false,

    fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    fn listShares(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
    ) smb.Error![]smb.Share {
        const shares = try allocator.alloc(smb.Share, self.seeds.len);
        var completed: usize = 0;
        errdefer {
            for (shares[0..completed]) |share| {
                allocator.free(share.name);
                allocator.free(share.comment);
            }
            allocator.free(shares);
        }
        for (self.seeds, 0..) |seed, index| {
            const name = allocator.dupe(u8, seed.name) catch
                return smb.Error.OutOfMemory;
            const comment = allocator.dupe(u8, seed.comment) catch {
                allocator.free(name);
                return smb.Error.OutOfMemory;
            };
            shares[index] = .{
                .name = name,
                .comment = comment,
                .share_type = seed.share_type,
            };
            completed += 1;
        }
        return shares;
    }

    fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t198_help_parses`
test "t198_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbSharesWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-shares") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--authversion") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") == null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t198_lists_shares_ipc`
test "t198_lists_shares_ipc" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const seeds = [_]SeedShare{
        .{
            .name = "IPC$",
            .comment = "Remote IPC",
            .share_type = 3,
        },
        .{
            .name = "PUBLIC",
            .comment = "Public files",
            .share_type = 0,
        },
    };
    var session = FakeSmbSession{ .seeds = &seeds };

    const output = try runSmbSharesWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-u", "alice",
            "-w", "secret",
            "-v", "1",
            "-T", "1234",
            "-N", "FILESERVER",
            "-V", "-D",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "share=IPC$\n" ++
            "comment=Remote IPC\n" ++
            "sharetype=3\n\n" ++
            "share=PUBLIC\n" ++
            "comment=Public files\n" ++
            "sharetype=0\n\n",
        t.stdoutText(),
    );
    const config = session.config.?;
    try std.testing.expect(
        config.server_ip.eql(try IpAddress.parse("192.0.2.10")),
    );
    try std.testing.expect(config.is_naked);
    try std.testing.expect(config.is_ipc);
    try std.testing.expectEqualStrings("FILESERVER", config.netbios_name);
    try std.testing.expectEqualStrings("", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expectEqual(smb.AuthVersion.ntlmv1, config.auth_version);
    try std.testing.expectEqual(@as(u32, 1234), config.timeout_ms);
    try std.testing.expect(config.verbose);
    try std.testing.expect(config.debug);
    try std.testing.expect(config.trace != null);
    try std.testing.expect(session.ended);
}

// spec `t198_no_share_arg`
test "t198_no_share_arg" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const result = runSmbSharesWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "--share", "DATA" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbSharesError.Parse, result);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}

test "t198_defaults_preserve_c_semantics" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    _ = try runSmbSharesWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10" },
        &session,
        null,
    );
    const config = session.config.?;
    try std.testing.expect(!config.is_naked);
    try std.testing.expect(config.is_ipc);
    try std.testing.expectEqual(smb.AuthVersion.unset, config.auth_version);
    try std.testing.expectEqual(default_timeout_ms, config.timeout_ms);
    try std.testing.expectEqual(@as(usize, 0), config.user.len);
    try std.testing.expectEqual(@as(usize, 0), config.password.len);
    try std.testing.expectEqual(@as(usize, 0), config.netbios_name.len);
    try std.testing.expect(config.trace == null);
    try std.testing.expect(session.ended);
}
