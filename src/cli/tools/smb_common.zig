//! SMB/CIFS CLI 工具共用参数、配置与 TCP 会话适配。
//!
//! 对照 `modules/smb/smbcli.{c,h}` 与 `spec/netwox/smb/_common.md`：
//! 集中承载套接字字段、share 模式公共字段、认证版本默认值、NTLMv2
//! 随机挑战/时间戳、SMB 错误映射和真实 `TcpClient` 会话封装，避免
//! SMB 族各工具复制同一套连接与失败处理逻辑。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");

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

/// SMB CLI 工具共用失败集合。
pub const Error = smb.Error || error{
    /// 参数解析失败。
    Parse,
    /// 终端输出失败。
    Output,
};

/// SMB 客户工具共用配置。
pub const Options = struct {
    /// 服务器 IP。
    destination_ip: IpAddress,
    /// 服务器 TCP 端口。
    destination_port: u16,
    /// 可选本地源 IP。
    source_ip: ?IpAddress,
    /// 本地源端口；0 由系统分配。
    source_port: u16,
    /// 可选虚拟网卡。
    device: ?[]const u8,
    /// 可选虚拟源 Ethernet。
    source_ethernet: ?EthernetAddress,
    /// 可选虚拟目的 Ethernet。
    destination_ethernet: ?EthernetAddress,
    /// IPv4 选项（首期仅解析并拒绝）。
    ip4_options: []const u8,
    /// IPv6 扩展头（首期仅解析并拒绝）。
    ip6_extensions: []const u8,
    /// 共享名；IPC 模式下为空。
    share: []const u8,
    /// 用户名。
    user: []const u8,
    /// 密码。
    password: []const u8,
    /// 认证版本；未显式给 `-v` 时为 best。
    auth_version: smb.AuthVersion,
    /// 等待响应毫秒数。
    timeout_ms: u32,
    /// 输出 SMB 阶段跟踪。
    verbose: bool,
    /// 输出 SMB 收发报文。
    debug: bool,
    /// 可选服务器 NetBIOS 名。
    netbios_name: []const u8,
};

/// 解析工具参数并把参数错误统一映射为 `Parse`。
pub fn parseArguments(
    ctx: *RunCtx,
    schema: *const nz_arg.ArgSchema,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Error!nz_arg.ParseOutcome {
    return cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return Error.Parse,
    };
}

/// 从已解析参数提取 SMB 客户共用字段。
pub fn parseOptions(
    values: *const ParsedArgs,
    require_share: bool,
    failure: ?*Fail,
) Error!Options {
    const destination_text = values.getString('i').?;
    const destination_ip = IpAddress.parse(destination_text) catch {
        setInvalid(failure, "dst-ip", destination_text);
        return Error.Parse;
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

    return .{
        .destination_ip = destination_ip,
        .destination_port = destination_port,
        .source_ip = source_ip,
        .source_port = source_port,
        .device = optionalNonEmpty(values.getString('d')),
        .source_ethernet = source_ethernet,
        .destination_ethernet = destination_ethernet,
        .ip4_options = values.getString('o') orelse "",
        .ip6_extensions = values.getString('O') orelse "",
        .share = if (require_share) values.getString('s').? else "",
        .user = values.getString('u') orelse "",
        .password = values.getString('w') orelse "",
        .auth_version = auth_version,
        .timeout_ms = values.getU32('T') orelse default_timeout_ms,
        .verbose = values.getBool('V') orelse false,
        .debug = values.getBool('D') orelse false,
        .netbios_name = values.getString('N') orelse "",
    };
}

/// 拒绝当前 `net/sock` 首期尚不支持的虚拟/本地绑定/IP 选项路径。
pub fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual TCP client");
        return Error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "TCP IP options");
        return Error.NotImplemented;
    }
    if (options.source_ip != null or options.source_port != 0) {
        setNotImplemented(failure, "TCP local binding");
        return Error.NotImplemented;
    }
}

/// 从共用选项构造真实 TCP 客户端描述。
pub fn buildSockInfo(options: Options) SockInfo {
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

/// 打开真实 TCP 客户端并映射传输层失败。
pub fn openClient(
    io: std.Io,
    info: SockInfo,
    failure: ?*Fail,
) Error!client_socket.TcpClient {
    return client_socket.openTcpClient(
        io,
        info,
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TCP endpoint", "invalid");
            return Error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "TCP client");
            return Error.NotImplemented;
        },
        else => {
            setOpenFailure(failure, "TCP client socket");
            return Error.Channel;
        },
    };
}

/// 构造真实 SMB 客户端配置。
pub fn buildConfig(
    ctx: *RunCtx,
    options: Options,
    is_ipc: bool,
) smb.Config {
    return .{
        .server_ip = options.destination_ip,
        .is_naked = options.destination_port != default_port,
        .is_ipc = is_ipc,
        .netbios_name = options.netbios_name,
        .share = options.share,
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

/// 将 SMB 库错误映射为 CLI 结构化失败。
pub fn failSmb(
    session_error: smb.Error,
    failure: ?*Fail,
    operation: []const u8,
) Error {
    switch (session_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "SMB configuration", "invalid");
            return Error.InvalidParameter;
        },
        error.Protocol => {
            setOperationFailure(failure, "SMB protocol");
            return Error.Protocol;
        },
        error.Authentication => {
            setOperationFailure(failure, "SMB authentication");
            return Error.Authentication;
        },
        error.CommandFailed => {
            setOperationFailure(failure, operation);
            return Error.CommandFailed;
        },
        error.Timeout => {
            setOperationFailure(failure, operation);
            return Error.Timeout;
        },
        error.Channel => {
            setOperationFailure(failure, "SMB channel");
            return Error.Channel;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "SMB client");
            return Error.NotImplemented;
        },
    }
}

/// 刷新命令输出并映射写失败。
pub fn flushOutput(ctx: *RunCtx, failure: ?*Fail) Error!void {
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "SMB output");
        return Error.Output;
    };
}

/// 真实 TCP 通道上的 SMB 会话适配器。
pub const TcpSession = struct {
    ctx: *RunCtx,
    transport: *client_socket.TcpClient,
    client: ?smb.Client = null,

    /// 建立 SMB 会话与共享树连接。
    pub fn begin(self: *TcpSession, config: smb.Config) smb.Error!void {
        self.client = smb.Client.init(
            self.ctx.allocator,
            config,
            nextProcessId(self.ctx.io),
        );
        const client = try self.activeClient();
        return client.begin(self.ctx.io, self.transport);
    }

    /// 列举当前 IPC$ 会话共享。
    pub fn listShares(
        self: *TcpSession,
        allocator: std.mem.Allocator,
    ) smb.Error![]smb.Share {
        const client = try self.activeClient();
        return client.listShares(self.ctx.io, self.transport, allocator);
    }

    /// 在当前共享树创建目录。
    pub fn createDirectory(
        self: *TcpSession,
        dirname: []const u8,
    ) smb.Error!void {
        const client = try self.activeClient();
        return client.createDirectory(self.ctx.io, self.transport, dirname);
    }

    /// 断开共享树并注销会话。
    pub fn end(self: *TcpSession) smb.Error!void {
        const client = try self.activeClient();
        return client.end(self.ctx.io, self.transport);
    }

    fn activeClient(self: *TcpSession) smb.Error!*smb.Client {
        if (self.client) |*client| return client;
        return smb.Error.InvalidParameter;
    }
};

/// 记录字段级非法参数。
pub fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

/// 记录尚未实现的传输能力。
pub fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

/// 记录 TCP 打开失败。
pub fn setOpenFailure(failure: ?*Fail, subject: []const u8) void {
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

/// 记录操作失败。
pub fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn parseAuthVersion(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!smb.AuthVersion {
    if (!values.isset('v')) return .unset;
    return switch (values.getU32('v').?) {
        0 => .lm,
        1 => .ntlmv1,
        2 => .ntlmv2,
        3 => .unset,
        else => {
            setInvalid(failure, "authversion", "expected 0-3");
            return Error.Parse;
        },
    };
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) Error!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return Error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return Error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return Error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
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
