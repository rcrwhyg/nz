//! SNMP 客户工具共用的套接字参数、公共选项与错误映射。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const snmp = nz_net.net.snmp;
const asn1 = nz_net.dat.asn1;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;

/// SNMP 客户工具失败集合。
pub const Error = snmp.Error || error{
    /// 命令行参数非法。
    Parse,
};

/// UDP 客户端连接参数（SNMP 默认端口 161）。
pub const ClientOptions = struct {
    /// 远端 SNMP 代理地址。
    destination_ip: IpAddress,
    /// 远端 UDP 端口。
    destination_port: u16,
    /// 可选本地绑定地址。
    source_ip: ?IpAddress,
    /// 可选本地绑定端口。
    source_port: u16,
    /// 虚拟通道设备名。
    device: ?[]const u8,
    /// 虚拟通道本地 Ethernet 地址。
    source_ethernet: ?EthernetAddress,
    /// 虚拟通道目的 Ethernet 地址。
    destination_ethernet: ?EthernetAddress,
    /// IPv4 选项。
    ip4_options: []const u8,
    /// IPv6 扩展。
    ip6_extensions: []const u8,
};

/// 解析 UDP 客户端公共参数。
pub fn parseClientOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!ClientOptions {
    return parseClientOptionsPort(
        values,
        snmp.default_port,
        failure,
    );
}

/// 按指定默认目的端口解析 UDP 客户端公共参数（Trap 类使用 162）。
pub fn parseClientOptionsPort(
    values: *const ParsedArgs,
    default_destination_port: u16,
    failure: ?*Fail,
) Error!ClientOptions {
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
            default_destination_port,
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
    };
}

/// 解析必填 OID 选项。
pub fn parseOidOption(
    allocator: std.mem.Allocator,
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) Error!asn1.Oid {
    const text = values.getString(key).?;
    return asn1.Oid.parse(allocator, text) catch |oid_error|
        switch (oid_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setInvalid(failure, field, text);
                return error.Parse;
            },
        };
}

/// 解析 netwox `--oidtype` / `--oidvalue` 类型化值。
pub fn parseTypedValue(
    allocator: std.mem.Allocator,
    values: *const ParsedArgs,
    type_key: u8,
    type_field: []const u8,
    value_key: u8,
    value_field: []const u8,
    failure: ?*Fail,
) Error!asn1.OwnedValue {
    const type_text = values.getString(type_key).?;
    if (type_text.len != 1 or !asn1.isValueType(type_text[0])) {
        setInvalid(failure, type_field, type_text);
        return error.Parse;
    }
    const value_text = values.getString(value_key).?;
    return asn1.encodeValue(allocator, type_text[0], value_text) catch |encode_error|
        switch (encode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setInvalid(failure, value_field, value_text);
                return error.Parse;
            },
        };
}

/// 解析 SNMP 公共参数。
pub fn parseSnmpConfig(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!snmp.Config {
    const version_raw = values.getU32('v') orelse 1;
    const version = snmp.Version.fromArg(version_raw) orelse {
        setInvalid(failure, "version", "expected 1, 2 or 3");
        return error.Parse;
    };
    const md5_auth = values.getBool('m') orelse true;
    const password = values.getString('w') orelse "";
    if (version == .v3 and md5_auth and password.len == 0) {
        setInvalid(
            failure,
            "password",
            "required when SNMPv3 MD5 authentication is enabled",
        );
        return error.Parse;
    }
    return .{
        .version = version,
        .community = values.getString('c') orelse snmp.default_community,
        .md5_auth = md5_auth,
        .username = values.getString('u') orelse "",
        .password = password,
        .authoritative_engine_id = values.getString('A') orelse "",
        .authoritative_engine_boots = values.getU32('B') orelse 0,
        .authoritative_engine_time = values.getU32('M') orelse 0,
        .context_engine_id = values.getString('C') orelse "",
        .context_name = values.getString('N') orelse "",
        .timeout_ms = values.getU32('T') orelse snmp.default_timeout_ms,
        .display = values.getBool('y') orelse false,
    };
}

/// 校验当前真实套接字切片支持的连接选项。
pub fn ensureTransportSupported(
    options: ClientOptions,
    failure: ?*Fail,
) Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual SNMP client");
        return error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "SNMP IP options");
        return error.NotImplemented;
    }
}

/// 打开真实 UDP 客户端。
pub fn openUdp(
    ctx: *RunCtx,
    options: ClientOptions,
    failure: ?*Fail,
) Error!client_socket.UdpClient {
    return client_socket.openUdpClient(
        ctx.io,
        buildSockInfo(options),
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "SNMP endpoint", "invalid");
            return error.Parse;
        },
        error.NotImplemented => {
            setNotImplemented(failure, "SNMP UDP client");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "SNMP UDP client");
            return error.Channel;
        },
    };
}

fn buildSockInfo(options: ClientOptions) SockInfo {
    return .{
        .socket_type = .udp_client,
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

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) Error!u16 {
    if (!values.isset(key)) return default_port;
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
) Error!?IpAddress {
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
) Error!?EthernetAddress {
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

/// 记录参数非法。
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

/// 记录未实现能力。
pub fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

/// 记录操作失败。
pub fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
