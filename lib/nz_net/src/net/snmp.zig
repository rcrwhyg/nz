//! SNMPv1/v2c 与 v3 USM/MD5 消息、GET/GETNEXT/SET、Trap 与 Inform。
//!
//! 对照 `spec/netwib/proto-snmp.md`、`modules/snmp/snmpmsg.c`、
//! `snmppdu.c`、`snmpex.c`、`snmp3.c` 与 `snmpmd5.c`。

const std = @import("std");
const hash = @import("../dat/hash.zig");
const err = @import("../err.zig");
const asn1 = @import("../dat/asn1.zig");
const encode = @import("../dat/encode.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

/// SNMP 缺省 UDP 端口。
pub const default_port: u16 = 161;
/// SNMP 缺省等待毫秒数。
pub const default_timeout_ms: u32 = 10_000;
/// SNMPv1/v2c 缺省 community。
pub const default_community = "public";
/// SNMPv2 `sysUpTime.0` OID。
pub const sys_up_time_oid = ".1.3.6.1.2.1.1.3.0";
/// SNMPv2 `snmpTrapOID.0` OID。
pub const snmp_trap_oid = ".1.3.6.1.6.3.1.1.4.1.0";

const snmp3_flag_auth: u8 = 0x01;
const snmp3_flag_priv: u8 = 0x02;
const snmp3_flag_reportable: u8 = 0x04;
const snmp3_security_model_usm: i64 = 3;
const snmp3_default_max_message_size: i64 = 1472;
const snmp3_auth_parameter_len: usize = 12;
const snmp3_password_extension_len: usize = 1_048_576;
const snmp3_engine_id_max_len: usize = 32;

/// SNMP 版本。
pub const Version = enum(u8) {
    v1 = 0,
    v2c = 1,
    v3 = 3,

    /// 从命令行 `--version` 数值解析。
    pub fn fromArg(value: u32) ?Version {
        return switch (value) {
            1 => .v1,
            2 => .v2c,
            3 => .v3,
            else => null,
        };
    }

    /// 版本报文数值。
    pub fn wireValue(self: Version) i64 {
        return @intCast(@backingInt(self));
    }

    /// 从报文版本整数恢复。
    pub fn fromWire(value: i64) ?Version {
        return switch (value) {
            0 => .v1,
            1 => .v2c,
            3 => .v3,
            else => null,
        };
    }
};

/// SNMP 客户端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 参数或报文格式非法。
    InvalidParameter,
    /// 底层 UDP 通道失败。
    Channel,
    /// 在时限内未收到匹配 RESPONSE。
    Timeout,
    /// 应答状态或结构与请求不符。
    Protocol,
    /// 当前切片尚未实现的 SNMP 能力。
    NotImplemented,
    /// display 输出失败。
    Output,
};

/// SNMP 公共配置。
pub const Config = struct {
    /// 协议版本。
    version: Version = .v1,
    /// v1/v2c community。
    community: []const u8 = default_community,
    /// v3 是否启用 MD5 认证；缺省开启。
    md5_auth: bool = true,
    /// v3 用户名。
    username: []const u8 = "",
    /// v3 密码。
    password: []const u8 = "",
    /// v3 authoritative engine ID。
    authoritative_engine_id: []const u8 = "",
    /// v3 authoritative engine boots。
    authoritative_engine_boots: u32 = 0,
    /// v3 authoritative engine time。
    authoritative_engine_time: u32 = 0,
    /// v3 context engine ID。
    context_engine_id: []const u8 = "",
    /// v3 context name。
    context_name: []const u8 = "",
    /// 等待应答毫秒数。
    timeout_ms: u32 = default_timeout_ms,
    /// 是否显示收发报文。
    display: bool = false,
    /// display 输出目标。
    display_writer: ?*std.Io.Writer = null,
    /// 可选固定请求 ID 起点；null 时随机生成。
    request_id_seed: ?u32 = null,
};

/// PDU 类型。
pub const PduType = enum {
    get_request,
    get_next_request,
    response,
    set_request,
    trap,
    get_bulk_request,
    inform_request,
    trap2,
    report,

    /// 线上 context-specific tag。
    pub fn tag(self: PduType) u8 {
        return switch (self) {
            .get_request => 0xA0,
            .get_next_request => 0xA1,
            .response => 0xA2,
            .set_request => 0xA3,
            .trap => 0xA4,
            .get_bulk_request => 0xA5,
            .inform_request => 0xA6,
            .trap2 => 0xA7,
            .report => 0xA8,
        };
    }

    /// 从 tag 恢复 PDU 类型。
    pub fn fromTag(value: u8) ?PduType {
        return switch (value) {
            0xA0 => .get_request,
            0xA1 => .get_next_request,
            0xA2 => .response,
            0xA3 => .set_request,
            0xA4 => .trap,
            0xA5 => .get_bulk_request,
            0xA6 => .inform_request,
            0xA7 => .trap2,
            0xA8 => .report,
            else => null,
        };
    }

    /// 展示名。
    pub fn text(self: PduType) []const u8 {
        return switch (self) {
            .get_request => "getrequest",
            .get_next_request => "getnextrequest",
            .response => "response",
            .set_request => "setrequest",
            .trap => "trap",
            .get_bulk_request => "getbulkrequest",
            .inform_request => "informrequest",
            .trap2 => "trap2",
            .report => "report",
        };
    }
};

/// 解码后的 ASN.1/SNMP 值。
pub const Value = struct {
    /// 单字节 tag。
    tag: u8,
    /// 内容切片（借用应答报文）。
    data: []const u8,
};

/// 解码后的 varbind。
pub const VarBind = struct {
    /// OID；由 `deinit` 释放。
    oid: asn1.Oid,
    /// 值。
    value: Value,
};

/// SNMPv1 Trap PDU 字段。
pub const TrapFields = struct {
    /// 企业 OID。
    enterprise: asn1.Oid,
    /// 发起 Trap 的代理 IPv4 地址。
    agent_address: ip.Ipv4Address,
    /// generic trap 类型。
    trap_type: i64,
    /// enterprise-specific trap 编号。
    specific_trap: i64,
    /// sysUpTime 类时间戳（ticks）。
    timestamp: u64,
};

/// 待编码/发送的 SNMPv1 Trap。
pub const Trap = struct {
    /// 企业 OID。
    enterprise: asn1.Oid,
    /// 发起 Trap 的代理 IPv4 地址。
    agent_address: ip.Ipv4Address,
    /// generic trap 类型。
    trap_type: u32 = 3,
    /// enterprise-specific trap 编号。
    specific_trap: u32 = 0,
    /// sysUpTime 类时间戳（ticks）。
    timestamp: u32,
    /// 唯一 varbind 的 OID。
    oid_name: asn1.Oid,
    /// 唯一 varbind 的值。
    value: Value,
};

/// 待编码/发送的 SNMPv2 Trap2。
pub const Trap2 = struct {
    /// `snmpTrapOID.0` 的值。
    enterprise: asn1.Oid,
    /// `sysUpTime.0` 的 TimeTicks 数值。
    timestamp: u32,
    /// 用户 varbind 的 OID。
    oid_name: asn1.Oid,
    /// 用户 varbind 的值。
    value: Value,
};

/// SNMPv2 Inform 与 Trap2 共用 `snmpTrapOID` + sysUpTime + 用户 varbind 布局。
pub const Inform = Trap2;

/// 解码后的 USM 安全参数；切片借用原始报文。
pub const UsmSecurityParameters = struct {
    /// 权威引擎 ID。
    authoritative_engine_id: []const u8,
    /// 权威引擎启动次数。
    authoritative_engine_boots: i64,
    /// 权威引擎时间。
    authoritative_engine_time: i64,
    /// USM 用户名。
    username: []const u8,
    /// 认证参数（启用 MD5 时为 12 字节）。
    authentication_parameters: []const u8,
    /// 隐私参数；当前切片固定为空。
    privacy_parameters: []const u8,
    /// 认证参数在完整报文中的偏移；无认证参数时为 0。
    authentication_parameters_offset: usize = 0,
};

/// 解码后的 SNMP 消息。
pub const DecodedMessage = struct {
    allocator: std.mem.Allocator,
    version: Version,
    /// v1/v2c community；v3 为空。
    community: []const u8,
    /// v3 global header `msgID`。
    message_id: i64 = 0,
    /// v3 global header `msgMaxSize`。
    max_size: i64 = 0,
    /// v3 global header flags。
    flags: u8 = 0,
    /// v3 global header security model。
    security_model: i64 = 0,
    /// v3 USM 安全参数；非 v3 为 null。
    usm: ?UsmSecurityParameters = null,
    /// v3 scoped PDU context engine ID。
    context_engine_id: []const u8 = &.{},
    /// v3 scoped PDU context name。
    context_name: []const u8 = &.{},
    pdu_type: PduType,
    /// Trap PDU 专有字段；非 Trap 消息为 null。
    trap: ?TrapFields = null,
    request_id: i64,
    error_status: i64,
    error_index: i64,
    varbinds: std.ArrayList(VarBind),

    /// 释放所有 OID 与 varbind 列表。
    pub fn deinit(self: *DecodedMessage) void {
        if (self.trap) |*trap| trap.enterprise.deinit();
        for (self.varbinds.items) |*varbind| varbind.oid.deinit();
        self.varbinds.deinit(self.allocator);
        self.varbinds = .empty;
    }
};

/// GET 成功结果。
pub const GetResult = struct {
    allocator: std.mem.Allocator,
    value_text: []u8,

    /// 释放值文本。
    pub fn deinit(self: *GetResult) void {
        self.allocator.free(self.value_text);
        self.value_text = &.{};
    }
};

/// SET 成功结果，展示语义与 GET 相同。
pub const SetResult = GetResult;

/// GETNEXT 单步结果。
pub const NextResult = struct {
    allocator: std.mem.Allocator,
    /// 响应返回的下一 OID。
    oid: asn1.Oid,
    /// 该 OID 的 synth 展示文本。
    value_text: []u8,

    /// 释放下一 OID 与值文本。
    pub fn deinit(self: *NextResult) void {
        self.oid.deinit();
        self.allocator.free(self.value_text);
        self.value_text = &.{};
    }
};

/// 编码 v1/v2c GETREQUEST。
pub fn encodeGetRequest(
    allocator: std.mem.Allocator,
    config: Config,
    oid: asn1.Oid,
    request_id: i64,
) Error![]u8 {
    return encodeVarbindRequest(
        allocator,
        config,
        .get_request,
        oid,
        .{ .tag = 0x05, .data = &.{} },
        request_id,
    );
}

/// 编码 v1/v2c GETNEXTREQUEST。
pub fn encodeGetNextRequest(
    allocator: std.mem.Allocator,
    config: Config,
    oid: asn1.Oid,
    request_id: i64,
) Error![]u8 {
    return encodeVarbindRequest(
        allocator,
        config,
        .get_next_request,
        oid,
        .{ .tag = 0x05, .data = &.{} },
        request_id,
    );
}

/// 编码 v1/v2c SETREQUEST。
pub fn encodeSetRequest(
    allocator: std.mem.Allocator,
    config: Config,
    oid: asn1.Oid,
    value: Value,
    request_id: i64,
) Error![]u8 {
    return encodeVarbindRequest(
        allocator,
        config,
        .set_request,
        oid,
        value,
        request_id,
    );
}

/// 编码 RESPONSE 消息；供代理/测试与 v3 认证往返使用。
pub fn encodeResponse(
    allocator: std.mem.Allocator,
    config: Config,
    request_id: i64,
    error_status: i64,
    error_index: i64,
    oid: asn1.Oid,
    value: Value,
) Error![]u8 {
    const varbinds = [_]VarBind{.{
        .oid = oid,
        .value = value,
    }};
    return encodeResponseVarbinds(
        allocator,
        config,
        request_id,
        error_status,
        error_index,
        &varbinds,
    );
}

/// 编码带任意 varbind 列表的 RESPONSE 消息。
pub fn encodeResponseVarbinds(
    allocator: std.mem.Allocator,
    config: Config,
    request_id: i64,
    error_status: i64,
    error_index: i64,
    varbinds: []const VarBind,
) Error![]u8 {
    var varbind_list: std.ArrayList(u8) = .empty;
    defer varbind_list.deinit(allocator);
    for (varbinds) |varbind| {
        try appendVarbind(
            allocator,
            &varbind_list,
            varbind.oid,
            varbind.value,
        );
    }
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try appendTlv(allocator, &varlist, 0x30, varbind_list.items);
    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try appendSigned(allocator, &pdu, 0x02, request_id);
    try appendSigned(allocator, &pdu, 0x02, error_status);
    try appendSigned(allocator, &pdu, 0x02, error_index);
    pdu.appendSlice(allocator, varlist.items) catch return error.OutOfMemory;
    return encodeMessageWithPdu(
        allocator,
        config,
        request_id,
        .response,
        pdu.items,
    );
}

/// 编码 SNMPv1 Trap 消息。
pub fn encodeTrap(
    allocator: std.mem.Allocator,
    config: Config,
    trap: Trap,
) Error![]u8 {
    return encodeTrapWithMessageId(
        allocator,
        config,
        config.request_id_seed orelse 1,
        trap,
    );
}

fn encodeTrapWithMessageId(
    allocator: std.mem.Allocator,
    config: Config,
    message_id: i64,
    trap: Trap,
) Error![]u8 {
    var varbind_list: std.ArrayList(u8) = .empty;
    defer varbind_list.deinit(allocator);
    try appendVarbind(
        allocator,
        &varbind_list,
        trap.oid_name,
        trap.value,
    );

    var fields: std.ArrayList(u8) = .empty;
    defer fields.deinit(allocator);
    try appendOid(allocator, &fields, trap.enterprise);
    try appendTlv(
        allocator,
        &fields,
        0x40,
        &trap.agent_address.octets,
    );
    try appendSigned(allocator, &fields, 0x02, trap.trap_type);
    try appendSigned(allocator, &fields, 0x02, trap.specific_trap);
    try appendUnsigned(allocator, &fields, 0x43, trap.timestamp);
    try appendTlv(allocator, &fields, 0x30, varbind_list.items);

    return encodeMessageWithPdu(
        allocator,
        config,
        message_id,
        .trap,
        fields.items,
    );
}

fn encodeMessageWithPdu(
    allocator: std.mem.Allocator,
    config: Config,
    message_id: i64,
    pdu_type: PduType,
    pdu_content: []const u8,
) Error![]u8 {
    if (config.version == .v3) {
        return encodeV3Message(
            allocator,
            config,
            message_id,
            pdu_type,
            pdu_content,
        );
    }

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try appendSigned(
        allocator,
        &content,
        0x02,
        config.version.wireValue(),
    );
    try appendOctetString(allocator, &content, config.community);
    try appendTlv(allocator, &content, pdu_type.tag(), pdu_content);

    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try appendTlv(allocator, &packet, 0x30, content.items);
    return packet.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// 编码 SNMPv2 Trap2 消息（三个 varbind）。
pub fn encodeTrap2(
    allocator: std.mem.Allocator,
    config: Config,
    trap: Trap2,
    request_id: i64,
) Error![]u8 {
    return encodeV2Notification(
        allocator,
        config,
        .trap2,
        trap,
        request_id,
    );
}

/// 编码 SNMPv2 InformRequest 消息（三个 varbind）。
pub fn encodeInformRequest(
    allocator: std.mem.Allocator,
    config: Config,
    inform: Inform,
    request_id: i64,
) Error![]u8 {
    return encodeV2Notification(
        allocator,
        config,
        .inform_request,
        inform,
        request_id,
    );
}

fn encodeV2Notification(
    allocator: std.mem.Allocator,
    config: Config,
    pdu_type: PduType,
    trap: Trap2,
    request_id: i64,
) Error![]u8 {
    if (pdu_type != .trap2 and pdu_type != .inform_request) {
        return error.InvalidParameter;
    }
    var sys_oid = asn1.Oid.parse(allocator, sys_up_time_oid) catch |error_value|
        return mapAsn1Error(error_value);
    defer sys_oid.deinit();
    var trap_oid = asn1.Oid.parse(allocator, snmp_trap_oid) catch |error_value|
        return mapAsn1Error(error_value);
    defer trap_oid.deinit();

    var varbinds: std.ArrayList(u8) = .empty;
    defer varbinds.deinit(allocator);
    try appendVarbindUnsigned(
        allocator,
        &varbinds,
        sys_oid,
        0x43,
        trap.timestamp,
    );
    try appendVarbindOid(
        allocator,
        &varbinds,
        trap_oid,
        trap.enterprise,
    );
    try appendVarbind(
        allocator,
        &varbinds,
        trap.oid_name,
        trap.value,
    );
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try appendTlv(allocator, &varlist, 0x30, varbinds.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try appendSigned(allocator, &pdu, 0x02, request_id);
    try appendSigned(allocator, &pdu, 0x02, 0);
    try appendSigned(allocator, &pdu, 0x02, 0);
    pdu.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    return encodeMessageWithPdu(
        allocator,
        config,
        request_id,
        pdu_type,
        pdu.items,
    );
}

fn encodeVarbindRequest(
    allocator: std.mem.Allocator,
    config: Config,
    pdu_type: PduType,
    oid: asn1.Oid,
    value: Value,
    request_id: i64,
) Error![]u8 {
    if (pdu_type != .get_request and pdu_type != .get_next_request and
        pdu_type != .set_request)
    {
        return error.InvalidParameter;
    }

    var varbind_list: std.ArrayList(u8) = .empty;
    defer varbind_list.deinit(allocator);
    try appendVarbind(
        allocator,
        &varbind_list,
        oid,
        value,
    );
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try appendTlv(allocator, &varlist, 0x30, varbind_list.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try appendSigned(allocator, &pdu, 0x02, request_id);
    try appendSigned(allocator, &pdu, 0x02, 0);
    try appendSigned(allocator, &pdu, 0x02, 0);
    pdu.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    return encodeMessageWithPdu(
        allocator,
        config,
        request_id,
        pdu_type,
        pdu.items,
    );
}

fn appendVarbind(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: asn1.Oid,
    value: Value,
) Error!void {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try appendOid(allocator, &varbind, oid);
    try appendTlv(allocator, &varbind, value.tag, value.data);
    try appendTlv(allocator, out, 0x30, varbind.items);
}

fn appendVarbindUnsigned(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: asn1.Oid,
    tag: u8,
    value: u64,
) Error!void {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try appendOid(allocator, &varbind, oid);
    try appendUnsigned(allocator, &varbind, tag, value);
    try appendTlv(allocator, out, 0x30, varbind.items);
}

fn appendVarbindOid(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: asn1.Oid,
    value_oid: asn1.Oid,
) Error!void {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try appendOid(allocator, &varbind, oid);
    try appendOid(allocator, &varbind, value_oid);
    try appendTlv(allocator, out, 0x30, varbind.items);
}

const V3Security = struct {
    flags: u8,
    engine_id: []const u8,
    engine_boots: i64,
    engine_time: i64,
    username: []const u8,
    auth_params: []const u8,
    privacy_params: []const u8,
    context_engine_id: []const u8,
    context_name: []const u8,
};

fn encodeV3Message(
    allocator: std.mem.Allocator,
    config: Config,
    message_id: i64,
    pdu_type: PduType,
    pdu_content: []const u8,
) Error![]u8 {
    const context_engine_id = if (config.context_engine_id.len != 0)
        config.context_engine_id
    else
        config.authoritative_engine_id;
    if (!config.md5_auth) {
        return buildV3Message(
            allocator,
            message_id,
            .{
                .flags = 0,
                .engine_id = config.authoritative_engine_id,
                .engine_boots = config.authoritative_engine_boots,
                .engine_time = config.authoritative_engine_time,
                .username = config.username,
                .auth_params = &.{},
                .privacy_params = &.{},
                .context_engine_id = context_engine_id,
                .context_name = config.context_name,
            },
            pdu_type,
            pdu_content,
        );
    }
    if (config.password.len == 0) return error.InvalidParameter;

    const zero_auth: [snmp3_auth_parameter_len]u8 = @splat(0);
    const unsigned_message = try buildV3Message(
        allocator,
        message_id,
        .{
            .flags = snmp3_flag_auth,
            .engine_id = config.authoritative_engine_id,
            .engine_boots = config.authoritative_engine_boots,
            .engine_time = config.authoritative_engine_time,
            .username = config.username,
            .auth_params = &zero_auth,
            .privacy_params = &.{},
            .context_engine_id = context_engine_id,
            .context_name = config.context_name,
        },
        pdu_type,
        pdu_content,
    );
    defer allocator.free(unsigned_message);
    const auth_params = try usmAuthDigest(
        config.password,
        config.authoritative_engine_id,
        unsigned_message,
    );
    return buildV3Message(
        allocator,
        message_id,
        .{
            .flags = snmp3_flag_auth,
            .engine_id = config.authoritative_engine_id,
            .engine_boots = config.authoritative_engine_boots,
            .engine_time = config.authoritative_engine_time,
            .username = config.username,
            .auth_params = &auth_params,
            .privacy_params = &.{},
            .context_engine_id = context_engine_id,
            .context_name = config.context_name,
        },
        pdu_type,
        pdu_content,
    );
}

fn encodeV3Probe(
    allocator: std.mem.Allocator,
    config: Config,
    message_id: i64,
) Error![]u8 {
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try appendTlv(allocator, &varlist, 0x30, &.{});

    var pdu_content: std.ArrayList(u8) = .empty;
    defer pdu_content.deinit(allocator);
    try appendSigned(allocator, &pdu_content, 0x02, message_id);
    try appendSigned(allocator, &pdu_content, 0x02, 0);
    try appendSigned(allocator, &pdu_content, 0x02, 0);
    pdu_content.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    return buildV3Message(
        allocator,
        message_id,
        .{
            .flags = snmp3_flag_reportable,
            .engine_id = &.{},
            .engine_boots = config.authoritative_engine_boots,
            .engine_time = config.authoritative_engine_time,
            .username = &.{},
            .auth_params = &.{},
            .privacy_params = &.{},
            .context_engine_id = &.{},
            .context_name = &.{},
        },
        .get_request,
        pdu_content.items,
    );
}

fn buildV3Message(
    allocator: std.mem.Allocator,
    message_id: i64,
    security: V3Security,
    pdu_type: PduType,
    pdu_content: []const u8,
) Error![]u8 {
    var global_content: std.ArrayList(u8) = .empty;
    defer global_content.deinit(allocator);
    try appendSigned(allocator, &global_content, 0x02, message_id);
    try appendSigned(
        allocator,
        &global_content,
        0x02,
        snmp3_default_max_message_size,
    );
    const flags = [_]u8{security.flags};
    try appendOctetString(allocator, &global_content, &flags);
    try appendSigned(
        allocator,
        &global_content,
        0x02,
        snmp3_security_model_usm,
    );
    var global_header: std.ArrayList(u8) = .empty;
    defer global_header.deinit(allocator);
    try appendTlv(allocator, &global_header, 0x30, global_content.items);

    var usm_content: std.ArrayList(u8) = .empty;
    defer usm_content.deinit(allocator);
    try appendOctetString(allocator, &usm_content, security.engine_id);
    try appendSigned(
        allocator,
        &usm_content,
        0x02,
        security.engine_boots,
    );
    try appendSigned(
        allocator,
        &usm_content,
        0x02,
        security.engine_time,
    );
    try appendOctetString(allocator, &usm_content, security.username);
    try appendOctetString(allocator, &usm_content, security.auth_params);
    try appendOctetString(allocator, &usm_content, security.privacy_params);
    var usm_parameters: std.ArrayList(u8) = .empty;
    defer usm_parameters.deinit(allocator);
    try appendTlv(allocator, &usm_parameters, 0x30, usm_content.items);
    var security_parameters: std.ArrayList(u8) = .empty;
    defer security_parameters.deinit(allocator);
    try appendOctetString(
        allocator,
        &security_parameters,
        usm_parameters.items,
    );

    var scoped_content: std.ArrayList(u8) = .empty;
    defer scoped_content.deinit(allocator);
    try appendOctetString(
        allocator,
        &scoped_content,
        security.context_engine_id,
    );
    try appendOctetString(allocator, &scoped_content, security.context_name);
    try appendTlv(
        allocator,
        &scoped_content,
        pdu_type.tag(),
        pdu_content,
    );
    var scoped_pdu: std.ArrayList(u8) = .empty;
    defer scoped_pdu.deinit(allocator);
    try appendTlv(allocator, &scoped_pdu, 0x30, scoped_content.items);

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try appendSigned(allocator, &content, 0x02, 3);
    content.appendSlice(allocator, global_header.items) catch
        return error.OutOfMemory;
    content.appendSlice(allocator, security_parameters.items) catch
        return error.OutOfMemory;
    content.appendSlice(allocator, scoped_pdu.items) catch
        return error.OutOfMemory;

    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try appendTlv(allocator, &packet, 0x30, content.items);
    return packet.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn usmLocalizedKey(
    password: []const u8,
    engine_id: []const u8,
) Error![16]u8 {
    if (password.len == 0) return error.InvalidParameter;
    var password_hasher = hash.Hasher.init(.md5);
    var remaining = snmp3_password_extension_len;
    while (remaining >= password.len) {
        password_hasher.update(password);
        remaining -= password.len;
    }
    if (remaining != 0) password_hasher.update(password[0..remaining]);
    const ku = password_hasher.final();

    var localized_hasher = hash.Hasher.init(.md5);
    localized_hasher.update(ku.slice());
    localized_hasher.update(engine_id);
    localized_hasher.update(ku.slice());
    const localized = localized_hasher.final();
    var result: [16]u8 = undefined;
    @memcpy(&result, localized.slice());
    return result;
}

fn usmAuthDigest(
    password: []const u8,
    engine_id: []const u8,
    message: []const u8,
) Error![snmp3_auth_parameter_len]u8 {
    const key = try usmLocalizedKey(password, engine_id);
    var inner_pad: [64]u8 = @splat(0x36);
    var outer_pad: [64]u8 = @splat(0x5C);
    for (0..key.len) |index| {
        inner_pad[index] ^= key[index];
        outer_pad[index] ^= key[index];
    }
    var inner = hash.Hasher.init(.md5);
    inner.update(&inner_pad);
    inner.update(message);
    const inner_digest = inner.final();

    var outer = hash.Hasher.init(.md5);
    outer.update(&outer_pad);
    outer.update(inner_digest.slice());
    const digest = outer.final();
    var result: [snmp3_auth_parameter_len]u8 = undefined;
    @memcpy(&result, digest.slice()[0..snmp3_auth_parameter_len]);
    return result;
}

fn usmAuthDigestWithZeroedAuth(
    password: []const u8,
    engine_id: []const u8,
    message: []const u8,
    auth_offset: usize,
) Error![snmp3_auth_parameter_len]u8 {
    if (auth_offset > message.len or
        snmp3_auth_parameter_len > message.len - auth_offset)
    {
        return error.InvalidParameter;
    }
    const key = try usmLocalizedKey(password, engine_id);
    var inner_pad: [64]u8 = @splat(0x36);
    var outer_pad: [64]u8 = @splat(0x5C);
    for (0..key.len) |index| {
        inner_pad[index] ^= key[index];
        outer_pad[index] ^= key[index];
    }
    const zero_auth: [snmp3_auth_parameter_len]u8 = @splat(0);
    var inner = hash.Hasher.init(.md5);
    inner.update(&inner_pad);
    inner.update(message[0..auth_offset]);
    inner.update(&zero_auth);
    inner.update(message[auth_offset + snmp3_auth_parameter_len ..]);
    const inner_digest = inner.final();

    var outer = hash.Hasher.init(.md5);
    outer.update(&outer_pad);
    outer.update(inner_digest.slice());
    const digest = outer.final();
    var result: [snmp3_auth_parameter_len]u8 = undefined;
    @memcpy(&result, digest.slice()[0..snmp3_auth_parameter_len]);
    return result;
}

fn usmAuthValid(
    password: []const u8,
    engine_id: []const u8,
    message: []const u8,
    usm: UsmSecurityParameters,
) bool {
    if (usm.authentication_parameters.len != snmp3_auth_parameter_len) {
        return false;
    }
    const expected = usmAuthDigestWithZeroedAuth(
        password,
        engine_id,
        message,
        usm.authentication_parameters_offset,
    ) catch return false;
    var difference: u8 = 0;
    for (expected, usm.authentication_parameters) |left, right| {
        difference |= left ^ right;
    }
    return difference == 0;
}

/// 解码 v1/v2c/v3 USM SNMP 消息。
pub fn decodeMessage(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) Error!DecodedMessage {
    const outer = try decodeTlv(bytes);
    if (outer.tag != 0x30 or outer.total_len != bytes.len) {
        return error.InvalidParameter;
    }
    var reader = asn1.Reader.init(outer.value);

    const version_tlv = try nextTlv(&reader);
    if (version_tlv.tag != 0x02) return error.InvalidParameter;
    const version = Version.fromWire(
        try decodeSigned(version_tlv.value),
    ) orelse return error.InvalidParameter;
    if (version == .v3) {
        return decodeV3Message(allocator, bytes, &reader);
    }

    const community_tlv = try nextTlv(&reader);
    if (community_tlv.tag != 0x04) return error.InvalidParameter;

    const pdu_tlv = try nextTlv(&reader);
    if (!reader.done()) return error.InvalidParameter;
    var pdu = try decodePdu(allocator, pdu_tlv);
    errdefer pdu.deinit(allocator);

    return .{
        .allocator = allocator,
        .version = version,
        .community = community_tlv.value,
        .pdu_type = pdu.pdu_type,
        .trap = pdu.trap,
        .request_id = pdu.request_id,
        .error_status = pdu.error_status,
        .error_index = pdu.error_index,
        .varbinds = pdu.varbinds,
    };
}

const DecodedPdu = struct {
    pdu_type: PduType,
    trap: ?TrapFields = null,
    request_id: i64 = 0,
    error_status: i64 = 0,
    error_index: i64 = 0,
    varbinds: std.ArrayList(VarBind),

    fn deinit(self: *DecodedPdu, allocator: std.mem.Allocator) void {
        if (self.trap) |*trap| trap.enterprise.deinit();
        for (self.varbinds.items) |*varbind| varbind.oid.deinit();
        self.varbinds.deinit(allocator);
        self.varbinds = .empty;
    }
};

fn decodePdu(
    allocator: std.mem.Allocator,
    pdu_tlv: asn1.Tlv,
) Error!DecodedPdu {
    const pdu_type = PduType.fromTag(pdu_tlv.tag) orelse
        return error.InvalidParameter;
    var pdu_reader = asn1.Reader.init(pdu_tlv.value);
    var request_id: i64 = 0;
    var error_status: i64 = 0;
    var error_index: i64 = 0;
    var trap_fields: ?TrapFields = null;
    errdefer if (trap_fields) |*trap| trap.enterprise.deinit();

    const varlist_tlv: asn1.Tlv = if (pdu_type == .trap) blk: {
        const enterprise_tlv = try nextTlv(&pdu_reader);
        if (enterprise_tlv.tag != 0x06) return error.InvalidParameter;
        const agent_tlv = try nextTlv(&pdu_reader);
        if (agent_tlv.tag != 0x40 or agent_tlv.value.len != 4) {
            return error.InvalidParameter;
        }
        const trap_type_tlv = try nextTlv(&pdu_reader);
        if (trap_type_tlv.tag != 0x02) return error.InvalidParameter;
        const trap_type = try decodeSigned(trap_type_tlv.value);
        const specific_tlv = try nextTlv(&pdu_reader);
        if (specific_tlv.tag != 0x02) return error.InvalidParameter;
        const specific_trap = try decodeSigned(specific_tlv.value);
        const timestamp_tlv = try nextTlv(&pdu_reader);
        if (timestamp_tlv.tag != 0x43) return error.InvalidParameter;
        const timestamp = try decodeUnsigned(timestamp_tlv.value);
        const list_tlv = try nextTlv(&pdu_reader);
        if (list_tlv.tag != 0x30 or !pdu_reader.done()) {
            return error.InvalidParameter;
        }
        const enterprise = try decodeOid(allocator, enterprise_tlv.value);
        trap_fields = .{
            .enterprise = enterprise,
            .agent_address = ip.Ipv4Address.fromBytes(
                agent_tlv.value[0..4].*,
            ),
            .trap_type = trap_type,
            .specific_trap = specific_trap,
            .timestamp = timestamp,
        };
        break :blk list_tlv;
    } else blk: {
        const request_id_tlv = try nextTlv(&pdu_reader);
        if (request_id_tlv.tag != 0x02) return error.InvalidParameter;
        request_id = try decodeSigned(request_id_tlv.value);
        const error_status_tlv = try nextTlv(&pdu_reader);
        if (error_status_tlv.tag != 0x02) return error.InvalidParameter;
        error_status = try decodeSigned(error_status_tlv.value);
        const error_index_tlv = try nextTlv(&pdu_reader);
        if (error_index_tlv.tag != 0x02) return error.InvalidParameter;
        error_index = try decodeSigned(error_index_tlv.value);
        const list_tlv = try nextTlv(&pdu_reader);
        if (list_tlv.tag != 0x30 or !pdu_reader.done()) {
            return error.InvalidParameter;
        }
        break :blk list_tlv;
    };

    var varbinds: std.ArrayList(VarBind) = .empty;
    errdefer {
        for (varbinds.items) |*varbind| varbind.oid.deinit();
        varbinds.deinit(allocator);
    }
    var varlist_reader = asn1.Reader.init(varlist_tlv.value);
    while (!varlist_reader.done()) {
        const vb_tlv = try nextTlv(&varlist_reader);
        if (vb_tlv.tag != 0x30) return error.InvalidParameter;
        var vb_reader = asn1.Reader.init(vb_tlv.value);
        const oid_tlv = try nextTlv(&vb_reader);
        if (oid_tlv.tag != 0x06) return error.InvalidParameter;
        var oid = try decodeOid(allocator, oid_tlv.value);
        errdefer oid.deinit();
        const value_tlv = try nextTlv(&vb_reader);
        if (!vb_reader.done()) return error.InvalidParameter;
        varbinds.append(allocator, .{
            .oid = oid,
            .value = .{
                .tag = value_tlv.tag,
                .data = value_tlv.value,
            },
        }) catch return error.OutOfMemory;
    }
    return .{
        .pdu_type = pdu_type,
        .trap = trap_fields,
        .request_id = request_id,
        .error_status = error_status,
        .error_index = error_index,
        .varbinds = varbinds,
    };
}

fn decodeV3Message(
    allocator: std.mem.Allocator,
    full_bytes: []const u8,
    reader: *asn1.Reader,
) Error!DecodedMessage {
    const global_tlv = try nextTlv(reader);
    if (global_tlv.tag != 0x30) return error.InvalidParameter;
    var global_reader = asn1.Reader.init(global_tlv.value);
    const message_id_tlv = try nextTlv(&global_reader);
    if (message_id_tlv.tag != 0x02) return error.InvalidParameter;
    const message_id = try decodeUnsigned(message_id_tlv.value);
    if (message_id > std.math.maxInt(u32)) return error.InvalidParameter;
    const max_size_tlv = try nextTlv(&global_reader);
    if (max_size_tlv.tag != 0x02) return error.InvalidParameter;
    const max_size = try decodeUnsigned(max_size_tlv.value);
    if (max_size > std.math.maxInt(u32)) return error.InvalidParameter;
    const flags_tlv = try nextTlv(&global_reader);
    if (flags_tlv.tag != 0x04 or flags_tlv.value.len != 1) {
        return error.InvalidParameter;
    }
    const flags = flags_tlv.value[0];
    if ((flags & snmp3_flag_priv) != 0) return error.Protocol;
    const security_model_tlv = try nextTlv(&global_reader);
    if (security_model_tlv.tag != 0x02) return error.InvalidParameter;
    const security_model = try decodeSigned(security_model_tlv.value);
    if (security_model != snmp3_security_model_usm) return error.Protocol;
    if (!global_reader.done()) return error.InvalidParameter;

    const security_parameters_octets = try nextTlv(reader);
    if (security_parameters_octets.tag != 0x04) {
        return error.InvalidParameter;
    }
    const usm_sequence = try decodeTlv(security_parameters_octets.value);
    if (usm_sequence.tag != 0x30 or
        usm_sequence.total_len != security_parameters_octets.value.len)
    {
        return error.InvalidParameter;
    }
    var usm_reader = asn1.Reader.init(usm_sequence.value);
    const engine_id_tlv = try nextTlv(&usm_reader);
    if (engine_id_tlv.tag != 0x04) return error.InvalidParameter;
    const boots_tlv = try nextTlv(&usm_reader);
    if (boots_tlv.tag != 0x02) return error.InvalidParameter;
    const boots = try decodeUnsigned(boots_tlv.value);
    if (boots > std.math.maxInt(u32)) return error.InvalidParameter;
    const time_tlv = try nextTlv(&usm_reader);
    if (time_tlv.tag != 0x02) return error.InvalidParameter;
    const engine_time = try decodeUnsigned(time_tlv.value);
    if (engine_time > std.math.maxInt(u32)) return error.InvalidParameter;
    const username_tlv = try nextTlv(&usm_reader);
    if (username_tlv.tag != 0x04) return error.InvalidParameter;
    const auth_tlv = try nextTlv(&usm_reader);
    if (auth_tlv.tag != 0x04) return error.InvalidParameter;
    const privacy_tlv = try nextTlv(&usm_reader);
    if (privacy_tlv.tag != 0x04) return error.InvalidParameter;
    if (!usm_reader.done()) return error.InvalidParameter;

    var auth_offset: usize = 0;
    if (auth_tlv.value.len != 0) {
        auth_offset = try sliceOffset(full_bytes, auth_tlv.value);
    }

    const scoped_tlv = try nextTlv(reader);
    if (scoped_tlv.tag != 0x30 or !reader.done()) {
        return error.InvalidParameter;
    }
    var scoped_reader = asn1.Reader.init(scoped_tlv.value);
    const context_engine_id_tlv = try nextTlv(&scoped_reader);
    if (context_engine_id_tlv.tag != 0x04) {
        return error.InvalidParameter;
    }
    const context_name_tlv = try nextTlv(&scoped_reader);
    if (context_name_tlv.tag != 0x04) return error.InvalidParameter;
    const pdu_tlv = try nextTlv(&scoped_reader);
    if (!scoped_reader.done()) return error.InvalidParameter;

    var pdu = try decodePdu(allocator, pdu_tlv);
    errdefer pdu.deinit(allocator);
    return .{
        .allocator = allocator,
        .version = .v3,
        .community = &.{},
        .message_id = @intCast(message_id),
        .max_size = @intCast(max_size),
        .flags = flags,
        .security_model = security_model,
        .usm = .{
            .authoritative_engine_id = engine_id_tlv.value,
            .authoritative_engine_boots = @intCast(boots),
            .authoritative_engine_time = @intCast(engine_time),
            .username = username_tlv.value,
            .authentication_parameters = auth_tlv.value,
            .privacy_parameters = privacy_tlv.value,
            .authentication_parameters_offset = auth_offset,
        },
        .context_engine_id = context_engine_id_tlv.value,
        .context_name = context_name_tlv.value,
        .pdu_type = pdu.pdu_type,
        .trap = pdu.trap,
        .request_id = pdu.request_id,
        .error_status = pdu.error_status,
        .error_index = pdu.error_index,
        .varbinds = pdu.varbinds,
    };
}

fn sliceOffset(container: []const u8, part: []const u8) Error!usize {
    const start = @intFromPtr(container.ptr);
    const address = @intFromPtr(part.ptr);
    if (address < start) return error.InvalidParameter;
    const offset = address - start;
    if (offset > container.len or part.len > container.len - offset) {
        return error.InvalidParameter;
    }
    return offset;
}

/// 展示解码后的消息（供 `--display`）。
pub fn formatMessage(
    allocator: std.mem.Allocator,
    message: *const DecodedMessage,
) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendArrayTitle(allocator, &out, "SNMP");
    try appendArrayBoxPrint(
        allocator,
        &out,
        " version: {d} ({s})",
        .{
            @backingInt(message.version),
            versionText(message.version),
        },
    );
    if (message.version == .v3) {
        try appendArrayBoxPrint(
            allocator,
            &out,
            " id: {d}",
            .{message.message_id},
        );
        try appendArrayBoxPrint(
            allocator,
            &out,
            " maxsize: {d}",
            .{message.max_size},
        );
        var flags_line: std.ArrayList(u8) = .empty;
        defer flags_line.deinit(allocator);
        flags_line.appendSlice(allocator, " flags: ") catch
            return error.OutOfMemory;
        appendBinaryByte(allocator, &flags_line, message.flags) catch
            return error.OutOfMemory;
        flags_line.appendSlice(allocator, " (") catch
            return error.OutOfMemory;
        flags_line.appendSlice(
            allocator,
            snmp3FlagsText(message.flags),
        ) catch return error.OutOfMemory;
        flags_line.append(allocator, ')') catch
            return error.OutOfMemory;
        try appendArrayBoxLine(allocator, &out, flags_line.items);
        try appendArrayBoxPrint(
            allocator,
            &out,
            " securitymodel: {d} ({s})",
            .{
                message.security_model,
                securityModelText(message.security_model),
            },
        );
        if (message.usm) |usm| {
            try appendArrayBoxPrint(
                allocator,
                &out,
                " securityparameters:",
                .{},
            );
            try appendEncodedArrayData(
                allocator,
                &out,
                "  authoritativeengineid",
                .hexa0,
                usm.authoritative_engine_id,
            );
            try appendArrayBoxPrint(
                allocator,
                &out,
                "  authoritativeengineboots: {d}",
                .{usm.authoritative_engine_boots},
            );
            try appendArrayBoxPrint(
                allocator,
                &out,
                "  authoritativeenginetime: {d}",
                .{usm.authoritative_engine_time},
            );
            try appendEncodedArrayData(
                allocator,
                &out,
                "  username",
                .mixed,
                usm.username,
            );
            try appendEncodedArrayData(
                allocator,
                &out,
                "  authenticationparameters",
                .hexa0,
                usm.authentication_parameters,
            );
            try appendEncodedArrayData(
                allocator,
                &out,
                "  privacyparameters",
                .hexa0,
                usm.privacy_parameters,
            );
        }
        try appendEncodedArrayData(
            allocator,
            &out,
            " contextengineid",
            .hexa0,
            message.context_engine_id,
        );
        try appendEncodedArrayData(
            allocator,
            &out,
            " contextname",
            .mixed,
            message.context_name,
        );
    } else {
        const community = encode.encodeBytes(
            allocator,
            message.community,
            .mixed,
        ) catch return error.OutOfMemory;
        defer allocator.free(community);
        try appendArrayData(
            allocator,
            &out,
            " community",
            community,
            ' ',
        );
    }
    try appendPduArray(allocator, &out, message);
    try appendArrayTail(allocator, &out);
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

const ArrayEncoding = enum {
    hexa0,
    mixed,
};

fn appendEncodedArrayData(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    title: []const u8,
    encoding: ArrayEncoding,
    data: []const u8,
) Error!void {
    const text = switch (encoding) {
        .hexa0 => try encodeHexa0(allocator, data),
        .mixed => encode.encodeBytes(allocator, data, .mixed) catch
            return error.OutOfMemory,
    };
    defer allocator.free(text);
    try appendArrayData(allocator, out, title, text, ' ');
}

fn appendPduArray(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    message: *const DecodedMessage,
) Error!void {
    try appendArrayBoxPrint(
        allocator,
        out,
        " {s}:",
        .{pduDisplayText(message.pdu_type)},
    );
    if (message.trap) |trap| {
        const enterprise = trap.enterprise.textAlloc(allocator) catch
            return error.OutOfMemory;
        defer allocator.free(enterprise);
        try appendArrayBoxPrint(
            allocator,
            out,
            "  enterprise: {s}",
            .{enterprise},
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  agent: {d}.{d}.{d}.{d}",
            .{
                trap.agent_address.octets[0],
                trap.agent_address.octets[1],
                trap.agent_address.octets[2],
                trap.agent_address.octets[3],
            },
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  traptype: {d} ({s})",
            .{
                trap.trap_type,
                trapTypeText(trap.trap_type),
            },
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  specifictrap: {d}",
            .{trap.specific_trap},
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  timestamp: {d}",
            .{trap.timestamp},
        );
    } else if (message.pdu_type == .get_bulk_request) {
        try appendArrayBoxPrint(
            allocator,
            out,
            "  requestid: {d}",
            .{message.request_id},
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  nonrepeaters: {d}",
            .{message.error_status},
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  maxrepetitions: {d}",
            .{message.error_index},
        );
    } else {
        try appendArrayBoxPrint(
            allocator,
            out,
            "  requestid: {d}",
            .{message.request_id},
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  errorstatus: {d} ({s})",
            .{
                message.error_status,
                errorStatusText(message.error_status),
            },
        );
        try appendArrayBoxPrint(
            allocator,
            out,
            "  errorindex: {d}",
            .{message.error_index},
        );
    }
    for (message.varbinds.items) |varbind| {
        const oid_text = varbind.oid.textAlloc(allocator) catch
            return error.OutOfMemory;
        defer allocator.free(oid_text);
        const value_text = formatValue(allocator, varbind.value) catch |e|
            switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidParameter,
            };
        defer allocator.free(value_text);
        var title: std.ArrayList(u8) = .empty;
        defer title.deinit(allocator);
        title.print(allocator, "  {s}", .{oid_text}) catch
            return error.OutOfMemory;
        try appendArrayData(
            allocator,
            out,
            title.items,
            value_text,
            ' ',
        );
    }
}

fn appendArrayTitle(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    title: []const u8,
) Error!void {
    out.appendSlice(allocator, title) catch return error.OutOfMemory;
    var width = title.len;
    while (width < 64) : (width += 1) {
        out.append(allocator, '_') catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, ".\n") catch return error.OutOfMemory;
}

fn appendArrayTail(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
) Error!void {
    out.append(allocator, '|') catch return error.OutOfMemory;
    var index: usize = 0;
    while (index < 63) : (index += 1) {
        out.append(allocator, '_') catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, "|\n") catch return error.OutOfMemory;
}

fn appendArrayBoxPrint(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    comptime fmt: []const u8,
    args: anytype,
) Error!void {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    line.print(allocator, fmt, args) catch return error.OutOfMemory;
    return appendArrayBoxLine(allocator, out, line.items);
}

fn appendArrayBoxLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    detail: []const u8,
) Error!void {
    out.append(allocator, '|') catch return error.OutOfMemory;
    out.appendSlice(allocator, detail) catch return error.OutOfMemory;
    var width = detail.len;
    while (width < 63) : (width += 1) {
        out.append(allocator, ' ') catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, "|\n") catch return error.OutOfMemory;
}

fn appendArrayData(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    title: []const u8,
    data: []const u8,
    fill: u8,
) Error!void {
    var left_size: usize = 1;
    out.append(allocator, '|') catch return error.OutOfMemory;
    out.appendSlice(allocator, title) catch return error.OutOfMemory;
    out.append(allocator, ':') catch return error.OutOfMemory;
    if (title.len < 40) {
        left_size += title.len + 1;
    } else {
        if (title.len < 62) {
            var padding = 62 - title.len;
            while (padding != 0) : (padding -= 1) {
                out.append(allocator, ' ') catch
                    return error.OutOfMemory;
            }
        }
        out.appendSlice(allocator, "|\n|") catch
            return error.OutOfMemory;
    }
    const right_padding: usize = 1;
    const center_size = 63 - right_padding - left_size;
    if (data.len <= center_size) {
        out.append(allocator, fill) catch return error.OutOfMemory;
        out.appendSlice(allocator, data) catch return error.OutOfMemory;
        var padding = right_padding + center_size - data.len;
        while (padding != 0) : (padding -= 1) {
            out.append(allocator, fill) catch
                return error.OutOfMemory;
        }
        out.appendSlice(allocator, "|\n") catch
            return error.OutOfMemory;
        return;
    }

    out.append(allocator, ' ') catch return error.OutOfMemory;
    var offset: usize = 0;
    while (data.len - offset > center_size) {
        if (offset != 0) {
            out.append(allocator, '|') catch return error.OutOfMemory;
            var prefix = left_size;
            while (prefix != 0) : (prefix -= 1) {
                out.append(allocator, ' ') catch
                    return error.OutOfMemory;
            }
        }
        out.appendSlice(
            allocator,
            data[offset .. offset + center_size],
        ) catch return error.OutOfMemory;
        var padding = right_padding;
        while (padding != 0) : (padding -= 1) {
            out.append(allocator, ' ') catch return error.OutOfMemory;
        }
        out.appendSlice(allocator, "|\n") catch
            return error.OutOfMemory;
        offset += center_size;
    }

    out.append(allocator, '|') catch return error.OutOfMemory;
    var prefix = left_size;
    while (prefix != 0) : (prefix -= 1) {
        out.append(allocator, fill) catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, data[offset..]) catch
        return error.OutOfMemory;
    var padding = right_padding + center_size - (data.len - offset);
    while (padding != 0) : (padding -= 1) {
        out.append(allocator, fill) catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, "|\n") catch return error.OutOfMemory;
}

fn encodeHexa0(
    allocator: std.mem.Allocator,
    data: []const u8,
) Error![]u8 {
    const hex = "0123456789abcdef";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (data) |byte| {
        out.append(allocator, hex[byte >> 4]) catch
            return error.OutOfMemory;
        out.append(allocator, hex[byte & 0x0F]) catch
            return error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn appendBinaryByte(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u8,
) Error!void {
    var shift: u8 = 8;
    while (shift != 0) {
        shift -= 1;
        out.append(
            allocator,
            if ((value >> @as(u3, @intCast(shift))) & 1 != 0)
                '1'
            else
                '0',
        ) catch return error.OutOfMemory;
    }
}

fn snmp3FlagsText(flags: u8) []const u8 {
    const labels = [_][]const u8{
        "!reportable,!priv,!auth",
        "!reportable,!priv,auth",
        "!reportable,priv,!auth",
        "!reportable,priv,auth",
        "reportable,!priv,!auth",
        "reportable,!priv,auth",
        "reportable,priv,!auth",
        "reportable,priv,auth",
    };
    return labels[flags & 0x07];
}

fn securityModelText(value: i64) []const u8 {
    return switch (value) {
        0 => "any",
        1 => "1",
        2 => "2c",
        3 => "usm",
        else => "unknown",
    };
}

fn pduDisplayText(value: PduType) []const u8 {
    return switch (value) {
        .get_request => "GetRequest",
        .get_next_request => "GetNextRequest",
        .response => "Response",
        .set_request => "SetRequest",
        .trap => "Trap",
        .get_bulk_request => "GetBulkRequest",
        .inform_request => "InformRequest",
        .trap2 => "Trap2",
        .report => "Report",
    };
}

fn errorStatusText(value: i64) []const u8 {
    return switch (value) {
        0 => "no error",
        1 => "too big",
        2 => "no such name",
        3 => "bad value",
        4 => "read only",
        5 => "gen err",
        6 => "no access",
        7 => "wrong type",
        8 => "wrong length",
        9 => "wrong encoding",
        10 => "wrong value",
        11 => "no creation",
        12 => "inconsistent value",
        13 => "resource unavailable",
        14 => "commit failed",
        15 => "undo failed",
        16 => "authorization error",
        17 => "not writable",
        18 => "inconsistent name",
        else => "unknown",
    };
}

fn trapTypeText(value: i64) []const u8 {
    return switch (value) {
        0 => "cold start",
        1 => "warn start",
        2 => "link down",
        3 => "link up",
        4 => "authentication failure",
        5 => "egp neighbor loss",
        6 => "enterprise specific",
        else => "unknown",
    };
}

/// 基于注入 UDP 通道的 SNMP GET 会话。
pub fn Session(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        config: Config,
        request_sequence: u32 = 0,
        v3_ready: bool = false,
        v3_engine_id: [snmp3_engine_id_max_len]u8 = @splat(0),
        v3_engine_id_len: usize = 0,
        v3_engine_boots: u32 = 0,
        v3_engine_time: u32 = 0,
        receive_buffer: [65536]u8 = undefined,

        /// 构造会话。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
            config: Config,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
                .config = config,
            };
        }

        /// 发送一个 SNMPv1 Trap，不等待响应。
        pub fn sendTrap(self: *@This(), trap: Trap) Error!void {
            try self.ensureV3Ready();
            const config = self.effectiveConfig();
            const message_id = if (config.version == .v3)
                self.nextRequestId()
            else
                config.request_id_seed orelse 1;
            const payload = try encodeTrapWithMessageId(
                self.allocator,
                config,
                message_id,
                trap,
            );
            defer self.allocator.free(payload);
            if (self.config.display) {
                try self.displayWire(payload);
            }
            self.transport.send(payload) catch |send_error|
                return mapTransportError(send_error);
        }

        /// 发送一个 SNMPv2 Trap2，不等待响应。
        pub fn sendTrap2(self: *@This(), trap: Trap2) Error!void {
            try self.ensureV3Ready();
            const config = self.effectiveConfig();
            const request_id = self.nextRequestId();
            const payload = try encodeTrap2(
                self.allocator,
                config,
                trap,
                request_id,
            );
            defer self.allocator.free(payload);
            if (self.config.display) {
                try self.displayWire(payload);
            }
            self.transport.send(payload) catch |send_error|
                return mapTransportError(send_error);
        }

        /// 发送 InformRequest 并等待匹配 RESPONSE；只校验 error-status 与第三个 varbind OID。
        pub fn inform(self: *@This(), notification: Inform) Error!void {
            try self.ensureV3Ready();
            const config = self.effectiveConfig();
            const request_id = self.nextRequestId();
            const request_bytes = try encodeInformRequest(
                self.allocator,
                config,
                notification,
                request_id,
            );
            defer self.allocator.free(request_bytes);
            var message = try self.exchange(request_bytes, request_id);
            defer message.deinit();
            if (message.error_status != 0) return error.Protocol;
            if (message.varbinds.items.len != 3) return error.Protocol;
            if (!message.varbinds.items[2].oid.eql(notification.oid_name)) {
                return error.Protocol;
            }
        }

        /// 发送 GETREQUEST 并等待匹配 RESPONSE。
        pub fn get(self: *@This(), oid: asn1.Oid) Error!GetResult {
            var message = try self.request(
                .get_request,
                oid,
                .{ .tag = 0x05, .data = &.{} },
            );
            defer message.deinit();
            return self.resultForOid(&message, oid);
        }

        /// 发送 SETREQUEST 并等待匹配 RESPONSE。
        pub fn set(
            self: *@This(),
            oid: asn1.Oid,
            value: Value,
        ) Error!SetResult {
            var message = try self.request(.set_request, oid, value);
            defer message.deinit();
            return self.resultForOid(&message, oid);
        }

        fn resultForOid(
            self: *@This(),
            message: *const DecodedMessage,
            oid: asn1.Oid,
        ) Error!GetResult {
            if (message.error_status != 0) return error.Protocol;
            if (message.varbinds.items.len != 1) return error.Protocol;
            const varbind = message.varbinds.items[0];
            if (!varbind.oid.eql(oid)) return error.Protocol;
            const value_text = formatValue(
                self.allocator,
                varbind.value,
            ) catch |format_error| switch (format_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Protocol,
            };
            return .{
                .allocator = self.allocator,
                .value_text = value_text,
            };
        }

        /// 发送一步 GETNEXTREQUEST；`null` 表示 walk 正常结束。
        pub fn getNext(self: *@This(), oid: asn1.Oid) Error!?NextResult {
            var message = try self.request(
                .get_next_request,
                oid,
                .{ .tag = 0x05, .data = &.{} },
            );
            defer message.deinit();
            if (message.error_status != 0) return null;
            if (message.varbinds.items.len != 1) return error.Protocol;
            const varbind = &message.varbinds.items[0];
            if (varbind.oid.eql(oid)) return null;
            const value_text = formatValue(
                self.allocator,
                varbind.value,
            ) catch |format_error| switch (format_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Protocol,
            };
            errdefer self.allocator.free(value_text);
            const next_arcs = self.allocator.dupe(
                u32,
                varbind.oid.arcs,
            ) catch return error.OutOfMemory;
            return .{
                .allocator = self.allocator,
                .oid = .{
                    .allocator = self.allocator,
                    .arcs = next_arcs,
                },
                .value_text = value_text,
            };
        }

        fn request(
            self: *@This(),
            pdu_type: PduType,
            oid: asn1.Oid,
            value: Value,
        ) Error!DecodedMessage {
            try self.ensureV3Ready();
            const config = self.effectiveConfig();
            const request_id = self.nextRequestId();
            const request_bytes = switch (pdu_type) {
                .get_request => try encodeGetRequest(
                    self.allocator,
                    config,
                    oid,
                    request_id,
                ),
                .get_next_request => try encodeGetNextRequest(
                    self.allocator,
                    config,
                    oid,
                    request_id,
                ),
                .set_request => try encodeSetRequest(
                    self.allocator,
                    config,
                    oid,
                    value,
                    request_id,
                ),
                else => return error.InvalidParameter,
            };
            defer self.allocator.free(request_bytes);
            return self.exchange(request_bytes, request_id);
        }

        fn exchange(
            self: *@This(),
            request_bytes: []const u8,
            request_id: i64,
        ) Error!DecodedMessage {
            if (self.config.display) {
                try self.displayWire(request_bytes);
            }
            self.transport.send(request_bytes) catch |send_error|
                return mapTransportError(send_error);

            const deadline = makeDeadline(self.io, self.config.timeout_ms);
            while (true) {
                var message = try self.readMessage(
                    &self.receive_buffer,
                    deadline,
                );
                if (self.config.display) {
                    self.displayMessage(&message) catch |display_error| {
                        message.deinit();
                        return display_error;
                    };
                }
                if (message.version != self.config.version or
                    message.request_id != request_id)
                {
                    message.deinit();
                    continue;
                }
                if (self.config.version == .v3 and
                    message.message_id != request_id)
                {
                    message.deinit();
                    continue;
                }
                if (message.pdu_type != .response) {
                    message.deinit();
                    return error.Protocol;
                }
                return message;
            }
        }

        fn nextRequestId(self: *@This()) i64 {
            const raw: u32 = if (self.config.request_id_seed) |seed|
                seed +% self.request_sequence
            else blk: {
                var bytes: [4]u8 = undefined;
                self.io.random(&bytes);
                break :blk std.mem.readInt(u32, &bytes, .big);
            };
            self.request_sequence +%= 1;
            const positive = raw & 0x7FFF_FFFF;
            return @intCast(if (positive == 0) 1 else positive);
        }

        fn effectiveConfig(self: *const @This()) Config {
            var effective = self.config;
            if (effective.version == .v3) {
                if (effective.authoritative_engine_id.len == 0 and
                    self.v3_engine_id_len != 0)
                {
                    effective.authoritative_engine_id =
                        self.v3_engine_id[0..self.v3_engine_id_len];
                    effective.authoritative_engine_boots =
                        self.v3_engine_boots;
                    effective.authoritative_engine_time =
                        self.v3_engine_time;
                }
                if (effective.context_engine_id.len == 0) {
                    effective.context_engine_id =
                        effective.authoritative_engine_id;
                }
            }
            return effective;
        }

        fn ensureV3Ready(self: *@This()) Error!void {
            if (self.config.version != .v3 or self.v3_ready) return;
            if (self.config.md5_auth and self.config.password.len == 0) {
                return error.InvalidParameter;
            }
            if (self.config.authoritative_engine_id.len == 0) {
                const message_id = self.nextRequestId();
                const probe = try encodeV3Probe(
                    self.allocator,
                    self.config,
                    message_id,
                );
                defer self.allocator.free(probe);
                if (self.config.display) {
                    try self.displayWire(probe);
                }
                self.transport.send(probe) catch |send_error|
                    return mapTransportError(send_error);
                try self.discoverV3Engine(message_id);
            }
            self.v3_ready = true;
        }

        fn discoverV3Engine(
            self: *@This(),
            message_id: i64,
        ) Error!void {
            const deadline = makeDeadline(
                self.io,
                self.config.timeout_ms,
            );
            var buffer: [65536]u8 = undefined;
            while (true) {
                const remaining = remainingTimeout(self.io, deadline) orelse
                    return error.Timeout;
                const maybe_datagram = self.transport.receive(
                    &buffer,
                    remaining,
                ) catch |receive_error| return mapTransportError(
                    receive_error,
                );
                const datagram = maybe_datagram orelse return error.Timeout;
                if (datagram.truncated) continue;
                var message = decodeMessage(
                    self.allocator,
                    datagram.data,
                ) catch |decode_error| switch (decode_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                defer message.deinit();
                if (message.version != .v3 or
                    message.message_id != message_id)
                {
                    return error.Protocol;
                }
                if ((message.flags &
                    (snmp3_flag_reportable | snmp3_flag_priv)) != 0)
                {
                    return error.Protocol;
                }
                if (message.security_model != snmp3_security_model_usm) {
                    return error.Protocol;
                }
                const usm = message.usm orelse return error.Protocol;
                if (usm.authoritative_engine_id.len == 0 or
                    usm.authoritative_engine_id.len >
                        snmp3_engine_id_max_len)
                {
                    return error.Protocol;
                }
                if (usm.authoritative_engine_boots < 0 or
                    usm.authoritative_engine_boots > std.math.maxInt(u32) or
                    usm.authoritative_engine_time < 0 or
                    usm.authoritative_engine_time > std.math.maxInt(u32))
                {
                    return error.Protocol;
                }
                if (self.config.display) {
                    try self.displayMessage(&message);
                }
                self.v3_engine_id_len =
                    usm.authoritative_engine_id.len;
                @memcpy(
                    self.v3_engine_id[0..self.v3_engine_id_len],
                    usm.authoritative_engine_id,
                );
                self.v3_engine_boots =
                    @intCast(usm.authoritative_engine_boots);
                self.v3_engine_time =
                    @intCast(usm.authoritative_engine_time);
                return;
            }
        }

        fn decodeIncoming(
            self: *@This(),
            bytes: []const u8,
        ) Error!DecodedMessage {
            var message = try decodeMessage(self.allocator, bytes);
            errdefer message.deinit();
            if (self.config.version == .v3) {
                if (message.security_model !=
                    snmp3_security_model_usm)
                {
                    return error.Protocol;
                }
                if ((message.flags & snmp3_flag_priv) != 0) {
                    return error.Protocol;
                }
                if (self.config.md5_auth and
                    (message.flags & snmp3_flag_auth) == 0)
                {
                    return error.Protocol;
                }
                if ((message.flags & snmp3_flag_auth) != 0) {
                    const usm = message.usm orelse
                        return error.Protocol;
                    if (self.config.password.len == 0 or
                        !usmAuthValid(
                            self.config.password,
                            usm.authoritative_engine_id,
                            bytes,
                            usm,
                        ))
                    {
                        return error.Protocol;
                    }
                }
            }
            return message;
        }

        fn readMessage(
            self: *@This(),
            buffer: *[65536]u8,
            deadline: Deadline,
        ) Error!DecodedMessage {
            while (true) {
                const remaining = remainingTimeout(self.io, deadline) orelse
                    return error.Timeout;
                const maybe_datagram = self.transport.receive(
                    buffer,
                    remaining,
                ) catch |receive_error| return mapTransportError(
                    receive_error,
                );
                const datagram = maybe_datagram orelse return error.Timeout;
                if (datagram.truncated) continue;
                const message = self.decodeIncoming(
                    datagram.data,
                ) catch |decode_error| switch (decode_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Protocol => return error.Protocol,
                    else => continue,
                };
                return message;
            }
        }

        fn displayWire(self: *@This(), bytes: []const u8) Error!void {
            var message = decodeMessage(self.allocator, bytes) catch |e|
                switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.Protocol,
                };
            defer message.deinit();
            return self.displayMessage(&message);
        }

        fn displayMessage(
            self: *@This(),
            message: *const DecodedMessage,
        ) Error!void {
            const writer = self.config.display_writer orelse return;
            const text = formatMessage(self.allocator, message) catch |e|
                switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.Protocol,
                };
            defer self.allocator.free(text);
            writer.writeAll(text) catch return error.Output;
            writer.writeByte('\n') catch return error.Output;
            writer.flush() catch return error.Output;
        }
    };
}

const Deadline = std.Io.Clock.Timestamp;

fn appendOid(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: asn1.Oid,
) Error!void {
    asn1.appendOid(allocator, out, oid) catch |value|
        return mapAsn1Error(value);
}

fn appendOctetString(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: []const u8,
) Error!void {
    asn1.appendOctetString(allocator, out, value) catch |error_value|
        return mapAsn1Error(error_value);
}

fn appendTlv(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: []const u8,
) Error!void {
    asn1.appendTlv(allocator, out, tag, value) catch |error_value|
        return mapAsn1Error(error_value);
}

fn appendSigned(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: i64,
) Error!void {
    asn1.appendSigned(allocator, out, tag, value) catch |error_value|
        return mapAsn1Error(error_value);
}

fn appendUnsigned(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: u64,
) Error!void {
    asn1.appendUnsigned(allocator, out, tag, value) catch |error_value|
        return mapAsn1Error(error_value);
}

fn decodeTlv(bytes: []const u8) Error!asn1.Tlv {
    return asn1.decodeTlv(bytes) catch |value| mapAsn1Error(value);
}

fn decodeSigned(bytes: []const u8) Error!i64 {
    return asn1.decodeSigned(bytes) catch |value| mapAsn1Error(value);
}

fn decodeUnsigned(bytes: []const u8) Error!u64 {
    return asn1.decodeUnsigned(bytes) catch |value| mapAsn1Error(value);
}

fn decodeOid(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) Error!asn1.Oid {
    return asn1.decodeOid(allocator, bytes) catch |value|
        return mapAsn1Error(value);
}

fn nextTlv(reader: *asn1.Reader) Error!asn1.Tlv {
    return reader.next() catch |value| mapAsn1Error(value);
}

fn mapAsn1Error(value: err.Error) Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        else => error.InvalidParameter,
    };
}

fn formatValue(
    allocator: std.mem.Allocator,
    value: Value,
) err.Error![]u8 {
    return asn1.formatSynth(allocator, .{
        .tag = value.tag,
        .value = value.data,
        .total_len = value.data.len + 2,
    });
}

fn versionText(version: Version) []const u8 {
    return switch (version) {
        .v1 => "SNMPv1",
        .v2c => "SNMPv2c",
        .v3 => "SNMPv3",
    };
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

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

const FakeUdpClient = sock.FakeUdpClient;
const FakeResponse = sock.FakeResponse;

test "snmp_v1_community_public_default" {
    const config = Config{};
    try std.testing.expectEqual(Version.v1, config.version);
    try std.testing.expectEqualStrings(default_community, config.community);
    try std.testing.expect(config.md5_auth);
    try std.testing.expect(!config.display);
    try std.testing.expectEqual(
        @as(u32, 10_000),
        config.timeout_ms,
    );
}

test "snmp_get_prints_synth_value" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const request_id: i64 = 0x1234;
    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 161,
        .payload = try makeResponse(
            allocator,
            .v1,
            "public",
            request_id,
            0,
            0,
            oid,
            .{ .tag = 0x04, .data = "router" },
        ),
    }};
    defer {
        for (responses) |response| {
            allocator.free(response.payload);
        }
    }
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{ .request_id_seed = 0x1234 },
    );
    var result = try session.get(oid);
    defer result.deinit();
    try std.testing.expectEqualStrings("'router'", result.value_text);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
}

test "snmp_set_prints_set_value" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.4.0");
    defer oid.deinit();
    const payload = try makeResponse(
        allocator,
        .v1,
        "public",
        0x7777,
        0,
        0,
        oid,
        .{ .tag = 0x02, .data = &.{9} },
    );
    defer allocator.free(payload);
    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 161,
        .payload = payload,
    }};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{ .request_id_seed = 0x7777 },
    );

    var result = try session.set(oid, .{ .tag = 0x02, .data = &.{1} });
    defer result.deinit();
    try std.testing.expectEqualStrings("9", result.value_text);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    var request = try decodeMessage(allocator, transport.sent.items[0]);
    defer request.deinit();
    try std.testing.expectEqual(PduType.set_request, request.pdu_type);
    try std.testing.expectEqual(@as(usize, 1), request.varbinds.items.len);
    try std.testing.expectEqual(@as(u8, 0x02), request.varbinds.items[0].value.tag);
    try std.testing.expectEqualSlices(
        u8,
        &.{1},
        request.varbinds.items[0].value.data,
    );
}

test "snmp_walk_getnext_until_dataend" {
    const allocator = std.testing.allocator;
    var start = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1");
    defer start.deinit();
    var first = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer first.deinit();
    var second = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.2.0");
    defer second.deinit();
    const source = try ipAddress(allocator, "192.0.2.1");
    const first_payload = try makeResponse(
        allocator,
        .v2c,
        "public",
        0x1234,
        0,
        0,
        first,
        .{ .tag = 0x04, .data = "router" },
    );
    defer allocator.free(first_payload);
    const second_payload = try makeResponse(
        allocator,
        .v2c,
        "public",
        0x1235,
        0,
        0,
        second,
        .{ .tag = 0x02, .data = &.{42} },
    );
    defer allocator.free(second_payload);
    const end_payload = try makeResponse(
        allocator,
        .v2c,
        "public",
        0x1236,
        0,
        0,
        second,
        .{ .tag = 0x02, .data = &.{42} },
    );
    defer allocator.free(end_payload);
    const responses = [_]FakeResponse{
        .{ .source = source, .source_port = 161, .payload = first_payload },
        .{ .source = source, .source_port = 161, .payload = second_payload },
        .{ .source = source, .source_port = 161, .payload = end_payload },
    };
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .version = .v2c,
            .request_id_seed = 0x1234,
        },
    );

    var first_step = (try session.getNext(start)) orelse
        return error.TestUnexpectedResult;
    defer first_step.deinit();
    try std.testing.expect(first_step.oid.eql(first));
    try std.testing.expectEqualStrings("'router'", first_step.value_text);

    var second_step = (try session.getNext(first_step.oid)) orelse
        return error.TestUnexpectedResult;
    defer second_step.deinit();
    try std.testing.expect(second_step.oid.eql(second));
    try std.testing.expectEqualStrings("42", second_step.value_text);
    try std.testing.expect((try session.getNext(second_step.oid)) == null);

    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    for (transport.sent.items) |request_bytes| {
        var request = try decodeMessage(allocator, request_bytes);
        defer request.deinit();
        try std.testing.expectEqual(PduType.get_next_request, request.pdu_type);
    }
}

test "snmp_walk_v1_ends_on_errorstatus" {
    const allocator = std.testing.allocator;
    var start = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1");
    defer start.deinit();
    var next = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer next.deinit();
    const source = try ipAddress(allocator, "192.0.2.1");
    const first_payload = try makeResponse(
        allocator,
        .v1,
        "public",
        0x2000,
        0,
        0,
        next,
        .{ .tag = 0x02, .data = &.{1} },
    );
    defer allocator.free(first_payload);
    const end_payload = try makeResponse(
        allocator,
        .v1,
        "public",
        0x2001,
        2,
        0,
        next,
        .{ .tag = 0x05, .data = &.{} },
    );
    defer allocator.free(end_payload);
    const responses = [_]FakeResponse{
        .{ .source = source, .source_port = 161, .payload = first_payload },
        .{ .source = source, .source_port = 161, .payload = end_payload },
    };
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{ .request_id_seed = 0x2000 },
    );

    var step = (try session.getNext(start)) orelse
        return error.TestUnexpectedResult;
    defer step.deinit();
    try std.testing.expect(step.oid.eql(next));
    try std.testing.expectEqualStrings("1", step.value_text);
    try std.testing.expect((try session.getNext(step.oid)) == null);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
}

test "snmp_trap_v1_no_reply" {
    const allocator = std.testing.allocator;
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    var oid_name = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid_name.deinit();
    const trap = Trap{
        .enterprise = enterprise,
        .agent_address = try ip.Ipv4Address.parse("192.0.2.10"),
        .trap_type = 3,
        .specific_trap = 7,
        .timestamp = 12345,
        .oid_name = oid_name,
        .value = .{ .tag = 0x04, .data = "router" },
    };
    const responses = [_]FakeResponse{};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{},
    );

    try session.sendTrap(trap);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, 0),
        transport.timeout_requests.items.len,
    );

    var decoded = try decodeMessage(allocator, transport.sent.items[0]);
    defer decoded.deinit();
    try std.testing.expectEqual(Version.v1, decoded.version);
    try std.testing.expectEqual(PduType.trap, decoded.pdu_type);
    const fields = decoded.trap.?;
    try std.testing.expect(fields.enterprise.eql(enterprise));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 192, 0, 2, 10 },
        &fields.agent_address.octets,
    );
    try std.testing.expectEqual(@as(i64, 3), fields.trap_type);
    try std.testing.expectEqual(@as(i64, 7), fields.specific_trap);
    try std.testing.expectEqual(@as(u64, 12345), fields.timestamp);
    try std.testing.expectEqual(@as(usize, 1), decoded.varbinds.items.len);
    try std.testing.expect(decoded.varbinds.items[0].oid.eql(oid_name));
    try std.testing.expectEqual(@as(u8, 0x04), decoded.varbinds.items[0].value.tag);
    try std.testing.expectEqualStrings(
        "router",
        decoded.varbinds.items[0].value.data,
    );
}

test "snmp_trap2_three_varbinds" {
    const allocator = std.testing.allocator;
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    var oid_name = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9.1.1");
    defer oid_name.deinit();
    var expected_sys_oid = try asn1.Oid.parse(
        allocator,
        sys_up_time_oid,
    );
    defer expected_sys_oid.deinit();
    var expected_trap_oid = try asn1.Oid.parse(
        allocator,
        snmp_trap_oid,
    );
    defer expected_trap_oid.deinit();
    const trap = Trap2{
        .enterprise = enterprise,
        .timestamp = 100,
        .oid_name = oid_name,
        .value = .{ .tag = 0x04, .data = "alert" },
    };
    const responses = [_]FakeResponse{};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .version = .v2c,
            .request_id_seed = 0x4321,
        },
    );

    try session.sendTrap2(trap);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, 0),
        transport.timeout_requests.items.len,
    );

    var decoded = try decodeMessage(allocator, transport.sent.items[0]);
    defer decoded.deinit();
    try std.testing.expectEqual(Version.v2c, decoded.version);
    try std.testing.expectEqual(PduType.trap2, decoded.pdu_type);
    try std.testing.expectEqual(@as(i64, 0x4321), decoded.request_id);
    try std.testing.expectEqual(@as(i64, 0), decoded.error_status);
    try std.testing.expectEqual(@as(i64, 0), decoded.error_index);
    try std.testing.expectEqual(@as(usize, 3), decoded.varbinds.items.len);

    const sys_var = decoded.varbinds.items[0];
    try std.testing.expect(sys_var.oid.eql(expected_sys_oid));
    try std.testing.expectEqual(@as(u8, 0x43), sys_var.value.tag);
    try std.testing.expectEqual(
        @as(u64, 100),
        try decodeUnsigned(sys_var.value.data),
    );

    const trap_var = decoded.varbinds.items[1];
    try std.testing.expect(trap_var.oid.eql(expected_trap_oid));
    try std.testing.expectEqual(@as(u8, 0x06), trap_var.value.tag);
    var trap_value_oid = try decodeOid(allocator, trap_var.value.data);
    defer trap_value_oid.deinit();
    try std.testing.expect(trap_value_oid.eql(enterprise));

    const user_var = decoded.varbinds.items[2];
    try std.testing.expect(user_var.oid.eql(oid_name));
    try std.testing.expectEqual(@as(u8, 0x04), user_var.value.tag);
    try std.testing.expectEqualStrings("alert", user_var.value.data);
}

test "snmp_inform_waits_response" {
    const allocator = std.testing.allocator;
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    var oid_name = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9.1.1");
    defer oid_name.deinit();
    const payload = try makeThreeVarbindResponse(
        allocator,
        .v2c,
        "public",
        0x5555,
        0,
        oid_name,
    );
    defer allocator.free(payload);
    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 162,
        .payload = payload,
    }};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{
            .version = .v2c,
            .request_id_seed = 0x5555,
        },
    );

    try session.inform(.{
        .enterprise = enterprise,
        .timestamp = 200,
        .oid_name = oid_name,
        .value = .{ .tag = 0x04, .data = "info" },
    });
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, 1),
        transport.timeout_requests.items.len,
    );
    var request = try decodeMessage(allocator, transport.sent.items[0]);
    defer request.deinit();
    try std.testing.expectEqual(PduType.inform_request, request.pdu_type);
    try std.testing.expectEqual(@as(usize, 3), request.varbinds.items.len);
}

test "snmp_bad_response_is_protocol_error" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const payload = try makeResponse(
        allocator,
        .v1,
        "public",
        0x1234,
        2,
        0,
        oid,
        .{ .tag = 0x02, .data = &.{1} },
    );
    defer allocator.free(payload);
    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 161,
        .payload = payload,
    }};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        .{ .request_id_seed = 0x1234 },
    );
    try std.testing.expectError(error.Protocol, session.get(oid));
}

test "snmp_display_off_by_default" {
    const allocator = std.testing.allocator;
    var trace = std.Io.Writer.Allocating.init(allocator);
    defer trace.deinit();
    const config = Config{
        .version = .v2c,
        .display_writer = &trace.writer,
    };
    try std.testing.expect(!config.display);
    try std.testing.expectEqual(@as(usize, 0), trace.written().len);
}

test "snmp_display_array_v1_response" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const payload = try encodeResponse(
        allocator,
        .{ .version = .v1, .community = "public" },
        123,
        2,
        1,
        oid,
        .{ .tag = 0x04, .data = "router" },
    );
    defer allocator.free(payload);
    var message = try decodeMessage(allocator, payload);
    defer message.deinit();
    const text = try formatMessage(allocator, &message);
    defer allocator.free(text);

    try expectArrayBoxShape(text, "SNMP");
    try expectArrayBoxLine(text, " version: 0 (SNMPv1)");
    try expectArrayBoxLine(text, " community: 'public'");
    try expectArrayBoxLine(text, " Response:");
    try expectArrayBoxLine(text, "  requestid: 123");
    try expectArrayBoxLine(text, "  errorstatus: 2 (no such name)");
    try expectArrayBoxLine(text, "  errorindex: 1");
    try expectArrayBoxLine(
        text,
        "  .1.3.6.1.2.1.1.1.0: 'router'",
    );
}

test "snmp_display_array_wraps_long_fields" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(
        allocator,
        ".1.3.6.1.4.1.9.1.2.3.4.5.6.7.8.9.10.11.12",
    );
    defer oid.deinit();
    const long_community =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const payload = try encodeResponse(
        allocator,
        .{ .version = .v2c, .community = long_community },
        1,
        0,
        0,
        oid,
        .{ .tag = 0x04, .data = "ok" },
    );
    defer allocator.free(payload);
    var message = try decodeMessage(allocator, payload);
    defer message.deinit();
    const text = try formatMessage(allocator, &message);
    defer allocator.free(text);

    try expectArrayBoxShape(text, "SNMP");
    const community_line = findArrayBoxLinePrefix(text, " community: '") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 62), community_line.len);
    try std.testing.expectEqual(
        @as(usize, 49),
        countByte(community_line, 'a'),
    );
    try std.testing.expectEqual(
        @as(usize, 11),
        countByte(text, '\n'),
    );
    try expectArrayBoxLine(
        text,
        "  .1.3.6.1.4.1.9.1.2.3.4.5.6.7.8.9.10.11.12:",
    );
    try expectArrayBoxLine(text, " 'ok'");
}

test "snmp_display_array_v1_trap" {
    const allocator = std.testing.allocator;
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    var oid_name = try asn1.Oid.parse(
        allocator,
        ".1.3.6.1.4.1.9.7.1",
    );
    defer oid_name.deinit();
    const payload = try encodeTrap(
        allocator,
        .{ .version = .v1, .community = "public" },
        .{
            .enterprise = enterprise,
            .agent_address = .{ .octets = .{ 192, 0, 2, 10 } },
            .trap_type = 3,
            .specific_trap = 7,
            .timestamp = 12345,
            .oid_name = oid_name,
            .value = .{ .tag = 0x04, .data = "link" },
        },
    );
    defer allocator.free(payload);
    var message = try decodeMessage(allocator, payload);
    defer message.deinit();
    const text = try formatMessage(allocator, &message);
    defer allocator.free(text);

    try expectArrayBoxShape(text, "SNMP");
    try expectArrayBoxLine(text, " Trap:");
    try expectArrayBoxLine(text, "  enterprise: .1.3.6.1.4.1.9");
    try expectArrayBoxLine(text, "  agent: 192.0.2.10");
    try expectArrayBoxLine(text, "  traptype: 3 (link up)");
    try expectArrayBoxLine(text, "  specifictrap: 7");
    try expectArrayBoxLine(text, "  timestamp: 12345");
    try expectArrayBoxLine(
        text,
        "  .1.3.6.1.4.1.9.7.1: 'link'",
    );
}

test "snmp_display_array_v3_usm" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const payload = try encodeResponse(
        allocator,
        .{
            .version = .v3,
            .username = "user",
            .password = "secret",
            .authoritative_engine_id = "engine01",
            .authoritative_engine_boots = 7,
            .authoritative_engine_time = 11,
            .context_engine_id = "ctx-engine",
            .context_name = "ctx",
        },
        0x2000,
        0,
        0,
        oid,
        .{ .tag = 0x04, .data = "value" },
    );
    defer allocator.free(payload);
    var message = try decodeMessage(allocator, payload);
    defer message.deinit();
    const text = try formatMessage(allocator, &message);
    defer allocator.free(text);

    try expectArrayBoxShape(text, "SNMP");
    try expectArrayBoxLine(text, " version: 3 (SNMPv3)");
    try expectArrayBoxLine(text, " id: 8192");
    try expectArrayBoxLine(text, " maxsize: 1472");
    try expectArrayBoxLine(
        text,
        " flags: 00000001 (!reportable,!priv,auth)",
    );
    try expectArrayBoxLine(text, " securitymodel: 3 (usm)");
    try expectArrayBoxLine(text, " securityparameters:");
    try expectArrayBoxLine(
        text,
        "  authoritativeengineid: 656e67696e653031",
    );
    try expectArrayBoxLine(
        text,
        "  authoritativeengineboots: 7",
    );
    try expectArrayBoxLine(
        text,
        "  authoritativeenginetime: 11",
    );
    try expectArrayBoxLine(text, "  username: 'user'");
    try std.testing.expect(
        findArrayBoxLinePrefix(
            text,
            "  authenticationparameters: ",
        ) != null,
    );
    try expectArrayBoxLine(text, "  privacyparameters:");
    try expectArrayBoxLine(
        text,
        " contextengineid: 6374782d656e67696e65",
    );
    try expectArrayBoxLine(text, " contextname: 'ctx'");
    try expectArrayBoxLine(text, " Response:");
}

test "snmp_display_array_getbulk_fields" {
    const allocator = std.testing.allocator;
    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try appendSigned(allocator, &pdu, 0x02, 99);
    try appendSigned(allocator, &pdu, 0x02, 3);
    try appendSigned(allocator, &pdu, 0x02, 10);
    try appendTlv(allocator, &pdu, 0x30, &.{});
    const payload = try encodeMessageWithPdu(
        allocator,
        .{ .version = .v2c, .community = "public" },
        99,
        .get_bulk_request,
        pdu.items,
    );
    defer allocator.free(payload);
    var message = try decodeMessage(allocator, payload);
    defer message.deinit();
    const text = try formatMessage(allocator, &message);
    defer allocator.free(text);

    try expectArrayBoxShape(text, "SNMP");
    try expectArrayBoxLine(text, " GetBulkRequest:");
    try expectArrayBoxLine(text, "  requestid: 99");
    try expectArrayBoxLine(text, "  nonrepeaters: 3");
    try expectArrayBoxLine(text, "  maxrepetitions: 10");
}

test "snmp_display_array_label_tables" {
    const statuses = [_][]const u8{
        "no error",
        "too big",
        "no such name",
        "bad value",
        "read only",
        "gen err",
        "no access",
        "wrong type",
        "wrong length",
        "wrong encoding",
        "wrong value",
        "no creation",
        "inconsistent value",
        "resource unavailable",
        "commit failed",
        "undo failed",
        "authorization error",
        "not writable",
        "inconsistent name",
    };
    for (statuses, 0..) |expected, index| {
        try std.testing.expectEqualStrings(
            expected,
            errorStatusText(@intCast(index)),
        );
    }
    try std.testing.expectEqualStrings("unknown", errorStatusText(19));

    const trap_types = [_][]const u8{
        "cold start",
        "warn start",
        "link down",
        "link up",
        "authentication failure",
        "egp neighbor loss",
        "enterprise specific",
    };
    for (trap_types, 0..) |expected, index| {
        try std.testing.expectEqualStrings(
            expected,
            trapTypeText(@intCast(index)),
        );
    }
    try std.testing.expectEqualStrings("unknown", trapTypeText(7));

    const flag_texts = [_][]const u8{
        "!reportable,!priv,!auth",
        "!reportable,!priv,auth",
        "!reportable,priv,!auth",
        "!reportable,priv,auth",
        "reportable,!priv,!auth",
        "reportable,!priv,auth",
        "reportable,priv,!auth",
        "reportable,priv,auth",
    };
    for (flag_texts, 0..) |expected, index| {
        try std.testing.expectEqualStrings(
            expected,
            snmp3FlagsText(@intCast(index)),
        );
    }

    try std.testing.expectEqualStrings("any", securityModelText(0));
    try std.testing.expectEqualStrings("1", securityModelText(1));
    try std.testing.expectEqualStrings("2c", securityModelText(2));
    try std.testing.expectEqualStrings("usm", securityModelText(3));
    try std.testing.expectEqualStrings("unknown", securityModelText(4));

    try std.testing.expectEqualStrings(
        "GetRequest",
        pduDisplayText(.get_request),
    );
    try std.testing.expectEqualStrings(
        "GetNextRequest",
        pduDisplayText(.get_next_request),
    );
    try std.testing.expectEqualStrings(
        "GetBulkRequest",
        pduDisplayText(.get_bulk_request),
    );
    try std.testing.expectEqualStrings(
        "InformRequest",
        pduDisplayText(.inform_request),
    );
    try std.testing.expectEqualStrings("Trap2", pduDisplayText(.trap2));
    try std.testing.expectEqualStrings("Report", pduDisplayText(.report));
}

test "snmp_v3_usm_md5_vector" {
    const password = "maplesyrup";
    const engine_id = [_]u8{
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    };
    const expected_kul = [_]u8{
        0x52, 0x6f, 0x5e, 0xed, 0x9f, 0xcc, 0xe2, 0x6f,
        0x89, 0x64, 0xc2, 0x93, 0x07, 0x87, 0xd8, 0x2b,
    };
    const expected_auth = [_]u8{
        0x22, 0x1d, 0x0a, 0x47, 0x02, 0x4f,
        0x2b, 0x0f, 0x20, 0x85, 0xe3, 0xd5,
    };
    const kul = try usmLocalizedKey(password, &engine_id);
    try std.testing.expectEqualSlices(u8, &expected_kul, &kul);
    const auth = try usmAuthDigest(password, &engine_id, "abc");
    try std.testing.expectEqualSlices(u8, &expected_auth, &auth);
}

test "snmp_v3_md5auth_default_on" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const config = Config{
        .version = .v3,
        .username = "user",
        .password = "secret",
        .authoritative_engine_id = "engine01",
        .authoritative_engine_boots = 5,
        .authoritative_engine_time = 9,
        .request_id_seed = 0x1234,
    };
    try std.testing.expect(config.md5_auth);
    const payload = try encodeResponse(
        allocator,
        config,
        0x1234,
        0,
        0,
        oid,
        .{ .tag = 0x04, .data = "router" },
    );
    defer allocator.free(payload);
    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 161,
        .payload = payload,
    }};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        config,
    );
    var result = try session.get(oid);
    defer result.deinit();
    try std.testing.expectEqualStrings("'router'", result.value_text);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);

    var request = try decodeMessage(allocator, transport.sent.items[0]);
    defer request.deinit();
    try std.testing.expectEqual(Version.v3, request.version);
    try std.testing.expectEqual(@as(u8, snmp3_flag_auth), request.flags);
    try std.testing.expectEqual(@as(i64, 0x1234), request.message_id);
    const usm = request.usm.?;
    try std.testing.expectEqualStrings("engine01", usm.authoritative_engine_id);
    try std.testing.expectEqualStrings("user", usm.username);
    try std.testing.expectEqual(
        @as(usize, snmp3_auth_parameter_len),
        usm.authentication_parameters.len,
    );
    try std.testing.expect(usmAuthValid(
        config.password,
        usm.authoritative_engine_id,
        transport.sent.items[0],
        usm,
    ));
}

test "snmp_v3_engine_discovery_roundtrip" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const client_config = Config{
        .version = .v3,
        .username = "user",
        .password = "secret",
        .context_name = "ctx",
        .request_id_seed = 0x2000,
    };
    const probe_response = try encodeResponse(
        allocator,
        .{
            .version = .v3,
            .md5_auth = false,
            .authoritative_engine_id = "engine01",
            .authoritative_engine_boots = 7,
            .authoritative_engine_time = 11,
        },
        0x2000,
        0,
        0,
        oid,
        .{ .tag = 0x05, .data = &.{} },
    );
    defer allocator.free(probe_response);
    const response = try encodeResponse(
        allocator,
        .{
            .version = .v3,
            .username = "user",
            .password = "secret",
            .authoritative_engine_id = "engine01",
            .authoritative_engine_boots = 7,
            .authoritative_engine_time = 11,
            .context_name = "ctx",
        },
        0x2001,
        0,
        0,
        oid,
        .{ .tag = 0x04, .data = "discovered" },
    );
    defer allocator.free(response);
    const responses = [_]FakeResponse{
        .{
            .source = try ipAddress(allocator, "192.0.2.1"),
            .source_port = 161,
            .payload = probe_response,
        },
        .{
            .source = try ipAddress(allocator, "192.0.2.1"),
            .source_port = 161,
            .payload = response,
        },
    };
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        client_config,
    );
    var result = try session.get(oid);
    defer result.deinit();
    try std.testing.expectEqualStrings("'discovered'", result.value_text);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);

    var probe = try decodeMessage(allocator, transport.sent.items[0]);
    defer probe.deinit();
    try std.testing.expectEqual(@as(u8, snmp3_flag_reportable), probe.flags);
    try std.testing.expectEqual(@as(usize, 0), probe.varbinds.items.len);
    const probe_usm = probe.usm.?;
    try std.testing.expectEqual(@as(usize, 0), probe_usm.authoritative_engine_id.len);
    try std.testing.expectEqual(@as(usize, 0), probe_usm.username.len);

    var request = try decodeMessage(allocator, transport.sent.items[1]);
    defer request.deinit();
    try std.testing.expectEqual(@as(u8, snmp3_flag_auth), request.flags);
    try std.testing.expectEqualStrings("engine01", request.usm.?.authoritative_engine_id);
    try std.testing.expectEqual(@as(i64, 7), request.usm.?.authoritative_engine_boots);
    try std.testing.expectEqual(@as(i64, 11), request.usm.?.authoritative_engine_time);
    try std.testing.expectEqualStrings("user", request.usm.?.username);
    try std.testing.expectEqualStrings("engine01", request.context_engine_id);
    try std.testing.expectEqualStrings("ctx", request.context_name);
}

test "snmp_v3_rejects_bad_md5_digest" {
    const allocator = std.testing.allocator;
    var oid = try asn1.Oid.parse(allocator, ".1.3.6.1.2.1.1.1.0");
    defer oid.deinit();
    const config = Config{
        .version = .v3,
        .username = "user",
        .password = "secret",
        .authoritative_engine_id = "engine01",
        .request_id_seed = 0x3000,
    };
    const valid = try encodeResponse(
        allocator,
        config,
        0x3000,
        0,
        0,
        oid,
        .{ .tag = 0x04, .data = "bad" },
    );
    defer allocator.free(valid);
    var decoded = try decodeMessage(allocator, valid);
    const auth_offset = decoded.usm.?.authentication_parameters_offset;
    decoded.deinit();
    const tampered = try allocator.dupe(u8, valid);
    defer allocator.free(tampered);
    tampered[auth_offset] ^= 0x80;

    const responses = [_]FakeResponse{.{
        .source = try ipAddress(allocator, "192.0.2.1"),
        .source_port = 161,
        .payload = tampered,
    }};
    var transport = FakeUdpClient.init(allocator, &responses);
    defer transport.deinit();
    var session = Session(*FakeUdpClient).init(
        allocator,
        std.testing.io,
        &transport,
        config,
    );
    try std.testing.expectError(error.Protocol, session.get(oid));
}

fn ipAddress(
    allocator: std.mem.Allocator,
    text: []const u8,
) !@import("ip.zig").IpAddress {
    _ = allocator;
    return @import("ip.zig").IpAddress.parse(text);
}

fn makeResponse(
    allocator: std.mem.Allocator,
    version: Version,
    community: []const u8,
    request_id: i64,
    error_status: i64,
    error_index: i64,
    oid: asn1.Oid,
    value: Value,
) ![]u8 {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try asn1.appendOid(allocator, &varbind, oid);
    try asn1.appendTlv(allocator, &varbind, value.tag, value.data);
    var varbind_tlv: std.ArrayList(u8) = .empty;
    defer varbind_tlv.deinit(allocator);
    try asn1.appendTlv(allocator, &varbind_tlv, 0x30, varbind.items);
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try asn1.appendTlv(allocator, &varlist, 0x30, varbind_tlv.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try asn1.appendSigned(allocator, &pdu, 0x02, request_id);
    try asn1.appendSigned(allocator, &pdu, 0x02, error_status);
    try asn1.appendSigned(allocator, &pdu, 0x02, error_index);
    pdu.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try asn1.appendSigned(
        allocator,
        &content,
        0x02,
        version.wireValue(),
    );
    try asn1.appendOctetString(allocator, &content, community);
    try asn1.appendTlv(allocator, &content, 0xA2, pdu.items);
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try asn1.appendTlv(allocator, &packet, 0x30, content.items);
    return packet.toOwnedSlice(allocator);
}

fn makeThreeVarbindResponse(
    allocator: std.mem.Allocator,
    version: Version,
    community: []const u8,
    request_id: i64,
    error_status: i64,
    third_oid: asn1.Oid,
) ![]u8 {
    var sys_oid = try asn1.Oid.parse(allocator, sys_up_time_oid);
    defer sys_oid.deinit();
    var trap_oid = try asn1.Oid.parse(allocator, snmp_trap_oid);
    defer trap_oid.deinit();
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    var varbinds: std.ArrayList(u8) = .empty;
    defer varbinds.deinit(allocator);
    try appendVarbindUnsigned(allocator, &varbinds, sys_oid, 0x43, 100);
    try appendVarbindOid(allocator, &varbinds, trap_oid, enterprise);
    try appendVarbind(
        allocator,
        &varbinds,
        third_oid,
        .{ .tag = 0x04, .data = "ok" },
    );
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try appendTlv(allocator, &varlist, 0x30, varbinds.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try appendSigned(allocator, &pdu, 0x02, request_id);
    try appendSigned(allocator, &pdu, 0x02, error_status);
    try appendSigned(allocator, &pdu, 0x02, 0);
    pdu.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try appendSigned(
        allocator,
        &content,
        0x02,
        version.wireValue(),
    );
    try appendOctetString(allocator, &content, community);
    try appendTlv(allocator, &content, PduType.response.tag(), pdu.items);
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try appendTlv(allocator, &packet, 0x30, content.items);
    return packet.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn expectArrayBoxShape(text: []const u8, title: []const u8) !void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    const header = lines.next() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 65), header.len);
    try std.testing.expect(std.mem.startsWith(u8, header, title));
    try std.testing.expectEqual(@as(u8, '.'), header[64]);
    for (header[title.len..64]) |byte| {
        try std.testing.expectEqual(@as(u8, '_'), byte);
    }
    var has_box_line = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        try std.testing.expectEqual(@as(usize, 65), line.len);
        try std.testing.expectEqual(@as(u8, '|'), line[0]);
        try std.testing.expectEqual(@as(u8, '|'), line[64]);
        has_box_line = true;
    }
    try std.testing.expect(has_box_line);
}

fn findArrayBoxLinePrefix(
    text: []const u8,
    prefix: []const u8,
) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len != 65 or line[0] != '|' or line[64] != '|') continue;
        const detail = std.mem.trimEnd(u8, line[1..64], " ");
        if (std.mem.startsWith(u8, detail, prefix)) return detail;
    }
    return null;
}

fn expectArrayBoxLine(text: []const u8, expected: []const u8) !void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len != 65 or line[0] != '|' or line[64] != '|') continue;
        const detail = std.mem.trimEnd(u8, line[1..64], " ");
        if (std.mem.eql(u8, detail, expected)) return;
    }
    std.debug.print("missing array line: {s}\n", .{expected});
    return error.TestUnexpectedResult;
}

fn countByte(text: []const u8, byte: u8) usize {
    var count: usize = 0;
    for (text) |item| {
        if (item == byte) count += 1;
    }
    return count;
}
