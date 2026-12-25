//! DHCPv6 报文编解码（STD 102 / RFC 9915，2026-01）。
//!
//! RFC 9915 取代 RFC 8415；IA_TA、Server Unicast 和 UseMulticast 已退出标准。
//! 解码保留旧选项的原始 TLV 以便抓包分析，但不再为它们提供新的 typed 构造器。
//! 本模块为 sans-I/O：只处理字节、长度、错误和资源上限，不打开套接字、不读时钟。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");

pub const Ipv6Address = ip.Ipv6Address;

/// 客户端 DHCPv6 UDP 端口。
pub const client_port: u16 = 546;
/// 服务端/中继 DHCPv6 UDP 端口。
pub const server_port: u16 = 547;
/// 客户端/服务端消息固定头长度：msg-type + 24 位 transaction-id。
pub const client_server_header_len: usize = 4;
/// Relay-forward/Relay-reply 固定头长度。
pub const relay_header_len: usize = 34;
/// 选项固定头长度：code + len。
pub const option_header_len: usize = 4;
/// DHCPv6 消息的最大线长度（受 UDP 长度上限约束）。
pub const max_message_wire_len: usize = 65_535;
/// 完整 DUID 的最小长度：2 字节类型 + 至少 1 字节标识。
pub const min_duid_wire_len: usize = 3;
/// 完整 DUID 的最大长度：2 字节类型 + 最多 128 字节标识（RFC 9915 11.1）。
pub const max_duid_wire_len: usize = 130;
/// `All_DHCP_Relay_Agents_and_Servers` 链路本地组播地址（ff02::1:2）。
pub const all_relay_agents_and_servers = Ipv6Address.fromGroups(
    .{ 0xff02, 0, 0, 0, 0, 1, 0, 2 },
);

/// RFC 9915 消息类型（1–13）；未知/未来类型保留原始数值。
pub const MessageType = union(enum) {
    solicit,
    advertise,
    request,
    confirm,
    renew,
    rebind,
    reply,
    release,
    decline,
    reconfigure,
    information_request,
    relay_forw,
    relay_repl,
    other: u8,

    /// 从线上字节解析。
    pub fn fromU8(value: u8) MessageType {
        return switch (value) {
            1 => .solicit,
            2 => .advertise,
            3 => .request,
            4 => .confirm,
            5 => .renew,
            6 => .rebind,
            7 => .reply,
            8 => .release,
            9 => .decline,
            10 => .reconfigure,
            11 => .information_request,
            12 => .relay_forw,
            13 => .relay_repl,
            else => .{ .other = value },
        };
    }

    /// 线上数值。
    pub fn asU8(self: MessageType) u8 {
        return switch (self) {
            .solicit => 1,
            .advertise => 2,
            .request => 3,
            .confirm => 4,
            .renew => 5,
            .rebind => 6,
            .reply => 7,
            .release => 8,
            .decline => 9,
            .reconfigure => 10,
            .information_request => 11,
            .relay_forw => 12,
            .relay_repl => 13,
            .other => |value| value,
        };
    }

    /// 是否为 Relay-forward/Relay-reply。
    pub fn isRelay(self: MessageType) bool {
        return switch (self) {
            .relay_forw, .relay_repl => true,
            .other => |value| value == 12 or value == 13,
            else => false,
        };
    }

    /// 标准名称；未知类型返回 null。
    pub fn knownName(self: MessageType) ?[]const u8 {
        return switch (self) {
            .solicit => "solicit",
            .advertise => "advertise",
            .request => "request",
            .confirm => "confirm",
            .renew => "renew",
            .rebind => "rebind",
            .reply => "reply",
            .release => "release",
            .decline => "decline",
            .reconfigure => "reconfigure",
            .information_request => "information-request",
            .relay_forw => "relay-forward",
            .relay_repl => "relay-reply",
            .other => null,
        };
    }

    /// 展示名称；未知类型返回 "other"。
    pub fn name(self: MessageType) []const u8 {
        return self.knownName() orelse "other";
    }

    /// 解析名称或十进制数值；名称大小写不敏感，接受连字符/下划线。
    pub fn parse(text: []const u8) ?MessageType {
        if (std.fmt.parseInt(u8, text, 10)) |value| return fromU8(value) else |_| {}
        if (std.ascii.eqlIgnoreCase(text, "solicit")) return .solicit;
        if (std.ascii.eqlIgnoreCase(text, "advertise")) return .advertise;
        if (std.ascii.eqlIgnoreCase(text, "request")) return .request;
        if (std.ascii.eqlIgnoreCase(text, "confirm")) return .confirm;
        if (std.ascii.eqlIgnoreCase(text, "renew")) return .renew;
        if (std.ascii.eqlIgnoreCase(text, "rebind")) return .rebind;
        if (std.ascii.eqlIgnoreCase(text, "reply")) return .reply;
        if (std.ascii.eqlIgnoreCase(text, "release")) return .release;
        if (std.ascii.eqlIgnoreCase(text, "decline")) return .decline;
        if (std.ascii.eqlIgnoreCase(text, "reconfigure")) return .reconfigure;
        if (std.ascii.eqlIgnoreCase(text, "information-request") or
            std.ascii.eqlIgnoreCase(text, "information_request") or
            std.ascii.eqlIgnoreCase(text, "info-request"))
        {
            return .information_request;
        }
        if (std.ascii.eqlIgnoreCase(text, "relay-forward") or
            std.ascii.eqlIgnoreCase(text, "relay_forward") or
            std.ascii.eqlIgnoreCase(text, "relay-forw") or
            std.ascii.eqlIgnoreCase(text, "relay_forw"))
        {
            return .relay_forw;
        }
        if (std.ascii.eqlIgnoreCase(text, "relay-reply") or
            std.ascii.eqlIgnoreCase(text, "relay_reply") or
            std.ascii.eqlIgnoreCase(text, "relay-repl") or
            std.ascii.eqlIgnoreCase(text, "relay_repl"))
        {
            return .relay_repl;
        }
        return null;
    }
};

/// RFC 9915 选项代码。
pub const option_code = struct {
    pub const client_id: u16 = 1;
    pub const server_id: u16 = 2;
    pub const ia_na: u16 = 3;
    /// RFC 9915 已移除；保留识别以分析旧抓包。
    pub const ia_ta_obsolete: u16 = 4;
    pub const iaaddr: u16 = 5;
    pub const oro: u16 = 6;
    pub const preference: u16 = 7;
    pub const elapsed_time: u16 = 8;
    pub const relay_msg: u16 = 9;
    pub const auth: u16 = 11;
    /// RFC 9915 已移除；保留识别以分析旧抓包。
    pub const unicast_obsolete: u16 = 12;
    pub const status_code: u16 = 13;
    pub const rapid_commit: u16 = 14;
    pub const user_class: u16 = 15;
    pub const vendor_class: u16 = 16;
    pub const vendor_opts: u16 = 17;
    pub const interface_id: u16 = 18;
    pub const reconf_msg: u16 = 19;
    pub const reconf_accept: u16 = 20;
    pub const ia_pd: u16 = 25;
    pub const iaprefix: u16 = 26;
    pub const info_refresh_time: u16 = 32;
    pub const sol_max_rt: u16 = 82;
    pub const inf_max_rt: u16 = 83;
};

/// 选项名称；未知选项返回 null。
pub fn optionName(code: u16) ?[]const u8 {
    return switch (code) {
        option_code.client_id => "client-id",
        option_code.server_id => "server-id",
        option_code.ia_na => "ia-na",
        option_code.ia_ta_obsolete => "ia-ta",
        option_code.iaaddr => "iaaddr",
        option_code.oro => "oro",
        option_code.preference => "preference",
        option_code.elapsed_time => "elapsed-time",
        option_code.relay_msg => "relay-msg",
        option_code.auth => "auth",
        option_code.unicast_obsolete => "unicast",
        option_code.status_code => "status-code",
        option_code.rapid_commit => "rapid-commit",
        option_code.user_class => "user-class",
        option_code.vendor_class => "vendor-class",
        option_code.vendor_opts => "vendor-opts",
        option_code.interface_id => "interface-id",
        option_code.reconf_msg => "reconf-msg",
        option_code.reconf_accept => "reconf-accept",
        option_code.ia_pd => "ia-pd",
        option_code.iaprefix => "iaprefix",
        option_code.info_refresh_time => "info-refresh-time",
        option_code.sol_max_rt => "sol-max-rt",
        option_code.inf_max_rt => "inf-max-rt",
        else => null,
    };
}

/// 是否为 RFC 9915 已移除的选项。
pub fn optionIsObsolete(code: u16) bool {
    return code == option_code.ia_ta_obsolete or
        code == option_code.unicast_obsolete;
}

/// RFC 9915 状态码。
pub const status_code = struct {
    pub const success: u16 = 0;
    pub const unspec_fail: u16 = 1;
    pub const no_addrs_avail: u16 = 2;
    pub const no_binding: u16 = 3;
    pub const not_on_link: u16 = 4;
    /// RFC 9915 已移除；保留识别以分析旧抓包。
    pub const use_multicast_obsolete: u16 = 5;
    pub const no_prefix_avail: u16 = 6;
};

/// 状态码名称；未知返回 null。
pub fn statusName(code: u16) ?[]const u8 {
    return switch (code) {
        status_code.success => "success",
        status_code.unspec_fail => "unspec-fail",
        status_code.no_addrs_avail => "no-addrs-avail",
        status_code.no_binding => "no-binding",
        status_code.not_on_link => "not-on-link",
        status_code.use_multicast_obsolete => "use-multicast",
        status_code.no_prefix_avail => "no-prefix-avail",
        else => null,
    };
}

/// 状态码是否已在 RFC 9915 移除。
pub fn statusIsObsolete(code: u16) bool {
    return code == status_code.use_multicast_obsolete;
}

/// 解码/验证的资源上限。
pub const Limits = struct {
    max_message_bytes: usize = max_message_wire_len,
    max_options: usize = 512,
    max_nesting_depth: u8 = 8,
};

/// 单个 DHCPv6 选项；`data` 借用原始消息。
pub const Option = struct {
    code: u16,
    data: []const u8,
};

/// 消息形态。
pub const Kind = enum {
    client_server,
    relay,
};

/// 解码后的 DHCPv6 消息。选项数据切片借用原始输入，调用方须保持输入存活。
pub const DecodedPacket = struct {
    allocator: std.mem.Allocator,
    kind: Kind,
    message_type: MessageType,
    transaction_id: u32 = 0,
    hop_count: u8 = 0,
    link_address: ?Ipv6Address = null,
    peer_address: ?Ipv6Address = null,
    options: []Option,

    /// 释放选项数组；不释放调用方的输入缓冲。
    pub fn deinit(self: *DecodedPacket) void {
        self.allocator.free(self.options);
        self.options = &.{};
    }

    /// 返回首个指定代码选项的数据。
    pub fn findOption(self: *const DecodedPacket, code: u16) ?[]const u8 {
        for (self.options) |option| {
            if (option.code == code) return option.data;
        }
        return null;
    }

    /// 是否包含指定选项。
    pub fn hasOption(self: *const DecodedPacket, code: u16) bool {
        return self.findOption(code) != null;
    }
};

/// 编码输入。
pub const MessageInput = union(enum) {
    client_server: struct {
        message_type: MessageType,
        transaction_id: u32 = 0,
        options: []const Option = &.{},
    },
    relay: struct {
        message_type: MessageType,
        hop_count: u8,
        link_address: Ipv6Address,
        peer_address: Ipv6Address,
        options: []const Option = &.{},
    },
};

/// DHCP Unique Identifier（DUID）。
pub const Duid = union(enum) {
    llt: struct {
        hardware_type: u16,
        time: u32,
        address: []const u8,
    },
    en: struct {
        enterprise_number: u32,
        identifier: []const u8,
    },
    ll: struct {
        hardware_type: u16,
        address: []const u8,
    },
    uuid: [16]u8,
    raw: struct {
        duid_type: u16,
        data: []const u8,
    },

    /// DUID 类型数值。
    pub fn duidType(self: Duid) u16 {
        return switch (self) {
            .llt => 1,
            .en => 2,
            .ll => 3,
            .uuid => 4,
            .raw => |value| value.duid_type,
        };
    }
};

/// DUID 类型展示名。
pub fn duidTypeName(duid_type: u16) []const u8 {
    return switch (duid_type) {
        1 => "llt",
        2 => "en",
        3 => "ll",
        4 => "uuid",
        else => "unknown",
    };
}

/// 解码后的 IA（IA_NA 或 IA_PD）；嵌套选项数组由 `deinit` 释放。
pub const DecodedIa = struct {
    allocator: std.mem.Allocator,
    iaid: u32,
    t1: u32,
    t2: u32,
    options: []Option,

    /// 释放嵌套选项数组。
    pub fn deinit(self: *DecodedIa) void {
        self.allocator.free(self.options);
        self.options = &.{};
    }
};

/// 解码后的 IA Address（仅 IA_NA 内的 option 5）。
pub const IaAddress = struct {
    allocator: std.mem.Allocator,
    address: Ipv6Address,
    preferred_lifetime: u32,
    valid_lifetime: u32,
    options: []Option,

    /// 释放嵌套选项数组。
    pub fn deinit(self: *IaAddress) void {
        self.allocator.free(self.options);
        self.options = &.{};
    }
};

/// 解码后的 IA Prefix（仅 IA_PD 内的 option 26）。
pub const IaPrefix = struct {
    allocator: std.mem.Allocator,
    preferred_lifetime: u32,
    valid_lifetime: u32,
    prefix_length: u8,
    prefix: Ipv6Address,
    options: []Option,

    /// 释放嵌套选项数组。
    pub fn deinit(self: *IaPrefix) void {
        self.allocator.free(self.options);
        self.options = &.{};
    }
};

/// 解码后的 Status Code（option 13）。
pub const Status = struct {
    code: u16,
    message: []const u8,
};

/// 解码一条完整 DHCPv6 消息。
///
/// 校验固定头、选项 TLV 边界、已知选项的嵌套结构和资源上限；失败返回
/// `InvalidParameter`。返回的选项数据借用 `bytes`。
pub fn decode(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedPacket {
    var budget: usize = 0;
    try validateMessageBytes(bytes, limits, &budget, 0);
    const message_type = MessageType.fromU8(bytes[0]);

    if (message_type.isRelay()) {
        const options = try parseOptionList(allocator, bytes[relay_header_len..]);
        errdefer allocator.free(options);
        return .{
            .allocator = allocator,
            .kind = .relay,
            .message_type = message_type,
            .hop_count = bytes[1],
            .link_address = Ipv6Address.fromBytes(bytes[2..18].*),
            .peer_address = Ipv6Address.fromBytes(bytes[18..34].*),
            .options = options,
        };
    }

    const options = try parseOptionList(allocator, bytes[client_server_header_len..]);
    errdefer allocator.free(options);
    return .{
        .allocator = allocator,
        .kind = .client_server,
        .message_type = message_type,
        .transaction_id = (@as(u32, bytes[1]) << 16) |
            (@as(u32, bytes[2]) << 8) |
            @as(u32, bytes[3]),
        .options = options,
    };
}

/// 编码一条完整 DHCPv6 消息。
pub fn encode(allocator: std.mem.Allocator, input: MessageInput) err.Error![]u8 {
    const limits = Limits{};
    switch (input) {
        .client_server => |message| {
            if (message.message_type.isRelay() or message.message_type.asU8() == 0) {
                return err.Error.InvalidParameter;
            }
            if (message.transaction_id > 0x00ff_ffff) return err.Error.InvalidParameter;
            const options_bytes = try encodeOptions(allocator, message.options);
            defer allocator.free(options_bytes);
            const total_length = std.math.add(
                usize,
                client_server_header_len,
                options_bytes.len,
            ) catch return err.Error.InvalidParameter;
            if (total_length > limits.max_message_bytes) return err.Error.InvalidParameter;
            const out = allocator.alloc(u8, total_length) catch
                return err.Error.OutOfMemory;
            errdefer allocator.free(out);
            out[0] = message.message_type.asU8();
            out[1] = @truncate(message.transaction_id >> 16);
            out[2] = @truncate(message.transaction_id >> 8);
            out[3] = @truncate(message.transaction_id);
            @memcpy(out[client_server_header_len..], options_bytes);
            return out;
        },
        .relay => |message| {
            if (!message.message_type.isRelay() or message.message_type.asU8() == 0) {
                return err.Error.InvalidParameter;
            }
            if (!optionsContainCode(message.options, option_code.relay_msg)) {
                return err.Error.InvalidParameter;
            }
            const options_bytes = try encodeOptions(allocator, message.options);
            defer allocator.free(options_bytes);
            const total_length = std.math.add(
                usize,
                relay_header_len,
                options_bytes.len,
            ) catch return err.Error.InvalidParameter;
            if (total_length > limits.max_message_bytes) return err.Error.InvalidParameter;
            const out = allocator.alloc(u8, total_length) catch
                return err.Error.OutOfMemory;
            errdefer allocator.free(out);
            out[0] = message.message_type.asU8();
            out[1] = message.hop_count;
            @memcpy(out[2..18], &message.link_address.octets);
            @memcpy(out[18..34], &message.peer_address.octets);
            @memcpy(out[relay_header_len..], options_bytes);
            return out;
        },
    }
}

/// 编码选项序列为连续 TLV 字节；校验选项代码、长度、已知结构和限额。
pub fn encodeOptions(
    allocator: std.mem.Allocator,
    options: []const Option,
) err.Error![]u8 {
    const limits = Limits{};
    var budget: usize = 0;
    var total_length: usize = 0;
    for (options) |option| {
        if (option.code == 0) return err.Error.InvalidParameter;
        if (option.data.len > std.math.maxInt(u16)) {
            return err.Error.InvalidParameter;
        }
        budget = std.math.add(usize, budget, 1) catch
            return err.Error.InvalidParameter;
        if (budget > limits.max_options) return err.Error.InvalidParameter;
        try validateOptionValue(
            option.code,
            option.data,
            limits,
            &budget,
            0,
        );
        const entry_length = std.math.add(
            usize,
            option_header_len,
            option.data.len,
        ) catch return err.Error.InvalidParameter;
        total_length = std.math.add(
            usize,
            total_length,
            entry_length,
        ) catch return err.Error.InvalidParameter;
        if (total_length > limits.max_message_bytes) return err.Error.InvalidParameter;
    }

    const out = allocator.alloc(u8, total_length) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    var cursor: usize = 0;
    for (options) |option| {
        std.mem.writeInt(u16, out[cursor..][0..2], option.code, .big);
        std.mem.writeInt(
            u16,
            out[cursor + 2 ..][0..2],
            @intCast(option.data.len),
            .big,
        );
        cursor += option_header_len;
        @memcpy(out[cursor..][0..option.data.len], option.data);
        cursor += option.data.len;
    }
    return out;
}

/// 解码 DUID；未知 DUID 类型返回 `.raw` 供分析。
pub fn decodeDuid(bytes: []const u8) err.Error!Duid {
    if (bytes.len < min_duid_wire_len or
        bytes.len > max_duid_wire_len)
    {
        return err.Error.InvalidParameter;
    }
    const duid_type = std.mem.readInt(u16, bytes[0..2], .big);
    switch (duid_type) {
        1 => {
            if (bytes.len < 9) return err.Error.InvalidParameter;
            return .{ .llt = .{
                .hardware_type = std.mem.readInt(u16, bytes[2..4], .big),
                .time = std.mem.readInt(u32, bytes[4..8], .big),
                .address = bytes[8..],
            } };
        },
        2 => {
            if (bytes.len < 7) return err.Error.InvalidParameter;
            return .{ .en = .{
                .enterprise_number = std.mem.readInt(u32, bytes[2..6], .big),
                .identifier = bytes[6..],
            } };
        },
        3 => {
            if (bytes.len < 5) return err.Error.InvalidParameter;
            return .{ .ll = .{
                .hardware_type = std.mem.readInt(u16, bytes[2..4], .big),
                .address = bytes[4..],
            } };
        },
        4 => {
            if (bytes.len != 18) return err.Error.InvalidParameter;
            return .{ .uuid = bytes[2..18].* };
        },
        else => return .{ .raw = .{
            .duid_type = duid_type,
            .data = bytes[2..],
        } },
    }
}

/// 编码 DUID。
pub fn encodeDuid(
    allocator: std.mem.Allocator,
    duid: Duid,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    switch (duid) {
        .llt => |value| {
            // 2 type + 2 hardware + 4 time + address <= 130.
            if (value.address.len == 0 or value.address.len > 122) {
                return err.Error.InvalidParameter;
            }
            try appendU16Big(&out, allocator, 1);
            try appendU16Big(&out, allocator, value.hardware_type);
            try appendU32Big(&out, allocator, value.time);
            out.appendSlice(allocator, value.address) catch
                return err.Error.OutOfMemory;
        },
        .en => |value| {
            // 2 type + 4 enterprise + identifier <= 130.
            if (value.identifier.len == 0 or value.identifier.len > 124) {
                return err.Error.InvalidParameter;
            }
            try appendU16Big(&out, allocator, 2);
            try appendU32Big(&out, allocator, value.enterprise_number);
            out.appendSlice(allocator, value.identifier) catch
                return err.Error.OutOfMemory;
        },
        .ll => |value| {
            // 2 type + 2 hardware + address <= 130.
            if (value.address.len == 0 or value.address.len > 126) {
                return err.Error.InvalidParameter;
            }
            try appendU16Big(&out, allocator, 3);
            try appendU16Big(&out, allocator, value.hardware_type);
            out.appendSlice(allocator, value.address) catch
                return err.Error.OutOfMemory;
        },
        .uuid => |value| {
            try appendU16Big(&out, allocator, 4);
            out.appendSlice(allocator, &value) catch
                return err.Error.OutOfMemory;
        },
        .raw => |value| {
            if (value.data.len == 0 or value.data.len > 128) {
                return err.Error.InvalidParameter;
            }
            try appendU16Big(&out, allocator, value.duid_type);
            out.appendSlice(allocator, value.data) catch
                return err.Error.OutOfMemory;
        },
    }
    return out.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

/// 解码 IA_NA/IA_PD 的选项数据。
pub fn decodeIa(
    allocator: std.mem.Allocator,
    data: []const u8,
) err.Error!DecodedIa {
    if (data.len < 12) return err.Error.InvalidParameter;
    var budget: usize = 0;
    try validateOptionsList(data[12..], Limits{}, &budget, 1);
    const options = try parseOptionList(allocator, data[12..]);
    return .{
        .allocator = allocator,
        .iaid = std.mem.readInt(u32, data[0..4], .big),
        .t1 = std.mem.readInt(u32, data[4..8], .big),
        .t2 = std.mem.readInt(u32, data[8..12], .big),
        .options = options,
    };
}

/// 编码 IA_NA/IA_PD 的选项数据（不含 option code/len）。
pub fn encodeIaPayload(
    allocator: std.mem.Allocator,
    iaid: u32,
    t1: u32,
    t2: u32,
    options: []const Option,
) err.Error![]u8 {
    const options_bytes = try encodeOptions(allocator, options);
    defer allocator.free(options_bytes);
    const total = std.math.add(usize, 12, options_bytes.len) catch
        return err.Error.InvalidParameter;
    if (total > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const out = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    std.mem.writeInt(u32, out[0..4], iaid, .big);
    std.mem.writeInt(u32, out[4..8], t1, .big);
    std.mem.writeInt(u32, out[8..12], t2, .big);
    @memcpy(out[12..], options_bytes);
    return out;
}

/// 解码 IA Address（option 5）的选项数据。
pub fn decodeIaAddress(
    allocator: std.mem.Allocator,
    data: []const u8,
) err.Error!IaAddress {
    if (data.len < 24) return err.Error.InvalidParameter;
    var budget: usize = 0;
    try validateOptionsList(data[24..], Limits{}, &budget, 1);
    const options = try parseOptionList(allocator, data[24..]);
    return .{
        .allocator = allocator,
        .address = Ipv6Address.fromBytes(data[0..16].*),
        .preferred_lifetime = std.mem.readInt(u32, data[16..20], .big),
        .valid_lifetime = std.mem.readInt(u32, data[20..24], .big),
        .options = options,
    };
}

/// 编码 IA Address 的选项数据。
pub fn encodeIaAddressPayload(
    allocator: std.mem.Allocator,
    address: Ipv6Address,
    preferred_lifetime: u32,
    valid_lifetime: u32,
    options: []const Option,
) err.Error![]u8 {
    const options_bytes = try encodeOptions(allocator, options);
    defer allocator.free(options_bytes);
    const total = std.math.add(usize, 24, options_bytes.len) catch
        return err.Error.InvalidParameter;
    if (total > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const out = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    @memcpy(out[0..16], &address.octets);
    std.mem.writeInt(u32, out[16..20], preferred_lifetime, .big);
    std.mem.writeInt(u32, out[20..24], valid_lifetime, .big);
    @memcpy(out[24..], options_bytes);
    return out;
}

/// 解码 IA Prefix（option 26）的选项数据。
pub fn decodeIaPrefix(
    allocator: std.mem.Allocator,
    data: []const u8,
) err.Error!IaPrefix {
    if (data.len < 25) return err.Error.InvalidParameter;
    const prefix_length = data[8];
    if (prefix_length > 128) return err.Error.InvalidParameter;
    var budget: usize = 0;
    try validateOptionsList(data[25..], Limits{}, &budget, 1);
    const options = try parseOptionList(allocator, data[25..]);
    return .{
        .allocator = allocator,
        .preferred_lifetime = std.mem.readInt(u32, data[0..4], .big),
        .valid_lifetime = std.mem.readInt(u32, data[4..8], .big),
        .prefix_length = prefix_length,
        .prefix = Ipv6Address.fromBytes(data[9..25].*),
        .options = options,
    };
}

/// 编码 IA Prefix 的选项数据。
pub fn encodeIaPrefixPayload(
    allocator: std.mem.Allocator,
    preferred_lifetime: u32,
    valid_lifetime: u32,
    prefix_length: u8,
    prefix: Ipv6Address,
    options: []const Option,
) err.Error![]u8 {
    if (prefix_length > 128) return err.Error.InvalidParameter;
    const options_bytes = try encodeOptions(allocator, options);
    defer allocator.free(options_bytes);
    const total = std.math.add(usize, 25, options_bytes.len) catch
        return err.Error.InvalidParameter;
    if (total > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const out = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    std.mem.writeInt(u32, out[0..4], preferred_lifetime, .big);
    std.mem.writeInt(u32, out[4..8], valid_lifetime, .big);
    out[8] = prefix_length;
    @memcpy(out[9..25], &prefix.octets);
    @memcpy(out[25..], options_bytes);
    return out;
}

/// 解码 Option Request（option 6）的代码列表。
pub fn decodeOro(
    allocator: std.mem.Allocator,
    data: []const u8,
) err.Error![]u16 {
    if (data.len % 2 != 0) return err.Error.InvalidParameter;
    const count = data.len / 2;
    const codes = allocator.alloc(u16, count) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(codes);
    for (codes, 0..) |*code, index| {
        code.* = std.mem.readInt(u16, data[index * 2 ..][0..2], .big);
    }
    return codes;
}

/// 编码 Option Request 的代码列表。
pub fn encodeOro(
    allocator: std.mem.Allocator,
    codes: []const u16,
) err.Error![]u8 {
    if (codes.len > std.math.maxInt(u16) / 2) {
        return err.Error.InvalidParameter;
    }
    const out = allocator.alloc(u8, codes.len * 2) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    for (codes, 0..) |code, index| {
        std.mem.writeInt(u16, out[index * 2 ..][0..2], code, .big);
    }
    return out;
}

/// 解码 Status Code（option 13）。
pub fn decodeStatus(data: []const u8) err.Error!Status {
    if (data.len < 2) return err.Error.InvalidParameter;
    const message = data[2..];
    if (!std.unicode.utf8ValidateSlice(message)) {
        return err.Error.InvalidParameter;
    }
    return .{
        .code = std.mem.readInt(u16, data[0..2], .big),
        .message = message,
    };
}

/// 编码 Status Code 的选项数据。
pub fn encodeStatus(
    allocator: std.mem.Allocator,
    status: Status,
) err.Error![]u8 {
    if (!std.unicode.utf8ValidateSlice(status.message)) {
        return err.Error.InvalidParameter;
    }
    const total = std.math.add(usize, 2, status.message.len) catch
        return err.Error.InvalidParameter;
    if (total > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    const out = allocator.alloc(u8, total) catch return err.Error.OutOfMemory;
    errdefer allocator.free(out);
    std.mem.writeInt(u16, out[0..2], status.code, .big);
    @memcpy(out[2..], status.message);
    return out;
}

/// 验证选项序列的结构、已知选项语义和资源上限。
pub fn validateOptions(
    bytes: []const u8,
    limits: Limits,
) err.Error!void {
    var budget: usize = 0;
    try validateOptionsList(bytes, limits, &budget, 0);
}

fn validateMessageBytes(
    bytes: []const u8,
    limits: Limits,
    budget: *usize,
    depth: u8,
) err.Error!void {
    if (bytes.len < client_server_header_len or
        bytes.len > limits.max_message_bytes)
    {
        return err.Error.InvalidParameter;
    }
    const message_type = MessageType.fromU8(bytes[0]);
    if (message_type.asU8() == 0) return err.Error.InvalidParameter;
    if (message_type.isRelay()) {
        if (bytes.len < relay_header_len) return err.Error.InvalidParameter;
        const options_bytes = bytes[relay_header_len..];
        try validateOptionsList(options_bytes, limits, budget, depth);
        if (!dhcpOptionsContainCode(options_bytes, option_code.relay_msg)) {
            return err.Error.InvalidParameter;
        }
    } else {
        try validateOptionsList(
            bytes[client_server_header_len..],
            limits,
            budget,
            depth,
        );
    }
}

fn validateOptionsList(
    bytes: []const u8,
    limits: Limits,
    budget: *usize,
    depth: u8,
) err.Error!void {
    if (depth > limits.max_nesting_depth) return err.Error.InvalidParameter;
    var cursor: usize = 0;
    while (cursor < bytes.len) {
        if (bytes.len - cursor < option_header_len) {
            return err.Error.InvalidParameter;
        }
        const code = std.mem.readInt(u16, bytes[cursor..][0..2], .big);
        if (code == 0) return err.Error.InvalidParameter;
        const data_len: usize = std.mem.readInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            .big,
        );
        const entry_len = std.math.add(
            usize,
            option_header_len,
            data_len,
        ) catch return err.Error.InvalidParameter;
        if (entry_len > bytes.len - cursor) return err.Error.InvalidParameter;
        budget.* = std.math.add(usize, budget.*, 1) catch
            return err.Error.InvalidParameter;
        if (budget.* > limits.max_options) return err.Error.InvalidParameter;
        try validateOptionValue(
            code,
            bytes[cursor + option_header_len .. cursor + entry_len],
            limits,
            budget,
            depth,
        );
        cursor += entry_len;
    }
}

fn nextNestingDepth(depth: u8) err.Error!u8 {
    return std.math.add(u8, depth, 1) catch err.Error.InvalidParameter;
}

fn validateOptionValue(
    code: u16,
    data: []const u8,
    limits: Limits,
    budget: *usize,
    depth: u8,
) err.Error!void {
    switch (code) {
        option_code.client_id, option_code.server_id => {
            _ = try decodeDuid(data);
        },
        option_code.ia_na => {
            if (data.len < 12) return err.Error.InvalidParameter;
            try validateOptionsList(
                data[12..],
                limits,
                budget,
                try nextNestingDepth(depth),
            );
        },
        // RFC 9915 removed these options; parse them as opaque legacy TLVs.
        option_code.ia_ta_obsolete, option_code.unicast_obsolete => {},
        option_code.iaaddr => {
            if (data.len < 24) return err.Error.InvalidParameter;
            try validateOptionsList(
                data[24..],
                limits,
                budget,
                try nextNestingDepth(depth),
            );
        },
        option_code.oro => {
            if (data.len % 2 != 0) return err.Error.InvalidParameter;
        },
        option_code.preference => {
            if (data.len != 1) return err.Error.InvalidParameter;
        },
        option_code.elapsed_time => {
            if (data.len != 2) return err.Error.InvalidParameter;
        },
        option_code.relay_msg => {
            try validateMessageBytes(
                data,
                limits,
                budget,
                try nextNestingDepth(depth),
            );
        },
        option_code.auth => {
            if (data.len < 11) return err.Error.InvalidParameter;
        },
        option_code.status_code => {
            _ = try decodeStatus(data);
        },
        option_code.rapid_commit => {
            if (data.len != 0) return err.Error.InvalidParameter;
        },
        option_code.user_class => {
            try validateLengthPrefixedItems(data, false);
        },
        option_code.vendor_class => {
            if (data.len < 4) return err.Error.InvalidParameter;
            try validateLengthPrefixedItems(data[4..], true);
        },
        option_code.vendor_opts => {
            if (data.len < 4) return err.Error.InvalidParameter;
            try validateVendorSuboptions(data[4..], limits, budget);
        },
        option_code.interface_id => {},
        option_code.reconf_msg => {
            if (data.len != 1) return err.Error.InvalidParameter;
            if (data[0] != 5 and data[0] != 6 and data[0] != 11) {
                return err.Error.InvalidParameter;
            }
        },
        option_code.reconf_accept => {
            if (data.len != 0) return err.Error.InvalidParameter;
        },
        option_code.ia_pd => {
            if (data.len < 12) return err.Error.InvalidParameter;
            try validateOptionsList(
                data[12..],
                limits,
                budget,
                try nextNestingDepth(depth),
            );
        },
        option_code.iaprefix => {
            if (data.len < 25) return err.Error.InvalidParameter;
            if (data[8] > 128) return err.Error.InvalidParameter;
            try validateOptionsList(
                data[25..],
                limits,
                budget,
                try nextNestingDepth(depth),
            );
        },
        option_code.info_refresh_time => {
            if (data.len != 4) return err.Error.InvalidParameter;
        },
        option_code.sol_max_rt, option_code.inf_max_rt => {
            if (data.len != 4) return err.Error.InvalidParameter;
        },
        else => {},
    }
}

fn validateLengthPrefixedItems(
    data: []const u8,
    allow_empty: bool,
) err.Error!void {
    if (data.len == 0) {
        if (allow_empty) return;
        return err.Error.InvalidParameter;
    }
    var cursor: usize = 0;
    var count: usize = 0;
    while (cursor < data.len) {
        if (data.len - cursor < 2) return err.Error.InvalidParameter;
        const item_len: usize = std.mem.readInt(
            u16,
            data[cursor..][0..2],
            .big,
        );
        if (item_len > data.len - cursor - 2) {
            return err.Error.InvalidParameter;
        }
        cursor += 2 + item_len;
        count += 1;
    }
    if (count == 0 and !allow_empty) return err.Error.InvalidParameter;
}

fn validateVendorSuboptions(
    data: []const u8,
    limits: Limits,
    budget: *usize,
) err.Error!void {
    var cursor: usize = 0;
    while (cursor < data.len) {
        if (data.len - cursor < option_header_len) {
            return err.Error.InvalidParameter;
        }
        const data_len: usize = std.mem.readInt(
            u16,
            data[cursor + 2 ..][0..2],
            .big,
        );
        const entry_len = std.math.add(
            usize,
            option_header_len,
            data_len,
        ) catch return err.Error.InvalidParameter;
        if (entry_len > data.len - cursor) return err.Error.InvalidParameter;
        budget.* = std.math.add(usize, budget.*, 1) catch
            return err.Error.InvalidParameter;
        if (budget.* > limits.max_options) return err.Error.InvalidParameter;
        cursor += entry_len;
    }
}

fn parseOptionList(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) err.Error![]Option {
    var options: std.ArrayList(Option) = .empty;
    errdefer options.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < bytes.len) {
        if (bytes.len - cursor < option_header_len) {
            return err.Error.InvalidParameter;
        }
        const code = std.mem.readInt(u16, bytes[cursor..][0..2], .big);
        const data_len: usize = std.mem.readInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            .big,
        );
        if (data_len > bytes.len - cursor - option_header_len) {
            return err.Error.InvalidParameter;
        }
        options.append(allocator, .{
            .code = code,
            .data = bytes[cursor + option_header_len ..][0..data_len],
        }) catch return err.Error.OutOfMemory;
        cursor += option_header_len + data_len;
    }
    return options.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

fn optionsContainCode(options: []const Option, code: u16) bool {
    for (options) |option| {
        if (option.code == code) return true;
    }
    return false;
}

fn dhcpOptionsContainCode(bytes: []const u8, code: u16) bool {
    var cursor: usize = 0;
    while (cursor + option_header_len <= bytes.len) {
        const current_code = std.mem.readInt(u16, bytes[cursor..][0..2], .big);
        const data_len: usize = std.mem.readInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            .big,
        );
        const entry_len = option_header_len + data_len;
        if (entry_len > bytes.len - cursor) return false;
        if (current_code == code) return true;
        cursor += entry_len;
    }
    return false;
}

fn appendU16Big(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u16,
) err.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    out.appendSlice(allocator, &bytes) catch return err.Error.OutOfMemory;
}

fn appendU32Big(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) err.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    out.appendSlice(allocator, &bytes) catch return err.Error.OutOfMemory;
}

/// 将 DHCPv6 报文格式化为可读文本。
pub fn formatPacket(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) err.Error![]u8 {
    var packet = try decode(allocator, bytes, .{});
    defer packet.deinit();
    return formatDecodedPacket(allocator, &packet);
}

/// 将已解码消息格式化为可读文本。
pub fn formatDecodedPacket(
    allocator: std.mem.Allocator,
    packet: *const DecodedPacket,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "DHCPv6 {s} ({d})",
        .{ packet.message_type.name(), packet.message_type.asU8() },
    );
    if (packet.kind == .relay) {
        try out.print(
            allocator,
            " hop={d} link=",
            .{packet.hop_count},
        );
        try packet.link_address.?.writeText(allocator, &out);
        try out.appendSlice(allocator, " peer=");
        try packet.peer_address.?.writeText(allocator, &out);
    } else {
        try out.print(
            allocator,
            " xid=0x{x:0>6}",
            .{packet.transaction_id},
        );
    }
    try out.append(allocator, '\n');
    for (packet.options) |option| {
        try out.print(
            allocator,
            "  option {d} {s} len={d}",
            .{
                option.code,
                optionName(option.code) orelse "unknown",
                option.data.len,
            },
        );
        switch (option.code) {
            option_code.preference => {
                if (option.data.len == 1) {
                    try out.print(
                        allocator,
                        " value={d}",
                        .{option.data[0]},
                    );
                }
            },
            option_code.elapsed_time => {
                if (option.data.len == 2) {
                    try out.print(
                        allocator,
                        " centiseconds={d}",
                        .{std.mem.readInt(u16, option.data[0..2], .big)},
                    );
                }
            },
            option_code.status_code => {
                if (decodeStatus(option.data)) |status| {
                    try out.print(
                        allocator,
                        " code={d} name={s} message={s}",
                        .{
                            status.code,
                            statusName(status.code) orelse "unknown",
                            status.message,
                        },
                    );
                } else |_| {}
            },
            option_code.oro => {
                if (decodeOro(allocator, option.data)) |codes| {
                    const count = codes.len;
                    allocator.free(codes);
                    try out.print(
                        allocator,
                        " requested={d}",
                        .{count},
                    );
                } else |_| {}
            },
            option_code.client_id, option_code.server_id => {
                if (decodeDuid(option.data)) |duid| {
                    try out.print(
                        allocator,
                        " duid={s}",
                        .{duidTypeName(duid.duidType())},
                    );
                } else |_| {}
            },
            option_code.ia_na, option_code.ia_pd => {
                if (decodeIa(allocator, option.data)) |ia_value| {
                    var ia = ia_value;
                    defer ia.deinit();
                    try out.print(
                        allocator,
                        " iaid={d} t1={d} t2={d} suboptions={d}",
                        .{
                            ia.iaid,
                            ia.t1,
                            ia.t2,
                            ia.options.len,
                        },
                    );
                } else |_| {}
            },
            else => {},
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

test "dhcp6_solicit_wire_vector_roundtrip" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01 };
    const elapsed = [_]u8{ 0, 0 };
    const ia_na = [_]u8{
        0, 0, 0, 1,
        0, 0, 0, 0,
        0, 0, 0, 0,
    };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const options = [_]Option{
        .{ .code = option_code.client_id, .data = &client_duid },
        .{ .code = option_code.elapsed_time, .data = &elapsed },
        .{ .code = option_code.ia_na, .data = &ia_na },
        .{ .code = option_code.oro, .data = &oro },
        .{ .code = option_code.rapid_commit, .data = &.{} },
    };
    const encoded = try encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x123456,
        .options = &options,
    } });
    defer allocator.free(encoded);

    const expected = [_]u8{
        0x01, 0x12, 0x34, 0x56,
        0x00, 0x01, 0x00, 0x0a,
        0x00, 0x03, 0x00, 0x01,
        0x02, 0x00, 0x5e, 0x10,
        0x00, 0x01, 0x00, 0x08,
        0x00, 0x02, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x0c,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x06, 0x00, 0x04,
        0x00, 0x17, 0x00, 0x18,
        0x00, 0x0e, 0x00, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    var decoded = try decode(allocator, encoded, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(Kind.client_server, decoded.kind);
    try std.testing.expectEqual(@as(u8, 1), decoded.message_type.asU8());
    try std.testing.expectEqual(@as(u32, 0x123456), decoded.transaction_id);
    try std.testing.expectEqual(@as(usize, 5), decoded.options.len);
    try std.testing.expect(decoded.hasOption(option_code.client_id));

    const duid = try decodeDuid(decoded.findOption(option_code.client_id).?);
    try std.testing.expectEqualStrings(duidTypeName(duid.duidType()), "ll");
    try std.testing.expectEqual(@as(u16, 1), duid.ll.hardware_type);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01 },
        duid.ll.address,
    );

    const requested = try decodeOro(
        allocator,
        decoded.findOption(option_code.oro).?,
    );
    defer allocator.free(requested);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 23, 24 }, requested);

    const formatted = try formatPacket(allocator, encoded);
    defer allocator.free(formatted);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "DHCPv6 solicit") != null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "client-id") != null);
}

test "dhcp6_duid_roundtrip_types" {
    const allocator = std.testing.allocator;
    const expected_en = [_]u8{
        0x00, 0x02, 0x00, 0x00, 0x7e, 0xd9, 0x0c, 0xc0,
        0x84, 0xd3, 0x03, 0x00, 0x09, 0x12,
    };
    const en_bytes = try encodeDuid(allocator, .{ .en = .{
        .enterprise_number = 32473,
        .identifier = &[_]u8{ 0x0c, 0xc0, 0x84, 0xd3, 0x03, 0x00, 0x09, 0x12 },
    } });
    defer allocator.free(en_bytes);
    try std.testing.expectEqualSlices(u8, &expected_en, en_bytes);
    const en = try decodeDuid(&expected_en);
    try std.testing.expectEqual(@as(u32, 32473), en.en.enterprise_number);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x0c, 0xc0, 0x84, 0xd3, 0x03, 0x00, 0x09, 0x12 },
        en.en.identifier,
    );

    const link_address = [_]u8{ 1, 2, 3, 4, 5, 6 };
    const llt_bytes = try encodeDuid(allocator, .{ .llt = .{
        .hardware_type = 1,
        .time = 0x12345678,
        .address = &link_address,
    } });
    defer allocator.free(llt_bytes);
    const llt = try decodeDuid(llt_bytes);
    try std.testing.expectEqual(@as(u16, 1), llt.llt.hardware_type);
    try std.testing.expectEqual(@as(u32, 0x12345678), llt.llt.time);
    try std.testing.expectEqualSlices(u8, &link_address, llt.llt.address);

    const ll_bytes = try encodeDuid(allocator, .{ .ll = .{
        .hardware_type = 1,
        .address = &link_address,
    } });
    defer allocator.free(ll_bytes);
    const ll = try decodeDuid(ll_bytes);
    try std.testing.expectEqual(@as(u16, 1), ll.ll.hardware_type);

    const uuid_text = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const uuid_bytes = try encodeDuid(allocator, .{ .uuid = uuid_text });
    defer allocator.free(uuid_bytes);
    const uuid = try decodeDuid(uuid_bytes);
    try std.testing.expectEqualSlices(u8, &uuid_text, &uuid.uuid);

    const raw_bytes = try encodeDuid(allocator, .{ .raw = .{
        .duid_type = 99,
        .data = &[_]u8{ 0xaa, 0xbb },
    } });
    defer allocator.free(raw_bytes);
    const raw = try decodeDuid(raw_bytes);
    try std.testing.expectEqual(@as(u16, 99), raw.raw.duid_type);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb }, raw.raw.data);

    var max_llt_address: [122]u8 = @splat(0xaa);
    const max_llt_bytes = try encodeDuid(allocator, .{ .llt = .{
        .hardware_type = 1,
        .time = 1,
        .address = &max_llt_address,
    } });
    defer allocator.free(max_llt_bytes);
    try std.testing.expectEqual(max_duid_wire_len, max_llt_bytes.len);
    const max_llt = try decodeDuid(max_llt_bytes);
    try std.testing.expectEqual(@as(usize, 122), max_llt.llt.address.len);

    var oversized_llt_address: [123]u8 = @splat(0xaa);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeDuid(allocator, .{ .llt = .{
            .hardware_type = 1,
            .time = 1,
            .address = &oversized_llt_address,
        } }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeDuid(allocator, .{ .raw = .{ .duid_type = 99, .data = &.{} } }),
    );
    const oversized_wire: [131]u8 = @splat(0);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeDuid(&oversized_wire),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeDuid(&[_]u8{ 0, 99 }),
    );

    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeDuid(&[_]u8{ 0x00, 0x01, 0x00, 0x01 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeDuid(&[_]u8{ 0x00, 0x04, 0x01 }),
    );
}

test "dhcp6_ia_address_prefix_oro_and_status_roundtrip" {
    const allocator = std.testing.allocator;
    const address = try Ipv6Address.parse("2001:db8::1");
    const address_payload = try encodeIaAddressPayload(
        allocator,
        address,
        3600,
        7200,
        &.{},
    );
    defer allocator.free(address_payload);
    var decoded_address = try decodeIaAddress(allocator, address_payload);
    defer decoded_address.deinit();
    try std.testing.expect(
        decoded_address.address.eql(address),
    );
    try std.testing.expectEqual(@as(u32, 3600), decoded_address.preferred_lifetime);
    try std.testing.expectEqual(@as(u32, 7200), decoded_address.valid_lifetime);

    const ia_address_option = [_]Option{.{
        .code = option_code.iaaddr,
        .data = address_payload,
    }};
    const ia_payload = try encodeIaPayload(
        allocator,
        0x01020304,
        1800,
        2880,
        &ia_address_option,
    );
    defer allocator.free(ia_payload);
    var ia = try decodeIa(allocator, ia_payload);
    defer ia.deinit();
    try std.testing.expectEqual(@as(u32, 0x01020304), ia.iaid);
    try std.testing.expectEqual(@as(u32, 1800), ia.t1);
    try std.testing.expectEqual(@as(u32, 2880), ia.t2);
    try std.testing.expectEqual(@as(usize, 1), ia.options.len);

    const prefix = try Ipv6Address.parse("2001:db8:1::");
    const prefix_payload = try encodeIaPrefixPayload(
        allocator,
        1800,
        3600,
        56,
        prefix,
        &.{},
    );
    defer allocator.free(prefix_payload);
    var decoded_prefix = try decodeIaPrefix(allocator, prefix_payload);
    defer decoded_prefix.deinit();
    try std.testing.expectEqual(@as(u8, 56), decoded_prefix.prefix_length);
    try std.testing.expect(decoded_prefix.prefix.eql(prefix));

    const prefix_option = [_]Option{.{
        .code = option_code.iaprefix,
        .data = prefix_payload,
    }};
    const ia_pd_payload = try encodeIaPayload(
        allocator,
        7,
        900,
        1800,
        &prefix_option,
    );
    defer allocator.free(ia_pd_payload);
    var ia_pd = try decodeIa(allocator, ia_pd_payload);
    defer ia_pd.deinit();
    try std.testing.expectEqual(@as(usize, 1), ia_pd.options.len);

    const oro_bytes = try encodeOro(allocator, &[_]u16{ 23, 24, 82 });
    defer allocator.free(oro_bytes);
    const oro = try decodeOro(allocator, oro_bytes);
    defer allocator.free(oro);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 23, 24, 82 }, oro);

    const status_bytes = try encodeStatus(allocator, .{
        .code = status_code.no_addrs_avail,
        .message = "no addresses",
    });
    defer allocator.free(status_bytes);
    const status = try decodeStatus(status_bytes);
    try std.testing.expectEqual(@as(u16, 2), status.code);
    try std.testing.expectEqualStrings("no addresses", status.message);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeIaPrefixPayload(allocator, 1, 1, 129, prefix, &.{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeStatus(allocator, .{ .code = 0, .message = "\xff" }),
    );
}

test "dhcp6_relay_roundtrip_and_missing_relay_message_rejected" {
    const allocator = std.testing.allocator;
    const nested = try encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 1,
        .options = &.{},
    } });
    defer allocator.free(nested);

    const link = try Ipv6Address.parse("2001:db8::1");
    const peer = try Ipv6Address.parse("fe80::1");
    const relay_options = [_]Option{
        .{ .code = option_code.relay_msg, .data = nested },
        .{ .code = option_code.interface_id, .data = "eth0" },
    };
    const relay_bytes = try encode(allocator, .{ .relay = .{
        .message_type = .relay_forw,
        .hop_count = 1,
        .link_address = link,
        .peer_address = peer,
        .options = &relay_options,
    } });
    defer allocator.free(relay_bytes);

    var decoded = try decode(allocator, relay_bytes, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(Kind.relay, decoded.kind);
    try std.testing.expectEqual(@as(u8, 1), decoded.hop_count);
    try std.testing.expect(decoded.link_address.?.eql(link));
    try std.testing.expect(decoded.peer_address.?.eql(peer));
    try std.testing.expectEqualSlices(
        u8,
        nested,
        decoded.findOption(option_code.relay_msg).?,
    );

    const only_interface = [_]Option{.{
        .code = option_code.interface_id,
        .data = "eth0",
    }};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .relay = .{
            .message_type = .relay_forw,
            .hop_count = 0,
            .link_address = link,
            .peer_address = peer,
            .options = &only_interface,
        } }),
    );
    var invalid_relay: [34]u8 = @splat(0);
    invalid_relay[0] = 12;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &invalid_relay, .{}),
    );
}

test "dhcp6_rejects_malformed_inputs_and_resource_limits" {
    const allocator = std.testing.allocator;
    const cases = [_][]const u8{
        &.{},
        &.{ 1, 0, 0 },
        &.{ 0, 0, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 0, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 1, 0, 4, 0 },
        &.{ 1, 0, 0, 0, 0, 1, 0, 2, 0, 1 },
        &.{ 1, 0, 0, 0, 0, 3, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 5, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 14, 0, 1, 0 },
        &.{ 1, 0, 0, 0, 0, 15, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 16, 0, 6, 0, 0, 0, 1, 0, 2 },
        &.{ 1, 0, 0, 0, 0, 17, 0, 8, 0, 0, 0, 1, 0, 1, 0, 2 },
        &.{ 1, 0, 0, 0, 0, 19, 0, 1, 4 },
        &.{ 1, 0, 0, 0, 0, 13, 0, 3, 0, 0, 0xff },
        &.{ 1, 0, 0, 0, 0, 82, 0, 3, 0, 0, 0 },
        &.{ 1, 0, 0, 0, 0, 26, 0, 25, 0, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    for (cases) |input| {
        try std.testing.expectError(
            err.Error.InvalidParameter,
            decode(allocator, input, .{}),
        );
    }

    const obsolete_message = [_]u8{
        1, 0,  0, 1,
        0, 4,  0, 0,
        0, 12, 0, 0,
    };
    var decoded_obsolete = try decode(allocator, &obsolete_message, .{});
    defer decoded_obsolete.deinit();
    try std.testing.expect(optionIsObsolete(option_code.ia_ta_obsolete));
    try std.testing.expect(optionIsObsolete(option_code.unicast_obsolete));
    try std.testing.expectEqual(@as(usize, 2), decoded_obsolete.options.len);

    const out_of_range_sol_max_rt = [_]u8{
        1, 0,  0, 1,
        0, 82, 0, 4,
        0, 0,  0, 59,
    };
    var decoded_sol_max_rt = try decode(
        allocator,
        &out_of_range_sol_max_rt,
        .{},
    );
    defer decoded_sol_max_rt.deinit();
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0, 0, 0, 59 },
        decoded_sol_max_rt.findOption(option_code.sol_max_rt).?,
    );

    const limited_options = [_]Option{
        .{ .code = option_code.rapid_commit, .data = &.{} },
        .{ .code = option_code.rapid_commit, .data = &.{} },
        .{ .code = option_code.rapid_commit, .data = &.{} },
    };
    const bytes = try encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 1,
        .options = &limited_options,
    } });
    defer allocator.free(bytes);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, bytes, .{ .max_options = 2 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, bytes, .{ .max_message_bytes = 4 }),
    );

    const nested = try encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 2,
        .options = &.{},
    } });
    defer allocator.free(nested);
    const relay_options = [_]Option{.{
        .code = option_code.relay_msg,
        .data = nested,
    }};
    const link = try Ipv6Address.parse("2001:db8::1");
    const relay_bytes = try encode(allocator, .{ .relay = .{
        .message_type = .relay_forw,
        .hop_count = 0,
        .link_address = link,
        .peer_address = link,
        .options = &relay_options,
    } });
    defer allocator.free(relay_bytes);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, relay_bytes, .{ .max_nesting_depth = 0 }),
    );

    const deep_levels = 256;
    var deep: [4 + deep_levels * 16]u8 = @splat(0);
    deep[0] = 1;
    for (0..deep_levels) |index| {
        const offset = 4 + index * 16;
        const inner_length = (deep_levels - index - 1) * 16;
        std.mem.writeInt(u16, deep[offset..][0..2], option_code.ia_na, .big);
        std.mem.writeInt(
            u16,
            deep[offset + 2 ..][0..2],
            @intCast(12 + inner_length),
            .big,
        );
    }
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &deep, .{ .max_nesting_depth = 255 }),
    );
}

test "dhcp6_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const elapsed = [_]u8{ 0, 0 };
    const options = [_]Option{
        .{ .code = option_code.client_id, .data = &client_duid },
        .{ .code = option_code.elapsed_time, .data = &elapsed },
        .{ .code = option_code.oro, .data = &[_]u8{ 0, 23 } },
    };
    const valid = try encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 7,
        .options = &options,
    } });
    defer allocator.free(valid);

    var state: u64 = 0x1234_5678_9abc_def0;
    var buffer: [128]u8 = @splat(0);
    for (0..512) |_| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const length: usize = @intCast((state >> 32) % (valid.len + 1));
        @memset(buffer[0..], 0);
        @memcpy(buffer[0..length], valid[0..length]);
        const mutation_count: usize = @intCast((state & 3) + 1);
        for (0..mutation_count) |_| {
            if (length == 0) break;
            state = state *% 6364136223846793005 +% 1442695040888963407;
            const index: usize = @intCast((state >> 16) % length);
            buffer[index] ^= @truncate((state >> 8) & 0xff);
        }
        if (decode(allocator, buffer[0..length], .{})) |packet_value| {
            var packet = packet_value;
            packet.deinit();
        } else |decode_error| {
            try std.testing.expectEqual(
                err.Error.InvalidParameter,
                decode_error,
            );
        }
    }
}
