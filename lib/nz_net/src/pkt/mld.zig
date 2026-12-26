//! MLDv2 线格式编解码（STD 101 / RFC 9777，2025-03）。
//!
//! 覆盖 MLDv2 Multicast Listener Query / Version 2 Multicast Listener Report、
//! MLDv1 兼容 Query/Report/Done、RFC 9279 Extension Additional Data 校验与
//! ICMPv6 伪头校验和。模块为 sans-I/O，不处理 IPv6 扩展头或真实收发。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const checksum = @import("checksum.zig");
const membership = @import("multicast_membership.zig");

pub const Ipv6Address = ip.Ipv6Address;
pub const Limits = membership.Limits;
pub const RecordType = membership.RecordType;
pub const QueryControl = membership.QueryControl;
pub const ReportFlags = membership.ReportFlags;

/// MLD 所在的 ICMPv6 Next Header。
pub const icmpv6_protocol: u8 = 58;
/// MLD 报文要求的 IPv6 Hop Limit。
pub const required_hop_limit: u8 = 1;
/// MLD 单条消息的最大线上长度。
pub const max_message_wire_len: usize = 65_535;

/// 链路范围全节点组播地址（General Query 目的地）。
pub const all_nodes: Ipv6Address = Ipv6Address.fromGroups(
    .{ 0xff02, 0, 0, 0, 0, 0, 0, 1 },
);
/// 链路范围全路由器组播地址。
pub const all_routers: Ipv6Address = Ipv6Address.fromGroups(
    .{ 0xff02, 0, 0, 0, 0, 0, 0, 2 },
);
/// 所有 MLDv2 路由器监听的报告目的地址（ff02::16）。
pub const all_mldv2_routers: Ipv6Address = Ipv6Address.fromGroups(
    .{ 0xff02, 0, 0, 0, 0, 0, 0, 0x16 },
);

/// Multicast Listener Query。
pub const multicast_listener_query_type: u8 = 130;
/// MLDv1 Multicast Listener Report。
pub const v1_multicast_listener_report_type: u8 = 131;
/// MLDv1 Multicast Listener Done。
pub const v1_multicast_listener_done_type: u8 = 132;
/// MLDv2 Version 2 Multicast Listener Report。
pub const v2_multicast_listener_report_type: u8 = 143;

/// MLDv1 兼容报文固定长度。
pub const v1_len: usize = 24;
/// MLDv2 Query 固定部分长度（N=0 时）。
pub const v2_query_header_len: usize = 28;
/// MLDv2 Report 固定头长度。
pub const v2_report_header_len: usize = 8;
/// MLDv2 Multicast Address Record 固定头长度。
pub const v2_record_header_len: usize = 20;

/// MLD 伪头上下文。
pub const PseudoHeader = struct {
    /// IPv6 源地址。
    source: Ipv6Address,
    /// IPv6 目的地址。
    destination: Ipv6Address,
};

/// MLDv1 兼容报文。
pub const LegacyMessage = struct {
    /// Code；发送端置 0，接收端忽略并保留。
    code: u8 = 0,
    /// ICMPv6 校验和；null 编码时由 [`encodeWithIpv6Pseudo`] 计算。
    checksum: ?u16 = null,
    /// Query 的 Maximum Response Delay（毫秒）；Report/Done 应为 0。
    maximum_response_delay: u16 = 0,
    /// Reserved 字段；发送端置 0，接收端忽略并保留。
    reserved: u16 = 0,
    /// Query 的查询组或 Report/Done 的组播地址。
    multicast_address: Ipv6Address = Ipv6Address.zero(),
    /// 接收时超过前 24 字节的附加数据；编码规范报文时必须为空。
    additional_data: []const u8 = &.{},
};

/// MLDv2 Multicast Listener Query 报文体。
pub const Query = struct {
    /// Code；发送端置 0，接收端忽略并保留。
    code: u8 = 0,
    /// ICMPv6 校验和；null 编码时由 [`encodeWithIpv6Pseudo`] 计算。
    checksum: ?u16 = null,
    /// Maximum Response Code，按 RFC 9777 §5.1.3 解码为毫秒。
    maximum_response_code: u16 = 0,
    /// Reserved 字段；接收时忽略并保留。
    reserved: u16 = 0,
    /// 查询组播地址；General Query 为 ::。
    multicast_address: Ipv6Address = Ipv6Address.zero(),
    /// Flags / S / QRV 控制位。
    control: QueryControl = .{},
    /// Querier's Query Interval Code。
    qqic: u8 = 0,
    /// Multicast Address and Source Specific Query 的源列表。
    sources: []const Ipv6Address = &.{},
    /// RFC 9279 Extension Additional Data；E=0 时必须为空。
    additional_data: []const u8 = &.{},
};

/// MLDv2 Multicast Address Record。
pub const AddressRecord = struct {
    /// 记录类型。
    record_type: RecordType = .mode_is_include,
    /// 被报告组播地址。
    multicast_address: Ipv6Address = Ipv6Address.zero(),
    /// 源地址列表。
    sources: []const Ipv6Address = &.{},
    /// 接收到的 Auxiliary Data；编码规范报文时必须为空。
    auxiliary_data: []const u8 = &.{},
};

/// MLDv2 Version 2 Multicast Listener Report。
pub const Report = struct {
    /// 第二字节 Reserved；发送端置 0，接收端忽略并保留。
    reserved_byte: u8 = 0,
    /// ICMPv6 校验和；null 编码时由 [`encodeWithIpv6Pseudo`] 计算。
    checksum: ?u16 = null,
    /// 16 位 Flags 字段。
    flags: ReportFlags = .{},
    /// Multicast Address Record 列表。
    records: []const AddressRecord = &.{},
    /// RFC 9279 Extension Additional Data；E=0 时必须为空。
    additional_data: []const u8 = &.{},
};

/// RFC 9777 未识别消息类型；保留原始头和载荷。
pub const RawMessage = struct {
    /// 原始 ICMPv6 Type。
    message_type: u8,
    /// 原始 Code。
    code: u8 = 0,
    /// ICMPv6 校验和；null 编码时由 [`encodeWithIpv6Pseudo`] 计算。
    checksum: ?u16 = null,
    /// 第 4 字节之后的载荷。
    payload: []const u8 = &.{},
};

/// 解码后的 MLD 报文。
///
/// 动态数组由 [`deinit`] 释放；`additional_data`、`auxiliary_data`、
/// `RawMessage.payload` 引用原始输入，调用方必须保证输入存活。
pub const Message = union(enum) {
    query_v1: LegacyMessage,
    query_v2: Query,
    report_v1: LegacyMessage,
    report_v2: Report,
    done_v1: LegacyMessage,
    other: RawMessage,

    /// 释放解码分配的源地址与记录数组。
    pub fn deinit(self: *Message, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .query_v2 => |query| allocator.free(query.sources),
            .report_v2 => |report| {
                for (report.records) |record| allocator.free(record.sources);
                allocator.free(report.records);
            },
            else => {},
        }
    }

    /// 线上 ICMPv6 Type 数值。
    pub fn wireType(self: Message) u8 {
        return switch (self) {
            .query_v1, .query_v2 => multicast_listener_query_type,
            .report_v1 => v1_multicast_listener_report_type,
            .done_v1 => v1_multicast_listener_done_type,
            .report_v2 => v2_multicast_listener_report_type,
            .other => |raw| raw.message_type,
        };
    }

    /// 稳定机器名称。
    pub fn typeName(self: Message) []const u8 {
        return switch (self) {
            .query_v1 => "query-v1",
            .query_v2 => "query-v2",
            .report_v1 => "report-v1",
            .report_v2 => "report-v2",
            .done_v1 => "done-v1",
            .other => "other",
        };
    }

    /// MLD 版本；未知类型返回 null。
    pub fn version(self: Message) ?u8 {
        return switch (self) {
            .query_v1, .report_v1, .done_v1 => 1,
            .query_v2, .report_v2 => 2,
            .other => null,
        };
    }

    /// Additional Data 切片；无该字段的报文返回空切片。
    pub fn additionalData(self: Message) []const u8 {
        return switch (self) {
            .query_v2 => |query| query.additional_data,
            .report_v2 => |report| report.additional_data,
            else => &.{},
        };
    }

    /// Extension 标志；v2 报文之外恒为 false。
    pub fn extensionFlag(self: Message) bool {
        return switch (self) {
            .query_v2 => |query| query.control.extension,
            .report_v2 => |report| report.flags.extension,
            else => false,
        };
    }

    /// 完整报文中的校验和值。
    pub fn storedChecksum(self: Message) ?u16 {
        return switch (self) {
            .query_v1 => |value| value.checksum,
            .query_v2 => |value| value.checksum,
            .report_v1, .done_v1 => |value| value.checksum,
            .report_v2 => |value| value.checksum,
            .other => |value| value.checksum,
        };
    }
};

/// 校验 MLD 报文的 ICMPv6 伪头校验和。
pub fn checksumValid(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    pseudo: PseudoHeader,
) err.Error!bool {
    if (bytes.len < 4) return false;
    const stored = std.mem.readInt(u16, bytes[2..4], .big);
    const expected = try checksum.pseudoHeaderChecksumIpv6(
        allocator,
        pseudo.source,
        pseudo.destination,
        icmpv6_protocol,
        bytes,
        2,
    );
    return stored == expected;
}

/// 解码一条 MLD 消息。
///
/// 24 字节 Query 按 MLDv1 解码，25-27 字节按 RFC 9777 §8.1 拒绝，28 字节
/// 及以上按 MLDv2 解码。校验和验证需要 IPv6 源/目的上下文，因此由
/// [`checksumValid`] 单独执行。
pub fn decode(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!Message {
    if (bytes.len < 4 or bytes.len > limits.max_message_bytes) {
        return err.Error.InvalidParameter;
    }
    const message_type = bytes[0];
    const code = bytes[1];
    const stored_checksum = std.mem.readInt(u16, bytes[2..4], .big);

    return switch (message_type) {
        multicast_listener_query_type => decodeQuery(
            allocator,
            bytes,
            code,
            stored_checksum,
            limits,
        ),
        v1_multicast_listener_report_type => decodeLegacy(
            bytes,
            code,
            stored_checksum,
            limits,
            .report_v1,
        ),
        v1_multicast_listener_done_type => decodeLegacy(
            bytes,
            code,
            stored_checksum,
            limits,
            .done_v1,
        ),
        v2_multicast_listener_report_type => decodeReport(
            allocator,
            bytes,
            stored_checksum,
            limits,
        ),
        else => .{ .other = .{
            .message_type = message_type,
            .code = code,
            .checksum = stored_checksum,
            .payload = bytes[4..],
        } },
    };
}

fn decodeQuery(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    code: u8,
    stored_checksum: u16,
    limits: Limits,
) err.Error!Message {
    if (bytes.len == v1_len) {
        return .{ .query_v1 = .{
            .code = code,
            .checksum = stored_checksum,
            .maximum_response_delay = std.mem.readInt(u16, bytes[4..6], .big),
            .reserved = std.mem.readInt(u16, bytes[6..8], .big),
            .multicast_address = Ipv6Address.fromBytes(bytes[8..24].*),
        } };
    }
    if (bytes.len < v2_query_header_len) return err.Error.InvalidParameter;

    const source_count: usize = std.mem.readInt(u16, bytes[26..28], .big);
    if (source_count > limits.max_sources_per_message or
        source_count > limits.max_sources_per_record)
    {
        return err.Error.InvalidParameter;
    }
    const sources_len = std.math.mul(usize, source_count, 16) catch {
        return err.Error.InvalidParameter;
    };
    const sources_end = std.math.add(
        usize,
        v2_query_header_len,
        sources_len,
    ) catch return err.Error.InvalidParameter;
    if (sources_end > bytes.len) return err.Error.InvalidParameter;
    const additional = bytes[sources_end..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;

    const sources = allocator.alloc(Ipv6Address, source_count) catch {
        return err.Error.OutOfMemory;
    };
    var cursor: usize = v2_query_header_len;
    for (sources) |*source| {
        source.* = Ipv6Address.fromBytes(bytes[cursor..][0..16].*);
        cursor += 16;
    }
    return .{ .query_v2 = .{
        .code = code,
        .checksum = stored_checksum,
        .maximum_response_code = std.mem.readInt(u16, bytes[4..6], .big),
        .reserved = std.mem.readInt(u16, bytes[6..8], .big),
        .multicast_address = Ipv6Address.fromBytes(bytes[8..24].*),
        .control = QueryControl.fromU8(bytes[24]),
        .qqic = bytes[25],
        .sources = sources,
        .additional_data = additional,
    } };
}

fn decodeLegacy(
    bytes: []const u8,
    code: u8,
    stored_checksum: u16,
    limits: Limits,
    comptime variant: enum { report_v1, done_v1 },
) err.Error!Message {
    if (bytes.len < v1_len) return err.Error.InvalidParameter;
    const additional = bytes[v1_len..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;
    const value: LegacyMessage = .{
        .code = code,
        .checksum = stored_checksum,
        .maximum_response_delay = std.mem.readInt(u16, bytes[4..6], .big),
        .reserved = std.mem.readInt(u16, bytes[6..8], .big),
        .multicast_address = Ipv6Address.fromBytes(bytes[8..24].*),
        .additional_data = additional,
    };
    return switch (variant) {
        .report_v1 => .{ .report_v1 = value },
        .done_v1 => .{ .done_v1 = value },
    };
}

fn decodeReport(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    stored_checksum: u16,
    limits: Limits,
) err.Error!Message {
    if (bytes.len < v2_report_header_len) return err.Error.InvalidParameter;
    const flags_raw = std.mem.readInt(u16, bytes[4..6], .big);
    const record_count: usize = std.mem.readInt(u16, bytes[6..8], .big);
    if (record_count > limits.max_records) return err.Error.InvalidParameter;

    var cursor: usize = v2_report_header_len;
    var source_total: usize = 0;
    var auxiliary_total: usize = 0;
    var scan_index: usize = 0;
    while (scan_index < record_count) : (scan_index += 1) {
        if (bytes.len - cursor < v2_record_header_len) {
            return err.Error.InvalidParameter;
        }
        const auxiliary_len: usize = @as(usize, bytes[cursor + 1]) * 4;
        const source_count: usize = std.mem.readInt(u16, bytes[cursor + 2 ..][0..2], .big);
        if (source_count > limits.max_sources_per_record) {
            return err.Error.InvalidParameter;
        }
        source_total = std.math.add(usize, source_total, source_count) catch {
            return err.Error.InvalidParameter;
        };
        if (source_total > limits.max_sources_per_message) {
            return err.Error.InvalidParameter;
        }
        auxiliary_total = std.math.add(usize, auxiliary_total, auxiliary_len) catch {
            return err.Error.InvalidParameter;
        };
        if (auxiliary_total > limits.max_auxiliary_bytes) {
            return err.Error.InvalidParameter;
        }
        const body_len = std.math.add(
            usize,
            std.math.mul(usize, source_count, 16) catch {
                return err.Error.InvalidParameter;
            },
            auxiliary_len,
        ) catch return err.Error.InvalidParameter;
        if (body_len > bytes.len - cursor - v2_record_header_len) {
            return err.Error.InvalidParameter;
        }
        cursor += v2_record_header_len + body_len;
    }
    const additional = bytes[cursor..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;

    const records = allocator.alloc(AddressRecord, record_count) catch {
        return err.Error.OutOfMemory;
    };
    var parsed_count: usize = 0;
    errdefer freeDecodedRecords(allocator, records, parsed_count);

    cursor = v2_report_header_len;
    for (records) |*record| {
        const record_type = RecordType.fromU8(bytes[cursor]);
        const auxiliary_len: usize = @as(usize, bytes[cursor + 1]) * 4;
        const source_count: usize = std.mem.readInt(u16, bytes[cursor + 2 ..][0..2], .big);
        const multicast_address = Ipv6Address.fromBytes(bytes[cursor + 4 ..][0..16].*);
        cursor += v2_record_header_len;

        const sources = allocator.alloc(Ipv6Address, source_count) catch {
            return err.Error.OutOfMemory;
        };
        record.* = .{
            .record_type = record_type,
            .multicast_address = multicast_address,
            .sources = sources,
            .auxiliary_data = &.{},
        };
        parsed_count += 1;
        for (sources) |*source| {
            source.* = Ipv6Address.fromBytes(bytes[cursor..][0..16].*);
            cursor += 16;
        }
        record.auxiliary_data = bytes[cursor .. cursor + auxiliary_len];
        cursor += auxiliary_len;
    }

    return .{ .report_v2 = .{
        .reserved_byte = bytes[1],
        .checksum = stored_checksum,
        .flags = ReportFlags.fromU16(flags_raw),
        .records = records,
        .additional_data = additional,
    } };
}

fn freeDecodedRecords(
    allocator: std.mem.Allocator,
    storage: []AddressRecord,
    parsed_count: usize,
) void {
    for (storage[0..parsed_count]) |record| allocator.free(record.sources);
    allocator.free(storage);
}

/// 编码 MLD 报文原始字节，不自动计算伪头校验和。
///
/// `checksum` 为 null 时第 2-3 字节写 0，由调用方随后通过
/// [`encodeWithIpv6Pseudo`] 或外部 IPv6 封装补算。
pub fn encodeRaw(
    allocator: std.mem.Allocator,
    message: Message,
    limits: Limits,
) err.Error![]u8 {
    return switch (message) {
        .query_v1 => |value| encodeLegacy(
            allocator,
            multicast_listener_query_type,
            value,
            limits,
        ),
        .query_v2 => |query| encodeQuery(allocator, query, limits),
        .report_v1 => |value| encodeLegacy(
            allocator,
            v1_multicast_listener_report_type,
            value,
            limits,
        ),
        .report_v2 => |report| encodeReport(allocator, report, limits),
        .done_v1 => |value| encodeLegacy(
            allocator,
            v1_multicast_listener_done_type,
            value,
            limits,
        ),
        .other => |raw| encodeOther(allocator, raw, limits),
    };
}

/// 编码 MLD 报文并按 IPv6 伪头补算 ICMPv6 校验和。
///
/// 报文中 checksum 非 null 时字面保留；null 时使用 `pseudo` 自动计算。
pub fn encodeWithIpv6Pseudo(
    allocator: std.mem.Allocator,
    message: Message,
    pseudo: PseudoHeader,
    limits: Limits,
) err.Error![]u8 {
    const bytes = try encodeRaw(allocator, message, limits);
    errdefer allocator.free(bytes);
    if (message.storedChecksum() == null) {
        const value = try checksum.pseudoHeaderChecksumIpv6(
            allocator,
            pseudo.source,
            pseudo.destination,
            icmpv6_protocol,
            bytes,
            2,
        );
        std.mem.writeInt(u16, bytes[2..4], value, .big);
    }
    return bytes;
}

fn encodeLegacy(
    allocator: std.mem.Allocator,
    message_type: u8,
    value: LegacyMessage,
    limits: Limits,
) err.Error![]u8 {
    if (value.additional_data.len != 0 or v1_len > limits.max_message_bytes) {
        return err.Error.InvalidParameter;
    }
    const bytes = allocator.alloc(u8, v1_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    bytes[0] = message_type;
    bytes[1] = value.code;
    std.mem.writeInt(u16, bytes[2..4], value.checksum orelse 0, .big);
    std.mem.writeInt(u16, bytes[4..6], value.maximum_response_delay, .big);
    std.mem.writeInt(u16, bytes[6..8], value.reserved, .big);
    @memcpy(bytes[8..24], &value.multicast_address.octets);
    return bytes;
}

fn encodeQuery(
    allocator: std.mem.Allocator,
    query: Query,
    limits: Limits,
) err.Error![]u8 {
    if (query.sources.len > limits.max_sources_per_message or
        query.sources.len > limits.max_sources_per_record or
        query.sources.len > std.math.maxInt(u16))
    {
        return err.Error.InvalidParameter;
    }
    if (!validAdditionalData(
        query.control.extension,
        query.additional_data,
        limits,
    )) return err.Error.InvalidParameter;

    const source_bytes = std.math.mul(usize, query.sources.len, 16) catch {
        return err.Error.InvalidParameter;
    };
    const without_additional = std.math.add(
        usize,
        v2_query_header_len,
        source_bytes,
    ) catch return err.Error.InvalidParameter;
    const total_len = std.math.add(
        usize,
        without_additional,
        query.additional_data.len,
    ) catch return err.Error.InvalidParameter;
    if (total_len > limits.max_message_bytes) return err.Error.InvalidParameter;

    const bytes = allocator.alloc(u8, total_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    bytes[0] = multicast_listener_query_type;
    bytes[1] = query.code;
    std.mem.writeInt(u16, bytes[2..4], query.checksum orelse 0, .big);
    std.mem.writeInt(u16, bytes[4..6], query.maximum_response_code, .big);
    std.mem.writeInt(u16, bytes[6..8], query.reserved, .big);
    @memcpy(bytes[8..24], &query.multicast_address.octets);
    bytes[24] = query.control.toU8();
    bytes[25] = query.qqic;
    std.mem.writeInt(u16, bytes[26..28], @intCast(query.sources.len), .big);
    var cursor: usize = v2_query_header_len;
    for (query.sources) |source| {
        @memcpy(bytes[cursor..][0..16], &source.octets);
        cursor += 16;
    }
    @memcpy(bytes[cursor..], query.additional_data);
    return bytes;
}

fn encodeReport(
    allocator: std.mem.Allocator,
    report: Report,
    limits: Limits,
) err.Error![]u8 {
    if (report.records.len > limits.max_records or
        report.records.len > std.math.maxInt(u16))
    {
        return err.Error.InvalidParameter;
    }
    if (!validAdditionalData(
        report.flags.extension,
        report.additional_data,
        limits,
    )) return err.Error.InvalidParameter;

    var records_len: usize = 0;
    var source_total: usize = 0;
    for (report.records) |record| {
        if (record.sources.len > limits.max_sources_per_record or
            record.sources.len > std.math.maxInt(u16) or
            record.auxiliary_data.len != 0)
        {
            return err.Error.InvalidParameter;
        }
        source_total = std.math.add(
            usize,
            source_total,
            record.sources.len,
        ) catch return err.Error.InvalidParameter;
        if (source_total > limits.max_sources_per_message) {
            return err.Error.InvalidParameter;
        }
        const record_body = std.math.mul(
            usize,
            record.sources.len,
            16,
        ) catch return err.Error.InvalidParameter;
        const record_len = std.math.add(
            usize,
            v2_record_header_len,
            record_body,
        ) catch return err.Error.InvalidParameter;
        records_len = std.math.add(
            usize,
            records_len,
            record_len,
        ) catch return err.Error.InvalidParameter;
    }
    const without_additional = std.math.add(
        usize,
        v2_report_header_len,
        records_len,
    ) catch return err.Error.InvalidParameter;
    const total_len = std.math.add(
        usize,
        without_additional,
        report.additional_data.len,
    ) catch return err.Error.InvalidParameter;
    if (total_len > limits.max_message_bytes) return err.Error.InvalidParameter;

    const bytes = allocator.alloc(u8, total_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    bytes[0] = v2_multicast_listener_report_type;
    bytes[1] = report.reserved_byte;
    std.mem.writeInt(u16, bytes[2..4], report.checksum orelse 0, .big);
    std.mem.writeInt(u16, bytes[4..6], report.flags.toU16(), .big);
    std.mem.writeInt(u16, bytes[6..8], @intCast(report.records.len), .big);
    var cursor: usize = v2_report_header_len;
    for (report.records) |record| {
        bytes[cursor] = record.record_type.asU8();
        bytes[cursor + 1] = 0;
        std.mem.writeInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            @intCast(record.sources.len),
            .big,
        );
        @memcpy(
            bytes[cursor + 4 ..][0..16],
            &record.multicast_address.octets,
        );
        cursor += v2_record_header_len;
        for (record.sources) |source| {
            @memcpy(bytes[cursor..][0..16], &source.octets);
            cursor += 16;
        }
    }
    @memcpy(bytes[cursor..], report.additional_data);
    return bytes;
}

fn encodeOther(
    allocator: std.mem.Allocator,
    raw: RawMessage,
    limits: Limits,
) err.Error![]u8 {
    if (isKnownMessageType(raw.message_type)) return err.Error.InvalidParameter;
    const total_len = std.math.add(usize, 4, raw.payload.len) catch {
        return err.Error.InvalidParameter;
    };
    if (total_len > limits.max_message_bytes) return err.Error.InvalidParameter;
    const bytes = allocator.alloc(u8, total_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    bytes[0] = raw.message_type;
    bytes[1] = raw.code;
    std.mem.writeInt(u16, bytes[2..4], raw.checksum orelse 0, .big);
    @memcpy(bytes[4..], raw.payload);
    return bytes;
}

fn isKnownMessageType(message_type: u8) bool {
    return switch (message_type) {
        multicast_listener_query_type,
        v1_multicast_listener_report_type,
        v1_multicast_listener_done_type,
        v2_multicast_listener_report_type,
        => true,
        else => false,
    };
}

fn validAdditionalData(
    extension_flag: bool,
    data: []const u8,
    limits: Limits,
) bool {
    if (!extension_flag) return data.len == 0;
    return membership.validateExtensions(data, limits) != null;
}

/// 将报文格式化为稳定人类摘要。
pub fn formatMessage(
    allocator: std.mem.Allocator,
    message: Message,
) err.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const writer = &out.writer;
    var checksum_buffer: [8]u8 = undefined;
    const checksum_label: []const u8 = if (message.storedChecksum()) |value|
        std.fmt.bufPrint(&checksum_buffer, "0x{x:0>4}", .{value}) catch "auto"
    else
        "auto";
    writer.print("MLD {s} ({d}) checksum={s}", .{
        message.typeName(),
        message.wireType(),
        checksum_label,
    }) catch return err.Error.OutOfMemory;

    switch (message) {
        .query_v1 => |query| {
            writer.print(" max_resp_delay={d}ms multicast=", .{
                query.maximum_response_delay,
            }) catch return err.Error.OutOfMemory;
            try writeIpv6(writer, allocator, query.multicast_address);
        },
        .query_v2 => |query| {
            const max_response_delay = membership.decodeCode16(
                query.maximum_response_code,
            );
            const qqi = membership.decodeCode8(query.qqic);
            writer.print(
                " max_resp_code={d} max_resp_delay={d}ms multicast=",
                .{ query.maximum_response_code, max_response_delay },
            ) catch return err.Error.OutOfMemory;
            try writeIpv6(writer, allocator, query.multicast_address);
            writer.print(
                " extension={s} s={s} qrv={d} qqic={d} qqi={d}s sources={d}",
                .{
                    boolText(query.control.extension),
                    boolText(query.control.suppress_router_processing),
                    query.control.qrv,
                    query.qqic,
                    qqi,
                    query.sources.len,
                },
            ) catch return err.Error.OutOfMemory;
            for (query.sources, 0..) |source, index| {
                writer.print(" source[{d}]=", .{index}) catch {
                    return err.Error.OutOfMemory;
                };
                try writeIpv6(writer, allocator, source);
            }
        },
        .report_v1, .done_v1 => |report| {
            writer.print(" multicast=", .{}) catch return err.Error.OutOfMemory;
            try writeIpv6(writer, allocator, report.multicast_address);
        },
        .report_v2 => |report| {
            writer.print(" flags=0x{x:0>4} extension={s} records={d}", .{
                report.flags.toU16(),
                boolText(report.flags.extension),
                report.records.len,
            }) catch return err.Error.OutOfMemory;
            for (report.records, 0..) |record, index| {
                writer.print(
                    "\n  record[{d}] type={s}({d}) multicast=",
                    .{
                        index,
                        record.record_type.name(),
                        record.record_type.asU8(),
                    },
                ) catch return err.Error.OutOfMemory;
                try writeIpv6(writer, allocator, record.multicast_address);
                writer.print(" sources={d} aux={d}", .{
                    record.sources.len,
                    record.auxiliary_data.len,
                }) catch return err.Error.OutOfMemory;
                for (record.sources, 0..) |source, source_index| {
                    writer.print("\n    source[{d}]=", .{source_index}) catch {
                        return err.Error.OutOfMemory;
                    };
                    try writeIpv6(writer, allocator, source);
                }
            }
        },
        .other => {},
    }
    writer.writeByte('\n') catch return err.Error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeIpv6(
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    address: Ipv6Address,
) err.Error!void {
    const text = address.textAlloc(allocator) catch return err.Error.OutOfMemory;
    defer allocator.free(text);
    writer.writeAll(text) catch return err.Error.OutOfMemory;
}

fn boolText(value: bool) []const u8 {
    return if (value) "true" else "false";
}

test "mld_well_known_addresses_match_rfc_registries" {
    try std.testing.expect(all_nodes.eql(Ipv6Address.fromGroups(
        .{ 0xff02, 0, 0, 0, 0, 0, 0, 1 },
    )));
    try std.testing.expect(all_routers.eql(Ipv6Address.fromGroups(
        .{ 0xff02, 0, 0, 0, 0, 0, 0, 2 },
    )));
    try std.testing.expect(all_mldv2_routers.eql(Ipv6Address.fromBytes(.{
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16,
    })));
}

test "mld_v2_query_wire_vector_and_pseudo_checksum" {
    const allocator = std.testing.allocator;
    const pseudo: PseudoHeader = .{
        .source = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        .destination = all_mldv2_routers,
    };
    const sources = [_]Ipv6Address{
        Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
        Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
    };
    const message: Message = .{ .query_v2 = .{
        .maximum_response_code = 10_000,
        .multicast_address = Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0x12, 0x34 },
        ),
        .control = .{
            .suppress_router_processing = true,
            .qrv = 2,
        },
        .qqic = 125,
        .sources = &sources,
    } };
    const bytes = try encodeWithIpv6Pseudo(allocator, message, pseudo, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 60), bytes.len);
    try std.testing.expectEqual(@as(u8, 130), bytes[0]);
    try std.testing.expectEqual(@as(u8, 0x0A), bytes[24]);
    try std.testing.expectEqual(@as(u8, 125), bytes[25]);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x02 }, bytes[26..28]);
    try std.testing.expect(try checksumValid(allocator, bytes, pseudo));

    var tampered = try allocator.dupe(u8, bytes);
    defer allocator.free(tampered);
    tampered[30] ^= 0x01;
    try std.testing.expect(!try checksumValid(allocator, tampered, pseudo));

    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("query-v2", decoded.typeName());
    try std.testing.expectEqual(@as(?u8, 2), decoded.version());
    try std.testing.expectEqual(@as(usize, 2), decoded.query_v2.sources.len);
    try std.testing.expect(decoded.query_v2.sources[1].eql(sources[1]));
    try std.testing.expectEqual(
        @as(u32, 10_000),
        membership.decodeCode16(10_000),
    );
}

test "mld_v2_report_records_and_unknown_record_type" {
    const allocator = std.testing.allocator;
    const pseudo: PseudoHeader = .{
        .source = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        .destination = all_mldv2_routers,
    };
    const sources = [_]Ipv6Address{
        Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 9 }),
    };
    const records = [_]AddressRecord{
        .{
            .record_type = .block_old_sources,
            .multicast_address = Ipv6Address.fromGroups(
                .{ 0xff3e, 0, 0, 0, 0, 0, 0x22, 0x22 },
            ),
            .sources = &sources,
        },
        .{
            .record_type = .{ .other = 240 },
            .multicast_address = Ipv6Address.fromGroups(
                .{ 0xff3e, 0, 0, 0, 0, 0, 0x33, 0x33 },
            ),
        },
    };
    const message: Message = .{ .report_v2 = .{
        .flags = .{ .reserved = 0x0001 },
        .records = &records,
    } };
    const bytes = try encodeWithIpv6Pseudo(allocator, message, pseudo, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 8 + 20 + 16 + 20), bytes.len);
    try std.testing.expectEqual(@as(u8, 143), bytes[0]);
    try std.testing.expect(try checksumValid(allocator, bytes, pseudo));

    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), decoded.report_v2.records.len);
    const block: RecordType = .block_old_sources;
    try std.testing.expectEqual(
        block,
        decoded.report_v2.records[0].record_type,
    );
    try std.testing.expectEqual(
        RecordType.fromU8(240),
        decoded.report_v2.records[1].record_type,
    );
}

test "mld_legacy_messages_and_query_version_distinction" {
    const allocator = std.testing.allocator;
    const pseudo: PseudoHeader = .{
        .source = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        .destination = all_mldv2_routers,
    };
    const group = Ipv6Address.fromGroups(.{ 0xff02, 0, 0, 0, 0, 0, 0, 0x1234 });
    const messages = [_]Message{
        .{ .query_v1 = .{
            .maximum_response_delay = 1_000,
            .multicast_address = group,
        } },
        .{ .report_v1 = .{ .multicast_address = group } },
        .{ .done_v1 = .{ .multicast_address = group } },
    };
    for (messages) |message| {
        const bytes = try encodeWithIpv6Pseudo(allocator, message, pseudo, .{});
        defer allocator.free(bytes);
        try std.testing.expectEqual(@as(usize, v1_len), bytes.len);
        try std.testing.expect(try checksumValid(allocator, bytes, pseudo));
        var decoded = try decode(allocator, bytes, .{});
        defer decoded.deinit(allocator);
        try std.testing.expectEqual(message.wireType(), decoded.wireType());
        try std.testing.expectEqual(@as(?u8, 1), decoded.version());
    }

    var invalid_query: [26]u8 = @splat(0);
    invalid_query[0] = multicast_listener_query_type;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &invalid_query, .{}),
    );

    const unknown: Message = .{ .other = .{
        .message_type = 200,
        .code = 1,
        .payload = &.{ 0xAA, 0xBB },
    } };
    const unknown_bytes = try encodeWithIpv6Pseudo(allocator, unknown, pseudo, .{});
    defer allocator.free(unknown_bytes);
    try std.testing.expect(try checksumValid(allocator, unknown_bytes, pseudo));
    var decoded_unknown = try decode(allocator, unknown_bytes, .{});
    defer decoded_unknown.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 200), decoded_unknown.wireType());
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xAA, 0xBB },
        decoded_unknown.other.payload,
    );
}

test "mld_extensions_aux_and_additional_data_validation" {
    const allocator = std.testing.allocator;
    const pseudo: PseudoHeader = .{
        .source = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        .destination = all_mldv2_routers,
    };
    const tlv = [_]u8{ 0x00, 0x00, 0x00, 0x01, 0xAA };
    const query: Message = .{ .query_v2 = .{
        .control = .{ .extension = true },
        .additional_data = &tlv,
    } };
    const bytes = try encodeWithIpv6Pseudo(allocator, query, pseudo, .{});
    defer allocator.free(bytes);
    try std.testing.expect(try checksumValid(allocator, bytes, pseudo));
    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.extensionFlag());
    try std.testing.expectEqual(
        @as(?usize, 1),
        membership.validateExtensions(decoded.additionalData(), .{}),
    );

    const record = [_]AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0, 1 },
        ),
        .auxiliary_data = &.{ 1, 2, 3, 4 },
    }};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeWithIpv6Pseudo(
            allocator,
            .{ .report_v2 = .{ .records = &record } },
            pseudo,
            .{},
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeWithIpv6Pseudo(
            allocator,
            .{ .query_v2 = .{
                .control = .{ .extension = true },
                .additional_data = &.{ 1, 2 },
            } },
            pseudo,
            .{},
        ),
    );

    var report_with_aux = [_]u8{
        143,  0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x01, 0x01, 0x00, 0x00,
        0xFF, 0x3E, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0xDE, 0xAD, 0xBE, 0xEF,
    };
    const report_checksum = try checksum.pseudoHeaderChecksumIpv6(
        allocator,
        pseudo.source,
        pseudo.destination,
        icmpv6_protocol,
        &report_with_aux,
        2,
    );
    std.mem.writeInt(u16, report_with_aux[2..4], report_checksum, .big);
    try std.testing.expect(try checksumValid(
        allocator,
        &report_with_aux,
        pseudo,
    ));
    var decoded_report = try decode(allocator, &report_with_aux, .{});
    defer decoded_report.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xDE, 0xAD, 0xBE, 0xEF },
        decoded_report.report_v2.records[0].auxiliary_data,
    );

    var query_with_ignored_extra: [31]u8 = @splat(0);
    query_with_ignored_extra[0] = multicast_listener_query_type;
    query_with_ignored_extra[28] = 0xAA;
    query_with_ignored_extra[29] = 0xBB;
    query_with_ignored_extra[30] = 0xCC;
    const query_checksum = try checksum.pseudoHeaderChecksumIpv6(
        allocator,
        pseudo.source,
        pseudo.destination,
        icmpv6_protocol,
        &query_with_ignored_extra,
        2,
    );
    std.mem.writeInt(u16, query_with_ignored_extra[2..4], query_checksum, .big);
    var decoded_query = try decode(allocator, &query_with_ignored_extra, .{});
    defer decoded_query.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xAA, 0xBB, 0xCC },
        decoded_query.query_v2.additional_data,
    );
}

test "mld_rejects_truncation_bad_counts_and_limits" {
    const allocator = std.testing.allocator;
    var report = [_]u8{
        143,  0,    0, 0,
        0,    0,    0, 1,
        1,    1,    0, 0,
        0xff, 0x3e, 0, 0,
        0,    0,    0, 0,
        0,    0,    0, 0,
        0,    0,    0, 1,
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &report, .{ .max_message_bytes = 20 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &report, .{}),
    );

    std.mem.writeInt(u16, report[6..8], 2, .big);
    report[9] = 0;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &report, .{}),
    );
}

test "mld_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    const pseudo: PseudoHeader = .{
        .source = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        .destination = all_mldv2_routers,
    };
    const sources = [_]Ipv6Address{
        Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
    };
    const records = [_]AddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0, 1 },
        ),
        .sources = &sources,
    }};
    const seed_bytes = try encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v2 = .{ .records = &records } },
        pseudo,
        .{},
    );
    defer allocator.free(seed_bytes);

    var state: u64 = 0x0DDC_0FFE_E15E_BEEF;
    for (0..256) |case_index| {
        const len = (case_index * 17) % (seed_bytes.len + 1);
        const mutated = allocator.alloc(u8, len) catch return err.Error.OutOfMemory;
        defer allocator.free(mutated);
        for (mutated, 0..) |*byte, index| {
            state = state *% 6364136223846793005 +% 1442695040888963407;
            byte.* = seed_bytes[index % seed_bytes.len] ^ @as(u8, @truncate(state >> 32));
        }
        if (len > 0) {
            state = state *% 6364136223846793005 +% 1442695040888963407;
            mutated[state % len] ^= @truncate(state >> 24);
        }
        var decoded = decode(allocator, mutated, .{}) catch |decode_error| {
            try std.testing.expectEqual(err.Error.InvalidParameter, decode_error);
            continue;
        };
        decoded.deinit(allocator);
        _ = checksumValid(allocator, mutated, pseudo) catch false;
    }
}
