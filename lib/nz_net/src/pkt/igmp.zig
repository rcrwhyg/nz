//! IGMPv3 线格式编解码（STD 100 / RFC 9776，2025-03）。
//!
//! 覆盖 IGMPv3 Membership Query / Membership Report、v1/v2 兼容报文、
//! RFC 9279 Extension Additional Data 校验与完整消息校验和。模块为
//! sans-I/O：只处理字节、长度、错误和资源上限，不打开套接字、不读时钟。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");
const membership = @import("multicast_membership.zig");

pub const Ipv4Address = ip.Ipv4Address;
pub const Limits = membership.Limits;
pub const RecordType = membership.RecordType;
pub const QueryControl = membership.QueryControl;
pub const ReportFlags = membership.ReportFlags;

/// IGMP 的 IPv4 协议号。
pub const ipv4_protocol: u8 = 2;
/// IGMPv3 报文要求 IP TTL 为 1。
pub const required_ttl: u8 = 1;
/// IGMP 单条消息的最大线上长度。
pub const max_message_wire_len: usize = 65_535;

/// IPv4 全系统组播地址（General Query 目的地）。
pub const all_systems: Ipv4Address = .{ .octets = .{ 224, 0, 0, 1 } };
/// IPv4 全路由器组播地址。
pub const all_routers: Ipv4Address = .{ .octets = .{ 224, 0, 0, 2 } };
/// 所有 IGMPv3 路由器监听的报告目的地址。
pub const all_igmpv3_routers: Ipv4Address = .{ .octets = .{ 224, 0, 0, 22 } };

/// IGMP Membership Query。
pub const membership_query_type: u8 = 0x11;
/// IGMPv1 Membership Report。
pub const v1_membership_report_type: u8 = 0x12;
/// IGMPv2 Membership Report。
pub const v2_membership_report_type: u8 = 0x16;
/// IGMPv2 Leave Group。
pub const v2_leave_group_type: u8 = 0x17;
/// IGMPv3 Membership Report。
pub const v3_membership_report_type: u8 = 0x22;

/// IGMPv1/v2 兼容报文固定长度。
pub const legacy_len: usize = 8;
/// IGMPv3 Query 固定部分长度（N=0 时）。
pub const v3_query_header_len: usize = 12;
/// IGMPv3 Report 固定头长度。
pub const v3_report_header_len: usize = 8;
/// IGMPv3 Group Record 固定头长度。
pub const group_record_header_len: usize = 8;

/// IGMPv1/v2 八字节历史报文体。
pub const LegacyMessage = struct {
    /// 第二字节；v1/v2 Query 中为 Max Resp Code，其余报文应为 0。
    code: u8 = 0,
    /// 校验和；null 编码时自动计算，非 null 字面写入。
    checksum: ?u16 = null,
    /// 组地址；General Query 为 0.0.0.0。
    group_address: Ipv4Address = Ipv4Address.unspecified(),
    /// 接收时超过前 8 字节的附加数据；编码规范报文时必须为空。
    additional_data: []const u8 = &.{},
};

/// IGMPv3 Membership Query 报文体。
pub const Query = struct {
    /// Max Resp Code，按 RFC 9776 §4.1.1 解码为 0.1 秒单位。
    max_response_code: u8 = 0,
    /// 校验和；null 编码时自动计算，非 null 字面写入。
    checksum: ?u16 = null,
    /// 查询组地址；General Query 为 0.0.0.0。
    group_address: Ipv4Address = Ipv4Address.unspecified(),
    /// Flags / S / QRV 控制位。
    control: QueryControl = .{},
    /// Querier's Query Interval Code。
    qqic: u8 = 0,
    /// Group-and-Source Specific Query 的源列表。
    sources: []const Ipv4Address = &.{},
    /// RFC 9279 Extension Additional Data；E=0 时必须为空。
    additional_data: []const u8 = &.{},
};

/// IGMPv3 Group Record。
pub const GroupRecord = struct {
    /// 记录类型。
    record_type: RecordType = .mode_is_include,
    /// 被报告组播地址。
    multicast_address: Ipv4Address = Ipv4Address.unspecified(),
    /// 源地址列表。
    sources: []const Ipv4Address = &.{},
    /// 接收到的 Auxiliary Data；编码规范报文时必须为空。
    auxiliary_data: []const u8 = &.{},
};

/// IGMPv3 Membership Report。
pub const Report = struct {
    /// 第二字节保留字段；接收时忽略并保留原值。
    reserved_byte: u8 = 0,
    /// 校验和；null 编码时自动计算，非 null 字面写入。
    checksum: ?u16 = null,
    /// 16 位 Flags 字段。
    flags: ReportFlags = .{},
    /// Group Record 列表。
    records: []const GroupRecord = &.{},
    /// RFC 9279 Extension Additional Data；E=0 时必须为空。
    additional_data: []const u8 = &.{},
};

/// RFC 9776 未识别消息类型；保留原始头和载荷。
pub const RawMessage = struct {
    /// 原始 Type。
    message_type: u8,
    /// 原始第二字节。
    code: u8 = 0,
    /// 校验和；null 编码时自动计算。
    checksum: ?u16 = null,
    /// 第 4 字节之后的载荷。
    payload: []const u8 = &.{},
};

/// 解码后的 IGMP 报文。
///
/// 动态数组由 [`deinit`] 释放；`additional_data`、`auxiliary_data`、
/// `RawMessage.payload` 引用原始输入，调用方必须保证输入存活。
pub const Message = union(enum) {
    query_v1: LegacyMessage,
    query_v2: LegacyMessage,
    query_v3: Query,
    report_v1: LegacyMessage,
    report_v2: LegacyMessage,
    report_v3: Report,
    leave_v2: LegacyMessage,
    other: RawMessage,

    /// 释放解码分配的源地址与记录数组。
    pub fn deinit(self: *Message, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .query_v3 => |query| allocator.free(query.sources),
            .report_v3 => |report| {
                for (report.records) |record| allocator.free(record.sources);
                allocator.free(report.records);
            },
            else => {},
        }
    }

    /// 线上 Type 数值。
    pub fn wireType(self: Message) u8 {
        return switch (self) {
            .query_v1, .query_v2, .query_v3 => membership_query_type,
            .report_v1 => v1_membership_report_type,
            .report_v2 => v2_membership_report_type,
            .report_v3 => v3_membership_report_type,
            .leave_v2 => v2_leave_group_type,
            .other => |raw| raw.message_type,
        };
    }

    /// 稳定机器名称。
    pub fn typeName(self: Message) []const u8 {
        return switch (self) {
            .query_v1 => "query-v1",
            .query_v2 => "query-v2",
            .query_v3 => "query-v3",
            .report_v1 => "report-v1",
            .report_v2 => "report-v2",
            .report_v3 => "report-v3",
            .leave_v2 => "leave-v2",
            .other => "other",
        };
    }

    /// IGMP 版本；未知类型返回 null。
    pub fn version(self: Message) ?u8 {
        return switch (self) {
            .query_v1, .report_v1 => 1,
            .query_v2, .report_v2, .leave_v2 => 2,
            .query_v3, .report_v3 => 3,
            .other => null,
        };
    }

    /// Additional Data 切片；无该字段的报文返回空切片。
    pub fn additionalData(self: Message) []const u8 {
        return switch (self) {
            .query_v3 => |query| query.additional_data,
            .report_v3 => |report| report.additional_data,
            else => &.{},
        };
    }

    /// Extension 标志；v3 报文之外恒为 false。
    pub fn extensionFlag(self: Message) bool {
        return switch (self) {
            .query_v3 => |query| query.control.extension,
            .report_v3 => |report| report.flags.extension,
            else => false,
        };
    }

    /// 完整报文中的校验和值。
    pub fn storedChecksum(self: Message) ?u16 {
        return switch (self) {
            .query_v1, .query_v2 => |value| value.checksum,
            .query_v3 => |value| value.checksum,
            .report_v1, .report_v2, .leave_v2 => |value| value.checksum,
            .report_v3 => |value| value.checksum,
            .other => |value| value.checksum,
        };
    }
};

/// 校验 IGMP 完整消息的一补码校验和。
pub fn checksumValid(bytes: []const u8) bool {
    if (bytes.len < 4) return false;
    return dat.checksumBytes(bytes) == 0;
}

/// 解码一条 IGMP 消息。
///
/// 解码保留未知类型/记录类型和附加数据，不因校验和错误拒绝取证分析；
/// 需要处理协议状态前必须调用 [`checksumValid`]。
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
    const checksum = std.mem.readInt(u16, bytes[2..4], .big);

    return switch (message_type) {
        membership_query_type => decodeQuery(allocator, bytes, code, checksum, limits),
        v1_membership_report_type => decodeLegacy(
            bytes,
            code,
            checksum,
            limits,
            .report_v1,
        ),
        v2_membership_report_type => decodeLegacy(
            bytes,
            code,
            checksum,
            limits,
            .report_v2,
        ),
        v2_leave_group_type => decodeLegacy(
            bytes,
            code,
            checksum,
            limits,
            .leave_v2,
        ),
        v3_membership_report_type => decodeReport(allocator, bytes, checksum, limits),
        else => .{ .other = .{
            .message_type = message_type,
            .code = code,
            .checksum = checksum,
            .payload = bytes[4..],
        } },
    };
}

fn decodeQuery(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    code: u8,
    checksum: u16,
    limits: Limits,
) err.Error!Message {
    if (bytes.len == legacy_len) {
        return if (code == 0) .{ .query_v1 = .{
            .code = code,
            .checksum = checksum,
            .group_address = Ipv4Address.fromBytes(bytes[4..8].*),
        } } else .{ .query_v2 = .{
            .code = code,
            .checksum = checksum,
            .group_address = Ipv4Address.fromBytes(bytes[4..8].*),
        } };
    }
    if (bytes.len < v3_query_header_len) return err.Error.InvalidParameter;

    const source_count: usize = std.mem.readInt(u16, bytes[10..12], .big);
    if (source_count > limits.max_sources_per_message or
        source_count > limits.max_sources_per_record)
    {
        return err.Error.InvalidParameter;
    }
    const sources_len = std.math.mul(usize, source_count, 4) catch {
        return err.Error.InvalidParameter;
    };
    const sources_end = std.math.add(
        usize,
        v3_query_header_len,
        sources_len,
    ) catch return err.Error.InvalidParameter;
    if (sources_end > bytes.len) return err.Error.InvalidParameter;
    const additional = bytes[sources_end..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;

    const sources = allocator.alloc(Ipv4Address, source_count) catch {
        return err.Error.OutOfMemory;
    };
    var cursor: usize = v3_query_header_len;
    for (sources) |*source| {
        source.* = Ipv4Address.fromBytes(bytes[cursor..][0..4].*);
        cursor += 4;
    }
    return .{ .query_v3 = .{
        .max_response_code = code,
        .checksum = checksum,
        .group_address = Ipv4Address.fromBytes(bytes[4..8].*),
        .control = QueryControl.fromU8(bytes[8]),
        .qqic = bytes[9],
        .sources = sources,
        .additional_data = additional,
    } };
}

fn decodeLegacy(
    bytes: []const u8,
    code: u8,
    checksum: u16,
    limits: Limits,
    comptime variant: enum { report_v1, report_v2, leave_v2 },
) err.Error!Message {
    if (bytes.len < legacy_len) return err.Error.InvalidParameter;
    const additional = bytes[legacy_len..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;
    const value: LegacyMessage = .{
        .code = code,
        .checksum = checksum,
        .group_address = Ipv4Address.fromBytes(bytes[4..8].*),
        .additional_data = additional,
    };
    return switch (variant) {
        .report_v1 => .{ .report_v1 = value },
        .report_v2 => .{ .report_v2 = value },
        .leave_v2 => .{ .leave_v2 = value },
    };
}

fn decodeReport(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    checksum: u16,
    limits: Limits,
) err.Error!Message {
    if (bytes.len < v3_report_header_len) return err.Error.InvalidParameter;
    const flags_raw = std.mem.readInt(u16, bytes[4..6], .big);
    const record_count: usize = std.mem.readInt(u16, bytes[6..8], .big);
    if (record_count > limits.max_records) return err.Error.InvalidParameter;

    var cursor: usize = v3_report_header_len;
    var source_total: usize = 0;
    var auxiliary_total: usize = 0;
    var scan_index: usize = 0;
    while (scan_index < record_count) : (scan_index += 1) {
        if (bytes.len - cursor < group_record_header_len) {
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
            std.math.mul(usize, source_count, 4) catch return err.Error.InvalidParameter,
            auxiliary_len,
        ) catch return err.Error.InvalidParameter;
        if (body_len > bytes.len - cursor - group_record_header_len) {
            return err.Error.InvalidParameter;
        }
        cursor += group_record_header_len + body_len;
    }
    const additional = bytes[cursor..];
    if (additional.len > limits.max_additional_bytes) return err.Error.InvalidParameter;

    const records = allocator.alloc(GroupRecord, record_count) catch {
        return err.Error.OutOfMemory;
    };
    var parsed_count: usize = 0;
    errdefer freeDecodedRecords(allocator, records, parsed_count);

    cursor = v3_report_header_len;
    for (records) |*record| {
        const record_type = RecordType.fromU8(bytes[cursor]);
        const auxiliary_len: usize = @as(usize, bytes[cursor + 1]) * 4;
        const source_count: usize = std.mem.readInt(u16, bytes[cursor + 2 ..][0..2], .big);
        const multicast_address = Ipv4Address.fromBytes(bytes[cursor + 4 ..][0..4].*);
        cursor += group_record_header_len;

        const sources = allocator.alloc(Ipv4Address, source_count) catch {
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
            source.* = Ipv4Address.fromBytes(bytes[cursor..][0..4].*);
            cursor += 4;
        }
        record.auxiliary_data = bytes[cursor .. cursor + auxiliary_len];
        cursor += auxiliary_len;
    }

    return .{ .report_v3 = .{
        .reserved_byte = bytes[1],
        .checksum = checksum,
        .flags = ReportFlags.fromU16(flags_raw),
        .records = records,
        .additional_data = additional,
    } };
}

fn freeDecodedRecords(
    allocator: std.mem.Allocator,
    storage: []GroupRecord,
    parsed_count: usize,
) void {
    for (storage[0..parsed_count]) |record| allocator.free(record.sources);
    allocator.free(storage);
}

/// 编码一条 IGMP 消息。
///
/// `checksum` 为 null 时自动计算完整消息校验和；非 null 时字面写入。
/// 结构化报文发送时拒绝非空 Auxiliary Data，并按 RFC 9279 校验
/// Extension Additional Data。
pub fn encode(
    allocator: std.mem.Allocator,
    message: Message,
    limits: Limits,
) err.Error![]u8 {
    return switch (message) {
        .query_v1 => |value| encodeLegacy(
            allocator,
            membership_query_type,
            value,
            limits,
            true,
        ),
        .query_v2 => |value| encodeLegacy(
            allocator,
            membership_query_type,
            value,
            limits,
            false,
        ),
        .query_v3 => |query| encodeQuery(allocator, query, limits),
        .report_v1 => |value| encodeLegacy(
            allocator,
            v1_membership_report_type,
            value,
            limits,
            false,
        ),
        .report_v2 => |value| encodeLegacy(
            allocator,
            v2_membership_report_type,
            value,
            limits,
            false,
        ),
        .leave_v2 => |value| encodeLegacy(
            allocator,
            v2_leave_group_type,
            value,
            limits,
            false,
        ),
        .report_v3 => |report| encodeReport(allocator, report, limits),
        .other => |raw| encodeRaw(allocator, raw, limits),
    };
}

fn encodeLegacy(
    allocator: std.mem.Allocator,
    message_type: u8,
    value: LegacyMessage,
    limits: Limits,
    expect_zero_code: bool,
) err.Error![]u8 {
    if (value.additional_data.len != 0) return err.Error.InvalidParameter;
    if (message_type == membership_query_type) {
        const is_v1 = expect_zero_code;
        if (is_v1 != (value.code == 0)) return err.Error.InvalidParameter;
    }
    if (legacy_len > limits.max_message_bytes) return err.Error.InvalidParameter;
    const bytes = allocator.alloc(u8, legacy_len) catch return err.Error.OutOfMemory;
    errdefer allocator.free(bytes);
    bytes[0] = message_type;
    bytes[1] = value.code;
    std.mem.writeInt(u16, bytes[2..4], value.checksum orelse 0, .big);
    @memcpy(bytes[4..8], &value.group_address.octets);
    finishChecksum(bytes, value.checksum);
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

    const source_bytes = std.math.mul(usize, query.sources.len, 4) catch {
        return err.Error.InvalidParameter;
    };
    const without_additional = std.math.add(
        usize,
        v3_query_header_len,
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
    bytes[0] = membership_query_type;
    bytes[1] = query.max_response_code;
    std.mem.writeInt(u16, bytes[2..4], query.checksum orelse 0, .big);
    @memcpy(bytes[4..8], &query.group_address.octets);
    bytes[8] = query.control.toU8();
    bytes[9] = query.qqic;
    std.mem.writeInt(u16, bytes[10..12], @intCast(query.sources.len), .big);
    var cursor: usize = v3_query_header_len;
    for (query.sources) |source| {
        @memcpy(bytes[cursor..][0..4], &source.octets);
        cursor += 4;
    }
    @memcpy(bytes[cursor..], query.additional_data);
    finishChecksum(bytes, query.checksum);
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
            4,
        ) catch return err.Error.InvalidParameter;
        const record_len = std.math.add(
            usize,
            group_record_header_len,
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
        v3_report_header_len,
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
    bytes[0] = v3_membership_report_type;
    bytes[1] = report.reserved_byte;
    std.mem.writeInt(u16, bytes[2..4], report.checksum orelse 0, .big);
    std.mem.writeInt(u16, bytes[4..6], report.flags.toU16(), .big);
    std.mem.writeInt(u16, bytes[6..8], @intCast(report.records.len), .big);
    var cursor: usize = v3_report_header_len;
    for (report.records) |record| {
        bytes[cursor] = record.record_type.asU8();
        bytes[cursor + 1] = 0;
        std.mem.writeInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            @intCast(record.sources.len),
            .big,
        );
        @memcpy(bytes[cursor + 4 ..][0..4], &record.multicast_address.octets);
        cursor += group_record_header_len;
        for (record.sources) |source| {
            @memcpy(bytes[cursor..][0..4], &source.octets);
            cursor += 4;
        }
    }
    @memcpy(bytes[cursor..], report.additional_data);
    finishChecksum(bytes, report.checksum);
    return bytes;
}

fn encodeRaw(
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
    finishChecksum(bytes, raw.checksum);
    return bytes;
}

fn isKnownMessageType(message_type: u8) bool {
    return switch (message_type) {
        membership_query_type,
        v1_membership_report_type,
        v2_membership_report_type,
        v2_leave_group_type,
        v3_membership_report_type,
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

fn finishChecksum(bytes: []u8, literal: ?u16) void {
    if (literal != null) return;
    const checksum = dat.checksumBytes(bytes);
    std.mem.writeInt(u16, bytes[2..4], checksum, .big);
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
    const checksum_label = if (message.storedChecksum()) |checksum|
        std.fmt.bufPrint(&checksum_buffer, "0x{x:0>4}", .{checksum}) catch "auto"
    else
        "auto";

    writer.print("IGMP {s} ({d}) checksum={s}", .{
        message.typeName(),
        message.wireType(),
        checksum_label,
    }) catch return err.Error.OutOfMemory;

    switch (message) {
        .query_v1, .query_v2 => |query| {
            writer.print(" group={d}.{d}.{d}.{d}", .{
                query.group_address.octets[0],
                query.group_address.octets[1],
                query.group_address.octets[2],
                query.group_address.octets[3],
            }) catch return err.Error.OutOfMemory;
            if (message == .query_v2) {
                writer.print(" max_resp_code={d}", .{query.code}) catch {
                    return err.Error.OutOfMemory;
                };
            }
        },
        .query_v3 => |query| {
            const max_response_time = membership.decodeCode8(query.max_response_code);
            const qqi = membership.decodeCode8(query.qqic);
            writer.print(
                " max_resp_code={d} max_resp_time={d}.{d}s group={d}.{d}.{d}.{d}" ++
                    " extension={s} s={s} qrv={d} qqic={d} qqi={d}s sources={d}",
                .{
                    query.max_response_code,
                    max_response_time / 10,
                    max_response_time % 10,
                    query.group_address.octets[0],
                    query.group_address.octets[1],
                    query.group_address.octets[2],
                    query.group_address.octets[3],
                    boolText(query.control.extension),
                    boolText(query.control.suppress_router_processing),
                    query.control.qrv,
                    query.qqic,
                    qqi,
                    query.sources.len,
                },
            ) catch return err.Error.OutOfMemory;
            for (query.sources, 0..) |source, index| {
                writer.print(" source[{d}]={d}.{d}.{d}.{d}", .{
                    index,
                    source.octets[0],
                    source.octets[1],
                    source.octets[2],
                    source.octets[3],
                }) catch return err.Error.OutOfMemory;
            }
        },
        .report_v1, .report_v2, .leave_v2 => |report| {
            writer.print(" group={d}.{d}.{d}.{d}", .{
                report.group_address.octets[0],
                report.group_address.octets[1],
                report.group_address.octets[2],
                report.group_address.octets[3],
            }) catch return err.Error.OutOfMemory;
        },
        .report_v3 => |report| {
            writer.print(" flags=0x{x:0>4} extension={s} records={d}", .{
                report.flags.toU16(),
                boolText(report.flags.extension),
                report.records.len,
            }) catch return err.Error.OutOfMemory;
            for (report.records, 0..) |record, index| {
                writer.print(
                    "\n  record[{d}] type={s}({d}) group={d}.{d}.{d}.{d} sources={d} aux={d}",
                    .{
                        index,
                        record.record_type.name(),
                        record.record_type.asU8(),
                        record.multicast_address.octets[0],
                        record.multicast_address.octets[1],
                        record.multicast_address.octets[2],
                        record.multicast_address.octets[3],
                        record.sources.len,
                        record.auxiliary_data.len,
                    },
                ) catch return err.Error.OutOfMemory;
                for (record.sources, 0..) |source, source_index| {
                    writer.print("\n    source[{d}]={d}.{d}.{d}.{d}", .{
                        source_index,
                        source.octets[0],
                        source.octets[1],
                        source.octets[2],
                        source.octets[3],
                    }) catch return err.Error.OutOfMemory;
                }
            }
        },
        .other => {},
    }
    writer.writeByte('\n') catch return err.Error.OutOfMemory;
    return out.toOwnedSlice();
}

fn boolText(value: bool) []const u8 {
    return if (value) "true" else "false";
}

test "igmp_v3_query_wire_vector_and_checksum" {
    const allocator = std.testing.allocator;
    const sources = [_]Ipv4Address{
        Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        Ipv4Address.fromBytes(.{ 198, 51, 100, 2 }),
    };
    const message: Message = .{ .query_v3 = .{
        .max_response_code = 100,
        .group_address = Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        .control = .{
            .suppress_router_processing = true,
            .qrv = 3,
        },
        .qqic = 125,
        .sources = &sources,
    } };
    const bytes = try encode(allocator, message, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 20), bytes.len);
    try std.testing.expectEqual(@as(u8, 0x11), bytes[0]);
    try std.testing.expectEqual(@as(u8, 100), bytes[1]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 239, 1, 1, 1 },
        bytes[4..8],
    );
    try std.testing.expectEqual(@as(u8, 0x0B), bytes[8]);
    try std.testing.expectEqual(@as(u8, 125), bytes[9]);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x02 }, bytes[10..12]);
    try std.testing.expect(checksumValid(bytes));

    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("query-v3", decoded.typeName());
    try std.testing.expectEqual(@as(?u8, 3), decoded.version());
    try std.testing.expectEqual(@as(usize, 2), decoded.query_v3.sources.len);
    try std.testing.expect(decoded.query_v3.sources[1].eql(sources[1]));
    try std.testing.expectEqual(@as(u32, 100), membership.decodeCode8(100));

    const reencoded = try encode(allocator, decoded, .{});
    defer allocator.free(reencoded);
    try std.testing.expectEqualSlices(u8, bytes, reencoded);
}

test "igmp_v3_report_records_and_unknown_record_type" {
    const allocator = std.testing.allocator;
    const first_sources = [_]Ipv4Address{
        Ipv4Address.fromBytes(.{ 203, 0, 113, 1 }),
    };
    const records = [_]GroupRecord{
        .{
            .record_type = .allow_new_sources,
            .multicast_address = Ipv4Address.fromBytes(.{ 239, 2, 2, 2 }),
            .sources = &first_sources,
        },
        .{
            .record_type = .{ .other = 250 },
            .multicast_address = Ipv4Address.fromBytes(.{ 239, 3, 3, 3 }),
        },
    };
    const message: Message = .{ .report_v3 = .{
        .flags = .{ .reserved = 0x0010 },
        .records = &records,
    } };
    const bytes = try encode(allocator, message, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 28), bytes.len);
    try std.testing.expectEqual(@as(u8, 0x22), bytes[0]);
    try std.testing.expect(checksumValid(bytes));

    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), decoded.report_v3.records.len);
    const allow: RecordType = .allow_new_sources;
    try std.testing.expectEqual(
        allow,
        decoded.report_v3.records[0].record_type,
    );
    try std.testing.expectEqual(
        RecordType.fromU8(250),
        decoded.report_v3.records[1].record_type,
    );
    try std.testing.expect(decoded.report_v3.records[0].sources[0].eql(
        first_sources[0],
    ));
}

test "igmp_legacy_queries_reports_and_leave" {
    const allocator = std.testing.allocator;
    const group = Ipv4Address.fromBytes(.{ 239, 4, 4, 4 });
    const messages = [_]Message{
        .{ .query_v1 = .{ .group_address = Ipv4Address.unspecified() } },
        .{ .query_v2 = .{
            .code = 100,
            .group_address = group,
        } },
        .{ .report_v1 = .{ .group_address = group } },
        .{ .report_v2 = .{ .group_address = group } },
        .{ .leave_v2 = .{ .group_address = group } },
    };
    for (messages) |message| {
        const bytes = try encode(allocator, message, .{});
        defer allocator.free(bytes);
        try std.testing.expectEqual(@as(usize, legacy_len), bytes.len);
        try std.testing.expect(checksumValid(bytes));
        var decoded = try decode(allocator, bytes, .{});
        defer decoded.deinit(allocator);
        try std.testing.expectEqual(message.wireType(), decoded.wireType());
        try std.testing.expectEqual(message.version(), decoded.version());
    }
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .query_v1 = .{ .code = 10 } }, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .query_v2 = .{ .code = 0 } }, .{}),
    );

    const unknown: Message = .{ .other = .{
        .message_type = 0x30,
        .code = 1,
        .payload = &.{ 0xAA, 0xBB },
    } };
    const unknown_bytes = try encode(allocator, unknown, .{});
    defer allocator.free(unknown_bytes);
    try std.testing.expect(checksumValid(unknown_bytes));
    var decoded_unknown = try decode(allocator, unknown_bytes, .{});
    defer decoded_unknown.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0x30), decoded_unknown.wireType());
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xAA, 0xBB },
        decoded_unknown.other.payload,
    );
}

test "igmp_extensions_aux_and_additional_data_validation" {
    const allocator = std.testing.allocator;
    const tlv = [_]u8{ 0x00, 0x00, 0x00, 0x01, 0xAB };
    const query: Message = .{ .query_v3 = .{
        .group_address = Ipv4Address.fromBytes(.{ 239, 5, 5, 5 }),
        .control = .{ .extension = true },
        .additional_data = &tlv,
    } };
    const bytes = try encode(allocator, query, .{});
    defer allocator.free(bytes);
    try std.testing.expect(checksumValid(bytes));

    var decoded = try decode(allocator, bytes, .{});
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.extensionFlag());
    try std.testing.expectEqual(
        @as(?usize, 1),
        membership.validateExtensions(decoded.additionalData(), .{}),
    );

    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .query_v3 = .{
            .control = .{ .extension = true },
            .additional_data = &.{ 0, 1 },
        } }, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .query_v3 = .{
            .additional_data = &tlv,
        } }, .{}),
    );
    const record = [_]GroupRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = Ipv4Address.fromBytes(.{ 239, 6, 6, 6 }),
        .auxiliary_data = &.{ 1, 2, 3, 4 },
    }};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .report_v3 = .{ .records = &record } }, .{}),
    );

    var report_with_aux = [_]u8{
        0x22, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x01, 0x01, 0x00, 0x00,
        239,  6,    6,    6,
        0xDE, 0xAD, 0xBE, 0xEF,
    };
    std.mem.writeInt(
        u16,
        report_with_aux[2..4],
        dat.checksumBytes(&report_with_aux),
        .big,
    );
    var decoded_report = try decode(allocator, &report_with_aux, .{});
    defer decoded_report.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xDE, 0xAD, 0xBE, 0xEF },
        decoded_report.report_v3.records[0].auxiliary_data,
    );

    var query_with_ignored_extra = [_]u8{
        0x11, 0x00, 0x00, 0x00,
        239,  7,    7,    7,
        0x00, 0x7D, 0x00, 0x00,
        0xAA, 0xBB, 0xCC,
    };
    std.mem.writeInt(
        u16,
        query_with_ignored_extra[2..4],
        dat.checksumBytes(&query_with_ignored_extra),
        .big,
    );
    var decoded_query = try decode(allocator, &query_with_ignored_extra, .{});
    defer decoded_query.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xAA, 0xBB, 0xCC },
        decoded_query.query_v3.additional_data,
    );
}

test "igmp_rejects_truncation_bad_counts_and_limits" {
    const allocator = std.testing.allocator;
    const query = [_]u8{
        0x11, 0x64, 0, 0,
        239,  1,    1, 1,
        0,    125,  0, 1,
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, query[0..10], .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &query, .{ .max_message_bytes = 8 }),
    );

    var bad_report = [_]u8{
        0x22, 0x00, 0x12, 0x34,
        0x00, 0x00, 0x00, 0x01,
        0x01, 0x02, 0x00, 0x00,
        239,  1,    1,    1,
    };
    const checksum = dat.checksumBytes(&bad_report);
    std.mem.writeInt(u16, bad_report[2..4], checksum, .big);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &bad_report, .{}),
    );

    const copied = try allocator.dupe(u8, bad_report[0..8]);
    defer allocator.free(copied);
    std.mem.writeInt(u16, copied[2..4], 0, .big);
    std.mem.writeInt(u16, copied[6..8], 2, .big);
    const checksum2 = dat.checksumBytes(copied);
    std.mem.writeInt(u16, copied[2..4], checksum2, .big);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, copied, .{}),
    );
}

test "igmp_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    const sources = [_]Ipv4Address{Ipv4Address.fromBytes(.{ 192, 0, 2, 9 })};
    const records = [_]GroupRecord{.{
        .record_type = .block_old_sources,
        .multicast_address = Ipv4Address.fromBytes(.{ 239, 9, 9, 9 }),
        .sources = &sources,
    }};
    const seed_message: Message = .{ .report_v3 = .{ .records = &records } };
    const seed_bytes = try encode(allocator, seed_message, .{});
    defer allocator.free(seed_bytes);

    var state: u64 = 0x5EED_1234_ABCD_0001;
    for (0..256) |case_index| {
        const len = (case_index * 13) % (seed_bytes.len + 1);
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
        _ = checksumValid(mutated);
    }
}
