//! DNS 报文编解码与固定应答。
//!
//! 供工具 102–105 共用；首期覆盖工具 105 所需切片。
//!
//! 对照 `netwox-pkt_dns` 与 `modules/dns/`：实现 DNS 头、查询、压缩名称解码、
//! array 展示以及 `dnspktex_answer` 的固定应答构造。查询 UDP/TCP 收发依赖
//! `net/sock`，留在后续 102/103 任务中补齐。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");
const ip = @import("../net/ip.zig");
const sock = @import("../net/sock.zig");

pub const Ipv4Address = ip.Ipv4Address;
pub const Ipv6Address = ip.Ipv6Address;
pub const IpAddress = ip.IpAddress;

/// DNS 头固定长度。
pub const header_wire_len: usize = 12;

/// DNS 操作码（RFC 1035 低 4 位）。
pub const Opcode = enum(u4) {
    /// 标准查询。
    query = 0,
    /// 反向查询（历史保留）。
    inverse_query = 1,
    /// 状态查询。
    status = 2,
    /// 通知。
    notify = 4,
    /// 动态更新。
    update = 5,
};

/// DNS 响应码（RFC 1035 低 4 位）。
pub const ResponseCode = enum(u4) {
    /// 无错误。
    ok = 0,
    /// 格式错误。
    format_error = 1,
    /// 服务器失败。
    server_failure = 2,
    /// 名称不存在。
    name_error = 3,
    /// 未实现。
    unimplemented = 4,
    /// 拒绝。
    refused = 5,
    /// 名称存在。
    name_exists = 6,
    /// RRset 存在。
    rrset_exists = 7,
    /// RRset 不存在。
    rrset_not_exists = 8,
    /// 非权威。
    not_authoritative = 9,
    /// 不在区域内。
    not_zone = 10,
};

/// DNS 资源记录类型；未知值保留原始数值以便展示和忽略。
pub const RecordType = union(enum) {
    /// IPv4 地址。
    a,
    /// 名称服务器。
    ns,
    /// 规范名称。
    cname,
    /// 权威起始记录。
    soa,
    /// 已知服务。
    wks,
    /// 指针。
    ptr,
    /// 主机信息。
    hinfo,
    /// 邮件交换。
    mx,
    /// 文本。
    txt,
    /// 负责人。
    rp,
    /// IPv6 地址。
    aaaa,
    /// DNSSEC 委派签名者。
    ds,
    /// DNSSEC 资源记录签名。
    rrsig,
    /// DNSSEC 否定存在。
    nsec,
    /// DNSSEC 公钥。
    dnskey,
    /// DNSSEC NSEC3 参数。
    nsec3param,
    /// DNSSEC 哈希化否定存在。
    nsec3,
    /// 地理位置。
    loc,
    /// 服务位置。
    srv,
    /// A6（历史）。
    a6,
    /// EDNS0 OPT。
    opt,
    /// 区域传送。
    axfr,
    /// 任意记录。
    any,
    /// 未知类型。
    other: u16,

    /// 转为线序 `u16`。
    pub fn asU16(self: RecordType) u16 {
        return switch (self) {
            .a => 1,
            .ns => 2,
            .cname => 5,
            .soa => 6,
            .wks => 11,
            .ptr => 12,
            .hinfo => 13,
            .mx => 15,
            .txt => 16,
            .rp => 17,
            .aaaa => 28,
            .ds => 43,
            .rrsig => 46,
            .nsec => 47,
            .dnskey => 48,
            .nsec3 => 50,
            .nsec3param => 51,
            .loc => 29,
            .srv => 33,
            .a6 => 38,
            .opt => 41,
            .axfr => 252,
            .any => 255,
            .other => |value| value,
        };
    }

    /// 从线序 `u16` 解析。
    pub fn fromU16(value: u16) RecordType {
        return switch (value) {
            1 => .a,
            2 => .ns,
            5 => .cname,
            6 => .soa,
            11 => .wks,
            12 => .ptr,
            13 => .hinfo,
            15 => .mx,
            16 => .txt,
            17 => .rp,
            28 => .aaaa,
            43 => .ds,
            46 => .rrsig,
            47 => .nsec,
            48 => .dnskey,
            50 => .nsec3,
            51 => .nsec3param,
            29 => .loc,
            33 => .srv,
            38 => .a6,
            41 => .opt,
            252 => .axfr,
            255 => .any,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: RecordType, other: RecordType) bool {
        return self.asU16() == other.asU16();
    }
};

/// DNS 记录类；未知值保留原始数值。
pub const RecordClass = union(enum) {
    /// Internet。
    in,
    /// CSNET（历史）。
    cs,
    /// CHAOS。
    ch,
    /// Hesiod。
    hs,
    /// 任意类。
    all,
    /// 未知类。
    other: u16,

    /// 转为线序 `u16`。
    pub fn asU16(self: RecordClass) u16 {
        return switch (self) {
            .in => 1,
            .cs => 2,
            .ch => 3,
            .hs => 4,
            .all => 255,
            .other => |value| value,
        };
    }

    /// 从线序 `u16` 解析。
    pub fn fromU16(value: u16) RecordClass {
        return switch (value) {
            1 => .in,
            2 => .cs,
            3 => .ch,
            4 => .hs,
            255 => .all,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: RecordClass, other: RecordClass) bool {
        return self.asU16() == other.asU16();
    }
};

/// DNS 报文头。
pub const DnsHeader = struct {
    /// 事务 ID。
    id: u16,
    /// 是否为应答。
    is_response: bool,
    /// 操作码。
    opcode: u4,
    /// AA 位。
    authoritative_answer: bool,
    /// TC 位。
    truncation: bool,
    /// RD 位。
    recursion_desired: bool,
    /// RA 位。
    recursion_available: bool,
    /// RCODE 低 4 位。
    response_code: u4,
    /// 问题段数量。
    question_count: u16,
    /// 应答段数量。
    answer_count: u16,
    /// 权威段数量。
    authority_count: u16,
    /// 附加段数量。
    additional_count: u16,

    /// 构造默认查询头；对照 `netwox_dnshdr_initdefault` 的全零标志。
    pub fn defaultQuestion(id: u16) DnsHeader {
        return .{
            .id = id,
            .is_response = false,
            .opcode = 0,
            .authoritative_answer = false,
            .truncation = false,
            .recursion_desired = false,
            .recursion_available = false,
            .response_code = 0,
            .question_count = 0,
            .answer_count = 0,
            .authority_count = 0,
            .additional_count = 0,
        };
    }

    /// 解码 12 字节 DNS 头。
    pub fn decode(bytes: []const u8) err.Error!DnsHeader {
        if (bytes.len < header_wire_len) return err.Error.InvalidParameter;
        const flags_one = bytes[2];
        const flags_two = bytes[3];
        return .{
            .id = std.mem.readInt(u16, bytes[0..2], .big),
            .is_response = (flags_one & 0x80) != 0,
            .opcode = @truncate((flags_one >> 3) & 0x0F),
            .authoritative_answer = (flags_one & 0x04) != 0,
            .truncation = (flags_one & 0x02) != 0,
            .recursion_desired = (flags_one & 0x01) != 0,
            .recursion_available = (flags_two & 0x80) != 0,
            .response_code = @truncate(flags_two & 0x0F),
            .question_count = std.mem.readInt(u16, bytes[4..6], .big),
            .answer_count = std.mem.readInt(u16, bytes[6..8], .big),
            .authority_count = std.mem.readInt(u16, bytes[8..10], .big),
            .additional_count = std.mem.readInt(u16, bytes[10..12], .big),
        };
    }
};

/// DNS 查询参数，供工具 102–103 与服务端测试复用。
pub const DnsQuestion = struct {
    /// 报文头；段数量会由编码器覆盖。
    header: DnsHeader,
    /// 查询名称（文本形态，可带或不带结尾点）。
    name: []const u8,
    /// 查询类型。
    record_type: RecordType,
    /// 查询类。
    record_class: RecordClass,
};

/// 解码后的首个问题。
pub const DecodedQuestion = struct {
    /// 报文头。
    header: DnsHeader,
    /// 解码后的文本名称，带结尾点；由 `deinit` 释放。
    name: []u8,
    /// 问题类型。
    record_type: RecordType,
    /// 问题类。
    record_class: RecordClass,
    /// 分配器。
    allocator: std.mem.Allocator,

    /// 释放问题名称。
    pub fn deinit(self: *DecodedQuestion) void {
        self.allocator.free(self.name);
        self.name = &.{};
    }
};

/// 解码后的 DNS 问题记录。
pub const QuestionRecord = struct {
    /// 文本名称，带结尾点。
    name: []const u8,
    /// 记录类型。
    record_type: RecordType,
    /// 记录类。
    record_class: RecordClass,
};

/// 解码后的 DNS 资源记录。
pub const ResourceRecord = struct {
    /// 文本名称，带结尾点。
    name: []const u8,
    /// 记录类型。
    record_type: RecordType,
    /// 记录类。
    record_class: RecordClass,
    /// TTL（秒）。
    ttl: u32,
    /// RDATA 在原始报文中的偏移。
    rdata_offset: usize,
    /// RDATA 长度（线上未压缩长度）。
    rdata_length: u16,
};

/// 解码后的完整 DNS 报文。
pub const DecodedPacket = struct {
    /// 报文头。
    header: DnsHeader,
    /// 原始报文；RDATA 解码依赖其完整内容。
    packet: []const u8,
    /// 问题段。
    questions: std.ArrayList(QuestionRecord),
    /// 应答段。
    answers: std.ArrayList(ResourceRecord),
    /// 权威段。
    authorities: std.ArrayList(ResourceRecord),
    /// 附加段。
    additionals: std.ArrayList(ResourceRecord),
    /// 已解码名称的所有权列表。
    owned_names: std.ArrayList([]u8),
    /// 分配器。
    allocator: std.mem.Allocator,

    /// 解码 DNS 报文；越界、截断或非法名称返回 `InvalidParameter`。
    pub fn decode(allocator: std.mem.Allocator, packet: []const u8) err.Error!DecodedPacket {
        const header = try DnsHeader.decode(packet);
        var result = DecodedPacket{
            .header = header,
            .packet = packet,
            .questions = .empty,
            .answers = .empty,
            .authorities = .empty,
            .additionals = .empty,
            .owned_names = .empty,
            .allocator = allocator,
        };
        errdefer result.deinit();

        var cursor: usize = header_wire_len;
        var index: usize = 0;
        while (index < header.question_count) : (index += 1) {
            const parsed = try decodeQuestionRecord(allocator, packet, cursor);
            cursor = parsed.next_offset;
            try retainName(allocator, &result.owned_names, parsed.record.name);
            try result.questions.append(allocator, parsed.record);
        }
        while (index < @as(usize, header.question_count) + header.answer_count) : (index += 1) {
            const parsed = try decodeResourceRecord(allocator, packet, cursor);
            cursor = parsed.next_offset;
            try retainName(allocator, &result.owned_names, parsed.record.name);
            try result.answers.append(allocator, parsed.record);
        }
        const authority_end =
            @as(usize, header.question_count) +
            @as(usize, header.answer_count) +
            @as(usize, header.authority_count);
        while (index < authority_end) : (index += 1) {
            const parsed = try decodeResourceRecord(allocator, packet, cursor);
            cursor = parsed.next_offset;
            try retainName(allocator, &result.owned_names, parsed.record.name);
            try result.authorities.append(allocator, parsed.record);
        }
        const additional_end = authority_end + @as(usize, header.additional_count);
        while (index < additional_end) : (index += 1) {
            const parsed = try decodeResourceRecord(allocator, packet, cursor);
            cursor = parsed.next_offset;
            try retainName(allocator, &result.owned_names, parsed.record.name);
            try result.additionals.append(allocator, parsed.record);
        }
        return result;
    }

    /// 释放所有解码名称与列表。
    pub fn deinit(self: *DecodedPacket) void {
        for (self.owned_names.items) |name| self.allocator.free(name);
        self.questions.deinit(self.allocator);
        self.answers.deinit(self.allocator);
        self.authorities.deinit(self.allocator);
        self.additionals.deinit(self.allocator);
        self.owned_names.deinit(self.allocator);
        self.questions = .empty;
        self.answers = .empty;
        self.authorities = .empty;
        self.additionals = .empty;
        self.owned_names = .empty;
    }

    /// 返回记录的 RDATA 原始切片。
    pub fn rdata(self: *const DecodedPacket, record: ResourceRecord) []const u8 {
        return self.packet[record.rdata_offset..][0..record.rdata_length];
    }
};

/// 固定应答的生成配置。
pub const FixedAnswerOptions = struct {
    /// PTR/MX 应答使用的名称。
    hostname: []const u8,
    /// A（或 IPv6 时 AAAA）应答地址。
    hostname_ip: IpAddress,
    /// 权威 NS 名称。
    authority_name_server: []const u8,
    /// 权威 NS 地址（A 或 AAAA）。
    authority_name_server_ip: IpAddress,
    /// 资源记录 TTL（秒）。
    ttl: u32,
    /// 为 true 时，对未实现的 opcode/class/type 返回忽略；否则返回 NOTIMP。
    ignore_unimplemented: bool,
};

/// 固定应答构造结果。
pub const FixedAnswer = union(enum) {
    /// 已构造的 DNS 应答报文；调用方释放。
    answer: []u8,
    /// `ignore_unimplemented=true` 时跳过该查询。
    ignored,
};

const FixedMx = struct {
    preference: u16,
    exchange: []const u8,
};

const RdataPlan = union(enum) {
    address: IpAddress,
    domain: []const u8,
    mx: FixedMx,
};

const RecordKind = enum {
    question,
    answer,
    authority,
    additional,
};

const PlannedRecord = struct {
    kind: RecordKind,
    name: []const u8,
    record_type: RecordType,
    record_class: RecordClass,
    ttl: u32,
    rdata: ?RdataPlan,
};

const NameDecodeResult = struct {
    name: []u8,
    next_offset: usize,
};

/// 校验域名每个标签不超过 63 字节；空标签按对照源跳过。
pub fn validateDomainName(name: []const u8) err.Error!void {
    var label_length: usize = 0;
    for (name) |byte| {
        if (byte == '.') {
            label_length = 0;
            continue;
        }
        label_length += 1;
        if (label_length > 63) return err.Error.InvalidParameter;
    }
}

/// 按 `netwox_dnsrr_type_init_buf` 解析 RR 类型名；未知值对应数值 0。
pub fn parseRecordType(text: []const u8) RecordType {
    const pairs = [_]struct { []const u8, RecordType }{
        .{ "a", .a },
        .{ "ns", .ns },
        .{ "cname", .cname },
        .{ "soa", .soa },
        .{ "wks", .wks },
        .{ "ptr", .ptr },
        .{ "hinfo", .hinfo },
        .{ "mx", .mx },
        .{ "txt", .txt },
        .{ "rp", .rp },
        .{ "aaaa", .aaaa },
        .{ "ds", .ds },
        .{ "rrsig", .rrsig },
        .{ "nsec", .nsec },
        .{ "dnskey", .dnskey },
        .{ "nsec3param", .nsec3param },
        .{ "nsec3", .nsec3 },
        .{ "loc", .loc },
        .{ "srv", .srv },
        .{ "a6", .a6 },
        .{ "opt", .opt },
        .{ "axfr", .axfr },
        .{ "any", .any },
        .{ "all", .any },
    };
    for (pairs) |pair| {
        if (std.ascii.eqlIgnoreCase(text, pair[0])) return pair[1];
    }
    return .{ .other = 0 };
}

/// 按 `netwox_dnsrr_class_init_buf` 解析 RR 类名；未知值回落 IN。
pub fn parseRecordClass(text: []const u8) RecordClass {
    if (std.ascii.eqlIgnoreCase(text, "in")) return .in;
    if (std.ascii.eqlIgnoreCase(text, "cs")) return .cs;
    if (std.ascii.eqlIgnoreCase(text, "ch")) return .ch;
    if (std.ascii.eqlIgnoreCase(text, "hs")) return .hs;
    if (std.ascii.eqlIgnoreCase(text, "all")) return .all;
    return .in;
}

/// 把 IPv4/IPv6 地址转为反向查询域名；IPv6 对照 netwox 使用 `ip6.int.`。
pub fn ptrNameFromIp(allocator: std.mem.Allocator, address: IpAddress) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    switch (address) {
        .v4 => |value| {
            try out.print(allocator, "{d}.{d}.{d}.{d}.in-addr.arpa.", .{
                value.octets[3],
                value.octets[2],
                value.octets[1],
                value.octets[0],
            });
        },
        .v6 => |value| {
            const hex = "0123456789abcdef";
            var index: usize = value.octets.len;
            while (index > 0) {
                index -= 1;
                const byte = value.octets[index];
                try out.append(allocator, hex[byte & 0x0F]);
                try out.append(allocator, '.');
                try out.append(allocator, hex[byte >> 4]);
                try out.append(allocator, '.');
            }
            try out.appendSlice(allocator, "ip6.int.");
        },
    }
    return out.toOwnedSlice(allocator);
}

/// 解码 TXT RDATA 中连续的长度前缀字符段并拼接。
pub fn decodeTxtRdata(
    allocator: std.mem.Allocator,
    rdata: []const u8,
) err.Error![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < rdata.len) {
        const length = rdata[cursor];
        cursor += 1;
        if (cursor + length > rdata.len) {
            return err.Error.InvalidParameter;
        }
        output.appendSlice(
            allocator,
            rdata[cursor .. cursor + length],
        ) catch return err.Error.OutOfMemory;
        cursor += length;
    }
    return output.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

/// 编码单个 DNS 查询（头 + 一个问题）。
pub fn encodeQuestion(
    allocator: std.mem.Allocator,
    question: DnsQuestion,
) err.Error![]u8 {
    try validateDomainName(question.name);
    var header = question.header;
    header.question_count = 1;
    header.answer_count = 0;
    header.authority_count = 0;
    header.additional_count = 0;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendHeader(allocator, &out, header);
    const compression_limit = out.items.len;
    try appendDomainName(allocator, &out, question.name, compression_limit);
    try appendU16(allocator, &out, question.record_type.asU16());
    try appendU16(allocator, &out, question.record_class.asU16());
    return out.toOwnedSlice(allocator);
}

/// 发送 UDP DNS question，跳过事务 ID 不匹配的应答并返回首个匹配报文。
pub fn queryUdp(
    allocator: std.mem.Allocator,
    transport: anytype,
    question: []const u8,
    timeout_ms: u32,
) err.Error![]u8 {
    const question_header = try DnsHeader.decode(question);
    transport.send(question) catch |send_error| return send_error;
    var buffer: [65536]u8 = undefined;
    while (true) {
        const maybe_datagram = transport.receive(
            &buffer,
            timeout_ms,
        ) catch |receive_error| return receive_error;
        const datagram = maybe_datagram orelse return err.Error.DataEnded;
        if (datagram.truncated) return err.Error.InvalidParameter;
        if (datagram.data.len < header_wire_len) continue;
        const answer_header = DnsHeader.decode(datagram.data) catch continue;
        if (answer_header.id != question_header.id) continue;
        return allocator.dupe(u8, datagram.data) catch err.Error.OutOfMemory;
    }
}

/// 发送带两字节长度前缀的 TCP DNS question，按 ID 匹配应答。
pub fn queryTcp(
    allocator: std.mem.Allocator,
    transport: anytype,
    question: []const u8,
    timeout_ms: u32,
) err.Error![]u8 {
    if (question.len > std.math.maxInt(u16)) {
        return err.Error.InvalidParameter;
    }
    const question_header = try DnsHeader.decode(question);
    const frame = allocator.alloc(u8, question.len + 2) catch
        return err.Error.OutOfMemory;
    defer allocator.free(frame);
    std.mem.writeInt(
        u16,
        frame[0..2],
        @intCast(question.len),
        .big,
    );
    @memcpy(frame[2..], question);
    transport.write(frame) catch |write_error| return write_error;

    while (true) {
        var prefix: [2]u8 = undefined;
        try readExactTcp(transport, &prefix, timeout_ms);
        const length = std.mem.readInt(u16, &prefix, .big);
        if (length < header_wire_len) return err.Error.InvalidParameter;
        const packet = allocator.alloc(u8, length) catch
            return err.Error.OutOfMemory;
        readExactTcp(transport, packet, timeout_ms) catch |read_error| {
            allocator.free(packet);
            return read_error;
        };
        const answer_header = DnsHeader.decode(packet) catch {
            allocator.free(packet);
            return err.Error.InvalidParameter;
        };
        if (answer_header.id == question_header.id) return packet;
        allocator.free(packet);
    }
}

fn readExactTcp(
    transport: anytype,
    buffer: []u8,
    timeout_ms: u32,
) err.Error!void {
    var filled: usize = 0;
    while (filled < buffer.len) {
        const result = transport.read(
            buffer[filled..],
            timeout_ms,
        ) catch |read_error| return read_error;
        switch (result) {
            .data => |bytes| {
                if (bytes.len == 0) return err.Error.DataEnded;
                filled += bytes.len;
            },
            .ended, .timeout => return err.Error.DataEnded,
        }
    }
}

/// 解码报文头与首个问题；应答报文、零问题或畸形名称返回错误。
pub fn decodeQuestion(
    allocator: std.mem.Allocator,
    packet: []const u8,
) err.Error!DecodedQuestion {
    const header = try DnsHeader.decode(packet);
    if (header.is_response or header.question_count == 0) {
        return err.Error.InvalidParameter;
    }
    const decoded_name = try decodeName(allocator, packet, header_wire_len, packet.len);
    errdefer allocator.free(decoded_name.name);
    if (decoded_name.next_offset + 4 > packet.len) {
        return err.Error.InvalidParameter;
    }
    return .{
        .header = header,
        .name = decoded_name.name,
        .record_type = RecordType.fromU16(
            std.mem.readInt(u16, packet[decoded_name.next_offset..][0..2], .big),
        ),
        .record_class = RecordClass.fromU16(
            std.mem.readInt(u16, packet[decoded_name.next_offset + 2 ..][0..2], .big),
        ),
        .allocator = allocator,
    };
}

/// 按 `netwox_dnspktex_answer` 构造固定应答。
///
/// 支持 `QUERY` + `IN` 的 A/NS/PTR/MX；A/附加记录类型随地址族选择
/// A 或 AAAA。其他情况在 `ignore_unimplemented=true` 时返回 `.ignored`，
/// 否则返回 RCODE=4 的 NOTIMP 应答。
pub fn buildFixedAnswer(
    allocator: std.mem.Allocator,
    packet: []const u8,
    options: FixedAnswerOptions,
) err.Error!FixedAnswer {
    var question = try decodeQuestion(allocator, packet);
    defer question.deinit();

    if (question.header.opcode != 0 or !question.record_class.eql(.in)) {
        return buildUnimplemented(allocator, &question, options);
    }

    var planned: [4]PlannedRecord = undefined;
    var count: usize = 0;
    switch (question.record_type) {
        .a => {
            addPlanned(&planned, &count, .{
                .kind = .question,
                .name = question.name,
                .record_type = .a,
                .record_class = .in,
                .ttl = 0,
                .rdata = null,
            });
            addPlanned(&planned, &count, .{
                .kind = .answer,
                .name = question.name,
                .record_type = addressRecordType(options.hostname_ip),
                .record_class = .in,
                .ttl = options.ttl,
                .rdata = .{ .address = options.hostname_ip },
            });
            addAuthorityAndAdditional(
                &planned,
                &count,
                options.authority_name_server,
                options.authority_name_server_ip,
                options.ttl,
            );
        },
        .ns => {
            addPlanned(&planned, &count, .{
                .kind = .question,
                .name = question.name,
                .record_type = .ns,
                .record_class = .in,
                .ttl = 0,
                .rdata = null,
            });
            addPlanned(&planned, &count, .{
                .kind = .answer,
                .name = question.name,
                .record_type = .ns,
                .record_class = .in,
                .ttl = options.ttl,
                .rdata = .{ .domain = options.authority_name_server },
            });
            addPlanned(&planned, &count, .{
                .kind = .additional,
                .name = options.authority_name_server,
                .record_type = addressRecordType(options.authority_name_server_ip),
                .record_class = .in,
                .ttl = options.ttl,
                .rdata = .{ .address = options.authority_name_server_ip },
            });
        },
        .ptr => {
            addPlanned(&planned, &count, .{
                .kind = .question,
                .name = question.name,
                .record_type = .ptr,
                .record_class = .in,
                .ttl = 0,
                .rdata = null,
            });
            addPlanned(&planned, &count, .{
                .kind = .answer,
                .name = question.name,
                .record_type = .ptr,
                .record_class = .in,
                .ttl = options.ttl,
                .rdata = .{ .domain = options.hostname },
            });
            addAuthorityAndAdditional(
                &planned,
                &count,
                options.authority_name_server,
                options.authority_name_server_ip,
                options.ttl,
            );
        },
        .mx => {
            addPlanned(&planned, &count, .{
                .kind = .question,
                .name = question.name,
                .record_type = .mx,
                .record_class = .in,
                .ttl = 0,
                .rdata = null,
            });
            addPlanned(&planned, &count, .{
                .kind = .answer,
                .name = question.name,
                .record_type = .mx,
                .record_class = .in,
                .ttl = options.ttl,
                .rdata = .{ .mx = .{
                    .preference = fixed_mx_preference,
                    .exchange = options.hostname,
                } },
            });
            addAuthorityAndAdditional(
                &planned,
                &count,
                options.authority_name_server,
                options.authority_name_server_ip,
                options.ttl,
            );
        },
        else => return buildUnimplemented(allocator, &question, options),
    }

    const header = DnsHeader{
        .id = question.header.id,
        .is_response = true,
        .opcode = 0,
        .authoritative_answer = true,
        .truncation = false,
        .recursion_desired = question.header.recursion_desired,
        .recursion_available = question.header.recursion_desired,
        .response_code = 0,
        .question_count = 0,
        .answer_count = 0,
        .authority_count = 0,
        .additional_count = 0,
    };
    return .{ .answer = try encodePlannedPacket(
        allocator,
        header,
        planned[0..count],
    ) };
}

/// 将 DNS 报文格式化为 netwox array 风格文本（含结尾换行）。
pub fn formatPacket(allocator: std.mem.Allocator, packet: []const u8) err.Error![]u8 {
    var decoded = try DecodedPacket.decode(allocator, packet);
    defer decoded.deinit();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendArrayHead(
        allocator,
        &out,
        if (decoded.header.is_response) "DNS_answer" else "DNS_question",
    );

    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    var rcode_text: std.ArrayList(u8) = .empty;
    defer rcode_text.deinit(allocator);
    var opcode_text: std.ArrayList(u8) = .empty;
    defer opcode_text.deinit(allocator);

    try appendResponseCodeText(allocator, &rcode_text, decoded.header.response_code);
    try appendOpcodeText(allocator, &opcode_text, decoded.header.opcode);
    try line.appendSlice(allocator, " id=");
    try line.print(allocator, "{d:<5}", .{decoded.header.id});
    try line.appendSlice(allocator, "  rcode=");
    try line.print(allocator, "{s:<13}", .{rcode_text.items});
    try line.appendSlice(allocator, "  opcode=");
    try line.appendSlice(allocator, opcode_text.items);
    try appendBoxLine(allocator, &out, line.items);

    line.clearRetainingCapacity();
    try line.print(
        allocator,
        " aa={d} tr={d} rd={d} ra={d}  " ++
            "quest={d:<2} answer={d:<2} auth={d:<2} add={d:<2}",
        .{
            @intFromBool(decoded.header.authoritative_answer),
            @intFromBool(decoded.header.truncation),
            @intFromBool(decoded.header.recursion_desired),
            @intFromBool(decoded.header.recursion_available),
            decoded.header.question_count,
            decoded.header.answer_count,
            decoded.header.authority_count,
            decoded.header.additional_count,
        },
    );
    try appendBoxLine(allocator, &out, line.items);

    for (decoded.questions.items) |record| {
        try appendQuestionLine(allocator, &out, record);
    }
    for (decoded.answers.items) |record| {
        try appendResourceLine(allocator, &out, &decoded, record);
    }
    for (decoded.authorities.items) |record| {
        try appendResourceLine(allocator, &out, &decoded, record);
    }
    for (decoded.additionals.items) |record| {
        try appendResourceLine(allocator, &out, &decoded, record);
    }
    try out.appendSlice(
        allocator,
        "|_______________________________________________________________|\n",
    );
    return out.toOwnedSlice(allocator);
}

const fixed_mx_preference: u16 = 10;

fn addPlanned(
    planned: *[4]PlannedRecord,
    count: *usize,
    record: PlannedRecord,
) void {
    planned[count.*] = record;
    count.* += 1;
}

fn addAuthorityAndAdditional(
    planned: *[4]PlannedRecord,
    count: *usize,
    authority_name_server: []const u8,
    authority_name_server_ip: IpAddress,
    ttl: u32,
) void {
    addPlanned(planned, count, .{
        .kind = .authority,
        .name = authority_name_server,
        .record_type = .ns,
        .record_class = .in,
        .ttl = ttl,
        .rdata = .{ .domain = authority_name_server },
    });
    addPlanned(planned, count, .{
        .kind = .additional,
        .name = authority_name_server,
        .record_type = addressRecordType(authority_name_server_ip),
        .record_class = .in,
        .ttl = ttl,
        .rdata = .{ .address = authority_name_server_ip },
    });
}

fn addressRecordType(address: IpAddress) RecordType {
    return switch (address) {
        .v4 => .a,
        .v6 => .aaaa,
    };
}

fn buildUnimplemented(
    allocator: std.mem.Allocator,
    question: *const DecodedQuestion,
    options: FixedAnswerOptions,
) err.Error!FixedAnswer {
    if (options.ignore_unimplemented) return .ignored;
    var header = question.header;
    header.is_response = true;
    header.authoritative_answer = true;
    header.recursion_available = header.recursion_desired;
    header.response_code = @backingInt(ResponseCode.unimplemented);
    header.question_count = 1;
    header.answer_count = 0;
    header.authority_count = 0;
    header.additional_count = 0;
    const planned = [_]PlannedRecord{.{
        .kind = .question,
        .name = question.name,
        .record_type = question.record_type,
        .record_class = question.record_class,
        .ttl = 0,
        .rdata = null,
    }};
    return .{ .answer = try encodePlannedPacket(allocator, header, &planned) };
}

fn encodePlannedPacket(
    allocator: std.mem.Allocator,
    base_header: DnsHeader,
    records: []const PlannedRecord,
) err.Error![]u8 {
    var header = base_header;
    header.question_count = 0;
    header.answer_count = 0;
    header.authority_count = 0;
    header.additional_count = 0;
    for (records) |record| {
        switch (record.kind) {
            .question => header.question_count += 1,
            .answer => header.answer_count += 1,
            .authority => header.authority_count += 1,
            .additional => header.additional_count += 1,
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendHeader(allocator, &out, header);
    const sections = [_]RecordKind{ .question, .answer, .authority, .additional };
    for (sections) |section| {
        const compression_limit = out.items.len;
        for (records) |record| {
            if (record.kind != section) continue;
            try appendPlannedRecord(allocator, &out, record, compression_limit);
        }
    }
    return out.toOwnedSlice(allocator);
}

fn appendPlannedRecord(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    record: PlannedRecord,
    compression_limit: usize,
) err.Error!void {
    try appendDomainName(allocator, out, record.name, compression_limit);
    try appendU16(allocator, out, record.record_type.asU16());
    try appendU16(allocator, out, record.record_class.asU16());
    if (record.kind == .question) return;

    try appendU32(allocator, out, record.ttl);
    const length_offset = out.items.len;
    try appendU16(allocator, out, 0);
    const rdata_start = out.items.len;
    switch (record.rdata.?) {
        .address => |address| switch (address) {
            .v4 => |value| try out.appendSlice(allocator, &value.octets),
            .v6 => |value| try out.appendSlice(allocator, &value.octets),
        },
        .domain => |domain| try appendDomainName(
            allocator,
            out,
            domain,
            compression_limit,
        ),
        .mx => |mx| {
            try appendU16(allocator, out, mx.preference);
            try appendDomainName(
                allocator,
                out,
                mx.exchange,
                compression_limit,
            );
        },
    }
    const rdata_length = out.items.len - rdata_start;
    if (rdata_length > std.math.maxInt(u16)) return err.Error.InvalidParameter;
    std.mem.writeInt(
        u16,
        out.items[length_offset..][0..2],
        @intCast(rdata_length),
        .big,
    );
}

fn retainName(
    allocator: std.mem.Allocator,
    owned_names: *std.ArrayList([]u8),
    name: []const u8,
) err.Error!void {
    owned_names.append(allocator, @constCast(name)) catch |append_error| {
        allocator.free(@constCast(name));
        return append_error;
    };
}

fn appendHeader(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    header: DnsHeader,
) err.Error!void {
    try appendU16(allocator, out, header.id);
    var flags_one: u8 = 0;
    if (header.is_response) flags_one |= 0x80;
    flags_one |= @as(u8, header.opcode) << 3;
    if (header.authoritative_answer) flags_one |= 0x04;
    if (header.truncation) flags_one |= 0x02;
    if (header.recursion_desired) flags_one |= 0x01;
    try out.append(allocator, flags_one);
    var flags_two: u8 = 0;
    if (header.recursion_available) flags_two |= 0x80;
    flags_two |= @as(u8, header.response_code);
    try out.append(allocator, flags_two);
    try appendU16(allocator, out, header.question_count);
    try appendU16(allocator, out, header.answer_count);
    try appendU16(allocator, out, header.authority_count);
    try appendU16(allocator, out, header.additional_count);
}

fn appendU16(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u16,
) err.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendU32(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u32,
) err.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendDomainName(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    name: []const u8,
    compression_limit: usize,
) err.Error!void {
    try validateDomainName(name);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);

    var label_start: usize = 0;
    var label_length: usize = 0;
    for (name, 0..) |byte, index| {
        if (byte == '.') {
            if (label_length > 0) {
                try wire.append(allocator, @intCast(label_length));
                try wire.appendSlice(allocator, name[label_start..index]);
                label_length = 0;
            }
            continue;
        }
        if (label_length == 0) label_start = index;
        label_length += 1;
    }
    if (label_length > 0) {
        try wire.append(allocator, @intCast(label_length));
        try wire.appendSlice(allocator, name[label_start..]);
    }
    try wire.append(allocator, 0);

    var suffix_offset: usize = 0;
    while (wire.items[suffix_offset] != 0) {
        const suffix = wire.items[suffix_offset..];
        if (compression_limit > 0) {
            const searchable_end = @min(compression_limit, out.items.len);
            if (std.mem.indexOf(u8, out.items[0..searchable_end], suffix)) |offset| {
                if (offset < 0x3FFF) {
                    try out.appendSlice(allocator, wire.items[0..suffix_offset]);
                    try out.append(allocator, 0xC0 | @as(u8, @intCast(offset >> 8)));
                    try out.append(allocator, @truncate(offset));
                    return;
                }
            }
        }
        suffix_offset += @as(usize, wire.items[suffix_offset]) + 1;
    }
    try out.appendSlice(allocator, wire.items);
}

fn decodeQuestionRecord(
    allocator: std.mem.Allocator,
    packet: []const u8,
    offset: usize,
) err.Error!struct { record: QuestionRecord, next_offset: usize } {
    const decoded_name = try decodeName(allocator, packet, offset, packet.len);
    errdefer allocator.free(decoded_name.name);
    const cursor = decoded_name.next_offset;
    if (cursor + 4 > packet.len) return err.Error.InvalidParameter;
    return .{
        .record = .{
            .name = decoded_name.name,
            .record_type = RecordType.fromU16(
                std.mem.readInt(u16, packet[cursor..][0..2], .big),
            ),
            .record_class = RecordClass.fromU16(
                std.mem.readInt(u16, packet[cursor + 2 ..][0..2], .big),
            ),
        },
        .next_offset = cursor + 4,
    };
}

fn decodeResourceRecord(
    allocator: std.mem.Allocator,
    packet: []const u8,
    offset: usize,
) err.Error!struct { record: ResourceRecord, next_offset: usize } {
    const decoded_name = try decodeName(allocator, packet, offset, packet.len);
    errdefer allocator.free(decoded_name.name);
    const cursor = decoded_name.next_offset;
    if (cursor + 10 > packet.len) return err.Error.InvalidParameter;
    const rdata_length = std.mem.readInt(u16, packet[cursor + 8 ..][0..2], .big);
    const rdata_offset = cursor + 10;
    const rdata_end = rdata_offset + rdata_length;
    if (rdata_end > packet.len) return err.Error.InvalidParameter;
    return .{
        .record = .{
            .name = decoded_name.name,
            .record_type = RecordType.fromU16(
                std.mem.readInt(u16, packet[cursor..][0..2], .big),
            ),
            .record_class = RecordClass.fromU16(
                std.mem.readInt(u16, packet[cursor + 2 ..][0..2], .big),
            ),
            .ttl = std.mem.readInt(u32, packet[cursor + 4 ..][0..4], .big),
            .rdata_offset = rdata_offset,
            .rdata_length = rdata_length,
        },
        .next_offset = rdata_end,
    };
}

fn decodeName(
    allocator: std.mem.Allocator,
    packet: []const u8,
    start_offset: usize,
    consumed_limit: usize,
) err.Error!NameDecodeResult {
    if (packet.len == 0) return err.Error.InvalidParameter;
    if (start_offset >= packet.len) return err.Error.InvalidParameter;
    if (consumed_limit > packet.len) return err.Error.InvalidParameter;
    if (start_offset >= consumed_limit) return err.Error.InvalidParameter;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var cursor = start_offset;
    var next_offset: ?usize = null;
    var has_label = false;
    var last_was_pointer = false;
    var steps: usize = 0;

    while (steps < packet.len) : (steps += 1) {
        if (cursor >= packet.len) return err.Error.InvalidParameter;
        const length_byte = packet[cursor];
        if (length_byte == 0) {
            if (next_offset == null) {
                if (cursor + 1 > consumed_limit) return err.Error.InvalidParameter;
                next_offset = cursor + 1;
            }
            if (out.items.len + 1 > packet.len) return err.Error.InvalidParameter;
            try out.append(allocator, '.');
            return .{
                .name = try out.toOwnedSlice(allocator),
                .next_offset = next_offset.?,
            };
        }

        const kind = length_byte >> 6;
        if (kind == 0) {
            const label_length: usize = length_byte & 0x3F;
            const label_start = cursor + 1;
            const label_end = label_start + label_length;
            if (label_end > packet.len) return err.Error.InvalidParameter;
            if (next_offset == null and label_end > consumed_limit) {
                return err.Error.InvalidParameter;
            }
            if (has_label) {
                if (out.items.len + 1 > packet.len) return err.Error.InvalidParameter;
                try out.append(allocator, '.');
            }
            if (out.items.len + label_length > packet.len) {
                return err.Error.InvalidParameter;
            }
            try out.appendSlice(allocator, packet[label_start..label_end]);
            has_label = true;
            last_was_pointer = false;
            cursor = label_end;
            continue;
        }
        if (kind == 3) {
            if (last_was_pointer) return err.Error.InvalidParameter;
            if (cursor + 2 > packet.len) return err.Error.InvalidParameter;
            if (next_offset == null and cursor + 2 > consumed_limit) {
                return err.Error.InvalidParameter;
            }
            const pointer =
                (@as(usize, length_byte & 0x3F) << 8) | packet[cursor + 1];
            if (pointer >= packet.len) return err.Error.InvalidParameter;
            if (next_offset == null) next_offset = cursor + 2;
            cursor = pointer;
            last_was_pointer = true;
            continue;
        }
        return err.Error.InvalidParameter;
    }
    return err.Error.InvalidParameter;
}

fn appendArrayHead(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    title: []const u8,
) err.Error!void {
    try out.appendSlice(allocator, title);
    var width = title.len;
    while (width < 64) : (width += 1) try out.append(allocator, '_');
    try out.appendSlice(allocator, ".\n");
}

fn appendBoxLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    detail: []const u8,
) err.Error!void {
    try out.append(allocator, '|');
    try out.appendSlice(allocator, detail);
    var width = detail.len;
    while (width < 63) : (width += 1) try out.append(allocator, ' ');
    try out.appendSlice(allocator, "|\n");
}

fn appendQuestionLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    record: QuestionRecord,
) err.Error!void {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    try line.append(allocator, ' ');
    try line.appendSlice(allocator, record.name);
    try line.append(allocator, ' ');
    try appendRecordTypeText(allocator, &line, record.record_type);
    if (!record.record_class.eql(.in)) {
        try line.append(allocator, ' ');
        try appendRecordClassText(allocator, &line, record.record_class);
    }
    try appendBoxLine(allocator, out, line.items);
}

fn appendResourceLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    decoded: *const DecodedPacket,
    record: ResourceRecord,
) err.Error!void {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    try line.append(allocator, ' ');
    try line.appendSlice(allocator, record.name);
    try line.append(allocator, ' ');
    try appendRecordTypeText(allocator, &line, record.record_type);
    if (record.record_type.eql(.opt)) {
        try line.print(allocator, " UDPpl={d} errcode={d} v={d} ...", .{
            record.record_class.asU16(),
            (record.ttl >> 24) & 0xFF,
            (record.ttl >> 16) & 0xFF,
        });
    } else {
        if (!record.record_class.eql(.in)) {
            try line.append(allocator, ' ');
            try appendRecordClassText(allocator, &line, record.record_class);
        }
        try line.print(allocator, " {d} ", .{record.ttl});
        try appendRdataText(allocator, &line, decoded, record);
    }
    try appendBoxLine(allocator, out, line.items);
}

fn appendRdataText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    decoded: *const DecodedPacket,
    record: ResourceRecord,
) err.Error!void {
    const rdata = decoded.rdata(record);
    switch (record.record_type) {
        .a => {
            if (rdata.len == 4) {
                const address = Ipv4Address.fromBytes(rdata[0..4].*);
                const text = try address.textAlloc(allocator);
                defer allocator.free(text);
                try out.appendSlice(allocator, text);
                return;
            }
        },
        .aaaa => {
            if (rdata.len == 16) {
                const address = Ipv6Address.fromBytes(rdata[0..16].*);
                const text = try address.textAlloc(allocator);
                defer allocator.free(text);
                try out.appendSlice(allocator, text);
                return;
            }
        },
        .ns, .cname, .ptr => {
            if (try appendRdataDomain(
                allocator,
                out,
                decoded.packet,
                record.rdata_offset,
                record.rdata_offset + record.rdata_length,
            )) return;
        },
        .mx => {
            if (rdata.len >= 2) {
                const preference = std.mem.readInt(u16, rdata[0..2], .big);
                try out.print(allocator, "{d} ", .{preference});
                if (try appendRdataDomain(
                    allocator,
                    out,
                    decoded.packet,
                    record.rdata_offset + 2,
                    record.rdata_offset + record.rdata_length,
                )) return;
            }
        },
        .txt => {
            if (try appendTxtRdata(allocator, out, rdata)) return;
        },
        .soa => {
            if (try appendRdataDomain(
                allocator,
                out,
                decoded.packet,
                record.rdata_offset,
                record.rdata_offset + record.rdata_length,
            )) {
                try out.appendSlice(allocator, " ...");
                return;
            }
        },
        else => {},
    }
    const encoded = try dat.encodeBytes(allocator, rdata, .hexa);
    defer allocator.free(encoded);
    try out.appendSlice(allocator, encoded);
}

fn appendRdataDomain(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    packet: []const u8,
    start_offset: usize,
    end_offset: usize,
) err.Error!bool {
    const decoded = decodeName(
        allocator,
        packet,
        start_offset,
        end_offset,
    ) catch |decode_error| switch (decode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer allocator.free(decoded.name);
    if (decoded.next_offset != end_offset) return false;
    try out.appendSlice(allocator, decoded.name);
    return true;
}

fn appendTxtRdata(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    rdata: []const u8,
) err.Error!bool {
    if (rdata.len == 0) return false;
    var cursor: usize = 0;
    var first = true;
    while (cursor < rdata.len) {
        const length = rdata[cursor];
        cursor += 1;
        if (cursor + length > rdata.len) return false;
        if (!first) try out.append(allocator, ' ');
        for (rdata[cursor .. cursor + length]) |byte| {
            if (byte >= 0x20 and byte <= 0x7E) {
                try out.append(allocator, byte);
            } else {
                try out.append(allocator, '?');
            }
        }
        first = false;
        cursor += length;
    }
    return true;
}

fn appendRecordTypeText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    record_type: RecordType,
) err.Error!void {
    const text: ?[]const u8 = switch (record_type) {
        .a => "A",
        .ns => "NS",
        .cname => "CNAME",
        .soa => "SOA",
        .wks => "WKS",
        .ptr => "PTR",
        .hinfo => "HINFO",
        .mx => "MX",
        .txt => "TXT",
        .rp => "RP",
        .aaaa => "AAAA",
        .ds => "DS",
        .rrsig => "RRSIG",
        .nsec => "NSEC",
        .dnskey => "DNSKEY",
        .nsec3param => "NSEC3PARAM",
        .nsec3 => "NSEC3",
        .loc => "LOC",
        .srv => "SRV",
        .a6 => "A6",
        .opt => "OPT",
        .axfr => "AXFR",
        .any => "ANY",
        .other => null,
    };
    if (text) |value| {
        try out.appendSlice(allocator, value);
    } else {
        try out.print(allocator, "UNKNOWN({d})", .{record_type.asU16()});
    }
}

fn appendRecordClassText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    record_class: RecordClass,
) err.Error!void {
    const text: ?[]const u8 = switch (record_class) {
        .in => "IN",
        .cs => "CS",
        .ch => "CH",
        .hs => "HS",
        .all => "ALL",
        .other => null,
    };
    if (text) |value| {
        try out.appendSlice(allocator, value);
    } else {
        try out.print(allocator, "UNKNOWN({d})", .{record_class.asU16()});
    }
}

fn appendOpcodeText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    opcode: u4,
) err.Error!void {
    const text: ?[]const u8 = switch (opcode) {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        else => null,
    };
    if (text) |value| {
        try out.appendSlice(allocator, value);
    } else {
        try out.print(allocator, "UNKNOWN({d})", .{opcode});
    }
}

fn appendResponseCodeText(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    response_code: u4,
) err.Error!void {
    const text: ?[]const u8 = switch (response_code) {
        0 => "OK",
        1 => "FMTERROR",
        2 => "FAILURE",
        3 => "NAMEERROR",
        4 => "UNIMPLEMENTED",
        5 => "REFUSED",
        6 => "NAMEEXISTS",
        7 => "RRSETEXISTS",
        8 => "RRSETNOEXISTS",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        else => null,
    };
    if (text) |value| {
        try out.appendSlice(allocator, value);
    } else {
        try out.print(allocator, "UNKNOWN({d})", .{response_code});
    }
}

fn testQuestionPacket(
    allocator: std.mem.Allocator,
    name: []const u8,
    record_type: RecordType,
    record_class: RecordClass,
) err.Error![]u8 {
    return encodeQuestion(allocator, .{
        .header = DnsHeader.defaultQuestion(0x1234),
        .name = name,
        .record_type = record_type,
        .record_class = record_class,
    });
}

test "dns_ptr_inaddrarpa_from_ip4" {
    const allocator = std.testing.allocator;
    const address = try IpAddress.parse("192.0.2.10");
    const name = try ptrNameFromIp(allocator, address);
    defer allocator.free(name);
    try std.testing.expectEqualStrings("10.2.0.192.in-addr.arpa.", name);

    const ipv6_address = try IpAddress.parse("2001:db8::1");
    const ipv6_name = try ptrNameFromIp(allocator, ipv6_address);
    defer allocator.free(ipv6_name);
    try std.testing.expect(std.mem.startsWith(u8, ipv6_name, "1.0.0.0."));
    try std.testing.expect(std.mem.endsWith(u8, ipv6_name, "ip6.int."));
}

test "dns_query_matches_id_udp" {
    const allocator = std.testing.allocator;
    const question = try encodeQuestion(allocator, .{
        .header = DnsHeader.defaultQuestion(0x1234),
        .name = "www.example.com",
        .record_type = .a,
        .record_class = .in,
    });
    defer allocator.free(question);
    const fixed = try buildFixedAnswer(allocator, question, .{
        .hostname = "www.example.com",
        .hostname_ip = try IpAddress.parse("192.0.2.10"),
        .authority_name_server = "ns.example.com",
        .authority_name_server_ip = try IpAddress.parse("192.0.2.1"),
        .ttl = 10,
        .ignore_unimplemented = false,
    });
    const answer = switch (fixed) {
        .answer => |packet| packet,
        .ignored => unreachable,
    };
    defer allocator.free(answer);
    const wrong = try allocator.dupe(u8, answer);
    defer allocator.free(wrong);
    std.mem.writeInt(u16, wrong[0..2], 0x9999, .big);
    const responses = [_]sock.FakeResponse{
        .{
            .source = try IpAddress.parse("192.0.2.1"),
            .source_port = 53,
            .payload = wrong,
        },
        .{
            .source = try IpAddress.parse("192.0.2.1"),
            .source_port = 53,
            .payload = answer,
        },
    };
    var fake = sock.FakeUdpClient.init(allocator, &responses);
    defer fake.deinit();

    const response = try queryUdp(
        allocator,
        &fake,
        question,
        1000,
    );
    defer allocator.free(response);
    try std.testing.expectEqualSlices(u8, answer, response);
    try std.testing.expectEqualSlices(u8, question, fake.sent.items[0]);
}

test "dns_query_matches_id_tcp" {
    const allocator = std.testing.allocator;
    const question = try encodeQuestion(allocator, .{
        .header = DnsHeader.defaultQuestion(0x2222),
        .name = "www.example.com",
        .record_type = .a,
        .record_class = .in,
    });
    defer allocator.free(question);
    const fixed = try buildFixedAnswer(allocator, question, .{
        .hostname = "www.example.com",
        .hostname_ip = try IpAddress.parse("192.0.2.10"),
        .authority_name_server = "ns.example.com",
        .authority_name_server_ip = try IpAddress.parse("192.0.2.1"),
        .ttl = 10,
        .ignore_unimplemented = false,
    });
    const answer = switch (fixed) {
        .answer => |packet| packet,
        .ignored => unreachable,
    };
    defer allocator.free(answer);
    const wrong = try allocator.dupe(u8, answer);
    defer allocator.free(wrong);
    std.mem.writeInt(u16, wrong[0..2], 0x9999, .big);
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(allocator);
    try appendFramed(&stream, allocator, wrong);
    try appendFramed(&stream, allocator, answer);
    const events = [_]sock.FakeTcpEvent{.{ .data = stream.items }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();

    const response = try queryTcp(
        allocator,
        &fake,
        question,
        1000,
    );
    defer allocator.free(response);
    try std.testing.expectEqualSlices(u8, answer, response);
    try std.testing.expectEqual(
        @as(u16, @intCast(question.len)),
        std.mem.readInt(u16, fake.sent.items[0][0..2], .big),
    );
}

fn appendFramed(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    packet: []const u8,
) !void {
    var prefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &prefix, @intCast(packet.len), .big);
    try out.appendSlice(allocator, &prefix);
    try out.appendSlice(allocator, packet);
}

test "dns_txt_rdata_decode" {
    const text = try decodeTxtRdata(
        std.testing.allocator,
        "\x053.4.1\x051.2.3",
    );
    defer std.testing.allocator.free(text);
    try std.testing.expectEqualStrings("3.4.11.2.3", text);
}

test "dns_fixed_answer_a_uses_hostnameip" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "www.example.com.",
        .a,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 42,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);

    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    try std.testing.expect(decoded.header.is_response);
    try std.testing.expect(decoded.header.authoritative_answer);
    try std.testing.expectEqual(@as(u16, 0x1234), decoded.header.id);
    try std.testing.expectEqual(@as(u16, 1), decoded.header.question_count);
    try std.testing.expectEqual(@as(u16, 1), decoded.header.answer_count);
    try std.testing.expectEqual(@as(u16, 1), decoded.header.authority_count);
    try std.testing.expectEqual(@as(u16, 1), decoded.header.additional_count);
    try std.testing.expect(decoded.answers.items[0].record_type.eql(.a));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 203, 0, 113, 10 },
        decoded.rdata(decoded.answers.items[0]),
    );
    try std.testing.expect(decoded.authorities.items[0].record_type.eql(.ns));
    try std.testing.expectEqualStrings(
        "ns.example.",
        decoded.authorities.items[0].name,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 203, 0, 113, 53 },
        decoded.rdata(decoded.additionals.items[0]),
    );
    try std.testing.expectEqual(@as(u32, 42), decoded.answers.items[0].ttl);
}

test "dns_fixed_answer_ptr_uses_hostname" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "10.2.0.192.in-addr.arpa.",
        .ptr,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);

    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    const record = decoded.answers.items[0];
    try std.testing.expect(record.record_type.eql(.ptr));
    const name = try decodeName(
        allocator,
        answer,
        record.rdata_offset,
        record.rdata_offset + record.rdata_length,
    );
    defer allocator.free(name.name);
    try std.testing.expectEqualStrings("host.example.", name.name);
    try std.testing.expectEqual(
        record.rdata_offset + record.rdata_length,
        name.next_offset,
    );
}

test "dns_fixed_answer_mx_pref_10" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "example.com.",
        .mx,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "mail.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 30,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);

    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    const record = decoded.answers.items[0];
    const rdata = decoded.rdata(record);
    try std.testing.expectEqual(@as(u16, 10), std.mem.readInt(u16, rdata[0..2], .big));
    const exchange = try decodeName(
        allocator,
        answer,
        record.rdata_offset + 2,
        record.rdata_offset + record.rdata_length,
    );
    defer allocator.free(exchange.name);
    try std.testing.expectEqualStrings("mail.example.", exchange.name);
}

test "dns_unimplemented_class_ch_not_in_fixed" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "version.bind.",
        .txt,
        .ch,
    );
    defer allocator.free(question);
    const ignored = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    try std.testing.expect(ignored == .ignored);

    const not_imp = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = false,
    });
    const answer = not_imp.answer;
    defer allocator.free(answer);
    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    try std.testing.expectEqual(
        @as(u4, @backingInt(ResponseCode.unimplemented)),
        decoded.header.response_code,
    );
    try std.testing.expect(decoded.header.is_response);
    try std.testing.expectEqual(@as(usize, 1), decoded.questions.items.len);
    try std.testing.expect(decoded.questions.items[0].record_class.eql(.ch));
    try std.testing.expectEqual(@as(usize, 0), decoded.answers.items.len);
}

test "dns_fixed_answer_ns_aaaa_and_compression" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "example.com.",
        .ns,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("2001:db8::10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("2001:db8::53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(u8, answer, &.{ 0xC0, 0x0C }) != null);

    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    try std.testing.expect(decoded.answers.items[0].record_type.eql(.ns));
    try std.testing.expect(decoded.additionals.items[0].record_type.eql(.aaaa));
    try std.testing.expectEqual(@as(usize, 16), decoded.rdata(decoded.additionals.items[0]).len);
}

test "dns_fixed_answer_a_with_ipv6_address_uses_aaaa" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "www.example.com.",
        .a,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("2001:db8::10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);

    var decoded = try DecodedPacket.decode(allocator, answer);
    defer decoded.deinit();
    try std.testing.expect(decoded.questions.items[0].record_type.eql(.a));
    try std.testing.expect(decoded.answers.items[0].record_type.eql(.aaaa));
    try std.testing.expectEqual(@as(usize, 16), decoded.rdata(decoded.answers.items[0]).len);
}

test "dns_name_decode_rejects_pointers_loops_and_truncation" {
    const allocator = std.testing.allocator;
    var self_pointer: [16]u8 = @splat(0);
    std.mem.writeInt(u16, self_pointer[4..6], 1, .big);
    self_pointer[12] = 0xC0;
    self_pointer[13] = 12;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeQuestion(allocator, &self_pointer),
    );

    var label_loop: [16]u8 = @splat(0);
    std.mem.writeInt(u16, label_loop[4..6], 1, .big);
    label_loop[12] = 1;
    label_loop[13] = 'a';
    label_loop[14] = 0xC0;
    label_loop[15] = 12;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeQuestion(allocator, &label_loop),
    );

    var out_of_range: [16]u8 = @splat(0);
    std.mem.writeInt(u16, out_of_range[4..6], 1, .big);
    out_of_range[12] = 0xC0;
    out_of_range[13] = 0xFF;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeQuestion(allocator, &out_of_range),
    );

    try std.testing.expectError(
        err.Error.InvalidParameter,
        decodeQuestion(allocator, &[_]u8{ 0, 0, 0, 0 }),
    );
}

test "dns_decoded_packet_releases_names_on_truncation" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "www.example.com.",
        .a,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        DecodedPacket.decode(allocator, answer[0 .. answer.len - 1]),
    );
}

test "dns_format_packet_contains_fixed_fields" {
    const allocator = std.testing.allocator;
    const question = try testQuestionPacket(
        allocator,
        "www.example.com.",
        .a,
        .in,
    );
    defer allocator.free(question);
    const built = try buildFixedAnswer(allocator, question, .{
        .hostname = "host.example.",
        .hostname_ip = try IpAddress.parse("203.0.113.10"),
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = try IpAddress.parse("203.0.113.53"),
        .ttl = 10,
        .ignore_unimplemented = true,
    });
    const answer = built.answer;
    defer allocator.free(answer);
    const text = try formatPacket(allocator, answer);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "DNS_answer") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "www.example.com.") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "203.0.113.10") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "ns.example.") != null);
}
