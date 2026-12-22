//! ASN.1 BER 基础编解码与 synth 展示。
//!
//! 覆盖 SNMP 所需的 TLV、INTEGER、OCTET STRING、NULL、OID、
//! IPAddress、Counter32/Gauge32/TimeTicks/Counter64 与常见 SNMP 值。

const std = @import("std");
const err = @import("../err.zig");
const decode = @import("decode.zig");
const encode = @import("encode.zig");
const ip = @import("../net/ip.zig");

/// 解析后的 OID。
pub const Oid = struct {
    allocator: std.mem.Allocator,
    arcs: []u32,

    /// 解析点分 OID；允许一个前导点，至少需要两个 arc。
    pub fn parse(
        allocator: std.mem.Allocator,
        text: []const u8,
    ) err.Error!Oid {
        const input = if (text.len != 0 and text[0] == '.')
            text[1..]
        else
            text;
        if (input.len == 0) return err.Error.InvalidParameter;
        var arcs: std.ArrayList(u32) = .empty;
        errdefer arcs.deinit(allocator);
        var iterator = std.mem.splitScalar(u8, input, '.');
        while (iterator.next()) |part| {
            if (part.len == 0) return err.Error.InvalidParameter;
            var value: u64 = 0;
            for (part) |byte| {
                if (byte < '0' or byte > '9') {
                    return err.Error.InvalidParameter;
                }
                value = std.math.mul(u64, value, 10) catch
                    return err.Error.InvalidParameter;
                value = std.math.add(
                    u64,
                    value,
                    byte - '0',
                ) catch return err.Error.InvalidParameter;
                if (value > std.math.maxInt(u32)) {
                    return err.Error.InvalidParameter;
                }
            }
            arcs.append(allocator, @intCast(value)) catch
                return err.Error.OutOfMemory;
        }
        if (arcs.items.len < 2 or arcs.items[0] > 2) {
            return err.Error.InvalidParameter;
        }
        if (arcs.items[0] < 2 and arcs.items[1] > 39) {
            return err.Error.InvalidParameter;
        }
        return .{
            .allocator = allocator,
            .arcs = arcs.toOwnedSlice(allocator) catch
                return err.Error.OutOfMemory,
        };
    }

    /// 释放 arc 数组。
    pub fn deinit(self: *Oid) void {
        self.allocator.free(self.arcs);
        self.arcs = &.{};
    }

    /// 比较 OID。
    pub fn eql(self: Oid, other: Oid) bool {
        return std.mem.eql(u32, self.arcs, other.arcs);
    }

    /// 输出带前导点的文本。
    pub fn textAlloc(
        self: Oid,
        allocator: std.mem.Allocator,
    ) err.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (self.arcs) |arc| {
            out.print(allocator, ".{d}", .{arc}) catch
                return err.Error.OutOfMemory;
        }
        return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
    }
};

/// 已解码 TLV。
pub const Tlv = struct {
    /// 单字节 tag。
    tag: u8,
    /// 内容切片。
    value: []const u8,
    /// 整个 TLV 的线上长度。
    total_len: usize,
};

/// 解码单个 TLV。
pub fn decodeTlv(bytes: []const u8) err.Error!Tlv {
    if (bytes.len < 2) return err.Error.InvalidParameter;
    const tag = bytes[0];
    var cursor: usize = 1;
    var value_len: usize = 0;
    const first_len = bytes[cursor];
    cursor += 1;
    if (first_len & 0x80 == 0) {
        value_len = first_len;
    } else {
        const count = first_len & 0x7F;
        if (count == 0 or count > 4 or cursor + count > bytes.len) {
            return err.Error.InvalidParameter;
        }
        var index: usize = 0;
        while (index < count) : (index += 1) {
            value_len = std.math.mul(
                usize,
                value_len,
                256,
            ) catch return err.Error.InvalidParameter;
            value_len = std.math.add(
                usize,
                value_len,
                bytes[cursor + index],
            ) catch return err.Error.InvalidParameter;
        }
        cursor += count;
    }
    if (value_len > bytes.len - cursor) {
        return err.Error.InvalidParameter;
    }
    return .{
        .tag = tag,
        .value = bytes[cursor .. cursor + value_len],
        .total_len = cursor + value_len,
    };
}

/// 顺序读取连续 TLV 的游标。
pub const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    /// 构造读取器。
    pub fn init(bytes: []const u8) Reader {
        return .{ .bytes = bytes };
    }

    /// 是否已到末尾。
    pub fn done(self: *const Reader) bool {
        return self.pos >= self.bytes.len;
    }

    /// 读取下一个 TLV。
    pub fn next(self: *Reader) err.Error!Tlv {
        const tlv = try decodeTlv(self.bytes[self.pos..]);
        self.pos += tlv.total_len;
        return tlv;
    }
};

/// 追加一个 TLV。
pub fn appendTlv(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: []const u8,
) err.Error!void {
    out.append(allocator, tag) catch return err.Error.OutOfMemory;
    try appendLength(allocator, out, value.len);
    out.appendSlice(allocator, value) catch return err.Error.OutOfMemory;
}

/// 追加有符号 ASN.1 INTEGER。
pub fn appendSigned(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: i64,
) err.Error!void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(i64, &bytes, value, .big);
    var start: usize = 0;
    while (start < 7) {
        const current = bytes[start];
        const next = bytes[start + 1];
        if ((current == 0x00 and next & 0x80 == 0) or
            (current == 0xFF and next & 0x80 != 0))
        {
            start += 1;
        } else {
            break;
        }
    }
    return appendTlv(allocator, out, tag, bytes[start..]);
}

/// 追加非负 ASN.1 INTEGER（值类型由调用方指定 tag）。
pub fn appendUnsigned(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tag: u8,
    value: u64,
) err.Error!void {
    var bytes: [8]u8 = undefined;
    var cursor: usize = bytes.len;
    var remaining = value;
    while (remaining != 0) {
        cursor -= 1;
        bytes[cursor] = @intCast(remaining & 0xFF);
        remaining >>= 8;
    }
    if (cursor == bytes.len) {
        cursor = bytes.len - 1;
        bytes[cursor] = 0;
    }
    return appendTlv(allocator, out, tag, bytes[cursor..]);
}

/// 追加 OCTET STRING。
pub fn appendOctetString(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: []const u8,
) err.Error!void {
    return appendTlv(allocator, out, 0x04, value);
}

/// 追加 NULL（长度必须为 0）。
pub fn appendNull(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
) err.Error!void {
    return appendTlv(allocator, out, 0x05, &.{});
}

/// 追加 OBJECT IDENTIFIER。
pub fn appendOid(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: Oid,
) err.Error!void {
    if (oid.arcs.len < 2 or oid.arcs[0] > 2) {
        return err.Error.InvalidParameter;
    }
    if (oid.arcs[0] < 2 and oid.arcs[1] > 39) {
        return err.Error.InvalidParameter;
    }
    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    const first = @as(u64, oid.arcs[0]) * 40 + oid.arcs[1];
    try appendBase128(allocator, &content, first);
    for (oid.arcs[2..]) |arc| {
        try appendBase128(allocator, &content, arc);
    }
    return appendTlv(allocator, out, 0x06, content.items);
}

/// 已按 SNMP 值类型编码、由调用方释放的 TLV 内容。
pub const OwnedValue = struct {
    allocator: std.mem.Allocator,
    tag: u8,
    data: []u8,

    /// 释放值内容；空 NULL 值无需释放。
    pub fn deinit(self: *OwnedValue) void {
        if (self.data.len != 0) self.allocator.free(self.data);
        self.data = &.{};
    }
};

/// 是否为 netwox `--oidtype` 支持的类型字母。
pub fn isValueType(type_letter: u8) bool {
    return switch (type_letter) {
        'i', 's', 'm', 'n', 'o', 'a', 'c', 'g', 't', 'M', 'u', 'U' => true,
        else => false,
    };
}

/// 按 netwox `asn1data_init_arg` 语义编码一个类型化值。
pub fn encodeValue(
    allocator: std.mem.Allocator,
    type_letter: u8,
    text: []const u8,
) err.Error!OwnedValue {
    switch (type_letter) {
        'i' => {
            const value = std.fmt.parseInt(i64, text, 10) catch
                return err.Error.InvalidParameter;
            var scratch: std.ArrayList(u8) = .empty;
            defer scratch.deinit(allocator);
            try appendSigned(allocator, &scratch, 0x02, value);
            const tlv = try decodeTlv(scratch.items);
            return ownedPayload(allocator, tlv.tag, tlv.value);
        },
        's' => return ownedPayload(allocator, 0x04, text),
        'm' => {
            const decoded = try decode.decodeInput(allocator, text, .mixed);
            return .{
                .allocator = allocator,
                .tag = 0x04,
                .data = decoded,
            };
        },
        'n' => return .{
            .allocator = allocator,
            .tag = 0x05,
            .data = &.{},
        },
        'o' => {
            var oid = try Oid.parse(allocator, text);
            defer oid.deinit();
            var scratch: std.ArrayList(u8) = .empty;
            defer scratch.deinit(allocator);
            try appendOid(allocator, &scratch, oid);
            const tlv = try decodeTlv(scratch.items);
            return ownedPayload(allocator, tlv.tag, tlv.value);
        },
        'a' => {
            const address = try ip.Ipv4Address.parse(text);
            return ownedPayload(allocator, 0x40, &address.octets);
        },
        'c' => return encodeUnsignedValue(allocator, 0x41, text),
        'g', 'u' => return encodeUnsignedValue(allocator, 0x42, text),
        't' => return encodeUnsignedValue(allocator, 0x43, text),
        'M' => {
            const decoded = try decode.decodeInput(allocator, text, .mixed);
            return .{
                .allocator = allocator,
                .tag = 0x44,
                .data = decoded,
            };
        },
        'U' => {
            const value = std.fmt.parseInt(u64, text, 10) catch
                return err.Error.InvalidParameter;
            var scratch: std.ArrayList(u8) = .empty;
            defer scratch.deinit(allocator);
            try appendUnsigned(allocator, &scratch, 0x46, value);
            const tlv = try decodeTlv(scratch.items);
            return ownedPayload(allocator, tlv.tag, tlv.value);
        },
        else => return err.Error.InvalidParameter,
    }
}

fn encodeUnsignedValue(
    allocator: std.mem.Allocator,
    tag: u8,
    text: []const u8,
) err.Error!OwnedValue {
    const value = std.fmt.parseInt(u32, text, 10) catch
        return err.Error.InvalidParameter;
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(allocator);
    try appendUnsigned(allocator, &scratch, tag, value);
    const tlv = try decodeTlv(scratch.items);
    return ownedPayload(allocator, tlv.tag, tlv.value);
}

fn ownedPayload(
    allocator: std.mem.Allocator,
    tag: u8,
    bytes: []const u8,
) err.Error!OwnedValue {
    const data = allocator.dupe(u8, bytes) catch return err.Error.OutOfMemory;
    return .{
        .allocator = allocator,
        .tag = tag,
        .data = data,
    };
}

/// 解析 INTEGER 为有符号值；最多 8 字节。
pub fn decodeSigned(bytes: []const u8) err.Error!i64 {
    if (bytes.len == 0 or bytes.len > 8) {
        return err.Error.InvalidParameter;
    }
    var raw: u64 = if (bytes[0] & 0x80 != 0)
        std.math.maxInt(u64)
    else
        0;
    for (bytes) |byte| {
        raw = (raw << 8) | byte;
    }
    return @bitCast(raw);
}

/// 解析 unsigned INTEGER/application value；允许一个前导 0x00 字节。
pub fn decodeUnsigned(bytes: []const u8) err.Error!u64 {
    if (bytes.len == 0 or bytes.len > 9) {
        return err.Error.InvalidParameter;
    }
    const payload = if (bytes.len == 9) blk: {
        if (bytes[0] != 0) return err.Error.InvalidParameter;
        break :blk bytes[1..];
    } else bytes;
    var value: u64 = 0;
    for (payload) |byte| value = (value << 8) | byte;
    return value;
}

/// 按 OID 线格式解码为 arc 列表。
pub fn decodeOid(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) err.Error!Oid {
    if (bytes.len == 0) return err.Error.InvalidParameter;
    var arcs: std.ArrayList(u32) = .empty;
    errdefer arcs.deinit(allocator);
    var cursor: usize = 0;
    var first_arc = true;
    while (cursor < bytes.len) {
        var value: u64 = 0;
        var terminated = false;
        while (cursor < bytes.len) {
            const byte = bytes[cursor];
            cursor += 1;
            if (value > (std.math.maxInt(u64) >> 7)) {
                return err.Error.InvalidParameter;
            }
            value = (value << 7) | (byte & 0x7F);
            if (byte & 0x80 == 0) {
                terminated = true;
                break;
            }
        }
        if (!terminated) return err.Error.InvalidParameter;
        if (first_arc) {
            first_arc = false;
            const first: u64 = if (value < 40)
                0
            else if (value < 80)
                1
            else
                2;
            const second = value - first * 40;
            if (first > std.math.maxInt(u32) or
                second > std.math.maxInt(u32))
            {
                return err.Error.InvalidParameter;
            }
            arcs.append(allocator, @intCast(first)) catch
                return err.Error.OutOfMemory;
            arcs.append(allocator, @intCast(second)) catch
                return err.Error.OutOfMemory;
        } else {
            if (value > std.math.maxInt(u32)) {
                return err.Error.InvalidParameter;
            }
            arcs.append(allocator, @intCast(value)) catch
                return err.Error.OutOfMemory;
        }
    }
    return .{
        .allocator = allocator,
        .arcs = arcs.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
    };
}

/// 将 TLV 或 application 值按原版 synth 口径格式化。
pub fn formatSynth(
    allocator: std.mem.Allocator,
    tlv: Tlv,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    switch (tlv.tag) {
        0x01 => {
            if (tlv.value.len != 1) return err.Error.InvalidParameter;
            try out.appendSlice(
                allocator,
                if (tlv.value[0] != 0) "true" else "false",
            );
        },
        0x02 => {
            const value = decodeSigned(tlv.value) catch {
                try appendHex(allocator, &out, tlv.value);
                return out.toOwnedSlice(allocator) catch
                    err.Error.OutOfMemory;
            };
            out.print(allocator, "{d}", .{value}) catch
                return err.Error.OutOfMemory;
        },
        0x04 => {
            const text = encode.encodeBytes(
                allocator,
                tlv.value,
                .mixed,
            ) catch return err.Error.OutOfMemory;
            defer allocator.free(text);
            try out.appendSlice(allocator, text);
        },
        0x05 => try out.appendSlice(allocator, "nothing"),
        0x06 => {
            var oid = try decodeOid(allocator, tlv.value);
            defer oid.deinit();
            const text = try oid.textAlloc(allocator);
            defer allocator.free(text);
            try out.appendSlice(allocator, text);
        },
        0x40 => {
            if (tlv.value.len != 4) {
                try appendHex(allocator, &out, tlv.value);
                return out.toOwnedSlice(allocator) catch
                    err.Error.OutOfMemory;
            }
            const address = ip.Ipv4Address.fromBytes(tlv.value[0..4].*);
            const text = address.textAlloc(allocator) catch
                return err.Error.OutOfMemory;
            defer allocator.free(text);
            try out.appendSlice(allocator, text);
        },
        0x41, 0x42, 0x43, 0x46, 0x47 => {
            const value = decodeUnsigned(tlv.value) catch {
                try appendHex(allocator, &out, tlv.value);
                return out.toOwnedSlice(allocator) catch
                    err.Error.OutOfMemory;
            };
            out.print(allocator, "{d}", .{value}) catch
                return err.Error.OutOfMemory;
        },
        0x44, 0x45 => try appendHex(allocator, &out, tlv.value),
        0x80 => try out.appendSlice(allocator, "nosuchobject"),
        0x81 => try out.appendSlice(allocator, "nosuchinstance"),
        0x82 => try out.appendSlice(allocator, "endofmibview"),
        else => {
            if (tlv.tag & 0x20 != 0) {
                try out.appendSlice(allocator, "sequence");
            } else {
                try appendHex(allocator, &out, tlv.value);
            }
        },
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

fn appendLength(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    length: usize,
) err.Error!void {
    if (length < 128) {
        out.append(allocator, @intCast(length)) catch
            return err.Error.OutOfMemory;
        return;
    }
    var bytes: [@sizeOf(usize)]u8 = undefined;
    var cursor: usize = bytes.len;
    var remaining = length;
    while (remaining != 0) {
        cursor -= 1;
        bytes[cursor] = @intCast(remaining & 0xFF);
        remaining >>= 8;
    }
    const count = bytes.len - cursor;
    out.append(allocator, @as(u8, 0x80) | @as(u8, @intCast(count))) catch
        return err.Error.OutOfMemory;
    out.appendSlice(allocator, bytes[cursor..]) catch
        return err.Error.OutOfMemory;
}

fn appendBase128(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u64,
) err.Error!void {
    var bytes: [10]u8 = undefined;
    var cursor: usize = bytes.len;
    var remaining = value;
    while (true) {
        cursor -= 1;
        bytes[cursor] = @intCast(remaining & 0x7F);
        remaining >>= 7;
        if (remaining == 0) break;
    }
    while (cursor < bytes.len) : (cursor += 1) {
        var byte = bytes[cursor];
        if (cursor + 1 < bytes.len) byte |= 0x80;
        out.append(allocator, byte) catch
            return err.Error.OutOfMemory;
    }
}

fn appendHex(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    bytes: []const u8,
) err.Error!void {
    const hex = "0123456789abcdef";
    for (bytes) |byte| {
        out.append(allocator, hex[byte >> 4]) catch
            return err.Error.OutOfMemory;
        out.append(allocator, hex[byte & 0x0F]) catch
            return err.Error.OutOfMemory;
    }
}

test "asn1_oid_roundtrip_and_text" {
    const allocator = std.testing.allocator;
    var oid = try Oid.parse(allocator, ".1.3.6.1.2.1.1.4.0");
    defer oid.deinit();
    try std.testing.expect(oid.arcs.len == 9);
    const text = try oid.textAlloc(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings(".1.3.6.1.2.1.1.4.0", text);

    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(allocator);
    try appendOid(allocator, &encoded, oid);
    const tlv = try decodeTlv(encoded.items);
    var decoded = try decodeOid(allocator, tlv.value);
    defer decoded.deinit();
    try std.testing.expect(decoded.eql(oid));
}

test "asn1_integer_and_synth_values" {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try appendSigned(allocator, &bytes, 0x02, 12345);
    const integer = try decodeTlv(bytes.items);
    const integer_text = try formatSynth(allocator, integer);
    defer allocator.free(integer_text);
    try std.testing.expectEqualStrings("12345", integer_text);

    const ip_tlv = Tlv{
        .tag = 0x40,
        .value = &.{ 192, 0, 2, 10 },
        .total_len = 6,
    };
    const ip_text = try formatSynth(allocator, ip_tlv);
    defer allocator.free(ip_text);
    try std.testing.expectEqualStrings("192.0.2.10", ip_text);
}

test "asn1_encode_value_types" {
    const allocator = std.testing.allocator;
    const cases = [_]struct {
        type_letter: u8,
        text: []const u8,
        tag: u8,
        data: []const u8,
    }{
        .{ .type_letter = 'i', .text = "-5", .tag = 0x02, .data = &.{0xFB} },
        .{ .type_letter = 's', .text = "router", .tag = 0x04, .data = "router" },
        .{
            .type_letter = 'm',
            .text = "'AB' 00",
            .tag = 0x04,
            .data = &.{ 'A', 'B', 0 },
        },
        .{ .type_letter = 'n', .text = "", .tag = 0x05, .data = &.{} },
        .{
            .type_letter = 'o',
            .text = ".1.3.6",
            .tag = 0x06,
            .data = &.{ 0x2B, 0x06 },
        },
        .{
            .type_letter = 'a',
            .text = "192.0.2.10",
            .tag = 0x40,
            .data = &.{ 192, 0, 2, 10 },
        },
        .{
            .type_letter = 'c',
            .text = "4294967295",
            .tag = 0x41,
            .data = &.{ 255, 255, 255, 255 },
        },
        .{ .type_letter = 'g', .text = "42", .tag = 0x42, .data = &.{42} },
        .{ .type_letter = 't', .text = "100", .tag = 0x43, .data = &.{100} },
        .{
            .type_letter = 'M',
            .text = "'ok' 01",
            .tag = 0x44,
            .data = &.{ 'o', 'k', 1 },
        },
        .{ .type_letter = 'u', .text = "42", .tag = 0x42, .data = &.{42} },
        .{
            .type_letter = 'U',
            .text = "4294967296",
            .tag = 0x46,
            .data = &.{ 1, 0, 0, 0, 0 },
        },
    };
    for (cases) |case| {
        var encoded = try encodeValue(
            allocator,
            case.type_letter,
            case.text,
        );
        defer encoded.deinit();
        try std.testing.expectEqual(case.tag, encoded.tag);
        try std.testing.expectEqualSlices(u8, case.data, encoded.data);
    }
    try std.testing.expect(!isValueType('x'));
}
