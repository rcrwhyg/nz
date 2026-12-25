//! RTP 数据包编解码（RFC 3550 / Internet Standard）与 RFC 8285 通用头扩展。
//!
//! 覆盖 RTP 固定头、CSRC 列表、单个头扩展、padding 与 RFC 8285 的
//! one-byte/two-byte 扩展元素。RTCP、RTP/RTCP 复用、payload 编解码和会话
//! 状态机不在本模块范围内。本模块为 sans-I/O，不打开套接字、不读取时钟。

const std = @import("std");
const err = @import("../err.zig");

/// 单个 RTP 数据包上限，与 UDP 最大载荷一致。
pub const max_packet_bytes: usize = 65_535;
/// RTP 固定头长度。
pub const fixed_header_len: usize = 12;
/// 固定头最多携带 15 个 CSRC。
pub const max_csrc_count: usize = 15;
/// padding 计数位于一个字节中，且至少包含计数本身。
pub const max_padding_len: usize = 255;
/// 单个包中解析的 RFC 8285 扩展元素上限。
pub const max_extension_elements: usize = 256;
/// RFC 8285 one-byte 扩展的 profile 值。
pub const one_byte_extension_profile: u16 = 0xBEDE;
/// RFC 8285 two-byte 扩展 profile 的基础值。
pub const two_byte_extension_profile_base: u16 = 0x1000;
/// RFC 8285 two-byte 扩展 profile 的高 12 位掩码。
pub const two_byte_extension_profile_mask: u16 = 0xFFF0;

/// 解码/扩展解析的资源上限。
pub const Limits = struct {
    max_packet_bytes: usize = max_packet_bytes,
    max_extension_elements: usize = max_extension_elements,
};

/// RTP 头扩展；`data` 按字节保存，编码时自动补到 32 位边界。
pub const HeaderExtension = struct {
    profile: u16,
    data: []const u8 = &.{},
};

/// 编码 RTP 数据包的输入。
pub const PacketInput = struct {
    marker: bool = false,
    payload_type: u7 = 96,
    sequence_number: u16 = 0,
    timestamp: u32 = 0,
    ssrc: u32 = 0,
    csrc: []const u32 = &.{},
    extension: ?HeaderExtension = null,
    payload: []const u8 = &.{},
    /// 原始 padding 字节；最后一个字节必须等于字节数。
    padding: []const u8 = &.{},
};

/// 解码后的 RTP 数据包。CSRC 数组由调用方释放，其余切片借用输入。
pub const DecodedPacket = struct {
    allocator: std.mem.Allocator,
    marker: bool,
    payload_type: u7,
    sequence_number: u16,
    timestamp: u32,
    ssrc: u32,
    csrc: []u32,
    extension: ?HeaderExtension,
    payload: []const u8,
    /// 含最后一个计数字节的原始 padding；无 padding 时为空。
    padding: []const u8,

    /// 释放 CSRC 数组；不释放调用方的输入缓冲。
    pub fn deinit(self: *DecodedPacket) void {
        self.allocator.free(self.csrc);
        self.csrc = &.{};
    }
};

/// 已知 RFC 8285 扩展格式。
pub const ExtensionFormat = enum {
    one_byte,
    two_byte,
};

/// 解码后的扩展类型；未知 profile 保持为 opaque。
pub const ExtensionKind = enum {
    one_byte,
    two_byte,
    raw,
};

/// 单个扩展元素。
pub const ExtensionElement = struct {
    id: u8,
    data: []const u8,
};

/// RFC 8285 规定的提前终止原因。
pub const ExtensionStopReason = enum {
    end_of_data,
    reserved_id_15,
    zero_id_with_length,
};

/// 已解析的 RTP 头扩展。元素切片借用 RTP 输入。
pub const DecodedExtension = struct {
    allocator: std.mem.Allocator,
    profile: u16,
    raw_data: []const u8,
    kind: ExtensionKind,
    app_bits: ?u4,
    elements: []ExtensionElement,
    stop_reason: ?ExtensionStopReason,
    stop_offset: ?usize,

    /// 释放元素数组；不释放原始扩展数据。
    pub fn deinit(self: *DecodedExtension) void {
        self.allocator.free(self.elements);
        self.elements = &.{};
    }
};

/// 编码后的 RFC 8285 扩展；`data` 已补零到 32 位边界。
pub const EncodedExtension = struct {
    profile: u16,
    data: []u8,

    /// 释放扩展数据。
    pub fn deinit(self: *EncodedExtension, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
        self.data = &.{};
    }
};

/// 编码一条 RTP 数据包。
///
/// `padding` 非空时设置 P 位并要求最后一个字节等于 `padding.len`。
/// 扩展数据若未按 4 字节对齐，会补零并正确写入 32 位 word 长度。
pub fn encode(
    allocator: std.mem.Allocator,
    input: PacketInput,
) err.Error![]u8 {
    if (input.csrc.len > max_csrc_count) return err.Error.InvalidParameter;
    if (input.padding.len > max_padding_len) return err.Error.InvalidParameter;
    if (input.padding.len > 0) {
        const count: u8 = @intCast(input.padding.len);
        if (input.padding[input.padding.len - 1] != count) {
            return err.Error.InvalidParameter;
        }
    }

    var total_length = fixed_header_len;
    total_length = std.math.add(
        usize,
        total_length,
        input.csrc.len * 4,
    ) catch return err.Error.InvalidParameter;

    var extension_data_len: usize = 0;
    if (input.extension) |extension| {
        if (extension.data.len > max_packet_bytes) {
            return err.Error.InvalidParameter;
        }
        extension_data_len = std.mem.alignForward(usize, extension.data.len, 4);
        total_length = std.math.add(usize, total_length, 4) catch
            return err.Error.InvalidParameter;
        total_length = std.math.add(
            usize,
            total_length,
            extension_data_len,
        ) catch return err.Error.InvalidParameter;
    }
    total_length = std.math.add(
        usize,
        total_length,
        input.payload.len,
    ) catch return err.Error.InvalidParameter;
    total_length = std.math.add(
        usize,
        total_length,
        input.padding.len,
    ) catch return err.Error.InvalidParameter;
    if (total_length > max_packet_bytes) return err.Error.InvalidParameter;

    const out = allocator.alloc(u8, total_length) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(out);

    var first_byte: u8 = 0x80 | @as(u8, @intCast(input.csrc.len));
    if (input.padding.len > 0) first_byte |= 0x20;
    if (input.extension != null) first_byte |= 0x10;
    out[0] = first_byte;
    out[1] = (if (input.marker) @as(u8, 0x80) else 0) |
        @as(u8, input.payload_type);
    std.mem.writeInt(u16, out[2..4], input.sequence_number, .big);
    std.mem.writeInt(u32, out[4..8], input.timestamp, .big);
    std.mem.writeInt(u32, out[8..12], input.ssrc, .big);

    var cursor: usize = fixed_header_len;
    for (input.csrc) |csrc| {
        std.mem.writeInt(u32, out[cursor..][0..4], csrc, .big);
        cursor += 4;
    }

    if (input.extension) |extension| {
        std.mem.writeInt(u16, out[cursor..][0..2], extension.profile, .big);
        std.mem.writeInt(
            u16,
            out[cursor + 2 ..][0..2],
            @intCast(extension_data_len / 4),
            .big,
        );
        cursor += 4;
        @memcpy(out[cursor..][0..extension.data.len], extension.data);
        const padding_len = extension_data_len - extension.data.len;
        if (padding_len > 0) {
            @memset(out[cursor + extension.data.len ..][0..padding_len], 0);
        }
        cursor += extension_data_len;
    }

    if (input.payload.len > 0) {
        @memcpy(out[cursor..][0..input.payload.len], input.payload);
        cursor += input.payload.len;
    }
    if (input.padding.len > 0) {
        @memcpy(out[cursor..][0..input.padding.len], input.padding);
    }
    return out;
}

/// 解码一条完整 RTP 数据包。
///
/// 检查版本、固定头、CSRC、头扩展边界、padding 计数和资源上限。
pub fn decode(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!DecodedPacket {
    if (bytes.len < fixed_header_len or bytes.len > limits.max_packet_bytes) {
        return err.Error.InvalidParameter;
    }
    if ((bytes[0] >> 6) != 2) return err.Error.InvalidParameter;

    const has_padding = (bytes[0] & 0x20) != 0;
    const has_extension = (bytes[0] & 0x10) != 0;
    const csrc_count: usize = bytes[0] & 0x0f;
    const csrc_bytes = csrc_count * 4;

    var cursor: usize = fixed_header_len;
    if (csrc_bytes > bytes.len - cursor) return err.Error.InvalidParameter;
    const csrc = allocator.alloc(u32, csrc_count) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(csrc);
    for (csrc) |*entry| {
        entry.* = std.mem.readInt(u32, bytes[cursor..][0..4], .big);
        cursor += 4;
    }

    var extension: ?HeaderExtension = null;
    if (has_extension) {
        if (bytes.len - cursor < 4) return err.Error.InvalidParameter;
        const profile = std.mem.readInt(u16, bytes[cursor..][0..2], .big);
        const word_count: usize = std.mem.readInt(
            u16,
            bytes[cursor + 2 ..][0..2],
            .big,
        );
        cursor += 4;
        const data_len = word_count * 4;
        if (data_len > bytes.len - cursor) {
            return err.Error.InvalidParameter;
        }
        extension = .{
            .profile = profile,
            .data = bytes[cursor..][0..data_len],
        };
        cursor += data_len;
    }

    const remaining = bytes[cursor..];
    var payload = remaining;
    var padding: []const u8 = &.{};
    if (has_padding) {
        if (remaining.len == 0) return err.Error.InvalidParameter;
        const padding_len: usize = remaining[remaining.len - 1];
        if (padding_len == 0 or padding_len > remaining.len) {
            return err.Error.InvalidParameter;
        }
        payload = remaining[0 .. remaining.len - padding_len];
        padding = remaining[remaining.len - padding_len ..];
    }

    return .{
        .allocator = allocator,
        .marker = (bytes[1] & 0x80) != 0,
        .payload_type = @intCast(bytes[1] & 0x7f),
        .sequence_number = std.mem.readInt(u16, bytes[2..4], .big),
        .timestamp = std.mem.readInt(u32, bytes[4..8], .big),
        .ssrc = std.mem.readInt(u32, bytes[8..12], .big),
        .csrc = csrc,
        .extension = extension,
        .payload = payload,
        .padding = padding,
    };
}

fn extensionKindForProfile(profile: u16) ExtensionKind {
    if (profile == one_byte_extension_profile) return .one_byte;
    if ((profile & two_byte_extension_profile_mask) ==
        two_byte_extension_profile_base)
    {
        return .two_byte;
    }
    return .raw;
}

/// 解析 RFC 8285 通用头扩展；未知 profile 返回 opaque。
pub fn parseExtension(
    allocator: std.mem.Allocator,
    extension: HeaderExtension,
    limits: Limits,
) err.Error!DecodedExtension {
    if (extension.data.len > limits.max_packet_bytes) {
        return err.Error.InvalidParameter;
    }
    if (extension.data.len % 4 != 0) return err.Error.InvalidParameter;
    const kind = extensionKindForProfile(extension.profile);
    if (kind == .raw) {
        const elements = allocator.alloc(ExtensionElement, 0) catch
            return err.Error.OutOfMemory;
        return .{
            .allocator = allocator,
            .profile = extension.profile,
            .raw_data = extension.data,
            .kind = .raw,
            .app_bits = null,
            .elements = elements,
            .stop_reason = null,
            .stop_offset = null,
        };
    }

    var elements: std.ArrayList(ExtensionElement) = .empty;
    errdefer elements.deinit(allocator);
    var cursor: usize = 0;
    var stop_reason: ?ExtensionStopReason = .end_of_data;
    var stop_offset: ?usize = extension.data.len;

    switch (kind) {
        .one_byte => {
            while (cursor < extension.data.len) {
                const header = extension.data[cursor];
                if (header == 0) {
                    cursor += 1;
                    continue;
                }
                const id = header >> 4;
                if (id == 15) {
                    stop_reason = .reserved_id_15;
                    stop_offset = cursor;
                    break;
                }
                if (id == 0) {
                    stop_reason = .zero_id_with_length;
                    stop_offset = cursor;
                    break;
                }
                const data_len: usize = (header & 0x0f) + 1;
                const data_offset = cursor + 1;
                if (data_len > extension.data.len - data_offset) {
                    return err.Error.InvalidParameter;
                }
                if (elements.items.len >= limits.max_extension_elements) {
                    return err.Error.InvalidParameter;
                }
                elements.append(allocator, .{
                    .id = id,
                    .data = extension.data[data_offset..][0..data_len],
                }) catch return err.Error.OutOfMemory;
                cursor = data_offset + data_len;
            }
        },
        .two_byte => {
            while (cursor < extension.data.len) {
                const id = extension.data[cursor];
                if (id == 0) {
                    cursor += 1;
                    continue;
                }
                if (extension.data.len - cursor < 2) {
                    return err.Error.InvalidParameter;
                }
                const data_len: usize = extension.data[cursor + 1];
                const data_offset = cursor + 2;
                if (data_len > extension.data.len - data_offset) {
                    return err.Error.InvalidParameter;
                }
                if (elements.items.len >= limits.max_extension_elements) {
                    return err.Error.InvalidParameter;
                }
                elements.append(allocator, .{
                    .id = id,
                    .data = extension.data[data_offset..][0..data_len],
                }) catch return err.Error.OutOfMemory;
                cursor = data_offset + data_len;
            }
        },
        .raw => return err.Error.InvalidParameter,
    }

    return .{
        .allocator = allocator,
        .profile = extension.profile,
        .raw_data = extension.data,
        .kind = kind,
        .app_bits = if (kind == .two_byte)
            @truncate(extension.profile & 0x0f)
        else
            null,
        .elements = elements.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
        .stop_reason = stop_reason,
        .stop_offset = stop_offset,
    };
}

/// 构造 RFC 8285 one-byte 或 two-byte 扩展体，并返回对应的 profile。
pub fn encodeExtensionElements(
    allocator: std.mem.Allocator,
    format: ExtensionFormat,
    app_bits: u4,
    elements: []const ExtensionElement,
) err.Error!EncodedExtension {
    if (elements.len > max_extension_elements) {
        return err.Error.InvalidParameter;
    }
    if (format == .one_byte and app_bits != 0) {
        return err.Error.InvalidParameter;
    }

    var body_len: usize = 0;
    for (elements, 0..) |element, index| {
        if (element.id == 0) return err.Error.InvalidParameter;
        switch (format) {
            .one_byte => {
                if (element.id > 14 or
                    element.data.len == 0 or element.data.len > 16)
                {
                    return err.Error.InvalidParameter;
                }
            },
            .two_byte => {
                if (element.data.len > 255) return err.Error.InvalidParameter;
            },
        }
        for (elements[0..index]) |previous| {
            if (previous.id == element.id) return err.Error.InvalidParameter;
        }
        const header_len: usize = if (format == .one_byte) 1 else 2;
        body_len = std.math.add(usize, body_len, header_len) catch
            return err.Error.InvalidParameter;
        body_len = std.math.add(
            usize,
            body_len,
            element.data.len,
        ) catch return err.Error.InvalidParameter;
    }
    if (body_len > max_packet_bytes) return err.Error.InvalidParameter;
    const padded_len = std.mem.alignForward(usize, body_len, 4);
    if (padded_len > max_packet_bytes) return err.Error.InvalidParameter;

    const data = allocator.alloc(u8, padded_len) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(data);
    @memset(data, 0);
    var cursor: usize = 0;
    for (elements) |element| {
        switch (format) {
            .one_byte => {
                data[cursor] = (element.id << 4) |
                    @as(u8, @intCast(element.data.len - 1));
                cursor += 1;
            },
            .two_byte => {
                data[cursor] = element.id;
                data[cursor + 1] = @intCast(element.data.len);
                cursor += 2;
            },
        }
        @memcpy(data[cursor..][0..element.data.len], element.data);
        cursor += element.data.len;
    }
    return .{
        .profile = switch (format) {
            .one_byte => one_byte_extension_profile,
            .two_byte => two_byte_extension_profile_base |
                @as(u16, app_bits),
        },
        .data = data,
    };
}

/// 扩展格式名称。
pub fn extensionKindName(kind: ExtensionKind) []const u8 {
    return switch (kind) {
        .one_byte => "one-byte",
        .two_byte => "two-byte",
        .raw => "opaque",
    };
}

/// 扩展提前终止原因名称。
pub fn stopReasonName(reason: ExtensionStopReason) []const u8 {
    return switch (reason) {
        .end_of_data => "end_of_data",
        .reserved_id_15 => "reserved_id_15",
        .zero_id_with_length => "zero_id_with_length",
    };
}

/// 将 RTP 数据包格式化为可读文本。
pub fn formatPacket(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) err.Error![]u8 {
    var packet = try decode(allocator, bytes, .{});
    defer packet.deinit();
    return formatDecodedPacket(allocator, &packet);
}

/// 将已解码 RTP 数据包格式化为可读文本。
pub fn formatDecodedPacket(
    allocator: std.mem.Allocator,
    packet: *const DecodedPacket,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "RTP pt={d} seq={d} ts={d} ssrc=0x{x:0>8} marker={s} csrc={d}\n",
        .{
            packet.payload_type,
            packet.sequence_number,
            packet.timestamp,
            packet.ssrc,
            if (packet.marker) "true" else "false",
            packet.csrc.len,
        },
    );
    for (packet.csrc, 0..) |csrc, index| {
        try out.print(allocator, "  csrc[{d}]=0x{x:0>8}\n", .{ index, csrc });
    }
    if (packet.extension) |extension| {
        if (parseExtension(allocator, extension, .{})) |parsed_value| {
            var parsed = parsed_value;
            defer parsed.deinit();
            try out.print(
                allocator,
                "  extension profile=0x{x:0>4} kind={s} elements={d}",
                .{
                    parsed.profile,
                    extensionKindName(parsed.kind),
                    parsed.elements.len,
                },
            );
            if (parsed.app_bits) |app_bits| {
                try out.print(allocator, " app_bits={d}", .{app_bits});
            }
            if (parsed.stop_reason) |reason| {
                try out.print(
                    allocator,
                    " stop={s} offset={d}",
                    .{ stopReasonName(reason), parsed.stop_offset.? },
                );
            }
            try out.append(allocator, '\n');
            for (parsed.elements) |element| {
                try out.print(
                    allocator,
                    "    ext id={d} len={d}\n",
                    .{ element.id, element.data.len },
                );
            }
        } else |parse_error| {
            if (parse_error == err.Error.OutOfMemory) {
                return err.Error.OutOfMemory;
            }
            try out.print(
                allocator,
                "  extension profile=0x{x:0>4} bytes={d} invalid\n",
                .{ extension.profile, extension.data.len },
            );
        }
    }
    try out.print(
        allocator,
        "  payload={d} bytes padding={d} bytes\n",
        .{ packet.payload.len, packet.padding.len },
    );
    return out.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

test "rtp_fixed_header_and_csrc_wire_vector_roundtrip" {
    const allocator = std.testing.allocator;
    const csrc = [_]u32{ 0xAABB_CCDD, 0x0102_0304 };
    const encoded = try encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence_number = 0x1234,
        .timestamp = 0x0102_0304,
        .ssrc = 0x1122_3344,
        .csrc = &csrc,
        .payload = "hi",
    });
    defer allocator.free(encoded);

    const expected = [_]u8{
        0x82, 0xE0, 0x12, 0x34,
        0x01, 0x02, 0x03, 0x04,
        0x11, 0x22, 0x33, 0x44,
        0xAA, 0xBB, 0xCC, 0xDD,
        0x01, 0x02, 0x03, 0x04,
        'h',  'i',
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    var packet = try decode(allocator, encoded, .{});
    defer packet.deinit();
    try std.testing.expect(packet.marker);
    try std.testing.expectEqual(@as(u7, 96), packet.payload_type);
    try std.testing.expectEqual(@as(u16, 0x1234), packet.sequence_number);
    try std.testing.expectEqual(@as(u32, 0x0102_0304), packet.timestamp);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), packet.ssrc);
    try std.testing.expectEqualSlices(u32, &csrc, packet.csrc);
    try std.testing.expectEqualStrings("hi", packet.payload);
    try std.testing.expect(packet.extension == null);
    try std.testing.expectEqual(@as(usize, 0), packet.padding.len);

    const formatted = try formatDecodedPacket(allocator, &packet);
    defer allocator.free(formatted);
    try std.testing.expect(
        std.mem.indexOf(u8, formatted, "RTP pt=96 seq=4660") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, formatted, "ssrc=0x11223344") != null,
    );
}

test "rtp_extension_and_padding_wire_vector_roundtrip" {
    const allocator = std.testing.allocator;
    const extension_data = [_]u8{ 1, 2, 3, 4, 5 };
    const padding = [_]u8{ 0xCC, 0xDD, 0x03 };
    const encoded = try encode(allocator, .{
        .payload_type = 96,
        .sequence_number = 1,
        .timestamp = 2,
        .ssrc = 3,
        .extension = .{ .profile = 0x1234, .data = &extension_data },
        .payload = &[_]u8{ 0xAA, 0xBB },
        .padding = &padding,
    });
    defer allocator.free(encoded);

    const expected = [_]u8{
        0xB0, 0x60, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x03,
        0x12, 0x34, 0x00, 0x02,
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x00, 0x00, 0x00,
        0xAA, 0xBB, 0xCC, 0xDD,
        0x03,
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    var packet = try decode(allocator, encoded, .{});
    defer packet.deinit();
    try std.testing.expectEqual(@as(usize, 2), packet.payload.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, packet.payload);
    try std.testing.expectEqualSlices(u8, &padding, packet.padding);
    const extension = packet.extension.?;
    try std.testing.expectEqual(@as(u16, 0x1234), extension.profile);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 1, 2, 3, 4, 5, 0, 0, 0 },
        extension.data,
    );

    var parsed = try parseExtension(allocator, extension, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(ExtensionKind.raw, parsed.kind);
    try std.testing.expectEqual(@as(usize, 0), parsed.elements.len);

    const reencoded = try encode(allocator, .{
        .payload_type = packet.payload_type,
        .sequence_number = packet.sequence_number,
        .timestamp = packet.timestamp,
        .ssrc = packet.ssrc,
        .extension = packet.extension,
        .payload = packet.payload,
        .padding = packet.padding,
    });
    defer allocator.free(reencoded);
    try std.testing.expectEqualSlices(u8, encoded, reencoded);
}

test "rtp_rfc8285_one_byte_extension_vector_and_termination" {
    const allocator = std.testing.allocator;
    const elements = [_]ExtensionElement{
        .{ .id = 1, .data = "m" },
        .{ .id = 2, .data = "id" },
        .{ .id = 3, .data = "data" },
    };
    var encoded = try encodeExtensionElements(
        allocator,
        .one_byte,
        0,
        &elements,
    );
    defer encoded.deinit(allocator);
    try std.testing.expectEqual(one_byte_extension_profile, encoded.profile);
    const expected = [_]u8{
        0x10, 'm',
        0x21, 'i',
        'd',  0x33,
        'd',  'a',
        't',  'a',
        0x00, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded.data);

    var parsed = try parseExtension(allocator, .{
        .profile = encoded.profile,
        .data = encoded.data,
    }, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(ExtensionKind.one_byte, parsed.kind);
    try std.testing.expectEqual(@as(usize, 3), parsed.elements.len);
    try std.testing.expectEqual(@as(u8, 1), parsed.elements[0].id);
    try std.testing.expectEqualStrings("m", parsed.elements[0].data);
    try std.testing.expectEqual(@as(u8, 2), parsed.elements[1].id);
    try std.testing.expectEqualStrings("id", parsed.elements[1].data);
    try std.testing.expectEqual(@as(u8, 3), parsed.elements[2].id);
    try std.testing.expectEqualStrings("data", parsed.elements[2].data);
    try std.testing.expectEqual(ExtensionStopReason.end_of_data, parsed.stop_reason.?);
    try std.testing.expectEqual(@as(usize, 12), parsed.stop_offset.?);

    var reserved = try parseExtension(allocator, .{
        .profile = one_byte_extension_profile,
        .data = &[_]u8{ 0x10, 'a', 0xF2, 0, 0, 0, 0, 0 },
    }, .{});
    defer reserved.deinit();
    try std.testing.expectEqual(@as(usize, 1), reserved.elements.len);
    try std.testing.expectEqual(
        ExtensionStopReason.reserved_id_15,
        reserved.stop_reason.?,
    );
    try std.testing.expectEqual(@as(usize, 2), reserved.stop_offset.?);

    var zero_id = try parseExtension(allocator, .{
        .profile = one_byte_extension_profile,
        .data = &[_]u8{ 0x10, 'a', 0x05, 0, 0, 0, 0, 0 },
    }, .{});
    defer zero_id.deinit();
    try std.testing.expectEqual(@as(usize, 1), zero_id.elements.len);
    try std.testing.expectEqual(
        ExtensionStopReason.zero_id_with_length,
        zero_id.stop_reason.?,
    );
    try std.testing.expectEqual(@as(usize, 2), zero_id.stop_offset.?);
}

test "rtp_rfc8285_two_byte_extension_vector" {
    const allocator = std.testing.allocator;
    const elements = [_]ExtensionElement{
        .{ .id = 1, .data = "mid" },
        .{ .id = 200, .data = &.{} },
    };
    var encoded = try encodeExtensionElements(
        allocator,
        .two_byte,
        10,
        &elements,
    );
    defer encoded.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0x100A), encoded.profile);
    const expected = [_]u8{
        1,   3, 'm', 'i', 'd',
        200, 0, 0,
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded.data);

    var parsed = try parseExtension(allocator, .{
        .profile = encoded.profile,
        .data = encoded.data,
    }, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(ExtensionKind.two_byte, parsed.kind);
    try std.testing.expectEqual(@as(?u4, 10), parsed.app_bits);
    try std.testing.expectEqual(@as(usize, 2), parsed.elements.len);
    try std.testing.expectEqualStrings("mid", parsed.elements[0].data);
    try std.testing.expectEqual(@as(u8, 200), parsed.elements[1].id);
    try std.testing.expectEqual(@as(usize, 0), parsed.elements[1].data.len);
    try std.testing.expectEqual(ExtensionStopReason.end_of_data, parsed.stop_reason.?);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        parseExtension(allocator, .{
            .profile = 0x1000,
            .data = &[_]u8{ 1, 4, 'a', 0 },
        }, .{}),
    );
}

test "rtp_rejects_malformed_inputs_and_resource_limits" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &.{}, .{}),
    );
    const bad_version: [12]u8 = .{ 0x40, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &bad_version, .{}),
    );
    const short_csrc: [12]u8 = .{ 0x81, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &short_csrc, .{}),
    );
    const short_extension: [12]u8 = .{ 0x90, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &short_extension, .{}),
    );
    const extension_without_data: [12]u8 = .{ 0xB0, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &extension_without_data, .{}),
    );

    const bad_padding_zero = [_]u8{
        0xA0, 0x60, 0, 1, 0,    0, 0, 0,
        0,    0,    0, 1, 0xAA, 0, 0, 0,
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &bad_padding_zero, .{}),
    );
    const bad_padding_count = [_]u8{
        0xA0, 0x60, 0, 1, 0,    0,    0, 0,
        0,    0,    0, 1, 0xAA, 0x03,
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, &bad_padding_count, .{}),
    );

    const valid = try encode(allocator, .{
        .ssrc = 1,
        .payload = "x",
    });
    defer allocator.free(valid);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_packet_bytes = 12 }),
    );

    var too_many = [_]u32{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .csrc = &too_many }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{ .padding = &[_]u8{ 2, 1 } }),
    );
    var huge_payload: [max_packet_bytes]u8 = @splat(0);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encode(allocator, .{
            .extension = .{ .profile = 1, .data = &[_]u8{ 1, 2, 3 } },
            .payload = &huge_payload,
        }),
    );

    const two_elements = [_]ExtensionElement{
        .{ .id = 1, .data = "a" },
        .{ .id = 2, .data = "b" },
    };
    var encoded_extension = try encodeExtensionElements(
        allocator,
        .one_byte,
        0,
        &two_elements,
    );
    defer encoded_extension.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        parseExtension(allocator, .{
            .profile = encoded_extension.profile,
            .data = encoded_extension.data,
        }, .{ .max_extension_elements = 1 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        parseExtension(allocator, .{
            .profile = encoded_extension.profile,
            .data = encoded_extension.data[0..3],
        }, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeExtensionElements(allocator, .one_byte, 1, &two_elements),
    );
    const reserved = [_]ExtensionElement{.{ .id = 15, .data = "x" }};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeExtensionElements(allocator, .one_byte, 0, &reserved),
    );
    const duplicate = [_]ExtensionElement{
        .{ .id = 1, .data = "a" },
        .{ .id = 1, .data = "b" },
    };
    try std.testing.expectError(
        err.Error.InvalidParameter,
        encodeExtensionElements(allocator, .one_byte, 0, &duplicate),
    );
}

test "rtp_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    const extension_data = [_]u8{
        0x10, 'm', 0x21, 'i', 'd', 0x00, 0x00, 0x00,
    };
    const padding = [_]u8{ 0x11, 0x22, 0x03 };
    const valid = try encode(allocator, .{
        .marker = true,
        .payload_type = 111,
        .sequence_number = 7,
        .timestamp = 9,
        .ssrc = 0xDEAD_BEEF,
        .csrc = &[_]u32{0x0102_0304},
        .extension = .{
            .profile = one_byte_extension_profile,
            .data = &extension_data,
        },
        .payload = "fuzz-payload",
        .padding = &padding,
    });
    defer allocator.free(valid);

    var state: u64 = 0x9E37_79B9_7F4A_7C15;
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
            defer packet.deinit();
            const reencoded = try encode(allocator, .{
                .marker = packet.marker,
                .payload_type = packet.payload_type,
                .sequence_number = packet.sequence_number,
                .timestamp = packet.timestamp,
                .ssrc = packet.ssrc,
                .csrc = packet.csrc,
                .extension = packet.extension,
                .payload = packet.payload,
                .padding = packet.padding,
            });
            defer allocator.free(reencoded);
            try std.testing.expectEqualSlices(
                u8,
                buffer[0..length],
                reencoded,
            );
        } else |_| {}
    }
}
