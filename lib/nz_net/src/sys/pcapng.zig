//! PCAPNG 读写（SHB / IDB / EPB、options、大小端解码与资源上限）。
//!
//! 写入固定为小端、固定 option 顺序、零填充，保证同一输入跨平台字节一致。
//! 读取识别每个 section 的字节序，支持 SHB、IDB、EPB；其它结构完整的块按
//! 规范跳过，保证对未来块类型的互操作。所有长度与缓存上限失败关闭。

const std = @import("std");
const err = @import("../err.zig");

/// PCAPNG 块类型。
pub const block_type = struct {
    /// Section Header Block（字节序对称）。
    pub const section_header: u32 = 0x0A0D0D0A;
    /// Interface Description Block。
    pub const interface_description: u32 = 0x00000001;
    /// Enhanced Packet Block。
    pub const enhanced_packet: u32 = 0x00000006;
};

/// 本项目写入和读取的 option code。
pub const option_code = struct {
    pub const end: u16 = 0;
    pub const comment: u16 = 1;
    pub const shb_hardware: u16 = 2;
    pub const shb_os: u16 = 3;
    pub const shb_user_application: u16 = 4;
    pub const if_name: u16 = 2;
    pub const if_description: u16 = 3;
    pub const if_timestamp_resolution: u16 = 9;
    pub const if_os: u16 = 12;
};

const byte_order_magic: u32 = 0x1A2B3C4D;
const block_header_len: usize = 8;
const block_trailer_len: usize = 4;
const min_block_len: usize = block_header_len + block_trailer_len;
const shb_fixed_len: usize = 16;
const idb_fixed_len: usize = 8;
const epb_fixed_len: usize = 20;

/// 抓包链路类型（LINKTYPE_* 数值）。
pub const LinkType = union(enum) {
    null,
    ethernet,
    ppp,
    raw,
    loop,
    linux_sll,
    raw4,
    raw6,
    other: u16,

    /// 线上 16 位 LINKTYPE 值。
    pub fn code(self: LinkType) u16 {
        return switch (self) {
            .null => 0,
            .ethernet => 1,
            .ppp => 9,
            .raw => 101,
            .loop => 108,
            .linux_sll => 113,
            .raw4 => 228,
            .raw6 => 229,
            .other => |value| value,
        };
    }

    /// 从 LINKTYPE 数值解析；未知值保留为 `other`。
    pub fn fromCode(value: u16) LinkType {
        return switch (value) {
            0 => .null,
            1 => .ethernet,
            9 => .ppp,
            101 => .raw,
            108 => .loop,
            113 => .linux_sll,
            228 => .raw4,
            229 => .raw6,
            else => .{ .other = value },
        };
    }

    /// 值相等。
    pub fn eql(self: LinkType, other: LinkType) bool {
        return self.code() == other.code();
    }
};

/// `if_tsresol` 时间戳分辨率。
pub const TimestampResolution = struct {
    /// 原始 option 值；高位为 0 表示十进制 `10^-code`，为 1 表示二进制
    /// `2^-(code & 0x7f)` 秒。默认 6（微秒）。
    code: u8 = 6,

    /// 纳秒分辨率（code = 9）。
    pub fn nanoseconds() TimestampResolution {
        return .{ .code = 9 };
    }

    /// 微秒分辨率（code = 6，PCAPNG 默认）。
    pub fn microseconds() TimestampResolution {
        return .{ .code = 6 };
    }

    /// 每秒的时间单位数；无法用 `u64` 表示时返回 null。
    pub fn unitsPerSecond(self: TimestampResolution) ?u64 {
        if ((self.code & 0x80) == 0) {
            const exponent = self.code;
            if (exponent > 19) return null;
            var value: u64 = 1;
            var index: u8 = 0;
            while (index < exponent) : (index += 1) {
                value = std.math.mul(u64, value, 10) catch return null;
            }
            return value;
        }
        const exponent: u8 = self.code & 0x7f;
        if (exponent > 63) return null;
        return @as(u64, 1) << @intCast(exponent);
    }

    /// 将原始时间戳换算为纳秒；溢出时返回 null。
    pub fn toNanoseconds(self: TimestampResolution, timestamp: u64) ?u64 {
        const units = self.unitsPerSecond() orelse return null;
        const value = (@as(u128, timestamp) * std.time.ns_per_s) / units;
        return std.math.cast(u64, value);
    }
};

/// SHB 元数据。
pub const SectionMetadata = struct {
    comment: ?[]const u8 = null,
    hardware: ?[]const u8 = null,
    os: ?[]const u8 = null,
    user_application: ?[]const u8 = null,
};

/// IDB 元数据与接口参数。
pub const InterfaceMetadata = struct {
    link_type: LinkType = .ethernet,
    snap_length: u32 = 65535,
    comment: ?[]const u8 = null,
    name: ?[]const u8 = null,
    description: ?[]const u8 = null,
    os: ?[]const u8 = null,
    timestamp_resolution: TimestampResolution = .{},
};

/// 写入一个 EPB 的输入。
pub const PacketInput = struct {
    interface_id: u32 = 0,
    timestamp: u64 = 0,
    data: []const u8,
    original_length: ?u32 = null,
    comment: ?[]const u8 = null,
};

/// 读取资源的硬上限。
pub const Limits = struct {
    max_total_bytes: usize = 64 << 20,
    max_sections: usize = 64,
    max_interfaces: usize = 256,
    max_packets: usize = 1_000_000,
    max_packet_bytes: usize = 16 << 20,
    max_options_bytes: usize = 1 << 20,
};

/// 解码后的 section。
pub const Section = struct {
    metadata: SectionMetadata,
    first_interface: usize,
    interface_count: usize,
    byte_order: std.builtin.Endian,
};

/// 解码后的接口。
pub const Interface = struct {
    section_index: usize,
    local_id: u32,
    link_type: LinkType,
    snap_length: u32,
    timestamp_resolution: TimestampResolution,
    comment: ?[]const u8 = null,
    name: ?[]const u8 = null,
    description: ?[]const u8 = null,
    os: ?[]const u8 = null,
};

/// 解码后的 EPB。切片指向 `Capture.raw`。
pub const Packet = struct {
    interface_index: usize,
    timestamp: u64,
    original_length: u32,
    data: []const u8,
    comment: ?[]const u8 = null,
};

/// 已解码的 PCAPNG 抓包；持有输入副本和索引数组。
pub const Capture = struct {
    allocator: std.mem.Allocator,
    raw: []u8,
    sections: []Section,
    interfaces: []Interface,
    packets: []Packet,

    /// 释放全部内存。
    pub fn deinit(self: *Capture) void {
        self.allocator.free(self.packets);
        self.allocator.free(self.interfaces);
        self.allocator.free(self.sections);
        self.allocator.free(self.raw);
        self.* = undefined;
    }

    /// 取包所属接口。
    pub fn interfaceForPacket(self: *const Capture, packet: Packet) *const Interface {
        return &self.interfaces[packet.interface_index];
    }

    /// 包的纳秒时间戳；分辨率无法换算时返回 null。
    pub fn timestampNanoseconds(self: *const Capture, packet: Packet) ?u64 {
        return self.interfaceForPacket(packet).timestamp_resolution.toNanoseconds(
            packet.timestamp,
        );
    }
};

/// 小端 PCAPNG 构造器；所有写出上限与解码 `Limits` 一致。
pub const Builder = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,
    limits: Limits = .{},
    section_count: usize = 0,
    interface_count: usize = 0,
    packet_count: usize = 0,
    options_bytes: usize = 0,
    current_interfaces: std.ArrayList(u32) = .empty,
    in_section: bool = false,

    /// 初始化空构造器。
    pub fn init(allocator: std.mem.Allocator, limits: Limits) Builder {
        return .{
            .allocator = allocator,
            .limits = limits,
        };
    }

    /// 释放未转移的缓冲。
    pub fn deinit(self: *Builder) void {
        self.current_interfaces.deinit(self.allocator);
        self.bytes.deinit(self.allocator);
    }

    /// 写入一个 Section Header Block，返回 section 序号。
    pub fn writeSection(self: *Builder, metadata: SectionMetadata) err.Error!u32 {
        if (self.section_count >= self.limits.max_sections) {
            return err.Error.InvalidParameter;
        }
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);

        appendU32(&body, self.allocator, byte_order_magic) catch |e| return mapAlloc(e);
        appendU16(&body, self.allocator, 1) catch |e| return mapAlloc(e); // major
        appendU16(&body, self.allocator, 0) catch |e| return mapAlloc(e); // minor
        appendU64(&body, self.allocator, std.math.maxInt(u64)) catch |e| return mapAlloc(e);

        try self.appendSectionOptions(&body, metadata);
        try self.appendBlock(block_type.section_header, &body);
        self.section_count += 1;
        self.current_interfaces.clearRetainingCapacity();
        self.in_section = true;
        return @intCast(self.section_count - 1);
    }

    /// 在当前 section 写入一个 Interface Description Block，返回局部接口号。
    pub fn writeInterface(
        self: *Builder,
        metadata: InterfaceMetadata,
    ) err.Error!u32 {
        if (!self.in_section) return err.Error.InvalidParameter;
        if (self.interface_count >= self.limits.max_interfaces) {
            return err.Error.InvalidParameter;
        }
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);

        appendU16(&body, self.allocator, metadata.link_type.code()) catch |e|
            return mapAlloc(e);
        appendU16(&body, self.allocator, 0) catch |e| return mapAlloc(e);
        appendU32(&body, self.allocator, metadata.snap_length) catch |e|
            return mapAlloc(e);
        try self.appendInterfaceOptions(&body, metadata);
        self.current_interfaces.append(self.allocator, metadata.snap_length) catch
            return err.Error.OutOfMemory;
        errdefer _ = self.current_interfaces.pop();
        try self.appendBlock(block_type.interface_description, &body);

        self.interface_count += 1;
        return @intCast(self.current_interfaces.items.len - 1);
    }

    /// 写入一个 Enhanced Packet Block。
    pub fn writePacket(self: *Builder, packet: PacketInput) err.Error!void {
        if (!self.in_section) return err.Error.InvalidParameter;
        if (packet.interface_id >= self.current_interfaces.items.len) {
            return err.Error.InvalidParameter;
        }
        if (self.packet_count >= self.limits.max_packets) {
            return err.Error.InvalidParameter;
        }
        if (packet.data.len > self.limits.max_packet_bytes) {
            return err.Error.InvalidParameter;
        }
        const snap_length = self.current_interfaces.items[packet.interface_id];
        if (snap_length != 0 and packet.data.len > snap_length) {
            return err.Error.InvalidParameter;
        }
        const captured_length = std.math.cast(u32, packet.data.len) orelse
            return err.Error.InvalidParameter;
        const original_length = packet.original_length orelse captured_length;
        if (original_length < captured_length) return err.Error.InvalidParameter;

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);
        appendU32(&body, self.allocator, packet.interface_id) catch |e|
            return mapAlloc(e);
        appendU32(&body, self.allocator, @truncate(packet.timestamp >> 32)) catch |e|
            return mapAlloc(e);
        appendU32(&body, self.allocator, @truncate(packet.timestamp)) catch |e|
            return mapAlloc(e);
        appendU32(&body, self.allocator, captured_length) catch |e|
            return mapAlloc(e);
        appendU32(&body, self.allocator, original_length) catch |e|
            return mapAlloc(e);
        body.appendSlice(self.allocator, packet.data) catch
            return err.Error.OutOfMemory;
        appendPadding(&body, self.allocator, packet.data.len) catch |e|
            return mapAlloc(e);
        try self.appendPacketOptions(&body, packet.comment);
        try self.appendBlock(block_type.enhanced_packet, &body);
        self.packet_count += 1;
    }

    /// 结束并转移完整字节序列；调用方负责释放。
    pub fn finish(self: *Builder) err.Error![]u8 {
        if (self.bytes.items.len > self.limits.max_total_bytes) {
            return err.Error.InvalidParameter;
        }
        return self.bytes.toOwnedSlice(self.allocator) catch
            return err.Error.OutOfMemory;
    }

    fn appendSectionOptions(
        self: *Builder,
        body: *std.ArrayList(u8),
        metadata: SectionMetadata,
    ) err.Error!void {
        const before = body.items.len;
        if (metadata.comment) |value| {
            try self.appendOption(body, option_code.comment, value);
        }
        if (metadata.hardware) |value| {
            try self.appendOption(body, option_code.shb_hardware, value);
        }
        if (metadata.os) |value| {
            try self.appendOption(body, option_code.shb_os, value);
        }
        if (metadata.user_application) |value| {
            try self.appendOption(body, option_code.shb_user_application, value);
        }
        if (body.items.len > before) {
            appendU16(body, self.allocator, option_code.end) catch |e|
                return mapAlloc(e);
            appendU16(body, self.allocator, 0) catch |e| return mapAlloc(e);
            self.options_bytes += 4;
            if (self.options_bytes > self.limits.max_options_bytes) {
                return err.Error.InvalidParameter;
            }
        }
    }

    fn appendInterfaceOptions(
        self: *Builder,
        body: *std.ArrayList(u8),
        metadata: InterfaceMetadata,
    ) err.Error!void {
        const before = body.items.len;
        if (metadata.comment) |value| {
            try self.appendOption(body, option_code.comment, value);
        }
        if (metadata.name) |value| {
            try self.appendOption(body, option_code.if_name, value);
        }
        if (metadata.description) |value| {
            try self.appendOption(body, option_code.if_description, value);
        }
        if (metadata.timestamp_resolution.code != 6) {
            const resolution = [_]u8{metadata.timestamp_resolution.code};
            try self.appendOption(
                body,
                option_code.if_timestamp_resolution,
                &resolution,
            );
        }
        if (metadata.os) |value| {
            try self.appendOption(body, option_code.if_os, value);
        }
        if (body.items.len > before) {
            appendU16(body, self.allocator, option_code.end) catch |e|
                return mapAlloc(e);
            appendU16(body, self.allocator, 0) catch |e| return mapAlloc(e);
            self.options_bytes += 4;
            if (self.options_bytes > self.limits.max_options_bytes) {
                return err.Error.InvalidParameter;
            }
        }
    }

    fn appendPacketOptions(
        self: *Builder,
        body: *std.ArrayList(u8),
        comment: ?[]const u8,
    ) err.Error!void {
        const value = comment orelse return;
        try self.appendOption(body, option_code.comment, value);
        appendU16(body, self.allocator, option_code.end) catch |e|
            return mapAlloc(e);
        appendU16(body, self.allocator, 0) catch |e| return mapAlloc(e);
        self.options_bytes += 4;
        if (self.options_bytes > self.limits.max_options_bytes) {
            return err.Error.InvalidParameter;
        }
    }

    fn appendOption(
        self: *Builder,
        body: *std.ArrayList(u8),
        code: u16,
        value: []const u8,
    ) err.Error!void {
        if (value.len > std.math.maxInt(u16)) return err.Error.InvalidParameter;
        const padded = align4(value.len);
        const added = 4 + padded;
        if (self.options_bytes + added > self.limits.max_options_bytes) {
            return err.Error.InvalidParameter;
        }
        appendU16(body, self.allocator, code) catch |e| return mapAlloc(e);
        appendU16(body, self.allocator, @intCast(value.len)) catch |e|
            return mapAlloc(e);
        body.appendSlice(self.allocator, value) catch return err.Error.OutOfMemory;
        appendPadding(body, self.allocator, value.len) catch |e| return mapAlloc(e);
        self.options_bytes += added;
    }

    fn appendBlock(
        self: *Builder,
        kind: u32,
        body: *std.ArrayList(u8),
    ) err.Error!void {
        const total_length = std.math.add(
            usize,
            min_block_len,
            body.items.len,
        ) catch return err.Error.InvalidParameter;
        if (total_length > std.math.maxInt(u32)) return err.Error.InvalidParameter;
        if (self.bytes.items.len + total_length > self.limits.max_total_bytes) {
            return err.Error.InvalidParameter;
        }
        appendU32(&self.bytes, self.allocator, kind) catch |e| return mapAlloc(e);
        appendU32(&self.bytes, self.allocator, @intCast(total_length)) catch |e|
            return mapAlloc(e);
        self.bytes.appendSlice(self.allocator, body.items) catch
            return err.Error.OutOfMemory;
        appendU32(&self.bytes, self.allocator, @intCast(total_length)) catch |e|
            return mapAlloc(e);
    }

    fn appendU16(
        body: *std.ArrayList(u8),
        allocator: std.mem.Allocator,
        value: u16,
    ) !void {
        var bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &bytes, value, .little);
        try body.appendSlice(allocator, &bytes);
    }

    fn appendU32(
        body: *std.ArrayList(u8),
        allocator: std.mem.Allocator,
        value: u32,
    ) !void {
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &bytes, value, .little);
        try body.appendSlice(allocator, &bytes);
    }

    fn appendU64(
        body: *std.ArrayList(u8),
        allocator: std.mem.Allocator,
        value: u64,
    ) !void {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        try body.appendSlice(allocator, &bytes);
    }
};

fn mapAlloc(value: anyerror) err.Error {
    return if (value == error.OutOfMemory)
        err.Error.OutOfMemory
    else
        err.Error.InvalidParameter;
}

fn align4(length: usize) usize {
    return (length + 3) & ~@as(usize, 3);
}

fn appendPadding(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    length: usize,
) !void {
    const padding = align4(length) - length;
    if (padding == 0) return;
    const zeros = [_]u8{ 0, 0, 0 };
    try list.appendSlice(allocator, zeros[0..padding]);
}

/// 解码 PCAPNG 字节；输入由调用方持有。
pub fn decode(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    limits: Limits,
) err.Error!Capture {
    if (bytes.len > limits.max_total_bytes) return err.Error.InvalidParameter;
    const owned = allocator.dupe(u8, bytes) catch return err.Error.OutOfMemory;
    return decodeOwned(allocator, owned, limits);
}

/// 解码已转移所有权的缓冲；无论成功失败都释放或转交给 `Capture`。
pub fn decodeOwned(
    allocator: std.mem.Allocator,
    owned: []u8,
    limits: Limits,
) err.Error!Capture {
    return decodeOwnedInternal(allocator, owned, limits) catch |decode_error| {
        allocator.free(owned);
        return decode_error;
    };
}

fn decodeOwnedInternal(
    allocator: std.mem.Allocator,
    owned: []u8,
    limits: Limits,
) err.Error!Capture {
    if (owned.len > limits.max_total_bytes) return err.Error.InvalidParameter;
    var state = DecodeState{
        .allocator = allocator,
        .raw = owned,
        .limits = limits,
    };
    defer state.deinit();
    try state.parse();

    const sections = state.sections.toOwnedSlice(allocator) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(sections);
    const interfaces = state.interfaces.toOwnedSlice(allocator) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(interfaces);
    const packets = state.packets.toOwnedSlice(allocator) catch
        return err.Error.OutOfMemory;
    errdefer allocator.free(packets);

    return .{
        .allocator = allocator,
        .raw = owned,
        .sections = sections,
        .interfaces = interfaces,
        .packets = packets,
    };
}

/// 从文件读取并解码 PCAPNG。
pub fn readFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    limits: Limits,
) err.Error!Capture {
    const data = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(limits.max_total_bytes),
    ) catch |read_error| {
        if (read_error == error.OutOfMemory) return err.Error.OutOfMemory;
        if (read_error == error.StreamTooLong) return err.Error.InvalidParameter;
        return err.Error.System;
    };
    return decodeOwned(allocator, data, limits);
}

/// 将完整 PCAPNG 字节写入文件。
pub fn writeFile(
    io: std.Io,
    path: []const u8,
    bytes: []const u8,
) err.Error!void {
    std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = bytes,
    }) catch |write_error| {
        if (write_error == error.OutOfMemory) return err.Error.OutOfMemory;
        return err.Error.System;
    };
}

const DecodeState = struct {
    allocator: std.mem.Allocator,
    raw: []const u8,
    limits: Limits,
    sections: std.ArrayList(Section) = .empty,
    interfaces: std.ArrayList(Interface) = .empty,
    packets: std.ArrayList(Packet) = .empty,
    options_bytes: usize = 0,
    current_section: ?usize = null,
    current_byte_order: std.builtin.Endian = .little,

    fn deinit(self: *DecodeState) void {
        self.packets.deinit(self.allocator);
        self.interfaces.deinit(self.allocator);
        self.sections.deinit(self.allocator);
    }

    fn parse(self: *DecodeState) err.Error!void {
        var offset: usize = 0;
        while (offset < self.raw.len) {
            if (self.raw.len - offset < min_block_len) {
                return err.Error.InvalidParameter;
            }
            const is_section_header = std.mem.eql(
                u8,
                self.raw[offset..][0..4],
                &[_]u8{ 0x0A, 0x0D, 0x0D, 0x0A },
            );
            var byte_order = self.current_byte_order;
            if (is_section_header) {
                const bom = self.raw[offset + 8 ..][0..4];
                if (std.mem.eql(u8, bom, &[_]u8{ 0x1A, 0x2B, 0x3C, 0x4D })) {
                    byte_order = .big;
                } else if (std.mem.eql(
                    u8,
                    bom,
                    &[_]u8{ 0x4D, 0x3C, 0x2B, 0x1A },
                )) {
                    byte_order = .little;
                } else {
                    return err.Error.InvalidParameter;
                }
            } else if (self.current_section == null) {
                return err.Error.InvalidParameter;
            }

            const kind = if (is_section_header)
                block_type.section_header
            else
                std.mem.readInt(u32, self.raw[offset..][0..4], byte_order);
            const total_value = std.mem.readInt(
                u32,
                self.raw[offset + 4 ..][0..4],
                byte_order,
            );
            if (total_value < min_block_len or total_value % 4 != 0) {
                return err.Error.InvalidParameter;
            }
            const total: usize = total_value;
            if (total > self.raw.len - offset) {
                return err.Error.InvalidParameter;
            }
            const trailer = std.mem.readInt(
                u32,
                self.raw[offset + total - 4 ..][0..4],
                byte_order,
            );
            if (trailer != total_value) return err.Error.InvalidParameter;
            const body = self.raw[offset + block_header_len .. offset + total - block_trailer_len];
            if (is_section_header) {
                try self.parseSection(body, byte_order);
            } else switch (kind) {
                block_type.interface_description => try self.parseInterface(body, byte_order),
                block_type.enhanced_packet => try self.parsePacket(body, byte_order),
                else => {},
            }
            offset += total;
        }
        if (self.current_section == null) return err.Error.InvalidParameter;
    }

    fn parseSection(
        self: *DecodeState,
        body: []const u8,
        byte_order: std.builtin.Endian,
    ) err.Error!void {
        if (body.len < shb_fixed_len) return err.Error.InvalidParameter;
        const bom = std.mem.readInt(u32, body[0..4], byte_order);
        if (bom != byte_order_magic) return err.Error.InvalidParameter;
        const major = std.mem.readInt(u16, body[4..6], byte_order);
        if (major != 1) return err.Error.InvalidParameter;
        if (self.sections.items.len >= self.limits.max_sections) {
            return err.Error.InvalidParameter;
        }
        var metadata = SectionMetadata{};
        try self.parseOptions(byte_order, body[shb_fixed_len..], .section, .{
            .section = &metadata,
        });
        const section_index = self.sections.items.len;
        self.sections.append(self.allocator, .{
            .metadata = metadata,
            .first_interface = self.interfaces.items.len,
            .interface_count = 0,
            .byte_order = byte_order,
        }) catch return err.Error.OutOfMemory;
        self.current_section = section_index;
        self.current_byte_order = byte_order;
    }

    fn parseInterface(
        self: *DecodeState,
        body: []const u8,
        byte_order: std.builtin.Endian,
    ) err.Error!void {
        const section_index = self.current_section orelse
            return err.Error.InvalidParameter;
        if (body.len < idb_fixed_len) return err.Error.InvalidParameter;
        if (self.interfaces.items.len >= self.limits.max_interfaces) {
            return err.Error.InvalidParameter;
        }
        const section = &self.sections.items[section_index];
        if (section.interface_count >= std.math.maxInt(u32)) {
            return err.Error.InvalidParameter;
        }
        const local_id: u32 = @intCast(section.interface_count);
        var interface = Interface{
            .section_index = section_index,
            .local_id = local_id,
            .link_type = LinkType.fromCode(std.mem.readInt(
                u16,
                body[0..2],
                byte_order,
            )),
            .snap_length = std.mem.readInt(u32, body[4..8], byte_order),
            .timestamp_resolution = .{},
        };
        try self.parseOptions(byte_order, body[idb_fixed_len..], .interface, .{
            .interface = &interface,
        });
        self.interfaces.append(self.allocator, interface) catch
            return err.Error.OutOfMemory;
        section.interface_count += 1;
    }

    fn parsePacket(
        self: *DecodeState,
        body: []const u8,
        byte_order: std.builtin.Endian,
    ) err.Error!void {
        const section_index = self.current_section orelse
            return err.Error.InvalidParameter;
        if (body.len < epb_fixed_len) return err.Error.InvalidParameter;
        if (self.packets.items.len >= self.limits.max_packets) {
            return err.Error.InvalidParameter;
        }
        const section = self.sections.items[section_index];
        const interface_id = std.mem.readInt(u32, body[0..4], byte_order);
        if (interface_id >= section.interface_count) {
            return err.Error.InvalidParameter;
        }
        const timestamp_high = std.mem.readInt(u32, body[4..8], byte_order);
        const timestamp_low = std.mem.readInt(u32, body[8..12], byte_order);
        const captured_length_value = std.mem.readInt(u32, body[12..16], byte_order);
        const original_length = std.mem.readInt(u32, body[16..20], byte_order);
        const captured_length: usize = captured_length_value;
        if (captured_length > self.limits.max_packet_bytes) {
            return err.Error.InvalidParameter;
        }
        if (captured_length > original_length) return err.Error.InvalidParameter;
        if (captured_length > body.len - epb_fixed_len) {
            return err.Error.InvalidParameter;
        }
        const data_end = epb_fixed_len + captured_length;
        const padded_end = epb_fixed_len + align4(captured_length);
        if (padded_end > body.len) return err.Error.InvalidParameter;
        var comment: ?[]const u8 = null;
        try self.parseOptions(byte_order, body[padded_end..], .packet, .{
            .packet_comment = &comment,
        });
        const timestamp: u64 =
            (@as(u64, timestamp_high) << 32) | @as(u64, timestamp_low);
        self.packets.append(self.allocator, .{
            .interface_index = section.first_interface + interface_id,
            .timestamp = timestamp,
            .original_length = original_length,
            .data = body[epb_fixed_len..data_end],
            .comment = comment,
        }) catch return err.Error.OutOfMemory;
    }

    fn parseOptions(
        self: *DecodeState,
        byte_order: std.builtin.Endian,
        bytes: []const u8,
        kind: OptionBlockKind,
        output: OptionOutput,
    ) err.Error!void {
        if (bytes.len == 0) return;
        var seen_comment = false;
        var seen_second = false;
        var seen_third = false;
        var seen_fourth = false;
        var seen_fifth = false;
        var seen_sixth = false;
        var index: usize = 0;
        while (index < bytes.len) {
            if (bytes.len - index < 4) return err.Error.InvalidParameter;
            const code = std.mem.readInt(u16, bytes[index..][0..2], byte_order);
            const length = std.mem.readInt(u16, bytes[index + 2 ..][0..2], byte_order);
            const padded = align4(length);
            const entry_length = std.math.add(
                usize,
                4,
                padded,
            ) catch return err.Error.InvalidParameter;
            if (entry_length > bytes.len - index) return err.Error.InvalidParameter;
            self.options_bytes += entry_length;
            if (self.options_bytes > self.limits.max_options_bytes) {
                return err.Error.InvalidParameter;
            }
            const value = bytes[index + 4 ..][0..length];
            index += entry_length;
            if (code == option_code.end) {
                if (length != 0) return err.Error.InvalidParameter;
                break;
            }
            switch (kind) {
                .section => {
                    const metadata = output.section.?;
                    switch (code) {
                        option_code.comment => try assignOnce(
                            &seen_comment,
                            &metadata.comment,
                            value,
                        ),
                        option_code.shb_hardware => try assignOnce(
                            &seen_second,
                            &metadata.hardware,
                            value,
                        ),
                        option_code.shb_os => try assignOnce(
                            &seen_third,
                            &metadata.os,
                            value,
                        ),
                        option_code.shb_user_application => try assignOnce(
                            &seen_fourth,
                            &metadata.user_application,
                            value,
                        ),
                        else => {},
                    }
                },
                .interface => {
                    const interface = output.interface.?;
                    switch (code) {
                        option_code.comment => try assignOnce(
                            &seen_comment,
                            &interface.comment,
                            value,
                        ),
                        option_code.if_name => try assignOnce(
                            &seen_second,
                            &interface.name,
                            value,
                        ),
                        option_code.if_description => try assignOnce(
                            &seen_third,
                            &interface.description,
                            value,
                        ),
                        option_code.if_timestamp_resolution => {
                            if (seen_fifth or value.len != 1) {
                                return err.Error.InvalidParameter;
                            }
                            seen_fifth = true;
                            interface.timestamp_resolution = .{ .code = value[0] };
                        },
                        option_code.if_os => try assignOnce(
                            &seen_sixth,
                            &interface.os,
                            value,
                        ),
                        else => {},
                    }
                },
                .packet => {
                    if (code == option_code.comment) {
                        try assignOnce(
                            &seen_comment,
                            output.packet_comment.?,
                            value,
                        );
                    }
                },
            }
        }
    }
};

const OptionBlockKind = enum { section, interface, packet };

const OptionOutput = struct {
    section: ?*SectionMetadata = null,
    interface: ?*Interface = null,
    packet_comment: ?*?[]const u8 = null,
};

fn assignOnce(
    seen: *bool,
    target: *?[]const u8,
    value: []const u8,
) err.Error!void {
    if (seen.*) return err.Error.InvalidParameter;
    seen.* = true;
    target.* = value;
}

test "pcapng_roundtrip_metadata_limits_and_deterministic_bytes" {
    const allocator = std.testing.allocator;
    const limits = Limits{ .max_total_bytes = 1 << 20 };
    const section_meta = SectionMetadata{
        .comment = "section comment",
        .hardware = "nz deterministic lab",
        .os = "portable",
        .user_application = "nz lab",
    };
    const interface_meta = InterfaceMetadata{
        .link_type = .ethernet,
        .snap_length = 200,
        .comment = "if comment",
        .name = "nz-lab0",
        .description = "synthetic link",
        .os = "nz-lab",
        .timestamp_resolution = .nanoseconds(),
    };
    const frame = [_]u8{ 1, 2, 3, 4, 5 };

    var first_builder = Builder.init(allocator, limits);
    defer first_builder.deinit();
    _ = try first_builder.writeSection(section_meta);
    const interface_id = try first_builder.writeInterface(interface_meta);
    try first_builder.writePacket(.{
        .interface_id = interface_id,
        .timestamp = 123456789,
        .data = &frame,
        .comment = "packet comment",
    });
    const first = try first_builder.finish();
    defer allocator.free(first);

    var second_builder = Builder.init(allocator, limits);
    defer second_builder.deinit();
    _ = try second_builder.writeSection(section_meta);
    const second_interface = try second_builder.writeInterface(interface_meta);
    try second_builder.writePacket(.{
        .interface_id = second_interface,
        .timestamp = 123456789,
        .data = &frame,
        .comment = "packet comment",
    });
    const second = try second_builder.finish();
    defer allocator.free(second);
    try std.testing.expectEqualSlices(u8, first, second);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x0A, 0x0D, 0x0D, 0x0A },
        first[0..4],
    );
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x4D, 0x3C, 0x2B, 0x1A },
        first[8..12],
    );

    var capture = try decode(allocator, first, limits);
    defer capture.deinit();
    try std.testing.expectEqual(@as(usize, 1), capture.sections.len);
    try std.testing.expectEqual(@as(usize, 1), capture.interfaces.len);
    try std.testing.expectEqual(@as(usize, 1), capture.packets.len);
    try std.testing.expectEqualStrings("section comment", capture.sections[0].metadata.comment.?);
    try std.testing.expectEqualStrings("nz lab", capture.sections[0].metadata.user_application.?);
    const interface = &capture.interfaces[0];
    try std.testing.expect(interface.link_type.eql(.ethernet));
    try std.testing.expectEqual(@as(u32, 200), interface.snap_length);
    try std.testing.expectEqualStrings("nz-lab0", interface.name.?);
    try std.testing.expectEqualStrings("synthetic link", interface.description.?);
    try std.testing.expectEqualStrings("nz-lab", interface.os.?);
    try std.testing.expectEqual(@as(u8, 9), interface.timestamp_resolution.code);
    const packet = capture.packets[0];
    try std.testing.expectEqual(@as(u64, 123456789), packet.timestamp);
    try std.testing.expectEqual(@as(u64, 123456789), capture.timestampNanoseconds(packet).?);
    try std.testing.expectEqualSlices(u8, &frame, packet.data);
    try std.testing.expectEqualStrings("packet comment", packet.comment.?);
}

test "pcapng_big_endian_decode_unknown_blocks_and_truncated_lengths" {
    const allocator = std.testing.allocator;
    const limits = Limits{};

    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try appendBigSection(&bytes, allocator, "big");
    try appendBigInterface(&bytes, allocator, .ethernet, 65535, 7);
    try appendBigPackets(&bytes, allocator, &.{ 0xAA, 0xBB, 0xCC });
    try appendUnknownBlock(&bytes, allocator, 0x0BADBEEF, "skip-me");

    var capture = try decode(allocator, bytes.items, limits);
    defer capture.deinit();
    try std.testing.expectEqual(std.builtin.Endian.big, capture.sections[0].byte_order);
    try std.testing.expectEqualStrings("big", capture.sections[0].metadata.comment.?);
    try std.testing.expectEqual(@as(u8, 7), capture.interfaces[0].timestamp_resolution.code);
    try std.testing.expectEqual(@as(usize, 1), capture.packets.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB, 0xCC }, capture.packets[0].data);
    try std.testing.expectEqual(@as(u64, 0x0000000100000002), capture.packets[0].timestamp);

    const broken = try allocator.dupe(u8, bytes.items);
    defer allocator.free(broken);
    // 破坏首个块尾长度。
    const first_length = std.mem.readInt(u32, broken[4..8], .big);
    std.mem.writeInt(u32, broken[first_length - 4 ..][0..4], first_length + 4, .big);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, broken, limits),
    );
}

test "pcapng_resource_limits_and_malformed_options_fail_closed" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{ .comment = "one" });
    _ = try builder.writeInterface(.{
        .name = "eth0",
        .timestamp_resolution = .nanoseconds(),
    });
    try builder.writePacket(.{
        .data = "abc",
        .comment = "packet",
    });
    const valid = try builder.finish();
    defer allocator.free(valid);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_total_bytes = valid.len - 1 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_sections = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_interfaces = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_packets = 0 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_packet_bytes = 2 }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid, .{ .max_options_bytes = 4 }),
    );

    // 截断任意尾部字节。
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, valid[0 .. valid.len - 1], .{}),
    );

    // 把 IDB 后的 option 长度改到块外，必须拒绝。
    const malformed = try allocator.dupe(u8, valid);
    defer allocator.free(malformed);
    const section_end = std.mem.readInt(u32, malformed[4..8], .little);
    // IDB 从 section_end 开始，固定体后是 option code/len。
    const option_len_offset = section_end + 8 + 8 + 2;
    std.mem.writeInt(u16, malformed[option_len_offset..][0..2], 0xFFFF, .little);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        decode(allocator, malformed, .{}),
    );
}

test "pcapng_builder_enforces_write_limits" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator, .{ .max_packets = 1 });
    defer builder.deinit();
    _ = try builder.writeSection(.{});
    _ = try builder.writeInterface(.{ .snap_length = 4 });
    try builder.writePacket(.{ .data = "1234" });
    try std.testing.expectError(
        err.Error.InvalidParameter,
        builder.writePacket(.{ .data = "1234" }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        builder.writePacket(.{ .data = "12345" }),
    );
    const bytes = try builder.finish();
    defer allocator.free(bytes);
}

test "pcapng_multisection_byte_order_switch" {
    const allocator = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try appendBigSection(&bytes, allocator, "first");
    try appendBigInterface(&bytes, allocator, .ethernet, 65535, 9);
    try appendBigPackets(&bytes, allocator, &.{1});

    var builder = Builder.init(allocator, .{});
    defer builder.deinit();
    _ = try builder.writeSection(.{ .comment = "second" });
    _ = try builder.writeInterface(.{
        .link_type = .raw,
        .timestamp_resolution = .nanoseconds(),
    });
    try builder.writePacket(.{
        .timestamp = 99,
        .data = &.{ 2, 3, 4 },
        .comment = "second packet",
    });
    const little = try builder.finish();
    defer allocator.free(little);
    try bytes.appendSlice(allocator, little);

    var capture = try decode(allocator, bytes.items, .{});
    defer capture.deinit();
    try std.testing.expectEqual(@as(usize, 2), capture.sections.len);
    try std.testing.expectEqual(std.builtin.Endian.big, capture.sections[0].byte_order);
    try std.testing.expectEqual(std.builtin.Endian.little, capture.sections[1].byte_order);
    try std.testing.expectEqual(@as(usize, 2), capture.interfaces.len);
    try std.testing.expectEqual(@as(usize, 2), capture.packets.len);
    try std.testing.expectEqualStrings("first", capture.sections[0].metadata.comment.?);
    try std.testing.expectEqualStrings("second", capture.sections[1].metadata.comment.?);
    try std.testing.expectEqual(@as(usize, 1), capture.packets[1].interface_index);
    try std.testing.expectEqual(@as(u64, 99), capture.packets[1].timestamp);
    try std.testing.expectEqualSlices(u8, &.{ 2, 3, 4 }, capture.packets[1].data);
    try std.testing.expectEqualStrings("second packet", capture.packets[1].comment.?);
}

fn appendBigSection(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    comment: []const u8,
) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try appendBigU32(&body, allocator, byte_order_magic);
    try appendBigU16(&body, allocator, 1);
    try appendBigU16(&body, allocator, 0);
    try appendBigU64(&body, allocator, std.math.maxInt(u64));
    try appendBigOption(&body, allocator, option_code.comment, comment);
    try appendBigU16(&body, allocator, option_code.end);
    try appendBigU16(&body, allocator, 0);
    try appendBigBlock(out, allocator, block_type.section_header, body.items);
}

fn appendBigInterface(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    link_type: LinkType,
    snap_length: u32,
    resolution: u8,
) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try appendBigU16(&body, allocator, link_type.code());
    try appendBigU16(&body, allocator, 0);
    try appendBigU32(&body, allocator, snap_length);
    try appendBigOption(&body, allocator, option_code.if_timestamp_resolution, &.{resolution});
    try appendBigU16(&body, allocator, option_code.end);
    try appendBigU16(&body, allocator, 0);
    try appendBigBlock(out, allocator, block_type.interface_description, body.items);
}

fn appendBigPackets(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    frame: []const u8,
) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try appendBigU32(&body, allocator, 0);
    try appendBigU32(&body, allocator, 1);
    try appendBigU32(&body, allocator, 2);
    try appendBigU32(&body, allocator, @intCast(frame.len));
    try appendBigU32(&body, allocator, @intCast(frame.len + 1));
    try body.appendSlice(allocator, frame);
    try body.appendNTimes(allocator, 0, align4(frame.len) - frame.len);
    try appendBigBlock(out, allocator, block_type.enhanced_packet, body.items);
}

fn appendUnknownBlock(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    kind: u32,
    payload: []const u8,
) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try body.appendSlice(allocator, payload);
    try body.appendNTimes(allocator, 0, align4(payload.len) - payload.len);
    try appendBigBlock(out, allocator, kind, body.items);
}

fn appendBigBlock(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    kind: u32,
    body: []const u8,
) !void {
    const total: u32 = @intCast(min_block_len + body.len);
    try appendBigU32(out, allocator, kind);
    try appendBigU32(out, allocator, total);
    try out.appendSlice(allocator, body);
    try appendBigU32(out, allocator, total);
}

fn appendBigOption(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    code: u16,
    value: []const u8,
) !void {
    try appendBigU16(out, allocator, code);
    try appendBigU16(out, allocator, @intCast(value.len));
    try out.appendSlice(allocator, value);
    try out.appendNTimes(allocator, 0, align4(value.len) - value.len);
}

fn appendBigU16(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u16) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendBigU32(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u32) !void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendBigU64(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) !void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}
