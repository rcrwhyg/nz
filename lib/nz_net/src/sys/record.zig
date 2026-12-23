//! capture record 读写（对照 `spec/netwib/record.md` 与 netwib `sys/record.c`）。
//!
//! 首期切片：`bin` / `pcap` / 文本（dump、hexa、mixed 及 wrap 变体）写出，
//! 按文件内容嗅探读取（bin / pcap / 文本）。文本读取可选解码格式（缺省
//! 按原样返回块文本，供 dump 等不可解码格式回读；`.mixed` 按 C record
//! 逐行语义处理引号和行内 `#` 注释）；新文本文件写出与 C 逐字一致的注释头，
//! pcap 读取识别微秒/纳秒魔数的两种字节序并忽略时间戳。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");

/// bin 魔数（大端 4 字节）。
pub const bin_magic: u32 = 0xa84c1fe6;

/// pcap 经典魔数（大端写法；小端文件为字节序对调）。
const pcap_magic: u32 = 0xa1b2c3d4;
const pcap_magic_nano: u32 = 0xa1b2cd34;
const pcap_global_header_len: usize = 24;
const pcap_packet_header_len: usize = 16;
const pcap_snaplen: u32 = 65535;
const pcap_dlt_ether: u32 = 1;
const record_text_header =
    "#The format used in this file is :\n" ++
    "# what is following a # is a comment\n" ++
    "# 01 DB 4c8e # hexadecimal data\n" ++
    "# 'string with a '' in the middle'\n" ++
    "# 'mixed' 03 4D 'line' DEFF 01\n" ++
    "# a blank line separates two packets\n";

/// 落盘编码（取值对齐工具 12 的 `recordencode`）。
pub const RecordEncode = enum {
    /// 魔数 + 长度 + 载荷（netwib bin）。
    bin,
    /// libpcap 经典格式（DLT 缺省 ether）。
    pcap,
    /// 文本：十六进制转储。
    dump,
    /// 文本：字节间空格十六进制。
    hexa,
    /// 文本：hexa 折行。
    hexa_wrap,
    /// 文本：引号 + 十六进制混排。
    mixed,
    /// 文本：mixed 折行。
    mixed_wrap,
    /// 文本：仅 hex 的 mixed 折行。
    mixedh_wrap,

    /// 从参数名解析；未知返回参数错误。
    pub fn parse(text: []const u8) err.Error!RecordEncode {
        if (std.mem.eql(u8, text, "bin")) return .bin;
        if (std.mem.eql(u8, text, "pcap")) return .pcap;
        if (std.mem.eql(u8, text, "dump")) return .dump;
        if (std.mem.eql(u8, text, "hexa")) return .hexa;
        if (std.mem.eql(u8, text, "hexa_wrap")) return .hexa_wrap;
        if (std.mem.eql(u8, text, "mixed")) return .mixed;
        if (std.mem.eql(u8, text, "mixed_wrap")) return .mixed_wrap;
        if (std.mem.eql(u8, text, "mixedh_wrap")) return .mixedh_wrap;
        return err.Error.InvalidParameter;
    }

    /// 是否文本格式。
    pub fn isText(self: RecordEncode) bool {
        return switch (self) {
            .bin, .pcap => false,
            .dump, .hexa, .hexa_wrap, .mixed, .mixed_wrap, .mixedh_wrap => true,
        };
    }

    /// 文本编码对应的 `dat.EncodeFormat`；二进制格式返回 null。
    pub fn toTextFormat(self: RecordEncode) ?dat.EncodeFormat {
        return switch (self) {
            .bin, .pcap => null,
            .dump => .dump,
            .hexa => .hexa,
            .hexa_wrap => .hexa_wrap,
            .mixed => .mixed,
            .mixed_wrap => .mixed_wrap,
            .mixedh_wrap => .mixed_hex_wrap,
        };
    }
};

/// 读取识别出的文件格式。
pub const RecordFormat = enum { bin, pcap, text };

/// record 写通道（追加：文本/bin 允许，pcap 对照 C 拒绝）。
pub const RecordWriter = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    file: std.Io.File,
    encode: RecordEncode,
    offset: u64,

    /// 打开（或创建）record 文件；`append` 时从末尾续写。
    ///
    /// pcap 追加返回参数错误（对照 C 未实现）。打开失败归 `System`。
    pub fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        path: []const u8,
        encode: RecordEncode,
        append: bool,
    ) err.Error!RecordWriter {
        if (append and encode == .pcap) return err.Error.InvalidParameter;
        const file = std.Io.Dir.cwd().createFile(io, path, .{ .truncate = !append }) catch
            return err.Error.System;
        var self = RecordWriter{
            .io = io,
            .allocator = allocator,
            .file = file,
            .encode = encode,
            .offset = 0,
        };
        errdefer self.file.close(io);
        if (append) {
            const stat = file.stat(io) catch {
                file.close(io);
                return err.Error.System;
            };
            self.offset = stat.size;
        } else switch (encode) {
            .bin => try self.writeRaw(&.{ 0xa8, 0x4c, 0x1f, 0xe6 }),
            .pcap => {
                var header: [pcap_global_header_len]u8 = undefined;
                writePcapGlobalHeader(&header);
                try self.writeRaw(&header);
            },
            else => try self.writeRaw(record_text_header),
        }
        return self;
    }

    /// 写一个包。
    pub fn write(self: *RecordWriter, packet: []const u8) err.Error!void {
        switch (self.encode) {
            .bin => {
                const length = std.math.cast(u32, packet.len) orelse return err.Error.InvalidParameter;
                var header: [4]u8 = undefined;
                std.mem.writeInt(u32, &header, length, .big);
                try self.writeRaw(&header);
                try self.writeRaw(packet);
            },
            .pcap => {
                var header: [pcap_packet_header_len]u8 = undefined;
                const now_ns = std.Io.Timestamp.now(self.io, .real).nanoseconds;
                const seconds: u32 = clampU32(@divFloor(now_ns, std.time.ns_per_s));
                const usec: u32 = clampU32(@divTrunc(@mod(now_ns, std.time.ns_per_s), 1000));
                const length = std.math.cast(u32, packet.len) orelse return err.Error.InvalidParameter;
                std.mem.writeInt(u32, header[0..4], seconds, .big);
                std.mem.writeInt(u32, header[4..8], usec, .big);
                std.mem.writeInt(u32, header[8..12], length, .big);
                std.mem.writeInt(u32, header[12..16], length, .big);
                try self.writeRaw(&header);
                try self.writeRaw(packet);
            },
            else => {
                const text_format = self.encode.toTextFormat().?;
                const encoded = dat.encodeBytes(self.allocator, packet, text_format) catch
                    return err.Error.OutOfMemory;
                defer self.allocator.free(encoded);
                try self.writeRaw(encoded);
                try self.writeRaw("\n\n");
            },
        }
    }

    /// 关闭文件。
    pub fn close(self: *RecordWriter) void {
        self.file.close(self.io);
    }

    fn writeRaw(self: *RecordWriter, bytes: []const u8) err.Error!void {
        self.file.writePositionalAll(self.io, bytes, self.offset) catch
            return err.Error.System;
        self.offset += bytes.len;
    }
};

/// record 读通道：按魔数嗅探格式，`next()` 逐包返回（切片仅在下次调用前有效）。
pub const RecordReader = struct {
    allocator: std.mem.Allocator,
    data: []u8,
    format: RecordFormat,
    /// 文本包解码格式；null 时按原样返回块文本。
    text_decode: ?dat.DecodeFormat,
    /// 当前游标（bin/pcap 为字节位置；文本为行位置）。
    index: usize,
    /// pcap 字段字节序。
    big_endian: bool,
    scratch: std.ArrayList(u8) = .empty,

    /// 打开并嗅探格式（bin 魔数 / pcap 魔数 / 文本）。
    pub fn open(
        io: std.Io,
        allocator: std.mem.Allocator,
        path: []const u8,
        text_decode: ?dat.DecodeFormat,
    ) err.Error!RecordReader {
        const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 << 20)) catch
            return err.Error.System;
        errdefer allocator.free(data);
        if (data.len >= 4) {
            const number = std.mem.readInt(u32, data[0..4], .big);
            if (pcapByteOrder(number)) |order| {
                if (data.len < pcap_global_header_len) return err.Error.InvalidParameter;
                return .{
                    .allocator = allocator,
                    .data = data,
                    .format = .pcap,
                    .text_decode = text_decode,
                    .index = pcap_global_header_len,
                    .big_endian = order == .big,
                };
            }
            if (number == bin_magic) {
                return .{
                    .allocator = allocator,
                    .data = data,
                    .format = .bin,
                    .text_decode = text_decode,
                    .index = 4,
                    .big_endian = true,
                };
            }
        }
        return .{
            .allocator = allocator,
            .data = data,
            .format = .text,
            .text_decode = text_decode,
            .index = 0,
            .big_endian = true,
        };
    }

    /// 下一包；读尽返回 null。
    pub fn next(self: *RecordReader) err.Error!?[]const u8 {
        return switch (self.format) {
            .bin => self.nextBin(),
            .pcap => self.nextPcap(),
            .text => self.nextText(),
        };
    }

    /// 释放底层缓冲。
    pub fn close(self: *RecordReader) void {
        self.scratch.deinit(self.allocator);
        self.allocator.free(self.data);
    }

    fn nextBin(self: *RecordReader) err.Error!?[]const u8 {
        if (self.index >= self.data.len) return null;
        if (self.index + 4 > self.data.len) return err.Error.InvalidParameter;
        const length: usize = std.mem.readInt(u32, self.data[self.index..][0..4], .big);
        self.index += 4;
        if (self.index + length > self.data.len) return err.Error.InvalidParameter;
        const packet = self.data[self.index .. self.index + length];
        self.index += length;
        return packet;
    }

    fn nextPcap(self: *RecordReader) err.Error!?[]const u8 {
        if (self.index >= self.data.len) return null;
        if (self.index + pcap_packet_header_len > self.data.len) return err.Error.InvalidParameter;
        const endian: std.builtin.Endian = if (self.big_endian) .big else .little;
        const header = self.data[self.index..][0..pcap_packet_header_len];
        const included_length: usize = std.mem.readInt(u32, header[8..12], endian);
        self.index += pcap_packet_header_len;
        if (self.index + included_length > self.data.len) return err.Error.InvalidParameter;
        const packet = self.data[self.index .. self.index + included_length];
        self.index += included_length;
        return packet;
    }

    fn nextText(self: *RecordReader) err.Error!?[]const u8 {
        self.scratch.clearRetainingCapacity();
        var have_line = false;
        while (self.index < self.data.len) {
            const rest = self.data[self.index..];
            const newline = std.mem.indexOfScalar(u8, rest, '\n');
            const raw_line = if (newline) |position| rest[0..position] else rest;
            const next_index = self.index + (if (newline) |position| position + 1 else rest.len);
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (line.len == 0) {
                self.index = next_index;
                if (have_line) break;
                continue;
            }
            if (line[0] == '#') {
                self.index = next_index;
                continue;
            }
            if (have_line) self.scratch.append(self.allocator, '\n') catch
                return err.Error.OutOfMemory;
            self.scratch.appendSlice(self.allocator, line) catch
                return err.Error.OutOfMemory;
            have_line = true;
            self.index = next_index;
        }
        if (!have_line) return null;
        if (self.text_decode) |format| {
            const decoded = switch (format) {
                .mixed => try decodeRecordTextMixed(self.allocator, self.scratch.items),
                else => dat.decodeInput(self.allocator, self.scratch.items, format) catch
                    return err.Error.InvalidParameter,
            };
            defer self.allocator.free(decoded);
            self.scratch.clearRetainingCapacity();
            self.scratch.appendSlice(self.allocator, decoded) catch
                return err.Error.OutOfMemory;
        }
        return self.scratch.items;
    }
};

/// 按 netwib record mixed 规则逐行解码文本。
///
/// 每行独立解析以对齐 C 的 `netwib_priv_io_record_read_mixed2`：hex 模式下
/// `#` 截断该行注释，单引号进入文本模式，`''` 表示字面量 `'`。跨行 hex
/// nibble 或未闭合引号均视为非法参数。
fn decodeRecordTextMixed(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |line| {
        try decodeRecordTextMixedLine(allocator, &out, line);
    }
    return out.toOwnedSlice(allocator);
}

fn decodeRecordTextMixedLine(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    line: []const u8,
) err.Error!void {
    var hex_mode = true;
    var high_nibble: ?u8 = null;
    var index: usize = 0;
    while (index < line.len) {
        const byte = line[index];
        index += 1;
        if (hex_mode) {
            if (byte == '#') break;
            if (byte == ' ' or byte == '\t') continue;
            if (byte == '\'') {
                if (high_nibble != null) return err.Error.InvalidParameter;
                hex_mode = false;
                continue;
            }
            const nibble = decodeRecordTextHexNibble(byte) orelse
                return err.Error.InvalidParameter;
            if (high_nibble) |high| {
                try out.append(allocator, (high << 4) | nibble);
                high_nibble = null;
            } else {
                high_nibble = nibble;
            }
        } else {
            if (byte == '\'') {
                if (index < line.len and line[index] == '\'') {
                    index += 1;
                    try out.append(allocator, '\'');
                } else {
                    hex_mode = true;
                }
            } else {
                try out.append(allocator, byte);
            }
        }
    }
    if (!hex_mode) return err.Error.InvalidParameter;
    if (high_nibble != null) return err.Error.InvalidParameter;
}

fn decodeRecordTextHexNibble(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

const PcapByteOrder = enum { big, little };

fn pcapByteOrder(number: u32) ?PcapByteOrder {
    return switch (number) {
        pcap_magic, pcap_magic_nano => .big,
        0xd4c3b2a1, 0x34cdb2a1 => .little,
        else => null,
    };
}

fn writePcapGlobalHeader(header: *[pcap_global_header_len]u8) void {
    std.mem.writeInt(u32, header[0..4], pcap_magic, .big);
    std.mem.writeInt(u16, header[4..6], 2, .big); // version major
    std.mem.writeInt(u16, header[6..8], 4, .big); // version minor
    std.mem.writeInt(i32, header[8..12], 0, .big); // thiszone
    std.mem.writeInt(u32, header[12..16], 0, .big); // sigfigs
    std.mem.writeInt(u32, header[16..20], pcap_snaplen, .big);
    std.mem.writeInt(u32, header[20..24], pcap_dlt_ether, .big);
}

fn clampU32(value: i96) u32 {
    if (value < 0) return 0;
    if (value > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(value);
}

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-record-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn writePcapNanoFixture(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    endian: std.builtin.Endian,
    packet: []const u8,
) !void {
    const total = pcap_global_header_len + pcap_packet_header_len + packet.len;
    const data = try allocator.alloc(u8, total);
    defer allocator.free(data);
    @memset(data, 0);
    std.mem.writeInt(u32, data[0..4], pcap_magic_nano, endian);
    std.mem.writeInt(u16, data[4..6], 2, endian);
    std.mem.writeInt(u16, data[6..8], 4, endian);
    std.mem.writeInt(u32, data[16..20], pcap_snaplen, endian);
    std.mem.writeInt(u32, data[20..24], pcap_dlt_ether, endian);
    const packet_header = data[pcap_global_header_len..][0..pcap_packet_header_len];
    std.mem.writeInt(u32, packet_header[0..4], 1, endian);
    std.mem.writeInt(u32, packet_header[4..8], 123_456_789, endian);
    std.mem.writeInt(u32, packet_header[8..12], @intCast(packet.len), endian);
    std.mem.writeInt(u32, packet_header[12..16], @intCast(packet.len), endian);
    @memcpy(data[pcap_global_header_len + pcap_packet_header_len ..], packet);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = data,
    });
}

test "record_bin_roundtrip" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "bin");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .bin, false);
    try writer.write("abc");
    try writer.write("");
    writer.close();

    var reader = try RecordReader.open(io, allocator, path, null);
    defer reader.close();
    try std.testing.expectEqual(RecordFormat.bin, reader.format);
    try std.testing.expectEqualStrings("abc", (try reader.next()).?);
    const empty = (try reader.next()).?;
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "record_read_sniffs_bin_magic" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "binmagic");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .bin, false);
    try writer.write("x");
    writer.close();

    var reader = try RecordReader.open(io, allocator, path, null);
    defer reader.close();
    try std.testing.expectEqual(RecordFormat.bin, reader.format);
    try std.testing.expectEqualStrings("x", (try reader.next()).?);
}

test "record_read_sniffs_pcap_magic" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "pcap");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .pcap, false);
    try writer.write("first packet");
    try writer.write("second");
    writer.close();

    var reader = try RecordReader.open(io, allocator, path, null);
    defer reader.close();
    try std.testing.expectEqual(RecordFormat.pcap, reader.format);
    try std.testing.expectEqualStrings("first packet", (try reader.next()).?);
    try std.testing.expectEqualStrings("second", (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "record_read_sniffs_pcap_nano_magic" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const cases = [_]struct {
        tag: []const u8,
        endian: std.builtin.Endian,
    }{
        .{ .tag = "nanobig", .endian = .big },
        .{ .tag = "nanolittle", .endian = .little },
    };
    for (cases) |case| {
        const path = try tempPath(allocator, case.tag);
        defer allocator.free(path);
        defer deleteQuietly(io, path);
        try writePcapNanoFixture(io, allocator, path, case.endian, "nano");

        var reader = try RecordReader.open(io, allocator, path, null);
        try std.testing.expectEqual(RecordFormat.pcap, reader.format);
        try std.testing.expectEqual(case.endian == .big, reader.big_endian);
        try std.testing.expectEqualStrings("nano", (try reader.next()).?);
        try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
        reader.close();
    }
}

test "record_pcap_append_fails" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "pcapappend");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .pcap, false);
    try writer.write("x");
    writer.close();

    try std.testing.expectError(
        err.Error.InvalidParameter,
        RecordWriter.open(io, allocator, path, .pcap, true),
    );
    // 文本/二进制追加允许。
    var text_writer = try RecordWriter.open(io, allocator, path, .mixed, true);
    text_writer.close();
}

test "record_mixed_blank_separates" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "mixed");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .mixed, false);
    try writer.write("AB");
    try writer.write("CD");
    writer.close();

    var reader = try RecordReader.open(io, allocator, path, .mixed);
    defer reader.close();
    try std.testing.expectEqual(RecordFormat.text, reader.format);
    try std.testing.expectEqualStrings("AB", (try reader.next()).?);
    try std.testing.expectEqualStrings("CD", (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "record_text_writes_netwib_header" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "textheader");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .mixed, false);
    try writer.write("AB");
    writer.close();

    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(written);
    try std.testing.expect(written.len > record_text_header.len);
    try std.testing.expectEqualStrings(
        record_text_header,
        written[0..record_text_header.len],
    );

    var append_writer = try RecordWriter.open(io, allocator, path, .mixed, true);
    try append_writer.write("CD");
    append_writer.close();

    var reader = try RecordReader.open(io, allocator, path, .mixed);
    defer reader.close();
    try std.testing.expectEqualStrings("AB", (try reader.next()).?);
    try std.testing.expectEqualStrings("CD", (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
    const appended = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(1 << 20),
    );
    defer allocator.free(appended);
    const second_header = std.mem.indexOfPos(
        u8,
        appended,
        record_text_header.len,
        record_text_header,
    );
    try std.testing.expect(second_header == null);
}

test "record_dump_readable_as_text" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "dump");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    var writer = try RecordWriter.open(io, allocator, path, .dump, false);
    try writer.write("abc");
    writer.close();

    // 未指定解码格式：块文本原样返回（dump 不可按 hexa/mixed 解码）。
    var reader = try RecordReader.open(io, allocator, path, null);
    defer reader.close();
    const block = (try reader.next()).?;
    const expected = try dat.encodeBytes(allocator, "abc", .dump);
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, block);
}

test "record_text_skips_comments" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "comment");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = "# capture header\n'AB'\n\n# between\n'CD'\n",
    });
    var reader = try RecordReader.open(io, allocator, path, .mixed);
    defer reader.close();
    try std.testing.expectEqualStrings("AB", (try reader.next()).?);
    try std.testing.expectEqualStrings("CD", (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "record_dump_decodes_with_mixed_reader" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "dumpdecode");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    const payload = "AB\x00CD\xffAB\x00CD\xffAB\x00CD\xff";
    var writer = try RecordWriter.open(io, allocator, path, .dump, false);
    try writer.write(payload);
    writer.close();

    var reader = try RecordReader.open(io, allocator, path, .mixed);
    defer reader.close();
    try std.testing.expectEqualStrings(payload, (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

test "record_mixed_skips_inline_comments_and_decodes_quotes" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const path = try tempPath(allocator, "mixedinline");
    defer allocator.free(path);
    defer deleteQuietly(io, path);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = "41 42 # trailing comment\n4d 49 58\n\n" ++
            "'a''b' 23 43 # comment\n",
    });
    var reader = try RecordReader.open(io, allocator, path, .mixed);
    defer reader.close();
    try std.testing.expectEqualStrings("ABMIX", (try reader.next()).?);
    try std.testing.expectEqualStrings("a'b#C", (try reader.next()).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}
