//! IP 地址类型（IPv4 / IPv6）与文本解析。
//!
//! 对照 netwib `net/addr.h` 的 ip 语义：承载地址本体（不含端口/前缀）。
//! Rust 期使用 `std::net::{IpAddr, Ipv4Addr, Ipv6Addr}`；Zig 侧自研同能力类型，
//! 解析与展示行为对齐 Rust Display/FromStr（IPv6 展示按 RFC 5952 压缩，
//! IPv4 映射地址输出 `::ffff:a.b.c.d`）。

const std = @import("std");
const err = @import("../err.zig");

/// IPv4 地址（4 字节主机序数组）。
pub const Ipv4Address = struct {
    octets: [4]u8,

    /// 从 4 字节构造。
    pub fn fromBytes(bytes: [4]u8) Ipv4Address {
        return .{ .octets = bytes };
    }

    /// 全零地址（对照 `UNSPECIFIED`）。
    pub fn unspecified() Ipv4Address {
        return .{ .octets = .{ 0, 0, 0, 0 } };
    }

    /// 大端序 32 位值。
    pub fn toU32(self: Ipv4Address) u32 {
        return std.mem.readInt(u32, &self.octets, .big);
    }

    /// 从大端序 32 位值构造。
    pub fn fromU32(value: u32) Ipv4Address {
        var address = Ipv4Address{ .octets = undefined };
        std.mem.writeInt(u32, &address.octets, value, .big);
        return address;
    }

    /// 点分十进制文本（分配返回）。
    pub fn textAlloc(self: Ipv4Address, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{
            self.octets[0], self.octets[1], self.octets[2], self.octets[3],
        });
    }

    /// 解析点分十进制（严格 4 段，每段 0–255）。
    pub fn parse(text: []const u8) err.Error!Ipv4Address {
        var octets: [4]u8 = undefined;
        var parts: usize = 0;
        var iterator = std.mem.splitScalar(u8, text, '.');
        while (iterator.next()) |part| {
            if (parts >= 4) return err.Error.InvalidParameter;
            octets[parts] = parseDecimalOctet(part) orelse return err.Error.InvalidParameter;
            parts += 1;
        }
        if (parts != 4) return err.Error.InvalidParameter;
        return .{ .octets = octets };
    }

    /// 值相等。
    pub fn eql(self: Ipv4Address, other: Ipv4Address) bool {
        return std.mem.eql(u8, &self.octets, &other.octets);
    }
};

fn parseDecimalOctet(part: []const u8) ?u8 {
    if (part.len == 0 or part.len > 3) return null;
    var value: u16 = 0;
    for (part) |byte| {
        if (byte < '0' or byte > '9') return null;
        value = value * 10 + (byte - '0');
        if (value > 255) return null;
    }
    // 前导零仅允许全零段（对齐 Rust FromStr 严格性）。
    if (part.len > 1 and part[0] == '0') return null;
    return @intCast(value);
}

/// IPv6 地址（16 字节大端序数组）。
pub const Ipv6Address = struct {
    octets: [16]u8,

    /// 从 16 字节构造。
    pub fn fromBytes(bytes: [16]u8) Ipv6Address {
        return .{ .octets = bytes };
    }

    /// 环回 `::1`。
    pub fn localhost() Ipv6Address {
        var address = Ipv6Address.zero();
        address.octets[15] = 1;
        return address;
    }

    /// 全零 `::`。
    pub fn zero() Ipv6Address {
        return .{ .octets = std.mem.zeroes([16]u8) };
    }

    /// 以分组（8 × u16）读取。
    pub fn groups(self: Ipv6Address) [8]u16 {
        var result: [8]u16 = undefined;
        for (&result, 0..) |*group, index| {
            group.* = (@as(u16, self.octets[index * 2]) << 8) | self.octets[index * 2 + 1];
        }
        return result;
    }

    /// 以分组构造。
    pub fn fromGroups(values: [8]u16) Ipv6Address {
        var address = Ipv6Address.zero();
        for (values, 0..) |group, index| {
            address.octets[index * 2] = @truncate(group >> 8);
            address.octets[index * 2 + 1] = @truncate(group & 0xFF);
        }
        return address;
    }

    /// 大端序 128 位值。
    pub fn toU128(self: Ipv6Address) u128 {
        return std.mem.readInt(u128, &self.octets, .big);
    }

    /// 从大端序 128 位值构造。
    pub fn fromU128(value: u128) Ipv6Address {
        var address = Ipv6Address.zero();
        std.mem.writeInt(u128, &address.octets, value, .big);
        return address;
    }

    /// RFC 5952 压缩文本（分配返回）。
    pub fn textAlloc(self: Ipv6Address, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try writeText(self, allocator, &out);
        return out.toOwnedSlice(allocator);
    }

    /// 追加 RFC 5952 压缩文本。
    pub fn writeText(self: Ipv6Address, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        const values = self.groups();

        // IPv4 映射：::ffff:a.b.c.d
        const v4_mapped = values[0] == 0 and values[1] == 0 and values[2] == 0 and
            values[3] == 0 and values[4] == 0 and values[5] == 0xffff;
        if (v4_mapped) {
            try out.appendSlice(allocator, "::ffff:");
            var ip_buf: [15]u8 = undefined;
            const ip_text = std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{
                self.octets[12], self.octets[13], self.octets[14], self.octets[15],
            }) catch unreachable;
            try out.appendSlice(allocator, ip_text);
            return;
        }

        // 找最长零段（≥2 才压缩；并列取最前）。
        var best_start: usize = 0;
        var best_length: usize = 0;
        {
            var current_start: usize = 0;
            var current_length: usize = 0;
            for (values, 0..) |group, index| {
                if (group == 0) {
                    if (current_length == 0) current_start = index;
                    current_length += 1;
                    if (current_length > best_length) {
                        best_start = current_start;
                        best_length = current_length;
                    }
                } else {
                    current_length = 0;
                }
            }
        }

        var emitted = false; // 自上次 "::" 以来是否已输出过分组（决定是否补 ':'）
        var group_index: usize = 0;
        while (group_index < 8) {
            if (best_length >= 2 and group_index == best_start) {
                try out.appendSlice(allocator, "::");
                emitted = false;
                group_index += best_length;
                continue;
            }
            if (emitted) try out.append(allocator, ':');
            var group_buf: [4]u8 = undefined;
            const group_text = std.fmt.bufPrint(&group_buf, "{x}", .{values[group_index]}) catch unreachable;
            try out.appendSlice(allocator, group_text);
            emitted = true;
            group_index += 1;
        }
        if (out.items.len == 0) try out.appendSlice(allocator, "::");
    }

    /// 解析 IPv6 文本（支持 `::` 压缩与末组 IPv4 嵌入）。
    pub fn parse(text: []const u8) err.Error!Ipv6Address {
        var values = [_]u16{ 0, 0, 0, 0, 0, 0, 0, 0 };

        const compress = std.mem.indexOf(u8, text, "::");
        if (compress != null and std.mem.indexOfPos(u8, text, compress.? + 2, "::") != null) {
            return err.Error.InvalidParameter; // 至多一个 "::"
        }

        const head_text = if (compress) |position| text[0..position] else text;
        const tail_text = if (compress) |position| text[position + 2 ..] else "";

        var count: usize = 0;
        var iterator = std.mem.splitScalar(u8, head_text, ':');
        while (iterator.next()) |part| {
            if (part.len == 0) {
                // 头部为空（"::xxx"）时允许一个空段。
                if (part.len == 0 and head_text.len == 0) break;
                return err.Error.InvalidParameter;
            }
            if (count >= 8) return err.Error.InvalidParameter;
            values[count] = try parseHexGroup(part);
            count += 1;
        }

        const head_count = count;
        count = 0;
        var tail_values: [8]u16 = undefined;
        var tail_iterator = std.mem.splitScalar(u8, tail_text, ':');
        while (tail_iterator.next()) |part| {
            if (part.len == 0) continue; // 尾部为空（"xxx::"）
            if (count >= 8) return err.Error.InvalidParameter;
            if (std.mem.indexOfScalar(u8, part, '.') != null) {
                // 末段 IPv4 嵌入占两个 group，且必须位于尾部末端。
                const v4 = try Ipv4Address.parse(part);
                tail_values[count] = (@as(u16, v4.octets[0]) << 8) | v4.octets[1];
                count += 1;
                if (count >= 8 or tail_iterator.next() != null) return err.Error.InvalidParameter;
                tail_values[count] = (@as(u16, v4.octets[2]) << 8) | v4.octets[3];
                count += 1;
            } else {
                tail_values[count] = try parseHexGroup(part);
                count += 1;
            }
        }

        if (compress == null) {
            // 无压缩：必须恰好 8 组。
            if (head_count != 8) return err.Error.InvalidParameter;
        } else {
            if (head_count + count > 8) return err.Error.InvalidParameter;
            var index: usize = 0;
            while (index < count) : (index += 1) {
                values[8 - count + index] = tail_values[index];
            }
        }
        return fromGroups(values);
    }

    fn parseHexGroup(part: []const u8) err.Error!u16 {
        if (part.len == 0 or part.len > 4) return err.Error.InvalidParameter;
        var value: u16 = 0;
        for (part) |byte| {
            const digit: u16 = switch (byte) {
                '0'...'9' => byte - '0',
                'a'...'f' => byte - 'a' + 10,
                'A'...'F' => byte - 'A' + 10,
                else => return err.Error.InvalidParameter,
            };
            value = value * 16 + digit;
        }
        return value;
    }

    /// 值相等。
    pub fn eql(self: Ipv6Address, other: Ipv6Address) bool {
        return std.mem.eql(u8, &self.octets, &other.octets);
    }
};

/// IPv4 或 IPv6 地址。
pub const IpAddress = union(enum) {
    v4: Ipv4Address,
    v6: Ipv6Address,

    /// 解析 IPv4 或 IPv6 文本。
    pub fn parse(text: []const u8) err.Error!IpAddress {
        if (std.mem.indexOfScalar(u8, text, ':') != null) {
            return .{ .v6 = try Ipv6Address.parse(text) };
        }
        return .{ .v4 = try Ipv4Address.parse(text) };
    }

    /// 文本（分配返回；IPv6 用 RFC 5952 压缩形态）。
    pub fn textAlloc(self: IpAddress, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try self.writeText(allocator, &out);
        return out.toOwnedSlice(allocator);
    }

    /// 追加 IP 文本；IPv6 使用 RFC 5952 压缩形态。
    pub fn writeText(
        self: IpAddress,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(u8),
    ) !void {
        switch (self) {
            .v4 => |address| {
                var buffer: [15]u8 = undefined;
                const text = std.fmt.bufPrint(
                    &buffer,
                    "{d}.{d}.{d}.{d}",
                    .{
                        address.octets[0],
                        address.octets[1],
                        address.octets[2],
                        address.octets[3],
                    },
                ) catch unreachable;
                try out.appendSlice(allocator, text);
            },
            .v6 => |address| try address.writeText(allocator, out),
        }
    }

    /// 是否 IPv4。
    pub fn isV4(self: IpAddress) bool {
        return self == .v4;
    }

    /// 值相等（家族不同即不等）。
    pub fn eql(self: IpAddress, other: IpAddress) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .v4 => |address| address.eql(other.v4),
            .v6 => |address| address.eql(other.v6),
        };
    }

    /// 全零地址（对照 Rust `UNSPECIFIED`，家族保持不变）。
    pub fn unspecified(self: IpAddress) IpAddress {
        return switch (self) {
            .v4 => .{ .v4 = Ipv4Address.unspecified() },
            .v6 => .{ .v6 = Ipv6Address.zero() },
        };
    }
};

test "ipv4_parse_and_format" {
    const allocator = std.testing.allocator;
    const address = try Ipv4Address.parse("192.168.1.10");
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 168, 1, 10 }, &address.octets);
    const text = try address.textAlloc(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("192.168.1.10", text);

    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Address.parse("1.2.3"));
    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Address.parse("1.2.3.4.5"));
    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Address.parse("1.2.3.256"));
    try std.testing.expectError(err.Error.InvalidParameter, Ipv4Address.parse("01.2.3.4"));
}

test "ipv6_parse_compressed_and_embedded_v4" {
    const allocator = std.testing.allocator;

    const short = try Ipv6Address.parse("2001:db8::1");
    const expected = Ipv6Address.fromGroups(.{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 });
    try std.testing.expect(short.eql(expected));
    const text = try short.textAlloc(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("2001:db8::1", text);

    const mapped = try Ipv6Address.parse("::ffff:1.2.3.4");
    const mapped_text = try mapped.textAlloc(allocator);
    defer allocator.free(mapped_text);
    try std.testing.expectEqualStrings("::ffff:1.2.3.4", mapped_text);

    const loopback = try Ipv6Address.parse("::1");
    try std.testing.expect(loopback.eql(Ipv6Address.localhost()));

    const full = try Ipv6Address.parse("2001:db8:0:0:0:0:0:1");
    try std.testing.expect(full.eql(expected));

    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Address.parse("1::2::3"));
    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Address.parse("1:2:3:4:5:6:7:8:9"));
    try std.testing.expectError(err.Error.InvalidParameter, Ipv6Address.parse("2001:db8::zzzz"));
}

test "ip_address_union_parse_and_eql" {
    const v4 = try IpAddress.parse("1.2.3.4");
    try std.testing.expect(v4.isV4());
    const same_v4 = try IpAddress.parse("1.2.3.4");
    try std.testing.expect(v4.eql(same_v4));
    const v6 = try IpAddress.parse("::1");
    try std.testing.expect(!v6.eql(v4));
    try std.testing.expect(!v6.isV4());
}

test "ipv4_u32_and_ipv6_u128_roundtrip" {
    const v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 });
    try std.testing.expectEqual(@as(u32, 0x01020304), v4.toU32());
    try std.testing.expect(v4.eql(Ipv4Address.fromU32(0x01020304)));

    const v6 = Ipv6Address.fromGroups(.{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 });
    const value = v6.toU128();
    try std.testing.expect(v6.eql(Ipv6Address.fromU128(value)));
}
