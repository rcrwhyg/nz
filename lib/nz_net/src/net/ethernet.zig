//! 6 字节 Ethernet 地址及其集合。
//!
//! 文本形态为冒号分隔十六进制（大小写不敏感）。集合支持列表、范围、`/prefix` 与 `%prefix`。

const std = @import("std");
const err = @import("../err.zig");

/// 6 字节 Ethernet 地址。
///
/// 文本输出为小写 `aa:bb:cc:dd:ee:ff` 形态（spec `eth_parse_colon`）。
pub const EthernetAddress = struct {
    octets: [6]u8,

    /// 从 6 字节构造。
    pub fn fromBytes(bytes: [6]u8) EthernetAddress {
        return .{ .octets = bytes };
    }

    /// 转为 `u64`（高 16 位为 0），便于范围与 prefix 运算。
    pub fn toU64(self: EthernetAddress) u64 {
        return (@as(u64, self.octets[0]) << 40) | (@as(u64, self.octets[1]) << 32) |
            (@as(u64, self.octets[2]) << 24) | (@as(u64, self.octets[3]) << 16) |
            (@as(u64, self.octets[4]) << 8) | self.octets[5];
    }

    /// 从 `u64` 低 48 位构造。
    pub fn fromU64(value: u64) EthernetAddress {
        return .{ .octets = .{
            @truncate(value >> 40),
            @truncate(value >> 32),
            @truncate(value >> 24),
            @truncate(value >> 16),
            @truncate(value >> 8),
            @truncate(value),
        } };
    }

    /// 追加小写冒号形态文本。
    pub fn writeText(self: EthernetAddress, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        var tmp: [17]u8 = undefined;
        const digits = "0123456789abcdef";
        for (0..6) |index| {
            tmp[index * 3] = digits[self.octets[index] >> 4];
            tmp[index * 3 + 1] = digits[self.octets[index] & 0x0F];
            if (index < 5) tmp[index * 3 + 2] = ':';
        }
        try out.appendSlice(allocator, &tmp);
    }

    /// 冒号形态文本（分配返回）。
    pub fn textAlloc(self: EthernetAddress, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try self.writeText(allocator, &out);
        return out.toOwnedSlice(allocator);
    }

    /// 值相等。
    pub fn eql(self: EthernetAddress, other: EthernetAddress) bool {
        return std.mem.eql(u8, &self.octets, &other.octets);
    }
};

/// 解析 `aa:bb:cc:dd:ee:ff`（大小写均可）。
pub fn parseEthernetAddress(text: []const u8) err.Error!EthernetAddress {
    var octets: [6]u8 = undefined;
    var index: usize = 0;
    var iterator = std.mem.splitScalar(u8, text, ':');
    while (iterator.next()) |part| {
        if (index >= 6) return err.Error.InvalidParameter; // 超过 6 段
        if (part.len == 0 or part.len > 2) return err.Error.InvalidParameter;
        var value: u8 = 0;
        for (part) |byte| {
            const digit: u8 = switch (byte) {
                '0'...'9' => byte - '0',
                'a'...'f' => byte - 'a' + 10,
                'A'...'F' => byte - 'A' + 10,
                else => return err.Error.InvalidParameter,
            };
            value = value * 16 + digit;
        }
        octets[index] = value;
        index += 1;
    }
    if (index != 6) return err.Error.InvalidParameter;
    return .{ .octets = octets };
}

const EthernetRange = struct { start: u64, end: u64 };

const EthernetInclude = union(enum) {
    all,
    single: EthernetAddress,
    range: EthernetRange,

    fn eql(self: EthernetInclude, other: EthernetInclude) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .all => true,
            .single => |address| address.eql(other.single),
            .range => |range| range.start == other.range.start and range.end == other.range.end,
        };
    }
};

/// Ethernet 地址集合。
pub const EthernetAddressSet = struct {
    includes: std.ArrayList(EthernetInclude) = .empty,
    excludes: std.ArrayList(EthernetAddress) = .empty,

    /// 解析集合文本（逗号分隔；`all`；`!` 排除）。
    ///
    /// 语法非法或 prefix 越界时返回 `err.Error.InvalidParameter`。
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) err.Error!EthernetAddressSet {
        var set = EthernetAddressSet{};
        errdefer set.deinit(allocator);
        var iterator = std.mem.splitScalar(u8, text, ',');
        while (iterator.next()) |raw_token| {
            const token = std.mem.trim(u8, raw_token, " \t");
            if (token.len == 0) continue;
            if (token[0] == '!') {
                const address = try parseEthernetAddress(std.mem.trim(u8, token[1..], " \t"));
                try set.excludes.append(allocator, address);
            } else if (std.ascii.eqlIgnoreCase(token, "all")) {
                try pushUniqueInclude(allocator, &set.includes, .all);
            } else {
                try pushIncludeToken(allocator, &set, token);
            }
        }
        return set;
    }

    /// 是否包含地址。
    pub fn contains(self: *const EthernetAddressSet, address: EthernetAddress) bool {
        for (self.excludes.items) |excluded| {
            if (excluded.eql(address)) return false;
        }
        const value = address.toU64();
        for (self.includes.items) |include| {
            switch (include) {
                .all => return true,
                .single => |item| if (item.eql(address)) return true,
                .range => |range| {
                    if (range.start <= value and value <= range.end) return true;
                },
            }
        }
        return false;
    }

    /// 按输入顺序展开有限集合（保留重复；`all` 返回参数错误）。
    pub fn expandPreservingOrder(
        self: *const EthernetAddressSet,
        allocator: std.mem.Allocator,
    ) err.Error![]EthernetAddress {
        var list: std.ArrayList(EthernetAddress) = .empty;
        errdefer list.deinit(allocator);
        for (self.includes.items) |include| {
            switch (include) {
                .all => return err.Error.InvalidParameter,
                .single => |address| list.append(allocator, address) catch
                    return err.Error.OutOfMemory,
                .range => |range| {
                    var value = range.start;
                    while (true) {
                        list.append(
                            allocator,
                            EthernetAddress.fromU64(value),
                        ) catch return err.Error.OutOfMemory;
                        if (value == range.end) break;
                        value += 1;
                    }
                },
            }
        }
        var write: usize = 0;
        for (list.items) |address| {
            if (!self.contains(address)) continue;
            list.items[write] = address;
            write += 1;
        }
        list.shrinkRetainingCapacity(write);
        return list.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
    }

    /// 加入条目；已存在则忽略。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn add(self: *EthernetAddressSet, allocator: std.mem.Allocator, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len == 0) return;
        if (trimmed[0] == '!') {
            const address = try parseEthernetAddress(std.mem.trim(u8, trimmed[1..], " \t"));
            self.excludes.append(allocator, address) catch return error.OutOfMemory;
            return;
        }
        if (std.ascii.eqlIgnoreCase(trimmed, "all")) {
            pushUniqueInclude(allocator, &self.includes, .all) catch return error.OutOfMemory;
            return;
        }
        pushIncludeToken(allocator, self, trimmed) catch |value| switch (value) {
            err.Error.InvalidParameter => return err.Error.InvalidParameter,
            else => return error.OutOfMemory,
        };
    }

    /// 删除条目；不存在则忽略。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn remove(self: *EthernetAddressSet, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len == 0 or trimmed[0] != '!') {
            // 空串与无 `!` 前缀的 token 走包含项删除路径。
        } else {
            const address = try parseEthernetAddress(std.mem.trim(u8, trimmed[1..], " \t"));
            var index: usize = 0;
            while (index < self.excludes.items.len) {
                if (self.excludes.items[index].eql(address)) {
                    _ = self.excludes.orderedRemove(index);
                } else {
                    index += 1;
                }
            }
            return;
        }
        if (std.ascii.eqlIgnoreCase(trimmed, "all")) {
            var index: usize = 0;
            while (index < self.includes.items.len) {
                if (self.includes.items[index] == .all) {
                    _ = self.includes.orderedRemove(index);
                } else {
                    index += 1;
                }
            }
            return;
        }
        const parsed = try parseEthernetInclude(trimmed);
        var index: usize = 0;
        while (index < self.includes.items.len) {
            if (self.includes.items[index].eql(parsed)) {
                _ = self.includes.orderedRemove(index);
            } else {
                index += 1;
            }
        }
    }

    /// 释放集合内存。
    pub fn deinit(self: *EthernetAddressSet, allocator: std.mem.Allocator) void {
        self.includes.deinit(allocator);
        self.excludes.deinit(allocator);
    }
};

fn pushUniqueInclude(
    allocator: std.mem.Allocator,
    includes: *std.ArrayList(EthernetInclude),
    include: EthernetInclude,
) !void {
    for (includes.items) |existing| {
        if (existing.eql(include)) return;
    }
    try includes.append(allocator, include);
}

fn pushIncludeToken(allocator: std.mem.Allocator, set: *EthernetAddressSet, token: []const u8) err.Error!void {
    const parsed = try parseEthernetInclude(token);
    pushUniqueInclude(allocator, &set.includes, parsed) catch return error.OutOfMemory;
}

fn parseEthernetInclude(token: []const u8) err.Error!EthernetInclude {
    const slash = std.mem.indexOfScalar(u8, token, '/');
    const percent = std.mem.indexOfScalar(u8, token, '%');
    if (percent != null or slash != null) {
        const separator = percent orelse slash.?;
        const exclude_ends = percent != null;
        const base = try parseEthernetAddress(std.mem.trim(u8, token[0..separator], " \t"));
        const prefix_text = std.mem.trim(u8, token[separator + 1 ..], " \t");
        const prefix = std.fmt.parseInt(u8, prefix_text, 10) catch return err.Error.InvalidParameter;
        if (prefix > 48) return err.Error.InvalidParameter;
        const range = prefixBounds(base.toU64(), prefix, exclude_ends);
        return .{ .range = range };
    }
    if (std.mem.indexOfScalar(u8, token, '-')) |dash| {
        const start = (try parseEthernetAddress(std.mem.trim(u8, token[0..dash], " \t"))).toU64();
        const end = (try parseEthernetAddress(std.mem.trim(u8, token[dash + 1 ..], " \t"))).toU64();
        if (start > end) return err.Error.InvalidParameter;
        return .{ .range = .{ .start = start, .end = end } };
    }
    return .{ .single = try parseEthernetAddress(token) };
}

fn prefixBounds(base: u64, prefix: u8, exclude_ends: bool) EthernetRange {
    const ADDRESS_BITS: u6 = 48;
    const host_bits: u6 = if (prefix >= 48) 0 else @intCast(48 - prefix);
    const host_mask: u64 = if (host_bits >= ADDRESS_BITS)
        std.math.maxInt(u64)
    else
        (@as(u64, 1) << host_bits) - 1;
    const network_mask = std.math.maxInt(u64) & ~host_mask;
    const network = base & network_mask;
    const broadcast = network | host_mask;
    if (exclude_ends and broadcast > network) {
        return .{ .start = network + 1, .end = broadcast - 1 };
    }
    return .{ .start = network, .end = broadcast };
}

test "eth_parse_colon" {
    const allocator = std.testing.allocator;
    const lower = try parseEthernetAddress("aa:bb:cc:dd:ee:ff");
    const upper = try parseEthernetAddress("AA:BB:CC:DD:EE:FF");
    try std.testing.expect(lower.eql(upper));
    const text = try lower.textAlloc(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("aa:bb:cc:dd:ee:ff", text);
}

test "eth_percent_excludes_ends" {
    const allocator = std.testing.allocator;
    var set = try EthernetAddressSet.parse(allocator, "a:b:c:d:e:0%40");
    defer set.deinit(allocator);
    const low = try parseEthernetAddress("a:b:c:d:e:00");
    const high = try parseEthernetAddress("a:b:c:d:e:ff");
    const mid = try parseEthernetAddress("a:b:c:d:e:01");
    try std.testing.expect(!set.contains(low));
    try std.testing.expect(!set.contains(high));
    try std.testing.expect(set.contains(mid));
}

test "eth_set_add_remove_and_range" {
    const allocator = std.testing.allocator;
    var set = try EthernetAddressSet.parse(allocator, "aa:bb:cc:dd:ee:00-aa:bb:cc:dd:ee:02");
    defer set.deinit(allocator);
    const inside = try parseEthernetAddress("aa:bb:cc:dd:ee:01");
    try std.testing.expect(set.contains(inside));
    try set.add(allocator, "aa:bb:cc:dd:ee:00-aa:bb:cc:dd:ee:02");
    try set.remove("aa:bb:cc:dd:ee:00-aa:bb:cc:dd:ee:02");
    try std.testing.expect(!set.contains(inside));
    try set.remove("!aa:bb:cc:dd:ee:ff");
}

test "eth_set_all_with_exclude" {
    const allocator = std.testing.allocator;
    var set = try EthernetAddressSet.parse(allocator, "all,!aa:bb:cc:dd:ee:ff");
    defer set.deinit(allocator);
    const excluded = try parseEthernetAddress("aa:bb:cc:dd:ee:ff");
    const included = try parseEthernetAddress("aa:bb:cc:dd:ee:00");
    try std.testing.expect(!set.contains(excluded));
    try std.testing.expect(set.contains(included));
}

test "eth_parse_and_prefix_errors" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, parseEthernetAddress("aa:bb:cc:dd:ee"));
    try std.testing.expectError(err.Error.InvalidParameter, parseEthernetAddress("gg:bb:cc:dd:ee:ff"));
    try std.testing.expectError(
        err.Error.InvalidParameter,
        EthernetAddressSet.parse(allocator, "aa:bb:cc:dd:ee:ff-aa:bb:cc:dd:ee:00"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        EthernetAddressSet.parse(allocator, "aa:bb:cc:dd:ee:ff/49"),
    );
    var slash = try EthernetAddressSet.parse(allocator, "aa:bb:cc:dd:ee:00/48");
    defer slash.deinit(allocator);
    const host = try parseEthernetAddress("aa:bb:cc:dd:ee:00");
    try std.testing.expect(slash.contains(host));
}

test "eth_add_all_and_remove_all" {
    const allocator = std.testing.allocator;
    var set = EthernetAddressSet{};
    defer set.deinit(allocator);
    try set.add(allocator, "all");
    try set.add(allocator, "all");
    try set.remove("all");
    const any = try parseEthernetAddress("aa:bb:cc:dd:ee:00");
    try std.testing.expect(!set.contains(any));
}

test "eth_slash_prefix_and_exclude_remove" {
    const allocator = std.testing.allocator;
    var set = try EthernetAddressSet.parse(allocator, "all,!aa:bb:cc:dd:ee:01");
    defer set.deinit(allocator);
    try set.remove("!aa:bb:cc:dd:ee:01");
    const now_included = try parseEthernetAddress("aa:bb:cc:dd:ee:01");
    try std.testing.expect(set.contains(now_included));

    var prefix_zero = try EthernetAddressSet.parse(allocator, "aa:bb:cc:dd:ee:ff/0");
    defer prefix_zero.deinit(allocator);
    const any_mac = try parseEthernetAddress("00:11:22:33:44:55");
    try std.testing.expect(prefix_zero.contains(any_mac));
}

test "eth_empty_octet_and_u64_roundtrip" {
    try std.testing.expectError(err.Error.InvalidParameter, parseEthernetAddress("aa:bb:cc:dd:ee:"));
    const address = try parseEthernetAddress("aa:bb:cc:dd:ee:ff");
    try std.testing.expect(address.eql(EthernetAddress.fromU64(address.toU64())));
}

test "eth_expand_preserving_order_keeps_duplicates_and_exclusions" {
    const allocator = std.testing.allocator;
    var set = try EthernetAddressSet.parse(
        allocator,
        "aa:bb:cc:dd:ee:02,aa:bb:cc:dd:ee:00-aa:bb:cc:dd:ee:01," ++
            "aa:bb:cc:dd:ee:00,!aa:bb:cc:dd:ee:01",
    );
    defer set.deinit(allocator);
    const values = try set.expandPreservingOrder(allocator);
    defer allocator.free(values);
    try std.testing.expectEqual(@as(usize, 3), values.len);
    try std.testing.expectEqual(@as(u8, 0x02), values[0].octets[5]);
    try std.testing.expectEqual(@as(u8, 0x00), values[1].octets[5]);
    try std.testing.expectEqual(@as(u8, 0x00), values[2].octets[5]);

    var all = try EthernetAddressSet.parse(allocator, "all");
    defer all.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        all.expandPreservingOrder(allocator),
    );
}
