//! IP 地址集合（IPv4 / IPv6）。
//!
//! 支持单地址、闭区间、`/prefix`、`%prefix`（去网络/广播端点）、逗号、`all`、`!` 排除。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("ip.zig");

const IpAddress = ip.IpAddress;
const Ipv4Address = ip.Ipv4Address;
const Ipv6Address = ip.Ipv6Address;

/// 范围键：家族优先（v4 < v6），同族按大端序数值比较（对齐 Rust derive Ord 语义）。
const IpRangeKey = struct {
    family_rank: u1,
    value: u128,

    fn fromAddress(address: IpAddress) IpRangeKey {
        return switch (address) {
            .v4 => |v4| .{ .family_rank = 0, .value = v4.toU32() },
            .v6 => |v6| .{ .family_rank = 1, .value = v6.toU128() },
        };
    }

    fn lessOrEqual(self: IpRangeKey, other: IpRangeKey) bool {
        if (self.family_rank != other.family_rank) return self.family_rank < other.family_rank;
        return self.value <= other.value;
    }
};

const IpInclude = union(enum) {
    all,
    single: IpAddress,
    range: struct { start: IpRangeKey, end: IpRangeKey },
    v4_cidr: struct { network: u32, broadcast: u32, exclude_endpoints: bool },
    v6_cidr: struct { network: u128, broadcast: u128, exclude_endpoints: bool },

    fn eql(self: IpInclude, other: IpInclude) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .all => true,
            .single => |address| address.eql(other.single),
            .range => |range| range.start.family_rank == other.range.start.family_rank and
                range.start.value == other.range.start.value and
                range.end.family_rank == other.range.end.family_rank and
                range.end.value == other.range.end.value,
            .v4_cidr => |cidr| cidr.network == other.v4_cidr.network and
                cidr.broadcast == other.v4_cidr.broadcast and
                cidr.exclude_endpoints == other.v4_cidr.exclude_endpoints,
            .v6_cidr => |cidr| cidr.network == other.v6_cidr.network and
                cidr.broadcast == other.v6_cidr.broadcast and
                cidr.exclude_endpoints == other.v6_cidr.exclude_endpoints,
        };
    }
};

/// IP 地址集合。
pub const IpAddressSet = struct {
    includes: std.ArrayList(IpInclude) = .empty,
    excludes: std.ArrayList(IpAddress) = .empty,

    /// 解析集合文本。
    ///
    /// 语法非法或 prefix 越界时返回 `err.Error.InvalidParameter`。
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) err.Error!IpAddressSet {
        var set = IpAddressSet{};
        errdefer set.deinit(allocator);
        var token_iterator = std.mem.splitScalar(u8, text, ',');
        while (token_iterator.next()) |raw_token| {
            const token = std.mem.trim(u8, raw_token, " \t");
            if (token.len == 0) continue;
            if (token[0] == '!') {
                const address = try parseIpAddress(std.mem.trim(u8, token[1..], " \t"));
                set.excludes.append(allocator, address) catch return error.OutOfMemory;
            } else if (std.ascii.eqlIgnoreCase(token, "all")) {
                if (!hasInclude(set.includes.items, .all)) {
                    set.includes.append(allocator, .all) catch return error.OutOfMemory;
                }
            } else {
                try pushIncludeToken(allocator, &set, token);
            }
        }
        return set;
    }

    /// 是否包含地址。
    pub fn contains(self: *const IpAddressSet, address: IpAddress) bool {
        for (self.excludes.items) |excluded| {
            if (excluded.eql(address)) return false;
        }
        for (self.includes.items) |include| {
            switch (include) {
                .all => return true,
                .single => |item| if (item.eql(address)) return true,
                .range => |range| {
                    const value = IpRangeKey.fromAddress(address);
                    if (range.start.lessOrEqual(value) and value.lessOrEqual(range.end)) return true;
                },
                .v4_cidr => |cidr| {
                    if (address == .v4) {
                        if (cidrContains(u32, cidr.network, cidr.broadcast, cidr.exclude_endpoints, address.v4.toU32())) return true;
                    }
                },
                .v6_cidr => |cidr| {
                    if (address == .v6) {
                        if (cidrContains(u128, cidr.network, cidr.broadcast, cidr.exclude_endpoints, address.v6.toU128())) return true;
                    }
                },
            }
        }
        return false;
    }

    /// 迭代有限展开（CIDR / 范围）；`all` 不枚举全空间。
    pub fn iterator(self: *const IpAddressSet) IpAddressSetIterator {
        return IpAddressSetIterator{ .set = self };
    }

    /// 展开（有限）集合为排序且去重的地址列表（对照 `IPS_SU`）。
    ///
    /// 家族顺序 v4 < v6，同族按数值升序；重叠范围与重复只保留一份。
    /// `all` 不枚举（与 [`iterator`] 同口径）。v6 大 CIDR 逐地址展开，
    /// 规模与原版 `netwib_ips_index` 一致，调用方注意内存。
    pub fn expandSortedUnique(self: *const IpAddressSet, allocator: std.mem.Allocator) err.Error![]IpAddress {
        var list: std.ArrayList(IpAddress) = .empty;
        errdefer list.deinit(allocator);
        var it = self.iterator();
        while (it.next()) |address| {
            list.append(allocator, address) catch return err.Error.OutOfMemory;
        }
        std.mem.sort(IpAddress, list.items, {}, addressLessThan);
        var write: usize = 0;
        for (list.items) |address| {
            if (write == 0 or !list.items[write - 1].eql(address)) {
                list.items[write] = address;
                write += 1;
            }
        }
        list.shrinkRetainingCapacity(write);
        return list.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
    }

    /// 按输入顺序展开有限集合（保留重复；`all` 返回参数错误）。
    pub fn expandPreservingOrder(self: *const IpAddressSet, allocator: std.mem.Allocator) err.Error![]IpAddress {
        var list: std.ArrayList(IpAddress) = .empty;
        errdefer list.deinit(allocator);
        for (self.includes.items) |include| {
            switch (include) {
                .all => return err.Error.InvalidParameter,
                .single => |address| list.append(allocator, address) catch
                    return err.Error.OutOfMemory,
                .range => |range| {
                    if (range.start.family_rank != range.end.family_rank) {
                        return err.Error.InvalidParameter;
                    }
                    if (range.start.family_rank == 0) {
                        var value: u32 = @truncate(range.start.value);
                        const end: u32 = @truncate(range.end.value);
                        while (true) {
                            list.append(allocator, .{
                                .v4 = Ipv4Address.fromU32(value),
                            }) catch return err.Error.OutOfMemory;
                            if (value == end) break;
                            value += 1;
                        }
                    } else {
                        var value: u128 = range.start.value;
                        while (true) {
                            list.append(allocator, .{
                                .v6 = Ipv6Address.fromU128(value),
                            }) catch return err.Error.OutOfMemory;
                            if (value == range.end.value) break;
                            value += 1;
                        }
                    }
                },
                .v4_cidr => |cidr| {
                    var value: u32 = cidr.network;
                    const last: u32 = cidr.broadcast;
                    while (true) {
                        if (!cidr.exclude_endpoints or
                            (value != cidr.network and value != cidr.broadcast))
                        {
                            list.append(allocator, .{
                                .v4 = Ipv4Address.fromU32(value),
                            }) catch return err.Error.OutOfMemory;
                        }
                        if (value == last) break;
                        value += 1;
                    }
                },
                .v6_cidr => |cidr| {
                    var value: u128 = cidr.network;
                    const last: u128 = cidr.broadcast;
                    while (true) {
                        if (!cidr.exclude_endpoints or
                            (value != cidr.network and value != cidr.broadcast))
                        {
                            list.append(allocator, .{
                                .v6 = Ipv6Address.fromU128(value),
                            }) catch return err.Error.OutOfMemory;
                        }
                        if (value == last) break;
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

    /// 规范化为按族与数值排序、合并重叠/相邻项并扣除排除项后的区间。
    ///
    /// 不展开 CIDR，因此适合大范围输出；v4 区间总是在 v6 区间之前。
    pub fn canonicalRanges(
        self: *const IpAddressSet,
        allocator: std.mem.Allocator,
    ) error{OutOfMemory}![]IpAddressRange {
        var v4_includes: std.ArrayList(NumericRange(u32)) = .empty;
        defer v4_includes.deinit(allocator);
        var v6_includes: std.ArrayList(NumericRange(u128)) = .empty;
        defer v6_includes.deinit(allocator);
        var v4_excludes: std.ArrayList(u32) = .empty;
        defer v4_excludes.deinit(allocator);
        var v6_excludes: std.ArrayList(u128) = .empty;
        defer v6_excludes.deinit(allocator);

        for (self.includes.items) |include| {
            switch (include) {
                .all => {
                    try v4_includes.append(allocator, .{
                        .start = 0,
                        .end = std.math.maxInt(u32),
                    });
                    try v6_includes.append(allocator, .{
                        .start = 0,
                        .end = std.math.maxInt(u128),
                    });
                },
                .single => |address| switch (address) {
                    .v4 => |v4| try v4_includes.append(allocator, .{
                        .start = v4.toU32(),
                        .end = v4.toU32(),
                    }),
                    .v6 => |v6| try v6_includes.append(allocator, .{
                        .start = v6.toU128(),
                        .end = v6.toU128(),
                    }),
                },
                .range => |range| {
                    if (range.start.family_rank == 0 and range.end.family_rank == 0) {
                        try v4_includes.append(allocator, .{
                            .start = @truncate(range.start.value),
                            .end = @truncate(range.end.value),
                        });
                    } else if (range.start.family_rank == 1) {
                        try v6_includes.append(allocator, .{
                            .start = range.start.value,
                            .end = range.end.value,
                        });
                    } else {
                        try v4_includes.append(allocator, .{
                            .start = @truncate(range.start.value),
                            .end = std.math.maxInt(u32),
                        });
                        try v6_includes.append(allocator, .{
                            .start = 0,
                            .end = range.end.value,
                        });
                    }
                },
                .v4_cidr => |cidr| {
                    if (cidr.exclude_endpoints and cidr.broadcast > cidr.network) {
                        if (cidr.broadcast > cidr.network + 1) {
                            try v4_includes.append(allocator, .{
                                .start = cidr.network + 1,
                                .end = cidr.broadcast - 1,
                            });
                        }
                    } else {
                        try v4_includes.append(allocator, .{
                            .start = cidr.network,
                            .end = cidr.broadcast,
                        });
                    }
                },
                .v6_cidr => |cidr| {
                    if (cidr.exclude_endpoints and cidr.broadcast > cidr.network) {
                        if (cidr.broadcast > cidr.network + 1) {
                            try v6_includes.append(allocator, .{
                                .start = cidr.network + 1,
                                .end = cidr.broadcast - 1,
                            });
                        }
                    } else {
                        try v6_includes.append(allocator, .{
                            .start = cidr.network,
                            .end = cidr.broadcast,
                        });
                    }
                },
            }
        }
        for (self.excludes.items) |address| switch (address) {
            .v4 => |v4| try v4_excludes.append(allocator, v4.toU32()),
            .v6 => |v6| try v6_excludes.append(allocator, v6.toU128()),
        };

        const normalized_v4 = try normalizeNumericRanges(
            allocator,
            u32,
            v4_includes.items,
            v4_excludes.items,
        );
        defer allocator.free(normalized_v4);
        const normalized_v6 = try normalizeNumericRanges(
            allocator,
            u128,
            v6_includes.items,
            v6_excludes.items,
        );
        defer allocator.free(normalized_v6);

        var ranges: std.ArrayList(IpAddressRange) = .empty;
        errdefer ranges.deinit(allocator);
        for (normalized_v4) |range| {
            try ranges.append(allocator, .{
                .start = .{ .v4 = Ipv4Address.fromU32(range.start) },
                .end = .{ .v4 = Ipv4Address.fromU32(range.end) },
            });
        }
        for (normalized_v6) |range| {
            try ranges.append(allocator, .{
                .start = .{ .v6 = Ipv6Address.fromU128(range.start) },
                .end = .{ .v6 = Ipv6Address.fromU128(range.end) },
            });
        }
        return ranges.toOwnedSlice(allocator);
    }

    /// 加入；重复忽略（spec `ip_add_duplicate_ok`）。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn add(self: *IpAddressSet, allocator: std.mem.Allocator, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len == 0) return;
        if (trimmed[0] == '!') {
            const address = try parseIpAddress(std.mem.trim(u8, trimmed[1..], " \t"));
            self.excludes.append(allocator, address) catch return error.OutOfMemory;
            return;
        }
        if (std.ascii.eqlIgnoreCase(trimmed, "all")) {
            if (!hasInclude(self.includes.items, .all)) {
                self.includes.append(allocator, .all) catch return error.OutOfMemory;
            }
            return;
        }
        const parsed = try parseIpInclude(trimmed);
        if (!hasInclude(self.includes.items, parsed)) {
            self.includes.append(allocator, parsed) catch return error.OutOfMemory;
        }
    }

    /// 删除；不存在忽略。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn remove(self: *IpAddressSet, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len > 0 and trimmed[0] == '!') {
            const address = try parseIpAddress(std.mem.trim(u8, trimmed[1..], " \t"));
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
        const parsed = try parseIpInclude(trimmed);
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
    pub fn deinit(self: *IpAddressSet, allocator: std.mem.Allocator) void {
        self.includes.deinit(allocator);
        self.excludes.deinit(allocator);
    }
};

/// 规范化后的同族闭区间。
pub const IpAddressRange = struct {
    start: IpAddress,
    end: IpAddress,
};

fn NumericRange(comptime Number: type) type {
    return struct {
        start: Number,
        end: Number,
    };
}

fn lessThanNumericRange(
    comptime Number: type,
) fn (void, NumericRange(Number), NumericRange(Number)) bool {
    return struct {
        fn order(
            _: void,
            left: NumericRange(Number),
            right: NumericRange(Number),
        ) bool {
            if (left.start != right.start) return left.start < right.start;
            return left.end < right.end;
        }
    }.order;
}

fn normalizeNumericRanges(
    allocator: std.mem.Allocator,
    comptime Number: type,
    input: []const NumericRange(Number),
    excluded_input: []const Number,
) error{OutOfMemory}![]NumericRange(Number) {
    if (input.len == 0) return allocator.alloc(NumericRange(Number), 0);

    const ranges = try allocator.dupe(NumericRange(Number), input);
    defer allocator.free(ranges);
    std.mem.sort(
        NumericRange(Number),
        ranges,
        {},
        lessThanNumericRange(Number),
    );
    var merged_count: usize = 0;
    for (ranges) |range| {
        if (merged_count == 0) {
            ranges[0] = range;
            merged_count = 1;
            continue;
        }
        const current = &ranges[merged_count - 1];
        if (range.start <= current.end +| 1) {
            if (range.end > current.end) current.end = range.end;
        } else {
            ranges[merged_count] = range;
            merged_count += 1;
        }
    }

    const excluded = try allocator.dupe(Number, excluded_input);
    defer allocator.free(excluded);
    std.mem.sort(Number, excluded, {}, std.sort.asc(Number));

    var output: std.ArrayList(NumericRange(Number)) = .empty;
    errdefer output.deinit(allocator);
    for (ranges[0..merged_count]) |range| {
        var cursor = range.start;
        var has_remaining = true;
        for (excluded) |excluded_value| {
            if (excluded_value < cursor) continue;
            if (excluded_value > range.end) break;
            if (excluded_value > cursor) {
                try output.append(allocator, .{
                    .start = cursor,
                    .end = excluded_value - 1,
                });
            }
            if (excluded_value == std.math.maxInt(Number)) {
                has_remaining = false;
                break;
            }
            cursor = excluded_value + 1;
            if (cursor > range.end) {
                has_remaining = false;
                break;
            }
        }
        if (has_remaining) {
            try output.append(allocator, .{ .start = cursor, .end = range.end });
        }
    }
    return output.toOwnedSlice(allocator);
}

/// 排序比较：家族 v4 < v6，同族按数值升序（与 `IpRangeKey` 同序）。
fn addressLessThan(_: void, left: IpAddress, right: IpAddress) bool {
    const left_key = IpRangeKey.fromAddress(left);
    const right_key = IpRangeKey.fromAddress(right);
    if (left_key.family_rank != right_key.family_rank) return left_key.family_rank < right_key.family_rank;
    return left_key.value < right_key.value;
}

fn hasInclude(includes: []const IpInclude, target: IpInclude) bool {
    for (includes) |include| {
        if (include.eql(target)) return true;
    }
    return false;
}

fn pushIncludeToken(allocator: std.mem.Allocator, set: *IpAddressSet, token: []const u8) err.Error!void {
    const parsed = try parseIpInclude(token);
    if (!hasInclude(set.includes.items, parsed)) {
        set.includes.append(allocator, parsed) catch return error.OutOfMemory;
    }
}

/// IP 集合迭代器（展开有限 include 项；支持 v4/v6 单值、范围和 CIDR）。
pub const IpAddressSetIterator = struct {
    set: *const IpAddressSet,
    include_index: usize = 0,
    current_v4: ?u32 = null,
    end_v4: ?u32 = null,
    current_v6: ?u128 = null,
    end_v6: ?u128 = null,

    /// 下一个包含的地址；耗尽返回 null。
    pub fn next(self: *IpAddressSetIterator) ?IpAddress {
        while (true) {
            if (self.current_v4 != null and self.end_v4 != null) {
                const current = self.current_v4.?;
                const end = self.end_v4.?;
                if (current <= end) {
                    const address = IpAddress{ .v4 = Ipv4Address.fromU32(current) };
                    if (current == end) {
                        self.current_v4 = null;
                        self.end_v4 = null;
                    } else {
                        self.current_v4 = current + 1;
                    }
                    if (self.set.contains(address)) return address;
                    continue;
                }
                self.current_v4 = null;
                self.end_v4 = null;
            }
            if (self.current_v6 != null and self.end_v6 != null) {
                const current = self.current_v6.?;
                const end = self.end_v6.?;
                if (current <= end) {
                    const address = IpAddress{ .v6 = Ipv6Address.fromU128(current) };
                    if (current == end) {
                        self.current_v6 = null;
                        self.end_v6 = null;
                    } else {
                        self.current_v6 = current + 1;
                    }
                    if (self.set.contains(address)) return address;
                    continue;
                }
                self.current_v6 = null;
                self.end_v6 = null;
            }

            if (self.include_index >= self.set.includes.items.len) return null;

            switch (self.set.includes.items[self.include_index]) {
                .single => |value| {
                    self.include_index += 1;
                    if (self.set.contains(value)) return value;
                },
                .range => |range| {
                    self.include_index += 1;
                    if (range.start.family_rank == 0 and range.end.family_rank == 0) {
                        self.current_v4 = @truncate(range.start.value);
                        self.end_v4 = @truncate(range.end.value);
                    } else if (range.start.family_rank == 1) {
                        self.current_v6 = range.start.value;
                        self.end_v6 = range.end.value;
                    }
                },
                .v4_cidr => |cidr| {
                    self.include_index += 1;
                    if (cidr.exclude_endpoints and cidr.broadcast > cidr.network) {
                        if (cidr.broadcast > cidr.network + 1) {
                            self.current_v4 = cidr.network + 1;
                            self.end_v4 = cidr.broadcast - 1;
                        }
                    } else {
                        self.current_v4 = cidr.network;
                        self.end_v4 = cidr.broadcast;
                    }
                },
                .v6_cidr => |cidr| {
                    self.include_index += 1;
                    if (cidr.exclude_endpoints and cidr.broadcast > cidr.network) {
                        if (cidr.broadcast > cidr.network + 1) {
                            self.current_v6 = cidr.network + 1;
                            self.end_v6 = cidr.broadcast - 1;
                        }
                    } else {
                        self.current_v6 = cidr.network;
                        self.end_v6 = cidr.broadcast;
                    }
                },
                .all => {
                    self.include_index += 1;
                },
            }
        }
    }
};

fn parseIpAddress(text: []const u8) err.Error!IpAddress {
    return IpAddress.parse(text) catch err.Error.InvalidParameter;
}

fn parseIpInclude(token: []const u8) err.Error!IpInclude {
    if (std.mem.indexOfScalar(u8, token, '%')) |position| {
        return parseCidr(token[0..position], token[position + 1 ..], true);
    }
    if (std.mem.indexOfScalar(u8, token, '/')) |position| {
        return parseCidr(token[0..position], token[position + 1 ..], false);
    }
    if (std.mem.indexOfScalar(u8, token, '-')) |position| {
        const start = IpRangeKey.fromAddress(
            try parseIpAddress(std.mem.trim(u8, token[0..position], " \t")),
        );
        const end = IpRangeKey.fromAddress(
            try parseIpAddress(std.mem.trim(u8, token[position + 1 ..], " \t")),
        );
        if (!start.lessOrEqual(end)) return err.Error.InvalidParameter; // start > end
        return .{ .range = .{ .start = start, .end = end } };
    }
    return .{ .single = try parseIpAddress(token) };
}

fn parseCidr(address_text: []const u8, prefix_text: []const u8, exclude_endpoints: bool) err.Error!IpInclude {
    const address = try parseIpWithShortForm(std.mem.trim(u8, address_text, " \t"));
    const trimmed_prefix = std.mem.trim(u8, prefix_text, " \t");
    switch (address) {
        .v4 => |v4| {
            const prefix = if (std.mem.indexOfScalar(u8, trimmed_prefix, '.') != null)
                try parseIpv4MaskPrefix(trimmed_prefix)
            else
                std.fmt.parseInt(u8, trimmed_prefix, 10) catch
                    return err.Error.InvalidParameter;
            if (prefix > 32) return err.Error.InvalidParameter;
            const base = normalizeIpv4Network(v4, prefix).toU32();
            const bounds = prefixBounds(u32, base, prefix);
            return .{ .v4_cidr = .{
                .network = bounds.network,
                .broadcast = bounds.broadcast,
                .exclude_endpoints = exclude_endpoints,
            } };
        },
        .v6 => |v6| {
            const prefix = std.fmt.parseInt(u8, trimmed_prefix, 10) catch
                return err.Error.InvalidParameter;
            if (prefix > 128) return err.Error.InvalidParameter;
            const base = normalizeIpv6Network(v6, prefix).toU128();
            const bounds = prefixBounds(u128, base, prefix);
            return .{ .v6_cidr = .{
                .network = bounds.network,
                .broadcast = bounds.broadcast,
                .exclude_endpoints = exclude_endpoints,
            } };
        },
    }
}

fn parseIpv4MaskPrefix(text: []const u8) err.Error!u8 {
    const address = try parseIpAddress(text);
    if (address != .v4) return err.Error.InvalidParameter;
    const mask = address.v4.toU32();
    const host_mask = ~mask;
    if ((host_mask & (host_mask +% 1)) != 0) return err.Error.InvalidParameter;
    return @intCast(@clz(~mask));
}

/// 解析可缺省末段的 IPv4 文本（如 `1.2.3/24` → `1.2.3.0/24`）。
fn parseIpWithShortForm(text: []const u8) err.Error!IpAddress {
    if (std.mem.indexOfScalar(u8, text, ':') != null) {
        return parseIpAddress(text);
    }
    var dot_count: usize = 0;
    for (text) |byte| {
        if (byte == '.') dot_count += 1;
    }
    if (dot_count == 2) {
        var padded_buf: [16]u8 = undefined; // 最长 3 段 v4 = 11 字节，加 ".0" 后仍够
        const padded = std.fmt.bufPrint(&padded_buf, "{s}.0", .{text}) catch
            return err.Error.InvalidParameter;
        return parseIpAddress(padded);
    }
    return parseIpAddress(text);
}

fn normalizeIpv4Network(address: Ipv4Address, prefix: u8) Ipv4Address {
    return Ipv4Address.fromU32(address.toU32() & ipv4Mask(prefix));
}

fn normalizeIpv6Network(address: Ipv6Address, prefix: u8) Ipv6Address {
    return Ipv6Address.fromU128(address.toU128() & ipv6Mask(prefix));
}

fn prefixBounds(comptime T: type, base: T, prefix: u8) struct { network: T, broadcast: T } {
    const mask = if (T == u32) ipv4Mask(prefix) else ipv6Mask(prefix);
    const network = base & mask;
    const broadcast = network | ~mask;
    return .{ .network = network, .broadcast = broadcast };
}

fn ipv4Mask(prefix: u8) u32 {
    if (prefix == 0) return 0;
    return ~@as(u32, 0) << @intCast(32 - prefix);
}

fn ipv6Mask(prefix: u8) u128 {
    if (prefix == 0) return 0;
    return ~@as(u128, 0) << @intCast(128 - prefix);
}

fn cidrContains(comptime T: type, network: T, broadcast: T, exclude_endpoints: bool, value: T) bool {
    if (value < network or value > broadcast) return false;
    if (exclude_endpoints and broadcast > network and (value == network or value == broadcast)) {
        return false;
    }
    return true;
}

/// 收集迭代器产物（测试与工具共用的辅助）。
pub fn collectAddresses(allocator: std.mem.Allocator, set: *const IpAddressSet) ![]IpAddress {
    var out: std.ArrayList(IpAddress) = .empty;
    errdefer out.deinit(allocator);
    var it = set.iterator();
    while (it.next()) |address| {
        try out.append(allocator, address);
    }
    return out.toOwnedSlice(allocator);
}

test "ip_parse_single_and_cidr" {
    const allocator = std.testing.allocator;
    var single = try IpAddressSet.parse(allocator, "1.2.3.4");
    defer single.deinit(allocator);
    try std.testing.expect(single.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) }));

    var cidr = try IpAddressSet.parse(allocator, "1.2.3.0/24");
    defer cidr.deinit(allocator);
    try std.testing.expect(cidr.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 0 }) }));
    try std.testing.expect(cidr.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 255 }) }));
    try std.testing.expect(!cidr.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 4, 0 }) }));
    const expanded = try collectAddresses(allocator, &cidr);
    defer allocator.free(expanded);
    try std.testing.expectEqual(@as(usize, 256), expanded.len);
}

test "ip_percent_excludes_ends" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3.0%24");
    defer set.deinit(allocator);
    try std.testing.expect(!set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 0 }) }));
    try std.testing.expect(!set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 255 }) }));
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 1 }) }));
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 254 }) }));
}

test "ip_list_all_not_and_comma" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "all,!1.2.3.4");
    defer set.deinit(allocator);
    try std.testing.expect(!set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) }));
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 5 }) }));
}

test "ip_add_duplicate_ok" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3.4");
    defer set.deinit(allocator);
    try set.add(allocator, "1.2.3.4");
    const expanded = try collectAddresses(allocator, &set);
    defer allocator.free(expanded);
    try std.testing.expectEqual(@as(usize, 1), expanded.len);
}

test "ip_short_form_three_octets" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3/24");
    defer set.deinit(allocator);
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 10 }) }));
}

test "ip_range_and_remove" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3.4-1.2.3.6");
    defer set.deinit(allocator);
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 5 }) }));
    try set.remove("1.2.3.4-1.2.3.6");
    try std.testing.expect(!set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 5 }) }));
}

test "ip_slash_vs_percent_on_network" {
    const allocator = std.testing.allocator;
    var slash = try IpAddressSet.parse(allocator, "10.0.0.0/24");
    defer slash.deinit(allocator);
    try std.testing.expect(slash.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 0 }) }));
    var percent = try IpAddressSet.parse(allocator, "10.0.0.0%24");
    defer percent.deinit(allocator);
    try std.testing.expect(!percent.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 0 }) }));
}

test "ip_add_exclude_and_empty_token" {
    const allocator = std.testing.allocator;
    var set = IpAddressSet{};
    defer set.deinit(allocator);
    try set.add(allocator, "");
    try set.add(allocator, "!1.2.3.4");
    try set.add(allocator, "1.2.3.5");
    try std.testing.expect(!set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) }));
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 5 }) }));
}

test "ip_ipv6_cidr_and_errors" {
    const allocator = std.testing.allocator;
    var v6 = try IpAddressSet.parse(allocator, "2001:db8::/32");
    defer v6.deinit(allocator);
    try std.testing.expect(v6.contains(.{ .v6 = Ipv6Address.fromGroups(.{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 }) }));
    try std.testing.expectError(err.Error.InvalidParameter, IpAddressSet.parse(allocator, "1.2.3.4/33"));
    try std.testing.expectError(err.Error.InvalidParameter, IpAddressSet.parse(allocator, "3.4.5.6-1.2.3.4"));
    var set = IpAddressSet{};
    defer set.deinit(allocator);
    try set.add(allocator, "all");
    try set.remove("all");
}

test "ip_v6_percent_excludes_endpoints" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "2001:db8::%126");
    defer set.deinit(allocator);
    try std.testing.expect(!set.contains(.{ .v6 = Ipv6Address.fromGroups(.{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 0 }) }));
    try std.testing.expect(set.contains(.{ .v6 = Ipv6Address.fromGroups(.{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 }) }));
}

test "ip_iterator_expands_v6_range_and_cidr" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(
        allocator,
        "2001:db8::1-2001:db8::3,2001:db8::10/126",
    );
    defer set.deinit(allocator);
    const expanded = try collectAddresses(allocator, &set);
    defer allocator.free(expanded);
    try std.testing.expectEqual(@as(usize, 7), expanded.len);
    try std.testing.expect(expanded[0].eql(try IpAddress.parse("2001:db8::1")));
    try std.testing.expect(expanded[2].eql(try IpAddress.parse("2001:db8::3")));
    try std.testing.expect(expanded[3].eql(try IpAddress.parse("2001:db8::10")));
    try std.testing.expect(expanded[6].eql(try IpAddress.parse("2001:db8::13")));
}

test "ip_iterator_terminates_at_max_address" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(
        allocator,
        "255.255.255.254-255.255.255.255,ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    );
    defer set.deinit(allocator);
    const expanded = try collectAddresses(allocator, &set);
    defer allocator.free(expanded);
    try std.testing.expectEqual(@as(usize, 4), expanded.len);
    try std.testing.expect(expanded[1].eql(try IpAddress.parse("255.255.255.255")));
    try std.testing.expect(expanded[3].eql(try IpAddress.parse(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    )));
}

test "ip_remove_exclude_and_invalid_parse" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "all,!1.2.3.4");
    defer set.deinit(allocator);
    try set.remove("!1.2.3.4");
    try std.testing.expect(set.contains(.{ .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 4 }) }));
    try std.testing.expectError(err.Error.InvalidParameter, IpAddressSet.parse(allocator, "not-an-ip"));
}

test "ip_expand_sorted_unique_orders_and_dedupes" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3.5,1.2.3.4,1.2.3.4-1.2.3.5,2001:db8::1,::1");
    defer set.deinit(allocator);
    const list = try set.expandSortedUnique(allocator);
    defer allocator.free(list);
    // v4 升序在前，v6 按数值升序在后；重叠范围与重复只保留一份。
    try std.testing.expectEqual(@as(usize, 4), list.len);
    try std.testing.expect(list[0].eql(try IpAddress.parse("1.2.3.4")));
    try std.testing.expect(list[1].eql(try IpAddress.parse("1.2.3.5")));
    try std.testing.expect(list[2].eql(try IpAddress.parse("::1")));
    try std.testing.expect(list[3].eql(try IpAddress.parse("2001:db8::1")));
}

test "ip_expand_sorted_unique_empty_and_single" {
    const allocator = std.testing.allocator;
    var empty = try IpAddressSet.parse(allocator, " ");
    defer empty.deinit(allocator);
    const empty_list = try empty.expandSortedUnique(allocator);
    defer allocator.free(empty_list);
    try std.testing.expectEqual(@as(usize, 0), empty_list.len);

    var single = try IpAddressSet.parse(allocator, "9.9.9.9");
    defer single.deinit(allocator);
    const single_list = try single.expandSortedUnique(allocator);
    defer allocator.free(single_list);
    try std.testing.expectEqual(@as(usize, 1), single_list.len);
    try std.testing.expect(single_list[0].eql(try IpAddress.parse("9.9.9.9")));
}

test "ip_v4_dotted_mask_parse" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(allocator, "1.2.3.0/255.255.255.0");
    defer set.deinit(allocator);
    try std.testing.expect(set.contains(.{
        .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 0 }),
    }));
    try std.testing.expect(set.contains(.{
        .v4 = Ipv4Address.fromBytes(.{ 1, 2, 3, 255 }),
    }));
    try std.testing.expect(!set.contains(.{
        .v4 = Ipv4Address.fromBytes(.{ 1, 2, 4, 0 }),
    }));
    try std.testing.expectError(
        err.Error.InvalidParameter,
        IpAddressSet.parse(allocator, "1.2.3.0/255.0.255.0"),
    );
}

test "ip_canonical_ranges_merge_and_exclude" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(
        allocator,
        "1.2.3.4-1.2.3.6,1.2.3.8,1.2.3.7,!1.2.3.5",
    );
    defer set.deinit(allocator);
    const ranges = try set.canonicalRanges(allocator);
    defer allocator.free(ranges);
    try std.testing.expectEqual(@as(usize, 2), ranges.len);
    try std.testing.expect(ranges[0].start.eql(try IpAddress.parse("1.2.3.4")));
    try std.testing.expect(ranges[0].end.eql(try IpAddress.parse("1.2.3.4")));
    try std.testing.expect(ranges[1].start.eql(try IpAddress.parse("1.2.3.6")));
    try std.testing.expect(ranges[1].end.eql(try IpAddress.parse("1.2.3.8")));
}

test "ip_canonical_ranges_ipv6_and_all" {
    const allocator = std.testing.allocator;
    var v6 = try IpAddressSet.parse(allocator, "2001:db8::/126");
    defer v6.deinit(allocator);
    const v6_ranges = try v6.canonicalRanges(allocator);
    defer allocator.free(v6_ranges);
    try std.testing.expectEqual(@as(usize, 1), v6_ranges.len);
    try std.testing.expect(v6_ranges[0].start.eql(try IpAddress.parse("2001:db8::")));
    try std.testing.expect(v6_ranges[0].end.eql(try IpAddress.parse("2001:db8::3")));

    var all = try IpAddressSet.parse(allocator, "all,!0.0.0.0");
    defer all.deinit(allocator);
    const all_ranges = try all.canonicalRanges(allocator);
    defer allocator.free(all_ranges);
    try std.testing.expectEqual(@as(usize, 2), all_ranges.len);
    try std.testing.expect(all_ranges[0].start.eql(try IpAddress.parse("0.0.0.1")));
    try std.testing.expect(all_ranges[0].end.eql(try IpAddress.parse("255.255.255.255")));
    try std.testing.expect(all_ranges[1].start.eql(try IpAddress.parse("::")));
    try std.testing.expect(all_ranges[1].end.eql(try IpAddress.parse(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    )));
}

test "ip_expand_preserving_order_keeps_duplicates_and_exclusions" {
    const allocator = std.testing.allocator;
    var set = try IpAddressSet.parse(
        allocator,
        "10.0.0.3,10.0.0.1-10.0.0.2,10.0.0.1,!10.0.0.2",
    );
    defer set.deinit(allocator);
    const values = try set.expandPreservingOrder(allocator);
    defer allocator.free(values);
    try std.testing.expectEqual(@as(usize, 3), values.len);
    try std.testing.expect(values[0].eql(try IpAddress.parse("10.0.0.3")));
    try std.testing.expect(values[1].eql(try IpAddress.parse("10.0.0.1")));
    try std.testing.expect(values[2].eql(try IpAddress.parse("10.0.0.1")));

    var all = try IpAddressSet.parse(allocator, "all");
    defer all.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        all.expandPreservingOrder(allocator),
    );
}
