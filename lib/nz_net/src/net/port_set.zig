//! TCP/UDP 端口集合。
//!
//! 支持单值、`a-b` 闭区间、逗号、`all` 与 `!` 排除。

const std = @import("std");
const err = @import("../err.zig");

const PortInclude = union(enum) {
    all,
    single: u16,
    range: struct { start: u16, end: u16 },

    fn eql(self: PortInclude, other: PortInclude) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .all => true,
            .single => |value| value == other.single,
            .range => |range| range.start == other.range.start and range.end == other.range.end,
        };
    }
};

/// 端口集合（`u16`）。
pub const PortSet = struct {
    includes: std.ArrayList(PortInclude) = .empty,
    /// 排除表（实际规模小，线性扫描足够）。
    excludes: std.ArrayList(u16) = .empty,

    /// 解析集合文本。
    ///
    /// 语法非法或范围颠倒时返回 `err.Error.InvalidParameter`。
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) err.Error!PortSet {
        var set = PortSet{};
        errdefer set.deinit(allocator);
        var token_iterator = std.mem.splitScalar(u8, text, ',');
        while (token_iterator.next()) |raw_token| {
            const token = std.mem.trim(u8, raw_token, " \t");
            if (token.len == 0) continue;
            if (token[0] == '!') {
                const port = try parsePort(std.mem.trim(u8, token[1..], " \t"));
                set.excludes.append(allocator, port) catch return error.OutOfMemory;
            } else if (std.ascii.eqlIgnoreCase(token, "all")) {
                if (!hasIncludeAll(set.includes.items)) {
                    set.includes.append(allocator, .all) catch return error.OutOfMemory;
                }
            } else {
                try pushIncludeToken(allocator, &set, token);
            }
        }
        return set;
    }

    /// 是否包含端口。
    pub fn contains(self: *const PortSet, port: u16) bool {
        for (self.excludes.items) |excluded| {
            if (excluded == port) return false;
        }
        for (self.includes.items) |include| {
            switch (include) {
                .all => return true,
                .single => |value| if (value == port) return true,
                .range => |range| {
                    if (range.start <= port and port <= range.end) return true;
                },
            }
        }
        return false;
    }

    /// 迭代包含的端口（有限集合；`all` 不含排除时遍历 1..=65535）。
    pub fn iterator(self: *const PortSet) PortSetIterator {
        return PortSetIterator{ .set = self };
    }

    /// 加入；重复忽略。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn add(self: *PortSet, allocator: std.mem.Allocator, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len == 0) return;
        if (trimmed[0] == '!') {
            const port = try parsePort(std.mem.trim(u8, trimmed[1..], " \t"));
            self.excludes.append(allocator, port) catch return error.OutOfMemory;
            return;
        }
        if (std.ascii.eqlIgnoreCase(trimmed, "all")) {
            if (!hasIncludeAll(self.includes.items)) {
                self.includes.append(allocator, .all) catch return error.OutOfMemory;
            }
            return;
        }
        const parsed = try parsePortInclude(trimmed);
        if (!hasInclude(self.includes.items, parsed)) {
            self.includes.append(allocator, parsed) catch return error.OutOfMemory;
        }
    }

    /// 删除；不存在忽略。
    ///
    /// 解析失败时返回 `err.Error.InvalidParameter`。
    pub fn remove(self: *PortSet, token: []const u8) err.Error!void {
        const trimmed = std.mem.trim(u8, token, " \t");
        if (trimmed.len > 0 and trimmed[0] == '!') {
            const port = try parsePort(std.mem.trim(u8, trimmed[1..], " \t"));
            var index: usize = 0;
            while (index < self.excludes.items.len) {
                if (self.excludes.items[index] == port) {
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
        const parsed = try parsePortInclude(trimmed);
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
    pub fn deinit(self: *PortSet, allocator: std.mem.Allocator) void {
        self.includes.deinit(allocator);
        self.excludes.deinit(allocator);
    }
};

fn hasIncludeAll(includes: []const PortInclude) bool {
    for (includes) |include| {
        if (include == .all) return true;
    }
    return false;
}

fn hasInclude(includes: []const PortInclude, target: PortInclude) bool {
    for (includes) |include| {
        if (include.eql(target)) return true;
    }
    return false;
}

fn pushIncludeToken(allocator: std.mem.Allocator, set: *PortSet, token: []const u8) err.Error!void {
    const parsed = try parsePortInclude(token);
    if (!hasInclude(set.includes.items, parsed)) {
        set.includes.append(allocator, parsed) catch return error.OutOfMemory;
    }
}

/// 端口集合迭代器。
pub const PortSetIterator = struct {
    set: *const PortSet,
    include_index: usize = 0,
    current: u16 = 0,
    range_end: ?u16 = null,
    all_mode: bool = false,

    /// 下一个包含的端口；耗尽返回 null。
    pub fn next(self: *PortSetIterator) ?u16 {
        while (true) {
            if (self.all_mode) {
                while (self.current != 0) {
                    const port = self.current;
                    self.current = if (port == std.math.maxInt(u16)) 0 else port + 1;
                    if (self.set.contains(port)) return port;
                }
                return null;
            }

            if (self.range_end) |end| {
                if (self.current <= end) {
                    const port = self.current;
                    self.current += 1;
                    if (self.set.contains(port)) return port;
                    continue;
                }
                self.range_end = null;
            }

            if (self.include_index >= self.set.includes.items.len) return null;

            switch (self.set.includes.items[self.include_index]) {
                .all => {
                    self.include_index += 1;
                    self.all_mode = true;
                    self.current = 1;
                },
                .single => |value| {
                    self.include_index += 1;
                    if (self.set.contains(value)) return value;
                },
                .range => |range| {
                    self.include_index += 1;
                    self.current = range.start;
                    self.range_end = range.end;
                },
            }
        }
    }
};

fn parsePort(text: []const u8) err.Error!u16 {
    return std.fmt.parseInt(u16, text, 10) catch err.Error.InvalidParameter;
}

fn parsePortInclude(token: []const u8) err.Error!PortInclude {
    if (std.mem.indexOfScalar(u8, token, '-')) |dash| {
        const start = try parsePort(std.mem.trim(u8, token[0..dash], " \t"));
        const end = try parsePort(std.mem.trim(u8, token[dash + 1 ..], " \t"));
        if (start > end) return err.Error.InvalidParameter;
        return .{ .range = .{ .start = start, .end = end } };
    }
    return .{ .single = try parsePort(token) };
}

/// 收集迭代器产物（测试与工具共用的辅助）。
pub fn collectPorts(allocator: std.mem.Allocator, set: *const PortSet) ![]u16 {
    var out: std.ArrayList(u16) = .empty;
    errdefer out.deinit(allocator);
    var it = set.iterator();
    while (it.next()) |port| {
        try out.append(allocator, port);
    }
    return out.toOwnedSlice(allocator);
}

test "port_range_iter" {
    const allocator = std.testing.allocator;
    var set = try PortSet.parse(allocator, "80-82");
    defer set.deinit(allocator);
    const ports = try collectPorts(allocator, &set);
    defer allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 80, 81, 82 }, ports);
}

test "port_all_with_exclude" {
    const allocator = std.testing.allocator;
    var set = try PortSet.parse(allocator, "all,!80");
    defer set.deinit(allocator);
    try std.testing.expect(!set.contains(80));
    try std.testing.expect(set.contains(81));
}

test "port_add_duplicate_ok" {
    const allocator = std.testing.allocator;
    var set = try PortSet.parse(allocator, "80");
    defer set.deinit(allocator);
    try set.add(allocator, "80");
    const ports = try collectPorts(allocator, &set);
    defer allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &[_]u16{80}, ports);
}

test "port_remove_and_all_mode_iter" {
    const allocator = std.testing.allocator;
    var set = try PortSet.parse(allocator, "80,81");
    defer set.deinit(allocator);
    try set.remove("80");
    const ports = try collectPorts(allocator, &set);
    defer allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &[_]u16{81}, ports);

    var all = try PortSet.parse(allocator, "all,!2");
    defer all.deinit(allocator);
    var it = all.iterator();
    try std.testing.expectEqual(@as(?u16, 1), it.next());
    try std.testing.expectEqual(@as(?u16, 3), it.next());
    try std.testing.expectEqual(@as(?u16, 4), it.next());
}

test "port_invalid_range_errors" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, PortSet.parse(allocator, "90-80"));
}

test "port_add_all_remove_and_reparse" {
    const allocator = std.testing.allocator;
    var set = PortSet{};
    defer set.deinit(allocator);
    try set.add(allocator, "all");
    try set.add(allocator, "all");
    try set.remove("all");
    try set.add(allocator, "80-82");
    const ports = try collectPorts(allocator, &set);
    defer allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 80, 81, 82 }, ports);
}

test "port_remove_exclude" {
    const allocator = std.testing.allocator;
    var set = try PortSet.parse(allocator, "all,!80");
    defer set.deinit(allocator);
    try set.remove("!80");
    try std.testing.expect(set.contains(80));
}
