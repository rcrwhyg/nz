//! spoof sample 工具族的 IPv4 options（对照 `modules/ip4opts.c`）。

const std = @import("std");
const nz_net = @import("nz_net");

const Ipv4Address = nz_net.net.ip.Ipv4Address;

/// IPv4 options 最大长度。
pub const max_ipv4_options_len: usize = 40;

/// 栈上 IPv4 options 缓冲，供共享样本运行器持有。
pub const Ipv4Options = struct {
    /// 原始 options 字节。
    bytes: [max_ipv4_options_len]u8 = @splat(0),
    /// 有效字节数（0–40）。
    len: u8 = 0,

    /// 从静态字节构造；超过 40 字节返回 null。
    pub fn fromSlice(source: []const u8) ?Ipv4Options {
        if (source.len > max_ipv4_options_len) return null;
        var options = Ipv4Options{};
        @memcpy(options.bytes[0..source.len], source);
        options.len = @intCast(source.len);
        return options;
    }

    /// 返回有效 options 切片。
    pub fn slice(self: *const Ipv4Options) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// 3 个 NoOperation + END，共 4 字节（工具 43）。
pub const noop: []const u8 = &.{ 1, 1, 1, 0 };

const record_route_bytes: [40]u8 = blk: {
    var bytes: [40]u8 = @splat(0);
    // RR option: type 7, length 39, pointer 4, then 9 empty IPv4 slots.
    bytes[0] = 7;
    bytes[1] = 39;
    bytes[2] = 4;
    // Final byte remains END (0).
    break :blk bytes;
};

/// 满 40 字节的 Record Route 选项加 END（工具 44）。
pub const record_route: []const u8 = &record_route_bytes;

const timestamp_bytes: [40]u8 = blk: {
    var bytes: [40]u8 = @splat(0);
    // Timestamp option: type 68, length 40, pointer 5, overflow/flag 0.
    bytes[0] = 68;
    bytes[1] = 40;
    bytes[2] = 5;
    // Remaining 36 bytes are nine empty timestamp slots.
    break :blk bytes;
};

/// 满 40 字节、无 END 的 Timestamp 选项（工具 46）。
pub const timestamp: []const u8 = &timestamp_bytes;

const ip_timestamp_bytes: [36]u8 = blk: {
    var bytes: [36]u8 = @splat(0);
    // IP Timestamp option: type 68, length 36, pointer 5, flag IPTS (1).
    bytes[0] = 68;
    bytes[1] = 36;
    bytes[2] = 5;
    bytes[3] = 1;
    // Remaining 32 bytes are four zero IPv4/timestamp pairs.
    break :blk bytes;
};

/// 36 字节、无 END 的 IP Timestamp 选项（工具 47）。
pub const ip_timestamp: []const u8 = &ip_timestamp_bytes;

/// LSRR/SSRR 最多容纳的 IPv4 地址数。
pub const max_source_route_addresses: usize = 9;

/// IPS_U 展开后的 IPv4 地址列表（保持首次出现顺序）。
pub const SourceRouteAddresses = struct {
    /// 地址槽。
    addresses: [max_source_route_addresses]Ipv4Address = @splat(
        Ipv4Address.unspecified(),
    ),
    /// 有效地址数。
    count: u8 = 0,

    /// 返回有效地址切片。
    pub fn slice(self: *const SourceRouteAddresses) []const Ipv4Address {
        return self.addresses[0..self.count];
    }
};

/// LSRR 地址列表解析错误。
pub const ParseAddressListError = error{
    /// 文本非法或包含 IPv6 地址。
    Invalid,
    /// 地址数超过 9 个。
    TooMany,
} || error{OutOfMemory};

/// 按 IPS_U 语义解析 LSRR 地址列表。
///
/// 逗号、空格和 tab 都作为分隔符；保持输入顺序并按首次出现去重。
/// 范围/CIDR 按 include 顺序展开，IPv6 与 `all` 均拒绝，地址数最多 9 个。
pub fn parseSourceRouteAddresses(
    allocator: std.mem.Allocator,
    text: []const u8,
) ParseAddressListError!SourceRouteAddresses {
    var normalized: std.ArrayList(u8) = .empty;
    defer normalized.deinit(allocator);
    for (text) |byte| {
        const normalized_byte: u8 = if (byte == ' ' or byte == '\t' or byte == ',')
            ','
        else
            byte;
        normalized.append(allocator, normalized_byte) catch return error.OutOfMemory;
    }

    var tokens = std.mem.splitScalar(u8, normalized.items, ',');
    while (tokens.next()) |token| {
        if (std.ascii.eqlIgnoreCase(token, "all")) return error.TooMany;
    }

    var address_set = nz_net.net.ip_set.IpAddressSet.parse(
        allocator,
        normalized.items,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Invalid,
    };
    defer address_set.deinit(allocator);

    var result = SourceRouteAddresses{};
    var iterator = address_set.iterator();
    while (iterator.next()) |address| {
        switch (address) {
            .v4 => |ipv4| {
                if (result.count >= max_source_route_addresses) return error.TooMany;
                result.addresses[result.count] = ipv4;
                result.count += 1;
            },
            .v6 => return error.Invalid,
        }
    }
    return result;
}

/// 将最多 9 个 IPv4 地址编码为 LSRR 选项加 END。
///
/// LSRR 类型 131、长度 `3 + 4*n`、pointer 恒为 4；地址顺序原样保留。
/// 超过 9 个地址返回 null。
pub fn buildLooseSourceRoute(addresses: []const Ipv4Address) ?Ipv4Options {
    return buildSourceRoute(131, addresses);
}

/// 将最多 9 个 IPv4 地址编码为 SSRR 选项加 END。
///
/// SSRR 类型 137、长度 `3 + 4*n`、pointer 恒为 4；地址顺序原样保留。
/// 超过 9 个地址返回 null。
pub fn buildStrictSourceRoute(addresses: []const Ipv4Address) ?Ipv4Options {
    return buildSourceRoute(137, addresses);
}

fn buildSourceRoute(option_type: u8, addresses: []const Ipv4Address) ?Ipv4Options {
    if (addresses.len > max_source_route_addresses) return null;
    const option_len: u8 = @intCast(3 + addresses.len * 4);
    var options = Ipv4Options{};
    options.bytes[0] = option_type;
    options.bytes[1] = option_len;
    options.bytes[2] = 4;
    for (addresses, 0..) |address, index| {
        const offset = 3 + index * 4;
        @memcpy(options.bytes[offset..][0..4], &address.octets);
    }
    options.bytes[option_len] = 0;
    options.len = @intCast(4 + addresses.len * 4);
    return options;
}

/// 将一个 IPv4 地址编码为 12 字节 IP Prespecified Timestamp 选项。
///
/// 固定头 `44 0c 05 03`（type 68、length 12、pointer 5、flag IPPTS=3），
/// 后接目标 IPv4 与零时间戳，无 END。
pub fn buildIpPrespecifiedTimestamp(address: Ipv4Address) Ipv4Options {
    var options = Ipv4Options{};
    options.bytes[0] = 68;
    options.bytes[1] = 12;
    options.bytes[2] = 5;
    options.bytes[3] = 3;
    @memcpy(options.bytes[4..8], &address.octets);
    options.len = 12;
    return options;
}
