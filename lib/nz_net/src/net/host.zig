//! 主机名解析能力（系统解析后端）与可控假后端。
//!
//! 对照 `netwib_ip_init_buf_best` 对主机名的解析需求，供 WHOIS 猜服务器等
//! TCP 客户端复用。真实后端只调用 Zig 标准库 `std.Io.net.HostName`，不引入
//! 第三方依赖；测试默认注入假解析器，不访问公网。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("ip.zig");

pub const IpAddress = ip.IpAddress;

/// 一次前向解析得到的全部地址与可选规范名。
pub const ResolvedHost = struct {
    /// 按 resolver 返回顺序排列的全部 IPv4/IPv6 地址。
    addresses: []IpAddress,
    /// resolver 返回的 canonical name；未提供时为 null。
    canonical_name: ?[]u8 = null,

    /// 释放地址数组与规范名。
    pub fn deinit(self: *ResolvedHost, allocator: std.mem.Allocator) void {
        allocator.free(self.addresses);
        if (self.canonical_name) |name| allocator.free(name);
    }
};

/// 系统主机名解析器：返回解析结果中的第一个 IP。
///
/// IPv4 与 IPv6 均接受；结果顺序由操作系统 resolver / Zig 标准库决定。
/// 名称非法返回 `InvalidParameter`，解析失败或无地址返回 `NotAvailable`。
pub const SystemHostResolver = struct {
    io: std.Io,

    /// 解析 `hostname_text` 并返回首个地址。
    pub fn resolveFirstIp(
        self: *const SystemHostResolver,
        hostname_text: []const u8,
    ) err.Error!IpAddress {
        const host_name = std.Io.net.HostName.init(
            hostname_text,
        ) catch return err.Error.InvalidParameter;

        var result_buffer: [32]std.Io.net.HostName.LookupResult = undefined;
        var results: std.Io.Queue(
            std.Io.net.HostName.LookupResult,
        ) = .init(&result_buffer);
        var future = self.io.async(std.Io.net.HostName.lookup, .{
            host_name,
            self.io,
            &results,
            .{ .port = 0 },
        });

        while (results.getOne(self.io)) |result| {
            switch (result) {
                .address => |std_address| {
                    future.cancel(self.io) catch |cancel_error| switch (cancel_error) {
                        error.Canceled => {},
                        else => return mapLookupError(cancel_error),
                    };
                    return fromStdAddress(std_address);
                },
                .canonical_name => {},
            }
        } else |queue_error| switch (queue_error) {
            error.Closed => {
                future.await(self.io) catch |lookup_error|
                    return mapLookupError(lookup_error);
                return err.Error.NotAvailable;
            },
            error.Canceled => return err.Error.System,
        }
    }

    /// 解析 `hostname_text` 的全部地址及 canonical name。
    ///
    /// 调用方持有返回结果并负责 `ResolvedHost.deinit`。解析完成但没有地址时
    /// 返回 `NotAvailable`；结果不缓存，也不发起应用层连接。
    pub fn resolveAll(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
        hostname_text: []const u8,
    ) err.Error!ResolvedHost {
        const host_name = std.Io.net.HostName.init(
            hostname_text,
        ) catch return err.Error.InvalidParameter;

        var canonical_name_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
        var result_buffer: [32]std.Io.net.HostName.LookupResult = undefined;
        var results: std.Io.Queue(
            std.Io.net.HostName.LookupResult,
        ) = .init(&result_buffer);
        var future = self.io.async(std.Io.net.HostName.lookup, .{
            host_name,
            self.io,
            &results,
            .{
                .port = 0,
                .canonical_name_buffer = &canonical_name_buffer,
            },
        });
        var future_finished = false;
        defer if (!future_finished) future.cancel(self.io) catch {};

        var addresses: std.ArrayList(IpAddress) = .empty;
        errdefer addresses.deinit(allocator);
        var canonical_name: ?[]u8 = null;
        errdefer if (canonical_name) |name| allocator.free(name);

        while (results.getOne(self.io)) |result| {
            switch (result) {
                .address => |std_address| {
                    addresses.append(
                        allocator,
                        fromStdAddress(std_address),
                    ) catch return err.Error.OutOfMemory;
                },
                .canonical_name => |name| {
                    if (canonical_name == null) {
                        canonical_name = allocator.dupe(
                            u8,
                            name.bytes,
                        ) catch return err.Error.OutOfMemory;
                    }
                },
            }
        } else |queue_error| switch (queue_error) {
            error.Closed => {
                const await_result = future.await(self.io);
                future_finished = true;
                await_result catch |lookup_error|
                    return mapLookupError(lookup_error);
                if (addresses.items.len == 0) return err.Error.NotAvailable;
                return .{
                    .addresses = addresses.toOwnedSlice(
                        allocator,
                    ) catch return err.Error.OutOfMemory,
                    .canonical_name = canonical_name,
                };
            },
            error.Canceled => return err.Error.System,
        }
        return err.Error.System;
    }
};

/// 供测试和回放注入的假解析器：仅返回预置地址并记录最后一次查询。
pub const FakeHostResolver = struct {
    hostname: []const u8,
    address: IpAddress,
    /// 除 `address` 外按序返回的追加地址。
    additional_addresses: []const IpAddress = &.{},
    /// 前向解析返回的规范名。
    canonical_name: ?[]const u8 = null,
    last_hostname: ?[]const u8 = null,

    /// 解析预置主机名；其他名称返回 `NotAvailable`。
    pub fn resolveFirstIp(
        self: *FakeHostResolver,
        hostname_text: []const u8,
    ) err.Error!IpAddress {
        self.last_hostname = hostname_text;
        if (!std.mem.eql(u8, hostname_text, self.hostname)) {
            return err.Error.NotAvailable;
        }
        return self.address;
    }

    /// 返回预置主地址、追加地址与可选规范名。
    pub fn resolveAll(
        self: *FakeHostResolver,
        allocator: std.mem.Allocator,
        hostname_text: []const u8,
    ) err.Error!ResolvedHost {
        self.last_hostname = hostname_text;
        if (!std.mem.eql(u8, hostname_text, self.hostname)) {
            return err.Error.NotAvailable;
        }
        const addresses = allocator.alloc(
            IpAddress,
            1 + self.additional_addresses.len,
        ) catch return err.Error.OutOfMemory;
        errdefer allocator.free(addresses);
        addresses[0] = self.address;
        @memcpy(addresses[1..], self.additional_addresses);
        const canonical_name = if (self.canonical_name) |name|
            allocator.dupe(u8, name) catch return err.Error.OutOfMemory
        else
            null;
        return .{
            .addresses = addresses,
            .canonical_name = canonical_name,
        };
    }
};

fn fromStdAddress(address: std.Io.net.IpAddress) IpAddress {
    return switch (address) {
        .ip4 => |value| .{
            .v4 = ip.Ipv4Address.fromBytes(value.bytes),
        },
        .ip6 => |value| .{
            .v6 = ip.Ipv6Address.fromBytes(value.bytes),
        },
    };
}

fn mapLookupError(value: anyerror) err.Error {
    return switch (value) {
        error.UnknownHostName,
        error.ResolvConfParseFailed,
        error.InvalidDnsARecord,
        error.InvalidDnsAAAARecord,
        error.InvalidDnsCnameRecord,
        error.NameServerFailure,
        error.NoAddressReturned,
        error.DetectingNetworkConfigurationFailed,
        => error.NotAvailable,
        error.AddressFamilyUnsupported,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        error.SocketModeUnsupported,
        error.OptionUnsupported,
        => error.InvalidParameter,
        error.OutOfMemory => error.OutOfMemory,
        else => error.System,
    };
}

test "host_system_resolver_resolves_localhost" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const resolver = SystemHostResolver{ .io = threaded.io() };

    const address = try resolver.resolveFirstIp("localhost");
    switch (address) {
        .v4 => |value| {
            try std.testing.expect(value.eql(.fromBytes(.{
                127, 0, 0, 1,
            })));
        },
        .v6 => |value| {
            try std.testing.expect(value.eql(ip.Ipv6Address.localhost()));
        },
    }
}

test "host_system_resolver_collects_all_addresses_and_canonical_name" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const resolver = SystemHostResolver{ .io = threaded.io() };

    var resolved = try resolver.resolveAll(
        std.testing.allocator,
        "localhost",
    );
    defer resolved.deinit(std.testing.allocator);
    try std.testing.expect(resolved.addresses.len >= 1);
    for (resolved.addresses) |address| {
        switch (address) {
            .v4 => |value| try std.testing.expect(value.eql(.fromBytes(.{
                127, 0, 0, 1,
            }))),
            .v6 => |value| try std.testing.expect(value.eql(ip.Ipv6Address.localhost())),
        }
    }
    try std.testing.expect(resolved.canonical_name != null);
    try std.testing.expect(resolved.canonical_name.?.len > 0);
}

test "host_system_resolver_rejects_invalid_name" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const resolver = SystemHostResolver{ .io = threaded.io() };

    try std.testing.expectError(
        err.Error.InvalidParameter,
        resolver.resolveFirstIp("bad host name"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        resolver.resolveAll(std.testing.allocator, "bad host name"),
    );
}

test "host_fake_resolver_records_query_and_returns_mapping" {
    const expected = try IpAddress.parse("192.0.2.43");
    var resolver = FakeHostResolver{
        .hostname = "com.whois-servers.net",
        .address = expected,
    };

    const actual = try resolver.resolveFirstIp("com.whois-servers.net");
    try std.testing.expect(actual.eql(expected));
    try std.testing.expectEqualStrings(
        "com.whois-servers.net",
        resolver.last_hostname.?,
    );
    try std.testing.expectError(
        err.Error.NotAvailable,
        resolver.resolveFirstIp("unknown.example"),
    );
}

test "host_fake_resolver_returns_all_addresses_and_canonical_name" {
    const first = try IpAddress.parse("192.0.2.43");
    const second = try IpAddress.parse("2001:db8::43");
    var resolver = FakeHostResolver{
        .hostname = "multi.example",
        .address = first,
        .additional_addresses = &.{second},
        .canonical_name = "canonical.example",
    };

    var resolved = try resolver.resolveAll(
        std.testing.allocator,
        "multi.example",
    );
    defer resolved.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), resolved.addresses.len);
    try std.testing.expect(resolved.addresses[0].eql(first));
    try std.testing.expect(resolved.addresses[1].eql(second));
    try std.testing.expectEqualStrings(
        "canonical.example",
        resolved.canonical_name.?,
    );
    try std.testing.expectEqualStrings(
        "multi.example",
        resolver.last_hostname.?,
    );
    try std.testing.expectError(
        err.Error.NotAvailable,
        resolver.resolveAll(std.testing.allocator, "unknown.example"),
    );
}
