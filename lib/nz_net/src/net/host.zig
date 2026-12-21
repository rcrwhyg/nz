//! 主机名解析能力（系统解析后端）与可控假后端。
//!
//! 对照 `netwib_ip_init_buf_best` 对主机名的解析需求，供 WHOIS 猜服务器等
//! TCP 客户端复用。真实后端只调用 Zig 标准库 `std.Io.net.HostName`，不引入
//! 第三方依赖；测试默认注入假解析器，不访问公网。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("ip.zig");

pub const IpAddress = ip.IpAddress;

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
};

/// 供测试和回放注入的假解析器：仅返回预置地址并记录最后一次查询。
pub const FakeHostResolver = struct {
    hostname: []const u8,
    address: IpAddress,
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

test "host_system_resolver_rejects_invalid_name" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const resolver = SystemHostResolver{ .io = threaded.io() };

    try std.testing.expectError(
        err.Error.InvalidParameter,
        resolver.resolveFirstIp("bad host name"),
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
