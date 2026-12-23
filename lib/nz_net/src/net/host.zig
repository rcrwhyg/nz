//! 主机名解析能力（系统解析后端）与可控假后端。
//!
//! 对照 `netwib_ip_init_buf_best` 对主机名的解析需求，供 WHOIS 猜服务器等
//! TCP 客户端复用。系统后端调用 Zig 标准库 `std.Io.net.HostName`；显式
//! nameserver 与反向解析复用 `pkt/dns` 编解码和 `net/sock`。测试通过假
//! 解析器与注入 DNS 查询器运行，不访问公网。

const std = @import("std");
const builtin = @import("builtin");
const err = @import("../err.zig");
const dns = @import("../pkt/dns.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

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

/// 一次反向解析得到的名称列表。
pub const ReverseResolution = struct {
    /// 分配器。
    allocator: std.mem.Allocator,
    /// 首个名称为主名，其余为别名/额外 PTR 名称。
    names: [][]u8,

    /// 释放全部名称。
    pub fn deinit(self: *ReverseResolution) void {
        for (self.names) |name| self.allocator.free(name);
        self.allocator.free(self.names);
        self.names = &.{};
    }
};

/// 注入式 DNS 查询函数：编码问题、发送并返回完整应答报文。
pub const DnsQuery = struct {
    /// 调用方上下文。
    context: *anyopaque,
    /// 查询名称、记录类型与超时；返回报文由调用方释放。
    queryFn: *const fn (
        context: *anyopaque,
        allocator: std.mem.Allocator,
        hostname_text: []const u8,
        record_type: dns.RecordType,
        timeout_ms: u32,
    ) err.Error![]u8,
};

/// 系统主机名解析器：返回解析结果中的第一个 IP。
///
/// IPv4 与 IPv6 均接受；结果顺序由操作系统 resolver / Zig 标准库决定。
/// 名称非法返回 `InvalidParameter`，解析失败或无地址返回 `NotAvailable`。
pub const SystemHostResolver = struct {
    io: std.Io,
    /// 显式 nameserver 路径与错误场景的分配器。
    allocator: std.mem.Allocator = std.heap.page_allocator,
    /// 非 null 时改用该 DNS server 直接查询 A/AAAA/PTR。
    dns_server: ?IpAddress = null,
    /// 显式 DNS server 端口。
    dns_port: u16 = 53,
    /// 显式 DNS 查询超时。
    dns_timeout_ms: u32 = 5_000,

    /// 解析 `hostname_text` 并返回首个地址。
    ///
    /// 对齐 `netwib_ip_init_buf_best` 的 HN4→HN6 顺序：IPv4 可用时优先返回
    /// IPv4；仅存在 IPv6 时才返回 IPv6。显式 `dns_server` 路径同样先查 A
    /// 再查 AAAA。
    pub fn resolveFirstIp(
        self: *const SystemHostResolver,
        hostname_text: []const u8,
    ) err.Error!IpAddress {
        if (self.dns_server) |server| {
            var resolved = try self.resolveAllAt(
                self.allocator,
                hostname_text,
                server,
                self.dns_port,
                self.dns_timeout_ms,
            );
            defer resolved.deinit(self.allocator);
            return resolved.addresses[0];
        }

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

        var first_ipv6: ?IpAddress = null;
        while (results.getOne(self.io)) |result| {
            switch (result) {
                .address => |std_address| {
                    const address = fromStdAddress(std_address);
                    switch (address) {
                        .v4 => {
                            future.cancel(self.io) catch |cancel_error| switch (cancel_error) {
                                error.Canceled => {},
                                else => return mapLookupError(cancel_error),
                            };
                            return address;
                        },
                        .v6 => if (first_ipv6 == null) {
                            first_ipv6 = address;
                        },
                    }
                },
                .canonical_name => {},
            }
        } else |queue_error| switch (queue_error) {
            error.Closed => {
                const await_result = future.await(self.io);
                if (await_result) |_| {} else |lookup_error| {
                    if (first_ipv6 == null) return mapLookupError(lookup_error);
                }
                return first_ipv6 orelse err.Error.NotAvailable;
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
        if (self.dns_server) |server| {
            return self.resolveAllAt(
                allocator,
                hostname_text,
                server,
                self.dns_port,
                self.dns_timeout_ms,
            );
        }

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

    /// 使用显式 DNS server 前向解析全部 IPv4/IPv6 地址。
    pub fn resolveAllAt(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
        hostname_text: []const u8,
        server: IpAddress,
        port: u16,
        timeout_ms: u32,
    ) err.Error!ResolvedHost {
        var context = UdpDnsQueryContext{
            .io = self.io,
            .server = server,
            .port = port,
        };
        return resolveAllWithDnsQuery(
            allocator,
            hostname_text,
            .{
                .context = &context,
                .queryFn = udpDnsQuery,
            },
            timeout_ms,
        );
    }

    /// 反向解析 IP 地址，返回主名与别名/额外 PTR 名称。
    pub fn resolveNames(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
        address: IpAddress,
    ) err.Error!ReverseResolution {
        if (self.dns_server) |server| {
            return self.resolveNamesAt(
                allocator,
                address,
                server,
                self.dns_port,
                self.dns_timeout_ms,
            );
        }

        if (try self.resolveNamesFromHostsFile(allocator, address)) |resolved| {
            return resolved;
        }
        if (builtin.os.tag == .windows) return err.Error.NotAvailable;

        const servers = try self.readNameServers(allocator);
        defer allocator.free(servers);
        for (servers) |server| {
            const resolved = self.resolveNamesAt(
                allocator,
                address,
                server,
                self.dns_port,
                self.dns_timeout_ms,
            ) catch |resolve_error| switch (resolve_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            return resolved;
        }
        return err.Error.NotAvailable;
    }

    /// 使用显式 DNS server 反向解析 IP。
    pub fn resolveNamesAt(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
        address: IpAddress,
        server: IpAddress,
        port: u16,
        timeout_ms: u32,
    ) err.Error!ReverseResolution {
        var context = UdpDnsQueryContext{
            .io = self.io,
            .server = server,
            .port = port,
        };
        return resolveNamesWithDnsQuery(
            allocator,
            address,
            .{
                .context = &context,
                .queryFn = udpDnsQuery,
            },
            timeout_ms,
        );
    }

    fn resolveNamesFromHostsFile(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
        address: IpAddress,
    ) err.Error!?ReverseResolution {
        const contents = std.Io.Dir.cwd().readFileAlloc(
            self.io,
            "/etc/hosts",
            allocator,
            .limited(1024 * 1024),
        ) catch |read_error| switch (read_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer allocator.free(contents);
        return parseHostsNames(allocator, contents, address);
    }

    fn readNameServers(
        self: *const SystemHostResolver,
        allocator: std.mem.Allocator,
    ) err.Error![]IpAddress {
        const contents = std.Io.Dir.cwd().readFileAlloc(
            self.io,
            "/etc/resolv.conf",
            allocator,
            .limited(1024 * 1024),
        ) catch |read_error| switch (read_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return allocator.alloc(IpAddress, 0) catch error.OutOfMemory,
        };
        defer allocator.free(contents);
        return parseResolvConfNameServers(allocator, contents);
    }
};

const UdpDnsQueryContext = struct {
    io: std.Io,
    server: IpAddress,
    port: u16,
};

fn udpDnsQuery(
    opaque_context: *anyopaque,
    allocator: std.mem.Allocator,
    hostname_text: []const u8,
    record_type: dns.RecordType,
    timeout_ms: u32,
) err.Error![]u8 {
    const context: *const UdpDnsQueryContext = @ptrCast(@alignCast(opaque_context));
    var id_bytes: [2]u8 = undefined;
    context.io.random(&id_bytes);
    var header = dns.DnsHeader.defaultQuestion(
        std.mem.readInt(u16, &id_bytes, .big),
    );
    header.recursion_desired = true;
    const question = try dns.encodeQuestion(allocator, .{
        .header = header,
        .name = hostname_text,
        .record_type = record_type,
        .record_class = .in,
    });
    defer allocator.free(question);

    const socket_info: sock.SockInfo = .{
        .socket_type = .udp_client,
        .init_mode = .real_easy,
        .remote_ip = context.server,
        .remote_port = context.port,
    };
    var udp = sock.openUdpClient(context.io, socket_info) catch |open_error|
        return mapDnsTransportError(open_error);
    defer udp.close();
    const response = dns.queryUdp(
        allocator,
        &udp,
        question,
        timeout_ms,
    ) catch |query_error| return mapDnsTransportError(query_error);
    const response_header = dns.DnsHeader.decode(response) catch {
        allocator.free(response);
        return err.Error.InvalidParameter;
    };
    if (!response_header.truncation) return response;
    allocator.free(response);

    var tcp = sock.openTcpClient(context.io, .{
        .socket_type = .tcp_client,
        .init_mode = .real_easy,
        .remote_ip = context.server,
        .remote_port = context.port,
    }) catch |open_error| return mapDnsTransportError(open_error);
    defer tcp.close();
    return dns.queryTcp(
        allocator,
        &tcp,
        question,
        timeout_ms,
    ) catch |query_error| return mapDnsTransportError(query_error);
}

fn mapDnsTransportError(value: anyerror) err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        else => error.NotAvailable,
    };
}

/// 通过注入 DNS 查询器前向解析全部 IPv4/IPv6 地址。
pub fn resolveAllWithDnsQuery(
    allocator: std.mem.Allocator,
    hostname_text: []const u8,
    query: DnsQuery,
    timeout_ms: u32,
) err.Error!ResolvedHost {
    _ = std.Io.net.HostName.init(hostname_text) catch
        return err.Error.InvalidParameter;

    var addresses: std.ArrayList(IpAddress) = .empty;
    errdefer addresses.deinit(allocator);
    var canonical_name: ?[]u8 = null;
    errdefer if (canonical_name) |name| allocator.free(name);

    const record_types = [_]dns.RecordType{ .a, .aaaa };
    for (record_types) |record_type| {
        const response = query.queryFn(
            query.context,
            allocator,
            hostname_text,
            record_type,
            timeout_ms,
        ) catch |query_error| switch (query_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer allocator.free(response);

        var decoded = dns.DecodedPacket.decode(allocator, response) catch
            continue;
        defer decoded.deinit();
        if (!decoded.header.is_response or
            decoded.header.response_code != 0)
        {
            continue;
        }

        for (decoded.answers.items) |record| {
            if (!record.record_class.eql(.in)) continue;
            switch (record.record_type) {
                .cname => {
                    var name_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
                    const expanded = std.Io.net.HostName.expand(
                        decoded.packet,
                        record.rdata_offset,
                        name_buffer[0..],
                    ) catch continue;
                    const expanded_name = expanded[1].bytes;
                    if (expanded_name.len == 0) continue;
                    const copied = allocator.dupe(
                        u8,
                        expanded_name,
                    ) catch return error.OutOfMemory;
                    if (canonical_name) |old| allocator.free(old);
                    canonical_name = copied;
                },
                .a => {
                    const rdata = decoded.rdata(record);
                    if (rdata.len != 4) continue;
                    try appendUniqueAddress(
                        allocator,
                        &addresses,
                        .{ .v4 = ip.Ipv4Address.fromBytes(rdata[0..4].*) },
                    );
                },
                .aaaa => {
                    const rdata = decoded.rdata(record);
                    if (rdata.len != 16) continue;
                    try appendUniqueAddress(
                        allocator,
                        &addresses,
                        .{ .v6 = ip.Ipv6Address.fromBytes(rdata[0..16].*) },
                    );
                },
                else => {},
            }
        }
    }
    if (addresses.items.len == 0) return err.Error.NotAvailable;
    return .{
        .addresses = addresses.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
        .canonical_name = canonical_name,
    };
}

/// 通过注入 DNS 查询器反向解析 IP 地址。
pub fn resolveNamesWithDnsQuery(
    allocator: std.mem.Allocator,
    address: IpAddress,
    query: DnsQuery,
    timeout_ms: u32,
) err.Error!ReverseResolution {
    const ptr_name = try dns.ptrNameFromIp(allocator, address);
    defer allocator.free(ptr_name);
    const response = query.queryFn(
        query.context,
        allocator,
        ptr_name,
        .ptr,
        timeout_ms,
    ) catch |query_error| switch (query_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotAvailable,
    };
    defer allocator.free(response);

    var decoded = dns.DecodedPacket.decode(
        allocator,
        response,
    ) catch return err.Error.NotAvailable;
    defer decoded.deinit();
    if (!decoded.header.is_response or
        decoded.header.response_code != 0)
    {
        return err.Error.NotAvailable;
    }

    var names: std.ArrayList([]u8) = .empty;
    errdefer {
        for (names.items) |name| allocator.free(name);
        names.deinit(allocator);
    }
    for (decoded.answers.items) |record| {
        if (!record.record_class.eql(.in) or
            !record.record_type.eql(.ptr))
        {
            continue;
        }
        var name_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
        const expanded = std.Io.net.HostName.expand(
            decoded.packet,
            record.rdata_offset,
            name_buffer[0..],
        ) catch continue;
        const name = expanded[1].bytes;
        if (name.len == 0 or containsName(names.items, name)) continue;
        const copied = allocator.dupe(u8, name) catch
            return err.Error.OutOfMemory;
        names.append(allocator, copied) catch {
            allocator.free(copied);
            return err.Error.OutOfMemory;
        };
    }
    if (names.items.len == 0) return err.Error.NotAvailable;
    return .{
        .allocator = allocator,
        .names = names.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
    };
}

fn appendUniqueAddress(
    allocator: std.mem.Allocator,
    addresses: *std.ArrayList(IpAddress),
    address: IpAddress,
) err.Error!void {
    for (addresses.items) |existing| {
        if (existing.eql(address)) return;
    }
    addresses.append(allocator, address) catch
        return err.Error.OutOfMemory;
}

fn containsName(names: []const []u8, candidate: []const u8) bool {
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(name, candidate)) return true;
    }
    return false;
}

fn parseHostsNames(
    allocator: std.mem.Allocator,
    contents: []const u8,
    address: IpAddress,
) err.Error!?ReverseResolution {
    var names: std.ArrayList([]u8) = .empty;
    errdefer {
        for (names.items) |name| allocator.free(name);
        names.deinit(allocator);
    }

    var lines = std.mem.splitScalar(u8, contents, '\n');
    while (lines.next()) |raw_line| {
        const comment = std.mem.indexOfScalar(u8, raw_line, '#') orelse
            raw_line.len;
        const line = raw_line[0..comment];
        var tokens = std.mem.tokenizeAny(u8, line, " \t\r");
        const address_text = tokens.next() orelse continue;
        const parsed_address = IpAddress.parse(address_text) catch continue;
        if (!parsed_address.eql(address)) continue;
        while (tokens.next()) |name| {
            if (name.len == 0 or containsName(names.items, name)) continue;
            const copied = allocator.dupe(u8, name) catch
                return err.Error.OutOfMemory;
            names.append(allocator, copied) catch {
                allocator.free(copied);
                return err.Error.OutOfMemory;
            };
        }
    }
    if (names.items.len == 0) return null;
    return .{
        .allocator = allocator,
        .names = names.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
    };
}

fn parseResolvConfNameServers(
    allocator: std.mem.Allocator,
    contents: []const u8,
) err.Error![]IpAddress {
    var servers: std.ArrayList(IpAddress) = .empty;
    errdefer servers.deinit(allocator);

    var lines = std.mem.splitScalar(u8, contents, '\n');
    while (lines.next()) |raw_line| {
        var comment = std.mem.indexOfScalar(u8, raw_line, '#') orelse
            raw_line.len;
        if (std.mem.indexOfScalar(u8, raw_line[0..comment], ';')) |semicolon| {
            comment = @min(comment, semicolon);
        }
        var tokens = std.mem.tokenizeAny(u8, raw_line[0..comment], " \t\r");
        const directive = tokens.next() orelse continue;
        if (!std.mem.eql(u8, directive, "nameserver")) continue;
        const server_text = tokens.next() orelse continue;
        const zone = std.mem.indexOfScalar(u8, server_text, '%') orelse
            server_text.len;
        const parsed = IpAddress.parse(server_text[0..zone]) catch continue;
        var duplicate = false;
        for (servers.items) |existing| {
            if (existing.eql(parsed)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            servers.append(allocator, parsed) catch
                return error.OutOfMemory;
        }
    }
    return servers.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// 供测试和回放注入的假解析器：仅返回预置地址并记录最后一次查询。
pub const FakeHostResolver = struct {
    hostname: []const u8,
    address: IpAddress,
    /// 除 `address` 外按序返回的追加地址。
    additional_addresses: []const IpAddress = &.{},
    /// 前向解析返回的规范名。
    canonical_name: ?[]const u8 = null,
    /// 反向解析可返回的地址；null 时使用主 `address`。
    reverse_address: ?IpAddress = null,
    /// 反向解析返回的主名与别名。
    reverse_names: []const []const u8 = &.{},
    last_hostname: ?[]const u8 = null,
    last_reverse_address: ?IpAddress = null,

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

    /// 返回预置反向名称列表并记录查询地址。
    pub fn resolveNames(
        self: *FakeHostResolver,
        allocator: std.mem.Allocator,
        address: IpAddress,
    ) err.Error!ReverseResolution {
        self.last_reverse_address = address;
        if (self.reverse_names.len == 0) return err.Error.NotAvailable;
        const expected = self.reverse_address orelse self.address;
        if (!expected.eql(address)) return err.Error.NotAvailable;
        const names = allocator.alloc(
            []u8,
            self.reverse_names.len,
        ) catch return err.Error.OutOfMemory;
        var initialized: usize = 0;
        errdefer {
            for (names[0..initialized]) |name| allocator.free(name);
            allocator.free(names);
        }
        for (self.reverse_names) |name| {
            names[initialized] = allocator.dupe(u8, name) catch
                return err.Error.OutOfMemory;
            initialized += 1;
        }
        return .{ .allocator = allocator, .names = names };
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
        .v4 => |value| try std.testing.expect(value.eql(.fromBytes(.{
            127, 0, 0, 1,
        }))),
        .v6 => return error.TestUnexpectedResult,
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

const TestDnsContext = struct {
    a_address: IpAddress,
    aaaa_address: IpAddress,
    ptr_hostname: []const u8,
    expected_ptr_name: []const u8,
    a_queries: usize = 0,
    aaaa_queries: usize = 0,
    ptr_queries: usize = 0,
};

fn testDnsQuery(
    opaque_context: *anyopaque,
    allocator: std.mem.Allocator,
    hostname_text: []const u8,
    record_type: dns.RecordType,
    timeout_ms: u32,
) err.Error![]u8 {
    _ = timeout_ms;
    const context: *TestDnsContext = @ptrCast(@alignCast(opaque_context));
    var header = dns.DnsHeader.defaultQuestion(0x4242);
    header.recursion_desired = true;
    const question = try dns.encodeQuestion(allocator, .{
        .header = header,
        .name = hostname_text,
        .record_type = record_type,
        .record_class = .in,
    });
    defer allocator.free(question);

    const answer_address: IpAddress = switch (record_type) {
        .a => blk: {
            context.a_queries += 1;
            break :blk context.a_address;
        },
        .aaaa => {
            context.aaaa_queries += 1;
            const ipv6 = switch (context.aaaa_address) {
                .v6 => |value| value,
                .v4 => return error.InvalidParameter,
            };
            return makeDnsAaaaResponse(allocator, question, ipv6);
        },
        .ptr => blk: {
            context.ptr_queries += 1;
            if (!std.mem.eql(
                u8,
                hostname_text,
                context.expected_ptr_name,
            )) {
                return error.NotAvailable;
            }
            break :blk context.a_address;
        },
        else => return error.NotAvailable,
    };
    const fixed = try dns.buildFixedAnswer(allocator, question, .{
        .hostname = context.ptr_hostname,
        .hostname_ip = answer_address,
        .authority_name_server = "ns.example.",
        .authority_name_server_ip = context.a_address,
        .ttl = 60,
        .ignore_unimplemented = false,
    });
    return switch (fixed) {
        .answer => |bytes| bytes,
        .ignored => error.NotAvailable,
    };
}

fn makeDnsAaaaResponse(
    allocator: std.mem.Allocator,
    question: []const u8,
    address: ip.Ipv6Address,
) err.Error![]u8 {
    if (question.len < dns.header_wire_len) return error.InvalidParameter;
    var response: std.ArrayList(u8) = .empty;
    errdefer response.deinit(allocator);
    response.appendSlice(allocator, question) catch
        return error.OutOfMemory;
    response.items[2] |= 0x80 | 0x04 | 0x01;
    response.items[3] |= 0x80;
    std.mem.writeInt(u16, response.items[6..8], 1, .big);
    response.appendSlice(allocator, &.{
        0xC0, 0x0C,
        0x00, 0x1C,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x3C,
        0x00, 0x10,
    }) catch return error.OutOfMemory;
    response.appendSlice(allocator, &address.octets) catch
        return error.OutOfMemory;
    return response.toOwnedSlice(allocator) catch error.OutOfMemory;
}

test "host_explicit_dns_forward_a_then_aaaa" {
    const allocator = std.testing.allocator;
    const ipv4 = try IpAddress.parse("192.0.2.43");
    const ipv6 = try IpAddress.parse("2001:db8::43");
    var context = TestDnsContext{
        .a_address = ipv4,
        .aaaa_address = ipv6,
        .ptr_hostname = "unused.example.",
        .expected_ptr_name = "",
    };
    var resolved = try resolveAllWithDnsQuery(
        allocator,
        "multi.example",
        .{ .context = &context, .queryFn = testDnsQuery },
        1_000,
    );
    defer resolved.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), resolved.addresses.len);
    try std.testing.expect(resolved.addresses[0].eql(ipv4));
    try std.testing.expect(resolved.addresses[1].eql(ipv6));
    try std.testing.expectEqual(@as(usize, 1), context.a_queries);
    try std.testing.expectEqual(@as(usize, 1), context.aaaa_queries);
    try std.testing.expectEqual(@as(usize, 0), context.ptr_queries);
}

test "host_explicit_dns_reverse_ptr" {
    const allocator = std.testing.allocator;
    const address = try IpAddress.parse("192.0.2.43");
    var context = TestDnsContext{
        .a_address = address,
        .aaaa_address = address,
        .ptr_hostname = "ptr.example.",
        .expected_ptr_name = "43.2.0.192.in-addr.arpa.",
    };
    var resolved = try resolveNamesWithDnsQuery(
        allocator,
        address,
        .{ .context = &context, .queryFn = testDnsQuery },
        1_000,
    );
    defer resolved.deinit();
    try std.testing.expectEqual(@as(usize, 1), resolved.names.len);
    try std.testing.expectEqualStrings("ptr.example", resolved.names[0]);
    try std.testing.expectEqual(@as(usize, 1), context.ptr_queries);
}

test "host_hosts_and_resolv_conf_parsers" {
    const allocator = std.testing.allocator;
    const address = try IpAddress.parse("192.0.2.43");
    const hosts_text =
        \\# comment
        \\127.0.0.1 localhost
        \\192.0.2.43 host.example alias.example # inline
        \\2001:db8::43 v6.example
    ;
    var resolved = (try parseHostsNames(
        allocator,
        hosts_text,
        address,
    )).?;
    defer resolved.deinit();
    try std.testing.expectEqual(@as(usize, 2), resolved.names.len);
    try std.testing.expectEqualStrings("host.example", resolved.names[0]);
    try std.testing.expectEqualStrings("alias.example", resolved.names[1]);

    const resolv_text =
        \\# generated
        \\nameserver 192.0.2.53
        \\nameserver 2001:db8::53%lo
        \\options edns0
        \\nameserver 192.0.2.53
    ;
    const servers = try parseResolvConfNameServers(allocator, resolv_text);
    defer allocator.free(servers);
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    const first_server = try IpAddress.parse("192.0.2.53");
    const second_server = try IpAddress.parse("2001:db8::53");
    try std.testing.expect(servers[0].eql(first_server));
    try std.testing.expect(servers[1].eql(second_server));

    const missing = try parseHostsNames(
        allocator,
        hosts_text,
        try IpAddress.parse("203.0.113.9"),
    );
    try std.testing.expect(missing == null);
}

test "host_fake_resolver_returns_reverse_names" {
    const allocator = std.testing.allocator;
    const address = try IpAddress.parse("192.0.2.43");
    var resolver = FakeHostResolver{
        .hostname = "multi.example",
        .address = address,
        .reverse_address = address,
        .reverse_names = &.{ "host.example", "alias.example" },
    };
    var resolved = try resolver.resolveNames(allocator, address);
    defer resolved.deinit();
    try std.testing.expectEqual(@as(usize, 2), resolved.names.len);
    try std.testing.expectEqualStrings("host.example", resolved.names[0]);
    try std.testing.expectEqualStrings("alias.example", resolved.names[1]);
    try std.testing.expect(resolver.last_reverse_address.?.eql(address));

    const other = try IpAddress.parse("203.0.113.9");
    try std.testing.expectError(
        err.Error.NotAvailable,
        resolver.resolveNames(allocator, other),
    );
}
