//! 工具 104：固定应答 DNS 服务端（dns-fixed）。
//!
//! 对照 `spec/netwox/dns/104.md` 与 `tools/000104.c`：UDP 多客户服务端
//! （缺省端口 53）接收 DNS 请求，A/NS/PTR/MX（QUERY + IN）用固定名称与
//! 地址构造应答；其他 opcode/class/type 返回 NOTIMP。收包和应答均以
//! array 文本显示，再按请求来源回写。测试注入假 UDP 服务端。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const Dns = nz_net.pkt.dns;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;

const default_dns_port: u16 = 53;

/// 工具 104 失败。
pub const DnsFixedError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开、接收或发送失败。
    Channel,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    hostname: []const u8,
    hostname_ip: IpAddress,
    authority_name_server: []const u8,
    authority_name_server_ip: IpAddress,
    ttl: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 多客户服务端。
pub fn runDnsFixed(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsFixedError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var server = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return DnsFixedError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP server");
                    return DnsFixedError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP server socket", null);
                    return DnsFixedError.Channel;
                },
            };
            defer server.close();
            try serve(ctx, options, &server, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

/// 注入 UDP 服务端运行（测试/回放）。
pub fn runDnsFixedWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    server: anytype,
    failure: ?*Fail,
) DnsFixedError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, server, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) DnsFixedError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return DnsFixedError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return DnsFixedError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_mulser,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsFixedError!ParseOutcome {
    const schema = tool_schemas.tool104Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DnsFixedError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const hostname = values.getString('h').?;
            const authority_name_server = values.getString('a').?;
            Dns.validateDomainName(hostname) catch {
                setInvalid(failure, "hostname", hostname);
                return DnsFixedError.Parse;
            };
            Dns.validateDomainName(authority_name_server) catch {
                setInvalid(failure, "authns", authority_name_server);
                return DnsFixedError.Parse;
            };

            const hostname_ip_text = values.getString('H').?;
            const hostname_ip = IpAddress.parse(hostname_ip_text) catch {
                setInvalid(failure, "hostnameip", hostname_ip_text);
                return DnsFixedError.Parse;
            };
            const authority_name_server_ip_text = values.getString('A').?;
            const authority_name_server_ip = IpAddress.parse(
                authority_name_server_ip_text,
            ) catch {
                setInvalid(failure, "authnsip", authority_name_server_ip_text);
                return DnsFixedError.Parse;
            };

            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_dns_port,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
                failure,
            );
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily = if (std.mem.eql(
                u8,
                iptype_text,
                "ip4",
            ))
                .ip4
            else if (std.mem.eql(u8, iptype_text, "ip6"))
                .ip6
            else {
                setInvalid(failure, "iptype", iptype_text);
                return DnsFixedError.Parse;
            };

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .hostname = hostname,
                .hostname_ip = hostname_ip,
                .authority_name_server = authority_name_server,
                .authority_name_server_ip = authority_name_server_ip,
                .ttl = values.getU32('T') orelse 10,
            } };
        },
    }
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    server: anytype,
    failure: ?*Fail,
) DnsFixedError!void {
    var buffer: [65536]u8 = undefined;
    while (true) {
        const received = server.receive(&buffer, 1000) catch |receive_error|
            switch (receive_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP receive");
                    return DnsFixedError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP receive");
                    return DnsFixedError.Channel;
                },
            };
        const datagram = received orelse {
            if (server.ended()) break;
            continue;
        };
        if (datagram.truncated) continue;
        try handleDatagram(ctx, options, server, datagram, failure);
    }
}

fn handleDatagram(
    ctx: *RunCtx,
    options: Options,
    server: anytype,
    datagram: client_socket.ReceivedDatagram,
    failure: ?*Fail,
) DnsFixedError!void {
    var question = Dns.decodeQuestion(
        ctx.allocator,
        datagram.data,
    ) catch |decode_error| switch (decode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    question.deinit();

    try displayPacket(ctx, datagram.data, failure);
    const built = Dns.buildFixedAnswer(ctx.allocator, datagram.data, .{
        .hostname = options.hostname,
        .hostname_ip = options.hostname_ip,
        .authority_name_server = options.authority_name_server,
        .authority_name_server_ip = options.authority_name_server_ip,
        .ttl = options.ttl,
        .ignore_unimplemented = false,
    }) catch |answer_error| switch (answer_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    switch (built) {
        .ignored => return,
        .answer => |answer| {
            defer ctx.allocator.free(answer);
            try displayPacket(ctx, answer, failure);
            server.sendTo(
                datagram.source,
                datagram.source_port,
                answer,
            ) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP send");
                    return DnsFixedError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP send");
                    return DnsFixedError.Channel;
                },
            };
        },
    }
}

fn displayPacket(
    ctx: *RunCtx,
    packet: []const u8,
    failure: ?*Fail,
) DnsFixedError!void {
    const text = Dns.formatPacket(ctx.allocator, packet) catch |format_error|
        switch (format_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
    defer ctx.allocator.free(text);
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return DnsFixedError.Output;
    };
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) DnsFixedError!u16 {
    if (!values.isset(key)) return default_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return DnsFixedError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) DnsFixedError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return DnsFixedError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) DnsFixedError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return DnsFixedError.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(104).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -P|--src-port      source/listen port (advanced, default: 53)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual server source Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    try buf.writeAll("\n  -h|--hostname      hostname for PTR/MX answers (required)");
    try buf.writeAll("\n  -H|--hostnameip    IP address returned for A queries (required)");
    try buf.writeAll("\n  -a|--authns        authoritative name server (required)");
    try buf.writeAll("\n  -A|--authnsip      authoritative name server IP (required)");
    try buf.writeAll("\n  -T|--ttl           ttl in seconds (advanced, default: 10)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;
const FakeUdpServer = client_socket.FakeUdpServer;

const required_arguments = [_][]const u8{
    "-h", "host.example",
    "-H", "203.0.113.10",
    "-a", "ns.example",
    "-A", "203.0.113.53",
};

fn buildQuery(
    allocator: std.mem.Allocator,
    id: u16,
    name: []const u8,
    record_type: Dns.RecordType,
    record_class: Dns.RecordClass,
) ![]u8 {
    return Dns.encodeQuestion(allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(id),
        .name = name,
        .record_type = record_type,
        .record_class = record_class,
    });
}

fn responseFrom(
    allocator: std.mem.Allocator,
    fake: *const FakeUdpServer,
) !Dns.DecodedPacket {
    return Dns.DecodedPacket.decode(
        allocator,
        fake.sent.items[0].payload,
    );
}

// spec `t104_help_parses`
test "t104_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runDnsFixedWith(&t.ctx, &.{"--help"}, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dns-fixed") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--src-port") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--hostnameip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--authnsip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ttl") != null);
}

// spec `t104_answer_a_uses_hostnameip`
test "t104_answer_a_uses_hostnameip" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const query = try buildQuery(
        t.ctx.allocator,
        0x1040,
        "www.example.com.",
        .a,
        .in,
    );
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40000,
        .payload = query,
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runDnsFixedWith(
        &t.ctx,
        &required_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqual(@as(u16, 40000), fake.sent.items[0].destination_port);

    var response = try responseFrom(t.ctx.allocator, &fake);
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 0x1040), response.header.id);
    try std.testing.expect(response.header.is_response);
    try std.testing.expect(response.answers.items[0].record_type.eql(.a));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 203, 0, 113, 10 },
        response.rdata(response.answers.items[0]),
    );
}

// spec `t104_answer_ptr_uses_hostname`
test "t104_answer_ptr_uses_hostname" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const query = try buildQuery(
        t.ctx.allocator,
        0x1041,
        "10.2.0.192.in-addr.arpa.",
        .ptr,
        .in,
    );
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40001,
        .payload = query,
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runDnsFixedWith(
        &t.ctx,
        &required_arguments,
        &fake,
        null,
    );
    var response = try responseFrom(t.ctx.allocator, &fake);
    defer response.deinit();
    try std.testing.expect(response.answers.items[0].record_type.eql(.ptr));
    const text = try Dns.formatPacket(
        t.ctx.allocator,
        fake.sent.items[0].payload,
    );
    defer t.ctx.allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "host.example.") != null);
}

// spec `t104_unimplemented_type_returns_notimp`
test "t104_unimplemented_type_returns_notimp" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const query = try buildQuery(
        t.ctx.allocator,
        0x1042,
        "example.com.",
        .txt,
        .in,
    );
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40002,
        .payload = query,
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runDnsFixedWith(
        &t.ctx,
        &required_arguments,
        &fake,
        null,
    );
    var response = try responseFrom(t.ctx.allocator, &fake);
    defer response.deinit();
    try std.testing.expectEqual(
        @as(u4, @backingInt(Dns.ResponseCode.unimplemented)),
        response.header.response_code,
    );
    try std.testing.expectEqual(@as(usize, 0), response.answers.items.len);
    try std.testing.expect(response.questions.items[0].record_type.eql(.txt));
}

// spec `t104_ttl_default_10`
test "t104_ttl_default_10" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const query = try buildQuery(
        t.ctx.allocator,
        0x1043,
        "www.example.com.",
        .a,
        .in,
    );
    const incoming = [_]FakeIncomingDatagram{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 40003,
        .payload = query,
    }};
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runDnsFixedWith(
        &t.ctx,
        &required_arguments,
        &fake,
        null,
    );
    var response = try responseFrom(t.ctx.allocator, &fake);
    defer response.deinit();
    try std.testing.expectEqual(@as(u32, 10), response.answers.items[0].ttl);
}

test "t104_ignores_malformed_and_displays_valid_packets" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const query = try buildQuery(
        t.ctx.allocator,
        0x1044,
        "www.example.com.",
        .a,
        .in,
    );
    const incoming = [_]FakeIncomingDatagram{
        .{
            .source = try IpAddress.parse("192.0.2.10"),
            .source_port = 1,
            .payload = &.{ 0, 1, 2 },
        },
        .{
            .source = try IpAddress.parse("192.0.2.10"),
            .source_port = 2,
            .payload = query,
        },
    };
    var fake = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer fake.deinit();

    _ = try runDnsFixedWith(
        &t.ctx,
        &required_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_question") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_answer") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "203.0.113.10") != null);
}

test "t104_server_options_and_unsupported_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &required_arguments,
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 53), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip4, options.address_family);
            try std.testing.expectEqual(@as(u32, 10), options.ttl);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.InitMode.real_easy, info.init_mode);
            try std.testing.expectEqual(client_socket.SocketType.udp_mulser, info.socket_type);
        },
    }

    const custom_args = [_][]const u8{
        "-h", "host.example",
        "-H", "203.0.113.10",
        "-a", "ns.example",
        "-A", "203.0.113.53",
        "-P", "1514",
        "-t", "ip6",
        "-I", "2001:db8::1",
        "-T", "42",
    };
    const custom = try parseOptions(&t.ctx, &custom_args, null);
    switch (custom) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 1514), options.source_port);
            try std.testing.expectEqual(AddressFamily.ip6, options.address_family);
            try std.testing.expectEqual(@as(u32, 42), options.ttl);
            const info = buildSockInfo(options);
            try std.testing.expectEqual(client_socket.InitMode.real, info.init_mode);
        },
    }

    var fake = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var failure: Fail = .none;
    const virtual_args = [_][]const u8{
        "-h", "host.example",
        "-H", "203.0.113.10",
        "-a", "ns.example",
        "-A", "203.0.113.53",
        "-d", "eth0",
    };
    try std.testing.expectError(
        DnsFixedError.NotImplemented,
        runDnsFixedWith(&t.ctx, &virtual_args, &fake, &failure),
    );
    const options_args = [_][]const u8{
        "-h", "host.example",
        "-H", "203.0.113.10",
        "-a", "ns.example",
        "-A", "203.0.113.53",
        "-o", "00",
    };
    try std.testing.expectError(
        DnsFixedError.NotImplemented,
        runDnsFixedWith(&t.ctx, &options_args, &fake, &failure),
    );
}
