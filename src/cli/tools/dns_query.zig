//! 工具 102：向 DNS 服务器查询（dns-query）。
//!
//! 对照 `spec/netwox/dns/102.md`、`tools/000102.c` 与 `modules/dns/`：
//! 默认 UDP、可切 TCP；发送前与收到应答后均显示 DNS 报文；PTR 查询
//! 的 name 若为 IP 字面量则自动转换反向域名。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const dns_common = @import("dns_client_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Dns = nz_net.pkt.dns;

/// 工具 102 失败。
pub const DnsQueryError = dns_common.Error;

const Options = struct {
    client: dns_common.ClientOptions,
    name: []const u8,
    query_type: Dns.RecordType,
    query_class: Dns.RecordClass,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP/TCP DNS 客户端。
pub fn runDnsQuery(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options.client, failure);
            if (options.client.tcp) {
                var client = try dns_common.openTcp(
                    ctx,
                    options.client,
                    failure,
                );
                defer client.close();
                return execute(true, ctx, options, &client, failure);
            }
            var client = try dns_common.openUdp(
                ctx,
                options.client,
                failure,
            );
            defer client.close();
            return execute(false, ctx, options, &client, failure);
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runDnsQueryWithUdp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options.client, failure);
            return execute(false, ctx, options, client, failure);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runDnsQueryWithTcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options.client, failure);
            return execute(true, ctx, options, client, failure);
        },
    }
}

fn execute(
    comptime tcp: bool,
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    const question = try buildQuestion(ctx, options, failure);
    defer ctx.allocator.free(question);
    const question_text = formatPacket(ctx, question, failure) catch |e|
        return e;
    defer ctx.allocator.free(question_text);
    ctx.stdout.writeAll(question_text) catch {
        dns_common.setOperationFailure(failure, "DNS output");
        return error.Output;
    };

    const response = (if (tcp)
        Dns.queryTcp(
            ctx.allocator,
            client,
            question,
            options.client.timeout_ms,
        )
    else
        Dns.queryUdp(
            ctx.allocator,
            client,
            question,
            options.client.timeout_ms,
        )) catch |query_error| return dns_common.mapQueryError(
        query_error,
        "DNS query",
        failure,
    );
    defer ctx.allocator.free(response);

    const answer_text = try formatPacket(ctx, response, failure);
    defer ctx.allocator.free(answer_text);
    ctx.stdout.writeAll(answer_text) catch {
        dns_common.setOperationFailure(failure, "DNS output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        dns_common.setOperationFailure(failure, "DNS output");
        return error.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn buildQuestion(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    var converted_name: ?[]u8 = null;
    defer if (converted_name) |name| ctx.allocator.free(name);
    var query_name = options.name;
    if (options.query_type.eql(.ptr)) {
        if (IpAddress.parse(options.name)) |address| {
            converted_name = Dns.ptrNameFromIp(
                ctx.allocator,
                address,
            ) catch |ptr_error| switch (ptr_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    dns_common.setInvalid(
                        failure,
                        "name",
                        options.name,
                    );
                    return error.Parse;
                },
            };
            query_name = converted_name.?;
        } else |_| {}
    }
    return Dns.encodeQuestion(ctx.allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(transactionId(ctx)),
        .name = query_name,
        .record_type = options.query_type,
        .record_class = options.query_class,
    }) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            dns_common.setInvalid(failure, "name", query_name);
            return error.Parse;
        },
        else => {
            dns_common.setOperationFailure(failure, "DNS encode");
            return error.Protocol;
        },
    };
}

fn formatPacket(
    ctx: *RunCtx,
    packet: []const u8,
    failure: ?*Fail,
) DnsQueryError![]u8 {
    return Dns.formatPacket(ctx.allocator, packet) catch |format_error|
        switch (format_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                dns_common.setOperationFailure(failure, "DNS decode");
                return error.Protocol;
            },
        };
}

fn transactionId(ctx: *RunCtx) u16 {
    const nanoseconds = std.Io.Clock.Timestamp.now(
        ctx.io,
        .real,
    ).raw.nanoseconds;
    const signed: i128 = nanoseconds;
    const raw: u128 = @bitCast(signed);
    return @truncate(raw);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsQueryError!ParseOutcome {
    const schema = tool_schemas.tool102Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .client = try dns_common.parseClientOptions(
                    values,
                    failure,
                ),
                .name = values.getString('n').?,
                .query_type = Dns.parseRecordType(
                    values.getString('y') orelse "a",
                ),
                .query_class = Dns.parseRecordClass(
                    values.getString('c') orelse "in",
                ),
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(102).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        DNS server address (required)");
    try buf.writeAll("\n  -n|--name          name/address to query (required)");
    try buf.writeAll("\n  -y|--type          RR type (default: a)");
    try buf.writeAll("\n  -c|--class         RR class (default: in)");
    try buf.writeAll("\n  -u|--recurdesired  request recursion");
    try buf.writeAll("\n  -C|--tcp           use TCP instead of UDP");
    try buf.writeAll("\n  -p|--dst-port      destination port (default: 53)");
    try buf.writeAll("\n  -P|--src-port      source port (default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address");
    try buf.writeAll("\n  -d|--device        virtual client device");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet address");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet address");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (mixed)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (mixed)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 60000)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const test_transport = @import("dns_test_transport.zig");

fn makeAnswerTemplate(
    allocator: std.mem.Allocator,
    name: []const u8,
    query_type: Dns.RecordType,
    query_class: Dns.RecordClass,
    hostname: []const u8,
) ![]u8 {
    const question = try Dns.encodeQuestion(allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(0),
        .name = name,
        .record_type = query_type,
        .record_class = query_class,
    });
    defer allocator.free(question);
    const fixed = try Dns.buildFixedAnswer(allocator, question, .{
        .hostname = hostname,
        .hostname_ip = try IpAddress.parse("192.0.2.10"),
        .authority_name_server = "ns.example.com",
        .authority_name_server_ip = try IpAddress.parse("192.0.2.1"),
        .ttl = 10,
        .ignore_unimplemented = false,
    });
    return switch (fixed) {
        .answer => |packet| packet,
        .ignored => error.TestUnexpectedResult,
    };
}

// spec `t102_help_parses`
test "t102_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = &.{},
    };
    defer transport.deinit();
    const output = try runDnsQueryWithUdp(
        &t.ctx,
        &.{"--help"},
        &transport,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "dns-query") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--recurdesired") != null);
}

test "t102_default_udp_port_and_rr_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{
        "-i", "192.0.2.1",
        "-n", "www.example.com",
    }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 53), options.client.destination_port);
            try std.testing.expect(!options.client.tcp);
            try std.testing.expect(options.query_type.eql(.a));
            try std.testing.expect(options.query_class.eql(.in));
        },
    }
}

// spec `t102_sends_question_udp_default`
test "t102_sends_question_udp_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeAnswerTemplate(
        t.ctx.allocator,
        "www.example.com",
        .a,
        .in,
        "www.example.com",
    );
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsQueryWithUdp(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-n", "www.example.com" },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    var sent_question = try Dns.decodeQuestion(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer sent_question.deinit();
    try std.testing.expectEqualStrings("www.example.com.", sent_question.name);
    try std.testing.expect(sent_question.record_type.eql(.a));
    try std.testing.expect(sent_question.record_class.eql(.in));
    try std.testing.expect(!sent_question.header.recursion_desired);
    try std.testing.expect(std.mem.indexOf(
        u8,
        t.stdoutText(),
        "DNS_question",
    ) != null);
}

const RecordType = Dns.RecordType;
const RecordClass = Dns.RecordClass;

// spec `t102_tcp_when_flag_set`
test "t102_tcp_when_flag_set" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeAnswerTemplate(
        t.ctx.allocator,
        "www.example.com",
        .a,
        .in,
        "www.example.com",
    );
    var transport = test_transport.DynamicTcp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsQueryWithTcp(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-n", "www.example.com", "-C" },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    const framed = transport.sent.items[0];
    const length = std.mem.readInt(u16, framed[0..2], .big);
    try std.testing.expectEqual(framed.len - 2, length);
    var sent_question = try Dns.decodeQuestion(
        t.ctx.allocator,
        framed[2..],
    );
    defer sent_question.deinit();
    try std.testing.expectEqualStrings("www.example.com.", sent_question.name);
    try std.testing.expect(std.mem.indexOf(
        u8,
        t.stdoutText(),
        "DNS_answer",
    ) != null);
}

// spec `t102_ptr_auto_inaddrarpa`
test "t102_ptr_auto_inaddrarpa" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeAnswerTemplate(
        t.ctx.allocator,
        "1.2.0.192.in-addr.arpa.",
        .ptr,
        .in,
        "ptr.example.com",
    );
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsQueryWithUdp(
        &t.ctx,
        &.{
            "-i", "192.0.2.1",
            "-n", "192.0.2.1",
            "-y", "ptr",
        },
        &transport,
        null,
    );
    var sent_question = try Dns.decodeQuestion(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer sent_question.deinit();
    try std.testing.expectEqualStrings(
        "1.2.0.192.in-addr.arpa.",
        sent_question.name,
    );
    try std.testing.expect(sent_question.record_type.eql(.ptr));
}

// spec `t102_displays_answer_dump`
test "t102_displays_answer_dump" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeAnswerTemplate(
        t.ctx.allocator,
        "www.example.com",
        .a,
        .in,
        "www.example.com",
    );
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsQueryWithUdp(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-n", "www.example.com" },
        &transport,
        null,
    );
    const output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, output, "DNS_question") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "DNS_answer") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "192.0.2.10") != null);
}
