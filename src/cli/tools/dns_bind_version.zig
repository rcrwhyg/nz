//! 工具 103：探测 Bind DNS 服务版本（dns-bind-version）。
//!
//! 对照 `spec/netwox/dns/103.md`、`tools/000103.c` 与 `modules/dns/`：
//! 固定查询 `version.bind.` 的 TXT/CH 记录；仅匹配 DNS 事务 ID，
//! RCODE 非 OK 或无 TXT 应答时保持静默。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const dns_common = @import("dns_client_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Dns = nz_net.pkt.dns;

/// 工具 103 失败。
pub const DnsBindVersionError = dns_common.Error;

const ParseOutcome = union(enum) {
    help: bool,
    options: dns_common.ClientOptions,
};

/// 默认入口：真实 UDP/TCP Bind 版本探测。
pub fn runDnsBindVersion(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options, failure);
            if (options.tcp) {
                var client = try dns_common.openTcp(
                    ctx,
                    options,
                    failure,
                );
                defer client.close();
                return execute(true, ctx, options, &client, failure);
            }
            var client = try dns_common.openUdp(
                ctx,
                options,
                failure,
            );
            defer client.close();
            return execute(false, ctx, options, &client, failure);
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runDnsBindVersionWithUdp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options, failure);
            return execute(false, ctx, options, client, failure);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runDnsBindVersionWithTcp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try dns_common.ensureTransportSupported(options, failure);
            return execute(true, ctx, options, client, failure);
        },
    }
}

fn execute(
    comptime tcp: bool,
    ctx: *RunCtx,
    options: dns_common.ClientOptions,
    client: anytype,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    const question = try buildQuestion(ctx, failure);
    defer ctx.allocator.free(question);

    const response = (if (tcp)
        Dns.queryTcp(
            ctx.allocator,
            client,
            question,
            options.timeout_ms,
        )
    else
        Dns.queryUdp(
            ctx.allocator,
            client,
            question,
            options.timeout_ms,
        )) catch |query_error| return dns_common.mapQueryError(
        query_error,
        "DNS query",
        failure,
    );
    defer ctx.allocator.free(response);

    return displayResponse(ctx, response, failure);
}

fn buildQuestion(
    ctx: *RunCtx,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    return Dns.encodeQuestion(ctx.allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(transactionId(ctx)),
        .name = "version.bind.",
        .record_type = .txt,
        .record_class = .ch,
    }) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            dns_common.setOperationFailure(failure, "DNS encode");
            return error.Protocol;
        },
    };
}

fn displayResponse(
    ctx: *RunCtx,
    response: []const u8,
    failure: ?*Fail,
) DnsBindVersionError![]u8 {
    var decoded = Dns.DecodedPacket.decode(
        ctx.allocator,
        response,
    ) catch |decode_error| return mapProtocolError(
        decode_error,
        "DNS decode",
        failure,
    );
    defer decoded.deinit();

    if (decoded.header.response_code != 0) return emptyResult(ctx);

    for (decoded.answers.items) |record| {
        if (!record.record_type.eql(.txt)) continue;
        const text = Dns.decodeTxtRdata(
            ctx.allocator,
            decoded.rdata(record),
        ) catch |txt_error| return mapProtocolError(
            txt_error,
            "DNS TXT decode",
            failure,
        );
        defer ctx.allocator.free(text);
        ctx.stdout.writeAll(text) catch
            return outputFailure(failure);
        ctx.stdout.writeAll("\n") catch
            return outputFailure(failure);
        ctx.stdout.flush() catch
            return outputFailure(failure);
        return emptyResult(ctx);
    }
    return emptyResult(ctx);
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsBindVersionError!ParseOutcome {
    const schema = tool_schemas.tool103Schema();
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
    return switch (outcome) {
        .help => |help| .{ .help = help.include_advanced },
        .parsed => |*values| .{
            .options = try dns_common.parseClientOptions(values, failure),
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(103).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        DNS server address (required)");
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

fn transactionId(ctx: *RunCtx) u16 {
    const nanoseconds = std.Io.Clock.Timestamp.now(
        ctx.io,
        .real,
    ).raw.nanoseconds;
    const signed: i128 = nanoseconds;
    const raw: u128 = @bitCast(signed);
    return @truncate(raw);
}

fn mapProtocolError(
    value: nz_net.err.Error,
    operation: []const u8,
    failure: ?*Fail,
) DnsBindVersionError {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            dns_common.setOperationFailure(failure, operation);
            return error.Protocol;
        },
    };
}

fn outputFailure(failure: ?*Fail) DnsBindVersionError {
    dns_common.setOperationFailure(failure, "DNS output");
    return error.Output;
}

fn emptyResult(ctx: *RunCtx) DnsBindVersionError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

const harness = @import("../test_harness.zig");
const test_transport = @import("dns_test_transport.zig");

fn appendU16(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u16,
) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn makeTxtResponseTemplate(
    allocator: std.mem.Allocator,
    response_code: u4,
    txt: []const u8,
) ![]u8 {
    const question = try Dns.encodeQuestion(allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(0),
        .name = "version.bind.",
        .record_type = .txt,
        .record_class = .ch,
    });
    defer allocator.free(question);

    var rdata: std.ArrayList(u8) = .empty;
    defer rdata.deinit(allocator);
    var offset: usize = 0;
    while (offset < txt.len) {
        const chunk_length = @min(txt.len - offset, 255);
        try rdata.append(allocator, @intCast(chunk_length));
        try rdata.appendSlice(
            allocator,
            txt[offset .. offset + chunk_length],
        );
        offset += chunk_length;
    }
    if (txt.len == 0) try rdata.append(allocator, 0);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendU16(allocator, &out, 0);
    try out.append(allocator, 0x81);
    try out.append(allocator, @intCast(response_code));
    try appendU16(allocator, &out, 1);
    try appendU16(
        allocator,
        &out,
        if (response_code == 0) 1 else 0,
    );
    try appendU16(allocator, &out, 0);
    try appendU16(allocator, &out, 0);
    try out.appendSlice(allocator, question[12..]);

    if (response_code == 0) {
        try out.appendSlice(allocator, &.{ 0xc0, 0x0c });
        const txt_type: Dns.RecordType = .txt;
        const ch_class: Dns.RecordClass = .ch;
        try appendU16(allocator, &out, txt_type.asU16());
        try appendU16(allocator, &out, ch_class.asU16());
        try out.appendSlice(allocator, &.{ 0, 0, 0, 0 });
        try appendU16(allocator, &out, @intCast(rdata.items.len));
        try out.appendSlice(allocator, rdata.items);
    }
    return out.toOwnedSlice(allocator);
}

// spec `t103_help_parses`
test "t103_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = &.{},
    };
    defer transport.deinit();
    const output = try runDnsBindVersionWithUdp(
        &t.ctx,
        &.{"--help"},
        &transport,
        null,
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "dns-bind-version",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
}

// spec `t103_queries_version_bind_ch_txt`
test "t103_queries_version_bind_ch_txt" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeTxtResponseTemplate(
        t.ctx.allocator,
        0,
        "9.11.3",
    );
    defer t.ctx.allocator.free(template);
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsBindVersionWithUdp(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    var sent_question = try Dns.decodeQuestion(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer sent_question.deinit();
    try std.testing.expectEqualStrings(
        "version.bind.",
        sent_question.name,
    );
    try std.testing.expect(sent_question.record_type.eql(.txt));
    try std.testing.expect(sent_question.record_class.eql(.ch));
}

// spec `t103_prints_txt_answer`
test "t103_prints_txt_answer" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeTxtResponseTemplate(
        t.ctx.allocator,
        0,
        "9.11.3-1ubuntu1.18",
    );
    defer t.ctx.allocator.free(template);
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsBindVersionWithUdp(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        &transport,
        null,
    );
    try std.testing.expectEqualStrings(
        "9.11.3-1ubuntu1.18\n",
        t.stdoutText(),
    );
}

// spec `t103_silent_on_non_ok_rcode`
test "t103_silent_on_non_ok_rcode" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeTxtResponseTemplate(
        t.ctx.allocator,
        3,
        "",
    );
    defer t.ctx.allocator.free(template);
    var transport = test_transport.DynamicUdp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsBindVersionWithUdp(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

test "t103_tcp_when_flag_set" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const template = try makeTxtResponseTemplate(
        t.ctx.allocator,
        0,
        "Bind 9.18",
    );
    defer t.ctx.allocator.free(template);
    var transport = test_transport.DynamicTcp{
        .allocator = t.ctx.allocator,
        .response_template = template,
    };
    defer transport.deinit();
    _ = try runDnsBindVersionWithTcp(
        &t.ctx,
        &.{ "-i", "192.0.2.1", "-C" },
        &transport,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    const frame = transport.sent.items[0];
    const length = std.mem.readInt(u16, frame[0..2], .big);
    try std.testing.expectEqual(frame.len - 2, length);
    var sent_question = try Dns.decodeQuestion(
        t.ctx.allocator,
        frame[2..],
    );
    defer sent_question.deinit();
    try std.testing.expectEqualStrings(
        "version.bind.",
        sent_question.name,
    );
    try std.testing.expectEqualStrings("Bind 9.18\n", t.stdoutText());
}

test "t103_default_udp_port_and_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 53), options.destination_port);
            try std.testing.expect(!options.tcp);
            try std.testing.expectEqual(@as(u32, 60_000), options.timeout_ms);
        },
    }
}
