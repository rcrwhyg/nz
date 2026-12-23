//! 工具 160：从起始 OID 循环发送 GETNEXTREQUEST 并逐行打印 varbind。
//!
//! 对照 `spec/netwox/snmp/160.md`、`tools/000160.c`：
//! v1 通过非零 error-status 结束，v2c 通过响应 OID 等于当前 OID 结束。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const snmp_common = @import("snmp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const asn1 = nz_net.dat.asn1;
const snmp = nz_net.net.snmp;

/// 工具 160 失败。
pub const SnmpWalkError = snmp_common.Error;

const Options = struct {
    client: snmp_common.ClientOptions,
    config: snmp.Config,
    oid: asn1.Oid,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,

    fn deinit(self: *ParseOutcome) void {
        switch (self.*) {
            .help => {},
            .options => |*options| options.oid.deinit(),
        }
    }
};

/// 默认入口：真实 UDP 客户端与协议会话。
pub fn runSnmpWalk(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SnmpWalkError![]u8 {
    var parsed = try parseOptions(ctx, tool_arguments, failure);
    defer parsed.deinit();
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try snmp_common.ensureTransportSupported(options.client, failure);
            var client = try snmp_common.openUdp(ctx, options.client, failure);
            defer client.close();
            return execute(ctx, options, &client, failure);
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runSnmpWalkWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SnmpWalkError![]u8 {
    var parsed = try parseOptions(ctx, tool_arguments, failure);
    defer parsed.deinit();
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try snmp_common.ensureTransportSupported(options.client, failure);
            return execute(ctx, options, client, failure);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SnmpWalkError!ParseOutcome {
    const schema = tool_schemas.tool160Schema();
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
            const client = try snmp_common.parseClientOptions(
                values,
                failure,
            );
            var config = try snmp_common.parseSnmpConfig(values, failure);
            config.display_writer = ctx.stdout;
            const oid_text = values.getString('q').?;
            const oid = asn1.Oid.parse(ctx.allocator, oid_text) catch |oid_error|
                switch (oid_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        snmp_common.setInvalid(failure, "oid", oid_text);
                        return error.Parse;
                    },
                };
            return .{ .options = .{
                .client = client,
                .config = config,
                .oid = oid,
            } };
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) SnmpWalkError![]u8 {
    var current_oid = try cloneOid(ctx.allocator, options.oid);
    defer current_oid.deinit();
    var session = snmp.Session(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        options.config,
    );
    while (true) {
        var step = (session.getNext(current_oid) catch |session_error|
            return mapSessionError(session_error, failure)) orelse break;
        defer step.deinit();
        const oid_text = step.oid.textAlloc(ctx.allocator) catch
            return error.OutOfMemory;
        defer ctx.allocator.free(oid_text);
        ctx.stdout.print(
            "{s}: {s}\n",
            .{ oid_text, step.value_text },
        ) catch {
            snmp_common.setOperationFailure(failure, "SNMP output");
            return error.Output;
        };
        const next_oid = try cloneOid(ctx.allocator, step.oid);
        current_oid.deinit();
        current_oid = next_oid;
    }
    ctx.stdout.flush() catch {
        snmp_common.setOperationFailure(failure, "SNMP output");
        return error.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn cloneOid(
    allocator: std.mem.Allocator,
    oid: asn1.Oid,
) SnmpWalkError!asn1.Oid {
    const arcs = allocator.dupe(u32, oid.arcs) catch
        return error.OutOfMemory;
    return .{
        .allocator = allocator,
        .arcs = arcs,
    };
}

fn mapSessionError(
    session_error: snmp.Error,
    failure: ?*Fail,
) SnmpWalkError {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            snmp_common.setNotImplemented(failure, "SNMP operation");
            return error.NotImplemented;
        },
        error.Channel, error.Timeout => {
            snmp_common.setOperationFailure(failure, "SNMP walk");
            return session_error;
        },
        error.Protocol, error.InvalidParameter => {
            snmp_common.setOperationFailure(failure, "SNMP reply");
            return error.Protocol;
        },
        error.Output => {
            snmp_common.setOperationFailure(failure, "SNMP output");
            return error.Output;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(160).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -q|--oid           starting object identifier (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 161)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -v|--version       SNMP version 1, 2 or 3 (advanced, default: 1)");
    try buf.writeAll("\n  -c|--community     SNMPv1/v2 community (advanced, default: public)");
    try buf.writeAll("\n  -m|--md5auth       SNMPv3 MD5 authentication (advanced, default: on)");
    try buf.writeAll("\n  -u|--username      SNMPv3 username (advanced)");
    try buf.writeAll("\n  -w|--password      SNMPv3 password (advanced)");
    try buf.writeAll("\n  -A|--authoritativeengineid  SNMPv3 authoritative engine ID (advanced)");
    try buf.writeAll("\n  -B|--authoritativeengineboots  SNMPv3 authoritative engine boots (advanced)");
    try buf.writeAll("\n  -M|--authoritativeenginetime   SNMPv3 authoritative engine time (advanced)");
    try buf.writeAll("\n  -C|--contextengineid  SNMPv3 context engine ID (advanced)");
    try buf.writeAll("\n  -N|--contextname      SNMPv3 context name (advanced)");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 10000)");
    try buf.writeAll("\n  -y|--display       display SNMP packets (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeUdpClient = nz_net.net.sock.FakeUdpClient;

const WalkReply = union(enum) {
    next: struct {
        oid: []const u8,
        value: snmp.Value,
    },
    same_oid: snmp.Value,
    error_status: i64,
};

const DynamicWalkUdp = struct {
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.IpAddress,
    replies: []const WalkReply,
    reply_index: usize = 0,
    sent: std.ArrayList([]u8) = .empty,
    timeout_requests: std.ArrayList(u32) = .empty,
    response: ?[]u8 = null,
    response_taken: bool = false,
    closed: bool = false,

    fn init(
        allocator: std.mem.Allocator,
        replies: []const WalkReply,
    ) DynamicWalkUdp {
        return .{
            .allocator = allocator,
            .source = nz_net.net.ip.IpAddress.parse(
                "192.0.2.1",
            ) catch unreachable,
            .replies = replies,
        };
    }

    fn deinit(self: *DynamicWalkUdp) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
        if (self.response) |payload| self.allocator.free(payload);
    }

    pub fn send(self: *DynamicWalkUdp, payload: []const u8) !void {
        if (self.closed) return error.InvalidParameter;
        const copy = self.allocator.dupe(u8, payload) catch
            return error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
        var request = try snmp.decodeMessage(self.allocator, payload);
        defer request.deinit();
        if (request.version == .v3 and request.varbinds.items.len == 0) {
            const response = try snmp.encodeResponseVarbinds(
                self.allocator,
                .{
                    .version = .v3,
                    .md5_auth = false,
                    .authoritative_engine_id = "engine01",
                    .authoritative_engine_boots = 7,
                    .authoritative_engine_time = 11,
                },
                request.request_id,
                0,
                0,
                &.{},
            );
            if (self.response) |old| self.allocator.free(old);
            self.response = response;
            self.response_taken = false;
            return;
        }
        if (self.reply_index >= self.replies.len) {
            return error.InvalidParameter;
        }
        const reply = self.replies[self.reply_index];
        self.reply_index += 1;
        if (request.varbinds.items.len != 1) return error.InvalidParameter;
        const request_varbind = request.varbinds.items[0];
        var parsed_oid: ?asn1.Oid = null;
        defer if (parsed_oid) |*oid| oid.deinit();
        var response_oid = request_varbind.oid;
        var response_value = snmp.Value{
            .tag = 0x05,
            .data = &.{},
        };
        var error_status: i64 = 0;
        switch (reply) {
            .next => |next_reply| {
                response_value = next_reply.value;
                parsed_oid = try asn1.Oid.parse(
                    self.allocator,
                    next_reply.oid,
                );
                response_oid = parsed_oid.?;
            },
            .same_oid => |value| response_value = value,
            .error_status => |status| error_status = status,
        }
        const response = if (request.version == .v3)
            try snmp.encodeResponse(
                self.allocator,
                .{
                    .version = .v3,
                    .username = "user",
                    .password = "secret",
                    .authoritative_engine_id = "engine01",
                    .authoritative_engine_boots = 7,
                    .authoritative_engine_time = 11,
                },
                request.request_id,
                error_status,
                0,
                response_oid,
                response_value,
            )
        else
            try makeResponse(
                self.allocator,
                request.version,
                request.community,
                request.request_id,
                error_status,
                response_oid,
                response_value,
            );
        if (self.response) |old| self.allocator.free(old);
        self.response = response;
        self.response_taken = false;
    }

    pub fn receive(
        self: *DynamicWalkUdp,
        buffer: []u8,
        timeout_ms: u32,
    ) !?nz_net.net.sock.ReceivedDatagram {
        if (self.closed) return error.InvalidParameter;
        self.timeout_requests.append(self.allocator, timeout_ms) catch
            return error.OutOfMemory;
        if (self.response_taken) return null;
        const payload = self.response orelse return null;
        self.response_taken = true;
        const length = @min(buffer.len, payload.len);
        @memcpy(buffer[0..length], payload[0..length]);
        return .{
            .data = buffer[0..length],
            .source = self.source,
            .source_port = 161,
            .truncated = payload.len > buffer.len,
        };
    }

    pub fn close(self: *DynamicWalkUdp) void {
        self.closed = true;
    }
};

fn makeResponse(
    allocator: std.mem.Allocator,
    version: snmp.Version,
    community: []const u8,
    request_id: i64,
    error_status: i64,
    oid: asn1.Oid,
    value: snmp.Value,
) ![]u8 {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try asn1.appendOid(allocator, &varbind, oid);
    try asn1.appendTlv(allocator, &varbind, value.tag, value.data);
    var varbind_tlv: std.ArrayList(u8) = .empty;
    defer varbind_tlv.deinit(allocator);
    try asn1.appendTlv(allocator, &varbind_tlv, 0x30, varbind.items);
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try asn1.appendTlv(allocator, &varlist, 0x30, varbind_tlv.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try asn1.appendSigned(allocator, &pdu, 0x02, request_id);
    try asn1.appendSigned(allocator, &pdu, 0x02, error_status);
    try asn1.appendSigned(allocator, &pdu, 0x02, 0);
    pdu.appendSlice(allocator, varlist.items) catch
        return error.OutOfMemory;

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try asn1.appendSigned(
        allocator,
        &content,
        0x02,
        version.wireValue(),
    );
    try asn1.appendOctetString(allocator, &content, community);
    try asn1.appendTlv(allocator, &content, 0xA2, pdu.items);
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try asn1.appendTlv(allocator, &packet, 0x30, content.items);
    return packet.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn expectGetNextRequest(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    version: snmp.Version,
    expected_oid_text: []const u8,
) !void {
    var request = try snmp.decodeMessage(allocator, bytes);
    defer request.deinit();
    try std.testing.expectEqual(version, request.version);
    try std.testing.expectEqual(
        snmp.PduType.get_next_request,
        request.pdu_type,
    );
    try std.testing.expectEqual(@as(usize, 1), request.varbinds.items.len);
    var expected_oid = try asn1.Oid.parse(allocator, expected_oid_text);
    defer expected_oid.deinit();
    try std.testing.expect(request.varbinds.items[0].oid.eql(expected_oid));
}

const walk_args = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--oid",
    ".1.3.6.1.2.1.1",
};

// spec `t160_help_parses`
test "t160_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSnmpWalkWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "snmp-walk") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--oid") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--version") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t160_walk_prints_lines`
test "t160_walk_prints_lines" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = [_]WalkReply{
        .{ .next = .{
            .oid = ".1.3.6.1.2.1.1.1.0",
            .value = .{ .tag = 0x04, .data = "router" },
        } },
        .{ .next = .{
            .oid = ".1.3.6.1.2.1.1.2.0",
            .value = .{ .tag = 0x02, .data = &.{42} },
        } },
        .{ .error_status = 2 },
    };
    var transport = DynamicWalkUdp.init(t.ctx.allocator, &replies);
    defer transport.deinit();

    const output = try runSnmpWalkWith(
        &t.ctx,
        &walk_args,
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        ".1.3.6.1.2.1.1.1.0: 'router'\n" ++
            ".1.3.6.1.2.1.1.2.0: 42\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    try expectGetNextRequest(
        t.ctx.allocator,
        transport.sent.items[0],
        .v1,
        ".1.3.6.1.2.1.1",
    );
    try expectGetNextRequest(
        t.ctx.allocator,
        transport.sent.items[1],
        .v1,
        ".1.3.6.1.2.1.1.1.0",
    );
}

// spec `t160_v1_ends_on_errorstatus`
test "t160_v1_ends_on_errorstatus" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = [_]WalkReply{
        .{ .next = .{
            .oid = ".1.3.6.1.2.1.1.1.0",
            .value = .{ .tag = 0x02, .data = &.{1} },
        } },
        .{ .error_status = 2 },
    };
    var transport = DynamicWalkUdp.init(t.ctx.allocator, &replies);
    defer transport.deinit();

    _ = try runSnmpWalkWith(&t.ctx, &walk_args, &transport, null);
    try std.testing.expectEqualStrings(
        ".1.3.6.1.2.1.1.1.0: 1\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    try expectGetNextRequest(
        t.ctx.allocator,
        transport.sent.items[1],
        .v1,
        ".1.3.6.1.2.1.1.1.0",
    );
}

// spec `t160_v2_ends_on_same_oid`
test "t160_v2_ends_on_same_oid" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = [_]WalkReply{
        .{ .next = .{
            .oid = ".1.3.6.1.2.1.1.1.0",
            .value = .{ .tag = 0x02, .data = &.{7} },
        } },
        .{ .same_oid = .{ .tag = 0x02, .data = &.{7} } },
    };
    var transport = DynamicWalkUdp.init(t.ctx.allocator, &replies);
    defer transport.deinit();

    _ = try runSnmpWalkWith(
        &t.ctx,
        &.{
            "--dst-ip",
            "192.0.2.1",
            "--oid",
            ".1.3.6.1.2.1.1",
            "--version",
            "2",
        },
        &transport,
        null,
    );
    try std.testing.expectEqualStrings(
        ".1.3.6.1.2.1.1.1.0: 7\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    try expectGetNextRequest(
        t.ctx.allocator,
        transport.sent.items[0],
        .v2c,
        ".1.3.6.1.2.1.1",
    );
    try expectGetNextRequest(
        t.ctx.allocator,
        transport.sent.items[1],
        .v2c,
        ".1.3.6.1.2.1.1.1.0",
    );
}

test "t160_v3_usm_session" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = [_]WalkReply{
        .{ .next = .{
            .oid = ".1.3.6.1.2.1.1.1.0",
            .value = .{ .tag = 0x02, .data = &.{7} },
        } },
        .{ .same_oid = .{ .tag = 0x02, .data = &.{7} } },
    };
    var transport = DynamicWalkUdp.init(t.ctx.allocator, &replies);
    defer transport.deinit();

    _ = try runSnmpWalkWith(
        &t.ctx,
        &.{
            "--dst-ip",
            "192.0.2.1",
            "--oid",
            ".1.3.6.1.2.1.1",
            "--version",
            "3",
            "--username",
            "user",
            "--password",
            "secret",
        },
        &transport,
        null,
    );
    try std.testing.expectEqualStrings(
        ".1.3.6.1.2.1.1.1.0: 7\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 3), transport.sent.items.len);
    var probe = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[0]);
    defer probe.deinit();
    try std.testing.expectEqual(@as(usize, 0), probe.varbinds.items.len);
    var request = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[1]);
    defer request.deinit();
    try std.testing.expectEqual(snmp.Version.v3, request.version);
    try std.testing.expectEqualStrings("engine01", request.usm.?.authoritative_engine_id);
    try std.testing.expectEqual(@as(usize, 12), request.usm.?.authentication_parameters.len);
}
