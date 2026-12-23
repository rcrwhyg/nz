//! 工具 164：发送 SNMP SETREQUEST 并打印匹配 varbind 的 synth 结果。
//!
//! 对照 `spec/netwox/snmp/164.md`、`tools/000164.c`：
//! 目的端口缺省 161；请求值由 `--type`/`--value` 编码。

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

/// 工具 164 失败。
pub const SnmpSetError = snmp_common.Error;

const Options = struct {
    client: snmp_common.ClientOptions,
    config: snmp.Config,
    oid: asn1.Oid,
    value: asn1.OwnedValue,

    fn deinit(self: *Options) void {
        self.oid.deinit();
        self.value.deinit();
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,

    fn deinit(self: *ParseOutcome) void {
        switch (self.*) {
            .help => {},
            .options => |*options| options.deinit(),
        }
    }
};

/// 默认入口：真实 UDP 客户端与协议会话。
pub fn runSnmpSet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SnmpSetError![]u8 {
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
pub fn runSnmpSetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SnmpSetError![]u8 {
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
) SnmpSetError!ParseOutcome {
    const schema = tool_schemas.tool164Schema();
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
            var oid = try snmp_common.parseOidOption(
                ctx.allocator,
                values,
                'n',
                "name",
                failure,
            );
            errdefer oid.deinit();
            var value = try snmp_common.parseTypedValue(
                ctx.allocator,
                values,
                't',
                "type",
                'V',
                "value",
                failure,
            );
            errdefer value.deinit();
            return .{ .options = .{
                .client = client,
                .config = config,
                .oid = oid,
                .value = value,
            } };
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) SnmpSetError![]u8 {
    var session = snmp.Session(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        options.config,
    );
    var result = session.set(options.oid, .{
        .tag = options.value.tag,
        .data = options.value.data,
    }) catch |session_error| return mapSessionError(
        session_error,
        failure,
    );
    defer result.deinit();
    return ctx.allocator.dupe(u8, result.value_text) catch
        return error.OutOfMemory;
}

fn mapSessionError(
    session_error: snmp.Error,
    failure: ?*Fail,
) SnmpSetError {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            snmp_common.setNotImplemented(failure, "SNMP operation");
            return error.NotImplemented;
        },
        error.Channel, error.Timeout => {
            snmp_common.setOperationFailure(failure, "SNMP set");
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
    const meta = tool_schemas.textMetaForTool(164).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -n|--name          OID to set (required)");
    try buf.writeAll("\n  -t|--type          varbind type i,s,m,n,o,a,c,g,t,M,u,U (required)");
    try buf.writeAll("\n  -V|--value         new varbind value (required)");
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

const DynamicSetUdp = struct {
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.IpAddress,
    response_status: i64,
    sent: std.ArrayList([]u8) = .empty,
    timeout_requests: std.ArrayList(u32) = .empty,
    response: ?[]u8 = null,
    response_taken: bool = false,
    closed: bool = false,

    fn init(
        allocator: std.mem.Allocator,
        response_status: i64,
    ) DynamicSetUdp {
        return .{
            .allocator = allocator,
            .source = nz_net.net.ip.IpAddress.parse(
                "192.0.2.1",
            ) catch unreachable,
            .response_status = response_status,
        };
    }

    fn deinit(self: *DynamicSetUdp) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
        if (self.response) |payload| self.allocator.free(payload);
    }

    pub fn send(self: *DynamicSetUdp, payload: []const u8) !void {
        if (self.closed) return error.InvalidParameter;
        const copy = self.allocator.dupe(u8, payload) catch
            return error.OutOfMemory;
        self.sent.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
        var request = try snmp.decodeMessage(self.allocator, payload);
        defer request.deinit();
        const response = if (request.version == .v3) blk: {
            if (request.varbinds.items.len == 0) {
                const probe_config = snmp.Config{
                    .version = .v3,
                    .md5_auth = false,
                    .authoritative_engine_id = "engine01",
                    .authoritative_engine_boots = 7,
                    .authoritative_engine_time = 11,
                };
                break :blk try snmp.encodeResponseVarbinds(
                    self.allocator,
                    probe_config,
                    request.request_id,
                    0,
                    0,
                    &.{},
                );
            }
            if (request.varbinds.items.len != 1) return error.InvalidParameter;
            break :blk try snmp.encodeResponse(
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
                self.response_status,
                0,
                request.varbinds.items[0].oid,
                .{ .tag = 0x02, .data = &.{9} },
            );
        } else blk: {
            if (request.varbinds.items.len != 1) return error.InvalidParameter;
            break :blk try makeResponse(
                self.allocator,
                request.version,
                request.community,
                request.request_id,
                self.response_status,
                request.varbinds.items[0].oid,
                .{ .tag = 0x02, .data = &.{9} },
            );
        };
        if (self.response) |old| self.allocator.free(old);
        self.response = response;
        self.response_taken = false;
    }

    pub fn receive(
        self: *DynamicSetUdp,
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

    pub fn close(self: *DynamicSetUdp) void {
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

const set_args = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--name",
    ".1.3.6.1.2.1.1.4.0",
    "--type",
    "s",
    "--value",
    "admin@lab",
};

// spec `t164_help_parses`
test "t164_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSnmpSetWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "snmp-set") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--name") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--value") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t164_set_prints_result`
test "t164_set_prints_result" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicSetUdp.init(t.ctx.allocator, 0);
    defer transport.deinit();

    const output = try runSnmpSetWith(
        &t.ctx,
        &set_args,
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("9", output);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), transport.timeout_requests.items.len);
    var request = try snmp.decodeMessage(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer request.deinit();
    try std.testing.expectEqual(snmp.PduType.set_request, request.pdu_type);
    try std.testing.expectEqual(@as(usize, 1), request.varbinds.items.len);
    try std.testing.expectEqual(@as(u8, 0x04), request.varbinds.items[0].value.tag);
    try std.testing.expectEqualStrings(
        "admin@lab",
        request.varbinds.items[0].value.data,
    );
}

// spec `t164_bad_reply_errors`
test "t164_bad_reply_errors" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicSetUdp.init(t.ctx.allocator, 2);
    defer transport.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        SnmpSetError.Protocol,
        runSnmpSetWith(
            &t.ctx,
            &set_args,
            &transport,
            &failure,
        ),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "SNMP reply") != null);
}

// spec `t164_oidtype_letters`
test "t164_oidtype_letters" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const cases = [_]struct {
        type_text: []const u8,
        value_text: []const u8,
        tag: u8,
        data: []const u8,
    }{
        .{ .type_text = "i", .value_text = "-5", .tag = 0x02, .data = &.{0xFB} },
        .{ .type_text = "s", .value_text = "router", .tag = 0x04, .data = "router" },
        .{
            .type_text = "m",
            .value_text = "'AB' 00",
            .tag = 0x04,
            .data = &.{ 'A', 'B', 0 },
        },
        .{ .type_text = "n", .value_text = "", .tag = 0x05, .data = &.{} },
        .{
            .type_text = "o",
            .value_text = ".1.3.6",
            .tag = 0x06,
            .data = &.{ 0x2B, 0x06 },
        },
        .{
            .type_text = "a",
            .value_text = "192.0.2.10",
            .tag = 0x40,
            .data = &.{ 192, 0, 2, 10 },
        },
        .{
            .type_text = "c",
            .value_text = "4294967295",
            .tag = 0x41,
            .data = &.{ 255, 255, 255, 255 },
        },
        .{ .type_text = "g", .value_text = "42", .tag = 0x42, .data = &.{42} },
        .{ .type_text = "t", .value_text = "100", .tag = 0x43, .data = &.{100} },
        .{
            .type_text = "M",
            .value_text = "'ok' 01",
            .tag = 0x44,
            .data = &.{ 'o', 'k', 1 },
        },
        .{ .type_text = "u", .value_text = "42", .tag = 0x42, .data = &.{42} },
        .{
            .type_text = "U",
            .value_text = "4294967296",
            .tag = 0x46,
            .data = &.{ 1, 0, 0, 0, 0 },
        },
    };
    for (cases) |case| {
        var transport = DynamicSetUdp.init(t.ctx.allocator, 0);
        defer transport.deinit();
        const args = [_][]const u8{
            "--dst-ip",
            "192.0.2.1",
            "--name",
            ".1.3.6.1.2.1.1.4.0",
            "--type",
            case.type_text,
            "--value",
            case.value_text,
        };
        _ = try runSnmpSetWith(&t.ctx, &args, &transport, null);
        var request = try snmp.decodeMessage(
            t.ctx.allocator,
            transport.sent.items[0],
        );
        defer request.deinit();
        try std.testing.expectEqual(PduTypeSet, request.pdu_type);
        try std.testing.expectEqual(
            case.tag,
            request.varbinds.items[0].value.tag,
        );
        try std.testing.expectEqualSlices(
            u8,
            case.data,
            request.varbinds.items[0].value.data,
        );
    }
}

const PduTypeSet = snmp.PduType.set_request;

test "t164_v3_usm_session" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicSetUdp.init(t.ctx.allocator, 0);
    defer transport.deinit();
    const args = set_args ++ [_][]const u8{
        "--version",
        "3",
        "--username",
        "user",
        "--password",
        "secret",
    };

    const output = try runSnmpSetWith(
        &t.ctx,
        &args,
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("9", output);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    var probe = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[0]);
    defer probe.deinit();
    try std.testing.expectEqual(snmp.Version.v3, probe.version);
    try std.testing.expectEqual(@as(usize, 0), probe.varbinds.items.len);
    var request = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[1]);
    defer request.deinit();
    try std.testing.expectEqual(snmp.PduType.set_request, request.pdu_type);
    try std.testing.expectEqualStrings("engine01", request.usm.?.authoritative_engine_id);
    try std.testing.expectEqual(@as(usize, 12), request.usm.?.authentication_parameters.len);
}
