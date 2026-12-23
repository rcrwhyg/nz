//! 工具 163：发送 SNMP InformRequest 并等待匹配 RESPONSE。
//!
//! 对照 `spec/netwox/snmp/163.md`、`tools/000163.c`：
//! 三个 varbind 与 Trap2 相同；响应要求 error-status=0、恰好三个
//! varbind，且第三个 OID 等于 `--oidname`，其余字段不校验。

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

/// SNMP Inform 客户 UDP 缺省端口。
pub const default_port: u16 = 162;

/// 工具 163 失败。
pub const SnmpInformError = snmp_common.Error;

const Options = struct {
    client: snmp_common.ClientOptions,
    config: snmp.Config,
    enterprise: asn1.Oid,
    timestamp: u32,
    oid_name: asn1.Oid,
    oid_value: asn1.OwnedValue,

    fn deinit(self: *Options) void {
        self.enterprise.deinit();
        self.oid_name.deinit();
        self.oid_value.deinit();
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

/// 默认入口：真实 UDP 客户端发送 Inform 并等待响应。
pub fn runSnmpInform(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SnmpInformError![]u8 {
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
pub fn runSnmpInformWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SnmpInformError![]u8 {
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
) SnmpInformError!ParseOutcome {
    const schema = tool_schemas.tool163Schema();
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
            const client = try snmp_common.parseClientOptionsPort(
                values,
                default_port,
                failure,
            );
            var config = try snmp_common.parseSnmpConfig(values, failure);
            config.display_writer = ctx.stdout;
            var enterprise = try snmp_common.parseOidOption(
                ctx.allocator,
                values,
                'r',
                "enterprise",
                failure,
            );
            errdefer enterprise.deinit();
            var oid_name = try snmp_common.parseOidOption(
                ctx.allocator,
                values,
                'n',
                "oidname",
                failure,
            );
            errdefer oid_name.deinit();
            var oid_value = try snmp_common.parseTypedValue(
                ctx.allocator,
                values,
                't',
                "oidtype",
                'V',
                "oidvalue",
                failure,
            );
            errdefer oid_value.deinit();
            return .{ .options = .{
                .client = client,
                .config = config,
                .enterprise = enterprise,
                .timestamp = values.getU32('z').?,
                .oid_name = oid_name,
                .oid_value = oid_value,
            } };
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) SnmpInformError![]u8 {
    var session = snmp.Session(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        options.config,
    );
    session.inform(.{
        .enterprise = options.enterprise,
        .timestamp = options.timestamp,
        .oid_name = options.oid_name,
        .value = .{
            .tag = options.oid_value.tag,
            .data = options.oid_value.data,
        },
    }) catch |session_error| return mapSessionError(
        session_error,
        failure,
    );
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn mapSessionError(
    session_error: snmp.Error,
    failure: ?*Fail,
) SnmpInformError {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            snmp_common.setNotImplemented(failure, "SNMP operation");
            return error.NotImplemented;
        },
        error.Channel, error.Timeout => {
            snmp_common.setOperationFailure(failure, "SNMP inform");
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
    const meta = tool_schemas.textMetaForTool(163).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -r|--enterprise    snmpTrapOID value (required)");
    try buf.writeAll("\n  -z|--timestamp     sysUpTime timestamp in ticks (required)");
    try buf.writeAll("\n  -n|--oidname       third varbind OID (required)");
    try buf.writeAll("\n  -t|--oidtype       varbind type i,s,m,n,o,a,c,g,t,M,u,U (required)");
    try buf.writeAll("\n  -V|--oidvalue      varbind value (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 162)");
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

const ReplyMode = enum {
    valid,
    wrong_third_oid,
    bad_status,
};

const DynamicInformUdp = struct {
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.IpAddress,
    mode: ReplyMode,
    sent: std.ArrayList([]u8) = .empty,
    timeout_requests: std.ArrayList(u32) = .empty,
    response: ?[]u8 = null,
    response_taken: bool = false,
    closed: bool = false,

    fn init(
        allocator: std.mem.Allocator,
        mode: ReplyMode,
    ) DynamicInformUdp {
        return .{
            .allocator = allocator,
            .source = nz_net.net.ip.IpAddress.parse(
                "192.0.2.1",
            ) catch unreachable,
            .mode = mode,
        };
    }

    fn deinit(self: *DynamicInformUdp) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.timeout_requests.deinit(self.allocator);
        if (self.response) |payload| self.allocator.free(payload);
    }

    pub fn send(self: *DynamicInformUdp, payload: []const u8) !void {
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
                break :blk try snmp.encodeResponseVarbinds(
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
            }
            if (request.pdu_type != .inform_request or
                request.varbinds.items.len != 3)
            {
                return error.InvalidParameter;
            }
            var wrong_oid: ?asn1.Oid = null;
            defer if (wrong_oid) |*oid| oid.deinit();
            const returned_oid = if (self.mode == .wrong_third_oid) oid_blk: {
                wrong_oid = try asn1.Oid.parse(
                    self.allocator,
                    ".1.3.6.1.4.1.9.9",
                );
                break :oid_blk wrong_oid.?;
            } else request.varbinds.items[2].oid;
            const response_varbinds = [_]snmp.VarBind{
                request.varbinds.items[0],
                request.varbinds.items[1],
                .{
                    .oid = returned_oid,
                    .value = .{ .tag = 0x04, .data = "ok" },
                },
            };
            break :blk try snmp.encodeResponseVarbinds(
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
                if (self.mode == .bad_status) 1 else 0,
                0,
                &response_varbinds,
            );
        } else blk: {
            if (request.pdu_type != .inform_request or
                request.varbinds.items.len != 3)
            {
                return error.InvalidParameter;
            }
            break :blk try makeInformResponse(
                self.allocator,
                request.version,
                request.community,
                request.request_id,
                self.mode,
                request.varbinds.items[2].oid,
            );
        };
        if (self.response) |old| self.allocator.free(old);
        self.response = response;
        self.response_taken = false;
    }

    pub fn receive(
        self: *DynamicInformUdp,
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
            .source_port = 162,
            .truncated = payload.len > buffer.len,
        };
    }

    pub fn close(self: *DynamicInformUdp) void {
        self.closed = true;
    }
};

fn appendVarbind(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    oid: asn1.Oid,
    tag: u8,
    value: []const u8,
) !void {
    var varbind: std.ArrayList(u8) = .empty;
    defer varbind.deinit(allocator);
    try asn1.appendOid(allocator, &varbind, oid);
    try asn1.appendTlv(allocator, &varbind, tag, value);
    try asn1.appendTlv(allocator, out, 0x30, varbind.items);
}

fn makeInformResponse(
    allocator: std.mem.Allocator,
    version: snmp.Version,
    community: []const u8,
    request_id: i64,
    mode: ReplyMode,
    third_oid: asn1.Oid,
) ![]u8 {
    var sys_oid = try asn1.Oid.parse(allocator, snmp.sys_up_time_oid);
    defer sys_oid.deinit();
    var trap_oid = try asn1.Oid.parse(allocator, snmp.snmp_trap_oid);
    defer trap_oid.deinit();
    var enterprise = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9");
    defer enterprise.deinit();
    const enterprise_tlv = try appendOidValue(allocator, enterprise);
    defer allocator.free(enterprise_tlv);
    var returned_oid = third_oid;
    var wrong_oid: ?asn1.Oid = null;
    defer if (wrong_oid) |*oid| oid.deinit();
    if (mode == .wrong_third_oid) {
        wrong_oid = try asn1.Oid.parse(allocator, ".1.3.6.1.4.1.9.9");
        returned_oid = wrong_oid.?;
    }

    var varbinds: std.ArrayList(u8) = .empty;
    defer varbinds.deinit(allocator);
    try appendVarbind(allocator, &varbinds, sys_oid, 0x43, &.{100});
    try appendVarbind(allocator, &varbinds, trap_oid, 0x06, enterprise_tlv);
    try appendVarbind(allocator, &varbinds, returned_oid, 0x04, "ok");
    var varlist: std.ArrayList(u8) = .empty;
    defer varlist.deinit(allocator);
    try asn1.appendTlv(allocator, &varlist, 0x30, varbinds.items);

    var pdu: std.ArrayList(u8) = .empty;
    defer pdu.deinit(allocator);
    try asn1.appendSigned(allocator, &pdu, 0x02, request_id);
    try asn1.appendSigned(
        allocator,
        &pdu,
        0x02,
        if (mode == .bad_status) @as(i64, 1) else 0,
    );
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

fn appendOidValue(
    allocator: std.mem.Allocator,
    oid: asn1.Oid,
) ![]u8 {
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(allocator);
    try asn1.appendOid(allocator, &encoded, oid);
    const tlv = try asn1.decodeTlv(encoded.items);
    return allocator.dupe(u8, tlv.value) catch return error.OutOfMemory;
}

const v2_args = [_][]const u8{
    "--version",
    "2",
    "--dst-ip",
    "192.0.2.1",
    "--enterprise",
    ".1.3.6.1.4.1.9",
    "--timestamp",
    "200",
    "--oidname",
    ".1.3.6.1.4.1.9.1.1",
    "--oidtype",
    "s",
    "--oidvalue",
    "info",
};

// spec `t163_help_parses`
test "t163_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSnmpInformWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "snmp-inform") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--enterprise") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timestamp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--oidvalue") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t163_inform_waits_response`
test "t163_inform_waits_response" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicInformUdp.init(t.ctx.allocator, .valid);
    defer transport.deinit();

    const output = try runSnmpInformWith(
        &t.ctx,
        &v2_args,
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), transport.timeout_requests.items.len);
    var request = try snmp.decodeMessage(
        t.ctx.allocator,
        transport.sent.items[0],
    );
    defer request.deinit();
    try std.testing.expectEqual(snmp.Version.v2c, request.version);
    try std.testing.expectEqual(snmp.PduType.inform_request, request.pdu_type);
    try std.testing.expectEqual(@as(usize, 3), request.varbinds.items.len);
}

// spec `t163_validates_third_varbind_oid`
test "t163_validates_third_varbind_oid" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicInformUdp.init(t.ctx.allocator, .wrong_third_oid);
    defer transport.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        SnmpInformError.Protocol,
        runSnmpInformWith(
            &t.ctx,
            &v2_args,
            &transport,
            &failure,
        ),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "SNMP reply") != null);
}

// spec `t163_bad_reply_errors`
test "t163_bad_reply_errors" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicInformUdp.init(t.ctx.allocator, .bad_status);
    defer transport.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        SnmpInformError.Protocol,
        runSnmpInformWith(
            &t.ctx,
            &v2_args,
            &transport,
            &failure,
        ),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "SNMP reply") != null);
}

test "t163_v3_usm_session" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = DynamicInformUdp.init(t.ctx.allocator, .valid);
    defer transport.deinit();
    const args = v2_args ++ [_][]const u8{
        "--version",
        "3",
        "--username",
        "user",
        "--password",
        "secret",
    };

    const output = try runSnmpInformWith(
        &t.ctx,
        &args,
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    var probe = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[0]);
    defer probe.deinit();
    try std.testing.expectEqual(@as(usize, 0), probe.varbinds.items.len);
    var request = try snmp.decodeMessage(t.ctx.allocator, transport.sent.items[1]);
    defer request.deinit();
    try std.testing.expectEqual(snmp.PduType.inform_request, request.pdu_type);
    try std.testing.expectEqual(@as(usize, 3), request.varbinds.items.len);
    try std.testing.expectEqualStrings("engine01", request.usm.?.authoritative_engine_id);
    try std.testing.expectEqual(@as(usize, 12), request.usm.?.authentication_parameters.len);
}
