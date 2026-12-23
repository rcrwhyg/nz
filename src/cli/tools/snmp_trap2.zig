//! 工具 162：发送 SNMPv2 Trap2，不等待应答。
//!
//! 对照 `spec/netwox/snmp/162.md`、`tools/000162.c`：
//! Trap2 PDU 固定包含 `sysUpTime.0`、`snmpTrapOID.0` 和用户 varbind，
//! 目的端口缺省 162。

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

/// SNMP Trap2 客户 UDP 缺省端口。
pub const default_port: u16 = 162;

/// 工具 162 失败。
pub const SnmpTrap2Error = snmp_common.Error;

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

/// 默认入口：真实 UDP 客户端发送 Trap2。
pub fn runSnmpTrap2(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SnmpTrap2Error![]u8 {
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
pub fn runSnmpTrap2With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SnmpTrap2Error![]u8 {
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
) SnmpTrap2Error!ParseOutcome {
    const schema = tool_schemas.tool162Schema();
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
) SnmpTrap2Error![]u8 {
    var session = snmp.Session(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        options.config,
    );
    session.sendTrap2(.{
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
) SnmpTrap2Error {
    return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => {
            snmp_common.setNotImplemented(failure, "SNMP operation");
            return error.NotImplemented;
        },
        error.Channel, error.Timeout => {
            snmp_common.setOperationFailure(failure, "SNMP trap2");
            return session_error;
        },
        error.Protocol, error.InvalidParameter => {
            snmp_common.setOperationFailure(failure, "SNMP trap2");
            return error.Protocol;
        },
        error.Output => {
            snmp_common.setOperationFailure(failure, "SNMP output");
            return error.Output;
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(162).?;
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

const base_args = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--enterprise",
    ".1.3.6.1.4.1.9",
    "--timestamp",
    "100",
    "--oidname",
    ".1.3.6.1.4.1.9.1.1",
    "--oidtype",
    "s",
    "--oidvalue",
    "alert",
};
const v2_args = base_args ++ [_][]const u8{ "--version", "2" };

// spec `t162_help_parses`
test "t162_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSnmpTrap2With(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "snmp-trap2") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--enterprise") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timestamp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--oidvalue") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t162_trap2_three_varbinds`
test "t162_trap2_three_varbinds" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSnmpTrap2With(
        &t.ctx,
        &v2_args,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    var message = try snmp.decodeMessage(
        t.ctx.allocator,
        fake.sent.items[0],
    );
    defer message.deinit();
    try std.testing.expectEqual(snmp.Version.v2c, message.version);
    try std.testing.expectEqual(snmp.PduType.trap2, message.pdu_type);
    try std.testing.expectEqual(@as(usize, 3), message.varbinds.items.len);
    try std.testing.expectEqual(
        @as(u8, 0x43),
        message.varbinds.items[0].value.tag,
    );
    try std.testing.expectEqualStrings(
        "alert",
        message.varbinds.items[2].value.data,
    );
}

// spec `t162_no_reply_handler`
test "t162_no_reply_handler" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    _ = try runSnmpTrap2With(&t.ctx, &v2_args, &fake, null);
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, 0),
        fake.timeout_requests.items.len,
    );
}

// spec `t162_snmp_trap_oid_from_enterprise`
test "t162_snmp_trap_oid_from_enterprise" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    _ = try runSnmpTrap2With(&t.ctx, &v2_args, &fake, null);
    var message = try snmp.decodeMessage(
        t.ctx.allocator,
        fake.sent.items[0],
    );
    defer message.deinit();
    const trap_var = message.varbinds.items[1];
    try std.testing.expectEqual(@as(u8, 0x06), trap_var.value.tag);
    var value_oid = try asn1.decodeOid(
        t.ctx.allocator,
        trap_var.value.data,
    );
    defer value_oid.deinit();
    var expected = try asn1.Oid.parse(
        t.ctx.allocator,
        ".1.3.6.1.4.1.9",
    );
    defer expected.deinit();
    try std.testing.expect(value_oid.eql(expected));
}

test "t162_v3_usm_trap2" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    const args = base_args ++ [_][]const u8{
        "--version",
        "3",
        "--username",
        "user",
        "--password",
        "secret",
        "--authoritativeengineid",
        "engine01",
        "--authoritativeengineboots",
        "7",
        "--authoritativeenginetime",
        "11",
    };

    _ = try runSnmpTrap2With(
        &t.ctx,
        &args,
        &fake,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    var message = try snmp.decodeMessage(t.ctx.allocator, fake.sent.items[0]);
    defer message.deinit();
    try std.testing.expectEqual(snmp.Version.v3, message.version);
    try std.testing.expectEqual(snmp.PduType.trap2, message.pdu_type);
    try std.testing.expectEqual(@as(usize, 3), message.varbinds.items.len);
    try std.testing.expectEqualStrings("engine01", message.usm.?.authoritative_engine_id);
    try std.testing.expectEqual(@as(usize, 12), message.usm.?.authentication_parameters.len);
}
