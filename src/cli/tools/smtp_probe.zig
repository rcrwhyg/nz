//! 工具 177：检查 SMTP 服务器是否可用（smtp-probe）。
//!
//! 对照 `spec/netwox/smtp/177.md` 与 `tools/000177.c`：
//! 读取 220 问候，仅发送 QUIT 并等待 221，不发送 HELO/MAIL/DATA。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const smtp_common = @import("smtp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smtp = nz_net.net.smtp;

/// 工具 177 失败。
pub const SmtpProbeError = smtp_common.Error;

const ParseOutcome = union(enum) {
    help: bool,
    options: smtp_common.ConnectionOptions,
};

/// 默认入口：真实 TCP SMTP 探测。
pub fn runSmtpProbe(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpProbeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smtp_common.ensureTransportSupported(options, failure);
            var client = try smtp_common.openTcp(ctx, options, failure);
            defer client.close();
            try execute(ctx, options, &client, failure);
            return emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runSmtpProbeWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SmtpProbeError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try smtp_common.ensureTransportSupported(options, failure);
            try execute(ctx, options, client, failure);
            return emptyResult(ctx);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: smtp_common.ConnectionOptions,
    client: anytype,
    failure: ?*Fail,
) SmtpProbeError!void {
    var session = smtp.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        .{ .timeout_ms = options.timeout_ms },
    );
    defer session.deinit();
    session.probe() catch |probe_error| return smtp_common.failSmtp(
        probe_error,
        failure,
        "SMTP probe",
    );
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmtpProbeError!ParseOutcome {
    const schema = tool_schemas.tool177Schema();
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
            .options = try smtp_common.parseConnectionOptions(
                values,
                smtp_common.probe_timeout_ms,
                failure,
            ),
        },
    };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(177).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        SMTP server address (required)");
    try buf.writeAll("\n  -p|--dst-port      SMTP server port (default: 25)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds (default: 60000)",
    );
    try buf.writeAll("\n  -P|--src-port      source port (advanced)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet address (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn emptyResult(ctx: *RunCtx) SmtpProbeError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;

// spec `t177_help_parses`
test "t177_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var client = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer client.deinit();
    const output = try runSmtpProbeWith(
        &t.ctx,
        &.{"--help"},
        &client,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smtp-probe") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
}

// spec `t177_reads_220_then_quit_221`
test "t177_reads_220_then_quit_221" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{
        .data = "220 smtp ready\r\n221 bye\r\n",
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    _ = try runSmtpProbeWith(
        &t.ctx,
        &.{ "-i", "192.0.2.1" },
        &client,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), client.sent.items.len);
    try std.testing.expectEqualStrings("QUIT\r\n", client.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t177_fails_on_non_220`
test "t177_fails_on_non_220" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const events = [_]FakeTcpEvent{.{
        .data = "250 not an SMTP greeting\r\n",
    }};
    var client = FakeTcpClient.init(t.ctx.allocator, &events);
    defer client.deinit();
    var failure: Fail = .none;
    try std.testing.expectError(
        error.Protocol,
        runSmtpProbeWith(
            &t.ctx,
            &.{ "-i", "192.0.2.1" },
            &client,
            &failure,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
    try std.testing.expect(failure == .operation_failed);
}

// spec `t177_timeout_default_60000`
test "t177_timeout_default_60000" {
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
            try std.testing.expectEqual(
                @as(u16, 25),
                options.destination_port,
            );
            try std.testing.expectEqual(
                @as(u32, 60_000),
                options.timeout_ms,
            );
        },
    }
}
