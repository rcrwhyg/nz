//! 工具 114：删除 FTP 远端文件（ftp-rm）。
//!
//! 对照 `spec/netwox/ftp/114.md`、`tools/000114.c` 与
//! `modules/ftp/ftpclient.c`：登录后发送 `DELE --remote-file` 并校验
//! `250` 完成应答；该操作仅使用控制连接，不建立 FTP 数据通道。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 114 失败。
pub const FtpRmError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    remote_file: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 FTP 控制连接。
pub fn runFtpRm(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpRmError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ftp_common.ensureTransportSupported(
                options.common,
                failure,
            );
            var control = try ftp_common.openControl(
                ctx,
                options.common,
                failure,
            );
            defer control.close();
            try execute(ctx, options, &control, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 FTP 控制通道运行（测试/回放）。
pub fn runFtpRmWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    failure: ?*Fail,
) FtpRmError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ftp_common.ensureTransportSupported(
                options.common,
                failure,
            );
            try execute(ctx, options, control, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    control: anytype,
    failure: ?*Fail,
) FtpRmError!void {
    var session = ftp.Session(@TypeOf(control)).init(
        ctx.allocator,
        ctx.io,
        control,
        ftp_common.buildConfig(options.common),
    );
    defer session.deinit();
    session.begin() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP greeting",
        );
    };
    session.login() catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP login");
    };
    defer session.quit();
    session.deleteFile(options.remote_file) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP DELE");
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpRmError!ParseOutcome {
    const schema = tool_schemas.tool114Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpRmError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .common = try ftp_common.parseBaseOptions(
                    values,
                    failure,
                ),
                .remote_file = values.getString('F').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(114).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       accepted for compatibility");
    try buf.writeAll("\n  -F|--remote-file   remote file to delete (required)");
    try buf.writeAll("\n  -p|--dst-port      control port (advanced, default: 21)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll("\n  -I|--src-ip        local IP address (advanced)");
    try buf.writeAll("\n  -P|--src-port      local port (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;

// spec `t114_help_parses`
test "t114_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();

    const output = try runFtpRmWith(
        &t.ctx,
        &.{"--help"},
        &control,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-rm") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t114_deletes_remote_file`
test "t114_deletes_remote_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "250 File deleted\r\n" ++
        "221 Goodbye\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();

    const output = try runFtpRmWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/tmp/old.txt",
            "-V",
        },
        &control,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 4), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER anonymous\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS user@\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "DELE /tmp/old.txt\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[3]);
}
