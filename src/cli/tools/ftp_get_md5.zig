//! 工具 174：下载 FTP 文件并校验其 MD5（ftp-get-md5）。
//!
//! 对照 `spec/netwox/ftp/174.md`、`tools/000174.c` 与
//! `modules/ftp/ftpclient.c`：登录并切换二进制模式，通过 RETR 流式计算
//! MD5；摘要不一致时打印实际值与期望值并以 `BadValue` 失败。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 174 失败。
pub const FtpGetMd5Error = ftp_common.Error || error{BadValue};

const Options = struct {
    common: ftp_common.Options,
    remote_file: []const u8,
    wanted_md5: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpGetMd5(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetMd5Error![]u8 {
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
            var data_backend = ftp_common.RealDataBackend{ .io = ctx.io };
            try execute(
                ctx,
                options,
                &control,
                &data_backend,
                failure,
            );
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 FTP 控制通道与数据后端运行（测试/回放）。
pub fn runFtpGetMd5With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpGetMd5Error![]u8 {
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
            try execute(ctx, options, control, data_backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpGetMd5Error!void {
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
    session.binary() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP binary mode",
        );
    };

    const local_ip: ?nz_net.net.ip.IpAddress =
        if (options.common.passive)
            null
        else
            control.localIp() orelse {
                ftp_common.setOperationFailure(
                    failure,
                    "FTP local address",
                );
                return FtpGetMd5Error.Channel;
            };
    const digest = session.getFileMd5(
        data_backend,
        local_ip,
        options.remote_file,
    ) catch |retrieve_error| {
        return ftp_common.failFtp(
            retrieve_error,
            failure,
            "FTP MD5 retrieval",
        );
    };
    const actual = nz_net.dat.hexDigest(ctx.allocator, &digest) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(actual);

    if (std.mem.eql(u8, actual, options.wanted_md5)) return;
    ctx.stdout.print(
        "MD5 is {s} instead of {s}\n",
        .{ actual, options.wanted_md5 },
    ) catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpGetMd5Error.Output;
    };
    ctx.stdout.flush() catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpGetMd5Error.Output;
    };
    ftp_common.setOperationFailure(failure, "FTP MD5 check");
    return FtpGetMd5Error.BadValue;
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetMd5Error!ParseOutcome {
    const schema = tool_schemas.tool174Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpGetMd5Error.Parse,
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
                .wanted_md5 = values.getString('m').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(174).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -F|--remote-file   remote file name (required)");
    try buf.writeAll("\n  -m|--md5           expected MD5 digest (required)");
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
const test_backend = @import("ftp_test_backend.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;
const IpAddress = nz_net.net.ip.IpAddress;

// spec `t174_help_parses`
test "t174_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpGetMd5With(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-get-md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t174_md5_match`
test "t174_md5_match" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "200 PORT command successful\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "abc" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.20");
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .active_client = &data };

    const output = try runFtpGetMd5With(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/pub/abc.txt",
            "-m", "900150983cd24fb0d6963f7d28e17f72",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "RETR /pub/abc.txt\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}

// spec `t174_md5_mismatch`
test "t174_md5_mismatch" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "hello" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };
    var failure: Fail = .none;

    try std.testing.expectError(
        FtpGetMd5Error.BadValue,
        runFtpGetMd5With(
            &t.ctx,
            &.{
                "-i", "192.0.2.10",
                "-F", "/pub/hello.txt",
                "-m", "00000000000000000000000000000000",
                "-V",
            },
            &control,
            &backend,
            &failure,
        ),
    );
    try std.testing.expectEqualStrings(
        "MD5 is 5d41402abc4b2a76b9719d911017c592 instead of " ++
            "00000000000000000000000000000000\n",
        t.stdoutText(),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expectEqualStrings(
        "FTP MD5 check failed",
        failure_text,
    );
}
