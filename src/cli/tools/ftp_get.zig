//! 工具 112：从 FTP 服务器下载文件（ftp-get）。
//!
//! 对照 `spec/netwox/ftp/112.md`、`tools/000112.c` 与
//! `modules/ftp/ftpclient.c`：登录并切换 TYPE I，打开本地目标文件，
//! 通过主动/被动数据通道发送 RETR，把数据原样写入本地并校验 226。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 112 失败。
pub const FtpGetError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    remote_file: []const u8,
    local_file: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetError![]u8 {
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

/// 注入控制通道与数据通道后端运行（测试/回放）。
pub fn runFtpGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpGetError![]u8 {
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
) FtpGetError!void {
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

    var local_file = std.Io.Dir.cwd().createFile(
        ctx.io,
        options.local_file,
        .{ .truncate = true },
    ) catch {
        ftp_common.setOpenFailure(
            failure,
            "FTP local file",
            options.local_file,
        );
        return FtpGetError.FileIo;
    };
    defer local_file.close(ctx.io);

    if (options.common.passive) {
        try receivePassive(
            ctx,
            options,
            &session,
            data_backend,
            local_file,
            failure,
        );
    } else {
        const local_ip = control.localIp() orelse {
            ftp_common.setOperationFailure(
                failure,
                "FTP local address",
            );
            return FtpGetError.Channel;
        };
        try receiveActive(
            ctx,
            options,
            &session,
            local_ip,
            data_backend,
            local_file,
            failure,
        );
    }
}

fn receivePassive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    data_backend: anytype,
    local_file: std.Io.File,
    failure: ?*Fail,
) FtpGetError!void {
    const endpoint = session.enterPassive() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP passive mode",
        );
    };
    const data = data_backend.connectPassive(endpoint) catch |data_error| {
        return ftp_common.failFtp(
            data_error,
            failure,
            "FTP data connection",
        );
    };
    defer data.close();
    session.startRetr(options.remote_file) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP RETR");
    };
    _ = ftp.receiveFileData(
        ctx.io,
        data,
        local_file,
        options.common.timeout_ms,
    ) catch |receive_error| {
        return ftp_common.failFtp(
            receive_error,
            failure,
            "FTP file data",
        );
    };
    data.close();
    session.finishData() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP transfer end",
        );
    };
}

fn receiveActive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    local_ip: nz_net.net.ip.IpAddress,
    data_backend: anytype,
    local_file: std.Io.File,
    failure: ?*Fail,
) FtpGetError!void {
    var listener = data_backend.openActive(local_ip) catch |listen_error| {
        return ftp_common.failFtp(
            listen_error,
            failure,
            "FTP active listener",
        );
    };
    defer listener.close();
    session.enterActive(
        local_ip,
        listener.localPort(),
    ) catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP active mode",
        );
    };
    session.startRetr(options.remote_file) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP RETR");
    };
    const data = listener.accept() catch |accept_error| {
        return ftp_common.failFtp(
            accept_error,
            failure,
            "FTP active accept",
        );
    };
    defer data.close();
    _ = ftp.receiveFileData(
        ctx.io,
        data,
        local_file,
        options.common.timeout_ms,
    ) catch |receive_error| {
        return ftp_common.failFtp(
            receive_error,
            failure,
            "FTP file data",
        );
    };
    data.close();
    session.finishData() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP transfer end",
        );
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetError!ParseOutcome {
    const schema = tool_schemas.tool112Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpGetError.Parse,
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
                .local_file = values.getString('f').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(112).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -F|--remote-file   remote file name (required)");
    try buf.writeAll("\n  -f|--local-file    local file name (required)");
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

// spec `t112_help_parses`
test "t112_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpGetWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--local-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t112_gets_file`
test "t112_gets_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "download.bin" },
    );
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "hello\x00world" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };

    const output = try runFtpGetWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/pub/download.bin",
            "-f", local_path,
            "-V",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    const downloaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        local_path,
        t.ctx.allocator,
        .limited(64),
    );
    try std.testing.expectEqualStrings("hello\x00world", downloaded);
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER anonymous\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS user@\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[3]);
    try std.testing.expectEqualStrings(
        "RETR /pub/download.bin\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}

test "t112_active_default_get" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "active.txt" },
    );
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "200 PORT command successful\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "active payload" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.20");
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .active_client = &data };

    _ = try runFtpGetWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/pub/active.txt",
            "-f", local_path,
        },
        &control,
        &backend,
        null,
    );
    const downloaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        local_path,
        t.ctx.allocator,
        .limited(64),
    );
    try std.testing.expectEqualStrings("active payload", downloaded);
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER anonymous\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS user@\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "RETR /pub/active.txt\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}
