//! 工具 113：上传文件到 FTP 服务器（ftp-put）。
//!
//! 对照 `spec/netwox/ftp/113.md`、`tools/000113.c` 与
//! `modules/ftp/ftpclient.c`：登录后发送 TYPE I，打开本地源文件，
//! 通过主动/被动数据通道发送 STOR，把本地原始字节写入数据连接并校验 226。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 113 失败。
pub const FtpPutError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    local_file: []const u8,
    remote_file: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpPut(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpPutError![]u8 {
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
pub fn runFtpPutWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpPutError![]u8 {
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
) FtpPutError!void {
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

    var local_file = std.Io.Dir.cwd().openFile(
        ctx.io,
        options.local_file,
        .{},
    ) catch {
        ftp_common.setOpenFailure(
            failure,
            "FTP local file",
            options.local_file,
        );
        return FtpPutError.FileIo;
    };
    defer local_file.close(ctx.io);

    if (options.common.passive) {
        try sendPassive(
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
            return FtpPutError.Channel;
        };
        try sendActive(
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

fn sendPassive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    data_backend: anytype,
    local_file: std.Io.File,
    failure: ?*Fail,
) FtpPutError!void {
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
    session.startStor(options.remote_file) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP STOR");
    };
    _ = ftp.sendFileData(ctx.io, data, local_file) catch |send_error| {
        return ftp_common.failFtp(send_error, failure, "FTP file data");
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

fn sendActive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    local_ip: nz_net.net.ip.IpAddress,
    data_backend: anytype,
    local_file: std.Io.File,
    failure: ?*Fail,
) FtpPutError!void {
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
    session.startStor(options.remote_file) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP STOR");
    };
    const data = listener.accept() catch |accept_error| {
        return ftp_common.failFtp(
            accept_error,
            failure,
            "FTP active accept",
        );
    };
    defer data.close();
    _ = ftp.sendFileData(ctx.io, data, local_file) catch |send_error| {
        return ftp_common.failFtp(send_error, failure, "FTP file data");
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
) FtpPutError!ParseOutcome {
    const schema = tool_schemas.tool113Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpPutError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .common = try ftp_common.parseBaseOptions(
                    values,
                    failure,
                ),
                .local_file = values.getString('f').?,
                .remote_file = values.getString('F').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(113).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -f|--local-file    local file name (required)");
    try buf.writeAll("\n  -F|--remote-file   remote file name (required)");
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

// spec `t113_help_parses`
test "t113_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpPutWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-put") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--local-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t113_puts_file`
test "t113_puts_file" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "upload.bin" },
    );
    const payload = "upload\x00payload";
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = local_path,
        .data = payload,
    });
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };

    const output = try runFtpPutWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-f", local_path,
            "-F", "/pub/upload.bin",
            "-V",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 1), data.sent.items.len);
    try std.testing.expectEqualStrings(payload, data.sent.items[0]);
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
        "STOR /pub/upload.bin\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}

test "t113_active_default_put" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "active.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = local_path,
        .data = "active payload",
    });
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "200 PORT command successful\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.20");
    var data = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .active_client = &data };

    _ = try runFtpPutWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-f", local_path,
            "-F", "/pub/active.txt",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings("active payload", data.sent.items[0]);
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "STOR /pub/active.txt\r\n",
        control.sent.items[4],
    );
}
