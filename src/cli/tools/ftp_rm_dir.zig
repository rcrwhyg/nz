//! 工具 117：递归删除 FTP 远端目录（ftp-rm-dir）。
//!
//! 对照 `spec/netwox/ftp/117.md`、`tools/000117.c` 与
//! `modules/ftp/ftpclient.c`：登录后不切换二进制模式，逐层 LIST，
//! 删除文件/链接并递归进入目录；最后按 C 语义尝试删除顶层目录。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 117 失败。
pub const FtpRmDirError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    remote_dir: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpRmDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpRmDirError![]u8 {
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
pub fn runFtpRmDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpRmDirError![]u8 {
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
) FtpRmDirError!void {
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

    const local_ip: ?nz_net.net.ip.IpAddress =
        if (options.common.passive)
            null
        else
            control.localIp() orelse {
                ftp_common.setOperationFailure(
                    failure,
                    "FTP local address",
                );
                return FtpRmDirError.Channel;
            };
    session.deleteDirectoryRecursive(
        ctx.allocator,
        data_backend,
        local_ip,
        options.remote_dir,
        ctx.stdout,
    ) catch |recursive_error| {
        return ftp_common.failFtp(
            recursive_error,
            failure,
            "FTP recursive delete",
        );
    };
    ctx.stdout.flush() catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpRmDirError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpRmDirError!ParseOutcome {
    const schema = tool_schemas.tool117Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpRmDirError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .common = try ftp_common.parseBaseOptions(
                    values,
                    failure,
                ),
                .remote_dir = values.getString('F').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(117).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -F|--remote-dir    remote directory to delete (required)");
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

// spec `t117_help_parses`
test "t117_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpRmDirWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-rm-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t117_recursive_delete_fake`
test "t117_recursive_delete_fake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "250 CWD /tmp/stale ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 DELE old.txt ok\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 DELE nested.bin ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD sub ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD empty ok\r\n" ++
        "250 DELE linkname ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD stale ok\r\n" ++
        "221 Goodbye\r\n" }};
    const root_listing =
        "-rw-r--r-- 1 user group 5 Jan 02 12:00 old.txt\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 sub\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 empty\r\n" ++
        "lrwxrwxrwx 1 user group 6 Jan 02 12:00 linkname -> target\r\n";
    const sub_listing =
        "-rw-r--r-- 1 user group 6 Jan 02 12:00 nested.bin\r\n";
    const data1_events = [_]FakeTcpEvent{.{ .data = root_listing }};
    const data2_events = [_]FakeTcpEvent{.{ .data = sub_listing }};
    var data1 = FakeTcpClient.init(t.ctx.allocator, &data1_events);
    defer data1.deinit();
    var data2 = FakeTcpClient.init(t.ctx.allocator, &data2_events);
    defer data2.deinit();
    var data3 = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data3.deinit();
    const data_clients = [_]*FakeTcpClient{ &data1, &data2, &data3 };
    var backend = test_backend.FakeDataBackend{
        .passive_clients = data_clients[0..],
    };
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();

    _ = try runFtpRmDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/tmp/stale",
            "-V",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), backend.passive_index);
    try std.testing.expectEqual(@as(usize, 21), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "CWD /tmp/stale\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "DELE linkname\r\n",
        control.sent.items[17],
    );
    try std.testing.expectEqualStrings(
        "RMD stale\r\n",
        control.sent.items[19],
    );
    try std.testing.expectEqualStrings(
        "Entering directory /tmp/stale\n" ++
            "Deleting file old.txt\n" ++
            "Entering directory sub\n" ++
            "Deleting file nested.bin\n" ++
            "Leaving directory sub\n" ++
            "Deleting directory sub\n" ++
            "Entering directory empty\n" ++
            "Leaving directory empty\n" ++
            "Deleting directory empty\n" ++
            "Deleting file linkname\n" ++
            "Deleting directory /tmp/stale\n",
        t.stdoutText(),
    );
}
