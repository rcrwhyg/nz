//! 工具 115：递归下载 FTP 目录（ftp-get-dir）。
//!
//! 对照 `spec/netwox/ftp/115.md`、`tools/000115.c` 与
//! `modules/ftp/ftpclient.c`：登录并切换到二进制模式，CWD 到远端目录，
//! 逐层 LIST、创建本地目录、RETR 下载文件并保持 CWD .. 回退。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 115 失败。
pub const FtpGetDirError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    remote_dir: []const u8,
    local_dir: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpGetDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetDirError![]u8 {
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
pub fn runFtpGetDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpGetDirError![]u8 {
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
) FtpGetDirError!void {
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
                return FtpGetDirError.Channel;
            };
    session.getDirectoryRecursive(
        ctx.allocator,
        data_backend,
        local_ip,
        options.remote_dir,
        options.local_dir,
        ctx.stdout,
    ) catch |recursive_error| {
        return ftp_common.failFtp(
            recursive_error,
            failure,
            "FTP recursive get",
        );
    };
    ctx.stdout.flush() catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpGetDirError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpGetDirError!ParseOutcome {
    const schema = tool_schemas.tool115Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpGetDirError.Parse,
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
                .local_dir = values.getString('f').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(115).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -F|--remote-dir    remote directory (required)");
    try buf.writeAll("\n  -f|--local-dir     local directory (required)");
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

// spec `t115_help_parses`
test "t115_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpGetDirWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-get-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--local-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t115_recursive_get_fake`
test "t115_recursive_get_fake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "mirror" },
    );
    try std.Io.Dir.cwd().createDir(
        t.ctx.io,
        local_root,
        .default_dir,
    );
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "250 CWD /pub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "221 Goodbye\r\n" }};
    const root_listing =
        "-rw-r--r-- 1 user group 5 Jan 02 12:00 root.txt\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 sub\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 empty\r\n";
    const sub_listing =
        "-rw-r--r-- 1 user group 6 Jan 02 12:00 nested.bin\r\n";
    const data1_events = [_]FakeTcpEvent{.{ .data = root_listing }};
    const data2_events = [_]FakeTcpEvent{.{ .data = "root!" }};
    const data3_events = [_]FakeTcpEvent{.{ .data = sub_listing }};
    const data4_events = [_]FakeTcpEvent{.{ .data = "nested" }};
    var data1 = FakeTcpClient.init(t.ctx.allocator, &data1_events);
    defer data1.deinit();
    var data2 = FakeTcpClient.init(t.ctx.allocator, &data2_events);
    defer data2.deinit();
    var data3 = FakeTcpClient.init(t.ctx.allocator, &data3_events);
    defer data3.deinit();
    var data4 = FakeTcpClient.init(t.ctx.allocator, &data4_events);
    defer data4.deinit();
    var data5 = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data5.deinit();
    const data_clients = [_]*FakeTcpClient{
        &data1,
        &data2,
        &data3,
        &data4,
        &data5,
    };
    var backend = test_backend.FakeDataBackend{
        .passive_clients = data_clients[0..],
    };
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();

    _ = try runFtpGetDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "/pub",
            "-f", local_root,
            "-V",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqual(@as(usize, 5), backend.passive_index);
    try std.testing.expectEqual(@as(usize, 19), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "CWD /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "RETR nested.bin\r\n",
        control.sent.items[12],
    );
    try std.testing.expectEqualStrings(
        "CWD ..\r\n",
        control.sent.items[17],
    );

    const root_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "root.txt" },
    );
    const sub_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "sub" },
    );
    const nested_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ sub_path, "nested.bin" },
    );
    const empty_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "empty" },
    );
    const expected_output = try t.ctx.allocator.print(
        "{s}\n{s}\n{s}\n{s}\n",
        .{ root_path, sub_path, nested_path, empty_path },
    );
    try std.testing.expectEqualStrings(expected_output, t.stdoutText());

    const root_contents = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        root_path,
        t.ctx.allocator,
        .limited(16),
    );
    try std.testing.expectEqualStrings("root!", root_contents);
    const nested_contents = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        nested_path,
        t.ctx.allocator,
        .limited(16),
    );
    try std.testing.expectEqualStrings("nested", nested_contents);
    const empty_stat = try std.Io.Dir.cwd().statFile(
        t.ctx.io,
        empty_path,
        .{},
    );
    try std.testing.expectEqual(std.Io.File.Kind.directory, empty_stat.kind);
}
