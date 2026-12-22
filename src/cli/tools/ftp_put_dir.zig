//! 工具 116：递归上传本地目录到 FTP 服务器（ftp-put-dir）。
//!
//! 对照 `spec/netwox/ftp/116.md`、`tools/000116.c` 与
//! `modules/ftp/ftpclient.c`：登录并切换二进制模式，远端 MKD/CWD 后
//! 按名称顺序遍历本地目录，逐个 STOR 文件并递归 MKD/CWD 子目录。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const ftp_common = @import("ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 116 失败。
pub const FtpPutDirError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    local_dir: []const u8,
    remote_dir: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpPutDir(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpPutDirError![]u8 {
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
pub fn runFtpPutDirWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpPutDirError![]u8 {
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
) FtpPutDirError!void {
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
                return FtpPutDirError.Channel;
            };
    session.putDirectoryRecursive(
        ctx.allocator,
        data_backend,
        local_ip,
        options.local_dir,
        options.remote_dir,
        ctx.stdout,
    ) catch |recursive_error| {
        return ftp_common.failFtp(
            recursive_error,
            failure,
            "FTP recursive put",
        );
    };
    ctx.stdout.flush() catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpPutDirError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpPutDirError!ParseOutcome {
    const schema = tool_schemas.tool116Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpPutDirError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .common = try ftp_common.parseBaseOptions(
                    values,
                    failure,
                ),
                .local_dir = values.getString('f').?,
                .remote_dir = values.getString('F').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(116).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -f|--local-dir     local directory (required)");
    try buf.writeAll("\n  -F|--remote-dir    remote directory (required)");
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

// spec `t116_help_parses`
test "t116_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpPutDirWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-put-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--local-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-dir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
}

// spec `t116_recursive_put_fake`
test "t116_recursive_put_fake" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "source" },
    );
    try std.Io.Dir.cwd().createDir(
        t.ctx.io,
        local_root,
        .default_dir,
    );
    const sub_dir = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "sub" },
    );
    const empty_dir = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "empty" },
    );
    try std.Io.Dir.cwd().createDir(t.ctx.io, sub_dir, .default_dir);
    try std.Io.Dir.cwd().createDir(t.ctx.io, empty_dir, .default_dir);
    const root_file = try std.fs.path.join(
        t.ctx.allocator,
        &.{ local_root, "root.txt" },
    );
    const nested_file = try std.fs.path.join(
        t.ctx.allocator,
        &.{ sub_dir, "nested.bin" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = root_file,
        .data = "alpha",
    });
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = nested_file,
        .data = "beta",
    });

    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "250 MKD /remote ok\r\n" ++
        "250 CWD /remote ok\r\n" ++
        "250 MKD empty ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 MKD sub ok\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "221 Goodbye\r\n" }};
    var data1 = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data1.deinit();
    var data2 = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer data2.deinit();
    const data_clients = [_]*FakeTcpClient{ &data1, &data2 };
    var backend = test_backend.FakeDataBackend{
        .passive_clients = &data_clients,
    };
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();

    _ = try runFtpPutDirWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-f", local_root,
            "-F", "/remote",
            "-V",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), backend.passive_index);
    try std.testing.expectEqual(@as(usize, 16), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "MKD /remote\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "STOR root.txt\r\n",
        control.sent.items[9],
    );
    try std.testing.expectEqualStrings(
        "STOR nested.bin\r\n",
        control.sent.items[13],
    );
    try std.testing.expectEqualStrings("alpha", data1.sent.items[0]);
    try std.testing.expectEqualStrings("beta", data2.sent.items[0]);

    const expected_output = try t.ctx.allocator.print(
        "{s}\n{s}\n{s}\n{s}\n",
        .{ empty_dir, root_file, sub_dir, nested_file },
    );
    try std.testing.expectEqualStrings(expected_output, t.stdoutText());
}
