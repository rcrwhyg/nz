//! 工具 111：列出 FTP 远端目录（ftp-ls）。
//!
//! 对照 `spec/netwox/ftp/111.md`、`tools/000111.c` 与
//! `modules/ftp/ftpclient.c`：登录后按 `--passive` 选择 PASV/EPSV 或
//! PORT/EPRT 数据通道，发送 `LIST --dir`，解析 Unix 风格目录行并输出
//! `file of size`、`dir`、`link to`。测试注入假控制/数据 TCP 通道。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const ftp_common = @import("../common/ftp_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ftp = nz_net.net.ftp;

/// 工具 111 失败。
pub const FtpLsError = ftp_common.Error;

const Options = struct {
    common: ftp_common.Options,
    dirname: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP 控制连接与主动/被动数据通道。
pub fn runFtpLs(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpLsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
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
pub fn runFtpLsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    control: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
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
) FtpLsError!void {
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

    const entries = if (options.common.passive)
        try listPassive(ctx, options, &session, data_backend, failure)
    else blk: {
        const local_ip = control.localIp() orelse {
            ftp_common.setOperationFailure(
                failure,
                "FTP local address",
            );
            return FtpLsError.Channel;
        };
        break :blk try listActive(
            ctx,
            options,
            &session,
            local_ip,
            data_backend,
            failure,
        );
    };
    defer ftp.freeDirectoryEntries(ctx.allocator, entries);

    try renderEntries(ctx, entries, failure);
    ctx.stdout.flush() catch {
        ftp_common.setOperationFailure(failure, "FTP output");
        return FtpLsError.Output;
    };
}

fn listPassive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]ftp.DirectoryEntry {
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
    session.startList(options.dirname) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP LIST");
    };
    const entries = ftp.readDirectoryEntries(
        ctx.allocator,
        ctx.io,
        data,
        options.common.timeout_ms,
    ) catch |read_error| {
        return ftp_common.failFtp(
            read_error,
            failure,
            "FTP directory data",
        );
    };
    errdefer ftp.freeDirectoryEntries(ctx.allocator, entries);
    session.finishData() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP transfer end",
        );
    };
    return entries;
}

fn listActive(
    ctx: *RunCtx,
    options: Options,
    session: anytype,
    local_ip: nz_net.net.ip.IpAddress,
    data_backend: anytype,
    failure: ?*Fail,
) FtpLsError![]ftp.DirectoryEntry {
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
    session.startList(options.dirname) catch |session_error| {
        return ftp_common.failFtp(session_error, failure, "FTP LIST");
    };
    const data = listener.accept() catch |accept_error| {
        return ftp_common.failFtp(
            accept_error,
            failure,
            "FTP active accept",
        );
    };
    defer data.close();
    const entries = ftp.readDirectoryEntries(
        ctx.allocator,
        ctx.io,
        data,
        options.common.timeout_ms,
    ) catch |read_error| {
        return ftp_common.failFtp(
            read_error,
            failure,
            "FTP directory data",
        );
    };
    errdefer ftp.freeDirectoryEntries(ctx.allocator, entries);
    session.finishData() catch |session_error| {
        return ftp_common.failFtp(
            session_error,
            failure,
            "FTP transfer end",
        );
    };
    return entries;
}

fn renderEntries(
    ctx: *RunCtx,
    entries: []const ftp.DirectoryEntry,
    failure: ?*Fail,
) FtpLsError!void {
    for (entries) |entry| {
        switch (entry.kind) {
            .file => ctx.stdout.print(
                "{s} (file of size {d})\n",
                .{ entry.name, entry.file_size },
            ) catch {
                ftp_common.setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            .directory => ctx.stdout.print(
                "{s} (dir)\n",
                .{entry.name},
            ) catch {
                ftp_common.setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            .link => ctx.stdout.print(
                "{s} (link to {s})\n",
                .{ entry.name, entry.link_target orelse "" },
            ) catch {
                ftp_common.setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
            else => ctx.stdout.print(
                "{s}\n",
                .{entry.name},
            ) catch {
                ftp_common.setOperationFailure(failure, "FTP output");
                return FtpLsError.Output;
            },
        }
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpLsError!ParseOutcome {
    const schema = tool_schemas.tool111Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return FtpLsError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .common = try ftp_common.parseBaseOptions(
                    values,
                    failure,
                ),
                .dirname = values.getString('D').?,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(111).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        FTP server address (required)");
    try buf.writeAll("\n  -u|--user          username (default: anonymous)");
    try buf.writeAll("\n  -a|--pass          password (default: user@)");
    try buf.writeAll("\n  -V|--passive       use passive PASV/EPSV transfer");
    try buf.writeAll("\n  -D|--dir           remote directory to list (required)");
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

const harness = @import("../../test_harness.zig");
const test_backend = @import("../common/ftp_test_backend.zig");
const FakeTcpClient = nz_net.net.sock.FakeTcpClient;
const FakeTcpEvent = nz_net.net.sock.FakeTcpEvent;
const IpAddress = nz_net.net.ip.IpAddress;

// spec `t111_help_parses`
test "t111_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};

    const output = try runFtpLsWith(
        &t.ctx,
        &.{"--help"},
        &control,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "ftp-ls") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--passive") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dir") != null);
}

// spec `t111_lists_remote_dir`
test "t111_lists_remote_dir" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data connection\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "drwxr-xr-x 2 alice staff 4096 Jan 02 12:00 docs\r\n" ++
        "-rw-r--r-- 1 alice staff 12 Jan 02 12:00 report final.txt\r\n" ++
        "lrwxrwxrwx 1 alice staff 4 Jan 02 12:00 latest -> docs\r\n" ++
        "drwxr-xr-x 2 alice staff 4096 Jan 02 12:00 .\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .passive_client = &data };

    _ = try runFtpLsWith(
        &t.ctx,
        &.{
            "-i",   "192.0.2.10",
            "-p",   "2121",
            "-u",   "alice",
            "-a",   "secret",
            "-V",   "-D",
            "/pub",
        },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings(
        "docs (dir)\n" ++
            "report final.txt (file of size 12)\n" ++
            "latest (link to docs)\n",
        t.stdoutText(),
    );
    const endpoint = backend.passive_endpoint.?;
    try std.testing.expect(endpoint.ip.eql(
        try IpAddress.parse("192.0.2.10"),
    ));
    try std.testing.expectEqual(@as(u16, 50_000), endpoint.port);
    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER alice\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS secret\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "LIST /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[4]);
}

// spec `t111_anonymous_defaults`
test "t111_anonymous_defaults" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const control_events = [_]FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 PORT command successful\r\n" ++
        "150 Opening data connection\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]FakeTcpEvent{.{ .data = "-rw-r--r-- 1 user staff 7 Jan 02 2026 alpha.txt\r\n" }};
    var control = FakeTcpClient.init(t.ctx.allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.20");
    var data = FakeTcpClient.init(t.ctx.allocator, &data_events);
    defer data.deinit();
    var backend = test_backend.FakeDataBackend{ .active_client = &data };

    _ = try runFtpLsWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-D", "/pub" },
        &control,
        &backend,
        null,
    );
    try std.testing.expectEqualStrings(
        "alpha.txt (file of size 7)\n",
        t.stdoutText(),
    );
    try std.testing.expect(backend.active_local_ip.?.eql(
        try IpAddress.parse("192.0.2.20"),
    ));
    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "USER anonymous\r\n",
        control.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "PASS user@\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "LIST /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[4]);
}

test "t111_invalid_values_and_virtual_transport" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var control = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer control.deinit();
    var backend = test_backend.FakeDataBackend{};
    var failure: Fail = .none;

    try std.testing.expectError(
        FtpLsError.Parse,
        runFtpLsWith(
            &t.ctx,
            &.{ "-i", "192.0.2.10", "-p", "70000", "-D", "/pub" },
            &control,
            &backend,
            &failure,
        ),
    );
    try std.testing.expectError(
        FtpLsError.Parse,
        runFtpLsWith(
            &t.ctx,
            &.{ "-i", "not-an-ip", "-D", "/pub" },
            &control,
            &backend,
            &failure,
        ),
    );
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-d", "eth0", "-D", "/pub" },
        &failure,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            const info = ftp_common.buildSockInfo(options.common);
            try std.testing.expectEqual(
                nz_net.net.sock.InitMode.virt,
                info.init_mode,
            );
            try std.testing.expectEqualStrings("eth0", info.device.?);
        },
    }
}
