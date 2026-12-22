//! 工具 176：下载 TFTP 文件并校验 MD5（tftp-get-md5）。
//!
//! 对照 `spec/netwox/ftp/176.md`、`tools/000176.c` 与
//! `modules/tftp/tftpex.c`：发送 RRQ，锁定服务器 TID，将 DATA 块流式送入
//! MD5 上下文；缺省超时 60000 ms。摘要不一致时打印实际值与期望值并以
//! `BadValue` 失败。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const tftp = nz_net.net.tftp;

const default_port: u16 = tftp.default_port;
const default_timeout_ms: u32 = 60_000;
const default_retry: u32 = tftp.default_retry;
const default_mode = tftp.Mode.octet.name;

/// 工具 176 失败。
pub const TftpGetMd5Error = tftp.Error || error{
    /// 参数解析失败。
    Parse,
    /// 虚拟 UDP 客户端或 IP 选项尚未实现。
    NotImplemented,
    /// MD5 与期望值不一致。
    BadValue,
    /// 跟踪输出失败。
    Output,
};

const Options = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    remote_file: []const u8,
    wanted_md5: []const u8,
    mode: []const u8,
    timeout_ms: u32,
    retry: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 客户端通道。
pub fn runTftpGetMd5(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpGetMd5Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var transport = client_socket.openUdpClient(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return TftpGetMd5Error.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP client");
                    return TftpGetMd5Error.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP socket", null);
                    return TftpGetMd5Error.Channel;
                },
            };
            defer transport.close();
            try execute(ctx, options, &transport, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runTftpGetMd5With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    failure: ?*Fail,
) TftpGetMd5Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try execute(ctx, options, transport, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TftpGetMd5Error!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual UDP client");
        return TftpGetMd5Error.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return TftpGetMd5Error.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_client,
        .init_mode = client_socket.clientInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.destination_ethernet != null,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .remote_ip = options.destination_ip,
        .remote_port = options.destination_port,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .destination_ethernet = options.destination_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn execute(
    ctx: *RunCtx,
    options: Options,
    transport: anytype,
    failure: ?*Fail,
) TftpGetMd5Error!void {
    var client = tftp.Client.init(
        ctx.allocator,
        ctx.io,
        .{
            .destination_ip = options.destination_ip,
            .destination_port = options.destination_port,
            .timeout_ms = options.timeout_ms,
            .retry = options.retry,
        },
        ctx.stdout,
    );
    const digest = client.getFileMd5(
        transport,
        options.remote_file,
        .{ .name = options.mode },
    ) catch |download_error| return failTftp(download_error, failure);
    const actual = nz_net.dat.hexDigest(ctx.allocator, &digest) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(actual);

    if (std.mem.eql(u8, actual, options.wanted_md5)) {
        ctx.stdout.flush() catch {
            setOperationFailure(failure, "TFTP output");
            return TftpGetMd5Error.Output;
        };
        return;
    }
    ctx.stdout.print(
        "MD5 is {s} instead of {s}\n",
        .{ actual, options.wanted_md5 },
    ) catch {
        setOperationFailure(failure, "TFTP output");
        return TftpGetMd5Error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TFTP output");
        return TftpGetMd5Error.Output;
    };
    setOperationFailure(failure, "TFTP MD5 check");
    return TftpGetMd5Error.BadValue;
}

fn failTftp(
    value: tftp.Error,
    failure: ?*Fail,
) TftpGetMd5Error {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TFTP parameter", "invalid");
            return TftpGetMd5Error.Parse;
        },
        error.Channel => {
            setOperationFailure(failure, "TFTP channel");
            return TftpGetMd5Error.Channel;
        },
        error.Timeout => {
            setOperationFailure(failure, "TFTP timeout");
            return TftpGetMd5Error.Timeout;
        },
        error.Protocol => {
            setOperationFailure(failure, "TFTP protocol");
            return TftpGetMd5Error.Protocol;
        },
        error.RemoteError => {
            setOperationFailure(failure, "TFTP remote error");
            return TftpGetMd5Error.RemoteError;
        },
        error.FileIo => {
            setOperationFailure(failure, "TFTP file");
            return TftpGetMd5Error.FileIo;
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpGetMd5Error!ParseOutcome {
    const schema = tool_schemas.tool176Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TftpGetMd5Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TftpGetMd5Error.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                default_port,
                failure,
            );
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                0,
                failure,
            );
            const source_ip = try parseOptionalIp(
                values,
                'I',
                "src-ip",
                failure,
            );
            const source_ethernet = try parseOptionalEthernet(
                values,
                'E',
                "src-eth",
                failure,
            );
            const destination_ethernet = try parseOptionalEthernet(
                values,
                'e',
                "dst-eth",
                failure,
            );
            return .{ .options = .{
                .destination_ip = destination_ip,
                .destination_port = destination_port,
                .source_ip = source_ip,
                .source_port = source_port,
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .destination_ethernet = destination_ethernet,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .remote_file = values.getString('F').?,
                .wanted_md5 = values.getString('s').?,
                .mode = values.getString('m') orelse default_mode,
                .timeout_ms = values.getU32('T') orelse default_timeout_ms,
                .retry = values.getU32('R') orelse default_retry,
            } };
        },
    }
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    fallback_port: u16,
    failure: ?*Fail,
) TftpGetMd5Error!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TftpGetMd5Error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpGetMd5Error!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TftpGetMd5Error.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpGetMd5Error!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TftpGetMd5Error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setNotImplemented(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .not_implemented = subject };
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(176).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        TFTP server address (required)");
    try buf.writeAll("\n  -p|--dst-port      server port (advanced, default: 69)");
    try buf.writeAll("\n  -F|--remote-file   remote file name (required)");
    try buf.writeAll("\n  -s|--md5           expected MD5 digest (required)");
    try buf.writeAll("\n  -m|--mode          octet or netascii (default: octet)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 60000)",
    );
    try buf.writeAll("\n  -R|--retry         retry count (advanced, default: 3)");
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
const FakeUdpClient = client_socket.FakeUdpClient;
const FakeResponse = client_socket.FakeResponse;

// spec `t176_help_parses`
test "t176_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();

    const output = try runTftpGetMd5With(
        &t.ctx,
        &.{"--help"},
        &transport,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tftp-get-md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--md5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--mode") != null);
}

// spec `t176_timeout_default_60000`
test "t176_timeout_default_60000" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{
        "-i", "192.0.2.10",
        "-F", "hello.txt",
        "-s", "5d41402abc4b2a76b9719d911017c592",
    }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u32, 60_000), options.timeout_ms);
            try std.testing.expectEqual(@as(u32, 3), options.retry);
            try std.testing.expectEqual(@as(u16, 69), options.destination_port);
            try std.testing.expectEqualStrings("octet", options.mode);
        },
    }
}

// spec `t176_md5_check`
test "t176_md5_check" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const packet = try tftp.encodeData(t.ctx.allocator, 1, "hello");
    defer t.ctx.allocator.free(packet);
    const responses = [_]FakeResponse{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 50_010,
        .payload = packet,
    }};
    var transport = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer transport.deinit();

    const output = try runTftpGetMd5With(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "hello.txt",
            "-s", "5d41402abc4b2a76b9719d911017c592",
        },
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings("", t.stdoutText());
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    try std.testing.expectEqual(@as(u16, 50_010), transport.last_send_port);
    try std.testing.expectEqual(
        @as(u32, 60_000),
        transport.timeout_requests.items[0],
    );
}

test "t176_md5_mismatch" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const packet = try tftp.encodeData(t.ctx.allocator, 1, "hello");
    defer t.ctx.allocator.free(packet);
    const responses = [_]FakeResponse{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 50_011,
        .payload = packet,
    }};
    var transport = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer transport.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        TftpGetMd5Error.BadValue,
        runTftpGetMd5With(
            &t.ctx,
            &.{
                "-i", "192.0.2.10",
                "-F", "hello.txt",
                "-s", "00000000000000000000000000000000",
            },
            &transport,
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
        "TFTP MD5 check failed",
        failure_text,
    );
}
