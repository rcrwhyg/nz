//! 工具 165：从 TFTP 服务器下载文件（tftp-get）。
//!
//! 对照 `spec/netwox/ftp/165.md`、`tools/000165.c` 与
//! `modules/tftp/tftpex.c`：向 UDP/69 发送 RRQ，锁定服务器返回的 TID，
//! 按 512 字节块写本地文件并逐块 ACK；缺省 octet 模式、10000 ms 超时
//! 和 3 次重试。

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
const default_timeout_ms: u32 = tftp.default_timeout_ms;
const default_retry: u32 = tftp.default_retry;
const default_mode = tftp.Mode.octet.name;

/// 工具 165 失败。
pub const TftpGetError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟 UDP 客户端或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开、发送或接收失败。
    Channel,
    /// 等待应答超时。
    Timeout,
    /// 收到无法解析或不匹配的应答。
    Protocol,
    /// 服务器返回 TFTP ERROR。
    RemoteError,
    /// 本地文件读写失败。
    FileIo,
    /// 跟踪输出失败。
    Output,
} || error{OutOfMemory};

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
    local_file: []const u8,
    mode: []const u8,
    timeout_ms: u32,
    retry: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 客户端通道。
pub fn runTftpGet(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpGetError![]u8 {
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
                    return TftpGetError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP client");
                    return TftpGetError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP socket", null);
                    return TftpGetError.Channel;
                },
            };
            defer transport.close();
            try execute(ctx, options, &transport, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runTftpGetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    transport: anytype,
    failure: ?*Fail,
) TftpGetError![]u8 {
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
) TftpGetError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual UDP client");
        return TftpGetError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return TftpGetError.NotImplemented;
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
) TftpGetError!void {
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
    client.getFile(
        transport,
        options.local_file,
        options.remote_file,
        .{ .name = options.mode },
    ) catch |download_error| return failTftp(download_error, failure);
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TFTP output");
        return TftpGetError.Output;
    };
}

fn failTftp(
    value: tftp.Error,
    failure: ?*Fail,
) TftpGetError {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "TFTP parameter", "invalid");
            return TftpGetError.Parse;
        },
        error.Channel => {
            setOperationFailure(failure, "TFTP channel");
            return TftpGetError.Channel;
        },
        error.Timeout => {
            setOperationFailure(failure, "TFTP timeout");
            return TftpGetError.Timeout;
        },
        error.Protocol => {
            setOperationFailure(failure, "TFTP protocol");
            return TftpGetError.Protocol;
        },
        error.RemoteError => {
            setOperationFailure(failure, "TFTP remote error");
            return TftpGetError.RemoteError;
        },
        error.FileIo => {
            setOperationFailure(failure, "TFTP local file");
            return TftpGetError.FileIo;
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpGetError!ParseOutcome {
    const schema = tool_schemas.tool165Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TftpGetError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return TftpGetError.Parse;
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
                .local_file = values.getString('f').?,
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
) TftpGetError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TftpGetError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpGetError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TftpGetError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpGetError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TftpGetError.Parse;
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
    const meta = tool_schemas.textMetaForTool(165).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        TFTP server address (required)");
    try buf.writeAll("\n  -p|--dst-port      server port (advanced, default: 69)");
    try buf.writeAll("\n  -F|--remote-file   remote file name (required)");
    try buf.writeAll("\n  -f|--local-file    local file name (required)");
    try buf.writeAll("\n  -m|--mode          octet or netascii (default: octet)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 10000)",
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

// spec `t165_help_parses`
test "t165_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var transport = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer transport.deinit();

    const output = try runTftpGetWith(
        &t.ctx,
        &.{"--help"},
        &transport,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tftp-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--remote-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--local-file") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--mode") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--retry") != null);
}

// spec `t165_retry_3`
test "t165_retry_3" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{
        "-i", "192.0.2.10",
        "-F", "boot.bin",
        "-f", "boot.out",
    }, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u32, 3), options.retry);
            try std.testing.expectEqual(@as(u32, 10_000), options.timeout_ms);
            try std.testing.expectEqual(@as(u16, 69), options.destination_port);
            try std.testing.expectEqualStrings("octet", options.mode);
        },
    }
}

// spec `t165_get_octet_default`
test "t165_get_octet_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "boot.bin" },
    );
    const data_packet = try tftp.encodeData(
        t.ctx.allocator,
        1,
        "abc",
    );
    defer t.ctx.allocator.free(data_packet);
    const responses = [_]FakeResponse{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 50_000,
        .payload = data_packet,
    }};
    var transport = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer transport.deinit();

    const output = try runTftpGetWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-F", "boot.bin",
            "-f", local_path,
        },
        &transport,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);
    const request = try tftp.decodePacket(transport.sent.items[0]);
    try std.testing.expectEqualStrings(
        "boot.bin",
        request.rrq.filename,
    );
    try std.testing.expectEqualStrings("octet", request.rrq.mode);
    const ack = try tftp.decodePacket(transport.sent.items[1]);
    try std.testing.expectEqual(@as(u16, 1), ack.ack);
    try std.testing.expectEqual(
        @as(u16, 50_000),
        transport.last_send_port,
    );

    const downloaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        local_path,
        t.ctx.allocator,
        .limited(16),
    );
    try std.testing.expectEqualStrings("abc", downloaded);
}

test "t165_remote_error_is_traced" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "missing.bin" },
    );
    const error_packet = [_]u8{
        0, 5, 0, 1, 'N', 'o', 0,
    };
    const responses = [_]FakeResponse{.{
        .source = try IpAddress.parse("192.0.2.10"),
        .source_port = 50_001,
        .payload = &error_packet,
    }};
    var transport = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer transport.deinit();
    var failure: Fail = .none;

    try std.testing.expectError(
        TftpGetError.RemoteError,
        runTftpGetWith(
            &t.ctx,
            &.{
                "-i", "192.0.2.10",
                "-F", "missing",
                "-f", local_path,
            },
            &transport,
            &failure,
        ),
    );
    try std.testing.expectEqualStrings(
        "Received error 1: No\n",
        t.stdoutText(),
    );
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expectEqualStrings(
        "TFTP remote error failed",
        failure_text,
    );
}
