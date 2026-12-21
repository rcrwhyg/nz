//! 工具 180：查询 SNTP 服务器并显示时间（sntp-client）。
//!
//! 对照 `spec/netwox/sntp/180.md` 与 `tools/000180.c`：通过 UDP 默认端口
//! 123 发送版本 3、mode=client 的 48 字节请求；在超时内接受源端点匹配、
//! 版本相同且 mode=server 的应答，显示 Transmit Timestamp。v1 复用
//! `dat/time.zig` 的 UTC 展示，本地时区转换仍与工具 187 共缺口。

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
const Ntp = nz_net.pkt.ntp;
const SockInfo = nz_net.net.sock.SockInfo;
const client_socket = nz_net.net.sock;

const default_ntp_port: u16 = 123;
const display_radio_keys = [_]u8{ 'r', 'u', 'h', 's', 'n' };

/// 工具 180 失败。
pub const SntpClientError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟套接字或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 套接字打开、发送或接收失败。
    Channel,
    /// SNTP 请求编码失败。
    Encode,
    /// 等待应答超时。
    Timeout,
} || error{OutOfMemory};

const DisplayFormat = enum {
    rfc822,
    unix_date,
    human,
    seconds,
    seconds_nanoseconds,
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
    version: u3,
    display: DisplayFormat,
    timeout_ms: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 客户端通道。
pub fn runSntpClient(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SntpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var client = client_socket.openUdpClient(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return SntpClientError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP client");
                    return SntpClientError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP socket", null);
                    return SntpClientError.Channel;
                },
            };
            defer client.close();
            return query(ctx, options, &client, failure);
        },
    }
}

/// 注入 UDP 客户端运行（测试/回放）。
pub fn runSntpClientWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) SntpClientError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            return query(ctx, options, client, failure);
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) SntpClientError!void {
    if (options.device != null or options.source_ethernet != null or
        options.destination_ethernet != null)
    {
        setNotImplemented(failure, "virtual UDP client");
        return SntpClientError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return SntpClientError.NotImplemented;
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

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SntpClientError!ParseOutcome {
    const schema = tool_schemas.tool180Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SntpClientError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const destination_text = values.getString('i').?;
            const destination_ip = IpAddress.parse(destination_text) catch {
                setInvalid(failure, "dst-ip", destination_text);
                return SntpClientError.Parse;
            };
            const destination_port = try parsePortOption(
                values,
                'p',
                "dst-port",
                default_ntp_port,
                failure,
            );
            var source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                0,
                failure,
            );
            // 对照 C：SNTP 缺省使用源端口 123；显式 0 也会回落为 123。
            if (source_port == 0) source_port = default_ntp_port;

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

            const version_u32 = values.getU32('V') orelse 3;
            if (version_u32 > 7) {
                setInvalid(failure, "version", "expected 0-7");
                return SntpClientError.Parse;
            }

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
                .version = @intCast(version_u32),
                .display = try parseDisplayFormat(values, failure),
                .timeout_ms = values.getU32('T') orelse 2000,
            } };
        },
    }
}

fn parseDisplayFormat(
    values: *const ParsedArgs,
    failure: ?*Fail,
) SntpClientError!DisplayFormat {
    var chosen: ?u8 = null;
    for (display_radio_keys) |key| {
        if (!values.isset(key)) continue;
        if (!(values.getBool(key) orelse false)) continue;
        if (chosen != null) {
            if (failure) |f| f.* = .{ .conflict = "display options" };
            return SntpClientError.Parse;
        }
        chosen = key;
    }

    const key = chosen orelse blk: {
        // 显式 +r 取消了唯一默认项，且未选其他格式。
        if (values.isset('r')) {
            if (failure) |f| {
                f.* = .{
                    .invalid_state = .{
                        .subject = "display option",
                        .detail = "must select one format",
                    },
                };
            }
            return SntpClientError.Parse;
        }
        break :blk 'r';
    };
    return switch (key) {
        'r' => .rfc822,
        'u' => .unix_date,
        'h' => .human,
        's' => .seconds,
        'n' => .seconds_nanoseconds,
        else => unreachable,
    };
}

fn query(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    failure: ?*Fail,
) SntpClientError![]u8 {
    const request_header = Ntp.NtpHeader.defaultRequest(
        @as(u32, options.version),
    ) catch return SntpClientError.Encode;
    const request = request_header.encode(ctx.allocator) catch |encode_error|
        switch (encode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return SntpClientError.Encode,
        };
    defer ctx.allocator.free(request);

    client.send(request) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setNotImplemented(failure, "UDP send");
            return SntpClientError.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "UDP send");
            return SntpClientError.Channel;
        },
    };

    var buffer: [65536]u8 = undefined;
    const deadline = std.Io.Clock.Timestamp.fromNow(ctx.io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(@intCast(options.timeout_ms)),
    });
    var first_wait = true;
    while (true) {
        const wait_ms = if (first_wait)
            options.timeout_ms
        else
            try remainingTimeout(ctx, deadline, failure);
        first_wait = false;

        const received = client.receive(&buffer, wait_ms) catch |receive_error|
            switch (receive_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP receive");
                    return SntpClientError.NotImplemented;
                },
                else => {
                    setOperationFailure(failure, "UDP receive");
                    return SntpClientError.Channel;
                },
            };
        const datagram = received orelse {
            setOperationFailure(failure, "SNTP query");
            return SntpClientError.Timeout;
        };
        if (datagram.truncated) continue;
        if (!datagramMatches(datagram, options)) continue;

        const header = Ntp.NtpHeader.decode(datagram.data) catch continue;
        if (header.version != options.version) continue;
        if (header.mode != .server) continue;
        const unix_time = Ntp.timestampToUnix(header.transmit_timestamp) catch
            continue;
        return formatTime(ctx.allocator, options.display, unix_time);
    }
}

fn remainingTimeout(
    ctx: *RunCtx,
    deadline: std.Io.Clock.Timestamp,
    failure: ?*Fail,
) SntpClientError!u32 {
    const remaining = deadline.durationFromNow(ctx.io);
    if (remaining.raw.nanoseconds <= 0) {
        setOperationFailure(failure, "SNTP query");
        return SntpClientError.Timeout;
    }
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(milliseconds, @as(i96, std.math.maxInt(u32))));
}

fn datagramMatches(
    datagram: client_socket.ReceivedDatagram,
    options: Options,
) bool {
    if (datagram.source_port != options.destination_port) return false;
    return datagram.source.eql(options.destination_ip);
}

fn formatTime(
    allocator: std.mem.Allocator,
    display: DisplayFormat,
    unix_time: Ntp.UnixTime,
) SntpClientError![]u8 {
    const date_time = nz_net.dat.fromUnixSeconds(
        unix_time.seconds,
        unix_time.nanoseconds,
    );
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    switch (display) {
        .rfc822 => try date_time.formatRfc822(&buf),
        .unix_date => try date_time.formatUnixDate(&buf),
        .human => try date_time.formatHuman(&buf),
        .seconds => try buf.print("{d}", .{unix_time.seconds}),
        .seconds_nanoseconds => try buf.print(
            "{d}:{d}",
            .{ unix_time.seconds, unix_time.nanoseconds },
        ),
    }
    return buf.toOwned();
}

fn parsePortOption(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    default_port: u16,
    failure: ?*Fail,
) SntpClientError!u16 {
    if (!values.isset(key)) return default_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return SntpClientError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SntpClientError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return SntpClientError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SntpClientError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return SntpClientError.Parse;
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
    const meta = tool_schemas.textMetaForTool(180).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        destination IP address (required)");
    try buf.writeAll("\n  -p|--dst-port      destination port (advanced, default: 123)");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 123)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
    try buf.writeAll("\n  -d|--device        virtual client device (advanced)");
    try buf.writeAll("\n  -E|--src-eth       virtual client source Ethernet (advanced)");
    try buf.writeAll("\n  -e|--dst-eth       virtual client destination Ethernet (advanced)");
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll("\n  -V|--version       SNTP protocol version (advanced, default: 3)");
    try buf.writeAll("\n  -r|--disp-rfc822   RFC 822 format (default)");
    try buf.writeAll("\n  -u|--disp-unixdate date(1) format");
    try buf.writeAll("\n  -h|--disp-human    human readable format");
    try buf.writeAll("\n  -s|--disp-sec      seconds");
    try buf.writeAll("\n  -n|--disp-secnsec  seconds + nanoseconds");
    try buf.writeAll("\n  -T|--timeout       timeout in milliseconds (advanced, default: 2000)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const FakeResponse = client_socket.FakeResponse;
const FakeUdpClient = client_socket.FakeUdpClient;

fn buildResponse(
    allocator: std.mem.Allocator,
    version: u3,
    mode: Ntp.Mode,
    timestamp: Ntp.NtpTimestamp,
) ![]u8 {
    const header = Ntp.NtpHeader{
        .version = version,
        .mode = mode,
        .transmit_timestamp = timestamp,
    };
    return header.encode(allocator);
}

fn destinationIp() !IpAddress {
    return IpAddress.parse("192.0.2.123");
}

// spec `t180_help_parses`
test "t180_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runSntpClientWith(&t.ctx, &.{"--help"}, &fake, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "sntp-client") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dst-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--version") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--disp-rfc822") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--timeout") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.sent.items.len);
}

// spec `t180_rfc822_default`
test "t180_rfc822_default" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const response = try buildResponse(
        t.ctx.allocator,
        3,
        .server,
        .{ .seconds = Ntp.unix_epoch_offset, .fraction = 0 },
    );
    const responses = [_]FakeResponse{.{
        .source = try destinationIp(),
        .source_port = 123,
        .payload = response,
    }};
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();

    const output = try runSntpClientWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.123" },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings(
        "Thu,  1 Jan 1970 00:00:00 +0000",
        output,
    );
    try std.testing.expectEqual(@as(usize, 1), fake.sent.items.len);
    const request = try Ntp.NtpHeader.decode(fake.sent.items[0]);
    try std.testing.expectEqual(@as(u3, 3), request.version);
    try std.testing.expectEqual(Ntp.Mode.client, request.mode);
}

// spec `t180_timeout_2000`
test "t180_timeout_2000" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var failure: Fail = .none;

    const result = runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123" },
        &fake,
        &failure,
    );
    try std.testing.expectError(SntpClientError.Timeout, result);
    try std.testing.expectEqual(@as(u32, 2000), fake.timeout_requests.items[0]);
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "SNTP query") != null);
}

test "t180_custom_version_timeout_and_seconds_display" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const response = try buildResponse(
        t.ctx.allocator,
        4,
        .server,
        .{ .seconds = Ntp.unix_epoch_offset + 123, .fraction = 0 },
    );
    const responses = [_]FakeResponse{.{
        .source = try destinationIp(),
        .source_port = 123,
        .payload = response,
    }};
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();

    const output = try runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123", "-V", "4", "-s", "-T", "1500" },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("123", output);
    const request = try Ntp.NtpHeader.decode(fake.sent.items[0]);
    try std.testing.expectEqual(@as(u3, 4), request.version);
    try std.testing.expectEqual(@as(u32, 1500), fake.timeout_requests.items[0]);
}

test "t180_ignores_mismatched_replies_until_valid" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const wrong_source = try buildResponse(
        t.ctx.allocator,
        3,
        .server,
        .{ .seconds = Ntp.unix_epoch_offset + 1, .fraction = 0 },
    );
    const wrong_mode = try buildResponse(
        t.ctx.allocator,
        3,
        .client,
        .{ .seconds = Ntp.unix_epoch_offset + 2, .fraction = 0 },
    );
    const wrong_version = try buildResponse(
        t.ctx.allocator,
        4,
        .server,
        .{ .seconds = Ntp.unix_epoch_offset + 3, .fraction = 0 },
    );
    const valid = try buildResponse(
        t.ctx.allocator,
        3,
        .server,
        .{ .seconds = Ntp.unix_epoch_offset + 42, .fraction = 0 },
    );
    const responses = [_]FakeResponse{
        .{
            .source = try IpAddress.parse("192.0.2.124"),
            .source_port = 123,
            .payload = wrong_source,
        },
        .{
            .source = try destinationIp(),
            .source_port = 123,
            .payload = wrong_mode,
        },
        .{
            .source = try destinationIp(),
            .source_port = 123,
            .payload = wrong_version,
        },
        .{
            .source = try destinationIp(),
            .source_port = 123,
            .payload = valid,
        },
    };
    var fake = FakeUdpClient.init(t.ctx.allocator, &responses);
    defer fake.deinit();

    const output = try runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123", "-s" },
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("42", output);
    try std.testing.expectEqual(@as(usize, 4), fake.timeout_requests.items.len);
    try std.testing.expectEqual(@as(u32, 2000), fake.timeout_requests.items[0]);
}

test "t180_radio_conflict_and_advanced_transport_gap" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var conflict_failure: Fail = .none;

    const conflict = runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123", "-u", "-s" },
        &fake,
        &conflict_failure,
    );
    try std.testing.expectError(SntpClientError.Parse, conflict);
    const conflict_text = try conflict_failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, conflict_text, "mutually exclusive") != null);

    var virtual_failure: Fail = .none;
    const virtual = runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123", "-d", "eth0" },
        &fake,
        &virtual_failure,
    );
    try std.testing.expectError(SntpClientError.NotImplemented, virtual);
    const virtual_text = try virtual_failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, virtual_text, "not implemented") != null);
}

test "t180_defaults_and_port_fallback" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "-i", "192.0.2.123" },
        null,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(@as(u16, 123), options.destination_port);
            try std.testing.expectEqual(@as(u16, 123), options.source_port);
            try std.testing.expectEqual(@as(u3, 3), options.version);
            try std.testing.expectEqual(@as(u32, 2000), options.timeout_ms);
            try std.testing.expectEqual(DisplayFormat.rfc822, options.display);
        },
    }
}

test "t180_rejects_invalid_destination_and_version" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeUdpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();
    var failure: Fail = .none;

    const bad_ip = runSntpClientWith(
        &t.ctx,
        &.{ "-i", "not-an-ip" },
        &fake,
        &failure,
    );
    try std.testing.expectError(SntpClientError.Parse, bad_ip);

    const bad_version = runSntpClientWith(
        &t.ctx,
        &.{ "-i", "192.0.2.123", "-V", "8" },
        &fake,
        &failure,
    );
    try std.testing.expectError(SntpClientError.Parse, bad_version);
}
