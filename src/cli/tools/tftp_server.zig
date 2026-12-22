//! 工具 167：TFTP 服务端（tftp-server）。
//!
//! 对照 `spec/netwox/ftp/167.md`、`tools/000167.c` 与
//! `modules/tftp/tftpex.c`：监听 UDP/69，为 RRQ/WRQ 创建独立临时端口，
//! 在 `--rootdir` 约束内提供 GET/PUT，并支持允许客户端与读写开关。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const AddressFamily = client_socket.AddressFamily;
const tftp = nz_net.net.tftp;
const tftp_server = nz_net.net.tftp_server;

const default_port: u16 = tftp.default_port;
const default_timeout_ms: u32 = tftp.default_timeout_ms;
const default_retry: u32 = tftp.default_retry;

/// 工具 167 失败。
pub const TftpServerError = error{
    /// 参数解析失败。
    Parse,
    /// 虚拟 UDP 服务端或 IP 选项尚未实现。
    NotImplemented,
    /// UDP 监听或会话处理失败。
    Channel,
    /// 服务端输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    source_ip: ?IpAddress,
    source_port: u16,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    address_family: AddressFamily,
    rootdir: []const u8,
    allowed_clients: ?IpAddressSet,
    allow_get: bool,
    allow_put: bool,
    timeout_ms: u32,
    retry: u32,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 UDP 多客户监听。
pub fn runTftpServer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            const info = buildSockInfo(options);
            var listener = client_socket.openUdpServer(
                ctx.io,
                info,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return TftpServerError.Parse;
                },
                error.NotImplemented => {
                    setNotImplemented(failure, "UDP server");
                    return TftpServerError.NotImplemented;
                },
                else => {
                    setOpenFailure(failure, "UDP mulser", null);
                    return TftpServerError.Channel;
                },
            };
            defer listener.close();
            var backend = tftp_server.RealBackend.init(
                ctx.io,
                options.source_ip,
            );
            try serve(ctx, options, &listener, &backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

/// 注入 UDP 服务端与传输端口后端运行（测试/回放）。
pub fn runTftpServerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    listener: anytype,
    backend: anytype,
    failure: ?*Fail,
) TftpServerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try ensureTransportSupported(options, failure);
            try serve(ctx, options, listener, backend, failure);
            return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
        },
    }
}

fn ensureTransportSupported(
    options: Options,
    failure: ?*Fail,
) TftpServerError!void {
    if (options.device != null or options.source_ethernet != null) {
        setNotImplemented(failure, "virtual UDP server");
        return TftpServerError.NotImplemented;
    }
    if (options.ip4_options.len != 0 or options.ip6_extensions.len != 0) {
        setNotImplemented(failure, "UDP IP options");
        return TftpServerError.NotImplemented;
    }
}

fn buildSockInfo(options: Options) SockInfo {
    return .{
        .socket_type = .udp_mulser,
        .init_mode = client_socket.serverInitMode(
            options.device != null,
            options.source_ethernet != null,
            options.source_ip != null,
            options.ip4_options.len != 0,
        ),
        .local_ip = options.source_ip,
        .local_port = options.source_port,
        .address_family = options.address_family,
        .device = options.device,
        .source_ethernet = options.source_ethernet,
        .ip4_options = options.ip4_options,
        .ip6_extensions = options.ip6_extensions,
    };
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    listener: anytype,
    backend: anytype,
    failure: ?*Fail,
) TftpServerError!void {
    var allowed_clients = options.allowed_clients;
    const allowed_ptr: ?*const IpAddressSet = if (allowed_clients) |*set|
        set
    else
        null;
    var server = tftp_server.Server.init(ctx.allocator, .{
        .rootdir = options.rootdir,
        .allowed_clients = allowed_ptr,
        .allow_get = options.allow_get,
        .allow_put = options.allow_put,
        .timeout_ms = options.timeout_ms,
        .retry = options.retry,
        .trace = ctx.stdout,
    });
    server.serve(ctx.io, listener, backend) catch |serve_error|
        switch (serve_error) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Channel => {
                setOperationFailure(failure, "TFTP server");
                return TftpServerError.Channel;
            },
        };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "TFTP server output");
        return TftpServerError.Output;
    };
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TftpServerError!ParseOutcome {
    const schema = tool_schemas.tool167Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TftpServerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const source_port = try parsePortOption(
                values,
                'P',
                "src-port",
                default_port,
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
            const iptype_text = values.getString('t') orelse "ip4";
            const address_family: AddressFamily =
                if (std.mem.eql(u8, iptype_text, "ip4"))
                    .ip4
                else if (std.mem.eql(u8, iptype_text, "ip6"))
                    .ip6
                else {
                    setInvalid(failure, "iptype", iptype_text);
                    return TftpServerError.Parse;
                };
            const allowed_clients: ?IpAddressSet = if (values.isset('c')) blk: {
                const text = values.getString('c').?;
                const set = IpAddressSet.parse(
                    ctx.allocator,
                    text,
                ) catch |set_error| switch (set_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        setInvalid(failure, "allowed-clients", text);
                        return TftpServerError.Parse;
                    },
                };
                break :blk set;
            } else null;

            return .{ .options = .{
                .device = optionalNonEmpty(values.getString('d')),
                .source_ethernet = source_ethernet,
                .source_ip = source_ip,
                .source_port = source_port,
                .ip4_options = values.getString('o') orelse "",
                .ip6_extensions = values.getString('O') orelse "",
                .address_family = address_family,
                .rootdir = optionalNonEmpty(values.getString('r')) orelse ".",
                .allowed_clients = allowed_clients,
                .allow_get = values.getBool('G') orelse true,
                .allow_put = values.getBool('U') orelse true,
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
) TftpServerError!u16 {
    if (!values.isset(key)) return fallback_port;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return TftpServerError.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpServerError!?IpAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return TftpServerError.Parse;
    };
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) TftpServerError!?EthernetAddress {
    if (!values.isset(key)) return null;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return TftpServerError.Parse;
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
    const meta = tool_schemas.textMetaForTool(167).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll(
        "\n  -P|--src-port      listening port (advanced, default: 69)",
    );
    try buf.writeAll("\n  -I|--src-ip        listening IP address (advanced)");
    try buf.writeAll("\n  -r|--rootdir       local root directory (default: .)");
    try buf.writeAll(
        "\n  -c|--allowed-clients  clients allowed to connect (advanced)",
    );
    try buf.writeAll("\n  -G|--allow-get     allow RRQ downloads (default: on)");
    try buf.writeAll("\n  -U|--allow-put     allow WRQ uploads (default: on)");
    try buf.writeAll(
        "\n  -T|--timeout       timeout in milliseconds " ++
            "(advanced, default: 10000)",
    );
    try buf.writeAll("\n  -R|--retry         retry count (advanced, default: 3)");
    try buf.writeAll("\n  -d|--device        virtual server device (advanced)");
    try buf.writeAll(
        "\n  -E|--src-eth       virtual server source Ethernet (advanced)",
    );
    try buf.writeAll("\n  -o|--ip4opts       IPv4 options (advanced)");
    try buf.writeAll("\n  -O|--ip6exts       IPv6 extensions (advanced)");
    try buf.writeAll(
        "\n  -t|--iptype        IP type when src-ip is unset " ++
            "(advanced, default: ip4)",
    );
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const test_backend = @import("tftp_test_backend.zig");
const FakeUdpServer = client_socket.FakeUdpServer;
const FakeIncomingDatagram = client_socket.FakeIncomingDatagram;

// spec `t167_help_parses`
test "t167_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var listener = FakeUdpServer.init(t.ctx.allocator, &.{});
    defer listener.deinit();
    var backend = test_backend.FakeTftpServerBackend{};

    const output = try runTftpServerWith(
        &t.ctx,
        &.{"--help"},
        &listener,
        &backend,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "tftp-server") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--rootdir") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allowed-clients") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allow-get") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--allow-put") != null);
}

// spec `t167_allow_get_put_default_on`
test "t167_allow_get_put_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();

    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(options.allow_get);
            try std.testing.expect(options.allow_put);
            try std.testing.expectEqual(@as(u16, 69), options.source_port);
            try std.testing.expectEqual(@as(u32, 10_000), options.timeout_ms);
            try std.testing.expectEqual(@as(u32, 3), options.retry);
        },
    }
    const disabled = try parseOptions(&t.ctx, &.{ "+G", "+U" }, null);
    switch (disabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(!options.allow_get);
            try std.testing.expect(!options.allow_put);
        },
    }
    const enabled = try parseOptions(&t.ctx, &.{ "-G", "-U" }, null);
    switch (enabled) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expect(options.allow_get);
            try std.testing.expect(options.allow_put);
        },
    }
}

test "t167_serves_get_and_put" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    try std.Io.Dir.cwd().createDir(t.ctx.io, root, .default_dir);
    const hello_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "hello.txt" },
    );
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{
        .sub_path = hello_path,
        .data = "hello",
    });

    const getter_ip = try IpAddress.parse("192.0.2.20");
    const putter_ip = try IpAddress.parse("192.0.2.21");
    const rrq = try tftp.encodeRequest(
        t.ctx.allocator,
        .rrq,
        "hello.txt",
        tftp.Mode.octet.name,
    );
    const wrq = try tftp.encodeRequest(
        t.ctx.allocator,
        .wrq,
        "uploaded.txt",
        tftp.Mode.octet.name,
    );
    const incoming = [_]FakeIncomingDatagram{
        .{ .source = getter_ip, .source_port = 50_000, .payload = rrq },
        .{ .source = putter_ip, .source_port = 50_001, .payload = wrq },
    };
    var listener = FakeUdpServer.init(t.ctx.allocator, &incoming);
    defer listener.deinit();

    const ack1 = tftp.encodeAck(1);
    const get_ack = [_]FakeIncomingDatagram{.{
        .source = getter_ip,
        .source_port = 50_000,
        .payload = &ack1,
    }};
    const upload = try tftp.encodeData(t.ctx.allocator, 1, "uploaded");
    const put_data = [_]FakeIncomingDatagram{.{
        .source = putter_ip,
        .source_port = 50_001,
        .payload = upload,
    }};
    var get_transfer = FakeUdpServer.init(t.ctx.allocator, &get_ack);
    defer get_transfer.deinit();
    var put_transfer = FakeUdpServer.init(t.ctx.allocator, &put_data);
    defer put_transfer.deinit();
    const transfers = [_]*FakeUdpServer{ &get_transfer, &put_transfer };
    var backend = test_backend.FakeTftpServerBackend{
        .transfers = transfers[0..],
    };

    _ = try runTftpServerWith(
        &t.ctx,
        &.{ "-r", root },
        &listener,
        &backend,
        null,
    );

    try std.testing.expectEqual(@as(usize, 0), listener.sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), get_transfer.sent.items.len);
    const data = try tftp.decodePacket(get_transfer.sent.items[0].payload);
    try std.testing.expectEqualStrings("hello", data.data.data);
    try std.testing.expectEqual(@as(usize, 2), put_transfer.sent.items.len);
    const uploaded_path = try std.fs.path.join(
        t.ctx.allocator,
        &.{ root, "uploaded.txt" },
    );
    const uploaded = try std.Io.Dir.cwd().readFileAlloc(
        t.ctx.io,
        uploaded_path,
        t.ctx.allocator,
        .limited(32),
    );
    try std.testing.expectEqualStrings("uploaded", uploaded);
}
