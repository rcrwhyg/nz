//! 工具 153：列出 IRC 服务器频道（irc-list）。
//!
//! 对照 `spec/netwox/irc/153.md`、`tools/000153.c` 与 `modules/irc/`：
//! 以 nickname 同时作为 username/realname 注册，等待 READY，发送 LIST，
//! 输出 322 行去掉首个 nick 参数后的内容，遇 323 后发送 QUIT。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const irc_common = @import("irc_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const irc = nz_net.net.irc;

/// 工具 153 失败。
pub const IrcListError = irc_common.Error;

const Options = struct {
    connection: irc_common.ConnectionOptions,
    nickname: []const u8,
    password: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP IRC 频道列表。
pub fn runIrcList(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcListError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try irc_common.ensureTransportSupported(options.connection, failure);
            var client = try irc_common.openTcp(
                ctx,
                options.connection,
                failure,
            );
            defer client.close();
            const endpoints = try irc_common.resolveEndpoints(
                &client,
                options.connection.destination_ip,
                failure,
            );
            try listChannels(
                ctx,
                options,
                &client,
                endpoints,
                failure,
            );
            return irc_common.emptyResult(ctx);
        },
    }
}

/// 注入 TCP 客户端运行（测试/回放）。
pub fn runIrcListWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) IrcListError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            try irc_common.ensureTransportSupported(options.connection, failure);
            const endpoints = try irc_common.resolveEndpoints(
                client,
                options.connection.destination_ip,
                failure,
            );
            try listChannels(ctx, options, client, endpoints, failure);
            return irc_common.emptyResult(ctx);
        },
    }
}

fn listChannels(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    endpoints: irc_common.Endpoints,
    failure: ?*Fail,
) IrcListError!void {
    var session = irc.Client(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
    );
    defer session.deinit();
    session.register(
        options.password,
        options.nickname,
        options.nickname,
        options.nickname,
        endpoints.local,
        endpoints.remote,
    ) catch |session_error|
        return irc_common.failIrc(
            session_error,
            failure,
            "IRC registration",
        );
    session.waitReady() catch |session_error|
        return irc_common.failIrc(session_error, failure, "IRC ready");
    session.sendRaw("LIST") catch |session_error|
        return irc_common.failIrc(session_error, failure, "IRC list send");

    read_list: while (true) {
        const event = session.readLine(null) catch |session_error|
            return irc_common.failIrc(session_error, failure, "IRC receive");
        const line = switch (event) {
            .line => |value| value,
            .ended, .timeout => break :read_list,
        };
        const parsed = irc.parseLine(line) catch |protocol_error|
            return irc_common.failIrc(
                protocol_error,
                failure,
                "IRC protocol",
            );
        switch (parsed.command) {
            .ping => session.pong(parsed.parameters) catch |send_error|
                return irc_common.failIrc(
                    send_error,
                    failure,
                    "IRC pong",
                ),
            .numeric => |code| switch (code) {
                322 => if (channelDetails(parsed.parameters)) |details| {
                    ctx.stdout.print("{s}\n", .{details}) catch
                        return irc_common.failOutput(failure);
                },
                323 => break :read_list,
                else => {},
            },
            else => {},
        }
    }
    ctx.stdout.flush() catch return irc_common.failOutput(failure);
    session.quit(null) catch |session_error|
        return irc_common.failIrc(session_error, failure, "IRC quit");
}

fn channelDetails(parameters: []const u8) ?[]const u8 {
    if (parameters.len == 0) return null;
    const separator = std.mem.indexOfScalar(u8, parameters, ' ') orelse
        return null;
    return parameters[separator + 1 ..];
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcListError!ParseOutcome {
    const schema = tool_schemas.tool153Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };
    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .connection = try irc_common.parseConnectionOptions(
                    values,
                    failure,
                ),
                .nickname = values.getString('n').?,
                .password = values.getString('w') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(153).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        IRC server address (required)");
    try buf.writeAll("\n  -p|--dst-port      IRC server port (advanced, default: 6667)");
    try buf.writeAll("\n  -n|--nickname      nickname (required)");
    try buf.writeAll("\n  -w|--password      server password");
    try buf.writeAll("\n  -P|--src-port      source port (advanced, default: 0)");
    try buf.writeAll("\n  -I|--src-ip        source IP address (advanced)");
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
const client_socket = nz_net.net.sock;
const FakeTcpClient = client_socket.FakeTcpClient;
const FakeTcpEvent = client_socket.FakeTcpEvent;
const IpAddress = nz_net.net.ip.IpAddress;

const list_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--nickname",
    "alice",
};

// spec `t153_help_parses`
test "t153_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runIrcListWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "irc-list") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--nickname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
}

// spec `t153_lists_channels`
test "t153_lists_channels" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = ":server 001 alice :Welcome\r\n" ++
        ":server 376 alice :End of MOTD\r\n" ++
        ":server PING :token\r\n" ++
        ":server 322 alice #main 12 :Main topic\r\n" ++
        ":server 322 alice #dev 3 :Dev topic\r\n" ++
        ":server 323 alice :End of LIST\r\n";
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    fake.local_ip = try IpAddress.parse("192.0.2.10");
    fake.peer_ip = try IpAddress.parse("192.0.2.20");

    const output = try runIrcListWith(
        &t.ctx,
        &list_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "#main 12 :Main topic\n#dev 3 :Dev topic\n",
        t.stdoutText(),
    );
    try std.testing.expectEqual(@as(usize, 5), fake.sent.items.len);
    try std.testing.expectEqualStrings(
        "NICK alice\r\n",
        fake.sent.items[0],
    );
    try std.testing.expectEqualStrings(
        "USER alice 192.0.2.10 192.0.2.20 :alice\r\n",
        fake.sent.items[1],
    );
    try std.testing.expectEqualStrings("LIST\r\n", fake.sent.items[2]);
    try std.testing.expectEqualStrings(
        "PONG :token\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[4]);
}

test "t153_defaults_parse" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const parsed = try parseOptions(
        &t.ctx,
        &list_arguments,
        &failure,
    );
    switch (parsed) {
        .help => return error.TestUnexpectedResult,
        .options => |options| {
            try std.testing.expectEqual(
                @as(u16, 6667),
                options.connection.destination_port,
            );
            try std.testing.expectEqualStrings("", options.password);
        },
    }
}
