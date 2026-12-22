//! 工具 154：监听 IRC 频道消息（irc-listen）。
//!
//! 对照 `spec/netwox/irc/154.md`、`tools/000154.c` 与 `modules/irc/`：
//! 注册并等待 READY 后 JOIN `--channel`，逐行输出服务端消息、自动回复
//! PING，遇到匹配 `<channel> <nickname> ` 的 KICK 时退出并发送 QUIT。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");
const irc_common = @import("irc_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const irc = nz_net.net.irc;

/// 工具 154 失败。
pub const IrcListenError = irc_common.Error;

const Options = struct {
    connection: irc_common.ConnectionOptions,
    nickname: []const u8,
    channel: []const u8,
    password: []const u8,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 TCP IRC 频道监听。
pub fn runIrcListen(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcListenError![]u8 {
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
            try listenChannel(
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
pub fn runIrcListenWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    failure: ?*Fail,
) IrcListenError![]u8 {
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
            try listenChannel(ctx, options, client, endpoints, failure);
            return irc_common.emptyResult(ctx);
        },
    }
}

fn listenChannel(
    ctx: *RunCtx,
    options: Options,
    client: anytype,
    endpoints: irc_common.Endpoints,
    failure: ?*Fail,
) IrcListenError!void {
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
    session.join(options.channel) catch |session_error|
        return irc_common.failIrc(session_error, failure, "IRC join");

    read_events: while (true) {
        const event = session.readLine(null) catch |session_error|
            return irc_common.failIrc(session_error, failure, "IRC receive");
        const line = switch (event) {
            .line => |value| value,
            .ended, .timeout => break :read_events,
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
            else => {},
        }

        ctx.stdout.writeAll(line) catch
            return irc_common.failOutput(failure);
        ctx.stdout.writeByte('\n') catch
            return irc_common.failOutput(failure);
        ctx.stdout.flush() catch return irc_common.failOutput(failure);

        if (parsed.command == .kick and kickMatches(
            parsed.parameters,
            options.channel,
            options.nickname,
        )) {
            break :read_events;
        }
    }
    session.quit(null) catch |session_error|
        return irc_common.failIrc(session_error, failure, "IRC quit");
}

fn kickMatches(
    parameters: []const u8,
    channel: []const u8,
    nickname: []const u8,
) bool {
    if (!std.mem.startsWith(u8, parameters, channel)) return false;
    var remaining = parameters[channel.len..];
    if (remaining.len == 0 or remaining[0] != ' ') return false;
    remaining = remaining[1..];
    if (!std.mem.startsWith(u8, remaining, nickname)) return false;
    remaining = remaining[nickname.len..];
    return remaining.len != 0 and remaining[0] == ' ';
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) IrcListenError!ParseOutcome {
    const schema = tool_schemas.tool154Schema();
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
                .channel = values.getString('c').?,
                .password = values.getString('w') orelse "",
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(154).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--dst-ip        IRC server address (required)");
    try buf.writeAll("\n  -p|--dst-port      IRC server port (advanced, default: 6667)");
    try buf.writeAll("\n  -n|--nickname      nickname (required)");
    try buf.writeAll("\n  -c|--channel       channel to join (required)");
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

const listen_arguments = [_][]const u8{
    "--dst-ip",
    "192.0.2.1",
    "--nickname",
    "alice",
    "--channel",
    "#chan",
};

// spec `t154_help_parses`
test "t154_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var fake = FakeTcpClient.init(t.ctx.allocator, &.{});
    defer fake.deinit();

    const output = try runIrcListenWith(
        &t.ctx,
        &.{"--help"},
        &fake,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "irc-listen") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--nickname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--channel") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--password") != null);
}

// spec `t154_joins_and_listens`
test "t154_joins_and_listens" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const replies = ":server 001 alice :Welcome\r\n" ++
        ":server 376 alice :End of MOTD\r\n" ++
        ":server 332 alice #chan :Topic\r\n" ++
        ":server PING :token\r\n" ++
        ":bob!u@h PRIVMSG #chan :hello\r\n" ++
        ":op!u@h KICK #chan bob :not me\r\n" ++
        ":op!u@h KICK #chan alice :bye\r\n" ++
        ":bob!u@h PRIVMSG #chan :after kick\r\n";
    const events = [_]FakeTcpEvent{.{ .data = replies }};
    var fake = FakeTcpClient.init(t.ctx.allocator, &events);
    defer fake.deinit();
    fake.local_ip = try IpAddress.parse("192.0.2.10");
    fake.peer_ip = try IpAddress.parse("192.0.2.20");

    const output = try runIrcListenWith(
        &t.ctx,
        &listen_arguments,
        &fake,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        ":server 332 alice #chan :Topic\n" ++
            ":server PING :token\n" ++
            ":bob!u@h PRIVMSG #chan :hello\n" ++
            ":op!u@h KICK #chan bob :not me\n" ++
            ":op!u@h KICK #chan alice :bye\n",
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
    try std.testing.expectEqualStrings(
        "JOIN #chan\r\n",
        fake.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "PONG :token\r\n",
        fake.sent.items[3],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[4]);
}

test "t154_defaults_parse" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: Fail = .none;
    const parsed = try parseOptions(
        &t.ctx,
        &listen_arguments,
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
