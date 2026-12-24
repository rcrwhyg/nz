//! 工具 38：通过 IP 级通道发送 IPv4 报文（spoof-ip4）。
//!
//! 对照 `spec/netwox/spoof/038.md` 与 `tools/000038.c`：无设备参数，
//! `--spoofip` 决定 raw/link 发送策略；基础组包自动填 IHL/totlen/checksum，
//! 高级字段显式出现后按字面重装并打印非法包警告。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spoof_common = @import("../common/spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv4Protocol = nz_net.pkt.Ipv4Protocol;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;

const default_ipv4_dst = Ipv4Address.fromBytes(.{ 5, 6, 7, 8 });

/// 工具 38 失败。
pub const SpoofIp4Error = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// IPv4 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    ipv4_tos: u8,
    ipv4_id: ?u16,
    ipv4_reserved: bool,
    ipv4_dont_fragment: bool,
    ipv4_more_fragments: bool,
    ipv4_fragment_offset: u16,
    ipv4_ttl: u8,
    ipv4_protocol: u8,
    ipv4_source: ?Ipv4Address,
    ipv4_destination: Ipv4Address,
    ipv4_options: []u8,
    ipv4_data: []u8,
    ipv4_ihl_override: ?u8,
    ipv4_total_length_override: ?u16,
    ipv4_checksum_override: ?u16,

    fn hasAdvancedOverrides(self: *const Options) bool {
        return self.ipv4_ihl_override != null or
            self.ipv4_total_length_override != null or
            self.ipv4_checksum_override != null;
    }
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofIp4(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.ipv4_data);
            var channel = IpSpoof.open(ctx.io, ctx.allocator, options.spoofip) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .open,
                                    .subject = "spoof IP channel",
                                },
                            };
                        }
                        return SpoofIp4Error.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofIp4With(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4Error![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            defer ctx.allocator.free(options.ipv4_options);
            defer ctx.allocator.free(options.ipv4_data);
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofIp4Error!ParseOutcome {
    const schema = tool_schemas.tool38Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofIp4Error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const spoofip_text = values.getString('a') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "spoofip",
                            .value = spoofip_text,
                        },
                    };
                }
                return SpoofIp4Error.Parse;
            };
            const ipv4_source: ?Ipv4Address = if (values.isset('l'))
                try parseIpv4Option(
                    values,
                    'l',
                    "ip4-src",
                    spoof_common.fallback_ipv4_source,
                    failure,
                )
            else
                null;
            const ipv4_destination = try parseIpv4Option(
                values,
                'm',
                "ip4-dst",
                default_ipv4_dst,
                failure,
            );
            const ipv4_id: ?u16 = if (values.isset('e'))
                @as(u16, @truncate(values.getU32('e').?))
            else
                null;
            const ipv4_ihl_override: ?u8 = if (values.isset('p'))
                @as(u8, @truncate(values.getU32('p').?))
            else
                null;
            const ipv4_total_length_override: ?u16 = if (values.isset('q'))
                @as(u16, @truncate(values.getU32('q').?))
            else
                null;
            const ipv4_checksum_override: ?u16 = if (values.isset('r'))
                @as(u16, @truncate(values.getU32('r').?))
            else
                null;

            const options_text = values.getString('n') orelse "";
            const ipv4_options = nz_net.dat.decodeInput(
                ctx.allocator,
                options_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "ip4-opt",
                                .value = options_text,
                            },
                        };
                    }
                    return SpoofIp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_options);

            const data_text = values.getString('o') orelse "";
            const ipv4_data = nz_net.dat.decodeInput(
                ctx.allocator,
                data_text,
                .mixed,
            ) catch |decode_error| switch (decode_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .invalid_value = .{
                                .field = "ip4-data",
                                .value = data_text,
                            },
                        };
                    }
                    return SpoofIp4Error.Parse;
                },
            };
            errdefer ctx.allocator.free(ipv4_data);

            return .{ .options = .{
                .spoofip = spoofip,
                .ipv4_tos = @truncate(values.getU32('c') orelse 0),
                .ipv4_id = ipv4_id,
                .ipv4_reserved = values.getBool('f') orelse false,
                .ipv4_dont_fragment = values.getBool('g') orelse false,
                .ipv4_more_fragments = values.getBool('h') orelse false,
                .ipv4_fragment_offset = @truncate(values.getU32('i') orelse 0),
                .ipv4_ttl = @truncate(values.getU32('j') orelse 0),
                .ipv4_protocol = @truncate(values.getU32('k') orelse 0),
                .ipv4_source = ipv4_source,
                .ipv4_destination = ipv4_destination,
                .ipv4_options = ipv4_options,
                .ipv4_data = ipv4_data,
                .ipv4_ihl_override = ipv4_ihl_override,
                .ipv4_total_length_override = ipv4_total_length_override,
                .ipv4_checksum_override = ipv4_checksum_override,
            } };
        },
    }
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofIp4Error!Ipv4Address {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return Ipv4Address.parse(text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = text,
                },
            };
        }
        return SpoofIp4Error.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofIp4Error!void {
    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    var random = spoof_common.SystemRandom{ .io = ctx.io };
    const identification = options.ipv4_id orelse random.nextU16();
    const packet = try buildPacket(ctx, options, source, identification, failure);
    defer ctx.allocator.free(packet);

    try displayPacket(ctx, options, packet, failure);
    channel.send(packet) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            if (failure) |f| {
                f.* = .{
                    .unsupported = .{
                        .subject = "spoof IP is",
                        .platform = true,
                    },
                };
            }
            return SpoofIp4Error.Unsupported;
        },
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .send,
                        .subject = "packet",
                    },
                };
            }
            return SpoofIp4Error.Channel;
        },
    };
}

fn buildPacket(
    ctx: *RunCtx,
    options: Options,
    source: Ipv4Address,
    identification: u16,
    failure: ?*Fail,
) SpoofIp4Error![]u8 {
    const initial_ip = Ipv4Packet{
        .type_of_service = options.ipv4_tos,
        .identification = identification,
        .dont_fragment = options.ipv4_dont_fragment,
        .more_fragments = options.ipv4_more_fragments,
        .fragment_offset = options.ipv4_fragment_offset,
        .time_to_live = options.ipv4_ttl,
        .protocol = Ipv4Protocol.fromU8(options.ipv4_protocol),
        .header_checksum = null,
        .source = source,
        .destination = options.ipv4_destination,
        .options = options.ipv4_options,
        .total_length = null,
        .internet_header_length = null,
        .reserved = options.ipv4_reserved,
    };
    const initial_bytes = initial_ip.encodeWithPayload(ctx.allocator, options.ipv4_data) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Error.Encode;
    };
    if (!options.hasAdvancedOverrides()) return initial_bytes;
    errdefer ctx.allocator.free(initial_bytes);

    const decoded = Ipv4Packet.decode(initial_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Error.Encode;
    };
    var final_ip = decoded.packet;
    if (options.ipv4_ihl_override) |value| final_ip.internet_header_length = value;
    if (options.ipv4_total_length_override) |value| final_ip.total_length = value;
    if (options.ipv4_checksum_override) |value| final_ip.header_checksum = value;
    const final_bytes = final_ip.encodeWithPayload(ctx.allocator, options.ipv4_data) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofIp4Error.Encode;
    };
    ctx.allocator.free(initial_bytes);
    return final_bytes;
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) SpoofIp4Error!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    if (options.hasAdvancedOverrides()) {
        try spoof_common.writeAdvancedOverrideWarning(ctx.allocator, &display, packet);
    }
    try appendPacketDisplay(ctx.allocator, &display, packet);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4Error.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofIp4Error.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded = Ipv4Packet.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
        return;
    };
    try spoof_common.writeIpv4PacketArray(allocator, output, decoded.packet);
    try spoof_common.writeRawDump(allocator, output, decoded.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(38).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -c|--ip4-tos         IPv4 TOS (default: 0)");
    try buf.writeAll("\n  -e|--ip4-id          IPv4 id (random if unset)");
    try buf.writeAll("\n  -f|--ip4-reserved    IPv4 reserved flag");
    try buf.writeAll("\n  -g|--ip4-dontfrag    IPv4 don't-fragment flag");
    try buf.writeAll("\n  -h|--ip4-morefrag    IPv4 more-fragments flag");
    try buf.writeAll("\n  -i|--ip4-offsetfrag  IPv4 fragment offset (default: 0)");
    try buf.writeAll("\n  -j|--ip4-ttl         IPv4 TTL (default: 0)");
    try buf.writeAll("\n  -k|--ip4-protocol    IPv4 protocol (default: 0)");
    try buf.writeAll("\n  -l|--ip4-src         IPv4 source");
    try buf.writeAll("\n  -m|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -n|--ip4-opt         IPv4 options in mixed syntax");
    try buf.writeAll("\n  -o|--ip4-data        payload in mixed syntax");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -p|--ip4-ihl         IPv4 IHL (advanced, example: 5)");
    try buf.writeAll("\n  -q|--ip4-totlen      IPv4 total length (advanced)");
    try buf.writeAll("\n  -r|--ip4-checksum    IPv4 checksum (advanced)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t038_help_parses`
test "t038_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofIp4With(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-ip4") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4-data") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t038_sends_ipv4`
test "t038_sends_ipv4" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4With(
        &t.ctx,
        &.{
            "--ip4-id",   "1",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
            "--ip4-data", "'hello'",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const packet = channel.sent.items[0];
    const decoded = try Ipv4Packet.decode(packet);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, &decoded.packet.source.octets);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 20 }, &decoded.packet.destination.octets);
    try std.testing.expectEqual(@as(u8, 0), decoded.packet.resolvedProtocol().asU8());
    try std.testing.expectEqualStrings("hello", decoded.payload);
    try std.testing.expectEqual(@as(u16, 0), nz_net.dat.checksumBytes(packet[0..20]));
}

// spec `t038_literal_ihl`
test "t038_literal_ihl" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofIp4With(
        &t.ctx,
        &.{
            "--ip4-id",  "1",
            "--ip4-ihl", "6",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    try std.testing.expectEqual(@as(u8, 0x46), packet[0]);
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Those options generate an invalid packet.") != null,
    );
}

test "t038_default_spoofip_is_best" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            defer t.ctx.allocator.free(options.ipv4_options);
            defer t.ctx.allocator.free(options.ipv4_data);
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
        },
    }
}

test "t038_invalid_spoofip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runSpoofIp4With(
        &t.ctx,
        &.{ "--spoofip", "invalid" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofIp4Error.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
