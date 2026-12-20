//! 工具 42：发送可分片的硬编码网络样本（spoof-sample）。
//!
//! 对照 `spec/netwox/spoof/042.md` 与 `tools/000042.c`：五个样本由共享
//! 构造器生成，经库层 `ipfrag` 拆分后逐个写入 IP spoof 通道；仅
//! `--display` 打开时逐片显示。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const spoof_common = @import("spoof_common.zig");
const sample_common = @import("spoof_sample_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sample = sample_common.Sample;

const default_ipv4_dst = sample_common.default_ipv4_destination;

/// 工具 42 失败。
pub const SpoofSampleError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    NotImplemented,
    /// 通道打开或发送失败。
    Channel,
    /// 样本构造、分片或 IPv4 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    spoofip: IpSpoofStrategy,
    ipv4_source: ?Ipv4Address,
    ipv4_destination: Ipv4Address,
    source_port: ?u16,
    destination_port: ?u16,
    sample: Sample,
    fragment_size: u32,
    display: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofSample(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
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
                        return SpoofSampleError.Channel;
                    },
                };
            defer channel.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            const unix_time = sample_common.UnixTime.now(ctx.io);
            try runWithChannel(
                ctx,
                options,
                &channel,
                &random,
                unix_time,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofSampleWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofSampleError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var random = spoof_common.FixedRandom{};
            try runWithChannel(
                ctx,
                options,
                channel,
                &random,
                sample_common.UnixTime.now(ctx.io),
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runSpoofSampleWithInjected(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    random: anytype,
    unix_time: sample_common.UnixTime,
    failure: ?*Fail,
) SpoofSampleError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try runWithChannel(
                ctx,
                options,
                channel,
                random,
                unix_time,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleError!ParseOutcome {
    const schema = tool_schemas.tool42Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofSampleError.Parse,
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
                return SpoofSampleError.Parse;
            };
            const ipv4_source: ?Ipv4Address = if (values.isset('s'))
                try parseIpv4Option(
                    values,
                    's',
                    "ip4-src",
                    spoof_common.fallback_ipv4_source,
                    failure,
                )
            else
                null;
            const ipv4_destination = try parseIpv4Option(
                values,
                'd',
                "ip4-dst",
                default_ipv4_dst,
                failure,
            );
            const source_port = try parsePortOption(
                values,
                'S',
                "tcp-src",
                failure,
            );
            const destination_port = try parsePortOption(
                values,
                'D',
                "tcp-dst",
                failure,
            );
            const sample_value = values.getU32('n') orelse 1;
            const sample = Sample.fromNumber(sample_value) orelse {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "sample",
                            .value = "expected 1-5",
                        },
                    };
                }
                return SpoofSampleError.Parse;
            };
            return .{ .options = .{
                .spoofip = spoofip,
                .ipv4_source = ipv4_source,
                .ipv4_destination = ipv4_destination,
                .source_port = source_port,
                .destination_port = destination_port,
                .sample = sample,
                .fragment_size = values.getU32('f') orelse 0,
                .display = values.getBool('x') orelse false,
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
) SpoofSampleError!Ipv4Address {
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
        return SpoofSampleError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) SpoofSampleError!?u16 {
    if (!values.isset(key)) return null;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = "expected 0-65535",
                },
            };
        }
        return SpoofSampleError.Parse;
    }
    return @intCast(raw);
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    random: anytype,
    unix_time: sample_common.UnixTime,
    failure: ?*Fail,
) SpoofSampleError!void {
    const source = options.ipv4_source orelse spoof_common.defaultIpv4Source(ctx);
    const sampled_source_port = sample_common.nextEphemeralPort(random);
    const source_port = options.source_port orelse sampled_source_port;
    const destination_port = options.destination_port orelse
        sample_common.default_destination_port;
    const info = sample_common.SampleInfo{
        .ipv4_source = source,
        .ipv4_destination = options.ipv4_destination,
        .source_port = source_port,
        .destination_port = destination_port,
    };
    const packet = sample_common.buildPacket(
        ctx.allocator,
        options.sample,
        info,
        random,
        unix_time,
    ) catch |build_error| switch (build_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| f.* = .{ .operation_failed = "sample encode" };
            return SpoofSampleError.Encode;
        },
    };
    defer ctx.allocator.free(packet);

    const fragments = nz_net.pkt.ipfrag.split(
        ctx.allocator,
        packet,
        options.fragment_size,
        0,
    ) catch |fragment_error| switch (fragment_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| f.* = .{ .operation_failed = "packet fragment" };
            return SpoofSampleError.Encode;
        },
    };
    defer nz_net.pkt.ipfrag.freeFragments(ctx.allocator, fragments);

    for (fragments) |fragment| {
        if (options.display) try displayFragment(ctx, fragment, failure);
        try sendFragment(channel, fragment, failure);
    }
}

fn sendFragment(
    channel: anytype,
    packet: []const u8,
    failure: ?*Fail,
) SpoofSampleError!void {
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
            return SpoofSampleError.NotImplemented;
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
            return SpoofSampleError.Channel;
        },
    };
}

fn displayFragment(
    ctx: *RunCtx,
    packet: []const u8,
    failure: ?*Fail,
) SpoofSampleError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    try appendPacketDisplay(ctx.allocator, &display, packet);
    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofSampleError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofSampleError.Output;
    };
}

fn appendPacketDisplay(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    packet: []const u8,
) error{OutOfMemory}!void {
    const decoded_ip = Ipv4Packet.decode(packet) catch {
        try spoof_common.writeRawDump(allocator, output, packet);
        return;
    };
    try spoof_common.writeIpv4PacketArray(allocator, output, decoded_ip.packet);
    if (decoded_ip.packet.fragment_offset != 0) {
        try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
        return;
    }

    const protocol = decoded_ip.packet.resolvedProtocol();
    if (protocol.eql(.udp)) {
        const udp = UdpDatagram.decode(allocator, decoded_ip.payload) catch {
            try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
            return;
        };
        defer allocator.free(@constCast(udp.payload));
        try spoof_common.writeUdpArray(allocator, output, .{
            .source_port = udp.source_port,
            .destination_port = udp.destination_port,
            .length = udp.length orelse 0,
            .checksum = udp.checksum orelse 0,
        });
        try spoof_common.writeRawDump(allocator, output, udp.payload);
        return;
    }
    if (protocol.eql(.tcp)) {
        const tcp = TcpHeader.decode(decoded_ip.payload) catch {
            try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
            return;
        };
        const header_len = @as(usize, tcp.data_offset orelse 5) * 4;
        try spoof_common.writeTcpArray(allocator, output, tcp);
        try spoof_common.writeRawDump(
            allocator,
            output,
            decoded_ip.payload[header_len..],
        );
        return;
    }
    if (protocol.eql(.icmp)) {
        const icmp = Icmp4Packet.decode(decoded_ip.payload) catch {
            try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
            return;
        };
        try spoof_common.writeIcmp4Array(allocator, output, icmp);
        return;
    }
    try spoof_common.writeRawDump(allocator, output, decoded_ip.payload);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(42).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -s|--ip4-src         IPv4 source (default: local address)");
    try buf.writeAll("\n  -d|--ip4-dst         IPv4 destination (default: 5.6.7.8)");
    try buf.writeAll("\n  -S|--tcp-src         source port (default: random 1024-65535)");
    try buf.writeAll("\n  -D|--tcp-dst         destination port (default: 80; syslog uses 42)");
    try buf.writeAll("\n  -n|--sample          sample 1-5 (default: 1)");
    try buf.writeAll("\n  -f|--fragsize        fragment payload bytes, rounded up to 8 (0=nofrag)");
    try buf.writeAll("\n  -x|--display         display each fragment");
    try buf.writeAll("\n  -a|--spoofip         raw/link strategy (advanced, default: best)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../test_harness.zig");
const memfmt = @import("../memfmt.zig");

// spec `t042_help_parses`
test "t042_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofSampleWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-sample") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--sample") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--fragsize") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t042_sample_syn`
test "t042_sample_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofSampleWith(
        &t.ctx,
        &.{
            "--sample",  "2",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
            "--tcp-src", "1111",
            "--tcp-dst", "2222",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.tcp));
    try std.testing.expectEqual(@as(u8, 128), ip.packet.time_to_live);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expect(tcp.syn);
    try std.testing.expect(!tcp.ack);
    try std.testing.expect(!tcp.fin and !tcp.rst and !tcp.psh and !tcp.urg);
    try std.testing.expectEqual(@as(u16, 1111), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 2222), tcp.destination_port);
    try std.testing.expectEqual(@as(u16, 1500), tcp.window);
    try std.testing.expectEqual(@as(u32, 1), tcp.sequence_number);
    try std.testing.expectEqual(@as(u32, 0), tcp.acknowledgement_number);
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
    try std.testing.expectEqualStrings("", t.stdoutText());

    _ = try runSpoofSampleWith(
        &t.ctx,
        &.{ "--sample", "2", "--display" },
        &channel,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "TCP") != null);
}

// spec `t042_fragsize_8`
test "t042_fragsize_8" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofSampleWith(
        &t.ctx,
        &.{
            "--sample",  "4",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
        },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];

    var fragment_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer fragment_channel.deinit();
    fragment_channel.dlt_type = .raw;
    _ = try runSpoofSampleWith(
        &t.ctx,
        &.{
            "--sample",   "4",
            "--fragsize", "8",
            "--ip4-src",  "192.0.2.10",
            "--ip4-dst",  "192.0.2.20",
        },
        &fragment_channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 5), fragment_channel.sent.items.len);

    var reassembler = nz_net.pkt.reasm.Ipv4Reassembler.init(
        t.ctx.allocator,
        .raw,
    );
    defer reassembler.deinit();
    var reassembled: ?[]u8 = null;
    for (fragment_channel.sent.items, 0..) |fragment, index| {
        const ip = try Ipv4Packet.decode(fragment);
        try std.testing.expectEqual(@as(u16, @intCast(index)), ip.packet.fragment_offset);
        try std.testing.expectEqual(index < 4, ip.packet.more_fragments);
        try std.testing.expectEqual(@as(usize, 8), ip.payload.len);
        const result = try reassembler.push(fragment);
        switch (result) {
            .pending => try std.testing.expect(index < 4),
            .packet => |packet| {
                try std.testing.expectEqual(@as(usize, 4), index);
                reassembled = packet;
            },
            .passthrough => unreachable,
        }
    }
    defer t.ctx.allocator.free(reassembled.?);
    try std.testing.expectEqualSlices(u8, normal_packet, reassembled.?);

    var oversized_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer oversized_channel.deinit();
    oversized_channel.dlt_type = .raw;
    _ = try runSpoofSampleWith(
        &t.ctx,
        &.{ "--sample", "2", "--fragsize", "9999" },
        &oversized_channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), oversized_channel.sent.items.len);
}

// spec `t042_sample_oob_fails`
test "t042_sample_oob_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    for ([_]u32{ 0, 6 }) |sample| {
        var sample_buffer: [1]u8 = undefined;
        const sample_text = try std.fmt.bufPrint(&sample_buffer, "{d}", .{sample});
        const result = runSpoofSampleWith(
            &t.ctx,
            &.{ "--sample", sample_text },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "sample") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t042_sample_udp_syslog" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var random = spoof_common.FixedRandom{};
    _ = try runSpoofSampleWithInjected(
        &t.ctx,
        &.{
            "--sample",  "1",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
            "--tcp-src", "5555",
            "--tcp-dst", "9999",
        },
        &channel,
        &random,
        .{ .seconds = 0, .nanoseconds = 12345 },
        null,
    );
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.udp));
    const udp = try UdpDatagram.decode(t.ctx.allocator, ip.payload);
    defer t.ctx.allocator.free(@constCast(udp.payload));
    try std.testing.expectEqual(@as(u16, 5555), udp.source_port);
    try std.testing.expectEqual(@as(u16, 42), udp.destination_port);
    try std.testing.expectEqualStrings(
        "<9>Jan  1 00:00:00 192.0.2.10 Hello 0 12345",
        udp.payload,
    );
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

test "t042_sample_synack_ack_and_ping" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;

    _ = try runSpoofSampleWith(&t.ctx, &.{ "--sample", "3" }, &channel, null);
    _ = try runSpoofSampleWith(&t.ctx, &.{ "--sample", "4" }, &channel, null);
    _ = try runSpoofSampleWith(&t.ctx, &.{ "--sample", "5" }, &channel, null);
    try std.testing.expectEqual(@as(usize, 3), channel.sent.items.len);

    const synack_ip = try Ipv4Packet.decode(channel.sent.items[0]);
    const synack = try TcpHeader.decode(synack_ip.payload);
    try std.testing.expect(synack.syn and synack.ack);
    try std.testing.expectEqual(@as(u16, 1024), synack.source_port);
    try std.testing.expectEqual(@as(u16, 80), synack.destination_port);
    try std.testing.expectEqual(@as(u32, 1024), synack.acknowledgement_number);

    const ack_ip = try Ipv4Packet.decode(channel.sent.items[1]);
    const ack = try TcpHeader.decode(ack_ip.payload);
    try std.testing.expect(!ack.syn and ack.ack);
    try std.testing.expectEqual(@as(u32, 1024), ack.acknowledgement_number);
    try std.testing.expectEqualStrings(
        sample_common.hello_payload,
        ack_ip.payload[20..],
    );

    const ping_ip = try Ipv4Packet.decode(channel.sent.items[2]);
    const ping = try Icmp4Packet.decode(ping_ip.payload);
    try std.testing.expectEqual(nz_net.pkt.Icmp4Type.echo_request, ping.kind);
    try std.testing.expectEqual(@as(u16, 1), ping.message.echo.id);
    try std.testing.expectEqual(@as(u16, 1), ping.message.echo.sequence_number);
    try std.testing.expectEqualStrings(sample_common.hello_payload, ping.message.echo.data);
}

test "t042_default_spoofip_and_invalid_options" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(&t.ctx, &.{}, null);
    switch (parsed) {
        .help => unreachable,
        .options => |options| {
            try std.testing.expectEqual(
                IpSpoofStrategy.link_fill_blank_then_raw,
                options.spoofip,
            );
            try std.testing.expectEqual(Sample.udp_syslog, options.sample);
            try std.testing.expectEqual(@as(u32, 0), options.fragment_size);
            try std.testing.expect(!options.display);
            try std.testing.expect(options.ipv4_source == null);
            try std.testing.expectEqualSlices(
                u8,
                &.{ 5, 6, 7, 8 },
                &options.ipv4_destination.octets,
            );
        },
    }

    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SpoofSampleError.Parse,
        runSpoofSampleWith(&t.ctx, &.{ "--spoofip", "invalid" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofSampleError.Parse,
        runSpoofSampleWith(&t.ctx, &.{ "--tcp-src", "70000" }, &channel, &failure),
    );
    try std.testing.expectError(
        SpoofSampleError.Parse,
        runSpoofSampleWith(&t.ctx, &.{ "--tcp-dst", "70000" }, &channel, &failure),
    );
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t042_ephemeral_port_range" {
    var low = spoof_common.FixedRandom{ .value = 0 };
    try std.testing.expectEqual(@as(u16, 1024), sample_common.nextEphemeralPort(&low));
    var high = spoof_common.FixedRandom{ .value = 64511 };
    try std.testing.expectEqual(@as(u16, 65535), sample_common.nextEphemeralPort(&high));
}
