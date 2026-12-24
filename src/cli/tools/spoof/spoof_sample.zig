//! 工具 42：发送可分片的硬编码网络样本（spoof-sample）。
//!
//! 对照 `spec/netwox/spoof/042.md` 与 `tools/000042.c`：五个样本由共享
//! 构造器生成，经库层 `ipfrag` 拆分后逐个写入 IP spoof 通道；仅
//! `--display` 打开时逐片显示。样本不附加 IPv4 options。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const spoof_common = @import("../common/spoof_common.zig");
const sample_common = @import("spoof_sample_common.zig");
const sample_tool = @import("spoof_sample_tool.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const TcpHeader = nz_net.pkt.TcpHeader;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sample = sample_common.Sample;

/// 工具 42 失败。
pub const SpoofSampleError = sample_tool.RunError;

const config = sample_tool.ToolConfig{
    .tool_id = 42,
    .ipv4_options = &.{},
    .ipv4_options_help = null,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofSample(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleError![]u8 {
    return sample_tool.run(ctx, tool_arguments, config, failure);
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofSampleWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofSampleError![]u8 {
    return sample_tool.runWith(ctx, tool_arguments, config, channel, failure);
}

const harness = @import("../../test_harness.zig");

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
            .passthrough, .rejected => unreachable,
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
    _ = try sample_tool.runWithInjected(
        &t.ctx,
        &.{
            "--sample",  "1",
            "--ip4-src", "192.0.2.10",
            "--ip4-dst", "192.0.2.20",
            "--tcp-src", "5555",
            "--tcp-dst", "9999",
        },
        config,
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
    const parsed = try sample_tool.parseOptions(&t.ctx, &.{}, config, null);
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
