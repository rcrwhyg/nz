//! 工具 44：发送带 IPv4 Record Route 选项的硬编码样本（spoof-sample-rr）。
//!
//! 对照 `spec/netwox/spoof/044.md` 与 `tools/000044.c`：样本、分片、
//! 显示与发送语义复用共享运行器；IPv4 头固定附加 40 字节 Record Route
//! 选项加 END（IHL=15）。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const sample_tool = @import("spoof_sample_tool.zig");
const sample_ip4opts = @import("spoof_sample_ip4opts.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const TcpHeader = nz_net.pkt.TcpHeader;

/// 工具 44 失败。
pub const SpoofSampleRrError = sample_tool.RunError;

const config = sample_tool.ToolConfig{
    .tool_id = 44,
    .ipv4_options = sample_ip4opts.record_route,
    .ipv4_options_help = "Record Route (40 bytes, IHL=15)",
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofSampleRr(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleRrError![]u8 {
    return sample_tool.run(ctx, tool_arguments, config, failure);
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofSampleRrWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofSampleRrError![]u8 {
    return sample_tool.runWith(ctx, tool_arguments, config, channel, failure);
}

const harness = @import("../../test_harness.zig");

// spec `t044_help_parses`
test "t044_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofSampleRrWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-sample-rr") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Record Route") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--sample") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t044_has_rr_opt`
test "t044_has_rr_opt" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;

    const samples = [_][]const u8{ "1", "2", "3", "4", "5" };
    for (samples) |sample| {
        _ = try runSpoofSampleRrWith(
            &t.ctx,
            &.{ "--sample", sample },
            &channel,
            null,
        );
    }
    try std.testing.expectEqual(@as(usize, 5), channel.sent.items.len);
    for (channel.sent.items) |packet| {
        const ip = try Ipv4Packet.decode(packet);
        try std.testing.expectEqual(@as(?u8, 15), ip.packet.internet_header_length);
        try std.testing.expectEqualSlices(
            u8,
            sample_ip4opts.record_route,
            ip.packet.options,
        );
        try std.testing.expectEqual(@as(u8, 7), ip.packet.options[0]);
        try std.testing.expectEqual(@as(u8, 39), ip.packet.options[1]);
        try std.testing.expectEqual(@as(u8, 4), ip.packet.options[2]);
    }
}

// spec `t044_sample_syn`
test "t044_sample_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofSampleRrWith(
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
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.tcp));
    try std.testing.expectEqual(@as(?u8, 15), ip.packet.internet_header_length);
    try std.testing.expectEqualSlices(
        u8,
        sample_ip4opts.record_route,
        ip.packet.options,
    );
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expect(tcp.syn and !tcp.ack);
    try std.testing.expectEqual(@as(u16, 1111), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 2222), tcp.destination_port);
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t044_fragsize_8`
test "t044_fragsize_8" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofSampleRrWith(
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
    _ = try runSpoofSampleRrWith(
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
        if (index == 0) {
            try std.testing.expectEqual(@as(?u8, 15), ip.packet.internet_header_length);
            try std.testing.expectEqualSlices(
                u8,
                sample_ip4opts.record_route,
                ip.packet.options,
            );
            try std.testing.expectEqual(@as(?u16, 68), ip.packet.total_length);
        } else {
            try std.testing.expectEqual(@as(?u8, 5), ip.packet.internet_header_length);
            try std.testing.expectEqual(@as(usize, 0), ip.packet.options.len);
            try std.testing.expectEqual(@as(?u16, 28), ip.packet.total_length);
        }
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
}

// spec `t044_sample_oob_fails`
test "t044_sample_oob_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    for ([_]u32{ 0, 6 }) |sample| {
        var sample_buffer: [1]u8 = undefined;
        const sample_text = try std.fmt.bufPrint(&sample_buffer, "{d}", .{sample});
        const result = runSpoofSampleRrWith(
            &t.ctx,
            &.{ "--sample", sample_text },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleRrError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "sample") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
