//! 工具 48：发送带 IPv4 IP Prespecified Timestamp 选项的硬编码样本
//! （spoof-sample-ippts）。
//!
//! 对照 `spec/netwox/spoof/048.md` 与 `tools/000048.c`：样本、分片、
//! 显示与发送语义复用共享运行器；`--ip4opt-ip` 写入 12 字节 IPPTS
//! 选项（`44 0c 05 03` + IPv4 + 零时间戳，无 END，IHL=8）。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const spoof_common = @import("../common/spoof_common.zig");
const sample_tool = @import("spoof_sample_tool.zig");
const sample_ip4opts = @import("spoof_sample_ip4opts.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const TcpHeader = nz_net.pkt.TcpHeader;

/// 工具 48 失败。
pub const SpoofSampleIpptsError = sample_tool.RunError;

fn buildIpv4Options(
    ctx: *RunCtx,
    values: *const nz_arg.ParsedArgs,
    failure: ?*Fail,
) sample_tool.RunError!sample_ip4opts.Ipv4Options {
    const address = if (values.isset('i')) blk: {
        const text = values.getString('i').?;
        break :blk Ipv4Address.parse(text) catch {
            if (failure) |f| {
                f.* = .{
                    .invalid_value = .{
                        .field = "ip4opt-ip",
                        .value = text,
                    },
                };
            }
            return sample_tool.RunError.Parse;
        };
    } else spoof_common.defaultIpv4Source(ctx);
    return sample_ip4opts.buildIpPrespecifiedTimestamp(address);
}

const config = sample_tool.ToolConfig{
    .tool_id = 48,
    .ipv4_options = &.{},
    .ipv4_options_help = "IP Prespecified Timestamp via -i/--ip4opt-ip (default: local IPv4)",
    .ipv4_options_builder = buildIpv4Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofSampleIppts(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleIpptsError![]u8 {
    return sample_tool.run(ctx, tool_arguments, config, failure);
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofSampleIpptsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofSampleIpptsError![]u8 {
    return sample_tool.runWith(ctx, tool_arguments, config, channel, failure);
}

const harness = @import("../../test_harness.zig");

// spec `t048_help_parses`
test "t048_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofSampleIpptsWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-sample-ippts") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4opt-ip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Prespecified Timestamp") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t048_ippts_ip`
test "t048_ippts_ip" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofSampleIpptsWith(
        &t.ctx,
        &.{
            "--sample",    "2",
            "--ip4opt-ip", "192.0.2.55",
        },
        &channel,
        null,
    );
    _ = try runSpoofSampleIpptsWith(&t.ctx, &.{ "--sample", "2" }, &channel, null);
    try std.testing.expectEqual(@as(usize, 2), channel.sent.items.len);

    const explicit = try Ipv4Packet.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(?u8, 8), explicit.packet.internet_header_length);
    const expected = [_]u8{
        68,  12, 5, 3,
        192, 0,  2, 55,
        0,   0,  0, 0,
    };
    try std.testing.expectEqualSlices(u8, &expected, explicit.packet.options);

    const default_packet = try Ipv4Packet.decode(channel.sent.items[1]);
    try std.testing.expectEqual(@as(?u8, 8), default_packet.packet.internet_header_length);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 68, 12, 5, 3 },
        default_packet.packet.options[0..4],
    );
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0, 0, 0, 0 },
        default_packet.packet.options[8..12],
    );
}

// spec `t048_sample_syn`
test "t048_sample_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofSampleIpptsWith(
        &t.ctx,
        &.{
            "--sample",    "2",
            "--ip4-src",   "192.0.2.10",
            "--ip4-dst",   "192.0.2.20",
            "--tcp-src",   "1111",
            "--tcp-dst",   "2222",
            "--ip4opt-ip", "192.0.2.55",
        },
        &channel,
        null,
    );
    const packet = channel.sent.items[0];
    const ip = try Ipv4Packet.decode(packet);
    try std.testing.expect(ip.packet.resolvedProtocol().eql(.tcp));
    try std.testing.expectEqual(@as(?u8, 8), ip.packet.internet_header_length);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expect(tcp.syn and !tcp.ack);
    try std.testing.expectEqual(@as(u16, 1111), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 2222), tcp.destination_port);
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t048_fragsize_8`
test "t048_fragsize_8" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofSampleIpptsWith(
        &t.ctx,
        &.{
            "--sample",    "4",
            "--ip4-src",   "192.0.2.10",
            "--ip4-dst",   "192.0.2.20",
            "--ip4opt-ip", "192.0.2.55",
        },
        &normal_channel,
        null,
    );
    const normal_packet = normal_channel.sent.items[0];

    var fragment_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer fragment_channel.deinit();
    fragment_channel.dlt_type = .raw;
    _ = try runSpoofSampleIpptsWith(
        &t.ctx,
        &.{
            "--sample",    "4",
            "--fragsize",  "8",
            "--ip4-src",   "192.0.2.10",
            "--ip4-dst",   "192.0.2.20",
            "--ip4opt-ip", "192.0.2.55",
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
            try std.testing.expectEqual(@as(?u8, 8), ip.packet.internet_header_length);
            try std.testing.expectEqual(@as(usize, 12), ip.packet.options.len);
        } else {
            try std.testing.expectEqual(@as(?u8, 5), ip.packet.internet_header_length);
            try std.testing.expectEqual(@as(usize, 0), ip.packet.options.len);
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

// spec `t048_sample_oob_fails`
test "t048_sample_oob_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    for ([_]u32{ 0, 6 }) |sample| {
        var sample_buffer: [1]u8 = undefined;
        const sample_text = try std.fmt.bufPrint(&sample_buffer, "{d}", .{sample});
        const result = runSpoofSampleIpptsWith(
            &t.ctx,
            &.{ "--sample", sample_text },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleIpptsError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "sample") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t048_invalid_ip_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    for ([_][]const u8{ "not-an-ip", "2001:db8::1" }) |address| {
        const result = runSpoofSampleIpptsWith(
            &t.ctx,
            &.{ "--ip4opt-ip", address },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleIpptsError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "ip4opt-ip") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
