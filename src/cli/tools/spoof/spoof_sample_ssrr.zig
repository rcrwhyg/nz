//! 工具 192：发送带 IPv4 Strict Source Route 选项的硬编码样本
//! （spoof-sample-ssrr）。
//!
//! 对照 `spec/netwox/spoof/192.md` 与 `tools/000192.c`：样本、分片、
//! 显示与发送语义复用共享运行器；`--ip4opt-ips` 按 IPS_U 展开为
//! 不排序但去重的 IPv4 地址，最多 9 个，编码为 SSRR + END。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const sample_tool = @import("spoof_sample_tool.zig");
const sample_ip4opts = @import("spoof_sample_ip4opts.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const TcpHeader = nz_net.pkt.TcpHeader;

/// 工具 192 失败。
pub const SpoofSampleSsrrError = sample_tool.RunError;

const default_ip_list = "1.2.3.4,5.6.7.8";

fn buildIpv4Options(
    ctx: *RunCtx,
    values: *const nz_arg.ParsedArgs,
    failure: ?*Fail,
) sample_tool.RunError!sample_ip4opts.Ipv4Options {
    const text = values.getString('i') orelse default_ip_list;
    const addresses = sample_ip4opts.parseSourceRouteAddresses(
        ctx.allocator,
        text,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooMany => {
            if (failure) |f| {
                f.* = .{
                    .invalid_value = .{
                        .field = "ip4opt-ips",
                        .value = "expected at most 9 IPv4 addresses",
                    },
                };
            }
            return sample_tool.RunError.Parse;
        },
        error.Invalid => {
            if (failure) |f| {
                f.* = .{
                    .invalid_value = .{
                        .field = "ip4opt-ips",
                        .value = text,
                    },
                };
            }
            return sample_tool.RunError.Parse;
        },
    };
    return sample_ip4opts.buildStrictSourceRoute(addresses.slice()) orelse {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = "ip4opt-ips",
                    .value = "expected at most 9 IPv4 addresses",
                },
            };
        }
        return sample_tool.RunError.Parse;
    };
}

const config = sample_tool.ToolConfig{
    .tool_id = 192,
    .ipv4_options = &.{},
    .ipv4_options_help = "Strict Source Route via -i/--ip4opt-ips (default: 1.2.3.4,5.6.7.8)",
    .ipv4_options_builder = buildIpv4Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn runSpoofSampleSsrr(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofSampleSsrrError![]u8 {
    return sample_tool.run(ctx, tool_arguments, config, failure);
}

/// 注入 IP 通道运行（测试/回放）。
pub fn runSpoofSampleSsrrWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofSampleSsrrError![]u8 {
    return sample_tool.runWith(ctx, tool_arguments, config, channel, failure);
}

const harness = @import("../../test_harness.zig");

// spec `t192_help_parses`
test "t192_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    const output = try runSpoofSampleSsrrWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-sample-ssrr") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--ip4opt-ips") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "Strict Source Route") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t192_ssrr_ips`
test "t192_ssrr_ips" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;

    _ = try runSpoofSampleSsrrWith(
        &t.ctx,
        &.{
            "--sample",     "2",
            "--ip4opt-ips", "5.6.7.8,5.6.7.8,1.2.3.4",
        },
        &channel,
        null,
    );
    _ = try runSpoofSampleSsrrWith(&t.ctx, &.{ "--sample", "2" }, &channel, null);
    _ = try runSpoofSampleSsrrWith(
        &t.ctx,
        &.{
            "--sample",     "2",
            "--ip4opt-ips",
            "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5," ++
                "6.6.6.6,7.7.7.7,8.8.8.8,9.9.9.9",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), channel.sent.items.len);

    const explicit = try Ipv4Packet.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(?u8, 8), explicit.packet.internet_header_length);
    const explicit_expected = [_]u8{
        137, 11, 4,
        5,   6,  7,
        8,   1,  2,
        3,   4,  0,
    };
    try std.testing.expectEqualSlices(
        u8,
        &explicit_expected,
        explicit.packet.options,
    );

    const default_packet = try Ipv4Packet.decode(channel.sent.items[1]);
    const default_expected = [_]u8{
        137, 11, 4,
        1,   2,  3,
        4,   5,  6,
        7,   8,  0,
    };
    try std.testing.expectEqualSlices(
        u8,
        &default_expected,
        default_packet.packet.options,
    );

    const full = try Ipv4Packet.decode(channel.sent.items[2]);
    try std.testing.expectEqual(@as(?u8, 15), full.packet.internet_header_length);
    try std.testing.expectEqual(@as(usize, 40), full.packet.options.len);
    try std.testing.expectEqual(@as(u8, 137), full.packet.options[0]);
    try std.testing.expectEqual(@as(u8, 39), full.packet.options[1]);
    try std.testing.expectEqual(@as(u8, 4), full.packet.options[2]);
}

// spec `t192_sample_syn`
test "t192_sample_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    _ = try runSpoofSampleSsrrWith(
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
    try std.testing.expectEqual(@as(?u8, 8), ip.packet.internet_header_length);
    const tcp = try TcpHeader.decode(ip.payload);
    try std.testing.expect(tcp.syn and !tcp.ack);
    try std.testing.expectEqual(@as(u16, 1111), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 2222), tcp.destination_port);
    const recomputed = try nz_net.pkt.checksum.recompute(t.ctx.allocator, .raw, packet);
    defer t.ctx.allocator.free(recomputed);
    try std.testing.expectEqualSlices(u8, packet, recomputed);
}

// spec `t192_fragsize_8`
test "t192_fragsize_8" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var normal_channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer normal_channel.deinit();
    normal_channel.dlt_type = .raw;
    _ = try runSpoofSampleSsrrWith(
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
    _ = try runSpoofSampleSsrrWith(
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
        try std.testing.expectEqual(@as(?u8, 8), ip.packet.internet_header_length);
        try std.testing.expectEqual(@as(usize, 12), ip.packet.options.len);
        try std.testing.expectEqual(@as(?u16, 40), ip.packet.total_length);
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

// spec `t192_sample_oob_fails`
test "t192_sample_oob_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    for ([_]u32{ 0, 6 }) |sample| {
        var sample_buffer: [1]u8 = undefined;
        const sample_text = try std.fmt.bufPrint(&sample_buffer, "{d}", .{sample});
        const result = runSpoofSampleSsrrWith(
            &t.ctx,
            &.{ "--sample", sample_text },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleSsrrError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "sample") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

test "t192_ip_list_validation" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;
    const invalid_lists = [_][]const u8{
        "not-an-ip",
        "2001:db8::1",
        "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,6.6.6.6,7.7.7.7,8.8.8.8,9.9.9.9,10.10.10.10",
    };
    for (invalid_lists) |ips| {
        const result = runSpoofSampleSsrrWith(
            &t.ctx,
            &.{ "--ip4opt-ips", ips },
            &channel,
            &failure,
        );
        try std.testing.expectError(SpoofSampleSsrrError.Parse, result);
        const message = try failure.renderAlloc(t.ctx.allocator);
        try std.testing.expect(std.mem.indexOf(u8, message, "ip4opt-ips") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
