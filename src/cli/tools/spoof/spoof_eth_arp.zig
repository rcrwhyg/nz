//! 工具 33：发送 Ethernet + ARP/RARP 报文（spoof-eth-arp）。
//!
//! 对照 `spec/netwox/spoof/033.md` 与 `tools/000033.c`：DLT 必须为 ether；
//! 复用 `ArpPacket` 和 `EthernetFrame` 组包，发送前输出 Ethernet/ARP array；
//! 生产走 `LinkSpoof`，测试注入 `FakeSpoof`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");
const spoof_common = @import("../common/spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const ArpOperation = nz_net.pkt.ArpOperation;
const ArpPacket = nz_net.pkt.ArpPacket;
const EthernetFrame = nz_net.pkt.stack_eth.EthernetFrame;
const EthernetType = nz_net.pkt.stack_eth.EthernetType;

const default_arp_ip = Ipv4Address.unspecified();
const default_arp_ethdst = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 });

/// 工具 33 失败。
pub const SpoofEthArpError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无链路发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 通道 DLT 不是 Ethernet。
    InvalidDlt,
    /// 组帧或 ARP 编码失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    device: ?[]const u8,
    eth_src: EthernetAddress,
    eth_dst: EthernetAddress,
    eth_type: u16,
    arp_operation: ArpOperation,
    arp_ethsrc: EthernetAddress,
    arp_ipsrc: Ipv4Address,
    arp_ethdst: EthernetAddress,
    arp_ipdst: Ipv4Address,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 默认入口：真实链路 spoof 通道。
pub fn runSpoofEthArp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthArpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            const device_name: []const u8 = options.device orelse blk: {
                break :blk sniff_common.defaultDevice(ctx) catch |select_error|
                    switch (select_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            if (failure) |f| {
                                f.* = .{
                                    .io_failure = .{
                                        .operation = .select,
                                        .subject = "spoof device",
                                    },
                                };
                            }
                            return SpoofEthArpError.Channel;
                        },
                    };
            };
            var channel = nz_net.net.spoof.LinkSpoof.open(ctx.io, device_name) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        if (failure) |f| {
                            f.* = .{
                                .unsupported = .{
                                    .subject = "link spoof is",
                                    .platform = true,
                                },
                            };
                        }
                        return SpoofEthArpError.Unsupported;
                    },
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .io_failure = .{
                                    .operation = .open,
                                    .subject = "spoof channel",
                                    .path = device_name,
                                },
                            };
                        }
                        return SpoofEthArpError.Channel;
                    },
                };
            defer channel.close();
            try runWithChannel(ctx, options, &channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入 spoof 通道运行（测试/回放）。
pub fn runSpoofEthArpWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthArpError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            try runWithChannel(ctx, options, channel, failure);
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SpoofEthArpError!ParseOutcome {
    const schema = tool_schemas.tool33Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SpoofEthArpError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const device = if (values.isset('d')) values.getString('d').? else null;
            const eth_src = try parseAddressOption(
                values,
                'a',
                "eth-src",
                spoof_common.default_eth_src,
                failure,
            );
            const eth_dst = try parseAddressOption(
                values,
                'b',
                "eth-dst",
                spoof_common.default_eth_dst,
                failure,
            );
            const eth_type: u16 = @truncate(values.getU32('c') orelse 2054);
            const arp_operation = try parseOperation(values, failure);
            const arp_ethsrc = try parseAddressOption(
                values,
                'f',
                "arp-ethsrc",
                spoof_common.default_eth_src,
                failure,
            );
            const arp_ipsrc = try parseIpv4Option(
                values,
                'g',
                "arp-ipsrc",
                default_arp_ip,
                failure,
            );
            const arp_ethdst = try parseAddressOption(
                values,
                'h',
                "arp-ethdst",
                default_arp_ethdst,
                failure,
            );
            const arp_ipdst = try parseIpv4Option(
                values,
                'i',
                "arp-ipdst",
                default_arp_ip,
                failure,
            );
            return .{ .options = .{
                .device = device,
                .eth_src = eth_src,
                .eth_dst = eth_dst,
                .eth_type = eth_type,
                .arp_operation = arp_operation,
                .arp_ethsrc = arp_ethsrc,
                .arp_ipsrc = arp_ipsrc,
                .arp_ethdst = arp_ethdst,
                .arp_ipdst = arp_ipdst,
            } };
        },
    }
}

fn parseOperation(
    values: *const nz_arg.ParsedArgs,
    failure: ?*Fail,
) SpoofEthArpError!ArpOperation {
    const value = values.getU32('e') orelse 1;
    return switch (value) {
        1 => .request,
        2 => .reply,
        3 => .rarp_request,
        4 => .rarp_reply,
        else => {
            if (failure) |f| {
                f.* = .{
                    .invalid_value = .{
                        .field = "arp-op",
                        .value = "expected 1-4",
                    },
                };
            }
            return SpoofEthArpError.Parse;
        },
    };
}

fn parseAddressOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) SpoofEthArpError!EthernetAddress {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = field,
                    .value = text,
                },
            };
        }
        return SpoofEthArpError.Parse;
    };
}

fn parseIpv4Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv4Address,
    failure: ?*Fail,
) SpoofEthArpError!Ipv4Address {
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
        return SpoofEthArpError.Parse;
    };
}

fn runWithChannel(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    failure: ?*Fail,
) SpoofEthArpError!void {
    if (channel.dlt() != .ether) {
        if (failure) |f| {
            f.* = .{
                .mismatch = .{
                    .left_label = "spoof dlt",
                    .left_value = channel.dlt().asText(),
                    .right_label = "required dlt",
                    .right_value = "ether",
                },
            };
        }
        return SpoofEthArpError.InvalidDlt;
    }

    const arp_packet = ArpPacket{
        .operation = options.arp_operation,
        .sender_hardware = options.arp_ethsrc,
        .sender_protocol = options.arp_ipsrc,
        .target_hardware = options.arp_ethdst,
        .target_protocol = options.arp_ipdst,
    };
    var arp_bytes: [nz_net.pkt.stack_arp.wire_len]u8 = undefined;
    arp_packet.encodeInto(&arp_bytes);

    const frame = EthernetFrame{
        .destination = options.eth_dst,
        .source = options.eth_src,
        .ether_type = EthernetType.fromU16(options.eth_type),
    };
    const packet = frame.encodeWithPayload(ctx.allocator, &arp_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return SpoofEthArpError.Encode;
    };
    defer ctx.allocator.free(packet);

    try displayPacket(ctx, options, failure);
    channel.send(packet) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{
                    .io_failure = .{
                        .operation = .send,
                        .subject = "packet",
                    },
                };
            }
            return SpoofEthArpError.Channel;
        },
    };
}

fn displayPacket(
    ctx: *RunCtx,
    options: Options,
    failure: ?*Fail,
) SpoofEthArpError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    try spoof_common.writeEthernetArray(
        ctx.allocator,
        &display,
        options.eth_src,
        options.eth_dst,
        options.eth_type,
    );
    try writeArpArray(ctx.allocator, &display, options);

    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthArpError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return SpoofEthArpError.Output;
    };
}

fn writeArpArray(
    allocator: std.mem.Allocator,
    output: *memfmt.Buf,
    options: Options,
) error{OutOfMemory}!void {
    const title: []const u8 = switch (options.arp_operation) {
        .request => "ARP Request",
        .reply => "ARP Reply",
        .rarp_request => "RARP Request",
        .rarp_reply => "RARP Reply",
    };
    const first_label: []const u8 = switch (options.arp_operation) {
        .reply => " this answer :",
        else => " this address :",
    };
    const second_label: []const u8 = switch (options.arp_operation) {
        .request, .rarp_request => " asks         :",
        .reply => " is for      :",
        .rarp_reply => " answered     :",
    };

    const arp_src_eth = try options.arp_ethsrc.textAlloc(allocator);
    defer allocator.free(arp_src_eth);
    const arp_src_ip = try options.arp_ipsrc.textAlloc(allocator);
    defer allocator.free(arp_src_ip);
    const arp_dst_eth = try options.arp_ethdst.textAlloc(allocator);
    defer allocator.free(arp_dst_eth);
    const arp_dst_ip = try options.arp_ipdst.textAlloc(allocator);
    defer allocator.free(arp_dst_ip);

    try spoof_common.writeArrayHead(output, title);
    var source_detail = memfmt.Buf.init(allocator);
    defer source_detail.deinit();
    try source_detail.print("{s} {s} {s}", .{ first_label, arp_src_eth, arp_src_ip });
    try spoof_common.writeArrayLine(output, source_detail.slice());
    var destination_detail = memfmt.Buf.init(allocator);
    defer destination_detail.deinit();
    try destination_detail.print(
        "{s} {s} {s}",
        .{ second_label, arp_dst_eth, arp_dst_ip },
    );
    try spoof_common.writeArrayLine(output, destination_detail.slice());
    try spoof_common.writeArrayTail(output);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(33).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device       device for spoof");
    try buf.writeAll("\n  -a|--eth-src      Ethernet src");
    try buf.writeAll("\n  -b|--eth-dst      Ethernet dst");
    try buf.writeAll("\n  -c|--eth-type     Ethernet type (default: 2054)");
    try buf.writeAll("\n  -e|--arp-op       ARP op 1-4 (default: 1)");
    try buf.writeAll("\n  -f|--arp-ethsrc   ARP sender MAC");
    try buf.writeAll("\n  -g|--arp-ipsrc    ARP sender IPv4 (default: 0.0.0.0)");
    try buf.writeAll("\n  -h|--arp-ethdst   ARP target MAC (default: 0:0:0:0:0:0)");
    try buf.writeAll("\n  -i|--arp-ipdst    ARP target IPv4 (default: 0.0.0.0)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t033_help_parses`
test "t033_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    const output = try runSpoofEthArpWith(&t.ctx, &.{"--help"}, &channel, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoof-eth-arp") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--arp-op") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}

// spec `t033_arp_request_op1`
test "t033_arp_request_op1" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthArpWith(
        &t.ctx,
        &.{
            "--eth-dst",    "0:8:9:a:b:c",
            "--arp-ethsrc", "0:1:2:3:4:5",
            "--arp-ipsrc",  "192.0.2.10",
            "--arp-ethdst", "0:0:0:0:0:0",
            "--arp-ipdst",  "192.0.2.1",
        },
        &channel,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), channel.sent.items.len);
    const frame = channel.sent.items[0];
    const ethernet = try EthernetFrame.decode(frame);
    try std.testing.expectEqual(@as(u16, 2054), ethernet.frame.ether_type.?.asU16());
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x02, 0x03, 0x04, 0x05, 0x06 },
        &ethernet.frame.source.octets,
    );
    const arp = try ArpPacket.decode(ethernet.payload);
    try std.testing.expectEqual(ArpOperation.request, arp.operation);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 },
        &arp.sender_hardware.octets,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 192, 0, 2, 1 },
        &arp.target_protocol.octets,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "Ethernet") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "ARP Request") != null);
}

// spec `t033_non_ether_fails`
test "t033_non_ether_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    channel.dlt_type = .raw;
    var failure: cli_mod.Fail = .none;
    const result = runSpoofEthArpWith(&t.ctx, &.{}, &channel, &failure);
    try std.testing.expectError(SpoofEthArpError.InvalidDlt, result);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "ether") != null);
}

test "t033_rarp_operation_and_fields" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    _ = try runSpoofEthArpWith(
        &t.ctx,
        &.{
            "--eth-type",   "32821",
            "--arp-op",     "4",
            "--arp-ethsrc", "0:1:2:3:4:5",
            "--arp-ipsrc",  "198.51.100.10",
            "--arp-ethdst", "0:6:7:8:9:a",
            "--arp-ipdst",  "198.51.100.1",
        },
        &channel,
        null,
    );
    const ethernet = try EthernetFrame.decode(channel.sent.items[0]);
    try std.testing.expectEqual(@as(u16, 32821), ethernet.frame.ether_type.?.asU16());
    const arp = try ArpPacket.decode(ethernet.payload);
    try std.testing.expectEqual(ArpOperation.rarp_reply, arp.operation);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 198, 51, 100, 10 },
        &arp.sender_protocol.octets,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "RARP Reply") != null);
}

test "t033_invalid_operation_and_addresses_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer channel.deinit();
    var failure: cli_mod.Fail = .none;

    const bad_op = runSpoofEthArpWith(&t.ctx, &.{ "--arp-op", "5" }, &channel, &failure);
    try std.testing.expectError(SpoofEthArpError.Parse, bad_op);
    const op_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, op_message, "arp-op") != null);

    const bad_ip = runSpoofEthArpWith(
        &t.ctx,
        &.{ "--arp-ipdst", "999.0.0.1" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthArpError.Parse, bad_ip);
    const ip_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, ip_message, "arp-ipdst") != null);

    const bad_mac = runSpoofEthArpWith(
        &t.ctx,
        &.{ "--arp-ethsrc", "not-a-mac" },
        &channel,
        &failure,
    );
    try std.testing.expectError(SpoofEthArpError.Parse, bad_mac);
    const mac_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, mac_message, "arp-ethsrc") != null);
    try std.testing.expectEqual(@as(usize, 0), channel.sent.items.len);
}
