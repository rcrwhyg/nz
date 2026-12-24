//! 工具 73–86：授权实验室中的网络存在模拟、洪泛与 ICMP 审计。
//!
//! 这些工具由 `-Denable-deferred-tools=true` 显式开启，默认发布二进制不暴露。
//! 所有无限循环都拆出可注入通道/次数的内部入口，测试使用假嗅探与假发送通道。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const spoof_common = @import("../common/spoof_common.zig");
const sniff_common = @import("../common/sniff_common.zig");
const ping_icmp = @import("../diagnose/ping_icmp.zig");
const packets = @import("netaudit_packets.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const Sniff = nz_net.net.sniff.Sniff;
const SniffDlt = nz_net.net.sniff.Dlt;
const LinkSpoof = nz_net.net.spoof.LinkSpoof;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const Deadline = std.Io.Clock.Timestamp;

/// netaudit 工具共用失败集合。
pub const NetauditError = error{
    /// 参数解析失败。
    Parse,
    /// 通道或网络操作失败。
    Channel,
    /// 通道 DLT 与工具要求不符。
    InvalidDlt,
    /// 报文构造失败。
    Encode,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

pub const SimulatePresenceError = NetauditError;
pub const FloodIpFragError = NetauditError;
pub const FloodEthError = NetauditError;
pub const SynFloodError = NetauditError;
pub const SeqnumCheckError = NetauditError;
pub const TcpResetError = NetauditError;
pub const TcpAckSynError = NetauditError;
pub const ArpReplyLoopError = NetauditError;
pub const Icmp4TimestampError = NetauditError;
pub const Icmp4Error = NetauditError;

const ParseOutcome = union(enum) {
    help: bool,
    values: nz_arg.ParsedArgs,
};

fn parseSchema(
    ctx: *RunCtx,
    schema: nz_arg.ArgSchema,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) NetauditError!ParseOutcome {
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
    return switch (outcome) {
        .help => |help| .{ .help = help.include_advanced },
        .parsed => |values| .{ .values = values },
    };
}

fn formatHelp(
    allocator: std.mem.Allocator,
    tool_id: u32,
    include_advanced: bool,
) ![]u8 {
    const meta = tool_schemas.textMetaForTool(tool_id).?;
    const schema = tool_schemas.schemaForTool(tool_id).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    for (schema.specs) |spec| {
        if (spec.class == .more or (spec.advanced and !include_advanced)) continue;
        try buf.print("\n  -{c}|--{s}  {s}", .{
            spec.key,
            spec.long_name,
            spec.help,
        });
        if (spec.default) |value| {
            if (value.len != 0) try buf.print(" (default: {s})", .{value});
        } else if (spec.default_u32) |value| {
            try buf.print(" (default: {d})", .{value});
        }
    }
    if (include_advanced) {
        try buf.writeAll("\n(advanced options included)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    try buf.writeAll(
        "\nOnly use against localhost, an isolated lab, or explicitly authorized targets.",
    );
    return buf.toOwned();
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{ .invalid_value = .{ .field = field, .value = value } };
    }
}

fn setOperationFailure(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = subject };
}

fn setMismatch(
    failure: ?*Fail,
    left_label: []const u8,
    left_value: []const u8,
    right_label: []const u8,
    right_value: []const u8,
) void {
    if (failure) |f| {
        f.* = .{ .mismatch = .{
            .left_label = left_label,
            .left_value = left_value,
            .right_label = right_label,
            .right_value = right_value,
        } };
    }
}

fn mapOpenError(
    value: nz_net.err.Error,
    failure: ?*Fail,
    subject: []const u8,
) NetauditError {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, subject);
            return error.Parse;
        },
        error.NotImplemented => {
            if (failure) |f| {
                f.* = .{ .unsupported = .{
                    .subject = subject,
                    .platform = true,
                } };
            }
            return error.Channel;
        },
        else => {
            setOperationFailure(failure, subject);
            return error.Channel;
        },
    };
}

fn openLinkSpoof(
    ctx: *RunCtx,
    device: []const u8,
    failure: ?*Fail,
) NetauditError!LinkSpoof {
    return LinkSpoof.open(ctx.io, device) catch |open_error|
        mapOpenError(open_error, failure, "link spoof");
}

fn openIpSpoof(
    ctx: *RunCtx,
    strategy: IpSpoofStrategy,
    failure: ?*Fail,
) NetauditError!IpSpoof {
    return IpSpoof.open(ctx.io, ctx.allocator, strategy) catch |open_error|
        mapOpenError(open_error, failure, "IP spoof");
}

fn openSniff(
    ctx: *RunCtx,
    device: ?[]const u8,
    filter: ?[]const u8,
    raw_ip: bool,
    failure: ?*Fail,
) NetauditError!Sniff {
    const selected_device = device orelse
        sniff_common.defaultDevice(ctx) catch |default_error|
        return mapOpenError(default_error, failure, "sniff device");
    return Sniff.openWithOptions(
        ctx.io,
        ctx.allocator,
        selected_device,
        .{ .filter = filter, .rawip = raw_ip },
    ) catch |open_error|
        mapOpenError(open_error, failure, "sniff");
}

fn sendOn(channel: anytype, packet: []const u8, failure: ?*Fail) NetauditError!void {
    channel.send(packet) catch |send_error| switch (send_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setOperationFailure(failure, "packet send");
            return error.Encode;
        },
        else => {
            setOperationFailure(failure, "packet send");
            return error.Channel;
        },
    };
}

fn writeScreen(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) NetauditError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "netaudit output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "netaudit output");
        return error.Output;
    };
}

fn emptyResult(ctx: *RunCtx) NetauditError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

fn parseIp(
    text: []const u8,
    field: []const u8,
    failure: ?*Fail,
) NetauditError!IpAddress {
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseIpv4(
    text: []const u8,
    field: []const u8,
    failure: ?*Fail,
) NetauditError!Ipv4Address {
    return Ipv4Address.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseEthernet(
    text: []const u8,
    field: []const u8,
    failure: ?*Fail,
) NetauditError!EthernetAddress {
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parsePort(
    values: nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) NetauditError!u16 {
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseByte(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) NetauditError!u8 {
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u8)) {
        setInvalid(failure, field, "expected 0-255");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseSpoofStrategy(
    values: nz_arg.ParsedArgs,
    key: u8,
    failure: ?*Fail,
) NetauditError!IpSpoofStrategy {
    const text = values.getString(key).?;
    return IpSpoofStrategy.parse(text) orelse {
        setInvalid(failure, "spoofip", text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    if (value.len == 0) return null;
    return value;
}

fn ensureDlt(
    dlt: SniffDlt,
    expected: SniffDlt,
    label: []const u8,
    failure: ?*Fail,
) NetauditError!void {
    if (dlt == expected) return;
    setMismatch(
        failure,
        label,
        dlt.asText(),
        "required dlt",
        expected.asText(),
    );
    return error.InvalidDlt;
}

fn writeReadFailure(failure: ?*Fail, subject: []const u8) NetauditError {
    setOperationFailure(failure, subject);
    return error.Channel;
}

/// 工具 73：模拟主机存在。
pub fn runSimulatePresence(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SimulatePresenceError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool73Schema(),
        tool_arguments,
        failure,
    );
    const include_advanced = switch (parsed) {
        .help => |value| value,
        .values => |values| return runSimulatePresenceParsed(
            ctx,
            values,
            failure,
        ),
    };
    return formatHelp(ctx.allocator, 73, include_advanced);
}

fn runSimulatePresenceParsed(
    ctx: *RunCtx,
    values: nz_arg.ParsedArgs,
    failure: ?*Fail,
) SimulatePresenceError![]u8 {
    const device = optionalNonEmpty(values.getString('d'));
    const ips_text = values.getString('i').?;
    const eths_text = values.getString('e').?;
    var table = packets.BindingTable.parse(
        ctx.allocator,
        ips_text,
        eths_text,
    ) catch |parse_error| return switch (parse_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "IP/Ethernet binding list");
            return error.Parse;
        },
    };
    defer table.deinit();
    const answer_arp = values.getBool('a') orelse true;
    const answer_ping = values.getBool('p') orelse true;

    var sniff = try openSniff(ctx, device, null, false, failure);
    defer sniff.close();
    try ensureDlt(sniff.dlt(), .ether, "sniff dlt", failure);
    const selected_device = device orelse sniff_common.defaultDevice(ctx) catch |e|
        return mapOpenError(e, failure, "link spoof device");
    var spoof = try openLinkSpoof(ctx, selected_device, failure);
    defer spoof.close();
    try ensureDlt(spoof.dlt(), .ether, "spoof dlt", failure);
    try runPresenceLoop(
        ctx,
        &table,
        answer_arp,
        answer_ping,
        &sniff,
        &spoof,
        null,
        failure,
    );
    return emptyResult(ctx);
}

/// 注入 Ether 通道运行工具 73（测试/回放）。
pub fn runSimulatePresenceWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) SimulatePresenceError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool73Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 73, include_advanced);
        },
        .values => |values| {
            var table = packets.BindingTable.parse(
                ctx.allocator,
                values.getString('i').?,
                values.getString('e').?,
            ) catch |parse_error| return switch (parse_error) {
                error.OutOfMemory => error.OutOfMemory,
                else => {
                    setOperationFailure(
                        failure,
                        "IP/Ethernet binding list",
                    );
                    return error.Parse;
                },
            };
            defer table.deinit();
            try ensureDlt(sniff.dlt(), .ether, "sniff dlt", failure);
            try runPresenceLoop(
                ctx,
                &table,
                values.getBool('a') orelse true,
                values.getBool('p') orelse true,
                sniff,
                spoof,
                max_reads,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runPresenceLoop(
    ctx: *RunCtx,
    table: *const packets.BindingTable,
    answer_arp: bool,
    answer_ping: bool,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var buffer: [65550]u8 = undefined;
    var reads: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_reads == null or reads < max_reads.?) {
        const incoming = sniff.read(&buffer, 1000) catch
            return writeReadFailure(failure, "netaudit sniff");
        reads += 1;
        const frame = incoming orelse {
            if (max_reads == null) continue;
            break;
        };
        const reply = packets.presenceReply(
            scratch.allocator(),
            table,
            frame,
            answer_arp,
            answer_ping,
        ) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "presence reply encode");
                return error.Encode;
            },
        };
        if (reply) |owned| {
            try sendOn(spoof, owned, failure);
        }
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 74：随机 IP 分片洪泛。
pub fn runFloodIpFrag(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FloodIpFragError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool74Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 74, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            const protocol = values.getU32('p').?;
            if (protocol > 255) {
                setInvalid(failure, "protocol", "expected 0-255");
                return error.Parse;
            }
            var channel = try openIpSpoof(
                ctx,
                .link_blank_then_raw,
                failure,
            );
            defer channel.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runFragmentLoop(
                ctx,
                destination,
                protocol,
                &channel,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 IP 发送通道运行工具 74（测试/回放）。
pub fn runFloodIpFragWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    spoof: anytype,
    max_pairs: ?u32,
    failure: ?*Fail,
) FloodIpFragError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool74Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 74, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            const protocol = values.getU32('p').?;
            if (protocol > 255) {
                setInvalid(failure, "protocol", "expected 0-255");
                return error.Parse;
            }
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runFragmentLoop(
                ctx,
                destination,
                protocol,
                spoof,
                &random,
                max_pairs,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runFragmentLoop(
    ctx: *RunCtx,
    destination: IpAddress,
    protocol: u32,
    spoof: anytype,
    random: anytype,
    max_pairs: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var pairs: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_pairs == null or pairs < max_pairs.?) : (pairs += 1) {
        var pair = packets.buildFragmentPair(
            scratch.allocator(),
            destination,
            protocol,
            random,
        ) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "fragment encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, pair.first, failure);
        try sendOn(spoof, pair.second, failure);
        pair.deinit(scratch.allocator());
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 75：交换机 CAM 表洪泛。
pub fn runFloodEth(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FloodEthError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool75Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 75, include_advanced);
        },
        .values => |values| {
            const device_option = optionalNonEmpty(values.getString('d'));
            const device = device_option orelse
                sniff_common.defaultDevice(ctx) catch |e|
                return mapOpenError(e, failure, "link spoof device");
            var channel = try openLinkSpoof(ctx, device, failure);
            defer channel.close();
            try ensureDlt(channel.dlt(), .ether, "spoof dlt", failure);
            try runCamLoop(ctx, &channel, null, failure);
            return emptyResult(ctx);
        },
    }
}

/// 注入链路发送通道运行工具 75（测试/回放）。
pub fn runFloodEthWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    spoof: anytype,
    max_frames: ?u32,
    failure: ?*Fail,
) FloodEthError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool75Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 75, include_advanced);
        },
        .values => {
            try ensureDlt(spoof.dlt(), .ether, "spoof dlt", failure);
            try runCamLoop(ctx, spoof, max_frames, failure);
            return emptyResult(ctx);
        },
    }
}

fn runCamLoop(
    ctx: *RunCtx,
    spoof: anytype,
    max_frames: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var counter: u32 = 0;
    var sent: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_frames == null or sent < max_frames.?) : (sent += 1) {
        counter +%= 1;
        const frame = packets.buildCamFrame(scratch.allocator(), counter) catch |e|
            return switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                else => {
                    setOperationFailure(failure, "Ethernet frame encode");
                    return error.Encode;
                },
            };
        try sendOn(spoof, frame, failure);
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 76：SYN 洪泛。
pub fn runSynFlood(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SynFloodError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool76Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 76, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            const port = try parsePort(values, 'p', "dst-port", failure);
            var channel = try openIpSpoof(
                ctx,
                try parseSpoofStrategy(values, 's', failure),
                failure,
            );
            defer channel.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runSynLoop(
                ctx,
                destination,
                port,
                &channel,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 IP 发送通道运行工具 76（测试/回放）。
pub fn runSynFloodWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    spoof: anytype,
    max_frames: ?u32,
    failure: ?*Fail,
) SynFloodError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool76Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 76, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            const port = try parsePort(values, 'p', "dst-port", failure);
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runSynLoop(
                ctx,
                destination,
                port,
                spoof,
                &random,
                max_frames,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runSynLoop(
    ctx: *RunCtx,
    destination: IpAddress,
    port: u16,
    spoof: anytype,
    random: anytype,
    max_frames: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var sent: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_frames == null or sent < max_frames.?) : (sent += 1) {
        const packet = packets.buildSynFloodPacket(
            scratch.allocator(),
            destination,
            port,
            random,
        ) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "SYN packet encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, packet, failure);
        _ = scratch.reset(.retain_capacity);
    }
}

const DecodedTcp = struct {
    source: IpAddress,
    destination: IpAddress,
    tcp: TcpHeader,
};

fn decodeTcpPacket(packet: []const u8) ?DecodedTcp {
    if (packet.len == 0) return null;
    switch (packet[0] >> 4) {
        4 => {
            const ip = Ipv4Packet.decode(packet) catch return null;
            if (!ip.packet.resolvedProtocol().eql(.tcp)) return null;
            const tcp = TcpHeader.decode(ip.payload) catch return null;
            return .{
                .source = .{ .v4 = ip.packet.source },
                .destination = .{ .v4 = ip.packet.destination },
                .tcp = tcp,
            };
        },
        6 => {
            const ip = Ipv6Packet.decode(packet) catch return null;
            const scan = nz_net.pkt.locateIpv6UpperLayer(
                ip.packet.next_header,
                ip.payload,
            ) catch return null;
            if (scan.next_protocol != 6) return null;
            const tcp = TcpHeader.decode(
                ip.payload[scan.payload_offset..],
            ) catch return null;
            return .{
                .source = .{ .v6 = ip.packet.source },
                .destination = .{ .v6 = ip.packet.destination },
                .tcp = tcp,
            };
        },
        else => return null,
    }
}

fn decodeIcmp4(packet: []const u8) ?struct {
    source: Ipv4Address,
    destination: Ipv4Address,
    icmp: Icmp4Packet,
} {
    const ip = Ipv4Packet.decode(packet) catch return null;
    if (!ip.packet.resolvedProtocol().eql(.icmp)) return null;
    const icmp = Icmp4Packet.decode(ip.payload) catch return null;
    return .{
        .source = ip.packet.source,
        .destination = ip.packet.destination,
        .icmp = icmp,
    };
}

fn makeDeadline(io: std.Io, timeout_ms: u32) Deadline {
    return Deadline.fromNow(io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(@intCast(timeout_ms)),
    });
}

fn remainingTimeout(io: std.Io, deadline: Deadline) ?u32 {
    const remaining = deadline.durationFromNow(io);
    if (remaining.raw.nanoseconds <= 0) return null;
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(
        milliseconds,
        @as(i96, std.math.maxInt(u32)),
    ));
}

/// 工具 77：TCP 初始序列号预测性检查。
pub fn runSeqnumCheck(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SeqnumCheckError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool77Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 77, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            const port = try parsePort(values, 'p', "dst-port", failure);
            const route = ping_icmp.resolveRoute(
                ctx,
                destination,
                failure,
            ) catch |route_error| return switch (route_error) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Channel,
            };
            defer ctx.allocator.free(route.device_name);
            const filter = ping_icmp.captureFilter(
                ctx.allocator,
                destination,
            ) catch |filter_error| return switch (filter_error) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Channel,
            };
            defer if (filter) |owned| ctx.allocator.free(owned);
            var sniff = try openSniff(
                ctx,
                route.device_name,
                filter,
                true,
                failure,
            );
            defer sniff.close();
            var spoof = try openIpSpoof(
                ctx,
                try parseSpoofStrategy(values, 's', failure),
                failure,
            );
            defer spoof.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runSeqnumLoop(
                ctx,
                route.source,
                destination,
                port,
                values.getU32('w').?,
                &sniff,
                &spoof,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 raw-IP 嗅探/发送通道运行工具 77（测试/回放）。
pub fn runSeqnumCheckWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    max_rounds: ?u32,
    failure: ?*Fail,
) SeqnumCheckError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool77Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 77, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            if (!sameFamily(source, destination)) {
                setOperationFailure(failure, "source family");
                return error.Encode;
            }
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runSeqnumLoop(
                ctx,
                source,
                destination,
                try parsePort(values, 'p', "dst-port", failure),
                values.getU32('w').?,
                sniff,
                spoof,
                &random,
                max_rounds,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn sameFamily(left: IpAddress, right: IpAddress) bool {
    return switch (left) {
        .v4 => right == .v4,
        .v6 => right == .v6,
    };
}

fn runSeqnumLoop(
    ctx: *RunCtx,
    source: IpAddress,
    destination: IpAddress,
    destination_port: u16,
    max_wait_ms: u32,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    max_rounds: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    const source_port: u16 = @intCast(
        1024 + @mod(random.nextU32(), 65536 - 1024),
    );
    const ipv4_id: u16 = random.nextU16();
    var sequence: u32 = @max(@as(u32, 1), random.nextU32());
    var last_sequence: u32 = 0;
    var rounds: u32 = 0;
    var buffer: [65550]u8 = undefined;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_rounds == null or rounds < max_rounds.?) : (rounds += 1) {
        sequence +%= 1;
        const request = packets.buildTcpPacket(scratch.allocator(), .{
            .source = source,
            .destination = destination,
            .source_port = source_port,
            .destination_port = destination_port,
            .sequence_number = sequence,
            .syn = true,
            .ipv4_identification = ipv4_id,
        }, random) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "TCP SYN encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, request, failure);

        const deadline = makeDeadline(ctx.io, max_wait_ms);
        var answered = false;
        while (true) {
            const timeout = remainingTimeout(ctx.io, deadline) orelse break;
            const incoming = sniff.read(&buffer, timeout) catch
                return writeReadFailure(failure, "seqnum sniff");
            const response = incoming orelse break;
            const decoded = decodeTcpPacket(response) orelse continue;
            if (!decoded.tcp.syn or !decoded.tcp.ack) continue;
            if (decoded.tcp.acknowledgement_number != sequence +% 1) continue;
            if (decoded.tcp.source_port != destination_port or
                decoded.tcp.destination_port != source_port)
            {
                continue;
            }
            if (!decoded.source.eql(destination) or
                !decoded.destination.eql(source))
            {
                continue;
            }
            var diff: u32 = decoded.tcp.sequence_number -% last_sequence;
            var sign: u8 = '+';
            if (last_sequence > decoded.tcp.sequence_number) {
                sign = '-';
                diff = 0xFFFF_FFFF - diff;
            }
            const text = scratch.allocator().print(
                "{d} [{c}{d}]\n",
                .{ decoded.tcp.sequence_number, sign, diff },
            ) catch return error.OutOfMemory;
            try writeScreen(ctx, text, failure);
            last_sequence = decoded.tcp.sequence_number;
            answered = true;
            break;
        }
        if (!answered) {
            try writeScreen(
                ctx,
                "No answer for this SYN (try to increase max-wait)\n",
                failure,
            );
            last_sequence = 0;
        }
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 78：逐个复位嗅探到的 TCP 流。
pub fn runTcpReset(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpResetError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool78Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 78, include_advanced);
        },
        .values => |values| {
            var ip_set: ?IpAddressSet = if (values.isset('i'))
                IpAddressSet.parse(
                    ctx.allocator,
                    values.getString('i').?,
                ) catch |parse_error| return switch (parse_error) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => {
                        setInvalid(failure, "ips", values.getString('i').?);
                        return error.Parse;
                    },
                }
            else
                null;
            defer if (ip_set) |*set| set.deinit(ctx.allocator);
            const filter = optionalNonEmpty(values.getString('f'));
            var sniff = try openSniff(
                ctx,
                optionalNonEmpty(values.getString('d')),
                filter,
                true,
                failure,
            );
            defer sniff.close();
            var spoof = try openIpSpoof(
                ctx,
                try parseSpoofStrategy(values, 's', failure),
                failure,
            );
            defer spoof.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runResetLoop(
                ctx,
                if (ip_set) |*set| set else null,
                &sniff,
                &spoof,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 raw-IP 通道运行工具 78（测试/回放）。
pub fn runTcpResetWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) TcpResetError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool78Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 78, include_advanced);
        },
        .values => |values| {
            var ip_set: ?IpAddressSet = if (values.isset('i'))
                IpAddressSet.parse(
                    ctx.allocator,
                    values.getString('i').?,
                ) catch |parse_error| return switch (parse_error) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => {
                        setInvalid(failure, "ips", values.getString('i').?);
                        return error.Parse;
                    },
                }
            else
                null;
            defer if (ip_set) |*set| set.deinit(ctx.allocator);
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runResetLoop(
                ctx,
                if (ip_set) |*set| set else null,
                sniff,
                spoof,
                &random,
                max_reads,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runResetLoop(
    ctx: *RunCtx,
    ip_set: ?*const IpAddressSet,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var buffer: [65550]u8 = undefined;
    var reads: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_reads == null or reads < max_reads.?) {
        const incoming = sniff.read(&buffer, 1000) catch
            return writeReadFailure(failure, "TCP reset sniff");
        reads += 1;
        const packet = incoming orelse {
            if (max_reads == null) continue;
            break;
        };
        const decoded = decodeTcpPacket(packet) orelse continue;
        if (decoded.tcp.rst or decoded.tcp.fin) continue;
        if (ip_set) |set| {
            if (!set.contains(decoded.source) and
                !set.contains(decoded.destination))
            {
                continue;
            }
        }
        const reply = packets.buildTcpPacket(scratch.allocator(), .{
            .source = decoded.destination,
            .destination = decoded.source,
            .source_port = decoded.tcp.destination_port,
            .destination_port = decoded.tcp.source_port,
            .sequence_number = decoded.tcp.acknowledgement_number,
            .acknowledgement_number = decoded.tcp.sequence_number +% 1,
            .rst = true,
            .ack = true,
            .window = 0,
        }, random) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "TCP reset encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, reply, failure);
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 79：对匹配 SYN 回送 SYN+ACK。
pub fn runTcpAckSyn(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TcpAckSynError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool79Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 79, include_advanced);
        },
        .values => |values| {
            var filters = try parseSynFilterSets(ctx, values, failure);
            defer {
                filters.ips.deinit(ctx.allocator);
                filters.ports.deinit(ctx.allocator);
            }
            var sniff = try openSniff(
                ctx,
                optionalNonEmpty(values.getString('d')),
                optionalNonEmpty(values.getString('f')),
                true,
                failure,
            );
            defer sniff.close();
            var spoof = try openIpSpoof(
                ctx,
                try parseSpoofStrategy(values, 's', failure),
                failure,
            );
            defer spoof.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runAckSynLoop(
                ctx,
                &filters.ips,
                &filters.ports,
                &sniff,
                &spoof,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 raw-IP 通道运行工具 79（测试/回放）。
pub fn runTcpAckSynWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) TcpAckSynError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool79Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 79, include_advanced);
        },
        .values => |values| {
            var filters = try parseSynFilterSets(ctx, values, failure);
            defer {
                filters.ips.deinit(ctx.allocator);
                filters.ports.deinit(ctx.allocator);
            }
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runAckSynLoop(
                ctx,
                &filters.ips,
                &filters.ports,
                sniff,
                spoof,
                &random,
                max_reads,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

const SynFilterSets = struct {
    ips: IpAddressSet,
    ports: PortSet,
};

fn parseSynFilterSets(
    ctx: *RunCtx,
    values: nz_arg.ParsedArgs,
    failure: ?*Fail,
) NetauditError!SynFilterSets {
    const ips_text = values.getString('i').?;
    var ips = IpAddressSet.parse(ctx.allocator, ips_text) catch |e|
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setInvalid(failure, "ips", ips_text);
                return error.Parse;
            },
        };
    errdefer ips.deinit(ctx.allocator);
    const ports_text = values.getString('p').?;
    const ports = PortSet.parse(ctx.allocator, ports_text) catch |e|
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setInvalid(failure, "ports", ports_text);
                return error.Parse;
            },
        };
    return .{ .ips = ips, .ports = ports };
}

fn runAckSynLoop(
    ctx: *RunCtx,
    ips: *const IpAddressSet,
    ports: *const PortSet,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var buffer: [65550]u8 = undefined;
    var reads: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_reads == null or reads < max_reads.?) {
        const incoming = sniff.read(&buffer, 1000) catch
            return writeReadFailure(failure, "SYN ack sniff");
        reads += 1;
        const packet = incoming orelse {
            if (max_reads == null) continue;
            break;
        };
        const decoded = decodeTcpPacket(packet) orelse continue;
        if (!decoded.tcp.syn or decoded.tcp.ack or decoded.tcp.fin or
            decoded.tcp.rst)
        {
            continue;
        }
        if (!ips.contains(decoded.destination)) continue;
        if (!ports.contains(decoded.tcp.destination_port)) continue;
        const reply = packets.buildTcpPacket(scratch.allocator(), .{
            .source = decoded.destination,
            .destination = decoded.source,
            .source_port = decoded.tcp.destination_port,
            .destination_port = decoded.tcp.source_port,
            .sequence_number = @max(@as(u32, 1), random.nextU32()),
            .acknowledgement_number = decoded.tcp.sequence_number +% 1,
            .syn = true,
            .ack = true,
        }, random) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "SYN-ACK encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, reply, failure);
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 80：周期性发送 ARP reply。
pub fn runArpReplyLoop(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) ArpReplyLoopError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool80Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 80, include_advanced);
        },
        .values => |values| {
            const options = try parseArpLoopOptions(values, failure);
            const device = optionalNonEmpty(values.getString('d')) orelse
                sniff_common.defaultDevice(ctx) catch |e|
                return mapOpenError(e, failure, "link spoof device");
            var channel = try openLinkSpoof(ctx, device, failure);
            defer channel.close();
            try ensureDlt(channel.dlt(), .ether, "spoof dlt", failure);
            var sleeper = RealSleeper{};
            try runArpReplyLoopInternal(
                ctx,
                options,
                &channel,
                &sleeper,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入链路通道运行工具 80（测试/回放，不等待）。
pub fn runArpReplyLoopWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    spoof: anytype,
    max_sends: ?u32,
    failure: ?*Fail,
) ArpReplyLoopError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool80Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 80, include_advanced);
        },
        .values => |values| {
            const options = try parseArpLoopOptions(values, failure);
            var sleeper = NoSleeper{};
            try runArpReplyLoopInternal(
                ctx,
                options,
                spoof,
                &sleeper,
                max_sends,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

const ArpLoopOptions = struct {
    source_ethernet: EthernetAddress,
    source_ip: Ipv4Address,
    destination_ethernet: EthernetAddress,
    destination_ip: Ipv4Address,
    sleep_ms: u32,
};

fn parseArpLoopOptions(
    values: nz_arg.ParsedArgs,
    failure: ?*Fail,
) NetauditError!ArpLoopOptions {
    return .{
        .source_ethernet = try parseEthernet(
            values.getString('e').?,
            "eth",
            failure,
        ),
        .source_ip = try parseIpv4(
            values.getString('i').?,
            "ip",
            failure,
        ),
        .destination_ethernet = if (values.isset('E'))
            try parseEthernet(
                values.getString('E').?,
                "eth-dst",
                failure,
            )
        else
            EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
        .destination_ip = if (values.isset('I'))
            try parseIpv4(
                values.getString('I').?,
                "ip-dst",
                failure,
            )
        else
            Ipv4Address.fromBytes(.{ 0, 0, 0, 0 }),
        .sleep_ms = values.getU32('s').?,
    };
}

const RealSleeper = struct {
    fn sleep(_: *RealSleeper, io: std.Io, milliseconds: u32) error{}!void {
        io.sleep(
            .fromMilliseconds(milliseconds),
            .awake,
        ) catch {};
    }
};

const NoSleeper = struct {
    fn sleep(_: *NoSleeper, _: std.Io, _: u32) error{}!void {}
};

fn runArpReplyLoopInternal(
    ctx: *RunCtx,
    options: ArpLoopOptions,
    spoof: anytype,
    sleeper: anytype,
    max_sends: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    const frame = packets.buildPeriodicArpReply(
        ctx.allocator,
        options.source_ethernet,
        options.source_ip,
        options.destination_ethernet,
        options.destination_ip,
    ) catch |encode_error| return switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "ARP reply encode");
            return error.Encode;
        },
    };
    defer ctx.allocator.free(frame);
    var sent: u32 = 0;
    while (max_sends == null or sent < max_sends.?) : (sent += 1) {
        try sendOn(spoof, frame, failure);
        sleeper.sleep(ctx.io, options.sleep_ms) catch {};
    }
}

/// 工具 81：ICMPv4 timestamp。
pub fn runIcmp4Timestamp(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4TimestampError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool81Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 81, include_advanced);
        },
        .values => |values| {
            const destination = try parseIp(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            if (destination != .v4) {
                setInvalid(failure, "dst-ip", values.getString('i').?);
                return error.Parse;
            }
            const route = ping_icmp.resolveRoute(
                ctx,
                destination,
                failure,
            ) catch |route_error| return switch (route_error) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Channel,
            };
            defer ctx.allocator.free(route.device_name);
            if (route.source != .v4) {
                setOperationFailure(failure, "route family");
                return error.Channel;
            }
            const filter_text = ctx.allocator.print(
                "icmp and host {s}",
                .{values.getString('i').?},
            ) catch return error.OutOfMemory;
            defer ctx.allocator.free(filter_text);
            var sniff = try openSniff(
                ctx,
                route.device_name,
                filter_text,
                true,
                failure,
            );
            defer sniff.close();
            var spoof = try openIpSpoof(
                ctx,
                try parseSpoofStrategy(values, 's', failure),
                failure,
            );
            defer spoof.close();
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runTimestampExchange(
                ctx,
                route.source.v4,
                destination.v4,
                &sniff,
                &spoof,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 raw-IP 通道运行工具 81（测试/回放）。
pub fn runIcmp4TimestampWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: Ipv4Address,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) Icmp4TimestampError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool81Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 81, include_advanced);
        },
        .values => |values| {
            const destination = try parseIpv4(
                values.getString('i').?,
                "dst-ip",
                failure,
            );
            var random = spoof_common.FixedRandom{ .value = 0x01020304 };
            try runTimestampExchange(
                ctx,
                source,
                destination,
                sniff,
                spoof,
                &random,
                max_reads,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runTimestampExchange(
    ctx: *RunCtx,
    source: Ipv4Address,
    destination: Ipv4Address,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    const request = packets.buildTimestampRequest(
        ctx.allocator,
        source,
        destination,
        random,
    ) catch |encode_error| return switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "timestamp request encode");
            return error.Encode;
        },
    };
    defer ctx.allocator.free(request);
    try sendOn(spoof, request, failure);

    const sent = decodeIcmp4(request).?;
    const wanted = switch (sent.icmp.message) {
        .timestamp => |message| message,
        else => return error.Encode,
    };
    const deadline = makeDeadline(ctx.io, 1000);
    var buffer: [65550]u8 = undefined;
    var reads: u32 = 0;
    while (max_reads == null or reads < max_reads.?) {
        const timeout = remainingTimeout(ctx.io, deadline) orelse break;
        const incoming = sniff.read(&buffer, timeout) catch
            return writeReadFailure(failure, "timestamp sniff");
        reads += 1;
        const packet = incoming orelse break;
        const decoded = decodeIcmp4(packet) orelse continue;
        if (!decoded.source.eql(destination) or
            !decoded.destination.eql(source))
        {
            continue;
        }
        if (decoded.icmp.kind != .timestamp_reply or decoded.icmp.code != 0) {
            continue;
        }
        const reply = switch (decoded.icmp.message) {
            .timestamp => |message| message,
            else => continue,
        };
        if (reply.id != wanted.id or
            reply.sequence_number != wanted.sequence_number)
        {
            continue;
        }
        const text = ctx.allocator.print(
            "{d} {d}\n",
            .{ reply.receive_timestamp, reply.transmit_timestamp },
        ) catch return error.OutOfMemory;
        defer ctx.allocator.free(text);
        try writeScreen(ctx, text, failure);
        return;
    }
    try writeScreen(ctx, "No answer.\n", failure);
}

const IcmpErrorOptions = struct {
    device: ?[]const u8,
    filter: ?[]const u8,
    strategy: IpSpoofStrategy,
    source: ?IpAddress,
    code: u8,
    pointer: u32,
    gateway: ?IpAddress,
};

fn parseIcmpErrorOptions(
    values: nz_arg.ParsedArgs,
    failure: ?*Fail,
) NetauditError!IcmpErrorOptions {
    return .{
        .device = optionalNonEmpty(values.getString('d')),
        .filter = optionalNonEmpty(values.getString('f')),
        .strategy = try parseSpoofStrategy(values, 's', failure),
        .source = if (values.isset('i'))
            try parseIp(values.getString('i').?, "src-ip", failure)
        else
            null,
        .code = if (values.getU32('c')) |raw| blk: {
            if (raw > std.math.maxInt(u8)) {
                setInvalid(failure, "code", "expected 0-255");
                return error.Parse;
            }
            break :blk @intCast(raw);
        } else 0,
        .pointer = values.getU32('p') orelse 0,
        .gateway = if (values.isset('g'))
            try parseIp(values.getString('g').?, "gw", failure)
        else
            null,
    };
}

fn defaultIcmpErrorSource(
    ctx: *RunCtx,
    preferred_family: ?bool,
) IpAddress {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch return IpAddress{ .v4 = spoof_common.fallback_ipv4_source };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    if (preferred_family) |want_ipv6| {
        var selected: ?IpAddress = null;
        var best_points: u8 = 0;
        for (snapshot.devices) |device| {
            const points: u8 = switch (device.hardware_type) {
                .loopback => 1,
                .ppp => 2,
                .ethernet => 3,
                else => 0,
            };
            if (points <= best_points) continue;
            for (snapshot.ip_addresses) |entry| {
                if (entry.device_number != device.number) continue;
                const matches = switch (entry.address) {
                    .v4 => !want_ipv6,
                    .v6 => want_ipv6,
                };
                if (!matches) continue;
                selected = entry.address;
                best_points = points;
                break;
            }
        }
        if (selected) |address| return address;
    }
    const selected_v4 = spoof_common.selectDefaultIpv4Source(
        snapshot.devices,
        snapshot.ip_addresses,
    ) orelse spoof_common.fallback_ipv4_source;
    return .{ .v4 = selected_v4 };
}

fn runIcmpErrorTool(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    tool_id: u32,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    const schema = tool_schemas.schemaForTool(tool_id).?;
    const parsed = try parseSchema(ctx, schema, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, tool_id, include_advanced);
        },
        .values => |values| {
            const options = try parseIcmpErrorOptions(values, failure);
            const preferred: ?bool = if (options.gateway) |gateway|
                gateway == .v6
            else
                null;
            const source = options.source orelse
                defaultIcmpErrorSource(ctx, preferred);
            if (tool_id == 85 and source != .v4) {
                setInvalid(failure, "src-ip", "source quench requires IPv4");
                return error.Parse;
            }
            if (options.gateway) |gateway| {
                if (!sameFamily(source, gateway)) {
                    setMismatch(
                        failure,
                        "src-ip",
                        if (source == .v6) "ipv6" else "ipv4",
                        "gw",
                        if (gateway == .v6) "ipv6" else "ipv4",
                    );
                    return error.Parse;
                }
            }
            var sniff = try openSniff(
                ctx,
                options.device,
                options.filter,
                true,
                failure,
            );
            defer sniff.close();
            var spoof = try openIpSpoof(
                ctx,
                options.strategy,
                failure,
            );
            defer spoof.close();
            try runIcmpErrorLoop(
                ctx,
                .{
                    .kind = errorKindForTool(tool_id),
                    .source = source,
                    .code = options.code,
                    .pointer = options.pointer,
                    .gateway = options.gateway,
                },
                &sniff,
                &spoof,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn errorKindForTool(tool_id: u32) packets.IcmpErrorKind {
    return switch (tool_id) {
        82 => .destination_unreachable,
        83 => .time_exceeded,
        84 => .parameter_problem,
        85 => .source_quench,
        86 => .redirect,
        else => unreachable,
    };
}

/// 注入 raw-IP 通道运行工具 82–86（测试/回放）。
pub fn runIcmpErrorWith(
    ctx: *RunCtx,
    tool_id: u32,
    tool_arguments: []const []const u8,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    const schema = tool_schemas.schemaForTool(tool_id).?;
    const parsed = try parseSchema(ctx, schema, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, tool_id, include_advanced);
        },
        .values => |values| {
            const options = try parseIcmpErrorOptions(values, failure);
            const source = options.source orelse {
                setInvalid(failure, "src-ip", "must be set for replay");
                return error.Parse;
            };
            if (options.gateway) |gateway| {
                if (!sameFamily(source, gateway)) {
                    setOperationFailure(failure, "ICMP source family");
                    return error.Parse;
                }
            }
            if (tool_id == 85 and source != .v4) {
                setInvalid(failure, "src-ip", "source quench requires IPv4");
                return error.Parse;
            }
            try runIcmpErrorLoop(
                ctx,
                .{
                    .kind = errorKindForTool(tool_id),
                    .source = source,
                    .code = options.code,
                    .pointer = options.pointer,
                    .gateway = options.gateway,
                },
                sniff,
                spoof,
                max_reads,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runIcmpErrorLoop(
    ctx: *RunCtx,
    spec: packets.IcmpErrorSpec,
    sniff: anytype,
    spoof: anytype,
    max_reads: ?u32,
    failure: ?*Fail,
) NetauditError!void {
    _ = ctx;
    var buffer: [65550]u8 = undefined;
    var reads: u32 = 0;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    while (max_reads == null or reads < max_reads.?) {
        const incoming = sniff.read(&buffer, 1000) catch
            return writeReadFailure(failure, "ICMP error sniff");
        reads += 1;
        const packet = incoming orelse {
            if (max_reads == null) continue;
            break;
        };
        if (packet.len == 0) continue;
        const packet_family: bool = switch (packet[0] >> 4) {
            4 => false,
            6 => true,
            else => continue,
        };
        const source_family = spec.source == .v6;
        if (packet_family != source_family) continue;
        if (packets.isSameIcmpError(packet, spec.kind)) continue;
        const reply = packets.buildIcmpError(
            scratch.allocator(),
            packet,
            spec,
        ) catch |encode_error| return switch (encode_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "ICMP error encode");
                return error.Encode;
            },
        };
        try sendOn(spoof, reply, failure);
        _ = scratch.reset(.retain_capacity);
    }
}

/// 工具 82：嗅探并回 ICMP destination unreachable。
pub fn runIcmp4DstUnreach(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    return runIcmpErrorTool(ctx, tool_arguments, 82, failure);
}

/// 工具 83：嗅探并回 ICMP time exceeded。
pub fn runIcmp4TimeExceeded(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    return runIcmpErrorTool(ctx, tool_arguments, 83, failure);
}

/// 工具 84：嗅探并回 ICMP parameter problem。
pub fn runIcmp4ParamProblem(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    return runIcmpErrorTool(ctx, tool_arguments, 84, failure);
}

/// 工具 85：嗅探并回 ICMPv4 source quench。
pub fn runIcmp4SourceQuench(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    return runIcmpErrorTool(ctx, tool_arguments, 85, failure);
}

/// 工具 86：嗅探并回 ICMP redirect。
pub fn runIcmp4Redirect(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Icmp4Error![]u8 {
    return runIcmpErrorTool(ctx, tool_arguments, 86, failure);
}

const harness = @import("../../test_harness.zig");
const FakeSniff = nz_net.net.sniff.FakeSniff;
const FakeSpoof = nz_net.net.spoof.FakeSpoof;
const Icmp4Type = nz_net.pkt.Icmp4Type;
const Icmp6Type = nz_net.pkt.Icmp6Type;

fn testEthernetIpv4Packet(
    allocator: std.mem.Allocator,
    source_ip: Ipv4Address,
    destination_ip: Ipv4Address,
    protocol: nz_net.pkt.Ipv4Protocol,
    payload: []const u8,
    source_mac: EthernetAddress,
    destination_mac: EthernetAddress,
) ![]u8 {
    const ip = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x1234,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = protocol,
        .header_checksum = null,
        .source = source_ip,
        .destination = destination_ip,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, payload);
    defer allocator.free(ip);
    return (nz_net.pkt.EthernetFrame{
        .destination = destination_mac,
        .source = source_mac,
        .ether_type = protocolEtherType(protocol),
    }).encodeWithPayload(allocator, ip);
}

fn protocolEtherType(protocol: nz_net.pkt.Ipv4Protocol) nz_net.pkt.EthernetType {
    _ = protocol;
    return .ipv4;
}

fn testIpv4EchoRequest(
    allocator: std.mem.Allocator,
    destination: Ipv4Address,
    destination_mac: EthernetAddress,
) ![]u8 {
    const icmp = try (Icmp4Packet{
        .kind = .echo_request,
        .code = 0,
        .checksum = null,
        .message = .{ .echo = .{
            .id = 0x1122,
            .sequence_number = 0x3344,
            .data = "lab-ping",
        } },
    }).encode(allocator);
    defer allocator.free(icmp);
    return testEthernetIpv4Packet(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        destination,
        .icmp,
        icmp,
        EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        destination_mac,
    );
}

fn testArpRequest(
    allocator: std.mem.Allocator,
    target: Ipv4Address,
    destination_mac: EthernetAddress,
) ![]u8 {
    const request = try (nz_net.pkt.ArpPacket{
        .operation = .request,
        .sender_hardware = EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .sender_protocol = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        .target_hardware = EthernetAddress.fromBytes(.{ 0, 0, 0, 0, 0, 0 }),
        .target_protocol = target,
    }).encode(allocator);
    defer allocator.free(request);
    return (nz_net.pkt.EthernetFrame{
        .destination = destination_mac,
        .source = EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .ether_type = .arp,
    }).encodeWithPayload(allocator, request);
}

test "t073_simulates_arp_and_ipv4_echo" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const fake_mac = EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 0x10 });
    const broadcast = EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff });
    const fake_ip = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const arp = try testArpRequest(t.ctx.allocator, fake_ip, broadcast);
    defer t.ctx.allocator.free(arp);
    const echo = try testIpv4EchoRequest(t.ctx.allocator, fake_ip, fake_mac);
    defer t.ctx.allocator.free(echo);
    const frames = [_][]const u8{ arp, echo };
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();

    _ = try runSimulatePresenceWith(
        &t.ctx,
        &.{
            "--ips",  "192.0.2.10",
            "--eths", "02:00:00:00:00:10",
        },
        &sniff,
        &spoof,
        2,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);

    const arp_reply_frame = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    try std.testing.expect(arp_reply_frame.frame.source.eql(fake_mac));
    const arp_reply = try nz_net.pkt.ArpPacket.decode(arp_reply_frame.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.reply, arp_reply.operation);
    try std.testing.expect(arp_reply.sender_protocol.eql(fake_ip));
    try std.testing.expect(arp_reply.sender_hardware.eql(fake_mac));

    const echo_frame = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expect(echo_frame.frame.source.eql(fake_mac));
    const echo_ip = try Ipv4Packet.decode(echo_frame.payload);
    try std.testing.expect(echo_ip.packet.source.eql(fake_ip));
    const echo_reply = try Icmp4Packet.decode(echo_ip.payload);
    try std.testing.expectEqual(Icmp4Type.echo_reply, echo_reply.kind);
    try std.testing.expectEqualStrings("lab-ping", echo_reply.message.echo.data);
}

test "t073_rejects_more_ethernet_than_ip_addresses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = FakeSniff.fromFrames(&.{});
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    try std.testing.expectError(
        error.Parse,
        runSimulatePresenceWith(
            &t.ctx,
            &.{
                "--ips",  "192.0.2.10",
                "--eths", "02:00:00:00:00:10,02:00:00:00:00:11",
            },
            &sniff,
            &spoof,
            0,
            null,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

test "t074_flood_ipfrag_sends_first_and_middle_fragments" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runFloodIpFragWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.10", "--protocol", "17" },
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first = try Ipv4Packet.decode(spoof.sent.items[0]);
    const second = try Ipv4Packet.decode(spoof.sent.items[1]);
    try std.testing.expect(first.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 0), first.packet.fragment_offset);
    try std.testing.expect(second.packet.more_fragments);
    try std.testing.expect(second.packet.fragment_offset >= 10);
}

test "t075_flood_eth_increments_source_address" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runFloodEthWith(&t.ctx, &.{}, &spoof, 2, null);
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    const first = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    const second = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[1]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x0b, 0, 0, 0, 1 },
        &first.frame.source.octets,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x0b, 0, 0, 0, 2 },
        &second.frame.source.octets,
    );
    try std.testing.expectEqualStrings(
        packets.cam_data,
        first.payload,
    );
}

test "t076_synflood_sends_random_source_syn" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runSynFloodWith(
        &t.ctx,
        &.{ "--dst-ip", "192.0.2.10", "--dst-port", "443" },
        &spoof,
        2,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    for (spoof.sent.items) |packet| {
        const decoded = try Ipv4Packet.decode(packet);
        try std.testing.expect(decoded.packet.resolvedProtocol().eql(.tcp));
        const tcp = try TcpHeader.decode(decoded.payload);
        try std.testing.expect(tcp.syn);
        try std.testing.expect(!tcp.ack);
        try std.testing.expectEqual(@as(u16, 443), tcp.destination_port);
        try std.testing.expect(tcp.source_port >= 1024);
    }
}

fn testSourcePortForFixedRandom() u16 {
    return @intCast(1024 + @mod(
        @as(u32, 0x01020304),
        65536 - 1024,
    ));
}

test "t077_seqnum_check_displays_reply_and_timeout" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source = IpAddress{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) };
    const destination = IpAddress{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) };
    var random = spoof_common.FixedRandom{ .value = 0x22222222 };
    const syn_ack = try packets.buildTcpPacket(
        t.ctx.allocator,
        .{
            .source = destination,
            .destination = source,
            .source_port = 80,
            .destination_port = testSourcePortForFixedRandom(),
            .sequence_number = 0x22222222,
            .acknowledgement_number = 0x01020306,
            .syn = true,
            .ack = true,
        },
        &random,
    );
    defer t.ctx.allocator.free(syn_ack);
    const frames = [_][]const u8{syn_ack};
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runSeqnumCheckWith(
        &t.ctx,
        &.{ "--dst-ip", "10.0.0.2", "--dst-port", "80" },
        source,
        &sniff,
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqualStrings(
        "572662306 [+572662306]\n",
        t.stdoutText(),
    );

    const t_timeout = try harness.TestHarness.init();
    defer t_timeout.deinit();
    var empty_sniff = FakeSniff.fromFrames(&.{});
    var empty_spoof = FakeSpoof.init(t_timeout.ctx.allocator);
    defer empty_spoof.deinit();
    _ = try runSeqnumCheckWith(
        &t_timeout.ctx,
        &.{ "--dst-ip", "10.0.0.2", "--dst-port", "80" },
        source,
        &empty_sniff,
        &empty_spoof,
        1,
        null,
    );
    try std.testing.expectEqualStrings(
        "No answer for this SYN (try to increase max-wait)\n",
        t_timeout.stdoutText(),
    );
}

test "t078_tcp_reset_replies_with_window_zero" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = spoof_common.FixedRandom{ .value = 1 };
    const trigger = try packets.buildTcpPacket(
        t.ctx.allocator,
        .{
            .source = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
            .destination = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) },
            .source_port = 1234,
            .destination_port = 80,
            .sequence_number = 100,
            .acknowledgement_number = 200,
            .ack = true,
        },
        &random,
    );
    defer t.ctx.allocator.free(trigger);
    const frames = [_][]const u8{trigger};
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runTcpResetWith(
        &t.ctx,
        &.{ "--ips", "10.0.0.2" },
        &sniff,
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const outer = try Ipv4Packet.decode(spoof.sent.items[0]);
    const tcp = try TcpHeader.decode(outer.payload);
    try std.testing.expect(tcp.rst and tcp.ack);
    try std.testing.expectEqual(@as(u16, 0), tcp.window);
    try std.testing.expectEqual(@as(u32, 200), tcp.sequence_number);
    try std.testing.expectEqual(@as(u32, 101), tcp.acknowledgement_number);
    try std.testing.expectEqual(@as(u16, 80), tcp.source_port);
    try std.testing.expectEqual(@as(u16, 1234), tcp.destination_port);
}

test "t079_tcp_ack_syn_filters_lab_scope_and_answers" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = spoof_common.FixedRandom{ .value = 1 };
    const matching = try packets.buildTcpPacket(
        t.ctx.allocator,
        .{
            .source = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
            .destination = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) },
            .source_port = 1234,
            .destination_port = 80,
            .sequence_number = 42,
            .syn = true,
            .window = 1500,
        },
        &random,
    );
    defer t.ctx.allocator.free(matching);
    const ignored = try packets.buildTcpPacket(
        t.ctx.allocator,
        .{
            .source = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
            .destination = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 }) },
            .source_port = 1234,
            .destination_port = 81,
            .sequence_number = 7,
            .syn = true,
        },
        &random,
    );
    defer t.ctx.allocator.free(ignored);
    const frames = [_][]const u8{ ignored, matching };
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runTcpAckSynWith(
        &t.ctx,
        &.{
            "--ips",   "10.0.0.2",
            "--ports", "80",
        },
        &sniff,
        &spoof,
        2,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const outer = try Ipv4Packet.decode(spoof.sent.items[0]);
    const tcp = try TcpHeader.decode(outer.payload);
    try std.testing.expect(tcp.syn and tcp.ack);
    try std.testing.expectEqual(@as(u32, 43), tcp.acknowledgement_number);
    try std.testing.expectEqual(@as(u16, 1500), tcp.window);
}

test "t080_arp_reply_loop_builds_periodic_reply" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runArpReplyLoopWith(
        &t.ctx,
        &.{
            "--eth",     "02:00:00:00:00:10",
            "--ip",      "192.0.2.10",
            "--eth-dst", "02:00:00:00:00:01",
            "--ip-dst",  "192.0.2.1",
            "--sleep",   "1",
        },
        &spoof,
        2,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), spoof.sent.items.len);
    try std.testing.expectEqualSlices(
        u8,
        spoof.sent.items[0],
        spoof.sent.items[1],
    );
    const frame = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    const arp = try nz_net.pkt.ArpPacket.decode(frame.payload);
    try std.testing.expectEqual(nz_net.pkt.ArpOperation.reply, arp.operation);
    try std.testing.expect(arp.sender_protocol.eql(
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
    ));
}

test "t080_arp_reply_defaults_to_broadcast_and_zero_ip" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runArpReplyLoopWith(
        &t.ctx,
        &.{
            "--eth", "02:00:00:00:00:10",
            "--ip",  "192.0.2.10",
        },
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const frame = try nz_net.pkt.EthernetFrame.decode(spoof.sent.items[0]);
    const arp = try nz_net.pkt.ArpPacket.decode(frame.payload);
    try std.testing.expect(arp.target_hardware.eql(
        EthernetAddress.fromBytes(.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }),
    ));
    try std.testing.expect(arp.target_protocol.eql(
        Ipv4Address.fromBytes(.{ 0, 0, 0, 0 }),
    ));
}

test "t081_timestamp_reply_timestamps" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 });
    const destination = Ipv4Address.fromBytes(.{ 10, 0, 0, 2 });
    const reply_icmp = try (Icmp4Packet{
        .kind = .timestamp_reply,
        .code = 0,
        .checksum = null,
        .message = .{ .timestamp = .{
            .id = 0x0305,
            .sequence_number = 0x0305,
            .receive_timestamp = 111,
            .transmit_timestamp = 222,
        } },
    }).encode(t.ctx.allocator);
    defer t.ctx.allocator.free(reply_icmp);
    const reply = try (Ipv4Packet{
        .type_of_service = 0,
        .identification = 1,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = destination,
        .destination = source,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(t.ctx.allocator, reply_icmp);
    defer t.ctx.allocator.free(reply);
    const frames = [_][]const u8{reply};
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runIcmp4TimestampWith(
        &t.ctx,
        &.{ "--dst-ip", "10.0.0.2" },
        source,
        &sniff,
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqualStrings("111 222\n", t.stdoutText());

    const timeout = try harness.TestHarness.init();
    defer timeout.deinit();
    var empty_sniff = FakeSniff.fromFrames(&.{});
    var empty_spoof = FakeSpoof.init(timeout.ctx.allocator);
    defer empty_spoof.deinit();
    _ = try runIcmp4TimestampWith(
        &timeout.ctx,
        &.{ "--dst-ip", "10.0.0.2" },
        source,
        &empty_sniff,
        &empty_spoof,
        1,
        null,
    );
    try std.testing.expectEqualStrings("No answer.\n", timeout.stdoutText());
}

test "t082_t086_icmp_error_replies_match_codes_and_redirect_gateway" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const ids = [_]u32{ 82, 83, 84, 85, 86 };
    for (ids) |tool_id| {
        const case_harness = try harness.TestHarness.init();
        defer case_harness.deinit();
        var random = spoof_common.FixedRandom{ .value = 7 };
        const trigger = try packets.buildTcpPacket(
            case_harness.ctx.allocator,
            .{
                .source = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 1 }) },
                .destination = .{ .v4 = Ipv4Address.fromBytes(.{ 10, 0, 0, 9 }) },
                .source_port = 1234,
                .destination_port = 80,
                .sequence_number = 9,
                .syn = true,
            },
            &random,
        );
        defer case_harness.ctx.allocator.free(trigger);
        const frames = [_][]const u8{trigger};
        var sniff = FakeSniff.fromFrames(&frames);
        var spoof = FakeSpoof.init(case_harness.ctx.allocator);
        defer spoof.deinit();
        const args: []const []const u8 = switch (tool_id) {
            82 => &.{ "--src-ip", "10.0.0.2", "--code", "3" },
            83 => &.{ "--src-ip", "10.0.0.2", "--code", "1" },
            84 => &.{ "--src-ip", "10.0.0.2", "--code", "2", "--pointer", "20" },
            85 => &.{ "--src-ip", "10.0.0.2" },
            86 => &.{ "--src-ip", "10.0.0.2", "--code", "1", "--gw", "10.0.0.254" },
            else => unreachable,
        };
        _ = try runIcmpErrorWith(
            &case_harness.ctx,
            tool_id,
            args,
            &sniff,
            &spoof,
            1,
            null,
        );
        try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
        const outer = try Ipv4Packet.decode(spoof.sent.items[0]);
        try std.testing.expectEqual(@as(u8, 255), outer.packet.time_to_live);
        const icmp = try Icmp4Packet.decode(outer.payload);
        switch (tool_id) {
            82 => try std.testing.expectEqual(Icmp4Type.destination_unreachable, icmp.kind),
            83 => try std.testing.expectEqual(Icmp4Type.time_exceeded, icmp.kind),
            84 => try std.testing.expectEqual(Icmp4Type.parameter_problem, icmp.kind),
            85 => try std.testing.expectEqual(Icmp4Type.source_quench, icmp.kind),
            86 => {
                try std.testing.expectEqual(Icmp4Type.redirect, icmp.kind);
                try std.testing.expect(icmp.message.redirect.gateway.eql(
                    Ipv4Address.fromBytes(.{ 10, 0, 0, 254 }),
                ));
            },
            else => unreachable,
        }
    }
}

test "t082_icmp6_destination_unreachable_uses_icmp6" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = spoof_common.FixedRandom{};
    const trigger = try packets.buildTcpPacket(
        t.ctx.allocator,
        .{
            .source = .{ .v6 = nz_net.net.ip.Ipv6Address.fromBytes(.{
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            }) },
            .destination = .{ .v6 = nz_net.net.ip.Ipv6Address.fromBytes(.{
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
            }) },
            .source_port = 1234,
            .destination_port = 80,
            .sequence_number = 1,
            .syn = true,
        },
        &random,
    );
    defer t.ctx.allocator.free(trigger);
    const frames = [_][]const u8{trigger};
    var sniff = FakeSniff.fromFrames(&frames);
    var spoof = FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    _ = try runIcmpErrorWith(
        &t.ctx,
        82,
        &.{ "--src-ip", "2001:db8::2", "--code", "4" },
        &sniff,
        &spoof,
        1,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof.sent.items.len);
    const outer = try Ipv6Packet.decode(spoof.sent.items[0]);
    try std.testing.expectEqual(@as(u8, 58), outer.packet.next_header);
    const icmp = try Icmp6Packet.decode(outer.payload);
    try std.testing.expectEqual(Icmp6Type.destination_unreachable, icmp.kind);
    try std.testing.expectEqual(@as(u8, 4), icmp.code);
}

test "netaudit_help_parses_for_all_deferred_tools" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const help_args = [_][]const u8{"--help"};
    const ids = [_]u32{ 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86 };
    for (ids) |id| {
        const text = switch (id) {
            73 => try runSimulatePresence(&t.ctx, &help_args, null),
            74 => try runFloodIpFrag(&t.ctx, &help_args, null),
            75 => try runFloodEth(&t.ctx, &help_args, null),
            76 => try runSynFlood(&t.ctx, &help_args, null),
            77 => try runSeqnumCheck(&t.ctx, &help_args, null),
            78 => try runTcpReset(&t.ctx, &help_args, null),
            79 => try runTcpAckSyn(&t.ctx, &help_args, null),
            80 => try runArpReplyLoop(&t.ctx, &help_args, null),
            81 => try runIcmp4Timestamp(&t.ctx, &help_args, null),
            82 => try runIcmp4DstUnreach(&t.ctx, &help_args, null),
            83 => try runIcmp4TimeExceeded(&t.ctx, &help_args, null),
            84 => try runIcmp4ParamProblem(&t.ctx, &help_args, null),
            85 => try runIcmp4SourceQuench(&t.ctx, &help_args, null),
            86 => try runIcmp4Redirect(&t.ctx, &help_args, null),
            else => unreachable,
        };
        try std.testing.expect(std.mem.startsWith(u8, text, "nz "));
        try std.testing.expect(std.mem.indexOf(u8, text, "Only use against localhost") != null);
    }
}
