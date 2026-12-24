//! spoof sample 工具族共用运行逻辑（对照 `tools/000042.c`–`000048.c`、
//! `000192.c`）：参数、IP spoof 通道、分片发送与逐片显示保持不变，
//! 仅由各工具提供固定 IPv4 options。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const spoof_common = @import("../common/spoof_common.zig");
const sample_common = @import("spoof_sample_common.zig");
const sample_ip4opts = @import("spoof_sample_ip4opts.zig");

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

/// 单个样本工具与共享运行器的固定差异。
pub const ToolConfig = struct {
    /// 工具号，用于取 schema 与帮助文案。
    tool_id: u32,
    /// 写入每个样本 IPv4 头的固定 options。
    ipv4_options: []const u8,
    /// 帮助文本中的 options 描述；空 options 时为 null。
    ipv4_options_help: ?[]const u8,
    /// 动态 options 构造器；null 时使用 `ipv4_options` 静态字节。
    ipv4_options_builder: ?*const fn (
        *RunCtx,
        *const nz_arg.ParsedArgs,
        ?*Fail,
    ) RunError!sample_ip4opts.Ipv4Options = null,
};

/// 样本工具族共用错误。
pub const RunError = error{
    /// 参数解析失败。
    Parse,
    /// 平台暂无 raw/link 发送后端。
    Unsupported,
    /// 通道打开或发送失败。
    Channel,
    /// 样本构造、分片或 IPv4 组帧失败。
    Encode,
    /// 屏幕显示失败。
    Output,
} || error{OutOfMemory};

/// 解析后的样本工具参数。
pub const Options = struct {
    /// IP spoof 策略。
    spoofip: IpSpoofStrategy,
    /// 显式指定的源 IPv4；null 表示使用系统参数类型默认。
    ipv4_source: ?Ipv4Address,
    /// 目的 IPv4。
    ipv4_destination: Ipv4Address,
    /// 显式指定的源端口；null 表示随机 `1024..65535`。
    source_port: ?u16,
    /// 显式指定的目的端口；null 表示 80。
    destination_port: ?u16,
    /// 样本编号 1–5。
    sample: Sample,
    /// 片载荷上限；0 表示不分片。
    fragment_size: u32,
    /// 是否逐片显示。
    display: bool,
    /// 解析得到的 IPv4 options。
    ipv4_options: sample_ip4opts.Ipv4Options,
};

/// 参数解析结果。
pub const ParseOutcome = union(enum) {
    /// 帮助请求及是否包含 Advanced 选项。
    help: bool,
    /// 可执行参数。
    options: Options,
};

/// 默认入口：真实 IP spoof 通道。
pub fn run(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    config: ToolConfig,
    failure: ?*Fail,
) RunError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, config, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(
            ctx.allocator,
            config,
            include_advanced,
        ),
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
                        return RunError.Channel;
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
pub fn runWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    config: ToolConfig,
    channel: anytype,
    failure: ?*Fail,
) RunError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, config, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(
            ctx.allocator,
            config,
            include_advanced,
        ),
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

/// 注入通道、随机源与时钟运行（测试专用）。
pub fn runWithInjected(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    config: ToolConfig,
    channel: anytype,
    random: anytype,
    unix_time: sample_common.UnixTime,
    failure: ?*Fail,
) RunError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, config, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(
            ctx.allocator,
            config,
            include_advanced,
        ),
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

/// 解析样本工具的公共参数。
pub fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    config: ToolConfig,
    failure: ?*Fail,
) RunError!ParseOutcome {
    const schema = tool_schemas.schemaForTool(config.tool_id) orelse unreachable;
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return RunError.Parse,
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
                return RunError.Parse;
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
                return RunError.Parse;
            };
            const ipv4_options = if (config.ipv4_options_builder) |builder|
                try builder(ctx, values, failure)
            else
                sample_ip4opts.Ipv4Options.fromSlice(config.ipv4_options) orelse {
                    if (failure) |f| f.* = .{ .operation_failed = "ipv4 options" };
                    return RunError.Encode;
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
                .ipv4_options = ipv4_options,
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
) RunError!Ipv4Address {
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
        return RunError.Parse;
    };
}

fn parsePortOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) RunError!?u16 {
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
        return RunError.Parse;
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
) RunError!void {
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
        .ipv4_options = options.ipv4_options.slice(),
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
            return RunError.Encode;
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
            return RunError.Encode;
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
) RunError!void {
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
            return RunError.Unsupported;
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
            return RunError.Channel;
        },
    };
}

fn displayFragment(
    ctx: *RunCtx,
    packet: []const u8,
    failure: ?*Fail,
) RunError!void {
    var display = memfmt.Buf.init(ctx.allocator);
    defer display.deinit();
    try appendPacketDisplay(ctx.allocator, &display, packet);
    ctx.stdout.writeAll(display.slice()) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return RunError.Output;
    };
    ctx.stdout.flush() catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet display" };
        return RunError.Output;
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

fn formatHelp(
    allocator: std.mem.Allocator,
    config: ToolConfig,
    include_advanced: bool,
) ![]u8 {
    const meta = tool_schemas.textMetaForTool(config.tool_id).?;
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
    if (config.ipv4_options_help) |options_help| {
        try buf.print("\n  IPv4 options:        {s}", .{options_help});
    }
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const memfmt = @import("../../memfmt.zig");
