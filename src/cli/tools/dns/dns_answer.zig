//! 工具 105：嗅探并应答固定 DNS 请求（dns-answer）。
//!
//! 对照 `spec/netwox/dns/105.md` 与 `tools/000105.c`：嗅探 UDP/53，解析
//! DNS 请求，对 A/NS/PTR/MX（IN/QUERY）构造固定应答，交换 IP/UDP 地址与
//! 端口后经 IP spoof 通道发出。测试注入假嗅探与假发送通道，不访问真实
//! 网络。
//!
//! IPv4/IPv6 分片先经 `IpReassembler` 重组，再解析扩展链后的 UDP/DNS。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");
const memfmt = @import("../../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const UdpDatagram = nz_net.pkt.UdpDatagram;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Dns = nz_net.pkt.dns;

const capture_buffer_len: usize = 65536;
const dns_port: u16 = 53;

/// 工具 105 失败。
pub const DnsAnswerError = error{
    /// 参数解析或配置校验失败。
    Parse,
    /// 平台暂无 sniff/spoof 后端。
    Unsupported,
    /// 通道打开、读写或发送失败。
    Channel,
    /// DNS/IP/UDP 组包失败。
    Encode,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

const Options = struct {
    hostname: []const u8,
    hostname_ip: IpAddress,
    authority_name_server: []const u8,
    authority_name_server_ip: IpAddress,
    ttl: u32,
    device: ?[]const u8,
    filter: ?[]const u8,
    spoofip: IpSpoofStrategy,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 生产 IP spoof 工厂；与测试工厂共享 `open(strategy)` 接口。
pub const SystemSpoofFactory = struct {
    ctx: *RunCtx,

    /// 打开逻辑 IP 发送通道。
    pub fn open(
        self: *SystemSpoofFactory,
        strategy: IpSpoofStrategy,
    ) nz_net.err.Error!IpSpoof {
        return IpSpoof.open(self.ctx.io, self.ctx.allocator, strategy);
    }
};

/// 默认入口：真实嗅探与 IP spoof 通道。
pub fn runDnsAnswer(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsAnswerError![]u8 {
    var channel_factory = sniff_common.SystemChannelFactory{ .ctx = ctx };
    var spoof_factory = SystemSpoofFactory{ .ctx = ctx };
    return runDnsAnswerWith(
        ctx,
        tool_arguments,
        &channel_factory,
        &spoof_factory,
        failure,
    );
}

/// 注入通道工厂运行（测试/回放）。
pub fn runDnsAnswerWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    spoof_factory: anytype,
    failure: ?*Fail,
) DnsAnswerError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, include_advanced);
        },
        .options => |options| {
            const capture_filter = try buildCaptureFilter(ctx.allocator, options.filter);
            defer ctx.allocator.free(capture_filter);

            var channel = channel_factory.open(options.device, capture_filter) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "sniff");
                        return DnsAnswerError.Unsupported;
                    },
                    error.InvalidParameter => {
                        if (failure) |f| f.* = .{ .invalid_argument = "filter" };
                        return DnsAnswerError.Parse;
                    },
                    else => {
                        setOpenFailure(failure, "sniff channel", options.device);
                        return DnsAnswerError.Channel;
                    },
                };
            defer channel.close();

            var spoof_channel = spoof_factory.open(options.spoofip) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        setUnsupported(failure, "spoof IP");
                        return DnsAnswerError.Unsupported;
                    },
                    else => {
                        setOpenFailure(failure, "spoof IP channel", null);
                        return DnsAnswerError.Channel;
                    },
                };
            defer spoof_channel.close();

            try serve(ctx, options, &channel, &spoof_channel, failure);
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) DnsAnswerError!ParseOutcome {
    const schema = tool_schemas.tool105Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return DnsAnswerError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const hostname = values.getString('h').?;
            const authority_name_server = values.getString('a').?;
            Dns.validateDomainName(hostname) catch {
                setInvalid(failure, "hostname", hostname);
                return DnsAnswerError.Parse;
            };
            Dns.validateDomainName(authority_name_server) catch {
                setInvalid(failure, "authns", authority_name_server);
                return DnsAnswerError.Parse;
            };

            const hostname_ip_text = values.getString('H').?;
            const hostname_ip = IpAddress.parse(hostname_ip_text) catch {
                setInvalid(failure, "hostnameip", hostname_ip_text);
                return DnsAnswerError.Parse;
            };
            const authority_name_server_ip_text = values.getString('A').?;
            const authority_name_server_ip = IpAddress.parse(
                authority_name_server_ip_text,
            ) catch {
                setInvalid(failure, "authnsip", authority_name_server_ip_text);
                return DnsAnswerError.Parse;
            };

            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return DnsAnswerError.Parse;
            };

            return .{ .options = .{
                .hostname = hostname,
                .hostname_ip = hostname_ip,
                .authority_name_server = authority_name_server,
                .authority_name_server_ip = authority_name_server_ip,
                .ttl = values.getU32('T') orelse 10,
                .device = optionalNonEmpty(values.getString('d')),
                .filter = optionalNonEmpty(values.getString('f')),
                .spoofip = spoofip,
            } };
        },
    }
}

/// 拼接抓包过滤器：用户过滤器存在时加括号，再 AND UDP/53。
pub fn buildCaptureFilter(
    allocator: std.mem.Allocator,
    filter: ?[]const u8,
) error{OutOfMemory}![]u8 {
    const user_filter = optionalNonEmpty(filter);
    if (user_filter) |text| {
        return allocator.print("({s}) and udp and port 53", .{text});
    }
    return allocator.dupe(u8, "udp and port 53");
}

fn serve(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    spoof_channel: anytype,
    failure: ?*Fail,
) DnsAnswerError!void {
    const reassembly_dlt: ?nz_net.pkt.reasm.Dlt = switch (channel.dlt()) {
        .ether => .ether,
        .raw => .raw,
        .other => null,
    };
    var reassembler = nz_net.pkt.reasm.IpReassembler.init(
        ctx.allocator,
        reassembly_dlt,
    );
    defer reassembler.deinit();
    var buffer: [capture_buffer_len]u8 = undefined;
    while (true) {
        const received = channel.read(&buffer, 1000) catch |read_error|
            switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    setReadFailure(failure, "sniff channel");
                    return DnsAnswerError.Channel;
                },
            };
        const packet = received orelse {
            if (channel.ended()) break;
            continue;
        };

        {
            const feed = reassembler.push(packet) catch |reassembly_error|
                switch (reassembly_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
            var owned: ?[]u8 = null;
            defer if (owned) |assembled| ctx.allocator.free(assembled);
            const effective = switch (feed) {
                .passthrough => packet,
                .pending, .rejected => continue,
                .packet => |assembled| blk: {
                    owned = assembled;
                    break :blk assembled;
                },
            };
            const answer_ip = try handleSniffedPacket(
                ctx,
                options,
                channel.dlt(),
                effective,
                failure,
            ) orelse continue;
            defer ctx.allocator.free(answer_ip);

            spoof_channel.send(answer_ip) catch |send_error| switch (send_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, "spoof IP");
                    return DnsAnswerError.Unsupported;
                },
                error.InvalidParameter => {
                    setOperationFailure(failure, "spoof IP send");
                    return DnsAnswerError.Encode;
                },
                else => {
                    setOperationFailure(failure, "packet send");
                    return DnsAnswerError.Channel;
                },
            };
        }
    }
}

fn handleSniffedPacket(
    ctx: *RunCtx,
    options: Options,
    dlt: nz_net.net.sniff.Dlt,
    packet: []const u8,
    failure: ?*Fail,
) DnsAnswerError!?[]u8 {
    if (dlt == .ether) {
        const decoded_eth = EthernetFrame.decode(packet) catch return null;
        const ether_type = decoded_eth.frame.resolvedEtherType();
        if (ether_type.eql(.ipv4)) {
            return handleIpv4(ctx, options, decoded_eth.payload, failure);
        }
        if (ether_type.eql(.ipv6)) {
            return handleIpv6(ctx, options, decoded_eth.payload, failure);
        }
        return null;
    }
    if (dlt != .raw or packet.len == 0) return null;
    return switch (packet[0] >> 4) {
        4 => handleIpv4(ctx, options, packet, failure),
        6 => handleIpv6(ctx, options, packet, failure),
        else => null,
    };
}

fn handleIpv4(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) DnsAnswerError!?[]u8 {
    const decoded_ip = Ipv4Packet.decode(packet) catch return null;
    if (decoded_ip.packet.fragment_offset != 0 or decoded_ip.packet.more_fragments) {
        return null;
    }
    if (!decoded_ip.packet.resolvedProtocol().eql(.udp)) return null;

    const udp = UdpDatagram.decode(ctx.allocator, decoded_ip.payload) catch return null;
    defer ctx.allocator.free(@constCast(udp.payload));
    if (!usesDnsPort(udp.source_port, udp.destination_port)) return null;

    const answer_dns = try handleDnsPayload(
        ctx,
        options,
        udp.payload,
        failure,
    ) orelse return null;
    defer ctx.allocator.free(answer_dns);

    const answer_udp_datagram = UdpDatagram{
        .source_port = udp.destination_port,
        .destination_port = udp.source_port,
        .length = null,
        .checksum = null,
        .payload = answer_dns,
    };
    const answer_udp = answer_udp_datagram.encodeWithIpv4Pseudo(
        ctx.allocator,
        decoded_ip.packet.destination,
        decoded_ip.packet.source,
        .udp,
    ) catch |encode_error| return mapEncodeFailure(failure, encode_error);
    defer ctx.allocator.free(answer_udp);

    var answer_packet = decoded_ip.packet;
    answer_packet.source = decoded_ip.packet.destination;
    answer_packet.destination = decoded_ip.packet.source;
    answer_packet.protocol = .udp;
    answer_packet.header_checksum = null;
    answer_packet.total_length = null;
    return answer_packet.encodeWithPayload(ctx.allocator, answer_udp) catch |encode_error|
        return mapEncodeFailure(failure, encode_error);
}

fn handleIpv6(
    ctx: *RunCtx,
    options: Options,
    packet: []const u8,
    failure: ?*Fail,
) DnsAnswerError!?[]u8 {
    const decoded_ip = Ipv6Packet.decode(packet) catch return null;
    const upper = nz_net.pkt.locateIpv6UpperLayer(
        decoded_ip.packet.next_header,
        decoded_ip.payload,
    ) catch return null;
    if (upper.has_fragment_header) return null;
    if (upper.next_protocol != 17 or upper.payload_offset > decoded_ip.payload.len) {
        return null;
    }
    const udp_bytes = decoded_ip.payload[upper.payload_offset..];
    const udp = UdpDatagram.decode(ctx.allocator, udp_bytes) catch return null;
    defer ctx.allocator.free(@constCast(udp.payload));
    if (!usesDnsPort(udp.source_port, udp.destination_port)) return null;

    const answer_dns = try handleDnsPayload(
        ctx,
        options,
        udp.payload,
        failure,
    ) orelse return null;
    defer ctx.allocator.free(answer_dns);

    const answer_udp_datagram = UdpDatagram{
        .source_port = udp.destination_port,
        .destination_port = udp.source_port,
        .length = null,
        .checksum = null,
        .payload = answer_dns,
    };
    const answer_udp = answer_udp_datagram.encodeWithIpv6Pseudo(
        ctx.allocator,
        decoded_ip.packet.destination,
        decoded_ip.packet.source,
        17,
    ) catch |encode_error| return mapEncodeFailure(failure, encode_error);
    defer ctx.allocator.free(answer_udp);

    const payload_length = upper.payload_offset + answer_udp.len;
    const final_payload = ctx.allocator.alloc(u8, payload_length) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(final_payload);
    @memcpy(final_payload[0..upper.payload_offset], decoded_ip.payload[0..upper.payload_offset]);
    @memcpy(final_payload[upper.payload_offset..], answer_udp);

    const answer_packet = Ipv6Packet{
        .traffic_class = decoded_ip.packet.traffic_class,
        .flow_label = decoded_ip.packet.flow_label,
        .next_header = decoded_ip.packet.next_header,
        .hop_limit = decoded_ip.packet.hop_limit,
        .source = decoded_ip.packet.destination,
        .destination = decoded_ip.packet.source,
        .payload = final_payload,
        .payload_length = null,
    };
    return answer_packet.encode(ctx.allocator) catch |encode_error|
        return mapEncodeFailure(failure, encode_error);
}

fn handleDnsPayload(
    ctx: *RunCtx,
    options: Options,
    payload: []const u8,
    failure: ?*Fail,
) DnsAnswerError!?[]u8 {
    var decoded_question = Dns.decodeQuestion(ctx.allocator, payload) catch |decode_error|
        switch (decode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
    decoded_question.deinit();

    if (Dns.formatPacket(ctx.allocator, payload)) |request_text| {
        defer ctx.allocator.free(request_text);
        try writeOutput(ctx, request_text, failure);
    } else |format_error| switch (format_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {},
    }

    const built = Dns.buildFixedAnswer(ctx.allocator, payload, .{
        .hostname = options.hostname,
        .hostname_ip = options.hostname_ip,
        .authority_name_server = options.authority_name_server,
        .authority_name_server_ip = options.authority_name_server_ip,
        .ttl = options.ttl,
        .ignore_unimplemented = true,
    }) catch |answer_error| switch (answer_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    switch (built) {
        .ignored => return null,
        .answer => |answer| {
            errdefer ctx.allocator.free(answer);
            if (Dns.formatPacket(ctx.allocator, answer)) |answer_text| {
                defer ctx.allocator.free(answer_text);
                try writeOutput(ctx, answer_text, failure);
            } else |format_error| switch (format_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            }
            return answer;
        },
    }
}

fn usesDnsPort(source_port: u16, destination_port: u16) bool {
    return source_port == dns_port or destination_port == dns_port;
}

fn mapEncodeFailure(
    failure: ?*Fail,
    encode_error: nz_net.err.Error,
) DnsAnswerError {
    return switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "DNS answer encode");
            return DnsAnswerError.Encode;
        },
    };
}

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) DnsAnswerError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return DnsAnswerError.Output;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .unsupported = .{
                .subject = subject,
                .platform = true,
            },
        };
    }
}

fn setOpenFailure(
    failure: ?*Fail,
    subject: []const u8,
    path: ?[]const u8,
) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .open,
                .subject = subject,
                .path = path,
            },
        };
    }
}

fn setReadFailure(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .io_failure = .{
                .operation = .read,
                .subject = subject,
            },
        };
    }
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(105).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -h|--hostname    hostname for PTR/MX answers (required)");
    try buf.writeAll("\n  -H|--hostnameip  IP address returned for A queries (required)");
    try buf.writeAll("\n  -a|--authns      authoritative name server (required)");
    try buf.writeAll("\n  -A|--authnsip    authoritative name server IP (required)");
    try buf.writeAll("\n  -T|--ttl         ttl in seconds (advanced, default: 10)");
    try buf.writeAll("\n  -d|--device      device to sniff (default: first ethernet)");
    try buf.writeAll(
        "\n  -f|--filter      pcap filter; automatically combined with udp and " ++
            "port 53",
    );
    try buf.writeAll("\n  -s|--spoofip     raw/link strategy (advanced, default: best)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");

fn freeFragments(
    allocator: std.mem.Allocator,
    fragments: [][]u8,
) void {
    for (fragments) |fragment| allocator.free(fragment);
    allocator.free(fragments);
}

const RecordingChannelFactory = struct {
    frames: []const []const u8,
    dlt_type: nz_net.net.sniff.Dlt = .raw,
    seen_device: ?[]const u8 = null,
    filter_seen: bool = false,
    filter_storage: [512]u8 = undefined,
    filter_length: usize = 0,

    pub fn open(
        self: *RecordingChannelFactory,
        device: ?[]const u8,
        filter: ?[]const u8,
    ) nz_net.err.Error!nz_net.net.sniff.FakeSniff {
        self.seen_device = device;
        self.filter_seen = filter != null;
        if (filter) |text| {
            self.filter_length = @min(text.len, self.filter_storage.len);
            @memcpy(
                self.filter_storage[0..self.filter_length],
                text[0..self.filter_length],
            );
        } else {
            self.filter_length = 0;
        }
        return nz_net.net.sniff.FakeSniff.withDlt(self.frames, self.dlt_type);
    }

    pub fn seenFilter(self: *const RecordingChannelFactory) []const u8 {
        return self.filter_storage[0..self.filter_length];
    }
};

const FakeSpoofFactory = struct {
    allocator: std.mem.Allocator,
    sent: std.ArrayList([]u8) = .empty,
    strategy: ?IpSpoofStrategy = null,

    pub fn open(
        self: *FakeSpoofFactory,
        strategy: IpSpoofStrategy,
    ) nz_net.err.Error!SpoofHandle {
        self.strategy = strategy;
        return .{ .factory = self };
    }

    pub fn deinit(self: *FakeSpoofFactory) void {
        for (self.sent.items) |packet| self.allocator.free(packet);
        self.sent.deinit(self.allocator);
    }

    const SpoofHandle = struct {
        factory: *FakeSpoofFactory,

        pub fn send(
            self: *SpoofHandle,
            packet: []const u8,
        ) nz_net.err.Error!void {
            const copy = self.factory.allocator.dupe(u8, packet) catch
                return error.OutOfMemory;
            self.factory.sent.append(self.factory.allocator, copy) catch {
                self.factory.allocator.free(copy);
                return error.OutOfMemory;
            };
        }

        pub fn close(self: *SpoofHandle) void {
            _ = self;
        }
    };
};

fn buildDnsQuery(
    allocator: std.mem.Allocator,
    id: u16,
    name: []const u8,
    record_type: Dns.RecordType,
    record_class: Dns.RecordClass,
) ![]u8 {
    return Dns.encodeQuestion(allocator, .{
        .header = Dns.DnsHeader.defaultQuestion(id),
        .name = name,
        .record_type = record_type,
        .record_class = record_class,
    });
}

fn buildIpv4UdpQuery(
    allocator: std.mem.Allocator,
    source: [4]u8,
    destination: [4]u8,
    source_port: u16,
    destination_port: u16,
    dns_payload: []const u8,
) ![]u8 {
    const udp_bytes = try (UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = dns_payload,
    }).encodeWithIpv4Pseudo(
        allocator,
        nz_net.net.ip.Ipv4Address.fromBytes(source),
        nz_net.net.ip.Ipv4Address.fromBytes(destination),
        .udp,
    );
    defer allocator.free(udp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x2222,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = nz_net.net.ip.Ipv4Address.fromBytes(source),
        .destination = nz_net.net.ip.Ipv4Address.fromBytes(destination),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, udp_bytes);
}

fn buildIpv6UdpQuery(
    allocator: std.mem.Allocator,
    source: nz_net.net.ip.Ipv6Address,
    destination: nz_net.net.ip.Ipv6Address,
    source_port: u16,
    destination_port: u16,
    dns_payload: []const u8,
) ![]u8 {
    const udp_bytes = try (UdpDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .length = null,
        .checksum = null,
        .payload = dns_payload,
    }).encodeWithIpv6Pseudo(allocator, source, destination, 17);
    defer allocator.free(udp_bytes);
    return (Ipv6Packet{
        .traffic_class = 0,
        .flow_label = 0,
        .next_header = 17,
        .hop_limit = 64,
        .source = source,
        .destination = destination,
        .payload = udp_bytes,
        .payload_length = null,
    }).encode(allocator);
}

const required_arguments = [_][]const u8{
    "-h", "host.example",
    "-H", "203.0.113.10",
    "-a", "ns.example",
    "-A", "203.0.113.53",
};

// spec `t105_help_parses`
test "t105_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel_factory = RecordingChannelFactory{ .frames = &.{} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    const output = try runDnsAnswerWith(
        &t.ctx,
        &.{"--help"},
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "dns-answer") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--hostname") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--hostnameip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--authnsip") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--spoofip") != null);
    try std.testing.expect(!channel_factory.filter_seen);
    try std.testing.expect(spoof_factory.strategy == null);
}

// spec `t105_filter_includes_udp_port_53`
test "t105_filter_includes_udp_port_53" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel_factory = RecordingChannelFactory{ .frames = &.{} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &.{
            "-h", "host.example",
            "-H", "203.0.113.10",
            "-a", "ns.example",
            "-A", "203.0.113.53",
            "-f", "host 192.0.2.10",
        },
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqualStrings(
        "(host 192.0.2.10) and udp and port 53",
        channel_factory.seenFilter(),
    );

    var unfiltered_factory = RecordingChannelFactory{ .frames = &.{} };
    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &unfiltered_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqualStrings(
        "udp and port 53",
        unfiltered_factory.seenFilter(),
    );
}

// spec `t105_spoofip_default_best`
test "t105_spoofip_default_best" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel_factory = RecordingChannelFactory{ .frames = &.{} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(
        IpSpoofStrategy.link_fill_blank_then_raw,
        spoof_factory.strategy.?,
    );
}

// spec `t105_spoofs_swapped_ip_udp_answer`
test "t105_spoofs_swapped_ip_udp_answer" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x4321,
        "www.example.com.",
        .a,
        .in,
    );
    const ipv4_packet = try buildIpv4UdpQuery(
        t.ctx.allocator,
        .{ 192, 0, 2, 10 },
        .{ 192, 0, 2, 53 },
        40000,
        53,
        dns_query,
    );
    var channel_factory = RecordingChannelFactory{ .frames = &.{ipv4_packet} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof_factory.sent.items.len);

    const sent = spoof_factory.sent.items[0];
    const decoded_ip = try Ipv4Packet.decode(sent);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 192, 0, 2, 53 },
        &decoded_ip.packet.source.octets,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 192, 0, 2, 10 },
        &decoded_ip.packet.destination.octets,
    );
    try std.testing.expect(decoded_ip.packet.resolvedProtocol().eql(.udp));

    const decoded_udp = try UdpDatagram.decode(t.ctx.allocator, decoded_ip.payload);
    defer t.ctx.allocator.free(@constCast(decoded_udp.payload));
    try std.testing.expectEqual(@as(u16, 53), decoded_udp.source_port);
    try std.testing.expectEqual(@as(u16, 40000), decoded_udp.destination_port);

    var decoded_dns = try Dns.DecodedPacket.decode(t.ctx.allocator, decoded_udp.payload);
    defer decoded_dns.deinit();
    try std.testing.expectEqual(@as(u16, 0x4321), decoded_dns.header.id);
    try std.testing.expect(decoded_dns.header.is_response);
    try std.testing.expect(decoded_dns.answers.items[0].record_type.eql(.a));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 203, 0, 113, 10 },
        decoded_dns.rdata(decoded_dns.answers.items[0]),
    );

    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_question") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_answer") != null);
}

test "t105_reassembles_ipv4_fragmented_query" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x4321,
        "www.example.com.",
        .a,
        .in,
    );
    const packet = try buildIpv4UdpQuery(
        t.ctx.allocator,
        .{ 192, 0, 2, 10 },
        .{ 192, 0, 2, 53 },
        40000,
        53,
        dns_query,
    );
    const fragments = try nz_net.pkt.ipfrag.split(
        t.ctx.allocator,
        packet,
        8,
        0,
    );
    defer freeFragments(t.ctx.allocator, fragments);
    try std.testing.expect(fragments.len > 1);
    const frames = try t.ctx.allocator.alloc([]const u8, fragments.len);
    defer t.ctx.allocator.free(frames);
    for (fragments, 0..) |fragment, index| {
        frames[index] = fragment;
    }
    var channel_factory = RecordingChannelFactory{ .frames = frames };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();
    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof_factory.sent.items.len);
}

test "t105_reassembles_ipv6_fragmented_query" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x8765,
        "www.example.com.",
        .a,
        .in,
    );
    const source = nz_net.net.Ipv6Address.fromGroups(
        .{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10 },
    );
    const destination = nz_net.net.Ipv6Address.fromGroups(
        .{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x53 },
    );
    const packet = try buildIpv6UdpQuery(
        t.ctx.allocator,
        source,
        destination,
        40000,
        53,
        dns_query,
    );
    const fragments = try nz_net.pkt.ipfrag.split(
        t.ctx.allocator,
        packet,
        8,
        0,
    );
    defer freeFragments(t.ctx.allocator, fragments);
    try std.testing.expect(fragments.len > 1);
    const frames = try t.ctx.allocator.alloc([]const u8, fragments.len);
    defer t.ctx.allocator.free(frames);
    for (fragments, 0..) |fragment, index| {
        frames[index] = fragment;
    }
    var channel_factory = RecordingChannelFactory{ .frames = frames };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();
    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof_factory.sent.items.len);
}

// spec `t105_ignores_unimplemented_query`
test "t105_ignores_unimplemented_query" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x1111,
        "version.bind.",
        .txt,
        .ch,
    );
    const ipv4_packet = try buildIpv4UdpQuery(
        t.ctx.allocator,
        .{ 192, 0, 2, 10 },
        .{ 192, 0, 2, 53 },
        40000,
        53,
        dns_query,
    );
    var channel_factory = RecordingChannelFactory{ .frames = &.{ipv4_packet} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), spoof_factory.sent.items.len);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_question") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "DNS_answer") == null);
}

test "t105_ethernet_and_ipv6_swap_successfully" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x7777,
        "example.com.",
        .ns,
        .in,
    );
    const source =
        nz_net.net.ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 });
    const destination =
        nz_net.net.ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 53 });
    const ipv6_packet = try buildIpv6UdpQuery(
        t.ctx.allocator,
        source,
        destination,
        41000,
        53,
        dns_query,
    );
    const ethernet_frame = try (EthernetFrame{
        .destination = nz_net.net.EthernetAddress.fromBytes(.{ 0, 1, 2, 3, 4, 5 }),
        .source = nz_net.net.EthernetAddress.fromBytes(.{ 6, 7, 8, 9, 10, 11 }),
        .ether_type = .ipv6,
    }).encodeWithPayload(t.ctx.allocator, ipv6_packet);
    var channel_factory = RecordingChannelFactory{
        .frames = &.{ethernet_frame},
        .dlt_type = .ether,
    };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), spoof_factory.sent.items.len);
    const decoded_ip = try Ipv6Packet.decode(spoof_factory.sent.items[0]);
    try std.testing.expect(decoded_ip.packet.source.eql(destination));
    try std.testing.expect(decoded_ip.packet.destination.eql(source));
    const decoded_udp = try UdpDatagram.decode(t.ctx.allocator, decoded_ip.payload);
    defer t.ctx.allocator.free(@constCast(decoded_udp.payload));
    try std.testing.expectEqual(@as(u16, 53), decoded_udp.source_port);
    try std.testing.expectEqual(@as(u16, 41000), decoded_udp.destination_port);
}

test "t105_ignores_other_ports_and_malformed_dns" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const dns_query = try buildDnsQuery(
        t.ctx.allocator,
        0x2222,
        "example.com.",
        .a,
        .in,
    );
    const other_port = try buildIpv4UdpQuery(
        t.ctx.allocator,
        .{ 192, 0, 2, 10 },
        .{ 192, 0, 2, 53 },
        40000,
        54,
        dns_query,
    );
    const malformed_dns = try buildIpv4UdpQuery(
        t.ctx.allocator,
        .{ 192, 0, 2, 10 },
        .{ 192, 0, 2, 53 },
        40000,
        53,
        &.{ 0, 1, 2 },
    );
    var channel_factory = RecordingChannelFactory{
        .frames = &.{ other_port, malformed_dns },
    };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();

    _ = try runDnsAnswerWith(
        &t.ctx,
        &required_arguments,
        &channel_factory,
        &spoof_factory,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), spoof_factory.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

test "t105_rejects_bad_required_values" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var channel_factory = RecordingChannelFactory{ .frames = &.{} };
    var spoof_factory = FakeSpoofFactory{ .allocator = t.ctx.allocator };
    defer spoof_factory.deinit();
    var failure: Fail = .none;

    const result = runDnsAnswerWith(
        &t.ctx,
        &.{
            "-h", "host.example",
            "-H", "not-an-ip",
            "-a", "ns.example",
            "-A", "203.0.113.53",
        },
        &channel_factory,
        &spoof_factory,
        &failure,
    );
    try std.testing.expectError(DnsAnswerError.Parse, result);
    const failure_text = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, failure_text, "hostnameip") != null);
}
