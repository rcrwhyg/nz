//! `nz_net` 公共测试 SDK：假后端、虚拟输入与 golden 断言。

const std = @import("std");
const err = @import("err.zig");
const pkt = @import("pkt.zig");
const device = @import("net/device.zig");
const conf = @import("net/conf.zig");
const host = @import("net/host.zig");
const sniff = @import("net/sniff.zig");
const spoof = @import("net/spoof.zig");
const sock = @import("net/sock.zig");
const dhcp = @import("net/dhcp.zig");
const bpf_filter = @import("net/bpf_filter.zig");
const crypto_stack = @import("crypto.zig");
const lab = @import("lab.zig");
const pcapng = @import("sys/pcapng.zig");

/// 默认密码学 provider 与 TLS 客户端入口。
pub const crypto = crypto_stack;

/// 公共类型化协议对象。
pub const packet = struct {
    /// Ethernet 头。
    pub const Ethernet = pkt.EthernetFrame;
    /// IPv4 头。
    pub const Ipv4 = pkt.Ipv4Packet;
    /// IPv6 头。
    pub const Ipv6 = pkt.Ipv6Packet;
    /// TCP 头。
    pub const Tcp = pkt.TcpHeader;
    /// UDP 头与载荷。
    pub const Udp = pkt.UdpDatagram;
    /// 最小 Ethernet+IPv4+UDP 组合。
    pub const EthernetIpv4Udp = pkt.EthernetIpv4Udp;
};

/// BPF 过滤器公共类型与确定性编译入口。
pub const filter = struct {
    /// 编译后的过滤器程序。
    pub const Program = bpf_filter.Program;

    /// 编译 BPF 子集表达式。
    pub fn compile(allocator: std.mem.Allocator, expression: []const u8) !Program {
        return bpf_filter.compile(allocator, expression);
    }

    /// 判断一帧是否匹配。
    pub fn matches(program: *const Program, frame: []const u8) bool {
        return bpf_filter.matches(program, frame);
    }
};

/// 测试用假网络后端集合；不访问真实网卡、系统配置或外部网络。
pub const fake = struct {
    /// 假网卡表。
    pub const DeviceInventory = device.FakeDeviceInventory;
    /// 假本机配置四表。
    pub const LocalConfiguration = conf.FakeLocalConfiguration;
    /// 假主机解析器。
    pub const HostResolver = host.FakeHostResolver;
    /// 假嗅探通道。
    pub const Sniff = sniff.FakeSniff;
    /// 假发包通道。
    pub const Spoof = spoof.FakeSpoof;
    /// 假 UDP 客户端。
    pub const UdpClient = sock.FakeUdpClient;
    /// 假 UDP 服务端。
    pub const UdpServer = sock.FakeUdpServer;
    /// 假 TCP 客户端。
    pub const TcpClient = sock.FakeTcpClient;
    /// 假 TCP 服务端。
    pub const TcpServer = sock.FakeTcpServer;
    /// 假 TCP 连接。
    pub const TcpConnection = sock.FakeTcpConnection;
    /// 假 DHCP 传输。
    pub const DhcpTransport = dhcp.FakeTransport;
};

/// golden 向量与确定性断言。
pub const golden = struct {
    /// 比较完整字节序列并在差异处失败。
    pub fn expectBytesEqual(expected: []const u8, actual: []const u8) !void {
        try std.testing.expectEqualSlices(u8, expected, actual);
    }

    /// 构造默认值确定的 Ethernet+IPv4+UDP 样例。
    pub fn sampleEthernetIpv4Udp() pkt.EthernetIpv4Udp {
        return pkt.sampleEthernetIpv4Udp();
    }
};

/// M5 协议包公共入口。
pub const protocol = struct {
    /// DHCPv6（STD 102 / RFC 9915）线格式编解码。
    pub const dhcp6 = pkt.dhcp6;
    /// 解码后的 DHCPv6 消息。
    pub const Dhcp6Message = pkt.dhcp6.DecodedPacket;
    /// DHCPv6 DUID。
    pub const Dhcp6Duid = pkt.dhcp6.Duid;
    /// DHCPv6 角色化语义校验。
    pub const dhcp6_validation = pkt.dhcp6_validation;
    /// DHCPv6 校验接收角色。
    pub const Dhcp6ValidationRole = pkt.dhcp6_validation.Role;
    /// DHCPv6 校验结果。
    pub const Dhcp6ValidationResult = pkt.dhcp6_validation.ValidationResult;
    /// DHCPv6 sans-I/O 客户端状态机与重传调度。
    pub const dhcp6_machine = pkt.dhcp6_machine;
    /// DHCPv6 客户端状态机。
    pub const Dhcp6Client = pkt.dhcp6_machine.Client;
    /// DHCPv6 客户端交换类型。
    pub const Dhcp6Exchange = pkt.dhcp6_machine.Exchange;
    /// TLS 握手元数据解析。
    pub const tls = pkt.tls;
    /// 解码后的 TLS 流。
    pub const DecodedTlsStream = pkt.tls.Decoded;
    /// TLS ClientHello 元数据。
    pub const TlsClientHello = pkt.tls.ClientHello;
    /// TLS ServerHello 元数据。
    pub const TlsServerHello = pkt.tls.ServerHello;
    /// DNSSEC 线格式与签名验证。
    pub const dnssec = pkt.dnssec;
    /// DNSSEC 算法标识。
    pub const DnssecAlgorithm = pkt.dnssec.Algorithm;
    /// DNSSEC DNSKEY 记录。
    pub const DnssecDnskey = pkt.dnssec.Dnskey;
    /// DNSSEC DS 记录。
    pub const DnssecDs = pkt.dnssec.Ds;
    /// DNSSEC RRSIG 记录。
    pub const DnssecRrsig = pkt.dnssec.Rrsig;
    /// DNS over TLS 流帧。
    pub const dot = pkt.dot;
    /// DNS over HTTPS 消息编解码。
    pub const doh = pkt.doh;
    /// RTP 数据包与 RFC 8285 头扩展（RFC 3550）。
    pub const rtp = pkt.rtp;
    /// 解码后的 RTP 数据包。
    pub const RtpPacket = pkt.rtp.DecodedPacket;
    /// RFC 8285 头扩展元素。
    pub const RtpExtensionElement = pkt.rtp.ExtensionElement;
    /// IGMPv3 与 IGMPv1/v2 兼容报文线格式编解码（STD 100 / RFC 9776）。
    pub const igmp = pkt.igmp;
    /// 解码后的 IGMP 报文。
    pub const IgmpMessage = pkt.igmp.Message;
    /// IGMP Group Record。
    pub const IgmpGroupRecord = pkt.igmp.GroupRecord;
    /// MLDv2 与 MLDv1 兼容报文线格式编解码（STD 101 / RFC 9777）。
    pub const mld = pkt.mld;
    /// 解码后的 MLD 报文。
    pub const MldMessage = pkt.mld.Message;
    /// MLD Multicast Address Record。
    pub const MldAddressRecord = pkt.mld.AddressRecord;
    /// IGMPv3/MLDv2 监听者与 Querier sans-I/O 状态机。
    pub const multicast_machine = pkt.multicast_machine;
    /// IGMP/MLD SSM 地址范围策略。
    pub const SsmPolicy = pkt.multicast_machine.SsmPolicy;
    /// 组播状态机结构化警告类型。
    pub const WarningKind = pkt.multicast_machine.WarningKind;
    /// IGMP 结构化警告。
    pub const IgmpWarning = pkt.multicast_machine.IgmpWarning;
    /// MLD 结构化警告。
    pub const MldWarning = pkt.multicast_machine.MldWarning;
    /// IGMPv3 监听者状态机。
    pub const IgmpListener = pkt.multicast_machine.IgmpListener;
    /// MLDv2 监听者状态机。
    pub const MldListener = pkt.multicast_machine.MldListener;
    /// IGMPv3 Querier 选举与周期查询状态机。
    pub const IgmpQuerier = pkt.multicast_machine.IgmpQuerier;
    /// MLDv2 Querier 选举与周期查询状态机。
    pub const MldQuerier = pkt.multicast_machine.MldQuerier;
    /// IGMPv3/MLDv2 路由器成员表与特定查询状态机。
    pub const multicast_router = pkt.multicast_router;
    /// IGMPv3 路由器状态机。
    pub const IgmpRouter = pkt.multicast_router.IgmpRouter;
    /// MLDv2 路由器状态机。
    pub const MldRouter = pkt.multicast_router.MldRouter;
};

/// M4 确定性实验室与 PCAPNG SDK 入口。
pub const deterministic = struct {
    /// 实验室资源上限。
    pub const Limits = lab.Limits;
    /// 场景生成参数。
    pub const ScenarioOptions = lab.ScenarioOptions;
    /// 确定性场景类型。
    pub const ScenarioProfile = lab.ScenarioProfile;
    /// 生成的确定性抓包。
    pub const Scenario = lab.Scenario;
    /// 组播场景摘要。
    pub const MulticastScenarioSummary = lab.MulticastScenarioSummary;
    /// PCAPNG 分析结果。
    pub const Analysis = lab.Analysis;
    /// 过滤导出条件。
    pub const FilterOptions = lab.FilterOptions;
    /// 过滤导出结果。
    pub const FilterResult = lab.FilterResult;
    /// 时间轴回放摘要。
    pub const FrameSummary = lab.FrameSummary;
    /// M4 识别的组管理协议。
    pub const MulticastProtocol = lab.MulticastProtocol;
    /// M4 的 IGMP/MLD 单帧回放摘要。
    pub const MulticastFrameSummary = lab.MulticastFrameSummary;
    /// M4 的 IGMP/MLD 按组聚合摘要。
    pub const MulticastGroupSummary = lab.MulticastGroupSummary;
    /// 组播跨边界路径转移类型。
    pub const MulticastPathTransitionKind = lab.MulticastPathTransitionKind;
    /// 组播路径在单个接口上的观测。
    pub const MulticastPathHop = lab.MulticastPathHop;
    /// 组播路径相邻观测之间的边界转移。
    pub const MulticastPathTransition = lab.MulticastPathTransition;
    /// 组播跨边界证据路径。
    pub const MulticastPathSummary = lab.MulticastPathSummary;
    /// 解码后的 PCAPNG 抓包。
    pub const PcapngCapture = pcapng.Capture;
    /// 小端 PCAPNG 构造器。
    pub const PcapngBuilder = pcapng.Builder;

    /// 生成固定种子的可复现抓包。
    pub fn generateScenario(
        allocator: std.mem.Allocator,
        options: ScenarioOptions,
    ) err.Error!Scenario {
        return lab.generateScenario(allocator, options);
    }

    /// 解码并分析 PCAPNG 字节。
    pub fn analyze(
        allocator: std.mem.Allocator,
        bytes: []const u8,
        limits: Limits,
    ) err.Error!Analysis {
        return lab.analyze(allocator, bytes, limits);
    }
};

test "m1_nz_net_sdk_fake_backends" {
    const allocator = std.testing.allocator;

    const devices = try fake.DeviceInventory.sample().listDevices(allocator);
    defer allocator.free(devices);
    try std.testing.expect(devices.len >= 2);

    const frame = try golden.sampleEthernetIpv4Udp().encode(allocator);
    defer allocator.free(frame);
    const decoded = try pkt.EthernetIpv4Udp.decode(allocator, frame);
    defer allocator.free(@constCast(decoded.stack.udp.payload));
    try golden.expectBytesEqual("hello", decoded.stack.udp.payload);

    var program = try filter.compile(allocator, "host 192.168.1.20");
    defer program.deinit();
    try std.testing.expect(filter.matches(&program, frame));

    var capture = fake.Sniff.fromFrames(&.{frame});
    defer capture.close();
    var buffer: [256]u8 = undefined;
    const observed = (try capture.read(&buffer, 0)).?;
    try golden.expectBytesEqual(frame, observed);

    var filtered = try fake.Sniff.withFilter(
        allocator,
        &.{frame},
        .ether,
        "host 192.168.1.20",
    );
    defer filtered.close();
    const filtered_frame = (try filtered.read(&buffer, 0)).?;
    try golden.expectBytesEqual(frame, filtered_frame);

    var sender = fake.Spoof.init(allocator);
    defer sender.deinit();
    try sender.send(frame);
    try golden.expectBytesEqual(frame, sender.sent.items[0]);
}

test "m4_nz_net_sdk_deterministic_lab" {
    const allocator = std.testing.allocator;
    var scenario = try deterministic.generateScenario(allocator, .{
        .seed = 11,
        .drop = 0,
        .delay_ms = 0,
        .duplicate = 0,
        .reorder = 0,
        .truncate = 0,
    });
    defer scenario.deinit(allocator);
    var analysis = try deterministic.analyze(allocator, scenario.bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(usize, 1), analysis.flows.len);
    try std.testing.expect(analysis.flows[0].handshake_complete);
    try std.testing.expect(analysis.flows[0].http != null);
}

test "m5_nz_net_sdk_multicast_scenario" {
    const allocator = std.testing.allocator;
    var scenario = try deterministic.generateScenario(allocator, .{
        .seed = 42,
        .profile = deterministic.ScenarioProfile.multicast,
    });
    defer scenario.deinit(allocator);
    try std.testing.expectEqual(
        deterministic.ScenarioProfile.multicast,
        scenario.profile,
    );
    const summary: deterministic.MulticastScenarioSummary = scenario.multicast.?;
    try std.testing.expectEqual(@as(u32, 3), summary.igmp_groups);
    try std.testing.expectEqual(@as(u32, 2), summary.mld_groups);
    var analysis = try deterministic.analyze(allocator, scenario.bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(usize, 7), analysis.multicast_groups.len);
    try std.testing.expectEqual(@as(usize, 0), analysis.flows.len);
}

test "m5_nz_net_sdk_multicast_boundary_paths" {
    const allocator = std.testing.allocator;
    var scenario = try deterministic.generateScenario(allocator, .{
        .seed = 42,
        .profile = deterministic.ScenarioProfile.multicast_boundary,
    });
    defer scenario.deinit(allocator);
    var analysis = try deterministic.analyze(allocator, scenario.bytes, .{});
    defer analysis.deinit();
    const paths: []const deterministic.MulticastPathSummary = analysis.multicast_paths;
    try std.testing.expectEqual(@as(usize, 4), paths.len);
    try std.testing.expectEqual(@as(u64, 2), analysis.metrics.multicast_routed_boundaries);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.multicast_bridged_boundaries);
    try std.testing.expectEqual(@as(u64, 1), analysis.metrics.multicast_inconsistent_boundaries);
}

test "m5_nz_net_sdk_multicast_lmq" {
    const allocator = std.testing.allocator;
    var scenario = try deterministic.generateScenario(allocator, .{
        .seed = 42,
        .profile = deterministic.ScenarioProfile.multicast_lmq,
    });
    defer scenario.deinit(allocator);
    try std.testing.expectEqual(
        @as(u32, 8),
        scenario.multicast.?.specific_queries,
    );
    var analysis = try deterministic.analyze(allocator, scenario.bytes, .{});
    defer analysis.deinit();
    try std.testing.expectEqual(@as(u64, 5), analysis.metrics.igmp_queries);
    try std.testing.expectEqual(@as(u64, 5), analysis.metrics.mld_queries);
    try std.testing.expectEqual(@as(usize, 6), analysis.multicast_groups.len);
}

test "m5_nz_net_sdk_dhcp6" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{
        0, 3, 0, 1, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01,
    };
    const options = [_]protocol.dhcp6.Option{
        .{ .code = protocol.dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = protocol.dhcp6.option_code.rapid_commit, .data = &.{} },
    };
    const wire = try protocol.dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x010203,
        .options = &options,
    } });
    defer allocator.free(wire);

    var message: protocol.Dhcp6Message = try protocol.dhcp6.decode(allocator, wire, .{});
    defer message.deinit();
    try std.testing.expectEqual(
        @as(u8, 1),
        message.message_type.asU8(),
    );
    try std.testing.expectEqual(@as(u32, 0x010203), message.transaction_id);
    const duid: protocol.Dhcp6Duid = try protocol.dhcp6.decodeDuid(
        message.findOption(protocol.dhcp6.option_code.client_id).?,
    );
    try std.testing.expectEqual(@as(u16, 3), duid.duidType());
    try std.testing.expectEqual(@as(u16, 1), duid.ll.hardware_type);
}

test "m5_nz_net_sdk_dhcp6_validation" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{
        0, 3, 0, 1, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01,
    };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const options = [_]protocol.dhcp6.Option{
        .{ .code = protocol.dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = protocol.dhcp6.option_code.oro, .data = &oro },
    };
    const wire = try protocol.dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x010203,
        .options = &options,
    } });
    defer allocator.free(wire);

    var result: protocol.Dhcp6ValidationResult = try protocol.dhcp6_validation.validateBytes(
        allocator,
        wire,
        .server,
        .{},
    );
    defer result.deinit();
    try std.testing.expect(result.valid());
    try std.testing.expectEqual(@as(usize, 0), result.error_count);
}

test "m5_nz_net_sdk_dhcp6_machine" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{
        0, 3, 0, 1, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01,
    };
    const ia_payload = [_]u8{
        0, 0, 0, 1,
        0, 0, 0, 0,
        0, 0, 0, 0,
    };
    const ia_options = [_]protocol.dhcp6.Option{.{
        .code = protocol.dhcp6.option_code.ia_na,
        .data = &ia_payload,
    }};
    var client: protocol.Dhcp6Client = try protocol.dhcp6_machine.Client.init(
        allocator,
        .{
            .exchange = .address,
            .client_duid = &client_duid,
            .ia_options = &ia_options,
            .random_seed = 42,
            .apply_initial_delay = false,
        },
    );
    defer client.deinit();
    const action = try client.start(0);
    switch (action) {
        .send => |send| {
            try std.testing.expectEqual(
                @as(u8, 1),
                send.message_type.asU8(),
            );
            try std.testing.expect(send.message.len >= 12);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "m5_nz_net_sdk_rtp" {
    const allocator = std.testing.allocator;
    const elements = [_]protocol.RtpExtensionElement{
        .{ .id = 1, .data = "mid" },
        .{ .id = 3, .data = &[_]u8{ 1, 2, 3, 4 } },
    };
    var extension = try protocol.rtp.encodeExtensionElements(
        allocator,
        .one_byte,
        0,
        &elements,
    );
    defer extension.deinit(allocator);
    const wire = try protocol.rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence_number = 7,
        .timestamp = 90_000,
        .ssrc = 0xDEAD_BEEF,
        .extension = .{
            .profile = extension.profile,
            .data = extension.data,
        },
        .payload = "opus",
    });
    defer allocator.free(wire);

    var rtp_packet: protocol.RtpPacket = try protocol.rtp.decode(allocator, wire, .{});
    defer rtp_packet.deinit();
    try std.testing.expect(rtp_packet.marker);
    try std.testing.expectEqual(@as(u7, 96), rtp_packet.payload_type);
    try std.testing.expectEqualStrings("opus", rtp_packet.payload);

    var parsed = try protocol.rtp.parseExtension(
        allocator,
        rtp_packet.extension.?,
        .{},
    );
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 2), parsed.elements.len);
    try std.testing.expectEqualStrings("mid", parsed.elements[0].data);
}

test "m5_nz_net_sdk_igmp_mld" {
    const allocator = std.testing.allocator;

    const igmp_sources = [_]protocol.igmp.Ipv4Address{
        protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
    };
    const igmp_wire = try protocol.igmp.encode(allocator, .{ .query_v3 = .{
        .max_response_code = 100,
        .group_address = protocol.igmp.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        .control = .{ .qrv = 2 },
        .qqic = 125,
        .sources = &igmp_sources,
    } }, .{});
    defer allocator.free(igmp_wire);
    var igmp_message: protocol.IgmpMessage = try protocol.igmp.decode(
        allocator,
        igmp_wire,
        .{},
    );
    defer igmp_message.deinit(allocator);
    try std.testing.expectEqualStrings("query-v3", igmp_message.typeName());
    try std.testing.expectEqual(@as(usize, 1), igmp_message.query_v3.sources.len);

    const pseudo: protocol.mld.PseudoHeader = .{
        .source = protocol.mld.Ipv6Address.fromGroups(
            .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
        ),
        .destination = protocol.mld.all_mldv2_routers,
    };
    const mld_records = [_]protocol.MldAddressRecord{.{
        .record_type = .mode_is_include,
        .multicast_address = protocol.mld.Ipv6Address.fromGroups(
            .{ 0xff3e, 0, 0, 0, 0, 0, 0, 1 },
        ),
    }};
    const mld_wire = try protocol.mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v2 = .{ .records = &mld_records } },
        pseudo,
        .{},
    );
    defer allocator.free(mld_wire);
    try std.testing.expect(try protocol.mld.checksumValid(
        allocator,
        mld_wire,
        pseudo,
    ));
    var mld_message: protocol.MldMessage = try protocol.mld.decode(
        allocator,
        mld_wire,
        .{},
    );
    defer mld_message.deinit(allocator);
    try std.testing.expectEqualStrings("report-v2", mld_message.typeName());
    try std.testing.expectEqual(@as(usize, 1), mld_message.report_v2.records.len);
}

test "m5_nz_net_sdk_multicast_machine" {
    const allocator = std.testing.allocator;
    const config: protocol.multicast_machine.Config = .{
        .robustness_variable = 2,
        .query_interval_ms = 10_000,
        .query_response_interval_ms = 1_000,
        .random_seed = 77,
    };
    const group = protocol.igmp.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const source = protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    var listener = try protocol.IgmpListener.init(
        allocator,
        protocol.igmp.Ipv4Address.unspecified(),
        config,
    );
    defer listener.deinit();
    var action = (try listener.setFilter(group, .include, &.{source}, 0)).?;
    defer action.deinit(allocator);
    try std.testing.expectEqual(
        protocol.multicast_machine.ActionKind.state_change_report,
        action.kind,
    );
    try std.testing.expectEqual(@as(usize, 1), listener.activeGroupCount());
    const state = listener.groupState(group).?;
    try std.testing.expectEqual(protocol.multicast_machine.FilterMode.include, state.mode);

    const local = protocol.mld.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    var querier = try protocol.MldQuerier.init(allocator, local, config, 0);
    var query_action = (try querier.advance(0)).?;
    defer query_action.deinit(allocator);
    try std.testing.expectEqual(
        protocol.multicast_machine.ActionKind.general_query,
        query_action.kind,
    );
    try std.testing.expect(try protocol.mld.checksumValid(
        allocator,
        query_action.message,
        .{
            .source = local,
            .destination = protocol.mld.all_nodes,
        },
    ));
}

test "m5_nz_net_sdk_multicast_router" {
    const allocator = std.testing.allocator;
    const config: protocol.multicast_machine.Config = .{
        .robustness_variable = 2,
        .query_interval_ms = 100_000,
        .query_response_interval_ms = 1_000,
    };
    const local = protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    var router = try protocol.IgmpRouter.init(allocator, local, config, 0);
    defer router.deinit();
    var initial = (try router.advance(0)).?;
    defer initial.deinit(allocator);
    try std.testing.expectEqual(
        protocol.multicast_machine.ActionKind.general_query,
        initial.kind,
    );

    const group = protocol.igmp.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const report_records = [_]protocol.igmp.GroupRecord{.{
        .record_type = .mode_is_exclude,
        .multicast_address = group,
    }};
    const report_wire = try protocol.igmp.encode(allocator, .{ .report_v3 = .{
        .records = &report_records,
    } }, .{});
    defer allocator.free(report_wire);
    var report = try protocol.igmp.decode(allocator, report_wire, .{});
    defer report.deinit(allocator);
    try router.onReport(report, 0);
    try std.testing.expectEqual(@as(usize, 1), router.groupCount());

    const leave_records = [_]protocol.igmp.GroupRecord{.{
        .record_type = .change_to_include_mode,
        .multicast_address = group,
    }};
    const leave_wire = try protocol.igmp.encode(allocator, .{ .report_v3 = .{
        .records = &leave_records,
    } }, .{});
    defer allocator.free(leave_wire);
    var leave = try protocol.igmp.decode(allocator, leave_wire, .{});
    defer leave.deinit(allocator);
    try router.onReport(leave, 1_000);
    var query_action = (try router.advance(1_000)).?;
    defer query_action.deinit(allocator);
    try std.testing.expectEqual(
        protocol.multicast_machine.ActionKind.specific_query,
        query_action.kind,
    );
}

test "m5_nz_net_sdk_multicast_compatibility" {
    const allocator = std.testing.allocator;
    const config: protocol.multicast_machine.Config = .{
        .robustness_variable = 2,
        .query_interval_ms = 10_000,
        .query_response_interval_ms = 1_000,
    };
    const group = protocol.igmp.Ipv4Address.fromBytes(.{ 239, 1, 5, 1 });
    const source = protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    var listener = try protocol.IgmpListener.init(
        allocator,
        protocol.igmp.Ipv4Address.unspecified(),
        config,
    );
    defer listener.deinit();
    var join_action = (try listener.setFilter(group, .include, &.{source}, 0)).?;
    defer join_action.deinit(allocator);

    const query_wire = try protocol.igmp.encode(allocator, .{ .query_v2 = .{
        .code = 10,
        .group_address = protocol.igmp.Ipv4Address.unspecified(),
    } }, .{});
    defer allocator.free(query_wire);
    var query = try protocol.igmp.decode(allocator, query_wire, .{});
    defer query.deinit(allocator);
    try listener.onLegacyQuery(
        protocol.multicast_machine.legacyQueryFromIgmp(query).?,
        1_000,
    );
    try std.testing.expectEqual(
        protocol.multicast_machine.CompatibilityVersion.v2,
        listener.currentCompatibilityMode(),
    );
    var response = (try listener.advance(listener.nextDeadline().?)).?;
    defer response.deinit(allocator);
    var report = try protocol.igmp.decode(allocator, response.message, .{});
    defer report.deinit(allocator);
    try std.testing.expectEqual(
        std.meta.activeTag(report),
        .report_v2,
    );
}

test "m5_nz_net_sdk_multicast_ssm" {
    const allocator = std.testing.allocator;
    const config: protocol.multicast_machine.Config = .{
        .robustness_variable = 2,
        .query_interval_ms = 10_000,
        .query_response_interval_ms = 1_000,
        .ssm_policy = protocol.multicast_machine.SsmPolicy.iana,
        .compatibility_mode_enabled = false,
    };
    const source = protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const ssm_group = protocol.igmp.Ipv4Address.fromBytes(.{ 232, 1, 1, 1 });
    var listener = try protocol.IgmpListener.init(
        allocator,
        protocol.igmp.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        config,
    );
    defer listener.deinit();
    try std.testing.expectError(
        err.Error.InvalidParameter,
        listener.setFilter(ssm_group, .exclude, &.{}, 0),
    );
    var action = (try listener.setFilter(
        ssm_group,
        .include,
        &.{source},
        0,
    )).?;
    defer action.deinit(allocator);
    try listener.onLegacyQuery(.{
        .version = .v2,
        .max_response_delay_ms = 1_000,
    }, 1_000);
    const warning: protocol.IgmpWarning = listener.nextWarning().?;
    try std.testing.expectEqual(
        protocol.WarningKind.compatibility_mode_disabled,
        warning.kind,
    );
}
