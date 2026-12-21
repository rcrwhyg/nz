//! 工具 214：对多个目标运行 ICMP/TCP/UDP traceroute 并汇总远端拓扑图。
//!
//! 对照 `spec/netwox/diagnose/214.md` 与 `modules/tracertdisc.c`：
//! 对每个目标依次追踪 TCP 端口、UDP 端口和可选 ICMP，把每轮 TTL 跳列表
//! 归并到按 `(TTL, IP)` 组织的图；目标节点记录 TCP 开闭、UDP 关闭和
//! ICMP 可达信息，超时路径补记 unconfirmed 终点。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const ping_icmp = @import("ping_icmp.zig");
const trace_icmp = @import("trace_icmp.zig");
const trace_tcp = @import("trace_tcp.zig");
const trace_udp = @import("trace_udp.zig");
const spoof_common = @import("spoof_common.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv4Packet = nz_net.pkt.Ipv4Packet;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;
const Icmp4Packet = nz_net.pkt.Icmp4Packet;
const Icmp6Packet = nz_net.pkt.Icmp6Packet;
const TcpHeader = nz_net.pkt.TcpHeader;
const IpAddressSet = nz_net.net.ip_set.IpAddressSet;
const PortSet = nz_net.net.port_set.PortSet;
const IpSpoof = nz_net.net.spoof.IpSpoof;
const IpSpoofStrategy = nz_net.net.spoof.IpSpoofStrategy;
const Sniff = nz_net.net.sniff.Sniff;

/// 工具 214 失败。
pub const TraceMapError = trace_icmp.TraceIcmpError;

/// 工具 214/215 默认 TCP 扫描端口。
pub const default_tcp_ports =
    "21,22,23,25,53,79,80,88,110,113,119,139,143,389,443,445,1080,2401,6000";
/// 工具 214/215 默认 UDP 扫描端口。
pub const default_udp_ports =
    "1,53,67,68,123,137,138,161,162,177,514";

const Options = struct {
    addresses: IpAddressSet,
    tcp_ports: PortSet,
    udp_ports: PortSet,
    use_icmp: bool,
    spoofip: IpSpoofStrategy,
    loop: trace_icmp.TraceLoopOptions,
    verbose: bool,
};

const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

const Method = enum {
    tcp,
    udp,
    icmp,
};

/// EthIP 路径使用的 Ethernet 链路模板。
pub const EthLinkConfig = struct {
    /// 显式源 MAC。
    source: EthernetAddress,
    /// 显式目的 MAC。
    destination: EthernetAddress,
};

const ServiceInfo = struct {
    method: Method,
    port: u16,
    port_open: ?bool,
};

const GraphNode = struct {
    ttl: u16,
    ip: IpAddress,
    is_fake: bool,
    parents: std.ArrayList(usize) = .empty,
    children: std.ArrayList(usize) = .empty,
    services: std.ArrayList(ServiceInfo) = .empty,
};

/// 按 `(TTL, IP)` 聚合的远端拓扑图。
pub const TraceGraph = struct {
    nodes: std.ArrayList(GraphNode) = .empty,

    /// 释放所有节点与边。
    pub fn deinit(self: *TraceGraph, allocator: std.mem.Allocator) void {
        for (self.nodes.items) |*node| {
            node.parents.deinit(allocator);
            node.children.deinit(allocator);
            node.services.deinit(allocator);
        }
        self.nodes.deinit(allocator);
    }

    fn ensureNode(
        self: *TraceGraph,
        allocator: std.mem.Allocator,
        ttl: u16,
        ip: IpAddress,
        is_fake: bool,
    ) !usize {
        for (self.nodes.items, 0..) |*node, index| {
            if (node.ttl == ttl and node.ip.eql(ip)) {
                if (!is_fake) node.is_fake = false;
                return index;
            }
        }
        try self.nodes.append(allocator, .{
            .ttl = ttl,
            .ip = ip,
            .is_fake = is_fake,
        });
        return self.nodes.items.len - 1;
    }

    fn addService(
        self: *TraceGraph,
        allocator: std.mem.Allocator,
        node_index: usize,
        service: ServiceInfo,
    ) !void {
        const services = &self.nodes.items[node_index].services;
        for (services.items) |existing| {
            if (existing.method == service.method and
                existing.port == service.port and
                existing.port_open == service.port_open)
            {
                return;
            }
        }
        try services.append(allocator, service);
    }

    fn addEdge(
        self: *TraceGraph,
        allocator: std.mem.Allocator,
        parent_index: usize,
        child_index: usize,
    ) !void {
        const parent_children = &self.nodes.items[parent_index].children;
        for (parent_children.items) |existing| {
            if (existing == child_index) return;
        }
        try parent_children.append(allocator, child_index);
        try self.nodes.items[child_index].parents.append(allocator, parent_index);
    }

    fn addPath(
        self: *TraceGraph,
        allocator: std.mem.Allocator,
        method: Method,
        port: u16,
        hops: []const trace_icmp.TraceHopRecord,
    ) !void {
        var parent: ?usize = null;
        for (hops) |hop| {
            const node_index = try self.ensureNode(
                allocator,
                hop.ttl,
                hop.hop,
                hop.is_fake,
            );
            if (hop.destination_reached) {
                try self.addService(allocator, node_index, .{
                    .method = method,
                    .port = port,
                    .port_open = hop.port_open,
                });
            }
            if (parent) |parent_index| {
                if (parent_index != node_index) {
                    try self.addEdge(allocator, parent_index, node_index);
                }
            }
            parent = node_index;
        }
    }

    /// 渲染当前拓扑图到 stdout。
    pub fn render(
        self: *const TraceGraph,
        ctx: *RunCtx,
        allocator: std.mem.Allocator,
        resolver: anytype,
        title: []const u8,
        resolve: bool,
        failure: ?*Fail,
    ) TraceMapError!void {
        var out = memfmt.Buf.init(allocator);
        defer out.deinit();
        try out.writeAll(title);
        try out.writeAll("\n");
        if (self.nodes.items.len == 0) {
            try out.writeAll("(no hops)\n");
            try writeOutput(ctx, out.slice(), failure);
            return;
        }

        var order: std.ArrayList(usize) = .empty;
        defer order.deinit(allocator);
        for (0..self.nodes.items.len) |index| {
            try order.append(allocator, index);
        }
        std.mem.sort(
            usize,
            order.items,
            NodeOrder{ .nodes = self.nodes.items },
            nodeIndexLessThan,
        );

        for (order.items) |node_index| {
            const node = self.nodes.items[node_index];
            const ip_text = node.ip.textAlloc(allocator) catch
                return error.OutOfMemory;
            defer allocator.free(ip_text);
            try out.print("level {d} {s}", .{ node.ttl, ip_text });
            if (node.is_fake) try out.writeAll(" (unconfirmed)");
            if (resolve) {
                if (resolver.resolveHostname(node.ip)) |hostname| {
                    try out.print(" ({s})", .{hostname});
                } else {
                    try out.writeAll(" (unresolved)");
                }
            }
            try out.writeAll("\n");

            if (node.is_fake) {
                try out.writeAll("    nothing indicates this host is up\n");
            } else {
                try appendNodeServices(&out, allocator, node.services.items);
            }

            for (node.children.items) |child_index| {
                const child = self.nodes.items[child_index];
                const child_ip = child.ip.textAlloc(allocator) catch
                    return error.OutOfMemory;
                defer allocator.free(child_ip);
                try out.print(
                    "    child: level {d} {s}",
                    .{ child.ttl, child_ip },
                );
                if (child.is_fake) try out.writeAll(" (unconfirmed)");
                try out.writeAll("\n");
            }
        }
        try writeOutput(ctx, out.slice(), failure);
    }
};

const NodeOrder = struct {
    nodes: []const GraphNode,
};

fn nodeIndexLessThan(order: NodeOrder, left: usize, right: usize) bool {
    const left_node = order.nodes[left];
    const right_node = order.nodes[right];
    if (left_node.ttl != right_node.ttl) return left_node.ttl < right_node.ttl;
    return left < right;
}

fn appendNodeServices(
    out: *memfmt.Buf,
    allocator: std.mem.Allocator,
    services: []const ServiceInfo,
) !void {
    var tcp_open: std.ArrayList(u16) = .empty;
    defer tcp_open.deinit(allocator);
    var tcp_closed: std.ArrayList(u16) = .empty;
    defer tcp_closed.deinit(allocator);
    var udp_closed: std.ArrayList(u16) = .empty;
    defer udp_closed.deinit(allocator);
    var icmp_reached = false;

    for (services) |service| {
        switch (service.method) {
            .tcp => if (service.port_open orelse false)
                try appendUniquePort(allocator, &tcp_open, service.port)
            else
                try appendUniquePort(allocator, &tcp_closed, service.port),
            .udp => try appendUniquePort(allocator, &udp_closed, service.port),
            .icmp => icmp_reached = true,
        }
    }
    std.mem.sort(u16, tcp_open.items, {}, portLessThan);
    std.mem.sort(u16, tcp_closed.items, {}, portLessThan);
    std.mem.sort(u16, udp_closed.items, {}, portLessThan);
    try appendPortLine(out, "tcp_open", tcp_open.items);
    try appendPortLine(out, "tcp_closed", tcp_closed.items);
    try appendPortLine(out, "udp_closed", udp_closed.items);
    if (icmp_reached) try out.writeAll("    icmp: reached\n");
}

fn appendUniquePort(
    allocator: std.mem.Allocator,
    ports: *std.ArrayList(u16),
    port: u16,
) !void {
    for (ports.items) |existing| {
        if (existing == port) return;
    }
    try ports.append(allocator, port);
}

fn portLessThan(_: void, left: u16, right: u16) bool {
    return left < right;
}

fn appendPortLine(out: *memfmt.Buf, label: []const u8, ports: []const u16) !void {
    if (ports.len == 0) return;
    try out.print("    {s}: ", .{label});
    for (ports, 0..) |port, index| {
        if (index > 0) try out.writeAll(",");
        try out.print("{d}", .{port});
    }
    try out.writeAll("\n");
}

/// 默认入口：本机路由、嗅探与 IP spoof 通道。
pub fn runTraceMap(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceMapError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var graph = TraceGraph{};
            defer graph.deinit(ctx.allocator);
            var resolver = if (options.loop.resolve)
                try trace_icmp.HostsResolver.init(ctx.allocator, ctx.io)
            else
                trace_icmp.HostsResolver{};
            defer resolver.deinit(ctx.allocator);

            var iterator = options.addresses.iterator();
            while (iterator.next()) |destination| {
                try runTargetRouted(
                    ctx,
                    options,
                    destination,
                    &graph,
                    failure,
                );
                if (options.verbose) {
                    try graph.render(
                        ctx,
                        ctx.allocator,
                        &resolver,
                        "Intermediary report:",
                        options.loop.resolve,
                        failure,
                    );
                }
            }
            try graph.render(
                ctx,
                ctx.allocator,
                &resolver,
                "Final report:",
                options.loop.resolve,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

/// 注入源地址、嗅探/发送通道与主机名解析器运行（测试/回放）。
pub fn runTraceMapWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    source: IpAddress,
    sniff: anytype,
    spoof: anytype,
    resolver: anytype,
    failure: ?*Fail,
) TraceMapError![]u8 {
    const parsed = try parseOptions(ctx, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| return formatHelp(ctx.allocator, include_advanced),
        .options => |options| {
            var graph = TraceGraph{};
            defer graph.deinit(ctx.allocator);
            var random = spoof_common.FixedRandom{};
            var iterator = options.addresses.iterator();
            while (iterator.next()) |destination| {
                try runTargetOnChannels(
                    ctx,
                    &options.tcp_ports,
                    &options.udp_ports,
                    options.use_icmp,
                    options.loop,
                    destination,
                    source,
                    null,
                    sniff,
                    spoof,
                    &random,
                    &graph,
                    failure,
                );
                if (options.verbose) {
                    try graph.render(
                        ctx,
                        ctx.allocator,
                        resolver,
                        "Intermediary report:",
                        options.loop.resolve,
                        failure,
                    );
                }
            }
            try graph.render(
                ctx,
                ctx.allocator,
                resolver,
                "Final report:",
                options.loop.resolve,
                failure,
            );
            return ctx.allocator.alloc(u8, 0);
        },
    }
}

fn runTargetRouted(
    ctx: *RunCtx,
    options: Options,
    destination: IpAddress,
    graph: *TraceGraph,
    failure: ?*Fail,
) TraceMapError!void {
    const route = try ping_icmp.resolveRoute(ctx, destination, failure);
    defer ctx.allocator.free(route.device_name);

    const filter = try ping_icmp.captureFilter(ctx.allocator, route.source);
    defer if (filter) |owned| ctx.allocator.free(owned);

    var sniff = Sniff.open(
        ctx.io,
        ctx.allocator,
        route.device_name,
        filter,
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setUnsupported(failure, "sniff is");
            return TraceMapError.NotImplemented;
        },
        else => {
            setOpenFailure(failure, "sniff channel", route.device_name);
            return TraceMapError.Channel;
        },
    };
    defer sniff.close();

    var spoof = IpSpoof.open(
        ctx.io,
        ctx.allocator,
        options.spoofip,
    ) catch |open_error| switch (open_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            setOpenFailure(failure, "spoof IP channel", null);
            return TraceMapError.Channel;
        },
    };
    defer spoof.close();

    var random = spoof_common.SystemRandom{ .io = ctx.io };
    try runTargetOnChannels(
        ctx,
        &options.tcp_ports,
        &options.udp_ports,
        options.use_icmp,
        options.loop,
        destination,
        route.source,
        null,
        &sniff,
        &spoof,
        &random,
        graph,
        failure,
    );
}

/// 通过注入通道对一个目标执行 TCP/UDP/ICMP Traceroute 并把结果写入图。
pub fn runTargetOnChannels(
    ctx: *RunCtx,
    tcp_ports: *const PortSet,
    udp_ports: *const PortSet,
    use_icmp: bool,
    loop_options: trace_icmp.TraceLoopOptions,
    destination: IpAddress,
    source: IpAddress,
    link: ?EthLinkConfig,
    sniff: anytype,
    spoof: anytype,
    random: anytype,
    graph: *TraceGraph,
    failure: ?*Fail,
) TraceMapError!void {
    const destination_text = destination.textAlloc(ctx.allocator) catch
        return error.OutOfMemory;
    defer ctx.allocator.free(destination_text);
    try writeFormatted(
        ctx,
        "\n\n-----------------------------------------------------------\nTraceroute to {s} in progress...\n",
        .{destination_text},
        failure,
    );

    const trace_options = trace_icmp.TraceLoopOptions{
        .min_ttl = loop_options.min_ttl,
        .max_ttl = loop_options.max_ttl,
        .max_ms = loop_options.max_ms,
        .resolve = false,
    };
    const link_frame = if (link) |config| EthernetFrame{
        .destination = config.destination,
        .source = config.source,
        .ether_type = null,
    } else null;
    const expected_destination_ethernet = if (link) |config|
        config.source
    else
        null;
    const trace_config = trace_icmp.TraceConfig{
        .source = source,
        .destination = destination,
        .link_frame = link_frame,
        .expected_destination_ethernet = expected_destination_ethernet,
    };
    var local_resolver = trace_icmp.HostsResolver{};

    var tcp_iterator = tcp_ports.iterator();
    while (tcp_iterator.next()) |port| {
        try writeFormatted(
            ctx,
            "\nTCP traceroute to port {d} of {s} in progress...\n",
            .{ port, destination_text },
            failure,
        );
        var probe = trace_tcp.TcpProbe{
            .destination_port = port,
            .send_rst_on_syn_ack = link != null,
        };
        var hops: std.ArrayList(trace_icmp.TraceHopRecord) = .empty;
        defer hops.deinit(ctx.allocator);
        try trace_icmp.runTraceLoopWithProbeRecorded(
            trace_tcp.TcpProbe,
            ctx,
            trace_options,
            trace_config,
            &probe,
            sniff,
            spoof,
            random,
            &local_resolver,
            &hops,
            failure,
        );
        try graph.addPath(ctx.allocator, .tcp, port, hops.items);
    }

    var udp_iterator = udp_ports.iterator();
    while (udp_iterator.next()) |port| {
        try writeFormatted(
            ctx,
            "\nUDP traceroute to port {d} of {s} in progress...\n",
            .{ port, destination_text },
            failure,
        );
        var probe = trace_udp.UdpProbe{ .destination_port = port };
        var hops: std.ArrayList(trace_icmp.TraceHopRecord) = .empty;
        defer hops.deinit(ctx.allocator);
        try trace_icmp.runTraceLoopWithProbeRecorded(
            trace_udp.UdpProbe,
            ctx,
            trace_options,
            trace_config,
            &probe,
            sniff,
            spoof,
            random,
            &local_resolver,
            &hops,
            failure,
        );
        try graph.addPath(ctx.allocator, .udp, port, hops.items);
    }

    if (use_icmp) {
        try writeFormatted(
            ctx,
            "\nICMP traceroute to {s} in progress...\n",
            .{destination_text},
            failure,
        );
        var probe = trace_icmp.IcmpProbe{};
        var hops: std.ArrayList(trace_icmp.TraceHopRecord) = .empty;
        defer hops.deinit(ctx.allocator);
        try trace_icmp.runTraceLoopWithProbeRecorded(
            trace_icmp.IcmpProbe,
            ctx,
            trace_options,
            trace_config,
            &probe,
            sniff,
            spoof,
            random,
            &local_resolver,
            &hops,
            failure,
        );
        try graph.addPath(ctx.allocator, .icmp, 0, hops.items);
    }
}

fn parseOptions(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TraceMapError!ParseOutcome {
    const schema = tool_schemas.tool214Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return TraceMapError.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            const ips_text = values.getString('i').?;
            if (std.mem.trim(u8, ips_text, " \t").len == 0) {
                setInvalid(failure, "ips", ips_text);
                return TraceMapError.Parse;
            }
            const addresses = IpAddressSet.parse(ctx.allocator, ips_text) catch {
                setInvalid(failure, "ips", ips_text);
                return TraceMapError.Parse;
            };
            const tcp_text = values.getString('p') orelse default_tcp_ports;
            const tcp_ports = PortSet.parse(ctx.allocator, tcp_text) catch {
                setInvalid(failure, "tcpports", tcp_text);
                return TraceMapError.Parse;
            };
            const udp_text = values.getString('P') orelse default_udp_ports;
            const udp_ports = PortSet.parse(ctx.allocator, udp_text) catch {
                setInvalid(failure, "udpports", udp_text);
                return TraceMapError.Parse;
            };
            const spoofip_text = values.getString('s') orelse "best";
            const spoofip = IpSpoofStrategy.parse(spoofip_text) orelse {
                setInvalid(failure, "spoofip", spoofip_text);
                return TraceMapError.Parse;
            };
            return .{ .options = .{
                .addresses = addresses,
                .tcp_ports = tcp_ports,
                .udp_ports = udp_ports,
                .use_icmp = values.getBool('c') orelse true,
                .spoofip = spoofip,
                .loop = .{
                    .min_ttl = @truncate(values.getU32('T') orelse 1),
                    .max_ttl = @truncate(values.getU32('t') orelse 30),
                    .max_ms = values.getU32('m') orelse 1000,
                    .resolve = values.getBool('r') orelse false,
                },
                .verbose = values.getBool('v') orelse false,
            } };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(214).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -i|--ips            list/range of IPs (required)");
    try buf.writeAll("\n  -p|--tcpports       TCP ports considered open");
    try buf.writeAll("\n  -P|--udpports       UDP ports considered closed");
    try buf.writeAll("\n  -c|--icmp           also scan ICMP (default: yes)");
    try buf.writeAll("\n  -s|--spoofip        raw/link strategy (advanced, default: best)");
    try buf.writeAll("\n  -T|--min-ttl        min TTL (default: 1)");
    try buf.writeAll("\n  -t|--max-ttl        max TTL (default: 30)");
    try buf.writeAll("\n  -m|--max-ms         max wait per hop (default: 1000)");
    try buf.writeAll("\n  -r|--resolve        resolve hostname");
    try buf.writeAll("\n  -v|--verbose        display intermediary results");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

fn writeFormatted(
    ctx: *RunCtx,
    comptime fmt: []const u8,
    args: anytype,
    failure: ?*Fail,
) TraceMapError!void {
    var buf = memfmt.Buf.init(ctx.allocator);
    defer buf.deinit();
    try buf.print(fmt, args);
    try writeOutput(ctx, buf.slice(), failure);
}

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) TraceMapError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "packet display");
        return TraceMapError.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "packet display");
        return TraceMapError.Output;
    };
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

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| {
        f.* = .{ .operation_failed = operation };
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

const harness = @import("../test_harness.zig");

const test_source_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
const test_target_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
const test_router_v4 = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });

const EmptyResolver = struct {
    pub fn resolveHostname(_: *const EmptyResolver, _: IpAddress) ?[]const u8 {
        return null;
    }
};

fn buildTimeExceededV4(allocator: std.mem.Allocator) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v4 = test_source_v4 },
        .{ .v4 = test_target_v4 },
        1,
        1024,
        80,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .time_exceeded,
        .code = 0,
        .checksum = null,
        .message = .{ .time_exceeded = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = test_router_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

fn buildTcpReplyV4(
    allocator: std.mem.Allocator,
    server_port: u16,
    client_port: u16,
    acknowledgement_number: u32,
    syn: bool,
    rst: bool,
) ![]u8 {
    const tcp = TcpHeader{
        .source_port = server_port,
        .destination_port = client_port,
        .sequence_number = 0,
        .acknowledgement_number = acknowledgement_number,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = syn,
        .rst = rst,
        .psh = false,
        .ack = true,
        .urg = false,
        .window = 1500,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const segment = try tcp.encodeWithIpv4Pseudo(
        allocator,
        test_target_v4,
        test_source_v4,
        .tcp,
        &.{},
    );
    defer allocator.free(segment);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = test_target_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, segment);
}

fn buildPortUnreachableV4(
    allocator: std.mem.Allocator,
    destination_port: u16,
) ![]u8 {
    var random = spoof_common.FixedRandom{};
    const inner = try trace_udp.buildUdpRequest(
        allocator,
        .{ .v4 = test_source_v4 },
        .{ .v4 = test_target_v4 },
        1,
        1024,
        destination_port,
        &random,
        null,
    );
    defer allocator.free(inner);
    const icmp = Icmp4Packet{
        .kind = .destination_unreachable,
        .code = 3,
        .checksum = null,
        .message = .{ .destination_unreachable = .{ .bad_ip_packet = inner } },
    };
    const icmp_bytes = try icmp.encode(allocator);
    defer allocator.free(icmp_bytes);
    return (Ipv4Packet{
        .type_of_service = 0,
        .identification = 0,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .icmp,
        .header_checksum = null,
        .source = test_target_v4,
        .destination = test_source_v4,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, icmp_bytes);
}

// spec `t214_help_parses`
test "t214_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&.{}, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    const output = try runTraceMapWith(
        &t.ctx,
        &.{"--help"},
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "trace-map") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--tcpports") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--icmp") != null);
    try std.testing.expectEqual(@as(usize, 0), spoof.sent.items.len);
}

// spec `t214_icmp_default_on`
test "t214_icmp_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "--ips", "192.0.2.20" },
        null,
    );
    const options = switch (parsed) {
        .options => |value| value,
        .help => unreachable,
    };
    try std.testing.expect(options.use_icmp);
}

// spec `t214_tcpports_default_contains_80`
test "t214_tcpports_default_contains_80" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const parsed = try parseOptions(
        &t.ctx,
        &.{ "--ips", "192.0.2.20" },
        null,
    );
    const options = switch (parsed) {
        .options => |value| value,
        .help => unreachable,
    };
    try std.testing.expect(options.tcp_ports.contains(80));
}

// spec `t214_graph_has_hop`
test "t214_graph_has_hop" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const hop = try buildTimeExceededV4(t.ctx.allocator);
    defer t.ctx.allocator.free(hop);
    var frames = [_][]const u8{ hop, hop };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceMapWith(
        &t.ctx,
        &.{
            "--ips",      "192.0.2.20",
            "--tcpports", "80",
            "--udpports", "1",
            "--no-icmp",  "--min-ttl",
            "1",          "--max-ttl",
            "1",          "--max-ms",
            "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "Final report:") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "192.0.2.1") != null);
}

test "t214_graph_service_state" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const tcp_reply = try buildTcpReplyV4(
        t.ctx.allocator,
        80,
        1024,
        1,
        true,
        false,
    );
    defer t.ctx.allocator.free(tcp_reply);
    const udp_reply = try buildPortUnreachableV4(t.ctx.allocator, 53);
    defer t.ctx.allocator.free(udp_reply);
    var frames = [_][]const u8{ tcp_reply, udp_reply };
    var sniff = nz_net.net.sniff.FakeSniff.withDlt(&frames, .raw);
    var spoof = nz_net.net.spoof.FakeSpoof.init(t.ctx.allocator);
    defer spoof.deinit();
    const resolver = EmptyResolver{};
    _ = try runTraceMapWith(
        &t.ctx,
        &.{
            "--ips",      "192.0.2.20",
            "--tcpports", "80",
            "--udpports", "53",
            "--no-icmp",  "--max-ttl",
            "1",          "--max-ms",
            "0",
        },
        .{ .v4 = test_source_v4 },
        &sniff,
        &spoof,
        &resolver,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "tcp_open: 80") != null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "udp_closed: 53") != null);
}
