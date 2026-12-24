//! 报文重组（对照 `spec/netwib/pkt.md` 与工具 18）。
//!
//! 实现 IPv4/IPv6 分片重组和同流 TCP 序号重排。重组允许缺片丢弃；TCP
//! 重排只按序号重新排列同一五元组的记录槽位，不实现完整 TCP 字节流重组。

const std = @import("std");
const err = @import("../err.zig");
const conv = @import("conv.zig");
const ethernet = @import("ethernet.zig");
const ipfrag = @import("ipfrag.zig");
const ipv4 = @import("ipv4.zig");
const ipv6 = @import("ipv6.zig");
const tcp = @import("tcp.zig");

/// 重组支持的输入 DLT。
pub const Dlt = conv.Dlt;

/// 单包送入重组器后的结果。
pub const FeedResult = union(enum) {
    /// 不是 IPv4 分片，原包应直接写出。
    passthrough,
    /// 分片组完整，输出重组后的包；调用方拥有切片。
    packet: []u8,
    /// 已缓存分片，等待后续分片。
    pending,
    /// 冲突重叠或分片元数据不一致；整组已丢弃，当前分片应忽略。
    rejected,
};

const FlowKey = struct {
    family: u8,
    source: [16]u8,
    destination: [16]u8,
    protocol: u8,
    identification: u32,

    fn eql(self: FlowKey, other: FlowKey) bool {
        return self.family == other.family and
            std.mem.eql(u8, &self.source, &other.source) and
            std.mem.eql(u8, &self.destination, &other.destination) and
            self.protocol == other.protocol and
            self.identification == other.identification;
    }
};

const Fragment = struct {
    packet: []u8,
    link_header_len: usize,
    payload_start: usize,
    payload_len: usize,
    fragment_offset_bytes: usize,
    more_fragments: bool,
    ipv6_prefix_len: usize = 0,
    ipv6_fragment_next_header: u8 = 0,
};

const Group = struct {
    key: FlowKey,
    fragments: std.ArrayList(Fragment) = .empty,
};

/// IP 分片重组缓存上限。
pub const ReassemblyLimits = struct {
    /// 同时缓存的分片组数量。
    max_groups: usize = 4096,
    /// 单个分片组最多缓存的分片数。
    max_fragments_per_group: usize = 128,
    /// 所有未完成分片组累计字节上限。
    max_cached_bytes: usize = 16 << 20,
};

/// IPv4/IPv6 分片重组器。
pub const IpReassembler = struct {
    allocator: std.mem.Allocator,
    dlt: ?Dlt,
    groups: std.ArrayList(Group) = .empty,
    limits: ReassemblyLimits = .{},
    cached_bytes: usize = 0,

    /// 初始化；`dlt == null` 时全部原样透传。
    pub fn init(allocator: std.mem.Allocator, dlt: ?Dlt) IpReassembler {
        return .{ .allocator = allocator, .dlt = dlt };
    }

    /// 初始化并设置重组缓存上限。
    pub fn initWithLimits(
        allocator: std.mem.Allocator,
        dlt: ?Dlt,
        limits: ReassemblyLimits,
    ) IpReassembler {
        return .{
            .allocator = allocator,
            .dlt = dlt,
            .limits = limits,
        };
    }

    /// 当前等待补全的分片组数量。
    pub fn pendingGroupCount(self: *const IpReassembler) usize {
        return self.groups.items.len;
    }

    /// 丢弃未完成的分片组并释放缓存。
    pub fn deinit(self: *IpReassembler) void {
        for (self.groups.items) |*group| {
            for (group.fragments.items) |fragment| self.allocator.free(fragment.packet);
            group.fragments.deinit(self.allocator);
        }
        self.groups.deinit(self.allocator);
        self.cached_bytes = 0;
    }

    /// 送入一包；不完整分片组留在内部，缺片由 `deinit` 丢弃。
    pub fn push(self: *IpReassembler, packet: []const u8) err.Error!FeedResult {
        const dlt = self.dlt orelse return .passthrough;
        var link_header_len: usize = 0;
        var ip_bytes: []const u8 = packet;
        if (dlt == .ether) {
            const decoded_eth = ethernet.EthernetFrame.decode(packet) catch return .passthrough;
            link_header_len = 14;
            ip_bytes = decoded_eth.payload;
            const ether_type = decoded_eth.frame.resolvedEtherType();
            if (ether_type.eql(.ipv4)) {
                return self.pushIpv4(packet, link_header_len, ip_bytes);
            }
            if (ether_type.eql(.ipv6)) {
                return self.pushIpv6(packet, link_header_len, ip_bytes);
            }
            return .passthrough;
        } else if (dlt == .raw) {
            if (packet.len == 0) return .passthrough;
            return switch (packet[0] >> 4) {
                4 => self.pushIpv4(packet, 0, packet),
                6 => self.pushIpv6(packet, 0, packet),
                else => .passthrough,
            };
        } else if (dlt == .raw4) {
            return self.pushIpv4(packet, 0, packet);
        } else if (dlt == .raw6) {
            return self.pushIpv6(packet, 0, packet);
        } else if (dlt == .ppp) {
            if (packet.len < ppp_header_len) return .passthrough;
            const protocol = std.mem.readInt(u16, packet[2..4], .big);
            const payload = packet[ppp_header_len..];
            if (protocol == ppp_proto_ipv4) {
                return self.pushIpv4(
                    packet,
                    ppp_header_len,
                    payload,
                );
            }
            if (protocol == ppp_proto_ipv6) {
                return self.pushIpv6(
                    packet,
                    ppp_header_len,
                    payload,
                );
            }
            return .passthrough;
        } else return .passthrough;
    }

    fn pushIpv4(
        self: *IpReassembler,
        packet: []const u8,
        link_header_len: usize,
        ip_bytes: []const u8,
    ) err.Error!FeedResult {
        const decoded_ip = ipv4.Ipv4Packet.decode(ip_bytes) catch return .passthrough;
        if (decoded_ip.packet.fragment_offset == 0 and !decoded_ip.packet.more_fragments) {
            return .passthrough;
        }
        const total_length_value = decoded_ip.packet.total_length orelse return .passthrough;
        if (@as(usize, total_length_value) > ip_bytes.len) return .passthrough;
        const header_len: usize = @as(usize, decoded_ip.packet.internet_header_length orelse 5) * 4;
        const payload_start = link_header_len + header_len;
        if (payload_start > packet.len or decoded_ip.payload.len > packet.len - payload_start) {
            return .passthrough;
        }

        const copied_packet = self.allocator.dupe(u8, packet) catch return err.Error.OutOfMemory;
        const fragment = Fragment{
            .packet = copied_packet,
            .link_header_len = link_header_len,
            .payload_start = payload_start,
            .payload_len = decoded_ip.payload.len,
            .fragment_offset_bytes = @as(usize, decoded_ip.packet.fragment_offset) * 8,
            .more_fragments = decoded_ip.packet.more_fragments,
        };
        var key = FlowKey{
            .family = 4,
            .source = @splat(0),
            .destination = @splat(0),
            .protocol = decoded_ip.packet.resolvedProtocol().asU8(),
            .identification = decoded_ip.packet.identification,
        };
        @memcpy(key.source[0..4], &decoded_ip.packet.source.octets);
        @memcpy(key.destination[0..4], &decoded_ip.packet.destination.octets);
        return self.acceptFragment(key, fragment);
    }

    fn pushIpv6(
        self: *IpReassembler,
        packet: []const u8,
        link_header_len: usize,
        ip_bytes: []const u8,
    ) err.Error!FeedResult {
        const decoded_ip = ipv6.Ipv6Packet.decode(ip_bytes) catch return .passthrough;
        const fragment_info = (try ipv6FragmentInfo(&decoded_ip.packet)) orelse
            return .passthrough;
        if (fragment_info.offset_units == 0 and
            !fragment_info.more_fragments)
        {
            return self.normalizeIpv6Atomic(
                packet,
                link_header_len,
                &decoded_ip.packet,
                fragment_info,
            );
        }
        const payload_start = link_header_len +
            ipv6.wire_len +
            fragment_info.prefix_len +
            ipv6_fragment_header_len;
        if (payload_start > packet.len) return .passthrough;

        const copied_packet = self.allocator.dupe(u8, packet) catch return err.Error.OutOfMemory;
        const fragment = Fragment{
            .packet = copied_packet,
            .link_header_len = link_header_len,
            .payload_start = payload_start,
            .payload_len = decoded_ip.payload.len -
                fragment_info.prefix_len -
                ipv6_fragment_header_len,
            .fragment_offset_bytes = @as(usize, fragment_info.offset_units) * 8,
            .more_fragments = fragment_info.more_fragments,
            .ipv6_prefix_len = fragment_info.prefix_len,
            .ipv6_fragment_next_header = fragment_info.next_header,
        };
        const key = FlowKey{
            .family = 6,
            .source = decoded_ip.packet.source.octets,
            .destination = decoded_ip.packet.destination.octets,
            .protocol = fragment_info.next_header,
            .identification = fragment_info.identification,
        };
        return self.acceptFragment(key, fragment);
    }

    fn normalizeIpv6Atomic(
        self: *IpReassembler,
        packet: []const u8,
        link_header_len: usize,
        original: *const ipv6.Ipv6Packet,
        info: Ipv6FragmentInfo,
    ) err.Error!FeedResult {
        const prefix_end = info.prefix_len + ipv6_fragment_header_len;
        if (prefix_end > original.payload.len) return .rejected;
        const payload_len =
            info.prefix_len + original.payload.len - prefix_end;
        const normalized_payload = self.allocator.alloc(
            u8,
            payload_len,
        ) catch return err.Error.OutOfMemory;
        defer self.allocator.free(normalized_payload);
        if (info.prefix_len != 0) {
            @memcpy(
                normalized_payload[0..info.prefix_len],
                original.payload[0..info.prefix_len],
            );
        }
        @memcpy(
            normalized_payload[info.prefix_len..],
            original.payload[prefix_end..],
        );
        var next_header = info.next_header;
        if (info.prefix_len != 0) {
            const restore_offset = lastUnfragmentableNextHeaderOffset(
                original.next_header,
                normalized_payload[0..info.prefix_len],
            ) orelse return .rejected;
            normalized_payload[restore_offset] = info.next_header;
            next_header = original.next_header;
        }
        const normalized = ipv6.Ipv6Packet{
            .traffic_class = original.traffic_class,
            .flow_label = original.flow_label,
            .next_header = next_header,
            .hop_limit = original.hop_limit,
            .source = original.source,
            .destination = original.destination,
            .payload = normalized_payload,
        };
        const ip_bytes = normalized.encode(self.allocator) catch |encode_error|
            switch (encode_error) {
                error.OutOfMemory => return err.Error.OutOfMemory,
                else => return .rejected,
            };
        if (self.dlt.? == .ether) {
            if (link_header_len != 14) {
                self.allocator.free(ip_bytes);
                return .rejected;
            }
            const first_frame = ethernet.EthernetFrame.decode(packet) catch {
                self.allocator.free(ip_bytes);
                return .rejected;
            };
            const frame = ethernet.EthernetFrame{
                .destination = first_frame.frame.destination,
                .source = first_frame.frame.source,
                .ether_type = .ipv6,
            };
            const ethernet_bytes = frame.encodeWithPayload(
                self.allocator,
                ip_bytes,
            ) catch |encode_error| {
                self.allocator.free(ip_bytes);
                if (encode_error == error.OutOfMemory) {
                    return err.Error.OutOfMemory;
                }
                return .rejected;
            };
            self.allocator.free(ip_bytes);
            return .{ .packet = ethernet_bytes };
        }
        if (self.dlt.? == .ppp) {
            if (link_header_len != ppp_header_len) {
                self.allocator.free(ip_bytes);
                return .rejected;
            }
            const ppp_bytes = wrapPppHeader(
                self.allocator,
                packet[0..ppp_header_len],
                ip_bytes,
            ) catch |wrap_error| {
                self.allocator.free(ip_bytes);
                return wrap_error;
            };
            self.allocator.free(ip_bytes);
            return .{ .packet = ppp_bytes };
        }
        return .{ .packet = ip_bytes };
    }

    fn acceptFragment(
        self: *IpReassembler,
        key: FlowKey,
        fragment: Fragment,
    ) err.Error!FeedResult {
        if (self.findGroupIndex(key)) |group_index| {
            for (self.groups.items[group_index].fragments.items) |existing| {
                if (fragmentsConflict(existing, fragment)) {
                    self.allocator.free(fragment.packet);
                    self.freeGroup(group_index);
                    return .rejected;
                }
                if (fragmentsEqual(existing, fragment)) {
                    self.allocator.free(fragment.packet);
                    return .pending;
                }
            }
            if (!self.canAdmitFragment(group_index, fragment.packet.len)) {
                self.allocator.free(fragment.packet);
                return err.Error.InvalidParameter;
            }
            self.groups.items[group_index].fragments.append(
                self.allocator,
                fragment,
            ) catch {
                self.allocator.free(fragment.packet);
                return err.Error.OutOfMemory;
            };
            self.cached_bytes += fragment.packet.len;
            if (try self.tryAssemble(group_index)) |assembled| {
                return .{ .packet = assembled };
            }
            return .pending;
        }
        if (self.groups.items.len >= self.limits.max_groups or
            self.limits.max_fragments_per_group == 0 or
            fragment.packet.len > self.limits.max_cached_bytes or
            self.cached_bytes > self.limits.max_cached_bytes - fragment.packet.len)
        {
            self.allocator.free(fragment.packet);
            return err.Error.InvalidParameter;
        }
        var group = Group{ .key = key };
        group.fragments.append(self.allocator, fragment) catch {
            self.allocator.free(fragment.packet);
            return err.Error.OutOfMemory;
        };
        self.cached_bytes += fragment.packet.len;
        self.groups.append(self.allocator, group) catch {
            group.fragments.deinit(self.allocator);
            self.cached_bytes -= fragment.packet.len;
            self.allocator.free(fragment.packet);
            return err.Error.OutOfMemory;
        };
        const group_index = self.groups.items.len - 1;
        if (try self.tryAssemble(group_index)) |assembled| return .{ .packet = assembled };
        return .pending;
    }

    fn canAdmitFragment(
        self: *const IpReassembler,
        group_index: usize,
        packet_len: usize,
    ) bool {
        if (self.groups.items[group_index].fragments.items.len >=
            self.limits.max_fragments_per_group)
        {
            return false;
        }
        if (packet_len > self.limits.max_cached_bytes) return false;
        return self.cached_bytes <= self.limits.max_cached_bytes - packet_len;
    }

    fn findGroupIndex(
        self: *IpReassembler,
        key: FlowKey,
    ) ?usize {
        for (self.groups.items, 0..) |*group, index| {
            if (group.key.eql(key)) return index;
        }
        return null;
    }

    fn tryAssemble(self: *IpReassembler, group_index: usize) err.Error!?[]u8 {
        const group = &self.groups.items[group_index];
        var has_first = false;
        var saw_last = false;
        var total_length: usize = 0;
        for (group.fragments.items) |fragment| {
            if (fragment.fragment_offset_bytes == 0) has_first = true;
            if (!fragment.more_fragments) {
                saw_last = true;
                const end = fragment.fragment_offset_bytes + fragment.payload_len;
                if (end > total_length) total_length = end;
            }
        }
        if (!has_first or !saw_last or total_length > std.math.maxInt(u16)) return null;

        std.mem.sort(Fragment, group.fragments.items, {}, fragmentLessThan);
        var covered: usize = 0;
        for (group.fragments.items) |fragment| {
            if (fragment.fragment_offset_bytes > covered) return null;
            const end = fragment.fragment_offset_bytes + fragment.payload_len;
            if (end > covered) covered = end;
        }
        if (covered != total_length) return null;

        return switch (group.key.family) {
            4 => self.assembleIpv4(group_index, total_length),
            6 => self.assembleIpv6(group_index, total_length),
            else => null,
        };
    }

    fn assembleIpv4(
        self: *IpReassembler,
        group_index: usize,
        total_length: usize,
    ) err.Error!?[]u8 {
        const group = &self.groups.items[group_index];
        const assembled_payload = self.allocator.alloc(u8, total_length) catch return err.Error.OutOfMemory;
        defer self.allocator.free(assembled_payload);
        for (group.fragments.items) |fragment| {
            const source = fragment.packet[fragment.payload_start..][0..fragment.payload_len];
            const destination = assembled_payload[fragment.fragment_offset_bytes..][0..fragment.payload_len];
            @memcpy(destination, source);
        }

        const first = group.fragments.items[0];
        const first_ip = ipv4.Ipv4Packet.decode(first.packet[first.link_header_len..]) catch return null;
        var header = first_ip.packet;
        header.more_fragments = false;
        header.fragment_offset = 0;
        header.header_checksum = null;
        header.total_length = null;
        header.internet_header_length = null;
        const ip_bytes = header.encodeWithPayload(self.allocator, assembled_payload) catch |e| switch (e) {
            error.OutOfMemory => return err.Error.OutOfMemory,
            else => return null,
        };

        if (self.dlt.? == .ether) {
            const first_frame = ethernet.EthernetFrame.decode(first.packet) catch {
                self.allocator.free(ip_bytes);
                return null;
            };
            const frame = ethernet.EthernetFrame{
                .destination = first_frame.frame.destination,
                .source = first_frame.frame.source,
                .ether_type = .ipv4,
            };
            const ethernet_bytes = frame.encodeWithPayload(self.allocator, ip_bytes) catch |e| {
                self.allocator.free(ip_bytes);
                return e;
            };
            self.allocator.free(ip_bytes);
            self.freeGroup(group_index);
            return ethernet_bytes;
        }
        if (self.dlt.? == .ppp) {
            const ppp_bytes = wrapPppHeader(
                self.allocator,
                first.packet[0..ppp_header_len],
                ip_bytes,
            ) catch |wrap_error| {
                self.allocator.free(ip_bytes);
                return wrap_error;
            };
            self.allocator.free(ip_bytes);
            self.freeGroup(group_index);
            return ppp_bytes;
        }

        self.freeGroup(group_index);
        return ip_bytes;
    }

    fn assembleIpv6(
        self: *IpReassembler,
        group_index: usize,
        total_length: usize,
    ) err.Error!?[]u8 {
        const group = &self.groups.items[group_index];
        const first = group.fragments.items[0];
        for (group.fragments.items) |fragment| {
            if (fragment.ipv6_prefix_len != first.ipv6_prefix_len or
                fragment.ipv6_fragment_next_header != first.ipv6_fragment_next_header)
            {
                return null;
            }
        }
        const first_ip = ipv6.Ipv6Packet.decode(
            first.packet[first.link_header_len..],
        ) catch return null;
        const prefix_len = first.ipv6_prefix_len;
        const combined_length = prefix_len + total_length;
        if (combined_length > std.math.maxInt(u16)) return null;

        const reassembled_payload = self.allocator.alloc(
            u8,
            combined_length,
        ) catch return err.Error.OutOfMemory;
        defer self.allocator.free(reassembled_payload);
        @memcpy(
            reassembled_payload[0..prefix_len],
            first_ip.packet.payload[0..prefix_len],
        );
        for (group.fragments.items) |fragment| {
            const source = fragment.packet[fragment.payload_start..][0..fragment.payload_len];
            const destination = reassembled_payload[prefix_len + fragment.fragment_offset_bytes ..][0..fragment.payload_len];
            @memcpy(destination, source);
        }
        if (prefix_len > 0) {
            const restore_offset = lastUnfragmentableNextHeaderOffset(
                first_ip.packet.next_header,
                reassembled_payload[0..prefix_len],
            ) orelse return null;
            reassembled_payload[restore_offset] =
                first.ipv6_fragment_next_header;
        }

        const header = ipv6.Ipv6Packet{
            .traffic_class = first_ip.packet.traffic_class,
            .flow_label = first_ip.packet.flow_label,
            .next_header = if (prefix_len == 0)
                first.ipv6_fragment_next_header
            else
                first_ip.packet.next_header,
            .hop_limit = first_ip.packet.hop_limit,
            .source = first_ip.packet.source,
            .destination = first_ip.packet.destination,
            .payload = reassembled_payload,
        };
        const ip_bytes = header.encode(self.allocator) catch |encode_error|
            switch (encode_error) {
                error.OutOfMemory => return err.Error.OutOfMemory,
                else => return null,
            };

        if (self.dlt.? == .ether) {
            const first_frame = ethernet.EthernetFrame.decode(first.packet) catch {
                self.allocator.free(ip_bytes);
                return null;
            };
            const frame = ethernet.EthernetFrame{
                .destination = first_frame.frame.destination,
                .source = first_frame.frame.source,
                .ether_type = .ipv6,
            };
            const ethernet_bytes = frame.encodeWithPayload(
                self.allocator,
                ip_bytes,
            ) catch |encode_error| {
                self.allocator.free(ip_bytes);
                return encode_error;
            };
            self.allocator.free(ip_bytes);
            self.freeGroup(group_index);
            return ethernet_bytes;
        }
        if (self.dlt.? == .ppp) {
            const ppp_bytes = wrapPppHeader(
                self.allocator,
                first.packet[0..ppp_header_len],
                ip_bytes,
            ) catch |wrap_error| {
                self.allocator.free(ip_bytes);
                return wrap_error;
            };
            self.allocator.free(ip_bytes);
            self.freeGroup(group_index);
            return ppp_bytes;
        }

        self.freeGroup(group_index);
        return ip_bytes;
    }

    fn freeGroup(self: *IpReassembler, group_index: usize) void {
        const group = &self.groups.items[group_index];
        for (group.fragments.items) |fragment| {
            self.cached_bytes -= fragment.packet.len;
            self.allocator.free(fragment.packet);
        }
        group.fragments.deinit(self.allocator);
        _ = self.groups.orderedRemove(group_index);
    }
};

fn wrapPppHeader(
    allocator: std.mem.Allocator,
    header: []const u8,
    payload: []const u8,
) err.Error![]u8 {
    const total_len = std.math.add(
        usize,
        ppp_header_len,
        payload.len,
    ) catch return err.Error.InvalidParameter;
    const bytes = allocator.alloc(u8, total_len) catch
        return err.Error.OutOfMemory;
    @memcpy(bytes[0..ppp_header_len], header);
    @memcpy(bytes[ppp_header_len..], payload);
    return bytes;
}

/// 兼容旧名称；该类型现同时重组 IPv4 与 IPv6 分片。
pub const Ipv4Reassembler = IpReassembler;

const Ipv6FragmentInfo = struct {
    prefix_len: usize,
    next_header: u8,
    offset_units: u13,
    more_fragments: bool,
    identification: u32,
};

const ipv6_fragment_header_len: usize = 8;
const ppp_header_len: usize = 4;
const ppp_proto_ipv4: u16 = 0x0021;
const ppp_proto_ipv6: u16 = 0x0057;

fn ipv6FragmentInfo(
    packet: *const ipv6.Ipv6Packet,
) err.Error!?Ipv6FragmentInfo {
    var protocol = packet.next_header;
    var offset: usize = 0;
    while (protocol == 0 or protocol == 43 or protocol == 60) {
        if (offset >= packet.payload.len) return null;
        const header_len = ipv6.extensionHeaderLength(
            protocol,
            packet.payload[offset..],
        ) catch return null;
        const current_protocol = protocol;
        protocol = packet.payload[offset];
        offset += header_len;
        if (current_protocol == 43) break;
    }
    if (protocol != 44) return null;
    if (offset + ipv6_fragment_header_len > packet.payload.len) return null;
    const fragment_header = packet.payload[offset..][0..ipv6_fragment_header_len];
    if (fragment_header[1] != 0) return null;
    const offset_and_flags = std.mem.readInt(
        u16,
        fragment_header[2..4],
        .big,
    );
    const offset_units: u13 = @truncate(offset_and_flags >> 3);
    const more_fragments = (offset_and_flags & 1) != 0;
    return .{
        .prefix_len = offset,
        .next_header = fragment_header[0],
        .offset_units = offset_units,
        .more_fragments = more_fragments,
        .identification = std.mem.readInt(u32, fragment_header[4..8], .big),
    };
}

fn lastUnfragmentableNextHeaderOffset(
    first_next_header: u8,
    prefix: []const u8,
) ?usize {
    var protocol = first_next_header;
    var offset: usize = 0;
    var last_next_header_offset: ?usize = null;
    while (protocol == 0 or protocol == 43 or protocol == 60) {
        if (offset >= prefix.len) return null;
        const header_len = ipv6.extensionHeaderLength(
            protocol,
            prefix[offset..],
        ) catch return null;
        last_next_header_offset = offset;
        const current_protocol = protocol;
        protocol = prefix[offset];
        offset += header_len;
        if (current_protocol == 43) break;
    }
    if (offset != prefix.len) return null;
    return last_next_header_offset;
}

fn fragmentLessThan(_: void, left: Fragment, right: Fragment) bool {
    return left.fragment_offset_bytes < right.fragment_offset_bytes;
}

fn fragmentPayload(fragment: Fragment) []const u8 {
    return fragment.packet[fragment.payload_start..][0..fragment.payload_len];
}

fn fragmentsEqual(left: Fragment, right: Fragment) bool {
    if (left.fragment_offset_bytes != right.fragment_offset_bytes or
        left.payload_len != right.payload_len or
        left.more_fragments != right.more_fragments or
        left.ipv6_prefix_len != right.ipv6_prefix_len or
        left.ipv6_fragment_next_header !=
            right.ipv6_fragment_next_header)
    {
        return false;
    }
    return std.mem.eql(
        u8,
        fragmentPayload(left),
        fragmentPayload(right),
    );
}

fn fragmentsConflict(left: Fragment, right: Fragment) bool {
    if (left.ipv6_prefix_len != right.ipv6_prefix_len or
        left.ipv6_fragment_next_header !=
            right.ipv6_fragment_next_header)
    {
        return true;
    }
    const left_end =
        left.fragment_offset_bytes + left.payload_len;
    const right_end =
        right.fragment_offset_bytes + right.payload_len;
    const overlap_start = @max(
        left.fragment_offset_bytes,
        right.fragment_offset_bytes,
    );
    const overlap_end = @min(left_end, right_end);
    if (overlap_start < overlap_end) {
        const left_payload = fragmentPayload(left);
        const right_payload = fragmentPayload(right);
        const left_slice = left_payload[overlap_start - left.fragment_offset_bytes ..][0 .. overlap_end - overlap_start];
        const right_slice = right_payload[overlap_start - right.fragment_offset_bytes ..][0 .. overlap_end - overlap_start];
        if (!std.mem.eql(u8, left_slice, right_slice)) {
            return true;
        }
    }
    return left.fragment_offset_bytes == right.fragment_offset_bytes and
        left.payload_len == right.payload_len and
        left.more_fragments != right.more_fragments;
}

/// TCP 重排输入槽；`data` 由调用方持有。
pub const PacketSlot = struct {
    data: []const u8,
};

const TcpFlowKey = struct {
    family: u8,
    source: [16]u8,
    destination: [16]u8,
    source_port: u16,
    destination_port: u16,

    fn eql(self: TcpFlowKey, other: TcpFlowKey) bool {
        return self.family == other.family and
            std.mem.eql(u8, &self.source, &other.source) and
            std.mem.eql(u8, &self.destination, &other.destination) and
            self.source_port == other.source_port and
            self.destination_port == other.destination_port;
    }
};

const TcpFlowInfo = struct {
    key: TcpFlowKey,
    sequence: u32,
};

const TcpStreamInfo = struct {
    key: TcpFlowKey,
    sequence: u32,
    next_sequence: u32,
};

const tcp_sync_window: u32 = 100_000;

const FlowGroup = struct {
    key: TcpFlowKey,
    slots: std.ArrayList(usize) = .empty,
};

const SeqSlot = struct {
    sequence: u32,
    slot: usize,
};

/// 单包送入流式 TCP 重排器后的处理结果。
pub const TcpReorderResult = enum {
    /// 非 TCP 或无法解析，调用方原样交付。
    passthrough,
    /// 当前包按序，调用方交付当前包。
    deliver,
    /// 乱序包已缓存，调用方继续读取下一包。
    pending,
    /// 旧包、重复包或窗口外，调用方丢弃并继续读取。
    dropped,
};

const BufferedTcpSegment = struct {
    sequence: u32,
    next_sequence: u32,
    packet: []u8,
};

const TcpReorderFlow = struct {
    key: TcpFlowKey,
    expected_sequence: u32,
    last_seen_ms: u64,
    segments: std.ArrayList(BufferedTcpSegment) = .empty,
};

/// 流式 TCP 序号重排器；供 `net/sniff` 读过滤管线逐包驱动。
///
/// 语义对照 `pieces/iosniff_tcpreord.c`：首包直接交付并建立期望序号；
/// 乱序但落在 100000 窗口内的包缓存；按序包交付后，`popPending` 依次取出
/// 已连续的缓存包；窗口外旧包/重复包丢弃。流 30 秒未按序交付时清理。
pub const TcpReorderer = struct {
    allocator: std.mem.Allocator,
    flows: std.ArrayList(TcpReorderFlow) = .empty,
    active_flow: ?usize = null,
    idle_window_ms: u64 = 30_000,

    /// 构造重排器。
    pub fn init(allocator: std.mem.Allocator) TcpReorderer {
        return .{ .allocator = allocator };
    }

    /// 释放所有缓存的乱序包。
    pub fn deinit(self: *TcpReorderer) void {
        for (self.flows.items) |*flow| self.freeFlow(flow);
        self.flows.deinit(self.allocator);
        self.flows = .empty;
        self.active_flow = null;
    }

    /// 送入一包；`now_ms` 为调用方单调/墙钟毫秒时间，用于流过期清理。
    pub fn push(
        self: *TcpReorderer,
        dlt: ?Dlt,
        packet: []const u8,
        now_ms: u64,
    ) err.Error!TcpReorderResult {
        const info = tcpStreamInfo(dlt, packet) orelse return .passthrough;
        self.pruneExpired(now_ms);

        for (self.flows.items, 0..) |*flow, index| {
            if (!flow.key.eql(info.key)) continue;
            if (info.sequence == flow.expected_sequence) {
                flow.last_seen_ms = now_ms;
                flow.expected_sequence = info.next_sequence;
                self.active_flow = if (flow.segments.items.len == 0)
                    null
                else
                    index;
                return .deliver;
            }
            if (!inSyncWindow(info.sequence, flow.expected_sequence)) {
                return .dropped;
            }
            const copied = self.allocator.dupe(
                u8,
                packet,
            ) catch return err.Error.OutOfMemory;
            flow.segments.append(self.allocator, .{
                .sequence = info.sequence,
                .next_sequence = info.next_sequence,
                .packet = copied,
            }) catch {
                self.allocator.free(copied);
                return err.Error.OutOfMemory;
            };
            return .pending;
        }

        self.flows.append(self.allocator, .{
            .key = info.key,
            .expected_sequence = info.next_sequence,
            .last_seen_ms = now_ms,
        }) catch return err.Error.OutOfMemory;
        return .deliver;
    }

    /// 取出一包已连续的缓存包；返回切片由调用方释放。
    pub fn popPending(self: *TcpReorderer) err.Error!?[]u8 {
        const active_index = self.active_flow orelse return null;
        const flow = &self.flows.items[active_index];
        var index: usize = 0;
        while (index < flow.segments.items.len) {
            const segment = flow.segments.items[index];
            if (segment.sequence == flow.expected_sequence) {
                _ = flow.segments.orderedRemove(index);
                flow.expected_sequence = segment.next_sequence;
                if (flow.segments.items.len == 0) self.active_flow = null;
                return segment.packet;
            }
            if (!inSyncWindow(segment.sequence, flow.expected_sequence)) {
                self.allocator.free(segment.packet);
                _ = flow.segments.orderedRemove(index);
                continue;
            }
            index += 1;
        }
        self.active_flow = null;
        return null;
    }

    /// 是否有已可按序交付的缓存包。
    pub fn hasPending(self: *const TcpReorderer) bool {
        return self.active_flow != null;
    }

    fn pruneExpired(self: *TcpReorderer, now_ms: u64) void {
        var index: usize = 0;
        while (index < self.flows.items.len) {
            const flow = &self.flows.items[index];
            const expired = self.active_flow != index and
                now_ms > flow.last_seen_ms and
                now_ms - flow.last_seen_ms > self.idle_window_ms;
            if (!expired) {
                index += 1;
                continue;
            }
            self.freeFlow(flow);
            _ = self.flows.orderedRemove(index);
            if (self.active_flow) |*active| {
                if (active.* > index) active.* -= 1;
            }
        }
    }

    fn freeFlow(self: *TcpReorderer, flow: *TcpReorderFlow) void {
        for (flow.segments.items) |segment| {
            self.allocator.free(segment.packet);
        }
        flow.segments.deinit(self.allocator);
        flow.segments = .empty;
    }
};

/// 按同一 TCP 五元组的序号重排记录槽位；非 TCP 和无法解析的包保持原位。
///
/// 只在原槽位之间交换数据指针，不创建或复制包字节；缺包/不完整流仍由
/// 调用方决定是否保留。序号按数值升序，暂不处理回绕窗口。
pub fn reorderTcpPackets(
    allocator: std.mem.Allocator,
    dlt: Dlt,
    packets: []PacketSlot,
) err.Error!void {
    if (packets.len < 2) return;
    var groups: std.ArrayList(FlowGroup) = .empty;
    defer {
        for (groups.items) |*group| group.slots.deinit(allocator);
        groups.deinit(allocator);
    }
    const sequences = allocator.alloc(u32, packets.len) catch return err.Error.OutOfMemory;
    defer allocator.free(sequences);

    for (packets, 0..) |slot, index| {
        const info = tcpFlowInfo(dlt, slot.data) orelse continue;
        sequences[index] = info.sequence;
        var found: ?usize = null;
        for (groups.items, 0..) |group, group_index| {
            if (group.key.eql(info.key)) {
                found = group_index;
                break;
            }
        }
        if (found) |group_index| {
            groups.items[group_index].slots.append(allocator, index) catch return err.Error.OutOfMemory;
        } else {
            var group = FlowGroup{ .key = info.key };
            group.slots.append(allocator, index) catch return err.Error.OutOfMemory;
            groups.append(allocator, group) catch {
                group.slots.deinit(allocator);
                return err.Error.OutOfMemory;
            };
        }
    }

    for (groups.items) |group| {
        try reorderGroup(allocator, packets, group, sequences);
    }
}

fn reorderGroup(
    allocator: std.mem.Allocator,
    packets: []PacketSlot,
    group: FlowGroup,
    sequences: []const u32,
) err.Error!void {
    if (group.slots.items.len < 2) return;
    const ordered = allocator.alloc(SeqSlot, group.slots.items.len) catch return err.Error.OutOfMemory;
    defer allocator.free(ordered);
    for (group.slots.items, 0..) |slot_index, index| {
        ordered[index] = .{ .sequence = sequences[slot_index], .slot = slot_index };
    }
    std.mem.sort(SeqSlot, ordered, {}, seqSlotLessThan);
    const sorted_data = allocator.alloc([]const u8, group.slots.items.len) catch return err.Error.OutOfMemory;
    defer allocator.free(sorted_data);
    for (ordered, 0..) |item, index| sorted_data[index] = packets[item.slot].data;
    for (group.slots.items, 0..) |slot_index, index| {
        packets[slot_index].data = sorted_data[index];
    }
}

fn seqSlotLessThan(_: void, left: SeqSlot, right: SeqSlot) bool {
    if (left.sequence != right.sequence) return left.sequence < right.sequence;
    return left.slot < right.slot;
}

fn tcpFlowInfo(dlt: Dlt, packet: []const u8) ?TcpFlowInfo {
    const info = tcpStreamInfo(dlt, packet) orelse return null;
    return .{ .key = info.key, .sequence = info.sequence };
}

fn tcpStreamInfo(dlt: ?Dlt, packet: []const u8) ?TcpStreamInfo {
    const dlt_type = dlt orelse return null;
    var ip_bytes: []const u8 = packet;
    var version: u8 = 0;
    if (dlt_type == .ether) {
        const decoded_eth = ethernet.EthernetFrame.decode(packet) catch return null;
        const ether_type = decoded_eth.frame.resolvedEtherType();
        if (ether_type.eql(.ipv4)) {
            version = 4;
        } else if (ether_type.eql(.ipv6)) {
            version = 6;
        } else {
            return null;
        }
        ip_bytes = decoded_eth.payload;
    } else if (dlt_type == .raw) {
        if (packet.len == 0) return null;
        version = packet[0] >> 4;
    } else if (dlt_type == .raw4) {
        version = 4;
    } else if (dlt_type == .raw6) {
        version = 6;
    } else if (dlt_type == .ppp) {
        if (packet.len < ppp_header_len) return null;
        const protocol = std.mem.readInt(u16, packet[2..4], .big);
        if (protocol == ppp_proto_ipv4) {
            version = 4;
        } else if (protocol == ppp_proto_ipv6) {
            version = 6;
        } else {
            return null;
        }
        ip_bytes = packet[ppp_header_len..];
    } else return null;

    switch (version) {
        4 => {
            const decoded_ip = ipv4.Ipv4Packet.decode(ip_bytes) catch return null;
            if (decoded_ip.packet.fragment_offset != 0 or decoded_ip.packet.more_fragments) return null;
            if (decoded_ip.packet.resolvedProtocol().asU8() != 6) return null;
            const tcp_bytes = decoded_ip.payload;
            const header = tcp.TcpHeader.decode(tcp_bytes) catch return null;
            const header_len = @as(usize, header.data_offset orelse 5) * 4;
            if (header_len > tcp_bytes.len) return null;
            var key = TcpFlowKey{
                .family = 4,
                .source = @splat(0),
                .destination = @splat(0),
                .source_port = header.source_port,
                .destination_port = header.destination_port,
            };
            @memcpy(key.source[0..4], &decoded_ip.packet.source.octets);
            @memcpy(key.destination[0..4], &decoded_ip.packet.destination.octets);
            return .{
                .key = key,
                .sequence = header.sequence_number,
                .next_sequence = nextTcpSequence(
                    &header,
                    tcp_bytes.len - header_len,
                ),
            };
        },
        6 => {
            const decoded_ip = ipv6.Ipv6Packet.decode(ip_bytes) catch return null;
            const scan = ipv6.locateUpperLayer(
                decoded_ip.packet.next_header,
                decoded_ip.packet.payload,
            ) catch return null;
            if (scan.has_fragment_header or scan.next_protocol != 6) return null;
            const tcp_bytes = decoded_ip.packet.payload[scan.payload_offset..];
            const header = tcp.TcpHeader.decode(tcp_bytes) catch return null;
            const header_len = @as(usize, header.data_offset orelse 5) * 4;
            if (header_len > tcp_bytes.len) return null;
            return .{
                .key = .{
                    .family = 6,
                    .source = decoded_ip.packet.source.octets,
                    .destination = decoded_ip.packet.destination.octets,
                    .source_port = header.source_port,
                    .destination_port = header.destination_port,
                },
                .sequence = header.sequence_number,
                .next_sequence = nextTcpSequence(
                    &header,
                    tcp_bytes.len - header_len,
                ),
            };
        },
        else => return null,
    }
}

fn nextTcpSequence(header: *const tcp.TcpHeader, payload_len: usize) u32 {
    var next = header.sequence_number +%
        @as(u32, @intCast(payload_len));
    if (header.syn or header.fin) next +%= 1;
    return next;
}

fn inSyncWindow(sequence: u32, expected: u32) bool {
    return sequence -% expected <= tcp_sync_window;
}

test "ipfrag_reassemble_two_frags" {
    const allocator = std.testing.allocator;
    const source = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 });
    const destination = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const first_headers = ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = true,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const second_headers = ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 1,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const first = try first_headers.encodeWithPayload(allocator, "abcdefgh");
    defer allocator.free(first);
    const second = try second_headers.encodeWithPayload(allocator, "ijkl");
    defer allocator.free(second);

    var reassembler = Ipv4Reassembler.init(allocator, .raw);
    defer reassembler.deinit();
    const first_result = try reassembler.push(first);
    try std.testing.expect(first_result == .pending);
    const result = try reassembler.push(second);
    try std.testing.expect(result == .packet);
    const reassembled = result.packet;
    defer allocator.free(reassembled);
    const decoded = try ipv4.Ipv4Packet.decode(reassembled);
    try std.testing.expectEqualStrings("abcdefghijkl", decoded.payload);
    try std.testing.expect(!decoded.packet.more_fragments);
    try std.testing.expectEqual(@as(u16, 0), decoded.packet.fragment_offset);
}

test "ipfrag_reassemble_typed_raw_and_ppp_dlts" {
    const allocator = std.testing.allocator;
    const source = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 });
    const destination = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 });
    const packet = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, "abcdefghijkl");
    defer allocator.free(packet);
    const fragments = try ipfrag.split(allocator, packet, 8, 0);
    defer ipfrag.freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 2), fragments.len);

    var raw4 = IpReassembler.init(allocator, .raw4);
    defer raw4.deinit();
    try std.testing.expect((try raw4.push(fragments[1])) == .pending);
    const raw_result = try raw4.push(fragments[0]);
    try std.testing.expect(raw_result == .packet);
    defer allocator.free(raw_result.packet);
    const decoded_raw = try ipv4.Ipv4Packet.decode(raw_result.packet);
    try std.testing.expectEqualStrings("abcdefghijkl", decoded_raw.payload);

    const ipv6_packet = try testIpv6Packet(
        allocator,
        17,
        "0123456789abcdefghij",
    );
    defer allocator.free(ipv6_packet);
    const ipv6_fragments = try ipfrag.split(
        allocator,
        ipv6_packet,
        8,
        0,
    );
    defer ipfrag.freeFragments(allocator, ipv6_fragments);
    var raw6 = IpReassembler.init(allocator, .raw6);
    defer raw6.deinit();
    try std.testing.expect(
        (try raw6.push(ipv6_fragments[2])) == .pending,
    );
    try std.testing.expect(
        (try raw6.push(ipv6_fragments[0])) == .pending,
    );
    const raw6_result = try raw6.push(ipv6_fragments[1]);
    try std.testing.expect(raw6_result == .packet);
    defer allocator.free(raw6_result.packet);
    const decoded_raw6 = try ipv6.Ipv6Packet.decode(raw6_result.packet);
    try std.testing.expectEqualStrings(
        "0123456789abcdefghij",
        decoded_raw6.payload,
    );

    const ppp_header = [_]u8{ 0xFF, 0x03, 0x00, 0x21 };
    var ppp_fragments: [2][]u8 = undefined;
    var wrapped_count: usize = 0;
    defer {
        for (ppp_fragments[0..wrapped_count]) |bytes| {
            allocator.free(bytes);
        }
    }
    for (fragments, 0..) |fragment, index| {
        ppp_fragments[index] = try allocator.alloc(
            u8,
            ppp_header.len + fragment.len,
        );
        wrapped_count += 1;
        @memcpy(
            ppp_fragments[index][0..ppp_header.len],
            &ppp_header,
        );
        @memcpy(
            ppp_fragments[index][ppp_header.len..],
            fragment,
        );
    }

    var ppp = IpReassembler.init(allocator, .ppp);
    defer ppp.deinit();
    try std.testing.expect((try ppp.push(ppp_fragments[1])) == .pending);
    const ppp_result = try ppp.push(ppp_fragments[0]);
    try std.testing.expect(ppp_result == .packet);
    defer allocator.free(ppp_result.packet);
    try std.testing.expectEqualSlices(
        u8,
        &ppp_header,
        ppp_result.packet[0..4],
    );
    const decoded_ppp = try ipv4.Ipv4Packet.decode(
        ppp_result.packet[4..],
    );
    try std.testing.expectEqualStrings("abcdefghijkl", decoded_ppp.payload);

    var tcp_header = tcp.TcpHeader{
        .source_port = 1234,
        .destination_port = 80,
        .sequence_number = 10,
        .acknowledgement_number = 0,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = false,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 1024,
        .checksum = null,
        .urgent_pointer = 0,
    };
    const tcp_bytes = try tcp_header.encodeWithIpv4Pseudo(
        allocator,
        source,
        destination,
        .tcp,
        "tcp",
    );
    defer allocator.free(tcp_bytes);
    const tcp_packet = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x5151,
        .dont_fragment = true,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, tcp_bytes);
    defer allocator.free(tcp_packet);
    const typed_info = tcpStreamInfo(.raw4, tcp_packet) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 10), typed_info.sequence);

    const ppp_tcp = try allocator.alloc(u8, 4 + tcp_packet.len);
    defer allocator.free(ppp_tcp);
    @memcpy(ppp_tcp[0..4], &ppp_header);
    @memcpy(ppp_tcp[4..], tcp_packet);
    const ppp_info = tcpStreamInfo(.ppp, ppp_tcp) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 10), ppp_info.sequence);
}

test "ipfrag_reassemble_overlap_policy" {
    const allocator = std.testing.allocator;
    const packet = try (ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(allocator, "abcdefghijkl");
    defer allocator.free(packet);
    const fragments = try ipfrag.split(allocator, packet, 8, 0);
    defer ipfrag.freeFragments(allocator, fragments);

    const conflict = try allocator.dupe(u8, fragments[0]);
    defer allocator.free(conflict);
    conflict[20] ^= 0xFF;

    var reassembler = IpReassembler.init(allocator, .raw);
    defer reassembler.deinit();
    try std.testing.expect((try reassembler.push(fragments[0])) == .pending);
    try std.testing.expect((try reassembler.push(fragments[0])) == .pending);
    try std.testing.expectEqual(@as(usize, 1), reassembler.groups.items.len);
    try std.testing.expectEqual(
        @as(usize, 1),
        reassembler.groups.items[0].fragments.items.len,
    );
    try std.testing.expect((try reassembler.push(conflict)) == .rejected);
    try std.testing.expectEqual(@as(usize, 0), reassembler.groups.items.len);
    try std.testing.expect((try reassembler.push(fragments[1])) == .pending);
}

test "ipfrag_reassemble_normalizes_ipv6_atomic_fragments" {
    const allocator = std.testing.allocator;
    const atomic_payload = [_]u8{
        17,  0,   0,   0,   0x11, 0x22, 0x33, 0x44,
        'h', 'e', 'l', 'l', 'o',
    };
    const atomic = try testIpv6Packet(
        allocator,
        44,
        &atomic_payload,
    );
    defer allocator.free(atomic);

    var raw = IpReassembler.init(allocator, .raw6);
    defer raw.deinit();
    const raw_result = try raw.push(atomic);
    try std.testing.expect(raw_result == .packet);
    defer allocator.free(raw_result.packet);
    const decoded = try ipv6.Ipv6Packet.decode(raw_result.packet);
    try std.testing.expectEqual(@as(u8, 17), decoded.packet.next_header);
    try std.testing.expectEqualStrings("hello", decoded.payload);

    const prefixed_payload = [_]u8{
        44,  1,   0,   0,   0,    0,    0,    0,
        17,  0,   0,   0,   0x11, 0x22, 0x33, 0x44,
        'w', 'o', 'r', 'l', 'd',
    };
    const prefixed = try testIpv6Packet(
        allocator,
        0,
        &prefixed_payload,
    );
    defer allocator.free(prefixed);
    var prefixed_reassembler = IpReassembler.init(allocator, .raw6);
    defer prefixed_reassembler.deinit();
    const prefixed_result = try prefixed_reassembler.push(prefixed);
    try std.testing.expect(prefixed_result == .packet);
    defer allocator.free(prefixed_result.packet);
    const decoded_prefixed = try ipv6.Ipv6Packet.decode(
        prefixed_result.packet,
    );
    try std.testing.expectEqual(@as(u8, 0), decoded_prefixed.packet.next_header);
    try std.testing.expectEqual(@as(u8, 17), decoded_prefixed.payload[0]);
    const upper = try ipv6.locateUpperLayer(
        decoded_prefixed.packet.next_header,
        decoded_prefixed.payload,
    );
    try std.testing.expectEqual(@as(u8, 17), upper.next_protocol);
    try std.testing.expectEqual(@as(usize, 8), upper.payload_offset);
    try std.testing.expectEqualStrings(
        "world",
        decoded_prefixed.payload[upper.payload_offset..],
    );
}

test "ipfrag_reassemble_non_raw_dlt_passthrough" {
    const allocator = std.testing.allocator;
    const first_headers = ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = true,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 10 }),
        .destination = ipv4.Ipv4Address.fromBytes(.{ 192, 168, 1, 20 }),
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    const first = try first_headers.encodeWithPayload(allocator, "abcdefgh");
    defer allocator.free(first);

    var reassembler = IpReassembler.init(allocator, .null);
    defer reassembler.deinit();
    try std.testing.expect((try reassembler.push(first)) == .passthrough);
}

fn testIpv6Packet(
    allocator: std.mem.Allocator,
    next_header: u8,
    payload: []const u8,
) ![]u8 {
    return (ipv6.Ipv6Packet{
        .traffic_class = 0x12,
        .flow_label = 0x34567,
        .next_header = next_header,
        .hop_limit = 64,
        .source = ipv6.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x10,
        }),
        .destination = ipv6.Ipv6Address.fromBytes(.{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0x20,
        }),
        .payload = payload,
    }).encode(allocator);
}

test "ipfrag_reassemble_ipv6_fragments" {
    const allocator = std.testing.allocator;
    const payload = "0123456789abcdefghij";
    const packet = try testIpv6Packet(allocator, 17, payload);
    defer allocator.free(packet);
    const fragments = try ipfrag.split(allocator, packet, 8, 0);
    defer ipfrag.freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 3), fragments.len);

    var reassembler = IpReassembler.init(allocator, .raw);
    defer reassembler.deinit();
    try std.testing.expect((try reassembler.push(fragments[2])) == .pending);
    try std.testing.expect((try reassembler.push(fragments[0])) == .pending);
    const result = try reassembler.push(fragments[1]);
    try std.testing.expect(result == .packet);
    defer allocator.free(result.packet);

    const decoded = try ipv6.Ipv6Packet.decode(result.packet);
    try std.testing.expectEqual(@as(u8, 17), decoded.packet.next_header);
    try std.testing.expectEqualStrings(payload, decoded.payload);
}

test "ipfrag_reassemble_ipv6_unfragmentable_extensions" {
    const allocator = std.testing.allocator;
    var original_payload: [32]u8 = @splat(0);
    @memcpy(original_payload[0..8], &[_]u8{ 43, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[8..16], &[_]u8{ 60, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[16..24], &[_]u8{ 17, 1, 0, 0, 0, 0, 0, 0 });
    @memcpy(original_payload[24..32], "abcdefgh");
    const packet = try testIpv6Packet(allocator, 0, &original_payload);
    defer allocator.free(packet);
    const fragments = try ipfrag.split(allocator, packet, 8, 0);
    defer ipfrag.freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 2), fragments.len);

    var reassembler = IpReassembler.init(allocator, .raw);
    defer reassembler.deinit();
    try std.testing.expect((try reassembler.push(fragments[1])) == .pending);
    const result = try reassembler.push(fragments[0]);
    try std.testing.expect(result == .packet);
    defer allocator.free(result.packet);

    const decoded = try ipv6.Ipv6Packet.decode(result.packet);
    try std.testing.expectEqual(@as(u8, 0), decoded.packet.next_header);
    try std.testing.expectEqualSlices(u8, &original_payload, decoded.payload);
}
