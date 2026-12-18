//! 报文重组首期切片（对照 `spec/netwib/pkt.md` 与工具 18）。
//!
//! 实现 IPv4 分片重组和同流 TCP 序号重排。重组允许缺片丢弃；TCP 重排
//! 只按序号重新排列同一五元组的记录槽位，不实现完整 TCP 字节流重组。

const std = @import("std");
const err = @import("../err.zig");
const conv = @import("conv.zig");
const ethernet = @import("ethernet.zig");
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
};

const FlowKey = struct {
    source: [4]u8,
    destination: [4]u8,
    protocol: u8,
    identification: u16,

    fn eql(self: FlowKey, other: FlowKey) bool {
        return std.mem.eql(u8, &self.source, &other.source) and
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
};

const Group = struct {
    key: FlowKey,
    fragments: std.ArrayList(Fragment) = .empty,
};

/// IPv4 分片重组器。
pub const Ipv4Reassembler = struct {
    allocator: std.mem.Allocator,
    dlt: ?Dlt,
    groups: std.ArrayList(Group) = .empty,

    /// 初始化；`dlt == null` 时全部原样透传。
    pub fn init(allocator: std.mem.Allocator, dlt: ?Dlt) Ipv4Reassembler {
        return .{ .allocator = allocator, .dlt = dlt };
    }

    /// 丢弃未完成的分片组并释放缓存。
    pub fn deinit(self: *Ipv4Reassembler) void {
        for (self.groups.items) |*group| {
            for (group.fragments.items) |fragment| self.allocator.free(fragment.packet);
            group.fragments.deinit(self.allocator);
        }
        self.groups.deinit(self.allocator);
    }

    /// 送入一包；不完整分片组留在内部，缺片由 `deinit` 丢弃。
    pub fn push(self: *Ipv4Reassembler, packet: []const u8) err.Error!FeedResult {
        const dlt = self.dlt orelse return .passthrough;
        var link_header_len: usize = 0;
        var ip_bytes: []const u8 = packet;
        if (dlt == .ether) {
            const decoded_eth = ethernet.EthernetFrame.decode(packet) catch return .passthrough;
            if (!decoded_eth.frame.resolvedEtherType().eql(.ipv4)) return .passthrough;
            link_header_len = 14;
            ip_bytes = decoded_eth.payload;
        } else {
            if (packet.len == 0 or packet[0] >> 4 != 4) return .passthrough;
        }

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
        const key = FlowKey{
            .source = decoded_ip.packet.source.octets,
            .destination = decoded_ip.packet.destination.octets,
            .protocol = decoded_ip.packet.resolvedProtocol().asU8(),
            .identification = decoded_ip.packet.identification,
        };
        const group_index = self.appendFragment(key, fragment) catch |e| {
            self.allocator.free(copied_packet);
            return e;
        };
        if (try self.tryAssemble(group_index)) |assembled| return .{ .packet = assembled };
        return .pending;
    }

    fn appendFragment(self: *Ipv4Reassembler, key: FlowKey, fragment: Fragment) err.Error!usize {
        for (self.groups.items, 0..) |*group, index| {
            if (group.key.eql(key)) {
                group.fragments.append(self.allocator, fragment) catch return err.Error.OutOfMemory;
                return index;
            }
        }
        var group = Group{ .key = key };
        group.fragments.append(self.allocator, fragment) catch return err.Error.OutOfMemory;
        self.groups.append(self.allocator, group) catch {
            group.fragments.deinit(self.allocator);
            return err.Error.OutOfMemory;
        };
        return self.groups.items.len - 1;
    }

    fn tryAssemble(self: *Ipv4Reassembler, group_index: usize) err.Error!?[]u8 {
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

        self.freeGroup(group_index);
        return ip_bytes;
    }

    fn freeGroup(self: *Ipv4Reassembler, group_index: usize) void {
        const group = &self.groups.items[group_index];
        for (group.fragments.items) |fragment| self.allocator.free(fragment.packet);
        group.fragments.deinit(self.allocator);
        _ = self.groups.orderedRemove(group_index);
    }
};

fn fragmentLessThan(_: void, left: Fragment, right: Fragment) bool {
    return left.fragment_offset_bytes < right.fragment_offset_bytes;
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

const FlowGroup = struct {
    key: TcpFlowKey,
    slots: std.ArrayList(usize) = .empty,
};

const SeqSlot = struct {
    sequence: u32,
    slot: usize,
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
    var ip_bytes: []const u8 = packet;
    var version: u8 = 0;
    if (dlt == .ether) {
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
    } else {
        if (packet.len == 0) return null;
        version = packet[0] >> 4;
    }

    switch (version) {
        4 => {
            const decoded_ip = ipv4.Ipv4Packet.decode(ip_bytes) catch return null;
            if (decoded_ip.packet.fragment_offset != 0 or decoded_ip.packet.more_fragments) return null;
            if (decoded_ip.packet.resolvedProtocol().asU8() != 6) return null;
            const header = tcp.TcpHeader.decode(decoded_ip.payload) catch return null;
            var key = TcpFlowKey{
                .family = 4,
                .source = @splat(0),
                .destination = @splat(0),
                .source_port = header.source_port,
                .destination_port = header.destination_port,
            };
            @memcpy(key.source[0..4], &decoded_ip.packet.source.octets);
            @memcpy(key.destination[0..4], &decoded_ip.packet.destination.octets);
            return .{ .key = key, .sequence = header.sequence_number };
        },
        6 => {
            const decoded_ip = ipv6.Ipv6Packet.decode(ip_bytes) catch return null;
            if (decoded_ip.packet.next_header != 6) return null;
            const header = tcp.TcpHeader.decode(decoded_ip.payload) catch return null;
            return .{
                .key = .{
                    .family = 6,
                    .source = decoded_ip.packet.source.octets,
                    .destination = decoded_ip.packet.destination.octets,
                    .source_port = header.source_port,
                    .destination_port = header.destination_port,
                },
                .sequence = header.sequence_number,
            };
        },
        else => return null,
    }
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
