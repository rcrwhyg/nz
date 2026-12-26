//! IGMPv3 / MLDv2 sans-I/O 监听者与 Querier 状态机。
//!
//! 覆盖监听者的本地过滤状态、State-Change 报告重传、General/Group/
//! Group-and-Source Query 响应调度与合并规则，以及路由器 Querier 选举、
//! Startup Query 与周期 General Query 调度。所有时间由调用方注入；模块不
//! 打开套接字、不读取系统时钟、不访问网卡。
//!
//! 本单元不包含路由器成员表、Last Member Query、v1/v2 兼容模式切换或真实
//! IP/ICMPv6 封装。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const igmp = @import("igmp.zig");
const mld = @import("mld.zig");
const membership = @import("multicast_membership.zig");

const Ipv4Address = ip.Ipv4Address;
const Ipv6Address = ip.Ipv6Address;
const RecordType = membership.RecordType;

/// 监听者过滤模式（RFC 9776 §3、RFC 9777 §4）。
pub const FilterMode = enum {
    include,
    exclude,
};

/// 状态机输出动作类型。
pub const ActionKind = enum {
    state_change_report,
    current_state_report,
    general_query,
    specific_query,
};

/// 状态机要求调用方发送的一条线格式报文。
pub const Action = struct {
    /// 动作语义。
    kind: ActionKind,
    /// 完整 IGMP 或 MLD 线格式报文，由调用方释放。
    message: []u8,

    /// 释放动作持有的报文。
    pub fn deinit(self: *Action, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
        self.message = &.{};
    }
};

/// 状态机资源上限。
pub const MachineLimits = struct {
    /// 单接口活动组上限（含等待重传完成的空 INCLUDE 记录）。
    max_groups: usize = 256,
    /// 单组源列表上限。
    max_sources_per_group: usize = 2_048,
    /// 单组待重传源计数器上限。
    max_pending_source_counters: usize = 2_048,
};

/// RFC 9776 §8 / RFC 9777 §9 的共享计时配置（毫秒）。
pub const Config = struct {
    /// Robustness Variable；默认 2。
    robustness_variable: u8 = 2,
    /// Query Interval；默认 125 秒。
    query_interval_ms: u64 = 125_000,
    /// Query Response Interval；默认 10 秒。
    query_response_interval_ms: u64 = 10_000,
    /// Last Member / Listener Query Interval；默认 1 秒。
    last_member_query_interval_ms: u64 = 1_000,
    /// Unsolicited Report Interval；默认 1 秒。
    unsolicited_report_interval_ms: u64 = 1_000,
    /// Startup Query Count；null 时等于 Robustness Variable。
    startup_query_count: ?u8 = null,
    /// Last Member / Listener Query Count；null 时等于 Robustness Variable。
    last_member_query_count: ?u8 = null,
    /// 确定性随机种子。
    random_seed: u64 = 1,
    /// 状态机资源上限。
    limits: MachineLimits = .{},

    /// 校验共享计时值。
    pub fn validate(self: Config) err.Error!void {
        if (self.robustness_variable == 0) return err.Error.InvalidParameter;
        if (self.query_interval_ms == 0 or
            self.query_response_interval_ms == 0 or
            self.query_response_interval_ms >= self.query_interval_ms or
            self.last_member_query_interval_ms == 0 or
            self.unsolicited_report_interval_ms == 0)
        {
            return err.Error.InvalidParameter;
        }
        if (self.startup_query_count) |count| {
            if (count == 0) return err.Error.InvalidParameter;
        }
        if (self.last_member_query_count) |count| {
            if (count == 0) return err.Error.InvalidParameter;
        }
    }

    /// Startup Query Interval（Query Interval 的 1/4，至少 1 ms）。
    pub fn startupQueryIntervalMs(self: Config) u64 {
        const quarter = self.query_interval_ms / 4;
        return if (quarter == 0) 1 else quarter;
    }

    /// 生效的 Startup Query Count。
    pub fn effectiveStartupQueryCount(self: Config) u8 {
        return self.startup_query_count orelse self.robustness_variable;
    }

    /// Other Querier Present Interval。
    pub fn otherQuerierPresentIntervalMs(self: Config) u64 {
        const total = @as(u128, self.robustness_variable) *
            @as(u128, self.query_interval_ms) +
            @as(u128, self.query_response_interval_ms / 2);
        return if (total > std.math.maxInt(u64))
            std.math.maxInt(u64)
        else
            @intCast(total);
    }

    /// Group Membership Interval / Multicast Address Listening Interval。
    pub fn groupMembershipIntervalMs(self: Config) u64 {
        const total = @as(u128, self.robustness_variable) *
            @as(u128, self.query_interval_ms) +
            @as(u128, self.query_response_interval_ms) * 2;
        return if (total > std.math.maxInt(u64))
            std.math.maxInt(u64)
        else
            @intCast(total);
    }

    /// 生效的 Last Member / Listener Query Count。
    pub fn effectiveLastMemberQueryCount(self: Config) u8 {
        return self.last_member_query_count orelse self.robustness_variable;
    }

    /// Last Member / Listener Query Time。
    pub fn lastMemberQueryTimeMs(self: Config) u64 {
        const total = @as(u128, self.effectiveLastMemberQueryCount()) *
            @as(u128, self.last_member_query_interval_ms);
        return if (total > std.math.maxInt(u64))
            std.math.maxInt(u64)
        else
            @intCast(total);
    }
};

/// 从 Query 报文提取的状态机输入。
///
/// `sources` 引用原始解码报文，调用方必须保证其在 `onQuery` 返回前存活。
pub fn QueryEvent(comptime Address: type) type {
    return struct {
        /// General Query 为 null；其余为查询组播地址。
        group: ?Address = null,
        /// Group-and-Source Specific Query 的源列表。
        sources: []const Address = &.{},
        /// 由 Max Resp Code/Maximum Response Code 解码出的响应窗口（毫秒）。
        max_response_delay_ms: u64,
        /// 查询中的 Suppress Router-Side Processing 位。
        suppress_router_processing: bool = false,
    };
}

pub const IgmpQueryEvent = QueryEvent(Ipv4Address);
pub const MldQueryEvent = QueryEvent(Ipv6Address);

/// 报告中的一条组/地址记录视图。
pub fn ReportRecord(comptime Address: type) type {
    return struct {
        record_type: RecordType,
        multicast_address: Address,
        sources: []const Address,
    };
}

fn RecordBatch(comptime Address: type) type {
    return struct {
        allocator: std.mem.Allocator,
        records: std.ArrayList(ReportRecord(Address)) = .empty,
        owned_sources: std.ArrayList([]Address) = .empty,

        fn init(allocator: std.mem.Allocator) @This() {
            return .{ .allocator = allocator };
        }

        fn deinit(self: *@This()) void {
            for (self.owned_sources.items) |sources| {
                self.allocator.free(sources);
            }
            self.owned_sources.deinit(self.allocator);
            self.records.deinit(self.allocator);
        }

        fn addBorrowed(
            self: *@This(),
            record_type: RecordType,
            group: Address,
            sources: []const Address,
        ) err.Error!void {
            self.records.append(self.allocator, .{
                .record_type = record_type,
                .multicast_address = group,
                .sources = sources,
            }) catch return err.Error.OutOfMemory;
        }

        fn addOwned(
            self: *@This(),
            record_type: RecordType,
            group: Address,
            sources: []Address,
        ) err.Error!void {
            self.owned_sources.append(self.allocator, sources) catch {
                self.allocator.free(sources);
                return err.Error.OutOfMemory;
            };
            errdefer {
                _ = self.owned_sources.pop();
                self.allocator.free(sources);
            }
            self.records.append(self.allocator, .{
                .record_type = record_type,
                .multicast_address = group,
                .sources = sources,
            }) catch return err.Error.OutOfMemory;
        }
    };
}

pub const IgmpAdapter = struct {
    pub const Address = Ipv4Address;
    pub const Event = IgmpQueryEvent;
    pub const Report = igmp.Message;
    pub const Record = ReportRecord(Address);

    pub fn equal(a: Address, b: Address) bool {
        return a.eql(b);
    }

    pub fn orderLess(a: Address, b: Address) bool {
        return a.toU32() < b.toU32();
    }

    pub fn electionLess(a: Address, b: Address) bool {
        return a.toU32() < b.toU32();
    }

    pub fn isMulticast(address: Address) bool {
        return (address.octets[0] & 0xF0) == 0xE0;
    }

    pub fn isValidGroup(address: Address) bool {
        return isMulticast(address) and !address.eql(igmp.all_systems);
    }

    pub fn isValidSource(address: Address) bool {
        return !address.eql(Ipv4Address.unspecified()) and !isMulticast(address);
    }

    fn isValidListenerSource(address: Address) bool {
        return address.eql(Ipv4Address.unspecified()) or isValidSource(address);
    }

    pub fn isValidQuerierSource(address: Address) bool {
        return isValidSource(address);
    }

    pub fn maxResponseDelayMs(code: u16) u64 {
        return @as(u64, membership.decodeCode8(@intCast(code))) * 100;
    }

    pub fn validateConfig(config: Config) bool {
        const tenths = config.query_response_interval_ms / 100;
        const last_tenths = config.last_member_query_interval_ms / 100;
        return tenths <= 31_744 and
            last_tenths <= 31_744 and
            config.query_interval_ms / 1_000 <= 31_744;
    }

    pub fn encodeResponseCode(ms: u64) u8 {
        return membership.encodeCode8(scaledU32(ms, 100));
    }

    fn encodeQqiCode(ms: u64) u8 {
        return membership.encodeCode8(scaledU32(ms, 1_000));
    }

    pub fn queryEvent(message: igmp.Message) err.Error!?Event {
        return switch (message) {
            .query_v3 => |query| blk: {
                if (query.group_address.eql(Ipv4Address.unspecified())) {
                    if (query.sources.len != 0) return err.Error.InvalidParameter;
                    break :blk .{
                        .group = null,
                        .max_response_delay_ms = maxResponseDelayMs(
                            query.max_response_code,
                        ),
                        .suppress_router_processing = query.control.suppress_router_processing,
                    };
                }
                if (!isMulticast(query.group_address)) {
                    return err.Error.InvalidParameter;
                }
                for (query.sources) |source| {
                    if (!isValidSource(source)) return err.Error.InvalidParameter;
                }
                break :blk .{
                    .group = query.group_address,
                    .sources = query.sources,
                    .max_response_delay_ms = maxResponseDelayMs(
                        query.max_response_code,
                    ),
                    .suppress_router_processing = query.control.suppress_router_processing,
                };
            },
            else => null,
        };
    }

    pub fn reportRecordCount(message: Report) usize {
        return switch (message) {
            .report_v3 => |report| report.records.len,
            else => 0,
        };
    }

    pub fn reportRecordAt(message: Report, index: usize) ?Record {
        return switch (message) {
            .report_v3 => |report| blk: {
                if (index >= report.records.len) return null;
                const record = report.records[index];
                break :blk .{
                    .record_type = record.record_type,
                    .multicast_address = record.multicast_address,
                    .sources = record.sources,
                };
            },
            else => null,
        };
    }

    fn encodeReport(
        allocator: std.mem.Allocator,
        source: Address,
        records: []const Record,
    ) err.Error![]u8 {
        _ = source;
        const wire_records = allocator.alloc(igmp.GroupRecord, records.len) catch {
            return err.Error.OutOfMemory;
        };
        defer allocator.free(wire_records);
        for (records, wire_records) |record, *wire_record| {
            wire_record.* = .{
                .record_type = record.record_type,
                .multicast_address = record.multicast_address,
                .sources = record.sources,
            };
        }
        return igmp.encode(allocator, .{ .report_v3 = .{
            .records = wire_records,
        } }, .{});
    }

    pub fn encodeGeneralQuery(
        allocator: std.mem.Allocator,
        source: Address,
        config: Config,
    ) err.Error![]u8 {
        _ = source;
        return igmp.encode(allocator, .{ .query_v3 = .{
            .max_response_code = encodeResponseCode(
                config.query_response_interval_ms,
            ),
            .group_address = Ipv4Address.unspecified(),
            .control = .{ .qrv = qrvFor(config.robustness_variable) },
            .qqic = encodeQqiCode(config.query_interval_ms),
        } }, .{});
    }

    pub fn encodeSpecificQuery(
        allocator: std.mem.Allocator,
        source: Address,
        config: Config,
        group: Address,
        sources: []const Address,
        max_response_delay_ms: u64,
        suppress_router_processing: bool,
    ) err.Error![]u8 {
        _ = source;
        return igmp.encode(allocator, .{ .query_v3 = .{
            .max_response_code = encodeResponseCode(max_response_delay_ms),
            .group_address = group,
            .control = .{
                .suppress_router_processing = suppress_router_processing,
                .qrv = qrvFor(config.robustness_variable),
            },
            .qqic = encodeQqiCode(config.query_interval_ms),
            .sources = sources,
        } }, .{});
    }
};

pub const MldAdapter = struct {
    pub const Address = Ipv6Address;
    pub const Event = MldQueryEvent;
    pub const Report = mld.Message;
    pub const Record = ReportRecord(Address);

    pub fn equal(a: Address, b: Address) bool {
        return a.eql(b);
    }

    pub fn orderLess(a: Address, b: Address) bool {
        return a.toU128() < b.toU128();
    }

    pub fn electionLess(a: Address, b: Address) bool {
        for (8..16) |index| {
            if (a.octets[index] < b.octets[index]) return true;
            if (a.octets[index] > b.octets[index]) return false;
        }
        return false;
    }

    pub fn isMulticast(address: Address) bool {
        return address.octets[0] == 0xFF;
    }

    pub fn isValidGroup(address: Address) bool {
        if (!isMulticast(address) or address.eql(mld.all_nodes)) return false;
        return (address.octets[1] & 0x0F) >= 2;
    }

    pub fn isValidSource(address: Address) bool {
        return !address.eql(Ipv6Address.zero()) and !isMulticast(address);
    }

    fn isLinkLocal10(address: Address) bool {
        return address.octets[0] == 0xFE and
            (address.octets[1] & 0xC0) == 0x80;
    }

    fn isValidListenerSource(address: Address) bool {
        return address.eql(Ipv6Address.zero()) or isLinkLocal10(address);
    }

    pub fn isValidQuerierSource(address: Address) bool {
        if (address.octets[0] != 0xFE or address.octets[1] != 0x80) return false;
        for (address.octets[2..8]) |byte| {
            if (byte != 0) return false;
        }
        return true;
    }

    pub fn maxResponseDelayMs(code: u16) u64 {
        return membership.decodeCode16(code);
    }

    pub fn validateConfig(config: Config) bool {
        return config.query_response_interval_ms <= 8_387_584 and
            config.last_member_query_interval_ms <= 8_387_584 and
            config.query_interval_ms / 1_000 <= 31_744;
    }

    pub fn encodeResponseCode(ms: u64) u16 {
        return membership.encodeCode16(scaledU32(ms, 1));
    }

    fn encodeQqiCode(ms: u64) u8 {
        return membership.encodeCode8(scaledU32(ms, 1_000));
    }

    pub fn queryEvent(message: mld.Message) err.Error!?Event {
        return switch (message) {
            .query_v2 => |query| blk: {
                if (query.multicast_address.eql(Ipv6Address.zero())) {
                    if (query.sources.len != 0) return err.Error.InvalidParameter;
                    break :blk .{
                        .group = null,
                        .max_response_delay_ms = maxResponseDelayMs(
                            query.maximum_response_code,
                        ),
                        .suppress_router_processing = query.control.suppress_router_processing,
                    };
                }
                if (!isMulticast(query.multicast_address)) {
                    return err.Error.InvalidParameter;
                }
                for (query.sources) |source| {
                    if (!isValidSource(source)) return err.Error.InvalidParameter;
                }
                break :blk .{
                    .group = query.multicast_address,
                    .sources = query.sources,
                    .max_response_delay_ms = maxResponseDelayMs(
                        query.maximum_response_code,
                    ),
                    .suppress_router_processing = query.control.suppress_router_processing,
                };
            },
            else => null,
        };
    }

    pub fn reportRecordCount(message: Report) usize {
        return switch (message) {
            .report_v2 => |report| report.records.len,
            else => 0,
        };
    }

    pub fn reportRecordAt(message: Report, index: usize) ?Record {
        return switch (message) {
            .report_v2 => |report| blk: {
                if (index >= report.records.len) return null;
                const record = report.records[index];
                break :blk .{
                    .record_type = record.record_type,
                    .multicast_address = record.multicast_address,
                    .sources = record.sources,
                };
            },
            else => null,
        };
    }

    fn encodeReport(
        allocator: std.mem.Allocator,
        source: Address,
        records: []const Record,
    ) err.Error![]u8 {
        const wire_records = allocator.alloc(mld.AddressRecord, records.len) catch {
            return err.Error.OutOfMemory;
        };
        defer allocator.free(wire_records);
        for (records, wire_records) |record, *wire_record| {
            wire_record.* = .{
                .record_type = record.record_type,
                .multicast_address = record.multicast_address,
                .sources = record.sources,
            };
        }
        return mld.encodeWithIpv6Pseudo(
            allocator,
            .{ .report_v2 = .{ .records = wire_records } },
            .{
                .source = source,
                .destination = mld.all_mldv2_routers,
            },
            .{},
        );
    }

    pub fn encodeGeneralQuery(
        allocator: std.mem.Allocator,
        source: Address,
        config: Config,
    ) err.Error![]u8 {
        return mld.encodeWithIpv6Pseudo(
            allocator,
            .{ .query_v2 = .{
                .maximum_response_code = encodeResponseCode(
                    config.query_response_interval_ms,
                ),
                .multicast_address = Ipv6Address.zero(),
                .control = .{ .qrv = qrvFor(config.robustness_variable) },
                .qqic = encodeQqiCode(config.query_interval_ms),
            } },
            .{
                .source = source,
                .destination = mld.all_nodes,
            },
            .{},
        );
    }

    pub fn encodeSpecificQuery(
        allocator: std.mem.Allocator,
        source: Address,
        config: Config,
        group: Address,
        sources: []const Address,
        max_response_delay_ms: u64,
        suppress_router_processing: bool,
    ) err.Error![]u8 {
        return mld.encodeWithIpv6Pseudo(
            allocator,
            .{ .query_v2 = .{
                .maximum_response_code = encodeResponseCode(max_response_delay_ms),
                .multicast_address = group,
                .control = .{
                    .suppress_router_processing = suppress_router_processing,
                    .qrv = qrvFor(config.robustness_variable),
                },
                .qqic = encodeQqiCode(config.query_interval_ms),
                .sources = sources,
            } },
            .{
                .source = source,
                .destination = group,
            },
            .{},
        );
    }
};

/// IGMPv3 监听者状态机。
pub const IgmpListener = MulticastListener(IgmpAdapter);
/// MLDv2 监听者状态机。
pub const MldListener = MulticastListener(MldAdapter);
/// IGMPv3 Querier 选举与周期查询状态机。
pub const IgmpQuerier = MulticastQuerier(IgmpAdapter);
/// MLDv2 Querier 选举与周期查询状态机。
pub const MldQuerier = MulticastQuerier(MldAdapter);

/// 将 IGMP 解码消息转换为监听者/Querier 查询输入。
///
/// 非 IGMPv3 Query 返回 null，供兼容模式单元处理。
pub fn queryFromIgmp(message: igmp.Message) err.Error!?IgmpQueryEvent {
    return IgmpAdapter.queryEvent(message);
}

/// 将 MLD 解码消息转换为监听者/Querier 查询输入。
///
/// 非 MLDv2 Query 返回 null，供兼容模式单元处理。
pub fn queryFromMld(message: mld.Message) err.Error!?MldQueryEvent {
    return MldAdapter.queryEvent(message);
}

fn MulticastListener(comptime Adapter: type) type {
    const Address = Adapter.Address;
    const Event = Adapter.Event;
    const Batch = RecordBatch(Address);
    const WireRecord = Adapter.Record;

    const SourceCounter = struct {
        address: Address,
        remaining: u8,
    };

    const GroupEntry = struct {
        address: Address,
        mode: FilterMode = .include,
        sources: std.ArrayList(Address) = .empty,
        response_deadline_ms: ?u64 = null,
        response_sources: std.ArrayList(Address) = .empty,
        change_deadline_ms: ?u64 = null,
        filter_counter: u8 = 0,
        change_sources: std.ArrayList(SourceCounter) = .empty,

        fn active(self: *const @This()) bool {
            return self.mode == .exclude or self.sources.items.len != 0;
        }

        fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            self.sources.deinit(allocator);
            self.response_sources.deinit(allocator);
            self.change_sources.deinit(allocator);
        }
    };

    const DueKind = union(enum) {
        change: usize,
        general_response,
        group_response: usize,
    };
    const Due = struct {
        deadline_ms: u64,
        kind: DueKind,
    };

    return struct {
        /// 只读组状态视图；切片引用状态机内部存储。
        pub const GroupView = struct {
            mode: FilterMode,
            sources: []const Address,
        };

        allocator: std.mem.Allocator,
        source_address: Address,
        config: Config,
        rng_state: u64,
        groups: std.ArrayList(GroupEntry) = .empty,
        general_response_deadline_ms: ?u64 = null,

        /// 初始化监听者；随机延迟种子来自 config。
        pub fn init(
            allocator: std.mem.Allocator,
            source_address: Address,
            config: Config,
        ) err.Error!@This() {
            try config.validate();
            if (!Adapter.validateConfig(config)) return err.Error.InvalidParameter;
            if (!Adapter.isValidListenerSource(source_address)) {
                return err.Error.InvalidParameter;
            }
            return .{
                .allocator = allocator,
                .source_address = source_address,
                .config = config,
                .rng_state = config.random_seed,
            };
        }

        /// 释放全部组状态与定时状态。
        pub fn deinit(self: *@This()) void {
            for (self.groups.items) |*entry| entry.deinit(self.allocator);
            self.groups.deinit(self.allocator);
        }

        /// 本地接口地址。
        pub fn sourceAddress(self: *const @This()) Address {
            return self.source_address;
        }

        /// 活动组数量。
        pub fn activeGroupCount(self: *const @This()) usize {
            var count: usize = 0;
            for (self.groups.items) |*entry| {
                if (entry.active()) count += 1;
            }
            return count;
        }

        /// 查询活动组状态；不存在或已删除时返回 null。
        pub fn groupState(
            self: *const @This(),
            group: Address,
        ) ?GroupView {
            const index = self.findGroupIndex(group) orelse return null;
            const entry = &self.groups.items[index];
            if (!entry.active()) return null;
            return .{ .mode = entry.mode, .sources = entry.sources.items };
        }

        /// 下一次计时器截止时间；无待处理计时器时返回 null。
        pub fn nextDeadline(self: *const @This()) ?u64 {
            var best: ?u64 = self.general_response_deadline_ms;
            for (self.groups.items) |*entry| {
                best = minDeadline(best, entry.change_deadline_ms);
                best = minDeadline(best, entry.response_deadline_ms);
            }
            return best;
        }

        /// 应用本地 IPMulticastListen/IPv6MulticastListen 状态变更。
        ///
        /// INCLUDE + 空源列表表示删除该组；状态确有变化时立即返回一条
        /// State-Change Report，并安排 Robustness-1 次重传。
        pub fn setFilter(
            self: *@This(),
            group: Address,
            mode: FilterMode,
            raw_sources: []const Address,
            now_ms: u64,
        ) err.Error!?Action {
            if (!Adapter.isValidGroup(group)) return err.Error.InvalidParameter;
            var incoming = try self.normalizeSources(raw_sources);
            defer incoming.deinit(self.allocator);

            const target_present = mode == .exclude or incoming.items.len != 0;
            const target_mode: FilterMode = if (target_present) mode else .include;
            const existing_index = self.findGroupIndex(group);
            const old_present = if (existing_index) |index|
                self.groups.items[index].active()
            else
                false;
            const old_mode: FilterMode = if (existing_index) |index|
                self.groups.items[index].mode
            else
                .include;
            const old_sources: []const Address = if (existing_index) |index|
                self.groups.items[index].sources.items
            else
                &.{};

            if (!target_present and !old_present) return null;
            if (old_present and target_present and
                old_mode == target_mode and
                addressSlicesEqual(old_sources, incoming.items))
            {
                return null;
            }

            const mode_changed = old_mode != target_mode;
            var changed: std.ArrayList(Address) = .empty;
            defer changed.deinit(self.allocator);
            if (!mode_changed) {
                try appendSymmetricDifference(
                    self.allocator,
                    &changed,
                    old_sources,
                    incoming.items,
                );
            }

            if (target_present and existing_index == null and
                self.groups.items.len >= self.config.limits.max_groups)
            {
                return err.Error.InvalidParameter;
            }
            if (!mode_changed) {
                const projected = self.projectedPendingCount(
                    existing_index,
                    changed.items,
                );
                if (projected > self.config.limits.max_pending_source_counters) {
                    return err.Error.InvalidParameter;
                }
            }

            var new_entry: ?GroupEntry = null;
            var new_index: usize = existing_index orelse 0;
            if (target_present) {
                if (existing_index) |index| {
                    if (!mode_changed) {
                        self.groups.items[index].change_sources.ensureUnusedCapacity(
                            self.allocator,
                            changed.items.len,
                        ) catch return err.Error.OutOfMemory;
                    }
                    const replacement = incoming;
                    incoming = .empty;
                    self.groups.items[index].sources.deinit(self.allocator);
                    self.groups.items[index].sources = replacement;
                    self.groups.items[index].mode = target_mode;
                } else {
                    var entry: GroupEntry = .{
                        .address = group,
                        .mode = target_mode,
                        .sources = incoming,
                    };
                    incoming = .empty;
                    if (!mode_changed) {
                        entry.change_sources.ensureUnusedCapacity(
                            self.allocator,
                            changed.items.len,
                        ) catch |capacity_error| {
                            entry.deinit(self.allocator);
                            return capacity_error;
                        };
                    }
                    self.groups.ensureUnusedCapacity(self.allocator, 1) catch {
                        entry.deinit(self.allocator);
                        return err.Error.OutOfMemory;
                    };
                    new_entry = entry;
                }
            } else if (existing_index) |index| {
                if (!mode_changed) {
                    self.groups.items[index].change_sources.ensureUnusedCapacity(
                        self.allocator,
                        changed.items.len,
                    ) catch return err.Error.OutOfMemory;
                }
                self.groups.items[index].sources.deinit(self.allocator);
                self.groups.items[index].sources = .empty;
                self.groups.items[index].mode = .include;
                self.groups.items[index].response_deadline_ms = null;
                self.groups.items[index].response_sources.clearRetainingCapacity();
            }

            if (new_entry) |*entry| {
                self.groups.appendAssumeCapacity(entry.*);
                new_index = self.groups.items.len - 1;
                entry.* = undefined;
            }

            const entry = &self.groups.items[new_index];
            if (mode_changed) {
                entry.filter_counter = self.config.robustness_variable;
            } else {
                for (changed.items) |source| {
                    if (findSourceCounter(entry.change_sources.items, source)) |counter| {
                        counter.remaining = self.config.robustness_variable;
                    } else {
                        entry.change_sources.append(
                            self.allocator,
                            .{
                                .address = source,
                                .remaining = self.config.robustness_variable,
                            },
                        ) catch return err.Error.OutOfMemory;
                    }
                }
                std.mem.sort(
                    SourceCounter,
                    entry.change_sources.items,
                    {},
                    sourceCounterLessThan,
                );
            }
            entry.change_deadline_ms = now_ms +|
                randomOpenInterval(
                    &self.rng_state,
                    self.config.unsolicited_report_interval_ms,
                );

            if (self.activeGroupCount() == 0) {
                self.general_response_deadline_ms = null;
            }
            return self.emitStateChange(new_index, now_ms);
        }

        /// 处理一条已解码的 Query。
        pub fn onQuery(
            self: *@This(),
            query: Event,
            now_ms: u64,
        ) err.Error!void {
            if (query.group == null) {
                if (query.sources.len != 0) return err.Error.InvalidParameter;
                if (self.activeGroupCount() == 0) return;
            } else {
                const group = query.group.?;
                if (!Adapter.isMulticast(group)) return err.Error.InvalidParameter;
                for (query.sources) |source| {
                    if (!Adapter.isValidSource(source)) return err.Error.InvalidParameter;
                }
                if (self.findActiveGroupIndex(group) == null) return;
            }

            const delay_ms = randomOpenInterval(
                &self.rng_state,
                query.max_response_delay_ms,
            );
            const candidate = now_ms +| delay_ms;

            if (self.general_response_deadline_ms) |pending_general| {
                if (pending_general <= candidate) return;
            }

            if (query.group == null) {
                self.general_response_deadline_ms = candidate;
                return;
            }

            const index = self.findActiveGroupIndex(query.group.?).?;
            const entry = &self.groups.items[index];
            if (entry.response_deadline_ms == null) {
                entry.response_sources.clearRetainingCapacity();
                try self.mergeResponseSources(entry, query.sources);
                entry.response_deadline_ms = candidate;
                return;
            }

            const existing_deadline = entry.response_deadline_ms.?;
            if (query.sources.len == 0 or
                entry.response_sources.items.len == 0)
            {
                entry.response_sources.clearRetainingCapacity();
                entry.response_deadline_ms = @min(
                    existing_deadline,
                    candidate,
                );
                return;
            }

            try self.mergeResponseSources(entry, query.sources);
            entry.response_deadline_ms = @min(
                existing_deadline,
                candidate,
            );
        }

        /// 推进时间并返回下一条应发送报文。
        ///
        /// 一次调用最多返回一条发送动作；同刻多个到期事件按
        /// State-Change 重传、General Query 响应、Group Query 响应顺序处理。
        pub fn advance(
            self: *@This(),
            now_ms: u64,
        ) err.Error!?Action {
            while (true) {
                const due = self.earliestDeadline() orelse return null;
                if (due.deadline_ms > now_ms) return null;
                switch (due.kind) {
                    .change => |index| {
                        if (try self.emitStateChange(index, now_ms)) |action| {
                            return action;
                        }
                    },
                    .general_response => {
                        self.general_response_deadline_ms = null;
                        var batch = Batch.init(self.allocator);
                        defer batch.deinit();
                        for (self.groups.items) |*entry| {
                            if (!entry.active()) continue;
                            try batch.addBorrowed(
                                recordTypeForMode(entry.mode),
                                entry.address,
                                entry.sources.items,
                            );
                        }
                        if (batch.records.items.len == 0) continue;
                        std.mem.sort(
                            WireRecord,
                            batch.records.items,
                            {},
                            reportRecordLessThan,
                        );
                        const message = try Adapter.encodeReport(
                            self.allocator,
                            self.source_address,
                            batch.records.items,
                        );
                        return .{
                            .kind = .current_state_report,
                            .message = message,
                        };
                    },
                    .group_response => |index| {
                        const entry = &self.groups.items[index];
                        entry.response_deadline_ms = null;
                        var batch = Batch.init(self.allocator);
                        defer batch.deinit();
                        if (entry.response_sources.items.len == 0) {
                            if (!entry.active()) {
                                entry.response_sources.clearRetainingCapacity();
                                continue;
                            }
                            try batch.addBorrowed(
                                recordTypeForMode(entry.mode),
                                entry.address,
                                entry.sources.items,
                            );
                        } else {
                            var filtered: std.ArrayList(Address) = .empty;
                            defer filtered.deinit(self.allocator);
                            const queried = entry.response_sources.items;
                            if (entry.mode == .include) {
                                try appendIntersection(
                                    self.allocator,
                                    &filtered,
                                    entry.sources.items,
                                    queried,
                                );
                            } else {
                                try appendDifference(
                                    self.allocator,
                                    &filtered,
                                    queried,
                                    entry.sources.items,
                                );
                            }
                            entry.response_sources.clearRetainingCapacity();
                            if (filtered.items.len == 0) continue;
                            const owned = filtered.toOwnedSlice(
                                self.allocator,
                            ) catch return err.Error.OutOfMemory;
                            try batch.addOwned(
                                .mode_is_include,
                                entry.address,
                                owned,
                            );
                        }
                        const message = try Adapter.encodeReport(
                            self.allocator,
                            self.source_address,
                            batch.records.items,
                        );
                        return .{
                            .kind = .current_state_report,
                            .message = message,
                        };
                    },
                }
            }
        }

        fn emitStateChange(
            self: *@This(),
            index: usize,
            now_ms: u64,
        ) err.Error!?Action {
            const entry = &self.groups.items[index];
            if (!hasActiveChange(entry)) {
                entry.change_deadline_ms = null;
                if (!entry.active()) self.removeGroupAt(index);
                return null;
            }

            var batch = Batch.init(self.allocator);
            defer batch.deinit();
            try self.buildChangeBatch(entry, &batch);
            if (batch.records.items.len == 0) {
                consumeChangeReport(entry);
                self.finishChangeReport(index, now_ms);
                return null;
            }

            const message = try Adapter.encodeReport(
                self.allocator,
                self.source_address,
                batch.records.items,
            );
            consumeChangeReport(entry);
            self.finishChangeReport(index, now_ms);
            return .{
                .kind = .state_change_report,
                .message = message,
            };
        }

        fn finishChangeReport(
            self: *@This(),
            index: usize,
            now_ms: u64,
        ) void {
            const entry = &self.groups.items[index];
            if (hasActiveChange(entry)) {
                entry.change_deadline_ms = now_ms +|
                    randomOpenInterval(
                        &self.rng_state,
                        self.config.unsolicited_report_interval_ms,
                    );
                return;
            }
            entry.change_deadline_ms = null;
            entry.change_sources.deinit(self.allocator);
            entry.change_sources = .empty;
            if (!entry.active()) self.removeGroupAt(index);
        }

        fn buildChangeBatch(
            self: *@This(),
            entry: *const GroupEntry,
            batch: *Batch,
        ) err.Error!void {
            _ = self;
            if (entry.filter_counter > 0) {
                try batch.addBorrowed(
                    if (entry.mode == .include)
                        .change_to_include_mode
                    else
                        .change_to_exclude_mode,
                    entry.address,
                    entry.sources.items,
                );
                return;
            }

            var allow: std.ArrayList(Address) = .empty;
            defer allow.deinit(batch.allocator);
            var block: std.ArrayList(Address) = .empty;
            defer block.deinit(batch.allocator);
            for (entry.change_sources.items) |counter| {
                if (counter.remaining == 0) continue;
                const in_current = addressListContains(
                    entry.sources.items,
                    counter.address,
                );
                const forward = if (entry.mode == .include)
                    in_current
                else
                    !in_current;
                if (forward) {
                    allow.append(
                        batch.allocator,
                        counter.address,
                    ) catch return err.Error.OutOfMemory;
                } else {
                    block.append(
                        batch.allocator,
                        counter.address,
                    ) catch return err.Error.OutOfMemory;
                }
            }
            if (allow.items.len != 0) {
                const owned = allow.toOwnedSlice(
                    batch.allocator,
                ) catch return err.Error.OutOfMemory;
                try batch.addOwned(
                    .allow_new_sources,
                    entry.address,
                    owned,
                );
            }
            if (block.items.len != 0) {
                const owned = block.toOwnedSlice(
                    batch.allocator,
                ) catch return err.Error.OutOfMemory;
                try batch.addOwned(
                    .block_old_sources,
                    entry.address,
                    owned,
                );
            }
        }

        fn normalizeSources(
            self: *@This(),
            raw: []const Address,
        ) err.Error!std.ArrayList(Address) {
            if (raw.len > self.config.limits.max_sources_per_group) {
                return err.Error.InvalidParameter;
            }
            var list: std.ArrayList(Address) = .empty;
            errdefer list.deinit(self.allocator);
            for (raw) |address| {
                if (!Adapter.isValidSource(address)) {
                    return err.Error.InvalidParameter;
                }
                list.append(self.allocator, address) catch {
                    return err.Error.OutOfMemory;
                };
            }
            sortAddressList(list.items);
            var unique_len: usize = 0;
            for (list.items) |address| {
                if (unique_len == 0 or
                    !Adapter.equal(list.items[unique_len - 1], address))
                {
                    list.items[unique_len] = address;
                    unique_len += 1;
                }
            }
            list.items.len = unique_len;
            return list;
        }

        fn projectedPendingCount(
            self: *const @This(),
            existing_index: ?usize,
            changed: []const Address,
        ) usize {
            var active: usize = 0;
            var counters: []const SourceCounter = &.{};
            if (existing_index) |index| {
                counters = self.groups.items[index].change_sources.items;
                for (counters) |counter| {
                    if (counter.remaining > 0) active += 1;
                }
            }
            var additions: usize = 0;
            for (changed) |address| {
                if (findSourceCounterConst(counters, address)) |counter| {
                    if (counter.remaining == 0) additions += 1;
                } else {
                    additions += 1;
                }
            }
            return active + additions;
        }

        fn mergeResponseSources(
            self: *@This(),
            entry: *GroupEntry,
            sources: []const Address,
        ) err.Error!void {
            for (sources) |source| {
                var present = false;
                for (entry.response_sources.items) |existing| {
                    if (Adapter.equal(existing, source)) {
                        present = true;
                        break;
                    }
                }
                if (present) continue;
                if (entry.response_sources.items.len >=
                    self.config.limits.max_sources_per_group)
                {
                    return err.Error.InvalidParameter;
                }
                entry.response_sources.append(
                    self.allocator,
                    source,
                ) catch return err.Error.OutOfMemory;
            }
            sortAddressList(entry.response_sources.items);
        }

        fn findGroupIndex(
            self: *const @This(),
            group: Address,
        ) ?usize {
            for (self.groups.items, 0..) |*entry, index| {
                if (Adapter.equal(entry.address, group)) return index;
            }
            return null;
        }

        fn findActiveGroupIndex(
            self: *const @This(),
            group: Address,
        ) ?usize {
            const index = self.findGroupIndex(group) orelse return null;
            if (!self.groups.items[index].active()) return null;
            return index;
        }

        fn removeGroupAt(self: *@This(), index: usize) void {
            var removed = self.groups.orderedRemove(index);
            removed.deinit(self.allocator);
        }

        fn earliestDeadline(
            self: *const @This(),
        ) ?Due {
            var best: ?Due = null;

            for (self.groups.items, 0..) |*entry, index| {
                if (entry.change_deadline_ms) |deadline| {
                    if (best == null or deadline < best.?.deadline_ms) {
                        best = .{
                            .deadline_ms = deadline,
                            .kind = .{ .change = index },
                        };
                    }
                }
            }
            if (self.general_response_deadline_ms) |deadline| {
                if (best == null or deadline < best.?.deadline_ms) {
                    best = .{
                        .deadline_ms = deadline,
                        .kind = .general_response,
                    };
                }
            }
            for (self.groups.items, 0..) |*entry, index| {
                if (entry.response_deadline_ms) |deadline| {
                    if (best == null or deadline < best.?.deadline_ms) {
                        best = .{
                            .deadline_ms = deadline,
                            .kind = .{ .group_response = index },
                        };
                    }
                }
            }
            return best;
        }

        fn reportRecordLessThan(
            _: void,
            a: WireRecord,
            b: WireRecord,
        ) bool {
            if (Adapter.equal(a.multicast_address, b.multicast_address)) {
                return a.record_type.asU8() < b.record_type.asU8();
            }
            return Adapter.orderLess(
                a.multicast_address,
                b.multicast_address,
            );
        }

        fn addressSlicesEqual(
            a: []const Address,
            b: []const Address,
        ) bool {
            if (a.len != b.len) return false;
            for (a, b) |left, right| {
                if (!Adapter.equal(left, right)) return false;
            }
            return true;
        }

        fn findSourceCounter(
            counters: []SourceCounter,
            address: Address,
        ) ?*SourceCounter {
            for (counters) |*counter| {
                if (Adapter.equal(counter.address, address)) return counter;
            }
            return null;
        }

        fn findSourceCounterConst(
            counters: []const SourceCounter,
            address: Address,
        ) ?*const SourceCounter {
            for (counters) |*counter| {
                if (Adapter.equal(counter.address, address)) return counter;
            }
            return null;
        }

        fn sourceCounterLessThan(
            _: void,
            a: SourceCounter,
            b: SourceCounter,
        ) bool {
            return Adapter.orderLess(a.address, b.address);
        }

        fn hasActiveChange(entry: *const GroupEntry) bool {
            if (entry.filter_counter > 0) return true;
            for (entry.change_sources.items) |counter| {
                if (counter.remaining > 0) return true;
            }
            return false;
        }

        fn consumeChangeReport(entry: *GroupEntry) void {
            if (entry.filter_counter > 0) {
                entry.filter_counter -= 1;
                return;
            }
            for (entry.change_sources.items) |*counter| {
                if (counter.remaining > 0) counter.remaining -= 1;
            }
        }

        fn appendSymmetricDifference(
            allocator: std.mem.Allocator,
            output: *std.ArrayList(Address),
            a: []const Address,
            b: []const Address,
        ) err.Error!void {
            var left: usize = 0;
            var right: usize = 0;
            while (left < a.len or right < b.len) {
                if (left == a.len) {
                    output.append(allocator, b[right]) catch {
                        return err.Error.OutOfMemory;
                    };
                    right += 1;
                    continue;
                }
                if (right == b.len) {
                    output.append(allocator, a[left]) catch {
                        return err.Error.OutOfMemory;
                    };
                    left += 1;
                    continue;
                }
                if (Adapter.equal(a[left], b[right])) {
                    left += 1;
                    right += 1;
                } else if (Adapter.orderLess(a[left], b[right])) {
                    output.append(allocator, a[left]) catch {
                        return err.Error.OutOfMemory;
                    };
                    left += 1;
                } else {
                    output.append(allocator, b[right]) catch {
                        return err.Error.OutOfMemory;
                    };
                    right += 1;
                }
            }
        }

        fn appendIntersection(
            allocator: std.mem.Allocator,
            output: *std.ArrayList(Address),
            a: []const Address,
            b: []const Address,
        ) err.Error!void {
            var left: usize = 0;
            var right: usize = 0;
            while (left < a.len and right < b.len) {
                if (Adapter.equal(a[left], b[right])) {
                    output.append(allocator, a[left]) catch {
                        return err.Error.OutOfMemory;
                    };
                    left += 1;
                    right += 1;
                } else if (Adapter.orderLess(a[left], b[right])) {
                    left += 1;
                } else {
                    right += 1;
                }
            }
        }

        fn appendDifference(
            allocator: std.mem.Allocator,
            output: *std.ArrayList(Address),
            a: []const Address,
            b: []const Address,
        ) err.Error!void {
            var left: usize = 0;
            var right: usize = 0;
            while (left < a.len) {
                while (right < b.len and Adapter.orderLess(b[right], a[left])) {
                    right += 1;
                }
                if (right < b.len and Adapter.equal(a[left], b[right])) {
                    left += 1;
                    right += 1;
                    continue;
                }
                output.append(allocator, a[left]) catch {
                    return err.Error.OutOfMemory;
                };
                left += 1;
            }
        }

        fn sortAddressList(items: []Address) void {
            std.mem.sort(Address, items, {}, struct {
                fn lessThan(_: void, a: Address, b: Address) bool {
                    return Adapter.orderLess(a, b);
                }
            }.lessThan);
        }

        fn addressListContains(
            items: []const Address,
            address: Address,
        ) bool {
            var low: usize = 0;
            var high: usize = items.len;
            while (low < high) {
                const middle = low + (high - low) / 2;
                if (Adapter.equal(items[middle], address)) return true;
                if (Adapter.orderLess(items[middle], address)) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            return false;
        }
    };
}

pub fn MulticastQuerier(comptime Adapter: type) type {
    const Address = Adapter.Address;
    const Event = Adapter.Event;

    return struct {
        allocator: std.mem.Allocator,
        local_address: Address,
        config: Config,
        is_querier: bool = true,
        other_querier_deadline_ms: ?u64 = null,
        general_query_deadline_ms: ?u64,
        startup_queries_remaining: u8,

        /// 初始化路由器 Querier；默认在 start_ms 立即发送第一条 Startup Query。
        pub fn init(
            allocator: std.mem.Allocator,
            local_address: Address,
            config: Config,
            start_ms: u64,
        ) err.Error!@This() {
            try config.validate();
            if (!Adapter.validateConfig(config)) return err.Error.InvalidParameter;
            if (!Adapter.isValidQuerierSource(local_address)) {
                return err.Error.InvalidParameter;
            }
            return .{
                .allocator = allocator,
                .local_address = local_address,
                .config = config,
                .general_query_deadline_ms = start_ms,
                .startup_queries_remaining = config.effectiveStartupQueryCount(),
            };
        }

        /// 本地路由器地址。
        pub fn localAddress(self: *const @This()) Address {
            return self.local_address;
        }

        /// 当前是否处于 Querier 状态。
        pub fn isQuerier(self: *const @This()) bool {
            return self.is_querier;
        }

        /// 下一次 Querier 相关计时器截止时间。
        pub fn nextDeadline(self: *const @This()) ?u64 {
            return if (self.is_querier)
                self.general_query_deadline_ms
            else
                self.other_querier_deadline_ms;
        }

        /// 处理接收到的 Query；仅 General Query 参与 Querier 选举。
        pub fn onQuery(
            self: *@This(),
            query: Event,
            source_address: Address,
            now_ms: u64,
        ) err.Error!void {
            if (!Adapter.isValidQuerierSource(source_address)) {
                return err.Error.InvalidParameter;
            }
            if (query.group != null or query.sources.len != 0) return;
            if (!Adapter.electionLess(source_address, self.local_address)) return;

            self.other_querier_deadline_ms = now_ms +|
                self.config.otherQuerierPresentIntervalMs();
            if (self.is_querier) {
                self.is_querier = false;
                self.general_query_deadline_ms = null;
                self.startup_queries_remaining = 0;
            }
        }

        /// 推进时间并返回下一条应发送的 General Query。
        pub fn advance(
            self: *@This(),
            now_ms: u64,
        ) err.Error!?Action {
            if (!self.is_querier) {
                const other_deadline = self.other_querier_deadline_ms orelse {
                    return null;
                };
                if (now_ms < other_deadline) return null;
                self.other_querier_deadline_ms = null;
                self.is_querier = true;
                self.startup_queries_remaining =
                    self.config.effectiveStartupQueryCount();
                self.general_query_deadline_ms = now_ms;
            }

            const deadline = self.general_query_deadline_ms orelse return null;
            if (now_ms < deadline) return null;

            const message = try Adapter.encodeGeneralQuery(
                self.allocator,
                self.local_address,
                self.config,
            );
            if (self.startup_queries_remaining > 0) {
                self.startup_queries_remaining -= 1;
                self.general_query_deadline_ms = now_ms +|
                    if (self.startup_queries_remaining > 0)
                        self.config.startupQueryIntervalMs()
                    else
                        self.config.query_interval_ms;
            } else {
                self.general_query_deadline_ms = now_ms +|
                    self.config.query_interval_ms;
            }
            return .{
                .kind = .general_query,
                .message = message,
            };
        }
    };
}

fn qrvFor(robustness: u8) u3 {
    return if (robustness <= 7) @intCast(robustness) else 0;
}

fn scaledU32(value: u64, divisor: u64) u32 {
    const scaled = value / divisor;
    return if (scaled > std.math.maxInt(u32))
        std.math.maxInt(u32)
    else
        @intCast(scaled);
}

fn randomOpenInterval(state: *u64, maximum_ms: u64) u64 {
    if (maximum_ms <= 1) return 1;
    return 1 + nextRandom(state) % (maximum_ms - 1);
}

fn nextRandom(state: *u64) u64 {
    state.* +%= 0x9E37_79B9_7F4A_7C15;
    var value = state.*;
    value = (value ^ (value >> 30)) *% 0xBF58_476D_1CE4_E5B9;
    value = (value ^ (value >> 27)) *% 0x94D0_49BB_1331_11EB;
    return value ^ (value >> 31);
}

fn minDeadline(a: ?u64, b: ?u64) ?u64 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

fn recordTypeForMode(mode: FilterMode) RecordType {
    return if (mode == .include) .mode_is_include else .mode_is_exclude;
}

fn testConfig(
    robustness: u8,
    query_interval_ms: u64,
    query_response_interval_ms: u64,
    seed: u64,
) Config {
    return .{
        .robustness_variable = robustness,
        .query_interval_ms = query_interval_ms,
        .query_response_interval_ms = query_response_interval_ms,
        .unsolicited_report_interval_ms = 1_000,
        .random_seed = seed,
    };
}

fn encodeIgmpQueryForTest(
    allocator: std.mem.Allocator,
    group: Ipv4Address,
    sources: []const Ipv4Address,
    max_response_code: u8,
) err.Error![]u8 {
    return igmp.encode(allocator, .{ .query_v3 = .{
        .max_response_code = max_response_code,
        .group_address = group,
        .sources = sources,
    } }, .{});
}

fn drainListenerForTest(
    listener: anytype,
    allocator: std.mem.Allocator,
    now_ms: *u64,
) err.Error!void {
    while (listener.nextDeadline()) |deadline| {
        now_ms.* = @max(now_ms.*, deadline);
        var action = (try listener.advance(deadline)) orelse continue;
        action.deinit(allocator);
    }
}

test "multicast_machine_igmp_listener_state_change_filters_and_delete" {
    const allocator = std.testing.allocator;
    const group = Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const source_1 = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });
    const source_3 = Ipv4Address.fromBytes(.{ 192, 0, 2, 3 });
    const initial_sources = [_]Ipv4Address{ source_2, source_1 };

    var listener = try IgmpListener.init(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        testConfig(2, 10_000, 1_000, 42),
    );
    defer listener.deinit();

    {
        var action = (try listener.setFilter(
            group,
            .include,
            &initial_sources,
            0,
        )).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.state_change_report, action.kind);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        try std.testing.expect(igmp.checksumValid(action.message));
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(@as(usize, 1), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{ source_1, source_2 },
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    var now_ms: u64 = 0;
    try drainListenerForTest(&listener, allocator, &now_ms);
    try std.testing.expect(listener.nextDeadline() == null);

    const changed_sources = [_]Ipv4Address{ source_2, source_3 };
    {
        var action = (try listener.setFilter(
            group,
            .include,
            &changed_sources,
            now_ms + 1,
        )).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(@as(usize, 2), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_3},
                    report.records[0].sources,
                );
                try std.testing.expectEqual(
                    RecordType.fromU8(6),
                    report.records[1].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_1},
                    report.records[1].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    now_ms += 1;
    try drainListenerForTest(&listener, allocator, &now_ms);

    const exclude_sources = [_]Ipv4Address{source_2};
    {
        var action = (try listener.setFilter(
            group,
            .exclude,
            &exclude_sources,
            now_ms + 1,
        )).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(4),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_2},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    now_ms += 1;
    try drainListenerForTest(&listener, allocator, &now_ms);
    const state = listener.groupState(group).?;
    try std.testing.expectEqual(FilterMode.exclude, state.mode);
    try std.testing.expectEqualSlices(Ipv4Address, &.{source_2}, state.sources);

    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{},
            now_ms + 1,
        )).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(3),
                    report.records[0].record_type,
                );
                try std.testing.expectEqual(@as(usize, 0), report.records[0].sources.len);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(listener.groupState(group) == null);
    now_ms += 1;
    try drainListenerForTest(&listener, allocator, &now_ms);
    try std.testing.expectEqual(@as(usize, 0), listener.activeGroupCount());
}

test "multicast_machine_igmp_listener_merges_pending_state_change" {
    const allocator = std.testing.allocator;
    const group = Ipv4Address.fromBytes(.{ 239, 1, 1, 2 });
    const source_a = Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const source_b = Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });

    var listener = try IgmpListener.init(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        testConfig(2, 10_000, 1_000, 9),
    );
    defer listener.deinit();

    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{source_a},
            0,
        )).?;
        defer action.deinit(allocator);
    }
    const pending_deadline = listener.nextDeadline().?;
    try std.testing.expect(pending_deadline > 0 and pending_deadline < 1_000);

    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{source_b},
            100,
        )).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(@as(usize, 2), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_b},
                    report.records[0].sources,
                );
                try std.testing.expectEqual(
                    RecordType.fromU8(6),
                    report.records[1].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_a},
                    report.records[1].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    const merged_deadline = listener.nextDeadline().?;
    try std.testing.expect(merged_deadline > 100 and merged_deadline < 1_100);
    {
        var action = (try listener.advance(merged_deadline)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(@as(usize, 2), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqual(
                    RecordType.fromU8(6),
                    report.records[1].record_type,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(listener.nextDeadline() == null);
}

test "multicast_machine_filter_change_preserves_source_retransmissions" {
    const allocator = std.testing.allocator;
    const group = Ipv4Address.fromBytes(.{ 239, 1, 1, 4 });
    const source_a = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_b = Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });

    var listener = try IgmpListener.init(
        allocator,
        Ipv4Address.unspecified(),
        testConfig(2, 10_000, 1_000, 5),
    );
    defer listener.deinit();

    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{source_a},
            0,
        )).?;
        defer action.deinit(allocator);
    }
    {
        var action = (try listener.setFilter(
            group,
            .exclude,
            &.{source_b},
            100,
        )).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(4),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_b},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    {
        var action = (try listener.advance(listener.nextDeadline().?)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(4),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_b},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var action = (try listener.advance(listener.nextDeadline().?)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_a},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(listener.nextDeadline() == null);
}

test "multicast_machine_igmp_listener_query_scheduling_rules" {
    const allocator = std.testing.allocator;
    const group = Ipv4Address.fromBytes(.{ 239, 1, 1, 3 });
    const source_1 = Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });
    const source_3 = Ipv4Address.fromBytes(.{ 192, 0, 2, 3 });

    var listener = try IgmpListener.init(
        allocator,
        Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        testConfig(1, 10_000, 1_000, 7),
    );
    defer listener.deinit();
    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{ source_1, source_2 },
            0,
        )).?;
        defer action.deinit(allocator);
    }
    try std.testing.expect(listener.nextDeadline() == null);

    {
        const query_wire = try encodeIgmpQueryForTest(
            allocator,
            Ipv4Address.unspecified(),
            &.{},
            10,
        );
        defer allocator.free(query_wire);
        var query = try igmp.decode(allocator, query_wire, .{});
        defer query.deinit(allocator);
        const event = (try queryFromIgmp(query)).?;
        try listener.onQuery(event, 1_000);
    }
    const general_deadline = listener.nextDeadline().?;
    try std.testing.expect(general_deadline > 1_000 and general_deadline < 2_000);
    try std.testing.expect((try listener.advance(general_deadline - 1)) == null);
    {
        var action = (try listener.advance(general_deadline)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.current_state_report, action.kind);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(@as(usize, 1), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(1),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{ source_1, source_2 },
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    {
        const first_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{ source_1, source_3 },
            10,
        );
        defer allocator.free(first_wire);
        var first_query = try igmp.decode(allocator, first_wire, .{});
        defer first_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(first_query)).?, 3_000);
    }
    const first_deadline = listener.nextDeadline().?;
    {
        const second_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{source_2},
            10,
        );
        defer allocator.free(second_wire);
        var second_query = try igmp.decode(allocator, second_wire, .{});
        defer second_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(second_query)).?, 3_001);
    }
    const merged_deadline = listener.nextDeadline().?;
    try std.testing.expect(merged_deadline <= first_deadline);
    {
        var action = (try listener.advance(merged_deadline)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(1),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{ source_1, source_2 },
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    {
        const source_query_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{source_1},
            10,
        );
        defer allocator.free(source_query_wire);
        var source_query = try igmp.decode(allocator, source_query_wire, .{});
        defer source_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(source_query)).?, 5_000);

        const group_query_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{},
            10,
        );
        defer allocator.free(group_query_wire);
        var group_query = try igmp.decode(allocator, group_query_wire, .{});
        defer group_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(group_query)).?, 5_001);
    }
    {
        var action = (try listener.advance(listener.nextDeadline().?)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(1),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{ source_1, source_2 },
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    {
        var action = (try listener.setFilter(
            group,
            .exclude,
            &.{source_2},
            6_000,
        )).?;
        defer action.deinit(allocator);
    }
    {
        const query_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{ source_1, source_2 },
            10,
        );
        defer allocator.free(query_wire);
        var query = try igmp.decode(allocator, query_wire, .{});
        defer query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(query)).?, 6_100);
    }
    {
        var action = (try listener.advance(listener.nextDeadline().?)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(1),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_1},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    {
        const general_wire = try encodeIgmpQueryForTest(
            allocator,
            Ipv4Address.unspecified(),
            &.{},
            0,
        );
        defer allocator.free(general_wire);
        var general_query = try igmp.decode(allocator, general_wire, .{});
        defer general_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(general_query)).?, 10_000);
        try std.testing.expectEqual(@as(?u64, 10_001), listener.nextDeadline());

        const group_wire = try encodeIgmpQueryForTest(
            allocator,
            group,
            &.{},
            100,
        );
        defer allocator.free(group_wire);
        var group_query = try igmp.decode(allocator, group_wire, .{});
        defer group_query.deinit(allocator);
        try listener.onQuery((try queryFromIgmp(group_query)).?, 10_000);
        try std.testing.expectEqual(@as(?u64, 10_001), listener.nextDeadline());
    }
    {
        var action = (try listener.advance(10_001)).?;
        defer action.deinit(allocator);
        var decoded = try igmp.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v3 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(2),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv4Address,
                    &.{source_2},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

test "multicast_machine_mld_listener_report_and_query_checksum" {
    const allocator = std.testing.allocator;
    const local = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 });
    const querier = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 });
    const group = Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    const source_1 = Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const source_2 = Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 },
    );
    const report_pseudo: mld.PseudoHeader = .{
        .source = local,
        .destination = mld.all_mldv2_routers,
    };

    var listener = try MldListener.init(
        allocator,
        local,
        testConfig(1, 10_000, 1_000, 11),
    );
    defer listener.deinit();
    {
        var action = (try listener.setFilter(
            group,
            .include,
            &.{ source_2, source_1 },
            0,
        )).?;
        defer action.deinit(allocator);
        try std.testing.expect(try mld.checksumValid(
            allocator,
            action.message,
            report_pseudo,
        ));
        var decoded = try mld.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v2 => |report| {
                try std.testing.expectEqual(@as(usize, 1), report.records.len);
                try std.testing.expectEqual(
                    RecordType.fromU8(5),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv6Address,
                    &.{ source_1, source_2 },
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }

    const query_pseudo: mld.PseudoHeader = .{
        .source = querier,
        .destination = group,
    };
    const queried_sources = [_]Ipv6Address{source_2};
    const query_wire = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .query_v2 = .{
            .maximum_response_code = 1_000,
            .multicast_address = group,
            .sources = &queried_sources,
        } },
        query_pseudo,
        .{},
    );
    defer allocator.free(query_wire);
    var query = try mld.decode(allocator, query_wire, .{});
    defer query.deinit(allocator);
    try listener.onQuery((try queryFromMld(query)).?, 1_000);
    const deadline = listener.nextDeadline().?;
    try std.testing.expect(deadline > 1_000 and deadline < 2_000);
    {
        var action = (try listener.advance(deadline)).?;
        defer action.deinit(allocator);
        try std.testing.expect(try mld.checksumValid(
            allocator,
            action.message,
            report_pseudo,
        ));
        var decoded = try mld.decode(allocator, action.message, .{});
        defer decoded.deinit(allocator);
        switch (decoded) {
            .report_v2 => |report| {
                try std.testing.expectEqual(
                    RecordType.fromU8(1),
                    report.records[0].record_type,
                );
                try std.testing.expectEqualSlices(
                    Ipv6Address,
                    &.{source_2},
                    report.records[0].sources,
                );
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

test "multicast_machine_igmp_querier_election_and_startup_queries" {
    const allocator = std.testing.allocator;
    const local = Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });
    var querier = try IgmpQuerier.init(
        allocator,
        local,
        testConfig(2, 10_000, 1_000, 1),
        0,
    );
    try std.testing.expect(querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 0), querier.nextDeadline());

    const first_action = (try querier.advance(0)).?;
    defer allocator.free(first_action.message);
    try std.testing.expectEqual(ActionKind.general_query, first_action.kind);
    try std.testing.expect(igmp.checksumValid(first_action.message));
    var first_query = try igmp.decode(allocator, first_action.message, .{});
    defer first_query.deinit(allocator);
    switch (first_query) {
        .query_v3 => |query| {
            try std.testing.expectEqual(@as(u8, 10), query.max_response_code);
            try std.testing.expectEqual(@as(u3, 2), query.control.qrv);
            try std.testing.expectEqual(@as(u8, 10), query.qqic);
            try std.testing.expect(query.group_address.eql(
                Ipv4Address.unspecified(),
            ));
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(?u64, 2_500), querier.nextDeadline());
    try std.testing.expect((try querier.advance(2_499)) == null);
    {
        var second_action = (try querier.advance(2_500)).?;
        defer second_action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.general_query, second_action.kind);
    }
    try std.testing.expectEqual(@as(?u64, 12_500), querier.nextDeadline());

    try querier.onQuery(
        .{ .max_response_delay_ms = 1_000 },
        Ipv4Address.fromBytes(.{ 192, 0, 2, 3 }),
        3_000,
    );
    try std.testing.expect(querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 12_500), querier.nextDeadline());

    try querier.onQuery(
        .{ .max_response_delay_ms = 1_000 },
        Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
        3_000,
    );
    try std.testing.expect(!querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 23_500), querier.nextDeadline());
    try std.testing.expect((try querier.advance(23_499)) == null);
    {
        var action = (try querier.advance(23_500)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.general_query, action.kind);
    }
    try std.testing.expect(querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 26_000), querier.nextDeadline());
}

test "multicast_machine_mld_querier_uses_link_local_checksum_and_iid_election" {
    const allocator = std.testing.allocator;
    const local = Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 });
    var querier = try MldQuerier.init(
        allocator,
        local,
        testConfig(2, 10_000, 1_000, 3),
        0,
    );
    const first_action = (try querier.advance(0)).?;
    defer allocator.free(first_action.message);
    const pseudo: mld.PseudoHeader = .{
        .source = local,
        .destination = mld.all_nodes,
    };
    try std.testing.expect(try mld.checksumValid(
        allocator,
        first_action.message,
        pseudo,
    ));
    var query = try mld.decode(allocator, first_action.message, .{});
    defer query.deinit(allocator);
    switch (query) {
        .query_v2 => |value| {
            try std.testing.expectEqual(@as(u16, 1_000), value.maximum_response_code);
            try std.testing.expectEqual(@as(u3, 2), value.control.qrv);
            try std.testing.expectEqual(@as(u8, 10), value.qqic);
            try std.testing.expect(value.multicast_address.eql(Ipv6Address.zero()));
        },
        else => return error.TestUnexpectedResult,
    }

    try querier.onQuery(
        .{ .max_response_delay_ms = 1_000 },
        Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 }),
        1_000,
    );
    try std.testing.expect(!querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 21_500), querier.nextDeadline());

    try querier.onQuery(
        .{ .max_response_delay_ms = 1_000 },
        Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 3 }),
        2_000,
    );
    try std.testing.expect(!querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 21_500), querier.nextDeadline());
    {
        var action = (try querier.advance(21_500)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.general_query, action.kind);
    }
    try std.testing.expect(querier.isQuerier());
    try std.testing.expectEqual(@as(?u64, 24_000), querier.nextDeadline());
}

test "multicast_machine_validates_config_addresses_queries_and_limits" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        (Config{
            .robustness_variable = 0,
        }).validate(),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        (Config{
            .query_interval_ms = 1_000,
            .query_response_interval_ms = 1_000,
        }).validate(),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        (Config{
            .startup_query_count = 0,
        }).validate(),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        IgmpListener.init(
            allocator,
            Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
            testConfig(2, 10_000, 1_000, 1),
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        MldListener.init(
            allocator,
            Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
            testConfig(2, 10_000, 1_000, 1),
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        IgmpQuerier.init(
            allocator,
            Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
            testConfig(2, 10_000, 1_000, 1),
            0,
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        MldQuerier.init(
            allocator,
            Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
            testConfig(2, 10_000, 1_000, 1),
            0,
        ),
    );

    var igmp_listener = try IgmpListener.init(
        allocator,
        Ipv4Address.unspecified(),
        testConfig(1, 10_000, 1_000, 1),
    );
    defer igmp_listener.deinit();
    try std.testing.expectError(
        err.Error.InvalidParameter,
        igmp_listener.setFilter(igmp.all_systems, .exclude, &.{}, 0),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        igmp_listener.setFilter(
            Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }),
            .include,
            &.{},
            0,
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        igmp_listener.setFilter(
            Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
            .include,
            &.{Ipv4Address.fromBytes(.{ 239, 2, 2, 2 })},
            0,
        ),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        igmp_listener.onQuery(.{
            .group = null,
            .sources = &.{Ipv4Address.fromBytes(.{ 192, 0, 2, 1 })},
            .max_response_delay_ms = 1_000,
        }, 0),
    );

    var mld_listener = try MldListener.init(
        allocator,
        Ipv6Address.zero(),
        testConfig(1, 10_000, 1_000, 1),
    );
    defer mld_listener.deinit();
    try std.testing.expectError(
        err.Error.InvalidParameter,
        mld_listener.setFilter(mld.all_nodes, .exclude, &.{}, 0),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        mld_listener.setFilter(
            Ipv6Address.fromGroups(.{ 0xff01, 0, 0, 0, 0, 0, 0, 1 }),
            .exclude,
            &.{},
            0,
        ),
    );

    const limited_config: Config = .{
        .robustness_variable = 1,
        .query_interval_ms = 10_000,
        .query_response_interval_ms = 1_000,
        .limits = .{ .max_groups = 1 },
    };
    var limited = try IgmpListener.init(
        allocator,
        Ipv4Address.unspecified(),
        limited_config,
    );
    defer limited.deinit();
    {
        var action = (try limited.setFilter(
            Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
            .exclude,
            &.{},
            0,
        )).?;
        defer action.deinit(allocator);
    }
    try std.testing.expectError(
        err.Error.InvalidParameter,
        limited.setFilter(
            Ipv4Address.fromBytes(.{ 239, 1, 1, 2 }),
            .exclude,
            &.{},
            1,
        ),
    );
}
