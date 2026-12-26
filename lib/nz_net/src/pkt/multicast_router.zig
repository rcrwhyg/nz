//! IGMPv3 / MLDv2 路由器成员表与特定查询状态机。
//!
//! 实现 RFC 9776 §6.2-§6.6 / RFC 9777 §7.2-§7.6 的核心：
//! - INCLUDE(A) 与 EXCLUDE(X,Y) 路由器过滤状态；
//! - RFC 9776 Table 8/9 与 RFC 9777 Table 7/8 的当前状态/状态变更处理；
//! - Group Timer、Source Timer 与 EXCLUDE→INCLUDE 转换；
//! - Group Specific / Group-and-Source Specific Query 合并与重传；
//! - S flag 计时器同步和嵌入式 Querier 选举/周期 General Query。
//!
//! 模块为 sans-I/O：时间由调用方注入，不打开套接字、不读取系统时钟。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const membership = @import("multicast_membership.zig");
const machine = @import("multicast_machine.zig");

const RecordType = membership.RecordType;

pub const FilterMode = machine.FilterMode;
pub const Action = machine.Action;
pub const ActionKind = machine.ActionKind;
pub const Config = machine.Config;
pub const MachineLimits = machine.MachineLimits;

/// IGMPv3 路由器状态机。
pub const IgmpRouter = MulticastRouter(machine.IgmpAdapter);
/// MLDv2 路由器状态机。
pub const MldRouter = MulticastRouter(machine.MldAdapter);

fn MulticastRouter(comptime Adapter: type) type {
    const Address = Adapter.Address;
    const Event = Adapter.Event;
    const ReportMessage = Adapter.Report;
    const ReportRecord = Adapter.Record;
    const Querier = machine.MulticastQuerier(Adapter);

    const SourceState = struct {
        address: Address,
        deadline_ms: ?u64,
    };

    const PendingSourceQuery = struct {
        address: Address,
        remaining: u8,
    };

    const GroupEntry = struct {
        address: Address,
        mode: FilterMode = .include,
        filter_deadline_ms: ?u64 = null,
        sources: std.ArrayList(SourceState) = .empty,
        group_query_remaining: u8 = 0,
        source_queries: std.ArrayList(PendingSourceQuery) = .empty,
        query_deadline_ms: ?u64 = null,
        compat_mode: machine.CompatibilityVersion = Adapter.currentVersion(),
        older_v1_present_deadline_ms: ?u64 = null,
        older_v2_present_deadline_ms: ?u64 = null,

        fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            self.sources.deinit(allocator);
            self.source_queries.deinit(allocator);
        }
    };

    return struct {
        /// 单个源及其绝对计时器截止时间；null 表示 EXCLUDE 的 Y 列表（timer=0）。
        pub const SourceView = SourceState;

        /// 只读路由器组状态。
        pub const GroupView = struct {
            mode: FilterMode,
            filter_deadline_ms: ?u64,
            sources: []const SourceView,
            group_query_remaining: u8,
            pending_source_queries: usize,
            query_deadline_ms: ?u64,
            compat_mode: machine.CompatibilityVersion,
            older_v1_present_deadline_ms: ?u64,
            older_v2_present_deadline_ms: ?u64,
        };

        allocator: std.mem.Allocator,
        local_address: Address,
        config: Config,
        querier: Querier,
        groups: std.ArrayList(GroupEntry) = .empty,
        outgoing: std.ArrayList(Action) = .empty,
        outgoing_deadline_ms: ?u64 = null,
        warnings: machine.WarningQueue(Address),

        /// 初始化路由器状态机与嵌入 Querier。
        pub fn init(
            allocator: std.mem.Allocator,
            local_address: Address,
            config: Config,
            start_ms: u64,
        ) err.Error!@This() {
            const querier = try Querier.init(allocator, local_address, config, start_ms);
            return .{
                .allocator = allocator,
                .local_address = local_address,
                .config = config,
                .querier = querier,
                .warnings = machine.WarningQueue(Address).init(allocator, config),
            };
        }

        /// 释放成员表、待发送动作与 Querier 状态。
        pub fn deinit(self: *@This()) void {
            for (self.outgoing.items) |*action| action.deinit(self.allocator);
            self.outgoing.deinit(self.allocator);
            for (self.groups.items) |*entry| entry.deinit(self.allocator);
            self.groups.deinit(self.allocator);
            self.warnings.deinit();
        }

        /// 本地路由器地址。
        pub fn localAddress(self: *const @This()) Address {
            return self.local_address;
        }

        /// 当前是否处于 Querier 状态。
        pub fn isQuerier(self: *const @This()) bool {
            return self.querier.isQuerier();
        }

        /// 当前组记录数量。
        pub fn groupCount(self: *const @This()) usize {
            return self.groups.items.len;
        }

        /// 尚未被 `advance` 取走的动作数量。
        pub fn pendingActionCount(self: *const @This()) usize {
            return self.outgoing.items.len;
        }

        /// 取下一条结构化警告；没有时返回 null。
        pub fn nextWarning(self: *@This()) ?machine.Warning(Address) {
            return self.warnings.next();
        }

        /// 尚未取走的结构化警告数量。
        pub fn pendingWarningCount(self: *const @This()) usize {
            return self.warnings.pendingCount();
        }

        /// 因警告队列达到限额而丢弃的警告数量。
        pub fn droppedWarningCount(self: *const @This()) u64 {
            return self.warnings.dropped;
        }

        /// 查询路由器组记录。
        pub fn groupView(
            self: *const @This(),
            group: Address,
        ) ?GroupView {
            const index = self.findGroupIndex(group) orelse return null;
            const entry = &self.groups.items[index];
            return .{
                .mode = entry.mode,
                .filter_deadline_ms = entry.filter_deadline_ms,
                .sources = entry.sources.items,
                .group_query_remaining = entry.group_query_remaining,
                .pending_source_queries = activePendingSourceQueries(entry),
                .query_deadline_ms = entry.query_deadline_ms,
                .compat_mode = entry.compat_mode,
                .older_v1_present_deadline_ms = entry.older_v1_present_deadline_ms,
                .older_v2_present_deadline_ms = entry.older_v2_present_deadline_ms,
            };
        }

        /// 下一次计时器/待发送动作的绝对截止时间。
        pub fn nextDeadline(self: *const @This()) ?u64 {
            var best: ?u64 = if (self.outgoing.items.len == 0)
                null
            else
                self.outgoing_deadline_ms;
            best = minDeadline(best, self.querier.nextDeadline());
            for (self.groups.items) |*entry| {
                best = minDeadline(best, entry.filter_deadline_ms);
                best = minDeadline(best, entry.query_deadline_ms);
                best = minDeadline(best, entry.older_v1_present_deadline_ms);
                best = minDeadline(best, entry.older_v2_present_deadline_ms);
                for (entry.sources.items) |source| {
                    best = minDeadline(best, source.deadline_ms);
                }
            }
            return best;
        }

        /// 处理接收到的 Query。
        ///
        /// General Query 仅参与 Querier 选举；S flag 为 0 的特定查询按下限
        /// LMQT/LLQT 更新对应 Group Timer 或 Source Timer。
        pub fn onQuery(
            self: *@This(),
            query: Event,
            source_address: Address,
            now_ms: u64,
        ) err.Error!void {
            try self.querier.onQuery(query, source_address, now_ms);
            if (self.config.querier_version) |configured| {
                if (configured != Adapter.currentVersion()) {
                    self.warnings.record(
                        .newer_version_query,
                        query.group,
                        now_ms,
                    );
                }
            }
            const group = query.group orelse return;
            if (query.suppress_router_processing) return;
            const index = self.findGroupIndex(group) orelse return;
            const entry = &self.groups.items[index];
            const lmqt_deadline = now_ms +| self.config.lastMemberQueryTimeMs();

            if (query.sources.len == 0) {
                if (entry.mode == .exclude) {
                    if (entry.filter_deadline_ms) |deadline| {
                        entry.filter_deadline_ms = @min(deadline, lmqt_deadline);
                    }
                }
                return;
            }
            for (query.sources) |source| {
                const source_index = self.findSourceIndex(entry, source) orelse continue;
                if (entry.sources.items[source_index].deadline_ms) |deadline| {
                    entry.sources.items[source_index].deadline_ms = @min(
                        deadline,
                        lmqt_deadline,
                    );
                }
            }
        }

        /// 处理旧版 Query；General Query 参与选举，特定查询按兼容模式同步计时器。
        pub fn onLegacyQuery(
            self: *@This(),
            query: Adapter.LegacyQuery,
            source_address: Address,
            now_ms: u64,
        ) err.Error!void {
            if (!Adapter.isValidQuerierSource(source_address)) {
                return err.Error.InvalidParameter;
            }
            if (query.group) |group| {
                if (!Adapter.isValidGroup(group)) {
                    return err.Error.InvalidParameter;
                }
            }
            if (!self.config.compatibility_mode_enabled) {
                self.warnings.record(
                    .compatibility_mode_disabled,
                    query.group,
                    now_ms,
                );
                return;
            }
            try self.querier.onLegacyQuery(query, source_address, now_ms);
            const group = query.group orelse {
                const configured = self.config.querier_version orelse
                    Adapter.currentVersion();
                if (compatibilityVersionOrder(query.version) <
                    compatibilityVersionOrder(configured))
                {
                    self.warnings.record(.older_version_query, null, now_ms);
                } else if (compatibilityVersionOrder(query.version) >
                    compatibilityVersionOrder(configured))
                {
                    self.warnings.record(.newer_version_query, null, now_ms);
                }
                return;
            };
            if (Adapter.isSsmGroup(self.config, group)) {
                self.warnings.record(.ssm_legacy_query, group, now_ms);
            }
            const index = self.findGroupIndex(group) orelse return;
            const entry = &self.groups.items[index];
            if (entry.compat_mode != query.version) return;
            if (entry.mode != .exclude or entry.filter_deadline_ms == null) return;
            const count = self.config.effectiveLastMemberQueryCount();
            const legacy_lmqt = now_ms +|
                query.max_response_delay_ms * @as(u64, count);
            entry.filter_deadline_ms = @min(
                entry.filter_deadline_ms.?,
                legacy_lmqt,
            );
        }

        /// 处理一条已解码的 v3/v2 Report。
        ///
        /// 可能立即生成特定查询动作，调用方随后通过 `advance` 逐条取出。
        pub fn onReport(
            self: *@This(),
            report: ReportMessage,
            now_ms: u64,
        ) err.Error!void {
            if (Adapter.legacyReportEvent(report)) |legacy| {
                if (!Adapter.isValidGroup(legacy.group)) {
                    return err.Error.InvalidParameter;
                }
                if (!self.config.compatibility_mode_enabled) {
                    self.warnings.record(
                        .compatibility_mode_disabled,
                        legacy.group,
                        now_ms,
                    );
                    return;
                }
                if (Adapter.isSsmGroup(self.config, legacy.group)) {
                    self.warnings.record(
                        .ssm_legacy_message,
                        legacy.group,
                        now_ms,
                    );
                    return;
                }
                try self.applyLegacyReport(legacy, now_ms);
                return;
            }
            const count = Adapter.reportRecordCount(report);
            var index: usize = 0;
            while (index < count) : (index += 1) {
                const record = Adapter.reportRecordAt(report, index) orelse continue;
                try self.applyReportRecord(record, now_ms);
            }
        }

        /// 推进时间并返回下一条发送动作。
        ///
        /// 同刻优先级：已排队动作 → 成员/源计时器过期 → 特定查询重传 →
        /// Querier General Query。
        pub fn advance(
            self: *@This(),
            now_ms: u64,
        ) err.Error!?Action {
            if (self.outgoing.items.len != 0) return self.popOutgoing();

            while (true) {
                self.expireGroupCompatibilityTimers(now_ms);
                self.expireMembershipTimers(now_ms);
                if (self.outgoing.items.len != 0) return self.popOutgoing();

                if (self.findDueSpecificQueryGroup(now_ms)) |index| {
                    try self.emitSpecificQueries(&self.groups.items[index], now_ms);
                    if (self.outgoing.items.len != 0) return self.popOutgoing();
                    continue;
                }

                if (self.querier.nextDeadline()) |deadline| {
                    if (deadline <= now_ms) {
                        if (try self.querier.advance(now_ms)) |action| {
                            return action;
                        }
                    }
                }
                return null;
            }
        }

        fn applyReportRecord(
            self: *@This(),
            record: ReportRecord,
            now_ms: u64,
        ) err.Error!void {
            return self.applyReportRecordInternal(record, now_ms, false);
        }

        fn applyLegacyReport(
            self: *@This(),
            legacy: Adapter.LegacyReport,
            now_ms: u64,
        ) err.Error!void {
            if (!Adapter.isValidGroup(legacy.group)) {
                return err.Error.InvalidParameter;
            }

            if (legacy.kind == .report) {
                const index = try self.getOrCreateGroup(legacy.group);
                const entry = &self.groups.items[index];
                refreshGroupCompatibility(entry, now_ms);
                const interval = self.config.olderHostPresentIntervalMs();
                switch (legacy.version) {
                    .v1 => entry.older_v1_present_deadline_ms = now_ms +| interval,
                    .v2 => entry.older_v2_present_deadline_ms = now_ms +| interval,
                    .v3 => return err.Error.InvalidParameter,
                }
                refreshGroupCompatibility(entry, now_ms);
                try self.applyReportRecordInternal(.{
                    .record_type = .mode_is_exclude,
                    .multicast_address = legacy.group,
                    .sources = &.{},
                }, now_ms, true);
                return;
            }

            const index = self.findGroupIndex(legacy.group) orelse return;
            const entry = &self.groups.items[index];
            refreshGroupCompatibility(entry, now_ms);
            if (!Adapter.legacyLeaveAllowed(
                entry.compat_mode,
                legacy.version,
            )) return;
            try self.applyReportRecordInternal(.{
                .record_type = .change_to_include_mode,
                .multicast_address = legacy.group,
                .sources = &.{},
            }, now_ms, true);
        }

        fn applyReportRecordInternal(
            self: *@This(),
            record: ReportRecord,
            now_ms: u64,
            bypass_compatibility: bool,
        ) err.Error!void {
            switch (record.record_type) {
                .mode_is_include,
                .mode_is_exclude,
                .change_to_include_mode,
                .change_to_exclude_mode,
                .allow_new_sources,
                .block_old_sources,
                => {},
                .other => return,
            }
            if (!Adapter.isValidGroup(record.multicast_address)) {
                return err.Error.InvalidParameter;
            }
            if (Adapter.isSsmGroup(self.config, record.multicast_address) and
                (record.record_type == .mode_is_exclude or
                    record.record_type == .change_to_exclude_mode))
            {
                self.warnings.record(
                    .ssm_exclude_record,
                    record.multicast_address,
                    now_ms,
                );
                return;
            }
            const compatibility = if (self.findGroupIndex(
                record.multicast_address,
            )) |index|
                self.groups.items[index].compat_mode
            else
                Adapter.currentVersion();
            const disposition = if (bypass_compatibility)
                machine.RecordDisposition.process
            else
                Adapter.compatibilityRecordDisposition(
                    compatibility,
                    record.record_type,
                );
            if (disposition == .ignore) return;

            var sources = if (disposition == .clear_sources)
                @as(std.ArrayList(Address), .empty)
            else
                try self.normalizeSources(record.sources);
            defer sources.deinit(self.allocator);
            const group = record.multicast_address;
            const gmi_deadline = now_ms +| self.config.groupMembershipIntervalMs();

            switch (record.record_type) {
                .mode_is_include => {
                    const index = try self.getOrCreateGroup(group);
                    const entry = &self.groups.items[index];
                    for (sources.items) |source| {
                        try self.setSourceDeadline(entry, source, gmi_deadline);
                    }
                },
                .mode_is_exclude => {
                    const index = try self.getOrCreateGroup(group);
                    const entry = &self.groups.items[index];
                    var replacement: std.ArrayList(SourceState) = .empty;
                    defer replacement.deinit(self.allocator);
                    if (entry.mode == .include) {
                        for (entry.sources.items) |source| {
                            if (addressListContains(sources.items, source.address)) {
                                try self.appendSourceState(
                                    &replacement,
                                    source.address,
                                    source.deadline_ms,
                                );
                            }
                        }
                        for (sources.items) |source| {
                            if (self.findSourceIndex(entry, source) == null) {
                                try self.appendSourceState(
                                    &replacement,
                                    source,
                                    null,
                                );
                            }
                        }
                    } else {
                        for (sources.items) |source| {
                            const deadline = if (self.findSourceIndex(entry, source)) |source_index|
                                entry.sources.items[source_index].deadline_ms
                            else
                                gmi_deadline;
                            try self.appendSourceState(
                                &replacement,
                                source,
                                deadline,
                            );
                        }
                    }
                    sortSourceStates(replacement.items);
                    self.replaceSources(entry, &replacement);
                    entry.mode = .exclude;
                    entry.filter_deadline_ms = gmi_deadline;
                },
                .allow_new_sources => {
                    const index = try self.getOrCreateGroup(group);
                    const entry = &self.groups.items[index];
                    for (sources.items) |source| {
                        try self.setSourceDeadline(entry, source, gmi_deadline);
                    }
                },
                .block_old_sources => {
                    const index = self.findGroupIndex(group) orelse return;
                    const entry = &self.groups.items[index];
                    var query_sources: std.ArrayList(Address) = .empty;
                    defer query_sources.deinit(self.allocator);
                    if (entry.mode == .include) {
                        for (entry.sources.items) |source| {
                            if (addressListContains(sources.items, source.address)) {
                                try query_sources.append(self.allocator, source.address);
                            }
                        }
                    } else {
                        const old_filter = entry.filter_deadline_ms;
                        for (sources.items) |source| {
                            if (self.findSourceIndex(entry, source)) |source_index| {
                                if (entry.sources.items[source_index].deadline_ms != null) {
                                    try query_sources.append(self.allocator, source);
                                }
                            } else {
                                try query_sources.append(self.allocator, source);
                            }
                        }
                        for (sources.items) |source| {
                            if (self.findSourceIndex(entry, source) == null) {
                                try self.setSourceDeadline(entry, source, old_filter);
                            }
                        }
                    }
                    _ = try self.scheduleQueries(
                        entry,
                        false,
                        query_sources.items,
                        now_ms,
                    );
                },
                .change_to_exclude_mode => {
                    const index = try self.getOrCreateGroup(group);
                    const entry = &self.groups.items[index];
                    const old_filter = entry.filter_deadline_ms;
                    const old_mode = entry.mode;
                    var replacement: std.ArrayList(SourceState) = .empty;
                    defer replacement.deinit(self.allocator);
                    var query_sources: std.ArrayList(Address) = .empty;
                    defer query_sources.deinit(self.allocator);

                    if (old_mode == .include) {
                        for (sources.items) |source| {
                            if (self.findSourceIndex(entry, source)) |source_index| {
                                const old = entry.sources.items[source_index];
                                try self.appendSourceState(
                                    &replacement,
                                    source,
                                    old.deadline_ms,
                                );
                                try query_sources.append(self.allocator, source);
                            } else {
                                try self.appendSourceState(
                                    &replacement,
                                    source,
                                    null,
                                );
                            }
                        }
                    } else {
                        for (sources.items) |source| {
                            if (self.findSourceIndex(entry, source)) |source_index| {
                                const old = entry.sources.items[source_index];
                                try self.appendSourceState(
                                    &replacement,
                                    source,
                                    old.deadline_ms,
                                );
                                if (old.deadline_ms != null) {
                                    try query_sources.append(self.allocator, source);
                                }
                            } else {
                                try self.appendSourceState(
                                    &replacement,
                                    source,
                                    old_filter,
                                );
                                try query_sources.append(self.allocator, source);
                            }
                        }
                    }
                    sortSourceStates(replacement.items);
                    self.replaceSources(entry, &replacement);
                    entry.mode = .exclude;
                    entry.filter_deadline_ms = gmi_deadline;
                    _ = try self.scheduleQueries(
                        entry,
                        false,
                        query_sources.items,
                        now_ms,
                    );
                },
                .change_to_include_mode => {
                    const index = try self.getOrCreateGroup(group);
                    const entry = &self.groups.items[index];
                    const old_mode = entry.mode;
                    var query_sources: std.ArrayList(Address) = .empty;
                    defer query_sources.deinit(self.allocator);

                    if (old_mode == .include) {
                        for (entry.sources.items) |source| {
                            if (!addressListContains(sources.items, source.address)) {
                                try query_sources.append(self.allocator, source.address);
                            }
                        }
                        for (sources.items) |source| {
                            try self.setSourceDeadline(entry, source, gmi_deadline);
                        }
                    } else {
                        for (entry.sources.items) |source| {
                            if (source.deadline_ms != null and
                                !addressListContains(sources.items, source.address))
                            {
                                try query_sources.append(self.allocator, source.address);
                            }
                        }
                        for (sources.items) |source| {
                            try self.setSourceDeadline(entry, source, gmi_deadline);
                        }
                    }
                    _ = try self.scheduleQueries(
                        entry,
                        old_mode == .exclude,
                        query_sources.items,
                        now_ms,
                    );
                },
                .other => {},
            }

            if (self.findGroupIndex(group)) |index| {
                if (self.groups.items[index].mode == .include and
                    self.groups.items[index].sources.items.len == 0)
                {
                    self.removeGroupAt(index);
                }
            }
        }

        fn scheduleQueries(
            self: *@This(),
            entry: *GroupEntry,
            group_query: bool,
            query_sources: []const Address,
            now_ms: u64,
        ) err.Error!bool {
            var scheduled = false;
            const lmqt_deadline = now_ms +| self.config.lastMemberQueryTimeMs();
            if (group_query) {
                entry.group_query_remaining =
                    self.config.effectiveLastMemberQueryCount();
                if (entry.filter_deadline_ms) |deadline| {
                    entry.filter_deadline_ms = @min(deadline, lmqt_deadline);
                } else {
                    entry.filter_deadline_ms = lmqt_deadline;
                }
                scheduled = true;
            }
            if (try self.scheduleSourceQueries(
                entry,
                query_sources,
                lmqt_deadline,
            )) scheduled = true;
            if (!scheduled) return false;
            try self.emitSpecificQueries(entry, now_ms);
            return true;
        }

        fn scheduleSourceQueries(
            self: *@This(),
            entry: *GroupEntry,
            query_sources: []const Address,
            lmqt_deadline: u64,
        ) err.Error!bool {
            var new_entries: usize = 0;
            for (query_sources) |source| {
                const source_index = self.findSourceIndex(entry, source) orelse continue;
                const deadline = entry.sources.items[source_index].deadline_ms orelse continue;
                if (deadline <= lmqt_deadline) continue;
                if (findPendingIndex(entry.source_queries.items, source) == null) {
                    new_entries += 1;
                }
            }
            if (activePendingSourceQueries(entry) + new_entries >
                self.config.limits.max_pending_source_counters)
            {
                return err.Error.InvalidParameter;
            }

            var scheduled = false;
            const count = self.config.effectiveLastMemberQueryCount();
            for (query_sources) |source| {
                const source_index = self.findSourceIndex(entry, source) orelse continue;
                const deadline = entry.sources.items[source_index].deadline_ms orelse continue;
                if (deadline <= lmqt_deadline) continue;
                entry.sources.items[source_index].deadline_ms = lmqt_deadline;
                if (findPendingIndex(
                    entry.source_queries.items,
                    source,
                )) |pending_index| {
                    entry.source_queries.items[pending_index].remaining = count;
                } else {
                    entry.source_queries.append(
                        self.allocator,
                        .{ .address = source, .remaining = count },
                    ) catch return err.Error.OutOfMemory;
                }
                scheduled = true;
            }
            sortPendingQueries(entry.source_queries.items);
            return scheduled;
        }

        fn emitSpecificQueries(
            self: *@This(),
            entry: *GroupEntry,
            now_ms: u64,
        ) err.Error!void {
            if (entry.group_query_remaining == 0 and activePendingSourceQueries(entry) == 0) {
                entry.query_deadline_ms = null;
                return;
            }

            const lmqt_deadline = now_ms +| self.config.lastMemberQueryTimeMs();
            const lmqi_ms = self.config.last_member_query_interval_ms;
            const query_version = Adapter.specificQueryVersion(entry.compat_mode);
            var built: [3]Action = undefined;
            var built_len: usize = 0;
            errdefer {
                for (built[0..built_len]) |*action| action.deinit(self.allocator);
            }

            var group_query_sent = false;
            if (entry.group_query_remaining != 0) {
                const suppress = entry.mode == .exclude and
                    entry.filter_deadline_ms != null and
                    entry.filter_deadline_ms.? > lmqt_deadline;
                const message = try Adapter.encodeSpecificQuery(
                    self.allocator,
                    self.local_address,
                    self.config,
                    query_version,
                    entry.address,
                    &.{},
                    lmqi_ms,
                    suppress,
                );
                built[built_len] = .{
                    .kind = .specific_query,
                    .message = message,
                };
                built_len += 1;
                group_query_sent = true;
            }

            var hot_sources: std.ArrayList(Address) = .empty;
            defer hot_sources.deinit(self.allocator);
            var cold_sources: std.ArrayList(Address) = .empty;
            defer cold_sources.deinit(self.allocator);
            for (entry.source_queries.items) |pending| {
                if (pending.remaining == 0) continue;
                var hot = false;
                if (self.findSourceIndex(entry, pending.address)) |source_index| {
                    if (entry.sources.items[source_index].deadline_ms) |deadline| {
                        hot = deadline > lmqt_deadline;
                    }
                }
                if (hot) {
                    hot_sources.append(
                        self.allocator,
                        pending.address,
                    ) catch return err.Error.OutOfMemory;
                } else {
                    cold_sources.append(
                        self.allocator,
                        pending.address,
                    ) catch return err.Error.OutOfMemory;
                }
            }

            if (hot_sources.items.len != 0) {
                const message = try Adapter.encodeSpecificQuery(
                    self.allocator,
                    self.local_address,
                    self.config,
                    query_version,
                    entry.address,
                    hot_sources.items,
                    lmqi_ms,
                    true,
                );
                built[built_len] = .{
                    .kind = .specific_query,
                    .message = message,
                };
                built_len += 1;
            }
            if (cold_sources.items.len != 0) {
                const message = try Adapter.encodeSpecificQuery(
                    self.allocator,
                    self.local_address,
                    self.config,
                    query_version,
                    entry.address,
                    cold_sources.items,
                    lmqi_ms,
                    false,
                );
                built[built_len] = .{
                    .kind = .specific_query,
                    .message = message,
                };
                built_len += 1;
            }

            if (built_len == 0) {
                entry.query_deadline_ms = null;
                return;
            }

            self.outgoing.ensureUnusedCapacity(
                self.allocator,
                built_len,
            ) catch return err.Error.OutOfMemory;
            const was_empty = self.outgoing.items.len == 0;
            for (built[0..built_len]) |action| {
                self.outgoing.appendAssumeCapacity(action);
            }
            built_len = 0;
            if (was_empty) self.outgoing_deadline_ms = now_ms;

            if (group_query_sent) entry.group_query_remaining -= 1;
            for (entry.source_queries.items) |*pending| {
                if (pending.remaining != 0) pending.remaining -= 1;
            }
            compactPendingQueries(&entry.source_queries);
            if (entry.group_query_remaining != 0 or
                activePendingSourceQueries(entry) != 0)
            {
                entry.query_deadline_ms = now_ms +| lmqi_ms;
            } else {
                entry.query_deadline_ms = null;
            }
        }

        fn refreshGroupCompatibility(
            entry: *GroupEntry,
            now_ms: u64,
        ) void {
            if (entry.older_v1_present_deadline_ms) |deadline| {
                if (deadline <= now_ms) entry.older_v1_present_deadline_ms = null;
            }
            if (entry.older_v2_present_deadline_ms) |deadline| {
                if (deadline <= now_ms) entry.older_v2_present_deadline_ms = null;
            }
            entry.compat_mode = Adapter.compatibilityModeFromDeadlines(
                entry.older_v1_present_deadline_ms,
                entry.older_v2_present_deadline_ms,
                now_ms,
            );
        }

        fn expireGroupCompatibilityTimers(
            self: *@This(),
            now_ms: u64,
        ) void {
            for (self.groups.items) |*entry| {
                refreshGroupCompatibility(entry, now_ms);
            }
        }

        fn expireMembershipTimers(
            self: *@This(),
            now_ms: u64,
        ) void {
            var index: usize = 0;
            while (index < self.groups.items.len) {
                const entry = &self.groups.items[index];
                if (entry.mode == .include) {
                    var source_index: usize = 0;
                    while (source_index < entry.sources.items.len) {
                        const deadline = entry.sources.items[source_index].deadline_ms;
                        if (deadline == null or deadline.? <= now_ms) {
                            _ = entry.sources.orderedRemove(source_index);
                        } else {
                            source_index += 1;
                        }
                    }
                    if (entry.sources.items.len == 0) {
                        self.removeGroupAt(index);
                        continue;
                    }
                } else {
                    for (entry.sources.items) |*source| {
                        if (source.deadline_ms) |deadline| {
                            if (deadline <= now_ms) source.deadline_ms = null;
                        }
                    }
                    const filter_expired = if (entry.filter_deadline_ms) |deadline|
                        deadline <= now_ms
                    else
                        true;
                    if (filter_expired) {
                        var source_index: usize = 0;
                        while (source_index < entry.sources.items.len) {
                            if (entry.sources.items[source_index].deadline_ms == null) {
                                _ = entry.sources.orderedRemove(source_index);
                            } else {
                                source_index += 1;
                            }
                        }
                        entry.mode = .include;
                        entry.filter_deadline_ms = null;
                        if (entry.sources.items.len == 0) {
                            self.removeGroupAt(index);
                            continue;
                        }
                    }
                }
                index += 1;
            }
        }

        fn findDueSpecificQueryGroup(
            self: *const @This(),
            now_ms: u64,
        ) ?usize {
            for (self.groups.items, 0..) |*entry, index| {
                if (entry.query_deadline_ms) |deadline| {
                    if (deadline <= now_ms) return index;
                }
            }
            return null;
        }

        fn popOutgoing(self: *@This()) Action {
            const action = self.outgoing.orderedRemove(0);
            if (self.outgoing.items.len == 0) self.outgoing_deadline_ms = null;
            return action;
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

        fn getOrCreateGroup(
            self: *@This(),
            group: Address,
        ) err.Error!usize {
            if (self.findGroupIndex(group)) |index| return index;
            if (self.groups.items.len >= self.config.limits.max_groups) {
                return err.Error.InvalidParameter;
            }
            self.groups.append(
                self.allocator,
                .{ .address = group },
            ) catch return err.Error.OutOfMemory;
            return self.groups.items.len - 1;
        }

        fn removeGroupAt(self: *@This(), index: usize) void {
            var removed = self.groups.orderedRemove(index);
            removed.deinit(self.allocator);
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
            for (raw) |source| {
                if (!Adapter.isValidSource(source)) return err.Error.InvalidParameter;
                list.append(self.allocator, source) catch {
                    return err.Error.OutOfMemory;
                };
            }
            sortAddresses(list.items);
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

        fn appendSourceState(
            self: *@This(),
            target: *std.ArrayList(SourceState),
            address: Address,
            deadline_ms: ?u64,
        ) err.Error!void {
            if (target.items.len >= self.config.limits.max_sources_per_group) {
                return err.Error.InvalidParameter;
            }
            target.append(
                self.allocator,
                .{ .address = address, .deadline_ms = deadline_ms },
            ) catch return err.Error.OutOfMemory;
        }

        fn replaceSources(
            self: *@This(),
            entry: *GroupEntry,
            replacement: *std.ArrayList(SourceState),
        ) void {
            entry.sources.deinit(self.allocator);
            entry.sources = replacement.*;
            replacement.* = .empty;
        }

        fn findSourceIndex(
            self: *const @This(),
            entry: *const GroupEntry,
            address: Address,
        ) ?usize {
            _ = self;
            var low: usize = 0;
            var high: usize = entry.sources.items.len;
            while (low < high) {
                const middle = low + (high - low) / 2;
                if (Adapter.equal(entry.sources.items[middle].address, address)) {
                    return middle;
                }
                if (Adapter.orderLess(entry.sources.items[middle].address, address)) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            return null;
        }

        fn setSourceDeadline(
            self: *@This(),
            entry: *GroupEntry,
            address: Address,
            deadline_ms: ?u64,
        ) err.Error!void {
            var low: usize = 0;
            var high: usize = entry.sources.items.len;
            while (low < high) {
                const middle = low + (high - low) / 2;
                const ordering: Ordering = if (Adapter.equal(
                    entry.sources.items[middle].address,
                    address,
                ))
                    .equal
                else if (Adapter.orderLess(
                    entry.sources.items[middle].address,
                    address,
                ))
                    .less
                else
                    .greater;
                switch (ordering) {
                    .equal => {
                        entry.sources.items[middle].deadline_ms = deadline_ms;
                        return;
                    },
                    .less => low = middle + 1,
                    .greater => high = middle,
                }
            }
            if (entry.sources.items.len >= self.config.limits.max_sources_per_group) {
                return err.Error.InvalidParameter;
            }
            entry.sources.insert(
                self.allocator,
                low,
                .{ .address = address, .deadline_ms = deadline_ms },
            ) catch return err.Error.OutOfMemory;
        }

        fn sortSourceStates(items: []SourceState) void {
            std.mem.sort(SourceState, items, {}, struct {
                fn lessThan(_: void, a: SourceState, b: SourceState) bool {
                    return Adapter.orderLess(a.address, b.address);
                }
            }.lessThan);
        }

        fn sortAddresses(items: []Address) void {
            std.mem.sort(Address, items, {}, struct {
                fn lessThan(_: void, a: Address, b: Address) bool {
                    return Adapter.orderLess(a, b);
                }
            }.lessThan);
        }

        fn sortPendingQueries(items: []PendingSourceQuery) void {
            std.mem.sort(PendingSourceQuery, items, {}, struct {
                fn lessThan(
                    _: void,
                    a: PendingSourceQuery,
                    b: PendingSourceQuery,
                ) bool {
                    return Adapter.orderLess(a.address, b.address);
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

        fn findPendingIndex(
            items: []const PendingSourceQuery,
            address: Address,
        ) ?usize {
            for (items, 0..) |pending, index| {
                if (Adapter.equal(pending.address, address)) return index;
            }
            return null;
        }

        fn activePendingSourceQueries(entry: *const GroupEntry) usize {
            var count: usize = 0;
            for (entry.source_queries.items) |pending| {
                if (pending.remaining != 0) count += 1;
            }
            return count;
        }

        fn compactPendingQueries(
            list: *std.ArrayList(PendingSourceQuery),
        ) void {
            var output: usize = 0;
            for (list.items) |pending| {
                if (pending.remaining == 0) continue;
                list.items[output] = pending;
                output += 1;
            }
            list.items.len = output;
        }
    };
}

const Ordering = enum { less, equal, greater };

fn compatibilityVersionOrder(version: machine.CompatibilityVersion) u2 {
    return switch (version) {
        .v1 => 1,
        .v2 => 2,
        .v3 => 3,
    };
}

fn minDeadline(a: ?u64, b: ?u64) ?u64 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

fn routerTestConfig(robustness: u8) Config {
    return .{
        .robustness_variable = robustness,
        .query_interval_ms = 100_000,
        .query_response_interval_ms = 1_000,
        .last_member_query_interval_ms = 1_000,
        .unsolicited_report_interval_ms = 1_000,
        .random_seed = 17,
    };
}

fn encodeIgmpRouterReportForTest(
    allocator: std.mem.Allocator,
    group: Ip.Ipv4Address,
    record_type: RecordType,
    sources: []const Ip.Ipv4Address,
) err.Error![]u8 {
    const records = [_]igmp.GroupRecord{.{
        .record_type = record_type,
        .multicast_address = group,
        .sources = sources,
    }};
    return igmp.encode(allocator, .{ .report_v3 = .{
        .records = &records,
    } }, .{});
}

const igmp = @import("igmp.zig");
const mld = @import("mld.zig");
const Ip = ip;

fn applyIgmpRouterReportForTest(
    router: *IgmpRouter,
    allocator: std.mem.Allocator,
    group: Ip.Ipv4Address,
    record_type: RecordType,
    sources: []const Ip.Ipv4Address,
    now_ms: u64,
) err.Error!void {
    const wire = try encodeIgmpRouterReportForTest(
        allocator,
        group,
        record_type,
        sources,
    );
    defer allocator.free(wire);
    var decoded = try igmp.decode(allocator, wire, .{});
    defer decoded.deinit(allocator);
    try router.onReport(decoded, now_ms);
}

fn applyIgmpRouterMessageForTest(
    router: *IgmpRouter,
    allocator: std.mem.Allocator,
    message: igmp.Message,
    now_ms: u64,
) err.Error!void {
    const wire = try igmp.encode(allocator, message, .{});
    defer allocator.free(wire);
    var decoded = try igmp.decode(allocator, wire, .{});
    defer decoded.deinit(allocator);
    try router.onReport(decoded, now_ms);
}

fn applyMldRouterReportForTest(
    router: *MldRouter,
    allocator: std.mem.Allocator,
    host_source: Ip.Ipv6Address,
    group: Ip.Ipv6Address,
    record_type: RecordType,
    sources: []const Ip.Ipv6Address,
    now_ms: u64,
) err.Error!void {
    const records = [_]mld.AddressRecord{.{
        .record_type = record_type,
        .multicast_address = group,
        .sources = sources,
    }};
    const wire = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .report_v2 = .{ .records = &records } },
        .{
            .source = host_source,
            .destination = mld.all_mldv2_routers,
        },
        .{},
    );
    defer allocator.free(wire);
    var decoded = try mld.decode(allocator, wire, .{});
    defer decoded.deinit(allocator);
    try router.onReport(decoded, now_ms);
}

fn applyMldRouterMessageForTest(
    router: *MldRouter,
    allocator: std.mem.Allocator,
    host_source: Ip.Ipv6Address,
    destination: Ip.Ipv6Address,
    message: mld.Message,
    now_ms: u64,
) err.Error!void {
    const wire = try mld.encodeWithIpv6Pseudo(
        allocator,
        message,
        .{
            .source = host_source,
            .destination = destination,
        },
        .{},
    );
    defer allocator.free(wire);
    var decoded = try mld.decode(allocator, wire, .{});
    defer decoded.deinit(allocator);
    try router.onReport(decoded, now_ms);
}

fn findRouterSourceForTest(
    view: anytype,
    address: anytype,
) ?@TypeOf(view.sources[0]) {
    for (view.sources) |source| {
        if (source.address.eql(address)) return source;
    }
    return null;
}

fn consumeInitialIgmpGeneralQuery(
    router: *IgmpRouter,
    allocator: std.mem.Allocator,
) !void {
    var action = (try router.advance(0)).?;
    defer action.deinit(allocator);
    try std.testing.expectEqual(ActionKind.general_query, action.kind);
}

fn consumeInitialMldGeneralQuery(
    router: *MldRouter,
    allocator: std.mem.Allocator,
) !void {
    var action = (try router.advance(0)).?;
    defer action.deinit(allocator);
    try std.testing.expectEqual(ActionKind.general_query, action.kind);
}

fn encodeIgmpSpecificQueryForTest(
    allocator: std.mem.Allocator,
    group: Ip.Ipv4Address,
    sources: []const Ip.Ipv4Address,
    suppress: bool,
) err.Error![]u8 {
    return igmp.encode(allocator, .{ .query_v3 = .{
        .max_response_code = 10,
        .group_address = group,
        .control = .{ .suppress_router_processing = suppress },
        .sources = sources,
    } }, .{});
}

test "multicast_router_igmp_table8_current_state_and_source_timers" {
    const allocator = std.testing.allocator;
    const group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const source_1 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });
    const source_3 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 3 });
    const source_4 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 4 });

    var router = try IgmpRouter.init(
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_1},
        0,
    );
    var view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.include, view.mode);
    try std.testing.expectEqual(
        @as(?u64, 202_000),
        findRouterSourceForTest(view, source_1).?.deadline_ms,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_2},
        1_000,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        @as(?u64, 202_000),
        findRouterSourceForTest(view, source_1).?.deadline_ms,
    );
    try std.testing.expectEqual(
        @as(?u64, 203_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_exclude,
        &.{ source_2, source_3 },
        2_000,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.exclude, view.mode);
    try std.testing.expectEqual(@as(?u64, 204_000), view.filter_deadline_ms);
    try std.testing.expect(findRouterSourceForTest(view, source_1) == null);
    try std.testing.expectEqual(
        @as(?u64, 203_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );
    try std.testing.expect(
        findRouterSourceForTest(view, source_3).?.deadline_ms == null,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_2},
        3_000,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.exclude, view.mode);
    try std.testing.expectEqual(@as(?u64, 204_000), view.filter_deadline_ms);
    try std.testing.expectEqual(
        @as(?u64, 205_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_exclude,
        &.{ source_2, source_4 },
        4_000,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.exclude, view.mode);
    try std.testing.expectEqual(@as(?u64, 206_000), view.filter_deadline_ms);
    try std.testing.expect(findRouterSourceForTest(view, source_3) == null);
    try std.testing.expectEqual(
        @as(?u64, 205_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );
    try std.testing.expectEqual(
        @as(?u64, 206_000),
        findRouterSourceForTest(view, source_4).?.deadline_ms,
    );

    if (try router.advance(205_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.exclude, view.mode);
    try std.testing.expectEqual(@as(?u64, 206_000), view.filter_deadline_ms);
    try std.testing.expect(
        findRouterSourceForTest(view, source_2).?.deadline_ms == null,
    );
    try std.testing.expectEqual(
        @as(?u64, 206_000),
        findRouterSourceForTest(view, source_4).?.deadline_ms,
    );

    if (try router.advance(206_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    try std.testing.expect(router.groupView(group) == null);
}

test "multicast_router_igmp_queues_and_retransmits_specific_queries" {
    const allocator = std.testing.allocator;
    const group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 2 });
    const source_1 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });

    var router = try IgmpRouter.init(
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_exclude,
        &.{},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_1},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .change_to_include_mode,
        &.{source_2},
        1_000,
    );
    try std.testing.expectEqual(@as(usize, 2), router.pendingActionCount());
    var view = router.groupView(group).?;
    try std.testing.expectEqual(@as(u8, 1), view.group_query_remaining);
    try std.testing.expectEqual(@as(usize, 1), view.pending_source_queries);
    try std.testing.expectEqual(@as(?u64, 2_000), view.query_deadline_ms);
    try std.testing.expectEqual(@as(?u64, 3_000), view.filter_deadline_ms);

    {
        var action = (try router.advance(1_000)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.specific_query, action.kind);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expect(value.group_address.eql(group));
                try std.testing.expectEqual(@as(usize, 0), value.sources.len);
                try std.testing.expectEqual(@as(u8, 10), value.max_response_code);
                try std.testing.expect(!value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var action = (try router.advance(1_000)).?;
        defer action.deinit(allocator);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expect(value.group_address.eql(group));
                try std.testing.expectEqualSlices(
                    Ip.Ipv4Address,
                    &.{source_1},
                    value.sources,
                );
                try std.testing.expect(!value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(usize, 0), router.pendingActionCount());

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_1},
        2_000,
    );
    {
        var action = (try router.advance(2_000)).?;
        defer action.deinit(allocator);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expect(value.group_address.eql(group));
                try std.testing.expectEqual(@as(usize, 0), value.sources.len);
                try std.testing.expect(!value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var action = (try router.advance(2_000)).?;
        defer action.deinit(allocator);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expectEqualSlices(
                    Ip.Ipv4Address,
                    &.{source_1},
                    value.sources,
                );
                try std.testing.expect(value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(@as(u8, 0), view.group_query_remaining);
    try std.testing.expectEqual(@as(usize, 0), view.pending_source_queries);
    try std.testing.expect(view.query_deadline_ms == null);

    if (try router.advance(3_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.include, view.mode);
    try std.testing.expect(view.filter_deadline_ms == null);
    try std.testing.expect(findRouterSourceForTest(view, source_1) != null);
    try std.testing.expect(findRouterSourceForTest(view, source_2) != null);
}

test "multicast_router_igmp_change_records_and_query_timer_updates" {
    const allocator = std.testing.allocator;
    const group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 3 });
    const group_exclude = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 4 });
    const source_1 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });

    var router = try IgmpRouter.init(
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_1},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .allow_new_sources,
        &.{source_2},
        1_000,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .block_old_sources,
        &.{source_1},
        2_000,
    );
    try std.testing.expectEqual(@as(usize, 1), router.pendingActionCount());
    {
        var action = (try router.advance(2_000)).?;
        defer action.deinit(allocator);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expectEqualSlices(
                    Ip.Ipv4Address,
                    &.{source_1},
                    value.sources,
                );
                try std.testing.expect(!value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source_1},
        3_000,
    );
    {
        var action = (try router.advance(3_000)).?;
        defer action.deinit(allocator);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v3 => |value| {
                try std.testing.expectEqualSlices(
                    Ip.Ipv4Address,
                    &.{source_1},
                    value.sources,
                );
                try std.testing.expect(value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_exclude,
        .mode_is_exclude,
        &.{},
        4_000,
    );
    const query_wire = try encodeIgmpSpecificQueryForTest(
        allocator,
        group_exclude,
        &.{},
        false,
    );
    defer allocator.free(query_wire);
    {
        var query = try igmp.decode(allocator, query_wire, .{});
        defer query.deinit(allocator);
        const event = (try machine.queryFromIgmp(query)).?;
        try std.testing.expect(!event.suppress_router_processing);
        try router.onQuery(
            event,
            Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
            5_000,
        );
    }
    var view = router.groupView(group_exclude).?;
    try std.testing.expectEqual(@as(?u64, 7_000), view.filter_deadline_ms);

    const suppressed_group_wire = try encodeIgmpSpecificQueryForTest(
        allocator,
        group_exclude,
        &.{},
        true,
    );
    defer allocator.free(suppressed_group_wire);
    {
        var query = try igmp.decode(allocator, suppressed_group_wire, .{});
        defer query.deinit(allocator);
        const event = (try machine.queryFromIgmp(query)).?;
        try std.testing.expect(event.suppress_router_processing);
        try router.onQuery(
            event,
            Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
            5_500,
        );
    }
    view = router.groupView(group_exclude).?;
    try std.testing.expectEqual(@as(?u64, 7_000), view.filter_deadline_ms);

    const source_query_wire = try encodeIgmpSpecificQueryForTest(
        allocator,
        group,
        &.{source_2},
        false,
    );
    defer allocator.free(source_query_wire);
    {
        var query = try igmp.decode(allocator, source_query_wire, .{});
        defer query.deinit(allocator);
        try router.onQuery(
            (try machine.queryFromIgmp(query)).?,
            Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
            6_000,
        );
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        @as(?u64, 8_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );
    const suppressed_source_wire = try encodeIgmpSpecificQueryForTest(
        allocator,
        group,
        &.{source_2},
        true,
    );
    defer allocator.free(suppressed_source_wire);
    {
        var query = try igmp.decode(allocator, suppressed_source_wire, .{});
        defer query.deinit(allocator);
        try router.onQuery(
            (try machine.queryFromIgmp(query)).?,
            Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
            6_500,
        );
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        @as(?u64, 8_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );
}

test "multicast_router_group_timer_switch_and_source_expiry" {
    const allocator = std.testing.allocator;
    const group_delete = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 5 });
    const group_switch = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 6 });
    const source_1 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const source_2 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });

    var router = try IgmpRouter.init(
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 }),
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_delete,
        .mode_is_exclude,
        &.{source_1},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_delete,
        .mode_is_include,
        &.{source_1},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_delete,
        .mode_is_exclude,
        &.{source_1},
        50_000,
    );
    var view = router.groupView(group_delete).?;
    try std.testing.expectEqual(@as(?u64, 252_000), view.filter_deadline_ms);
    try std.testing.expectEqual(
        @as(?u64, 202_000),
        findRouterSourceForTest(view, source_1).?.deadline_ms,
    );

    if (try router.advance(202_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group_delete).?;
    try std.testing.expect(
        findRouterSourceForTest(view, source_1).?.deadline_ms == null,
    );
    if (try router.advance(252_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    try std.testing.expect(router.groupView(group_delete) == null);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_switch,
        .mode_is_exclude,
        &.{source_2},
        0,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group_switch,
        .mode_is_include,
        &.{source_2},
        50_000,
    );
    if (try router.advance(202_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group_switch).?;
    try std.testing.expectEqual(FilterMode.include, view.mode);
    try std.testing.expect(view.filter_deadline_ms == null);
    try std.testing.expectEqual(
        @as(?u64, 252_000),
        findRouterSourceForTest(view, source_2).?.deadline_ms,
    );
    if (try router.advance(252_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    try std.testing.expect(router.groupView(group_switch) == null);
}

test "multicast_router_mld_specific_query_and_checksum" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 });
    const host = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 });
    const group = Ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    var router = try MldRouter.init(allocator, local, routerTestConfig(2), 0);
    defer router.deinit();
    try consumeInitialMldGeneralQuery(&router, allocator);

    try applyMldRouterReportForTest(
        &router,
        allocator,
        host,
        group,
        .mode_is_exclude,
        &.{},
        0,
    );
    try applyMldRouterReportForTest(
        &router,
        allocator,
        host,
        group,
        .change_to_include_mode,
        &.{},
        1_000,
    );
    try std.testing.expectEqual(@as(usize, 1), router.pendingActionCount());
    {
        var action = (try router.advance(1_000)).?;
        defer action.deinit(allocator);
        const pseudo: mld.PseudoHeader = .{
            .source = local,
            .destination = group,
        };
        try std.testing.expect(try mld.checksumValid(
            allocator,
            action.message,
            pseudo,
        ));
        var query = try mld.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v2 => |value| {
                try std.testing.expect(value.multicast_address.eql(group));
                try std.testing.expectEqual(@as(usize, 0), value.sources.len);
                try std.testing.expectEqual(@as(u16, 1_000), value.maximum_response_code);
                try std.testing.expect(!value.control.suppress_router_processing);
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

test "multicast_router_rejects_invalid_reports_and_enforces_group_limit" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const config: Config = .{
        .robustness_variable = 1,
        .query_interval_ms = 100_000,
        .query_response_interval_ms = 1_000,
        .limits = .{ .max_groups = 1 },
    };
    var router = try IgmpRouter.init(allocator, local, config, 0);
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    const invalid_group_wire = try encodeIgmpRouterReportForTest(
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 99 }),
        .mode_is_include,
        &.{},
    );
    defer allocator.free(invalid_group_wire);
    var invalid_group = try igmp.decode(allocator, invalid_group_wire, .{});
    defer invalid_group.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        router.onReport(invalid_group, 1),
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 }),
        .mode_is_exclude,
        &.{},
        1,
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        applyIgmpRouterReportForTest(
            &router,
            allocator,
            Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 2 }),
            .mode_is_exclude,
            &.{},
            2,
        ),
    );
}

test "multicast_router_igmp_v1_v2_group_compatibility" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 3, 1 });
    const source = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    var router = try IgmpRouter.init(
        allocator,
        local,
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);

    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .report_v2 = .{ .group_address = group } },
        0,
    );
    var view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v2,
        view.compat_mode,
    );
    try std.testing.expectEqual(
        @as(?u64, 201_000),
        view.older_v2_present_deadline_ms,
    );
    try std.testing.expectEqual(FilterMode.exclude, view.mode);

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .block_old_sources,
        &.{source},
        1_000,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(@as(usize, 0), view.sources.len);
    try std.testing.expect(router.pendingActionCount() == 0);

    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .leave_v2 = .{ .group_address = group } },
        2_000,
    );
    try std.testing.expectEqual(@as(usize, 1), router.pendingActionCount());
    {
        var action = (try router.advance(2_000)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.specific_query, action.kind);
        try std.testing.expectEqual(@as(usize, 8), action.message.len);
        var query = try igmp.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v2 => |value| {
                try std.testing.expect(value.group_address.eql(group));
                try std.testing.expectEqual(@as(u8, 10), value.code);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var action = (try router.advance(3_000)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.specific_query, action.kind);
    }

    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .report_v1 = .{ .group_address = group } },
        3_100,
    );
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v1,
        view.compat_mode,
    );
    try std.testing.expectEqual(
        @as(?u64, 204_100),
        view.older_v1_present_deadline_ms,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .change_to_include_mode,
        &.{},
        3_200,
    );
    try std.testing.expectEqual(@as(usize, 0), router.pendingActionCount());
    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .leave_v2 = .{ .group_address = group } },
        3_300,
    );
    try std.testing.expectEqual(@as(usize, 0), router.pendingActionCount());
    view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.exclude, view.mode);

    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .report_v2 = .{ .group_address = group } },
        200_000,
    );
    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_exclude,
        &.{},
        300_000,
    );
    if (try router.advance(204_100)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v2,
        view.compat_mode,
    );
    if (try router.advance(401_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v3,
        view.compat_mode,
    );
}

test "multicast_router_mld_v1_group_compatibility" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 });
    const host = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 });
    const group = Ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    const source = Ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    var router = try MldRouter.init(
        allocator,
        local,
        routerTestConfig(2),
        0,
    );
    defer router.deinit();
    try consumeInitialMldGeneralQuery(&router, allocator);

    try applyMldRouterMessageForTest(
        &router,
        allocator,
        host,
        group,
        .{ .report_v1 = .{ .multicast_address = group } },
        0,
    );
    var view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v1,
        view.compat_mode,
    );
    try std.testing.expectEqual(
        @as(?u64, 201_000),
        view.older_v1_present_deadline_ms,
    );
    try std.testing.expectEqual(FilterMode.exclude, view.mode);

    try applyMldRouterReportForTest(
        &router,
        allocator,
        host,
        group,
        .block_old_sources,
        &.{source},
        1_000,
    );
    try std.testing.expectEqual(@as(usize, 0), router.pendingActionCount());

    try applyMldRouterMessageForTest(
        &router,
        allocator,
        host,
        mld.all_routers,
        .{ .done_v1 = .{ .multicast_address = group } },
        2_000,
    );
    try std.testing.expectEqual(@as(usize, 1), router.pendingActionCount());
    {
        var action = (try router.advance(2_000)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.specific_query, action.kind);
        const query_pseudo: mld.PseudoHeader = .{
            .source = local,
            .destination = group,
        };
        try std.testing.expect(try mld.checksumValid(
            allocator,
            action.message,
            query_pseudo,
        ));
        var query = try mld.decode(allocator, action.message, .{});
        defer query.deinit(allocator);
        switch (query) {
            .query_v2 => |value| {
                try std.testing.expect(value.multicast_address.eql(group));
            },
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var action = (try router.advance(3_000)).?;
        defer action.deinit(allocator);
        try std.testing.expectEqual(ActionKind.specific_query, action.kind);
    }
    try applyMldRouterReportForTest(
        &router,
        allocator,
        host,
        group,
        .mode_is_exclude,
        &.{},
        100_000,
    );
    if (try router.advance(201_000)) |action| {
        var owned = action;
        owned.deinit(allocator);
    }
    view = router.groupView(group).?;
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v2,
        view.compat_mode,
    );
}

test "multicast_router_legacy_queries_lower_group_timers" {
    const allocator = std.testing.allocator;
    const igmp_group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 4, 1 });
    const igmp_router_address = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    var igmp_router = try IgmpRouter.init(
        allocator,
        igmp_router_address,
        routerTestConfig(2),
        0,
    );
    defer igmp_router.deinit();
    try consumeInitialIgmpGeneralQuery(&igmp_router, allocator);
    try applyIgmpRouterMessageForTest(
        &igmp_router,
        allocator,
        .{ .report_v2 = .{ .group_address = igmp_group } },
        0,
    );
    const igmp_query_wire = try igmp.encode(
        allocator,
        .{ .query_v2 = .{
            .code = 10,
            .group_address = igmp_group,
        } },
        .{},
    );
    defer allocator.free(igmp_query_wire);
    {
        var query = try igmp.decode(allocator, igmp_query_wire, .{});
        defer query.deinit(allocator);
        try igmp_router.onLegacyQuery(
            machine.legacyQueryFromIgmp(query).?,
            Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }),
            1_000,
        );
    }
    try std.testing.expectEqual(
        @as(?u64, 3_000),
        igmp_router.groupView(igmp_group).?.filter_deadline_ms,
    );

    const local_v6 = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 });
    const host_v6 = Ip.Ipv6Address.fromGroups(.{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 });
    const mld_group = Ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1235 },
    );
    var mld_router = try MldRouter.init(
        allocator,
        local_v6,
        routerTestConfig(2),
        0,
    );
    defer mld_router.deinit();
    try consumeInitialMldGeneralQuery(&mld_router, allocator);
    try applyMldRouterMessageForTest(
        &mld_router,
        allocator,
        host_v6,
        mld_group,
        .{ .report_v1 = .{ .multicast_address = mld_group } },
        0,
    );
    const mld_query_wire = try mld.encodeWithIpv6Pseudo(
        allocator,
        .{ .query_v1 = .{
            .maximum_response_delay = 1_000,
            .multicast_address = mld_group,
        } },
        .{
            .source = host_v6,
            .destination = mld_group,
        },
        .{},
    );
    defer allocator.free(mld_query_wire);
    {
        var query = try mld.decode(allocator, mld_query_wire, .{});
        defer query.deinit(allocator);
        try mld_router.onLegacyQuery(
            machine.legacyQueryFromMld(query).?,
            host_v6,
            1_000,
        );
    }
    try std.testing.expectEqual(
        @as(?u64, 3_000),
        mld_router.groupView(mld_group).?.filter_deadline_ms,
    );
}

test "multicast_router_ssm_policy_ignores_exclude_records_and_legacy_messages" {
    const allocator = std.testing.allocator;
    const local_v4 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const source_v4 = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const ssm_v4 = Ip.Ipv4Address.fromBytes(.{ 232, 1, 1, 1 });
    const asm_v4 = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    var config_v4 = routerTestConfig(2);
    config_v4.ssm_policy = .iana;
    var igmp_router = try IgmpRouter.init(allocator, local_v4, config_v4, 0);
    defer igmp_router.deinit();
    try consumeInitialIgmpGeneralQuery(&igmp_router, allocator);

    const v4_records = [_]igmp.GroupRecord{
        .{
            .record_type = .mode_is_exclude,
            .multicast_address = ssm_v4,
        },
        .{
            .record_type = .mode_is_include,
            .multicast_address = asm_v4,
            .sources = &.{source_v4},
        },
    };
    try applyIgmpRouterMessageForTest(
        &igmp_router,
        allocator,
        .{ .report_v3 = .{ .records = &v4_records } },
        10,
    );
    try std.testing.expect(igmp_router.groupView(ssm_v4) == null);
    try std.testing.expect(igmp_router.groupView(asm_v4) != null);
    {
        const warning = igmp_router.nextWarning().?;
        try std.testing.expectEqual(machine.WarningKind.ssm_exclude_record, warning.kind);
        try std.testing.expect(warning.group.?.eql(ssm_v4));
    }

    try applyIgmpRouterReportForTest(
        &igmp_router,
        allocator,
        ssm_v4,
        .mode_is_include,
        &.{source_v4},
        20,
    );
    var igmp_view = igmp_router.groupView(ssm_v4).?;
    try std.testing.expectEqual(FilterMode.include, igmp_view.mode);
    try std.testing.expectEqual(@as(usize, 1), igmp_view.sources.len);

    try applyIgmpRouterMessageForTest(
        &igmp_router,
        allocator,
        .{ .report_v2 = .{ .group_address = ssm_v4 } },
        5_000,
    );
    igmp_view = igmp_router.groupView(ssm_v4).?;
    try std.testing.expectEqual(machine.CompatibilityVersion.v3, igmp_view.compat_mode);
    try std.testing.expect(igmp_view.older_v2_present_deadline_ms == null);
    try std.testing.expectEqual(
        machine.WarningKind.ssm_legacy_message,
        igmp_router.nextWarning().?.kind,
    );

    try applyIgmpRouterMessageForTest(
        &igmp_router,
        allocator,
        .{ .leave_v2 = .{ .group_address = ssm_v4 } },
        6_000,
    );
    try std.testing.expectEqual(@as(usize, 0), igmp_router.pendingActionCount());
    try std.testing.expect(igmp_router.groupView(ssm_v4) != null);
    try std.testing.expectEqual(
        machine.WarningKind.ssm_legacy_message,
        igmp_router.nextWarning().?.kind,
    );

    try applyIgmpRouterReportForTest(
        &igmp_router,
        allocator,
        ssm_v4,
        .change_to_exclude_mode,
        &.{},
        7_000,
    );
    igmp_view = igmp_router.groupView(ssm_v4).?;
    try std.testing.expectEqual(FilterMode.include, igmp_view.mode);
    try std.testing.expectEqual(@as(usize, 1), igmp_view.sources.len);
    try std.testing.expectEqual(
        machine.WarningKind.ssm_exclude_record,
        igmp_router.nextWarning().?.kind,
    );

    const local_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const host_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const source_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 },
    );
    const ssm_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    var config_v6 = routerTestConfig(2);
    config_v6.ssm_policy = .iana;
    var mld_router = try MldRouter.init(allocator, local_v6, config_v6, 0);
    defer mld_router.deinit();
    try consumeInitialMldGeneralQuery(&mld_router, allocator);

    try applyMldRouterReportForTest(
        &mld_router,
        allocator,
        host_v6,
        ssm_v6,
        .mode_is_exclude,
        &.{},
        10,
    );
    try std.testing.expect(mld_router.groupView(ssm_v6) == null);
    try std.testing.expectEqual(
        machine.WarningKind.ssm_exclude_record,
        mld_router.nextWarning().?.kind,
    );
    try applyMldRouterReportForTest(
        &mld_router,
        allocator,
        host_v6,
        ssm_v6,
        .mode_is_include,
        &.{source_v6},
        20,
    );
    try applyMldRouterMessageForTest(
        &mld_router,
        allocator,
        host_v6,
        ssm_v6,
        .{ .report_v1 = .{ .multicast_address = ssm_v6 } },
        5_000,
    );
    const mld_view = mld_router.groupView(ssm_v6).?;
    try std.testing.expectEqual(machine.CompatibilityVersion.v2, mld_view.compat_mode);
    try std.testing.expect(mld_view.older_v1_present_deadline_ms == null);
    try std.testing.expectEqual(
        machine.WarningKind.ssm_legacy_message,
        mld_router.nextWarning().?.kind,
    );
}

test "multicast_router_compatibility_disable_ignores_legacy_inputs" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const group = Ip.Ipv4Address.fromBytes(.{ 239, 1, 1, 1 });
    const source = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    var config = routerTestConfig(2);
    config.compatibility_mode_enabled = false;
    var router = try IgmpRouter.init(allocator, local, config, 0);
    defer router.deinit();
    try consumeInitialIgmpGeneralQuery(&router, allocator);
    try std.testing.expect(router.isQuerier());

    try router.onLegacyQuery(.{
        .version = .v2,
        .max_response_delay_ms = 1_000,
    }, source, 1_000);
    try std.testing.expect(router.isQuerier());
    try std.testing.expectEqual(@as(?u64, 25_000), router.nextDeadline());
    {
        const warning = router.nextWarning().?;
        try std.testing.expectEqual(
            machine.WarningKind.compatibility_mode_disabled,
            warning.kind,
        );
    }

    try applyIgmpRouterMessageForTest(
        &router,
        allocator,
        .{ .report_v2 = .{ .group_address = group } },
        2_000,
    );
    try std.testing.expect(router.groupView(group) == null);
    try std.testing.expectEqual(
        machine.WarningKind.compatibility_mode_disabled,
        router.nextWarning().?.kind,
    );

    try applyIgmpRouterReportForTest(
        &router,
        allocator,
        group,
        .mode_is_include,
        &.{source},
        3_000,
    );
    const view = router.groupView(group).?;
    try std.testing.expectEqual(FilterMode.include, view.mode);
    try std.testing.expectEqual(
        machine.CompatibilityVersion.v3,
        view.compat_mode,
    );

    const local_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 1 },
    );
    const host_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xfe80, 0, 0, 0, 0, 0, 0, 2 },
    );
    const group_v6 = Ip.Ipv6Address.fromGroups(
        .{ 0xff3e, 0, 0, 0, 0, 0, 0, 0x1234 },
    );
    var config_v6 = routerTestConfig(2);
    config_v6.compatibility_mode_enabled = false;
    var mld_router = try MldRouter.init(allocator, local_v6, config_v6, 0);
    defer mld_router.deinit();
    try consumeInitialMldGeneralQuery(&mld_router, allocator);
    try applyMldRouterMessageForTest(
        &mld_router,
        allocator,
        host_v6,
        group_v6,
        .{ .report_v1 = .{ .multicast_address = group_v6 } },
        2_000,
    );
    try std.testing.expect(mld_router.groupView(group_v6) == null);
    try std.testing.expect(mld_router.isQuerier());
    try std.testing.expectEqual(
        machine.WarningKind.compatibility_mode_disabled,
        mld_router.nextWarning().?.kind,
    );
}

test "multicast_router_query_version_warnings_are_rate_limited" {
    const allocator = std.testing.allocator;
    const local = Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    var old_config = routerTestConfig(2);
    old_config.querier_version = .v1;
    var old_router = try IgmpRouter.init(allocator, local, old_config, 0);
    defer old_router.deinit();
    try consumeInitialIgmpGeneralQuery(&old_router, allocator);

    try old_router.onQuery(.{
        .max_response_delay_ms = 1_000,
    }, Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }), 1_000);
    try old_router.onQuery(.{
        .max_response_delay_ms = 1_000,
    }, Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }), 1_500);
    try old_router.onQuery(.{
        .max_response_delay_ms = 1_000,
    }, Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 }), 2_000);
    {
        const first = old_router.nextWarning().?;
        try std.testing.expectEqual(
            machine.WarningKind.newer_version_query,
            first.kind,
        );
        try std.testing.expectEqual(@as(u32, 0), first.suppressed_before);
    }
    {
        const second = old_router.nextWarning().?;
        try std.testing.expectEqual(
            machine.WarningKind.newer_version_query,
            second.kind,
        );
        try std.testing.expectEqual(@as(u32, 1), second.suppressed_before);
    }

    var current_router = try IgmpRouter.init(
        allocator,
        local,
        routerTestConfig(2),
        0,
    );
    defer current_router.deinit();
    try consumeInitialIgmpGeneralQuery(&current_router, allocator);
    try current_router.onLegacyQuery(.{
        .version = .v2,
        .max_response_delay_ms = 1_000,
    }, Ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }), 5_000);
    try std.testing.expectEqual(
        machine.WarningKind.older_version_query,
        current_router.nextWarning().?.kind,
    );
    try std.testing.expect(!current_router.isQuerier());
}
