//! DHCPv6 角色化语义校验（RFC 9915 §16、§21 与 §19.1.2）。
//!
//! 本模块在 `pkt.dhcp6` 的线格式校验之上检查“谁收到了什么消息、该消息
//! 应包含/禁止哪些选项、选项作用域与重复约束、DUID/事务号匹配、IA 语义、
//! ORO 禁止代码和 Relay 内层消息”。它不验证 Authentication/RKAP 密码学，
//! 也不实现状态机或网络 I/O。

const std = @import("std");
const err = @import("../err.zig");
const dhcp6 = @import("dhcp6.zig");

/// 接收方角色。
pub const Role = enum {
    client,
    server,
    relay,

    /// 稳定小写名。
    pub fn text(self: Role) []const u8 {
        return switch (self) {
            .client => "client",
            .server => "server",
            .relay => "relay",
        };
    }

    /// 解析角色名。
    pub fn parse(value: []const u8) ?Role {
        if (std.mem.eql(u8, value, "client")) return .client;
        if (std.mem.eql(u8, value, "server")) return .server;
        if (std.mem.eql(u8, value, "relay")) return .relay;
        return null;
    }
};

/// 问题严重级别。
pub const Severity = enum {
    /// 接收方必须丢弃消息或消息不满足 MUST 约束。
    failure,
    /// 选项应被忽略/丢弃，但消息其余部分仍可处理。
    warning,

    /// 稳定小写名。
    pub fn text(self: Severity) []const u8 {
        return switch (self) {
            .failure => "error",
            .warning => "warning",
        };
    }
};

/// RFC 9915 表 1 的 HOP_COUNT_LIMIT。
pub const hop_count_limit: u8 = 8;
/// Relay Message 递归校验深度上限。
pub const max_relay_depth: u8 = 8;
/// 单次校验允许保留的最大问题数。
pub const max_issues_limit: usize = 1024;

/// 校验选项。
pub const Options = struct {
    /// 期望的客户端 DUID；用于 Advertise/Reply/Reconfigure 的匹配检查。
    expected_client_duid: ?[]const u8 = null,
    /// 期望的服务端 DUID；用于 Request/Renew/Decline/Release 等匹配检查。
    expected_server_duid: ?[]const u8 = null,
    /// 期望的 transaction-id；用于 Advertise/Reply 匹配检查。
    expected_transaction_id: ?u32 = null,
    /// Reply 是否应包含 Client Identifier；null 表示调用方未提供上下文。
    client_id_expected: ?bool = null,
    /// Reconfigure 是否通过单播收到；null 表示调用方未提供传输上下文。
    received_unicast: ?bool = null,
    /// 最多保留的问题数；超过后继续统计但不再保存，`truncated=true`。
    max_issues: usize = 64,
};

/// 结构化问题负载。
pub const Detail = union(enum) {
    message_not_allowed: struct { message_type: u8 },
    unknown_message_type: struct { message_type: u8 },
    missing_option: struct { option_code: u16 },
    forbidden_option: struct { option_code: u16, option_index: usize },
    duplicate_singleton: struct {
        option_code: u16,
        first_index: usize,
        duplicate_index: usize,
    },
    invalid_option_scope: struct {
        option_code: u16,
        option_index: usize,
        parent_code: ?u16,
    },
    duplicate_iaid: struct {
        option_code: u16,
        iaid: u32,
        first_index: usize,
        duplicate_index: usize,
    },
    duplicate_enterprise: struct {
        option_code: u16,
        enterprise_number: u32,
        first_index: usize,
        duplicate_index: usize,
    },
    oro_forbidden_code: struct {
        requested_code: u16,
        option_index: usize,
    },
    invalid_ia_timers: struct {
        option_code: u16,
        iaid: u32,
        t1: u32,
        t2: u32,
        option_index: usize,
    },
    invalid_lifetime_order: struct {
        option_code: u16,
        preferred: u32,
        valid: u32,
        option_index: usize,
    },
    obsolete_option: struct {
        option_code: u16,
        option_index: usize,
    },
    obsolete_status_code: struct {
        status_code: u16,
        option_index: usize,
    },
    missing_authentication: struct { message_type: u8 },
    reconfigure_not_unicast: struct { message_type: u8 },
    relay_hop_count_limit: struct { hop_count: u8, limit: u8 },
    duid_mismatch: struct {
        option_code: u16,
        option_index: usize,
    },
    transaction_id_mismatch: struct {
        expected: u32,
        actual: u32,
    },
    invalid_relay_message: struct { option_index: usize },
    relay_nesting_limit: struct { depth: u8 },
    invalid_option_value: struct {
        option_code: u16,
        option_index: usize,
    },
};

/// 单条校验问题。
pub const Issue = struct {
    severity: Severity,
    /// Relay Message 递归深度；顶层消息为 0。
    depth: u8 = 0,
    detail: Detail,
};

/// 校验结果；`issues` 由调用方通过 `deinit` 释放。
pub const ValidationResult = struct {
    allocator: std.mem.Allocator,
    role: Role,
    message_type: dhcp6.MessageType,
    issues: []Issue,
    truncated: bool,
    error_count: usize,
    warning_count: usize,

    /// 释放问题数组。
    pub fn deinit(self: *ValidationResult) void {
        self.allocator.free(self.issues);
        self.issues = &.{};
    }

    /// 没有 error 级别问题时为 true；warning 不使消息无效。
    pub fn valid(self: *const ValidationResult) bool {
        return self.error_count == 0;
    }
};

const SeenEntry = struct {
    code: u16,
    index: usize,
    value: u32 = 0,
};

const Collector = struct {
    allocator: std.mem.Allocator,
    max_issues: usize,
    issues: std.ArrayList(Issue) = .empty,
    truncated: bool = false,
    error_count: usize = 0,
    warning_count: usize = 0,

    fn add(self: *Collector, issue: Issue) err.Error!void {
        if (issue.severity == .failure) {
            self.error_count += 1;
        } else {
            self.warning_count += 1;
        }
        if (self.issues.items.len < self.max_issues) {
            self.issues.append(self.allocator, issue) catch
                return err.Error.OutOfMemory;
        } else {
            self.truncated = true;
        }
    }
};

/// 校验已解码的 DHCPv6 消息。
pub fn validate(
    allocator: std.mem.Allocator,
    packet: *const dhcp6.DecodedPacket,
    role: Role,
    options: Options,
) err.Error!ValidationResult {
    if (options.max_issues > max_issues_limit) {
        return err.Error.InvalidParameter;
    }
    var collector = Collector{
        .allocator = allocator,
        .max_issues = options.max_issues,
    };
    errdefer collector.issues.deinit(allocator);
    try validateMessage(
        allocator,
        &collector,
        packet,
        role,
        options,
        0,
    );
    return .{
        .allocator = allocator,
        .role = role,
        .message_type = packet.message_type,
        .issues = collector.issues.toOwnedSlice(allocator) catch
            return err.Error.OutOfMemory,
        .truncated = collector.truncated,
        .error_count = collector.error_count,
        .warning_count = collector.warning_count,
    };
}

/// 解码并校验原始 DHCPv6 消息。
pub fn validateBytes(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    role: Role,
    options: Options,
) err.Error!ValidationResult {
    var packet = try dhcp6.decode(allocator, bytes, .{});
    defer packet.deinit();
    return validate(allocator, &packet, role, options);
}

fn validateMessage(
    allocator: std.mem.Allocator,
    collector: *Collector,
    packet: *const dhcp6.DecodedPacket,
    role: Role,
    options: Options,
    depth: u8,
) err.Error!void {
    if (depth > max_relay_depth) {
        try collector.add(.{
            .severity = .failure,
            .depth = depth,
            .detail = .{ .relay_nesting_limit = .{ .depth = depth } },
        });
        return;
    }

    const message_type = packet.message_type;
    if (std.meta.activeTag(message_type) == .other) {
        if (role == .relay) return;
        try collector.add(.{
            .severity = .failure,
            .depth = depth,
            .detail = .{ .unknown_message_type = .{
                .message_type = message_type.asU8(),
            } },
        });
        return;
    }
    if (!messageAllowed(role, message_type)) {
        try collector.add(.{
            .severity = .failure,
            .depth = depth,
            .detail = .{ .message_not_allowed = .{
                .message_type = message_type.asU8(),
            } },
        });
        return;
    }

    try validateOptionList(
        allocator,
        collector,
        packet.options,
        null,
        message_type,
        depth,
    );
    try validateMessageRules(
        collector,
        packet,
        role,
        options,
        depth,
    );

    if (role == .server and message_type.asU8() == 12) {
        const relay_index = findOptionIndex(
            packet.options,
            dhcp6.option_code.relay_msg,
        ) orelse return;
        if (depth >= max_relay_depth) {
            try collector.add(.{
                .severity = .failure,
                .depth = depth,
                .detail = .{ .relay_nesting_limit = .{ .depth = depth } },
            });
            return;
        }
        var inner = dhcp6.decode(
            allocator,
            packet.options[relay_index].data,
            .{},
        ) catch {
            try collector.add(.{
                .severity = .failure,
                .depth = depth,
                .detail = .{ .invalid_relay_message = .{
                    .option_index = relay_index,
                } },
            });
            return;
        };
        defer inner.deinit();
        try validateMessage(
            allocator,
            collector,
            &inner,
            .server,
            options,
            depth + 1,
        );
    }
}

fn messageAllowed(role: Role, message_type: dhcp6.MessageType) bool {
    return switch (role) {
        .client => switch (message_type) {
            .advertise, .reply, .reconfigure => true,
            else => false,
        },
        .server => switch (message_type) {
            .solicit,
            .request,
            .confirm,
            .renew,
            .rebind,
            .decline,
            .release,
            .information_request,
            .relay_forw,
            => true,
            else => false,
        },
        .relay => switch (message_type) {
            .solicit,
            .request,
            .confirm,
            .renew,
            .rebind,
            .decline,
            .release,
            .information_request,
            .relay_forw,
            .relay_repl,
            => true,
            else => false,
        },
    };
}

fn validateMessageRules(
    collector: *Collector,
    packet: *const dhcp6.DecodedPacket,
    role: Role,
    options: Options,
    depth: u8,
) err.Error!void {
    switch (role) {
        .client => switch (packet.message_type) {
            .advertise => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    options.expected_client_duid,
                    depth,
                );
                try checkTransactionId(collector, packet, options, depth);
            },
            .reply => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                if (options.client_id_expected) |expected| {
                    if (expected) {
                        try requireOption(
                            collector,
                            packet.options,
                            dhcp6.option_code.client_id,
                            depth,
                        );
                    } else {
                        try forbidOption(
                            collector,
                            packet.options,
                            dhcp6.option_code.client_id,
                            depth,
                        );
                    }
                }
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    options.expected_client_duid,
                    depth,
                );
                try checkTransactionId(collector, packet, options, depth);
            },
            .reconfigure => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.reconf_msg,
                    depth,
                );
                if (findOptionIndex(
                    packet.options,
                    dhcp6.option_code.auth,
                ) == null) {
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .missing_authentication = .{
                            .message_type = packet.message_type.asU8(),
                        } },
                    });
                }
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    options.expected_client_duid,
                    depth,
                );
                if (options.received_unicast) |unicast| {
                    if (!unicast) {
                        try collector.add(.{
                            .severity = .failure,
                            .depth = depth,
                            .detail = .{ .reconfigure_not_unicast = .{
                                .message_type = packet.message_type.asU8(),
                            } },
                        });
                    }
                }
            },
            else => {},
        },
        .server => switch (packet.message_type) {
            .solicit => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.oro,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
            },
            .request => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.oro,
                    depth,
                );
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    options.expected_server_duid,
                    depth,
                );
            },
            .confirm => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
            },
            .renew => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.oro,
                    depth,
                );
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    options.expected_server_duid,
                    depth,
                );
            },
            .rebind => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.oro,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
            },
            .decline, .release => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.client_id,
                    depth,
                );
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    depth,
                );
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    options.expected_server_duid,
                    depth,
                );
            },
            .information_request => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.oro,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.ia_na,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.ia_pd,
                    depth,
                );
                try forbidOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.ia_ta_obsolete,
                    depth,
                );
                try checkDuidMatch(
                    collector,
                    packet.options,
                    dhcp6.option_code.server_id,
                    options.expected_server_duid,
                    depth,
                );
            },
            .relay_forw => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.relay_msg,
                    depth,
                );
            },
            else => {},
        },
        .relay => switch (packet.message_type) {
            .relay_forw => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.relay_msg,
                    depth,
                );
                if (packet.hop_count >= hop_count_limit) {
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .relay_hop_count_limit = .{
                            .hop_count = packet.hop_count,
                            .limit = hop_count_limit,
                        } },
                    });
                }
            },
            .relay_repl => {
                try requireOption(
                    collector,
                    packet.options,
                    dhcp6.option_code.relay_msg,
                    depth,
                );
            },
            else => {},
        },
    }
}

fn validateOptionList(
    allocator: std.mem.Allocator,
    collector: *Collector,
    options: []const dhcp6.Option,
    parent_code: ?u16,
    message_type: dhcp6.MessageType,
    depth: u8,
) err.Error!void {
    var seen: std.ArrayList(SeenEntry) = .empty;
    defer seen.deinit(allocator);

    for (options, 0..) |option, index| {
        try validateOptionScope(
            collector,
            option.code,
            index,
            parent_code,
            message_type,
            depth,
        );

        if (isSingleton(option.code)) {
            if (findSeen(seen.items, option.code)) |previous| {
                try collector.add(.{
                    .severity = .failure,
                    .depth = depth,
                    .detail = .{ .duplicate_singleton = .{
                        .option_code = option.code,
                        .first_index = previous.index,
                        .duplicate_index = index,
                    } },
                });
            }
        }

        var seen_value: u32 = 0;
        switch (option.code) {
            dhcp6.option_code.ia_na, dhcp6.option_code.ia_pd => {
                var ia = dhcp6.decodeIa(allocator, option.data) catch |e| {
                    if (e == error.OutOfMemory) return err.Error.OutOfMemory;
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .invalid_option_value = .{
                            .option_code = option.code,
                            .option_index = index,
                        } },
                    });
                    try appendSeen(allocator, &seen, .{
                        .code = option.code,
                        .index = index,
                    });
                    continue;
                };
                defer ia.deinit();
                if (findSeenValue(seen.items, option.code, ia.iaid)) |previous| {
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .duplicate_iaid = .{
                            .option_code = option.code,
                            .iaid = ia.iaid,
                            .first_index = previous.index,
                            .duplicate_index = index,
                        } },
                    });
                }
                if (ia.t1 > 0 and ia.t2 > 0 and ia.t1 > ia.t2) {
                    try collector.add(.{
                        .severity = .warning,
                        .depth = depth,
                        .detail = .{ .invalid_ia_timers = .{
                            .option_code = option.code,
                            .iaid = ia.iaid,
                            .t1 = ia.t1,
                            .t2 = ia.t2,
                            .option_index = index,
                        } },
                    });
                }
                try validateOptionList(
                    allocator,
                    collector,
                    ia.options,
                    option.code,
                    message_type,
                    depth,
                );
                seen_value = ia.iaid;
            },
            dhcp6.option_code.iaaddr => {
                var address = dhcp6.decodeIaAddress(
                    allocator,
                    option.data,
                ) catch |e| {
                    if (e == error.OutOfMemory) return err.Error.OutOfMemory;
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .invalid_option_value = .{
                            .option_code = option.code,
                            .option_index = index,
                        } },
                    });
                    try appendSeen(allocator, &seen, .{
                        .code = option.code,
                        .index = index,
                    });
                    continue;
                };
                defer address.deinit();
                if (address.preferred_lifetime > address.valid_lifetime) {
                    try collector.add(.{
                        .severity = .warning,
                        .depth = depth,
                        .detail = .{ .invalid_lifetime_order = .{
                            .option_code = option.code,
                            .preferred = address.preferred_lifetime,
                            .valid = address.valid_lifetime,
                            .option_index = index,
                        } },
                    });
                }
                try validateOptionList(
                    allocator,
                    collector,
                    address.options,
                    option.code,
                    message_type,
                    depth,
                );
            },
            dhcp6.option_code.iaprefix => {
                var prefix = dhcp6.decodeIaPrefix(
                    allocator,
                    option.data,
                ) catch |e| {
                    if (e == error.OutOfMemory) return err.Error.OutOfMemory;
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .invalid_option_value = .{
                            .option_code = option.code,
                            .option_index = index,
                        } },
                    });
                    try appendSeen(allocator, &seen, .{
                        .code = option.code,
                        .index = index,
                    });
                    continue;
                };
                defer prefix.deinit();
                if (prefix.preferred_lifetime > prefix.valid_lifetime) {
                    try collector.add(.{
                        .severity = .warning,
                        .depth = depth,
                        .detail = .{ .invalid_lifetime_order = .{
                            .option_code = option.code,
                            .preferred = prefix.preferred_lifetime,
                            .valid = prefix.valid_lifetime,
                            .option_index = index,
                        } },
                    });
                }
                try validateOptionList(
                    allocator,
                    collector,
                    prefix.options,
                    option.code,
                    message_type,
                    depth,
                );
            },
            dhcp6.option_code.oro => {
                const codes = dhcp6.decodeOro(
                    allocator,
                    option.data,
                ) catch |e| {
                    if (e == error.OutOfMemory) return err.Error.OutOfMemory;
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .invalid_option_value = .{
                            .option_code = option.code,
                            .option_index = index,
                        } },
                    });
                    try appendSeen(allocator, &seen, .{
                        .code = option.code,
                        .index = index,
                    });
                    continue;
                };
                defer allocator.free(codes);
                for (codes) |requested| {
                    if (oroCodeForbidden(requested)) {
                        try collector.add(.{
                            .severity = .failure,
                            .depth = depth,
                            .detail = .{ .oro_forbidden_code = .{
                                .requested_code = requested,
                                .option_index = index,
                            } },
                        });
                    }
                }
            },
            dhcp6.option_code.status_code => {
                const status = dhcp6.decodeStatus(option.data) catch |e| {
                    if (e == error.OutOfMemory) return err.Error.OutOfMemory;
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .invalid_option_value = .{
                            .option_code = option.code,
                            .option_index = index,
                        } },
                    });
                    try appendSeen(allocator, &seen, .{
                        .code = option.code,
                        .index = index,
                    });
                    continue;
                };
                if (status.code == dhcp6.status_code.use_multicast_obsolete) {
                    try collector.add(.{
                        .severity = .warning,
                        .depth = depth,
                        .detail = .{ .obsolete_status_code = .{
                            .status_code = status.code,
                            .option_index = index,
                        } },
                    });
                }
            },
            dhcp6.option_code.vendor_class,
            dhcp6.option_code.vendor_opts,
            => {
                const enterprise = std.mem.readInt(
                    u32,
                    option.data[0..4],
                    .big,
                );
                if (findSeenValue(seen.items, option.code, enterprise)) |previous| {
                    try collector.add(.{
                        .severity = .failure,
                        .depth = depth,
                        .detail = .{ .duplicate_enterprise = .{
                            .option_code = option.code,
                            .enterprise_number = enterprise,
                            .first_index = previous.index,
                            .duplicate_index = index,
                        } },
                    });
                }
                seen_value = enterprise;
            },
            dhcp6.option_code.ia_ta_obsolete,
            dhcp6.option_code.unicast_obsolete,
            => {
                try collector.add(.{
                    .severity = .warning,
                    .depth = depth,
                    .detail = .{ .obsolete_option = .{
                        .option_code = option.code,
                        .option_index = index,
                    } },
                });
            },
            else => {},
        }
        try appendSeen(allocator, &seen, .{
            .code = option.code,
            .index = index,
            .value = seen_value,
        });
    }
}

fn validateOptionScope(
    collector: *Collector,
    code: u16,
    index: usize,
    parent_code: ?u16,
    message_type: dhcp6.MessageType,
    depth: u8,
) err.Error!void {
    var invalid = false;
    if (isTopLevelOnly(code) and parent_code != null) invalid = true;
    if (code == dhcp6.option_code.iaaddr and
        parent_code != dhcp6.option_code.ia_na)
    {
        invalid = true;
    }
    if (code == dhcp6.option_code.iaprefix and
        parent_code != dhcp6.option_code.ia_pd)
    {
        invalid = true;
    }
    if ((code == dhcp6.option_code.relay_msg or
        code == dhcp6.option_code.interface_id) and
        !message_type.isRelay())
    {
        invalid = true;
    }
    if (code == dhcp6.option_code.reconf_msg and
        message_type.asU8() != 10)
    {
        invalid = true;
    }
    if (message_type.isRelay() and isClientServerOnly(code)) invalid = true;
    if (!invalid) return;
    try collector.add(.{
        .severity = .failure,
        .depth = depth,
        .detail = .{ .invalid_option_scope = .{
            .option_code = code,
            .option_index = index,
            .parent_code = parent_code,
        } },
    });
}

fn requireOption(
    collector: *Collector,
    options: []const dhcp6.Option,
    code: u16,
    depth: u8,
) err.Error!void {
    if (findOptionIndex(options, code) != null) return;
    try collector.add(.{
        .severity = .failure,
        .depth = depth,
        .detail = .{ .missing_option = .{ .option_code = code } },
    });
}

fn forbidOption(
    collector: *Collector,
    options: []const dhcp6.Option,
    code: u16,
    depth: u8,
) err.Error!void {
    const index = findOptionIndex(options, code) orelse return;
    try collector.add(.{
        .severity = .failure,
        .depth = depth,
        .detail = .{ .forbidden_option = .{
            .option_code = code,
            .option_index = index,
        } },
    });
}

fn checkDuidMatch(
    collector: *Collector,
    options: []const dhcp6.Option,
    code: u16,
    expected: ?[]const u8,
    depth: u8,
) err.Error!void {
    const expected_bytes = expected orelse return;
    const index = findOptionIndex(options, code) orelse return;
    if (std.mem.eql(u8, options[index].data, expected_bytes)) return;
    try collector.add(.{
        .severity = .failure,
        .depth = depth,
        .detail = .{ .duid_mismatch = .{
            .option_code = code,
            .option_index = index,
        } },
    });
}

fn checkTransactionId(
    collector: *Collector,
    packet: *const dhcp6.DecodedPacket,
    options: Options,
    depth: u8,
) err.Error!void {
    const expected = options.expected_transaction_id orelse return;
    if (packet.kind != .client_server) return;
    if (packet.transaction_id == expected) return;
    try collector.add(.{
        .severity = .failure,
        .depth = depth,
        .detail = .{ .transaction_id_mismatch = .{
            .expected = expected,
            .actual = packet.transaction_id,
        } },
    });
}

fn findOptionIndex(options: []const dhcp6.Option, code: u16) ?usize {
    for (options, 0..) |option, index| {
        if (option.code == code) return index;
    }
    return null;
}

fn findSeen(entries: []const SeenEntry, code: u16) ?SeenEntry {
    for (entries) |entry| {
        if (entry.code == code) return entry;
    }
    return null;
}

fn findSeenValue(
    entries: []const SeenEntry,
    code: u16,
    value: u32,
) ?SeenEntry {
    for (entries) |entry| {
        if (entry.code == code and entry.value == value) return entry;
    }
    return null;
}

fn appendSeen(
    allocator: std.mem.Allocator,
    entries: *std.ArrayList(SeenEntry),
    entry: SeenEntry,
) err.Error!void {
    entries.append(allocator, entry) catch return err.Error.OutOfMemory;
}

fn isSingleton(code: u16) bool {
    return switch (code) {
        dhcp6.option_code.ia_na,
        dhcp6.option_code.ia_pd,
        dhcp6.option_code.ia_ta_obsolete,
        dhcp6.option_code.iaaddr,
        dhcp6.option_code.iaprefix,
        dhcp6.option_code.vendor_class,
        dhcp6.option_code.vendor_opts,
        => false,
        else => dhcp6.optionName(code) != null,
    };
}

fn isTopLevelOnly(code: u16) bool {
    return switch (code) {
        dhcp6.option_code.client_id,
        dhcp6.option_code.server_id,
        dhcp6.option_code.ia_na,
        dhcp6.option_code.ia_pd,
        dhcp6.option_code.ia_ta_obsolete,
        dhcp6.option_code.oro,
        dhcp6.option_code.preference,
        dhcp6.option_code.elapsed_time,
        dhcp6.option_code.relay_msg,
        dhcp6.option_code.auth,
        dhcp6.option_code.unicast_obsolete,
        dhcp6.option_code.rapid_commit,
        dhcp6.option_code.user_class,
        dhcp6.option_code.vendor_class,
        dhcp6.option_code.vendor_opts,
        dhcp6.option_code.interface_id,
        dhcp6.option_code.reconf_msg,
        dhcp6.option_code.reconf_accept,
        dhcp6.option_code.info_refresh_time,
        dhcp6.option_code.sol_max_rt,
        dhcp6.option_code.inf_max_rt,
        => true,
        else => false,
    };
}

fn isClientServerOnly(code: u16) bool {
    return switch (code) {
        dhcp6.option_code.client_id,
        dhcp6.option_code.server_id,
        dhcp6.option_code.ia_na,
        dhcp6.option_code.ia_pd,
        dhcp6.option_code.ia_ta_obsolete,
        dhcp6.option_code.iaaddr,
        dhcp6.option_code.iaprefix,
        dhcp6.option_code.oro,
        dhcp6.option_code.preference,
        dhcp6.option_code.elapsed_time,
        dhcp6.option_code.rapid_commit,
        dhcp6.option_code.reconf_msg,
        dhcp6.option_code.reconf_accept,
        dhcp6.option_code.info_refresh_time,
        dhcp6.option_code.sol_max_rt,
        dhcp6.option_code.inf_max_rt,
        => true,
        else => false,
    };
}

/// RFC 9915 §21.7 禁止出现在 ORO 中的 option code。
pub fn oroCodeForbidden(code: u16) bool {
    return switch (code) {
        dhcp6.option_code.client_id,
        dhcp6.option_code.server_id,
        dhcp6.option_code.ia_na,
        dhcp6.option_code.ia_ta_obsolete,
        dhcp6.option_code.iaaddr,
        dhcp6.option_code.oro,
        dhcp6.option_code.preference,
        dhcp6.option_code.elapsed_time,
        dhcp6.option_code.relay_msg,
        dhcp6.option_code.auth,
        dhcp6.option_code.unicast_obsolete,
        dhcp6.option_code.status_code,
        dhcp6.option_code.rapid_commit,
        dhcp6.option_code.user_class,
        dhcp6.option_code.vendor_class,
        dhcp6.option_code.interface_id,
        dhcp6.option_code.reconf_msg,
        dhcp6.option_code.reconf_accept,
        dhcp6.option_code.ia_pd,
        dhcp6.option_code.iaprefix,
        => true,
        else => false,
    };
}

/// 问题代码名（与 `Detail` 的 active tag 一致）。
pub fn issueCode(detail: Detail) []const u8 {
    return @tagName(std.meta.activeTag(detail));
}

/// 问题的人类可读静态说明。
pub fn issueMessage(detail: Detail) []const u8 {
    return switch (detail) {
        .message_not_allowed => "message type is not valid for this receiver role",
        .unknown_message_type => "unknown message type must be discarded by client/server",
        .missing_option => "required option is missing",
        .forbidden_option => "option is forbidden in this message",
        .duplicate_singleton => "singleton option appears more than once",
        .invalid_option_scope => "option appears in an invalid container or message",
        .duplicate_iaid => "IAID is duplicated for this IA option type",
        .duplicate_enterprise => "vendor option duplicates an enterprise number",
        .oro_forbidden_code => "ORO requests an option code that is forbidden",
        .invalid_ia_timers => "T1 is greater than T2 while both are non-zero",
        .invalid_lifetime_order => "preferred lifetime exceeds valid lifetime",
        .obsolete_option => "option is obsolete in RFC 9915",
        .obsolete_status_code => "status code is obsolete in RFC 9915",
        .missing_authentication => "Reconfigure requires an Authentication option",
        .reconfigure_not_unicast => "Reconfigure must be received unicast",
        .relay_hop_count_limit => "Relay-forward hop count reached HOP_COUNT_LIMIT",
        .duid_mismatch => "DUID does not match the expected identifier",
        .transaction_id_mismatch => "transaction ID does not match the request",
        .invalid_relay_message => "Relay Message option does not contain a valid DHCPv6 message",
        .relay_nesting_limit => "relay nesting exceeds the validation limit",
        .invalid_option_value => "known option payload could not be decoded",
    };
}

/// 问题关联的主选项代码（若有）。
pub fn primaryOptionCode(detail: Detail) ?u16 {
    return switch (detail) {
        .missing_option => |value| value.option_code,
        .forbidden_option => |value| value.option_code,
        .duplicate_singleton => |value| value.option_code,
        .invalid_option_scope => |value| value.option_code,
        .duplicate_iaid => |value| value.option_code,
        .duplicate_enterprise => |value| value.option_code,
        .oro_forbidden_code => |value| value.requested_code,
        .invalid_ia_timers => |value| value.option_code,
        .invalid_lifetime_order => |value| value.option_code,
        .obsolete_option => |value| value.option_code,
        .obsolete_status_code => null,
        .duid_mismatch => |value| value.option_code,
        .invalid_option_value => |value| value.option_code,
        else => null,
    };
}

/// 将校验结果格式化为人类可读文本。
pub fn formatResult(
    allocator: std.mem.Allocator,
    result: *const ValidationResult,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "DHCPv6 validation role={s} message={s} ({d}) valid={s} errors={d} warnings={d} truncated={s}\n",
        .{
            result.role.text(),
            result.message_type.name(),
            result.message_type.asU8(),
            if (result.valid()) "true" else "false",
            result.error_count,
            result.warning_count,
            if (result.truncated) "true" else "false",
        },
    );
    for (result.issues) |issue| {
        try out.print(
            allocator,
            "  [{s}] {s}",
            .{ issue.severity.text(), issueCode(issue.detail) },
        );
        if (primaryOptionCode(issue.detail)) |code| {
            try out.print(allocator, " option={d}", .{code});
        }
        try out.print(
            allocator,
            " depth={d}: {s}\n",
            .{ issue.depth, issueMessage(issue.detail) },
        );
    }
    return out.toOwnedSlice(allocator) catch return err.Error.OutOfMemory;
}

fn expectValid(
    allocator: std.mem.Allocator,
    packet: *const dhcp6.DecodedPacket,
    role: Role,
    options: Options,
) !void {
    var result = try validate(allocator, packet, role, options);
    defer result.deinit();
    try std.testing.expect(result.valid());
}

fn expectInvalid(
    allocator: std.mem.Allocator,
    packet: *const dhcp6.DecodedPacket,
    role: Role,
    options: Options,
    minimum_errors: usize,
) !void {
    var result = try validate(allocator, packet, role, options);
    defer result.deinit();
    try std.testing.expect(!result.valid());
    try std.testing.expect(result.error_count >= minimum_errors);
}

test "dhcp6_validation_role_message_matrix" {
    const allocator = std.testing.allocator;
    const solicit = [_]u8{ 1, 0, 0, 1 };
    const advertise = [_]u8{ 2, 0, 0, 1 };
    const reply = [_]u8{ 7, 0, 0, 1 };
    const reconfigure = [_]u8{ 10, 0, 0, 1 };
    const relay_forward = [_]u8{
        12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0,  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
        0,  4, 1, 0, 0, 1,
    };

    var client_solicit = try dhcp6.decode(allocator, &solicit, .{});
    defer client_solicit.deinit();
    {
        var result = try validate(allocator, &client_solicit, .client, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(@as(usize, 1), result.issues.len);
        try std.testing.expectEqual(
            @as(u8, 1),
            result.issues[0].detail.message_not_allowed.message_type,
        );
    }

    var server_advertise = try dhcp6.decode(allocator, &advertise, .{});
    defer server_advertise.deinit();
    {
        var result = try validate(allocator, &server_advertise, .server, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(
            @as(u8, 2),
            result.issues[0].detail.message_not_allowed.message_type,
        );
    }

    var client_reply = try dhcp6.decode(allocator, &reply, .{});
    defer client_reply.deinit();
    {
        var result = try validate(allocator, &client_reply, .client, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(@as(usize, 1), result.issues.len);
        try std.testing.expectEqual(
            dhcp6.option_code.server_id,
            result.issues[0].detail.missing_option.option_code,
        );
    }

    var client_reconfigure = try dhcp6.decode(allocator, &reconfigure, .{});
    defer client_reconfigure.deinit();
    try expectInvalid(allocator, &client_reconfigure, .client, .{}, 4);

    var relay_forward_packet = try dhcp6.decode(
        allocator,
        &relay_forward,
        .{},
    );
    defer relay_forward_packet.deinit();
    try expectValid(allocator, &relay_forward_packet, .relay, .{});

    const unknown = [_]u8{ 99, 0, 0, 1 };
    var unknown_packet = try dhcp6.decode(allocator, &unknown, .{});
    defer unknown_packet.deinit();
    {
        var result = try validate(allocator, &unknown_packet, .client, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(
            @as(u8, 99),
            result.issues[0].detail.unknown_message_type.message_type,
        );
    }
    try expectValid(allocator, &unknown_packet, .relay, .{});
}

test "dhcp6_validation_required_forbidden_duid_and_transaction" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const solicit = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 0x010203,
        .options = &options,
    } });
    defer allocator.free(solicit);
    var packet = try dhcp6.decode(allocator, solicit, .{});
    defer packet.deinit();
    try expectValid(allocator, &packet, .server, .{});

    const bad_solicit_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
    };
    const bad_solicit = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 1,
        .options = &bad_solicit_options,
    } });
    defer allocator.free(bad_solicit);
    var bad_packet = try dhcp6.decode(allocator, bad_solicit, .{});
    defer bad_packet.deinit();
    try expectInvalid(allocator, &bad_packet, .server, .{}, 3);

    const request_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const request = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .request,
        .transaction_id = 2,
        .options = &request_options,
    } });
    defer allocator.free(request);
    var request_packet = try dhcp6.decode(allocator, request, .{});
    defer request_packet.deinit();
    const wrong_server = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 9 };
    {
        var result = try validate(allocator, &request_packet, .server, .{
            .expected_server_duid = &wrong_server,
        });
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(
            dhcp6.option_code.server_id,
            result.issues[0].detail.duid_mismatch.option_code,
        );
    }

    const advertise_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
    };
    const advertise = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .advertise,
        .transaction_id = 0x010203,
        .options = &advertise_options,
    } });
    defer allocator.free(advertise);
    var advertise_packet = try dhcp6.decode(allocator, advertise, .{});
    defer advertise_packet.deinit();
    try expectValid(allocator, &advertise_packet, .client, .{
        .expected_client_duid = &client_duid,
        .expected_transaction_id = 0x010203,
    });
    {
        var result = try validate(allocator, &advertise_packet, .client, .{
            .expected_client_duid = &wrong_server,
            .expected_transaction_id = 0x010204,
        });
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(@as(usize, 2), result.issues.len);
    }

    const reply_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.server_id,
        .data = &server_duid,
    }};
    const reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x010203,
        .options = &reply_options,
    } });
    defer allocator.free(reply);
    var reply_packet = try dhcp6.decode(allocator, reply, .{});
    defer reply_packet.deinit();
    try expectValid(allocator, &reply_packet, .client, .{
        .client_id_expected = false,
        .expected_transaction_id = 0x010203,
    });
    try expectInvalid(allocator, &reply_packet, .client, .{
        .client_id_expected = true,
    }, 1);

    const reply_with_client_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
    };
    const reply_with_client = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x010203,
        .options = &reply_with_client_options,
    } });
    defer allocator.free(reply_with_client);
    var reply_with_client_packet = try dhcp6.decode(
        allocator,
        reply_with_client,
        .{},
    );
    defer reply_with_client_packet.deinit();
    try expectInvalid(allocator, &reply_with_client_packet, .client, .{
        .client_id_expected = false,
    }, 1);

    const empty_ia = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const info_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.oro, .data = &oro },
        .{ .code = dhcp6.option_code.ia_na, .data = &empty_ia },
    };
    const info = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .information_request,
        .transaction_id = 3,
        .options = &info_options,
    } });
    defer allocator.free(info);
    var info_packet = try dhcp6.decode(allocator, info, .{});
    defer info_packet.deinit();
    {
        var result = try validate(allocator, &info_packet, .server, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(
            dhcp6.option_code.ia_na,
            result.issues[0].detail.forbidden_option.option_code,
        );
    }
}

test "dhcp6_validation_scope_duplicates_oro_and_semantics" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const oro_bad = [_]u8{ 0, 1, 0, 17, 0, 23 };
    const iaaddr_payload = [_]u8{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
        0,    0,    0,    0,    0, 0, 0, 1,
        0,    0,    0,    10,   0, 0, 0, 5,
    };
    const ia_na_payload = [_]u8{
        0, 0, 0, 1,
        0, 0, 0, 20,
        0, 0, 0, 10,
        0, 5, 0, 24,
    } ++ iaaddr_payload;
    const options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.oro, .data = &oro_bad },
        .{ .code = dhcp6.option_code.ia_na, .data = &ia_na_payload },
        .{ .code = dhcp6.option_code.ia_na, .data = &ia_na_payload },
        .{ .code = dhcp6.option_code.iaaddr, .data = &iaaddr_payload },
        .{ .code = dhcp6.option_code.ia_ta_obsolete, .data = &.{} },
    };
    const packet_bytes = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 4,
        .options = &options,
    } });
    defer allocator.free(packet_bytes);
    var packet = try dhcp6.decode(allocator, packet_bytes, .{});
    defer packet.deinit();
    {
        var result = try validate(allocator, &packet, .server, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expect(result.error_count >= 4);
        try std.testing.expect(result.warning_count >= 3);
    }
    {
        var result = try validate(allocator, &packet, .server, .{
            .max_issues = 1,
        });
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expect(result.truncated);
        try std.testing.expectEqual(@as(usize, 1), result.issues.len);
        try std.testing.expect(result.error_count >= 4);
    }

    const status_payload = [_]u8{ 0, 5 };
    const reconf_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.reconf_msg, .data = &[_]u8{5} },
        .{ .code = dhcp6.option_code.status_code, .data = &status_payload },
    };
    const reconf = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reconfigure,
        .transaction_id = 5,
        .options = &reconf_options,
    } });
    defer allocator.free(reconf);
    var reconf_packet = try dhcp6.decode(allocator, reconf, .{});
    defer reconf_packet.deinit();
    {
        var result = try validate(allocator, &reconf_packet, .client, .{
            .received_unicast = false,
        });
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expect(result.error_count >= 2);
        try std.testing.expect(result.warning_count >= 1);
    }
}

test "dhcp6_validation_relay_inner_message_and_hop_limit" {
    const allocator = std.testing.allocator;
    const inner = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 7,
        .options = &.{},
    } });
    defer allocator.free(inner);
    const link = try dhcp6.Ipv6Address.parse("2001:db8::1");
    const peer = try dhcp6.Ipv6Address.parse("fe80::1");
    const relay_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.relay_msg,
        .data = inner,
    }};
    const relay = try dhcp6.encode(allocator, .{ .relay = .{
        .message_type = .relay_forw,
        .hop_count = 1,
        .link_address = link,
        .peer_address = peer,
        .options = &relay_options,
    } });
    defer allocator.free(relay);
    var packet = try dhcp6.decode(allocator, relay, .{});
    defer packet.deinit();
    {
        var result = try validate(allocator, &packet, .server, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expect(result.error_count >= 2);
        try std.testing.expectEqual(@as(u8, 1), result.issues[0].depth);
    }

    const high_hop = try dhcp6.encode(allocator, .{ .relay = .{
        .message_type = .relay_forw,
        .hop_count = hop_count_limit,
        .link_address = link,
        .peer_address = peer,
        .options = &relay_options,
    } });
    defer allocator.free(high_hop);
    var high_packet = try dhcp6.decode(allocator, high_hop, .{});
    defer high_packet.deinit();
    {
        var result = try validate(allocator, &high_packet, .relay, .{});
        defer result.deinit();
        try std.testing.expect(!result.valid());
        try std.testing.expectEqual(
            hop_count_limit,
            result.issues[0].detail.relay_hop_count_limit.hop_count,
        );
    }
}

test "dhcp6_validation_deterministic_mutation_fuzz" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const oro = [_]u8{ 0, 23, 0, 24 };
    const options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.oro, .data = &oro },
    };
    const valid = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .solicit,
        .transaction_id = 9,
        .options = &options,
    } });
    defer allocator.free(valid);

    var state: u64 = 0x1234_5678_9abc_def0;
    var buffer: [128]u8 = @splat(0);
    for (0..512) |_| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const length: usize = @intCast((state >> 32) % (valid.len + 1));
        @memset(buffer[0..], 0);
        @memcpy(buffer[0..length], valid[0..length]);
        const mutation_count: usize = @intCast((state & 3) + 1);
        for (0..mutation_count) |_| {
            if (length == 0) break;
            state = state *% 6364136223846793005 +% 1442695040888963407;
            const index: usize = @intCast((state >> 16) % length);
            buffer[index] ^= @truncate((state >> 8) & 0xff);
        }
        if (dhcp6.decode(allocator, buffer[0..length], .{})) |packet_value| {
            var packet = packet_value;
            defer packet.deinit();
            var result = try validate(allocator, &packet, .server, .{});
            defer result.deinit();
            _ = result.valid();
        } else |_| {}
    }
}
