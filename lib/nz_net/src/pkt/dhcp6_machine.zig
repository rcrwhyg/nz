//! DHCPv6 sans-I/O 客户端状态机与重传调度（RFC 9915 §15、§18.2）。
//!
//! 覆盖客户端发起的 Solicit/Advertise/Request/Reply、Rapid Commit、
//! Information-request 及 Confirm/Renew/Rebind/Release/Decline 的单事务驱动。
//! 状态机不打开套接字、不读取系统时钟；发送动作、截止时间和输入报文均由调用方
//! 注入。地址池/租约数据库、服务端策略与 Relay 状态机不在本模块范围。

const std = @import("std");
const err = @import("../err.zig");
const dhcp6 = @import("dhcp6.zig");
const validation = @import("dhcp6_validation.zig");

/// 客户端发起的交换类型。
pub const Exchange = enum {
    address,
    information_request,
    confirm,
    renew,
    rebind,
    release,
    decline,
};

/// 客户端事务状态。
pub const State = enum {
    idle,
    soliciting,
    requesting,
    information_requesting,
    confirming,
    renewing,
    rebinding,
    releasing,
    declining,
    complete,
    failed,

    /// 是否为终态。
    pub fn terminal(self: State) bool {
        return self == .complete or self == .failed;
    }

    /// 稳定小写名。
    pub fn text(self: State) []const u8 {
        return switch (self) {
            .idle => "idle",
            .soliciting => "soliciting",
            .requesting => "requesting",
            .information_requesting => "information-requesting",
            .confirming => "confirming",
            .renewing => "renewing",
            .rebinding => "rebinding",
            .releasing => "releasing",
            .declining => "declining",
            .complete => "complete",
            .failed => "failed",
        };
    }
};

/// 重传失败原因。
pub const FailureReason = enum {
    retransmission_count_exhausted,
    max_duration_exhausted,

    /// 稳定小写名。
    pub fn text(self: FailureReason) []const u8 {
        return switch (self) {
            .retransmission_count_exhausted => "retransmission-count-exhausted",
            .max_duration_exhausted => "max-duration-exhausted",
        };
    }
};

/// RFC 9915 §15 重传参数。
pub const RetransmissionParams = struct {
    /// 初始重传时间 IRT（毫秒）。
    irt_ms: u64,
    /// 最大重传时间 MRT（毫秒）；0 表示无上限。
    mrt_ms: u64 = 0,
    /// 最大发送次数 MRC；0 表示不限。
    mrc: u32 = 0,
    /// 最大持续时长 MRD（毫秒）；0 表示不限。
    mrd_ms: u64 = 0,
    /// 首次发送前的随机延迟上限（毫秒）。
    max_delay_ms: u64 = 0,
    /// Solicit 首次 RT 必须严格大于 IRT。
    positive_first_rand: bool = false,
};

/// 重传调度结果。
pub const RetransmissionAction = union(enum) {
    not_due,
    send,
    failed: FailureReason,
};

/// 可独立测试的确定性重传调度器。
pub const Retransmission = struct {
    params: RetransmissionParams,
    rng_state: u64,
    rt_ms: u64 = 0,
    transmissions: u32 = 0,
    first_tx_ms: ?u64 = null,
    next_deadline_ms: ?u64 = null,
    active: bool = true,

    /// 初始化调度器并安排首次发送时间。
    pub fn init(
        params: RetransmissionParams,
        start_ms: u64,
        seed: u64,
    ) err.Error!Retransmission {
        if (params.irt_ms == 0) return err.Error.InvalidParameter;
        var rng_state = seed;
        const delay = randomInclusive(&rng_state, params.max_delay_ms);
        return .{
            .params = params,
            .rng_state = rng_state,
            .next_deadline_ms = start_ms +| delay,
        };
    }

    /// 当前 RT。
    pub fn rtMs(self: *const Retransmission) u64 {
        return self.rt_ms;
    }

    /// 已发生的发送次数（含首次发送）。
    pub fn transmissionsCount(self: *const Retransmission) u32 {
        return self.transmissions;
    }

    /// 下一次调度截止时间；终态或停止后为 null。
    pub fn nextDeadlineMs(self: *const Retransmission) ?u64 {
        return self.next_deadline_ms;
    }

    /// 停止调度。
    pub fn stop(self: *Retransmission) void {
        self.active = false;
        self.next_deadline_ms = null;
    }

    /// 在调用方时间推进后检查截止时间。
    pub fn onDeadline(
        self: *Retransmission,
        now_ms: u64,
    ) RetransmissionAction {
        if (!self.active) return .not_due;
        const deadline = self.next_deadline_ms orelse return .not_due;
        if (now_ms < deadline) return .not_due;

        if (self.first_tx_ms == null) {
            const random = nextSigned(
                &self.rng_state,
                self.params.positive_first_rand,
            );
            self.rt_ms = applyPermille(self.params.irt_ms, random);
            self.first_tx_ms = now_ms;
            self.transmissions = 1;
            self.next_deadline_ms = boundedDeadline(
                self.params,
                now_ms +| self.rt_ms,
                now_ms,
            );
            return .send;
        }

        if (self.params.mrc != 0 and self.transmissions >= self.params.mrc) {
            self.stop();
            return .{ .failed = .retransmission_count_exhausted };
        }
        const first_tx = self.first_tx_ms.?;
        if (self.params.mrd_ms != 0 and
            now_ms -| first_tx >= self.params.mrd_ms)
        {
            self.stop();
            return .{ .failed = .max_duration_exhausted };
        }

        const random = nextSigned(&self.rng_state, false);
        self.rt_ms = nextRt(self.rt_ms, self.params.mrt_ms, random);
        self.transmissions += 1;
        self.next_deadline_ms = boundedDeadline(
            self.params,
            now_ms +| self.rt_ms,
            first_tx,
        );
        return .send;
    }
};

/// 客户端状态机配置；切片借用调用方内存，需在 `Client` 生命周期内保持有效。
pub const Config = struct {
    exchange: Exchange = .address,
    client_duid: ?[]const u8 = null,
    ia_options: []const dhcp6.Option = &.{},
    oro_extra: []const u16 = &.{},
    server_duid: ?[]const u8 = null,
    rapid_commit: bool = false,
    reconfigure_accept: bool = false,
    include_client_id: bool = true,
    transaction_id: ?u32 = null,
    random_seed: u64 = 1,
    apply_initial_delay: bool = true,
};

/// 发送动作；`message` 借用状态机内部缓冲，在下一次 `poll`/`receive`/`deinit`
/// 前有效。
pub const SendAction = struct {
    message: []const u8,
    transaction_id: u32,
    message_type: dhcp6.MessageType,
    state: State,
    next_deadline_ms: u64,
    transmissions: u32,
};

/// 状态机动作。
pub const Action = union(enum) {
    /// 已调度但尚未到期，或已缓存一个候选 Advertise。
    none,
    /// 输入报文被忽略（角色/事务号/校验不符或不在当前状态）。
    ignored,
    /// 调用方应发送 `message` 并在 `next_deadline_ms` 再次调用 `poll`。
    send: SendAction,
    /// 交换成功结束。
    complete,
    /// 重传调度失败。
    failed: FailureReason,
};

/// DHCPv6 客户端 sans-I/O 状态机。
pub const Client = struct {
    allocator: std.mem.Allocator,
    config: Config,
    state: State = .idle,
    transaction_id: u32 = 0,
    solicit_transaction_id: ?u32 = null,
    exchange_started_ms: ?u64 = null,
    rng_state: u64,
    retransmission: ?Retransmission = null,
    best_preference: ?u8 = null,
    best_server_duid: ?[]u8 = null,
    selected_server_duid: ?[]u8 = null,
    current_message: ?[]u8 = null,
    last_status_code: ?u16 = null,

    /// 初始化并校验静态配置。
    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) err.Error!Client {
        if (config.transaction_id) |tid| {
            if (tid > 0x00ff_ffff) return err.Error.InvalidParameter;
        }
        if (config.exchange == .information_request) {
            if (config.ia_options.len != 0) return err.Error.InvalidParameter;
        } else {
            if (config.ia_options.len == 0) return err.Error.InvalidParameter;
            for (config.ia_options) |option| {
                if (option.code != dhcp6.option_code.ia_na and
                    option.code != dhcp6.option_code.ia_pd)
                {
                    return err.Error.InvalidParameter;
                }
                if (config.exchange == .confirm and
                    option.code != dhcp6.option_code.ia_na)
                {
                    return err.Error.InvalidParameter;
                }
                if (config.exchange == .decline and
                    option.code != dhcp6.option_code.ia_na)
                {
                    return err.Error.InvalidParameter;
                }
            }
        }
        if (config.exchange == .renew or
            config.exchange == .release or
            config.exchange == .decline)
        {
            const server_duid = config.server_duid orelse
                return err.Error.InvalidParameter;
            _ = dhcp6.decodeDuid(server_duid) catch
                return err.Error.InvalidParameter;
        }
        if (config.server_duid) |server_duid| {
            _ = dhcp6.decodeDuid(server_duid) catch
                return err.Error.InvalidParameter;
        }
        if (configIncludesClientId(config)) {
            const client_duid = config.client_duid orelse
                return err.Error.InvalidParameter;
            _ = dhcp6.decodeDuid(client_duid) catch
                return err.Error.InvalidParameter;
        }
        for (config.oro_extra) |code| {
            if (code == 0 or validation.oroCodeForbidden(code)) {
                return err.Error.InvalidParameter;
            }
        }
        return .{
            .allocator = allocator,
            .config = config,
            .rng_state = config.random_seed,
        };
    }

    /// 释放状态机拥有的报文与 DUID 副本。
    pub fn deinit(self: *Client) void {
        if (self.current_message) |message| self.allocator.free(message);
        if (self.best_server_duid) |duid| self.allocator.free(duid);
        if (self.selected_server_duid) |duid| self.allocator.free(duid);
        self.* = undefined;
    }

    /// 启动一个事务；调用方按返回动作发送，或等待 `poll` 到期。
    pub fn start(self: *Client, now_ms: u64) err.Error!Action {
        if (self.state != .idle) return err.Error.InvalidParameter;
        if (self.config.transaction_id) |tid| {
            self.transaction_id = tid;
        } else {
            self.transaction_id = self.nextTransactionId();
        }
        if (self.config.exchange == .address) {
            self.solicit_transaction_id = self.transaction_id;
        }
        self.state = initialState(self.config.exchange);
        self.retransmission = try Retransmission.init(
            paramsFor(self.state, self.config.apply_initial_delay),
            now_ms,
            self.nextNonce(),
        );
        return self.poll(now_ms);
    }

    /// 推进时间并在到期时产生重传或下一个交换阶段动作。
    pub fn poll(self: *Client, now_ms: u64) err.Error!Action {
        if (self.state == .idle or self.state.terminal()) return .none;
        if (self.retransmission == null) return .none;
        const deadline = self.retransmission.?.nextDeadlineMs() orelse return .none;
        if (now_ms < deadline) return .none;

        if (self.state == .soliciting and self.best_server_duid != null) {
            return self.beginRequest(now_ms);
        }

        const scheduler = &self.retransmission.?;
        switch (scheduler.onDeadline(now_ms)) {
            .not_due => return .none,
            .failed => |reason| {
                self.state = .failed;
                return .{ .failed = reason };
            },
            .send => {
                if (self.exchange_started_ms == null) {
                    self.exchange_started_ms = now_ms;
                }
                const message = try self.buildCurrentMessage(now_ms);
                try self.replaceCurrentMessage(message);
                return self.sendAction();
            },
        }
    }

    /// 注入一条收到的 DHCPv6 消息并返回状态动作。
    pub fn receive(
        self: *Client,
        now_ms: u64,
        bytes: []const u8,
    ) err.Error!Action {
        if (self.state == .idle or self.state.terminal()) return .ignored;
        var packet = dhcp6.decode(self.allocator, bytes, .{}) catch
            return .ignored;
        defer packet.deinit();
        if (packet.kind != .client_server) return .ignored;

        if (self.state == .requesting and
            self.config.rapid_commit and
            self.solicit_transaction_id != null and
            packet.message_type.asU8() == 7 and
            packet.transaction_id == self.solicit_transaction_id.? and
            packet.hasOption(dhcp6.option_code.rapid_commit))
        {
            var rapid_result = try validation.validate(
                self.allocator,
                &packet,
                .client,
                .{
                    .expected_client_duid = if (self.clientIdIncluded())
                        self.config.client_duid
                    else
                        null,
                    .expected_transaction_id = self.solicit_transaction_id,
                    .client_id_expected = self.clientIdIncluded(),
                },
            );
            defer rapid_result.deinit();
            if (!rapid_result.valid()) return .ignored;
            self.recordResponse(&packet);
            self.finish();
            return .complete;
        }

        var result = try validation.validate(
            self.allocator,
            &packet,
            .client,
            .{
                .expected_client_duid = if (self.clientIdIncluded())
                    self.config.client_duid
                else
                    null,
                .expected_transaction_id = self.transaction_id,
                .client_id_expected = if (packet.message_type.asU8() == 7)
                    self.clientIdIncluded()
                else
                    null,
            },
        );
        defer result.deinit();
        if (!result.valid()) return .ignored;

        switch (self.state) {
            .soliciting => switch (packet.message_type) {
                .advertise => {
                    const preference = preferenceValue(&packet);
                    if (self.best_preference == null or
                        preference > self.best_preference.?)
                    {
                        const server_data = packet.findOption(
                            dhcp6.option_code.server_id,
                        ).?;
                        const copied = self.allocator.dupe(
                            u8,
                            server_data,
                        ) catch return err.Error.OutOfMemory;
                        if (self.best_server_duid) |old| {
                            self.allocator.free(old);
                        }
                        self.best_server_duid = copied;
                        self.best_preference = preference;
                    }
                    if (self.best_preference.? == 255) {
                        return self.beginRequest(now_ms);
                    }
                    return .none;
                },
                .reply => {
                    if (!self.config.rapid_commit or
                        !packet.hasOption(dhcp6.option_code.rapid_commit))
                    {
                        return .ignored;
                    }
                    self.recordResponse(&packet);
                    self.finish();
                    return .complete;
                },
                else => return .ignored,
            },
            .requesting,
            .information_requesting,
            .confirming,
            .renewing,
            .rebinding,
            .releasing,
            .declining,
            => {
                if (packet.message_type.asU8() != 7) return .ignored;
                self.recordResponse(&packet);
                self.finish();
                return .complete;
            },
            else => return .ignored,
        }
    }

    /// 当前状态。
    pub fn currentState(self: *const Client) State {
        return self.state;
    }

    /// 当前事务 ID；尚未启动时为 null。
    pub fn transactionId(self: *const Client) ?u32 {
        if (self.state == .idle) return null;
        return self.transaction_id;
    }

    /// 下一截止时间。
    pub fn nextDeadlineMs(self: *const Client) ?u64 {
        return if (self.retransmission) |scheduler|
            scheduler.nextDeadlineMs()
        else
            null;
    }

    /// Reply 中的顶层 Status Code；未收到 Reply 时为 null。
    pub fn lastStatusCode(self: *const Client) ?u16 {
        return self.last_status_code;
    }

    fn beginRequest(
        self: *Client,
        now_ms: u64,
    ) err.Error!Action {
        const server_duid = self.best_server_duid orelse
            return err.Error.InvalidParameter;
        if (self.selected_server_duid) |old| self.allocator.free(old);
        self.selected_server_duid = server_duid;
        self.best_server_duid = null;
        self.best_preference = null;
        self.transaction_id = self.nextTransactionId();
        self.state = .requesting;
        self.exchange_started_ms = null;
        self.last_status_code = null;
        self.retransmission = try Retransmission.init(
            paramsFor(.requesting, self.config.apply_initial_delay),
            now_ms,
            self.nextNonce(),
        );
        const scheduler = &self.retransmission.?;
        switch (scheduler.onDeadline(now_ms)) {
            .send => {},
            else => return err.Error.InvalidParameter,
        }
        self.exchange_started_ms = now_ms;
        const message = try self.buildCurrentMessage(now_ms);
        try self.replaceCurrentMessage(message);
        return self.sendAction();
    }

    fn finish(self: *Client) void {
        self.state = .complete;
        if (self.retransmission) |*scheduler| scheduler.stop();
    }

    fn recordResponse(self: *Client, packet: *const dhcp6.DecodedPacket) void {
        self.last_status_code = 0;
        const data = packet.findOption(dhcp6.option_code.status_code) orelse
            return;
        const status = dhcp6.decodeStatus(data) catch return;
        self.last_status_code = status.code;
    }

    fn sendAction(self: *Client) Action {
        const scheduler = &self.retransmission.?;
        return .{ .send = .{
            .message = self.current_message.?,
            .transaction_id = self.transaction_id,
            .message_type = messageTypeForState(self.state),
            .state = self.state,
            .next_deadline_ms = scheduler.nextDeadlineMs().?,
            .transmissions = scheduler.transmissionsCount(),
        } };
    }

    fn replaceCurrentMessage(
        self: *Client,
        message: []u8,
    ) err.Error!void {
        if (self.current_message) |old| self.allocator.free(old);
        self.current_message = message;
    }

    fn buildCurrentMessage(
        self: *Client,
        now_ms: u64,
    ) err.Error![]u8 {
        const message_type = messageTypeForState(self.state);
        var options: std.ArrayList(dhcp6.Option) = .empty;
        defer options.deinit(self.allocator);

        if (self.clientIdIncluded()) {
            try options.append(self.allocator, .{
                .code = dhcp6.option_code.client_id,
                .data = self.config.client_duid.?,
            });
        }

        const server_duid: ?[]const u8 = switch (message_type) {
            .request => self.selected_server_duid,
            .renew, .release, .decline, .information_request => self.config.server_duid,
            else => null,
        };
        if (server_duid) |duid| {
            try options.append(self.allocator, .{
                .code = dhcp6.option_code.server_id,
                .data = duid,
            });
        }

        const started = self.exchange_started_ms orelse now_ms;
        const elapsed_ms = now_ms -| started;
        const centiseconds: u16 = @intCast(@min(elapsed_ms / 10, 0xffff));
        var elapsed_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &elapsed_buf, centiseconds, .big);
        try options.append(self.allocator, .{
            .code = dhcp6.option_code.elapsed_time,
            .data = &elapsed_buf,
        });

        if (message_type.asU8() != 11) {
            for (self.config.ia_options) |option| {
                try options.append(self.allocator, option);
            }
        }

        var oro_codes: std.ArrayList(u16) = .empty;
        defer oro_codes.deinit(self.allocator);
        var oro_storage: ?[]u8 = null;
        defer if (oro_storage) |bytes| self.allocator.free(bytes);
        var use_oro = false;
        switch (message_type) {
            .solicit, .request, .renew, .rebind => {
                use_oro = true;
                try appendUniqueCode(
                    self.allocator,
                    &oro_codes,
                    dhcp6.option_code.sol_max_rt,
                );
            },
            .information_request => {
                use_oro = true;
                try appendUniqueCode(
                    self.allocator,
                    &oro_codes,
                    dhcp6.option_code.inf_max_rt,
                );
                try appendUniqueCode(
                    self.allocator,
                    &oro_codes,
                    dhcp6.option_code.info_refresh_time,
                );
            },
            else => {},
        }
        if (use_oro) {
            for (self.config.oro_extra) |code| {
                try appendUniqueCode(self.allocator, &oro_codes, code);
            }
            oro_storage = try dhcp6.encodeOro(
                self.allocator,
                oro_codes.items,
            );
            try options.append(self.allocator, .{
                .code = dhcp6.option_code.oro,
                .data = oro_storage.?,
            });
        }

        if (message_type.asU8() == 1 and self.config.rapid_commit) {
            try options.append(self.allocator, .{
                .code = dhcp6.option_code.rapid_commit,
                .data = &.{},
            });
        }
        if (self.config.reconfigure_accept and
            (message_type.asU8() == 1 or
                message_type.asU8() == 3 or
                message_type.asU8() == 5 or
                message_type.asU8() == 6))
        {
            try options.append(self.allocator, .{
                .code = dhcp6.option_code.reconf_accept,
                .data = &.{},
            });
        }

        const wire = try dhcp6.encode(self.allocator, .{ .client_server = .{
            .message_type = message_type,
            .transaction_id = self.transaction_id,
            .options = options.items,
        } });
        errdefer self.allocator.free(wire);

        var checked = try validation.validateBytes(
            self.allocator,
            wire,
            .server,
            .{},
        );
        defer checked.deinit();
        if (!checked.valid()) return err.Error.InvalidParameter;
        return wire;
    }

    fn clientIdIncluded(self: *const Client) bool {
        return configIncludesClientId(self.config);
    }

    fn nextNonce(self: *Client) u64 {
        return nextRandom(&self.rng_state);
    }

    fn nextTransactionId(self: *Client) u32 {
        return @intCast(self.nextNonce() & 0x00ff_ffff);
    }
};

fn configIncludesClientId(config: Config) bool {
    return config.exchange != .information_request or config.include_client_id;
}

fn initialState(exchange: Exchange) State {
    return switch (exchange) {
        .address => .soliciting,
        .information_request => .information_requesting,
        .confirm => .confirming,
        .renew => .renewing,
        .rebind => .rebinding,
        .release => .releasing,
        .decline => .declining,
    };
}

fn messageTypeForState(state: State) dhcp6.MessageType {
    return switch (state) {
        .soliciting => .solicit,
        .requesting => .request,
        .information_requesting => .information_request,
        .confirming => .confirm,
        .renewing => .renew,
        .rebinding => .rebind,
        .releasing => .release,
        .declining => .decline,
        else => .{ .other = 0 },
    };
}

fn paramsFor(
    state: State,
    apply_initial_delay: bool,
) RetransmissionParams {
    const initial_delay: u64 = if (apply_initial_delay) 1000 else 0;
    return switch (state) {
        .soliciting => .{
            .irt_ms = 1000,
            .mrt_ms = 3_600_000,
            .max_delay_ms = initial_delay,
            .positive_first_rand = true,
        },
        .requesting => .{
            .irt_ms = 1000,
            .mrt_ms = 30_000,
            .mrc = 10,
        },
        .information_requesting => .{
            .irt_ms = 1000,
            .mrt_ms = 3_600_000,
            .max_delay_ms = initial_delay,
        },
        .confirming => .{
            .irt_ms = 1000,
            .mrt_ms = 4_000,
            .mrd_ms = 10_000,
            .max_delay_ms = initial_delay,
        },
        .renewing => .{
            .irt_ms = 10_000,
            .mrt_ms = 600_000,
        },
        .rebinding => .{
            .irt_ms = 10_000,
            .mrt_ms = 600_000,
        },
        .releasing, .declining => .{
            .irt_ms = 1000,
            .mrc = 4,
        },
        else => .{ .irt_ms = 1000 },
    };
}

fn preferenceValue(packet: *const dhcp6.DecodedPacket) u8 {
    const data = packet.findOption(dhcp6.option_code.preference) orelse
        return 0;
    if (data.len != 1) return 0;
    return data[0];
}

fn appendUniqueCode(
    allocator: std.mem.Allocator,
    codes: *std.ArrayList(u16),
    code: u16,
) err.Error!void {
    for (codes.items) |existing| {
        if (existing == code) return;
    }
    codes.append(allocator, code) catch return err.Error.OutOfMemory;
}

fn boundedDeadline(
    params: RetransmissionParams,
    rt_deadline: u64,
    first_tx_ms: u64,
) u64 {
    if (params.mrd_ms == 0) return rt_deadline;
    return @min(rt_deadline, first_tx_ms +| params.mrd_ms);
}

fn nextRt(previous: u64, max_rt: u64, random: i64) u64 {
    const doubled = std.math.mul(u64, previous, 2) catch
        std.math.maxInt(u64);
    var rt = applyPermille(doubled, random);
    if (max_rt != 0 and rt > max_rt) {
        rt = applyPermille(max_rt, random);
    }
    return rt;
}

fn applyPermille(base: u64, permille: i64) u64 {
    const magnitude: u64 = @intCast(
        if (permille < 0) -permille else permille,
    );
    const delta_128 = (@as(u128, base) * @as(u128, magnitude)) / 1000;
    if (permille < 0) {
        const delta: u64 = @intCast(delta_128);
        return base - delta;
    }
    const total = @as(u128, base) + delta_128;
    if (total > std.math.maxInt(u64)) return std.math.maxInt(u64);
    return @intCast(total);
}

fn nextSigned(rng_state: *u64, positive_first: bool) i64 {
    const sample = nextRandom(rng_state);
    if (positive_first) return @intCast(1 + sample % 100);
    return @as(i64, @intCast(sample % 201)) - 100;
}

fn randomInclusive(rng_state: *u64, upper: u64) u64 {
    if (upper == std.math.maxInt(u64)) return nextRandom(rng_state);
    return nextRandom(rng_state) % (upper + 1);
}

fn nextRandom(state: *u64) u64 {
    state.* +%= 0x9E3779B97F4A7C15;
    var value = state.*;
    value = (value ^ (value >> 30)) *% 0xBF58476D1CE4E5B9;
    value = (value ^ (value >> 27)) *% 0x94D049BB133111EB;
    return value ^ (value >> 31);
}

fn expectSend(action: Action) !SendAction {
    return switch (action) {
        .send => |value| value,
        else => error.UnexpectedAction,
    };
}

test "dhcp6_retransmission_schedule_backoff_and_limits" {
    var retransmission = try Retransmission.init(.{
        .irt_ms = 1000,
        .mrt_ms = 30_000,
        .mrc = 3,
    }, 0, 7);
    try std.testing.expectEqual(@as(?u64, 0), retransmission.nextDeadlineMs());
    try std.testing.expectEqual(
        RetransmissionAction.send,
        retransmission.onDeadline(0),
    );
    const first_rt = retransmission.rtMs();
    try std.testing.expect(first_rt >= 900 and first_rt <= 1100);
    try std.testing.expectEqual(@as(u32, 1), retransmission.transmissionsCount());

    const deadline = retransmission.nextDeadlineMs().?;
    try std.testing.expectEqual(
        RetransmissionAction.send,
        retransmission.onDeadline(deadline),
    );
    try std.testing.expectEqual(@as(u32, 2), retransmission.transmissionsCount());
    try std.testing.expect(retransmission.rtMs() >= first_rt * 9 / 5);
    try std.testing.expect(retransmission.rtMs() <= first_rt * 11 / 5);

    try std.testing.expectEqual(
        RetransmissionAction.send,
        retransmission.onDeadline(retransmission.nextDeadlineMs().?),
    );
    try std.testing.expectEqual(@as(u32, 3), retransmission.transmissionsCount());
    const final_action = retransmission.onDeadline(
        retransmission.nextDeadlineMs().?,
    );
    try std.testing.expectEqual(
        FailureReason.retransmission_count_exhausted,
        final_action.failed,
    );
    try std.testing.expect(retransmission.nextDeadlineMs() == null);

    var mrd = try Retransmission.init(.{
        .irt_ms = 1000,
        .mrt_ms = 4000,
        .mrd_ms = 100,
    }, 0, 8);
    try std.testing.expectEqual(RetransmissionAction.send, mrd.onDeadline(0));
    try std.testing.expectEqual(@as(?u64, 100), mrd.nextDeadlineMs());
    try std.testing.expectEqual(
        FailureReason.max_duration_exhausted,
        mrd.onDeadline(100).failed,
    );

    var solicit = try Retransmission.init(.{
        .irt_ms = 1000,
        .mrt_ms = 3_600_000,
        .positive_first_rand = true,
    }, 0, 9);
    try std.testing.expectEqual(RetransmissionAction.send, solicit.onDeadline(0));
    try std.testing.expect(solicit.rtMs() > 1000);
}

fn testIaPayload() [12]u8 {
    return .{
        0, 0, 0, 1,
        0, 0, 0, 0,
        0, 0, 0, 0,
    };
}

test "dhcp6_client_solicit_request_retransmission_and_validation" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const ia_payload = testIaPayload();
    const ia_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.ia_na,
        .data = &ia_payload,
    }};
    const extra_oro = [_]u16{ 23, 24 };
    var client = try Client.init(allocator, .{
        .exchange = .address,
        .client_duid = &client_duid,
        .ia_options = &ia_options,
        .oro_extra = &extra_oro,
        .transaction_id = 1,
        .random_seed = 42,
        .apply_initial_delay = false,
    });
    defer client.deinit();

    var action = try client.start(0);
    var send = try expectSend(action);
    try std.testing.expectEqual(State.soliciting, send.state);
    try std.testing.expectEqual(@as(u8, 1), send.message_type.asU8());
    var decoded = try dhcp6.decode(allocator, send.message, .{});
    defer decoded.deinit();
    try std.testing.expect(decoded.hasOption(dhcp6.option_code.client_id));
    try std.testing.expect(decoded.hasOption(dhcp6.option_code.ia_na));
    try std.testing.expect(decoded.hasOption(dhcp6.option_code.oro));
    const oro = try dhcp6.decodeOro(
        allocator,
        decoded.findOption(dhcp6.option_code.oro).?,
    );
    defer allocator.free(oro);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 82, 23, 24 }, oro);
    try std.testing.expectEqual(@as(u16, 0), elapsedCentiseconds(decoded.findOption(
        dhcp6.option_code.elapsed_time,
    ).?));

    const first_deadline = send.next_deadline_ms;
    try std.testing.expectEqual(Action.none, try client.poll(first_deadline - 1));
    action = try client.poll(first_deadline);
    send = try expectSend(action);
    try std.testing.expectEqual(State.soliciting, send.state);
    try std.testing.expectEqual(@as(u32, 2), send.transmissions);
    var retransmitted = try dhcp6.decode(allocator, send.message, .{});
    defer retransmitted.deinit();
    try std.testing.expectEqual(
        @as(u16, @intCast(@min(first_deadline / 10, 0xffff))),
        elapsedCentiseconds(retransmitted.findOption(
            dhcp6.option_code.elapsed_time,
        ).?),
    );

    const advertise_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.preference, .data = &[_]u8{10} },
    };
    const advertise = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .advertise,
        .transaction_id = 1,
        .options = &advertise_options,
    } });
    defer allocator.free(advertise);
    try std.testing.expectEqual(
        Action.none,
        try client.receive(first_deadline, advertise),
    );
    try std.testing.expectEqual(State.soliciting, client.currentState());

    action = try client.poll(send.next_deadline_ms);
    send = try expectSend(action);
    try std.testing.expectEqual(State.requesting, send.state);
    try std.testing.expect(send.transaction_id != 1);
    var request = try dhcp6.decode(allocator, send.message, .{});
    defer request.deinit();
    try std.testing.expect(request.hasOption(dhcp6.option_code.server_id));
    try std.testing.expectEqualSlices(
        u8,
        &server_duid,
        request.findOption(dhcp6.option_code.server_id).?,
    );

    const reply_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
    };
    const reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = send.transaction_id,
        .options = &reply_options,
    } });
    defer allocator.free(reply);
    try std.testing.expectEqual(
        Action.complete,
        try client.receive(send.next_deadline_ms, reply),
    );
    try std.testing.expectEqual(State.complete, client.currentState());
    try std.testing.expectEqual(@as(?u16, 0), client.lastStatusCode());
    try std.testing.expect(client.nextDeadlineMs() == null);
}

test "dhcp6_client_rapid_commit_preference_and_information_request" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const ia_payload = testIaPayload();
    const ia_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.ia_na,
        .data = &ia_payload,
    }};
    var client = try Client.init(allocator, .{
        .exchange = .address,
        .client_duid = &client_duid,
        .ia_options = &ia_options,
        .rapid_commit = true,
        .transaction_id = 0x102030,
        .random_seed = 7,
        .apply_initial_delay = false,
    });
    defer client.deinit();
    var action = try client.start(0);
    var send = try expectSend(action);
    try std.testing.expectEqual(@as(u8, 1), send.message_type.asU8());

    const advertise_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.preference, .data = &[_]u8{255} },
    };
    const advertise = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .advertise,
        .transaction_id = 0x102030,
        .options = &advertise_options,
    } });
    defer allocator.free(advertise);
    action = try client.receive(send.next_deadline_ms, advertise);
    const request_send = try expectSend(action);
    try std.testing.expectEqual(State.requesting, request_send.state);
    try std.testing.expect(request_send.transaction_id != 0x102030);

    const rapid_reply_options = [_]dhcp6.Option{
        .{ .code = dhcp6.option_code.client_id, .data = &client_duid },
        .{ .code = dhcp6.option_code.server_id, .data = &server_duid },
        .{ .code = dhcp6.option_code.rapid_commit, .data = &.{} },
    };
    const rapid_reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = 0x102030,
        .options = &rapid_reply_options,
    } });
    defer allocator.free(rapid_reply);
    try std.testing.expectEqual(
        Action.complete,
        try client.receive(request_send.next_deadline_ms, rapid_reply),
    );

    const extra_oro = [_]u16{23};
    var info = try Client.init(allocator, .{
        .exchange = .information_request,
        .include_client_id = false,
        .oro_extra = &extra_oro,
        .transaction_id = 0x010203,
        .random_seed = 11,
        .apply_initial_delay = false,
    });
    defer info.deinit();
    action = try info.start(0);
    send = try expectSend(action);
    try std.testing.expectEqual(@as(u8, 11), send.message_type.asU8());
    var decoded = try dhcp6.decode(allocator, send.message, .{});
    defer decoded.deinit();
    try std.testing.expect(!decoded.hasOption(dhcp6.option_code.client_id));
    try std.testing.expect(!decoded.hasOption(dhcp6.option_code.ia_na));
    const oro = try dhcp6.decodeOro(
        allocator,
        decoded.findOption(dhcp6.option_code.oro).?,
    );
    defer allocator.free(oro);
    try std.testing.expectEqualSlices(u16, &[_]u16{ 83, 32, 23 }, oro);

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
    try std.testing.expectEqual(
        Action.complete,
        try info.receive(send.next_deadline_ms, reply),
    );
}

test "dhcp6_client_one_step_exchanges_and_invalid_configuration" {
    const allocator = std.testing.allocator;
    const client_duid = [_]u8{ 0, 3, 0, 1, 2, 0, 0x5e, 0x10, 0, 1 };
    const server_duid = [_]u8{ 0, 2, 0, 0, 0x7e, 0xd9, 0x0c, 0xc0, 1, 2, 3 };
    const ia_payload = testIaPayload();
    const ia_options = [_]dhcp6.Option{.{
        .code = dhcp6.option_code.ia_na,
        .data = &ia_payload,
    }};

    const cases = [_]struct {
        exchange: Exchange,
        message_type: u8,
        state: State,
        needs_server: bool,
    }{
        .{ .exchange = .confirm, .message_type = 4, .state = .confirming, .needs_server = false },
        .{ .exchange = .renew, .message_type = 5, .state = .renewing, .needs_server = true },
        .{ .exchange = .rebind, .message_type = 6, .state = .rebinding, .needs_server = false },
        .{ .exchange = .release, .message_type = 8, .state = .releasing, .needs_server = true },
        .{ .exchange = .decline, .message_type = 9, .state = .declining, .needs_server = true },
    };
    for (cases, 0..) |case, index| {
        var client = try Client.init(allocator, .{
            .exchange = case.exchange,
            .client_duid = &client_duid,
            .server_duid = if (case.needs_server) &server_duid else null,
            .ia_options = &ia_options,
            .transaction_id = 0x1000 + @as(u32, @intCast(index)),
            .random_seed = 10 + @as(u64, @intCast(index)),
            .apply_initial_delay = false,
        });
        defer client.deinit();
        const action = try client.start(0);
        const send = try expectSend(action);
        try std.testing.expectEqual(case.state, send.state);
        try std.testing.expectEqual(case.message_type, send.message_type.asU8());
        try expectOneStepReply(allocator, &client, send, &client_duid, &server_duid);
    }

    try std.testing.expectError(
        err.Error.InvalidParameter,
        Client.init(allocator, .{
            .exchange = .information_request,
            .ia_options = &ia_options,
        }),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Client.init(allocator, .{
            .exchange = .renew,
            .client_duid = &client_duid,
            .ia_options = &ia_options,
        }),
    );
    const forbidden_oro = [_]u16{1};
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Client.init(allocator, .{
            .exchange = .information_request,
            .oro_extra = &forbidden_oro,
        }),
    );
}

fn expectOneStepReply(
    allocator: std.mem.Allocator,
    client: *Client,
    send: SendAction,
    client_duid: []const u8,
    server_duid: []const u8,
) !void {
    var options: std.ArrayList(dhcp6.Option) = .empty;
    defer options.deinit(allocator);
    try options.append(allocator, .{
        .code = dhcp6.option_code.client_id,
        .data = client_duid,
    });
    try options.append(allocator, .{
        .code = dhcp6.option_code.server_id,
        .data = server_duid,
    });
    const reply = try dhcp6.encode(allocator, .{ .client_server = .{
        .message_type = .reply,
        .transaction_id = send.transaction_id,
        .options = options.items,
    } });
    defer allocator.free(reply);
    try std.testing.expectEqual(
        Action.complete,
        try client.receive(send.next_deadline_ms, reply),
    );
}

test "dhcp6_retransmission_schedule_is_deterministic" {
    var first = try Retransmission.init(.{
        .irt_ms = 1000,
        .mrt_ms = 30_000,
        .mrc = 4,
        .max_delay_ms = 1000,
    }, 100, 99);
    var second = try Retransmission.init(.{
        .irt_ms = 1000,
        .mrt_ms = 30_000,
        .mrc = 4,
        .max_delay_ms = 1000,
    }, 100, 99);
    try std.testing.expectEqual(
        first.nextDeadlineMs().?,
        second.nextDeadlineMs().?,
    );
    const first_time = first.nextDeadlineMs().?;
    try std.testing.expectEqual(RetransmissionAction.send, first.onDeadline(first_time));
    try std.testing.expectEqual(RetransmissionAction.send, second.onDeadline(first_time));
    try std.testing.expectEqual(first.rtMs(), second.rtMs());
    try std.testing.expectEqual(first.nextDeadlineMs(), second.nextDeadlineMs());
}

fn elapsedCentiseconds(data: []const u8) u16 {
    return std.mem.readInt(u16, data[0..2], .big);
}
