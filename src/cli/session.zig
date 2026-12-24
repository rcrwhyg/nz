//! M2 会话运行时：可注入步骤、流队列、资源上限、取消/超时与历史。
//!
//! 会话不依赖 OS 子进程或临时命令文件；调用方通过 `Manager` 和 `Driver`
//! 在同一进程中驱动溢出上限明确的长时会话。

const std = @import("std");

/// 单次 manager 内单调递增的会话号。
pub const SessionId = u64;

/// 会话推进模式。`background` 表示对象留在 manager 中跨 API 调用推进。
pub const Mode = enum {
    /// 调用方在前台循环推进并消费事件。
    foreground,
    /// 调用方保留会话并可在多个 API 调用间逐步推进。
    background,

    /// 稳定小写名。
    pub fn text(self: Mode) []const u8 {
        return switch (self) {
            .foreground => "foreground",
            .background => "background",
        };
    }
};

/// 会话状态。
pub const State = enum {
    /// 可推进。
    running,
    /// 已暂停；`step` 不调用 job。
    paused,
    /// 等待 stdin。
    waiting_input,
    /// 输出队列满，等待消费或丢弃空间。
    waiting_output,
    /// 成功完成。
    completed,
    /// job 报告失败。
    failed,
    /// 已取消。
    cancelled,
    /// 超过逻辑超时期限。
    timed_out,

    /// 是否为终态。
    pub fn isTerminal(self: State) bool {
        return switch (self) {
            .completed, .failed, .cancelled, .timed_out => true,
            else => false,
        };
    }

    /// 稳定小写名。
    pub fn text(self: State) []const u8 {
        return switch (self) {
            .running => "running",
            .paused => "paused",
            .waiting_input => "waiting_input",
            .waiting_output => "waiting_output",
            .completed => "completed",
            .failed => "failed",
            .cancelled => "cancelled",
            .timed_out => "timed_out",
        };
    }
};

/// 输出队列满时的显式背压策略。
pub const DropPolicy = enum {
    /// 返回 blocked，等消费端取出事件后再推进。
    block,
    /// 淘汰队首旧事件。
    drop_oldest,
    /// 保留队列，丢弃新事件。
    drop_newest,

    /// 稳定小写名。
    pub fn text(self: DropPolicy) []const u8 {
        return switch (self) {
            .block => "block",
            .drop_oldest => "drop-oldest",
            .drop_newest => "drop-newest",
        };
    }

    /// 解析稳定名。
    pub fn parse(text_value: []const u8) ?DropPolicy {
        if (std.mem.eql(u8, text_value, "block")) return .block;
        if (std.mem.eql(u8, text_value, "drop-oldest")) return .drop_oldest;
        if (std.mem.eql(u8, text_value, "drop-newest")) return .drop_newest;
        return null;
    }
};

/// session manager 的硬资源上限。
pub const Limits = struct {
    /// 保留的会话记录上限（含已结束历史）。
    max_sessions: usize = 64,
    /// 同时活动的会话上限。
    max_active_sessions: usize = 8,
    /// 每会话事件队列条数。
    max_queue_events: usize = 64,
    /// 每会话事件队列字节数。
    max_queue_bytes: usize = 256 * 1024,
    /// 未读取 stdin 字节上限。
    max_input_bytes: usize = 256 * 1024,
    /// 单会话 stdout/stderr 接收总字节上限。
    max_output_bytes: usize = 4 * 1024 * 1024,
    /// 队列满时默认策略。
    drop_policy: DropPolicy = .block,
};

/// 启动会话时的可覆盖参数。
pub const StartOptions = struct {
    /// 上下文推进模式。
    mode: Mode = .foreground,
    /// 逻辑时钟超时毫秒；空表示无超时。
    timeout_ms: ?u64 = null,
    /// 覆盖 manager 的队列丢弃策略。
    drop_policy: ?DropPolicy = null,
    /// 覆盖 manager 的单会话队列条数。
    max_queue_events: ?usize = null,
    /// 覆盖 manager 的单会话队列字节数。
    max_queue_bytes: ?usize = null,
    /// 覆盖 manager 的单会话输出总字节。
    max_output_bytes: ?usize = null,
};

/// 会话事件类型。
pub const EventKind = enum {
    /// 会话启动。
    started,
    /// stdout 输出。
    output,
    /// stderr 输出。
    stderr,
    /// 已暂停。
    paused,
    /// 已恢复。
    resumed,
    /// 正常完成。
    completed,
    /// job 失败。
    failed,
    /// 已取消。
    cancelled,
    /// 已超时。
    timed_out,

    /// 稳定小写名。
    pub fn text(self: EventKind) []const u8 {
        return switch (self) {
            .started => "started",
            .output => "output",
            .stderr => "stderr",
            .paused => "paused",
            .resumed => "resumed",
            .completed => "completed",
            .failed => "failed",
            .cancelled => "cancelled",
            .timed_out => "timed_out",
        };
    }
};

/// 事件所属逻辑流。
pub const StreamKind = enum {
    /// 生命周期/控制事件。
    control,
    /// stdout。
    stdout,
    /// stderr。
    stderr,

    /// 稳定小写名。
    pub fn text(self: StreamKind) []const u8 {
        return switch (self) {
            .control => "control",
            .stdout => "stdout",
            .stderr => "stderr",
        };
    }
};

/// 队列与资源的可观测计数。
pub const Metrics = struct {
    /// 已入队事件总数（含控制事件）。
    accepted_events: u64 = 0,
    /// 已入队事件总字节。
    accepted_bytes: u64 = 0,
    /// 因策略或上限丢弃的事件数。
    dropped_events: u64 = 0,
    /// 因策略或上限丢弃的字节。
    dropped_bytes: u64 = 0,
    /// `.block` 策略触发的背压次数。
    backpressure_blocks: u64 = 0,
    /// 已接收 stdout/stderr 字节。
    output_bytes: u64 = 0,
    /// 已追加 stdin 字节。
    input_bytes: u64 = 0,
    /// 当前队列事件数。
    queued_events: usize = 0,
    /// 当前队列字节数。
    queued_bytes: usize = 0,
};

/// 已入队事件。取出后调用 `Manager.releaseEvent` 释放。
pub const Event = struct {
    /// 会话内单调事件序号。
    seq: u64,
    /// 所属会话。
    session_id: SessionId,
    /// 事件类型。
    kind: EventKind,
    /// 所属流。
    stream: StreamKind,
    /// 事件文本（由 manager allocator 拥有）。
    text: []u8,
    /// 终态退出码。
    exit_code: ?i32 = null,
    /// 入队后的指标快照。
    metrics: Metrics,
};

/// 会话历史快照。字符串归 manager 所有，直到 `deinit`。
pub const SessionSnapshot = struct {
    /// 会话号。
    id: SessionId,
    /// 第一阶段工具号（若有）。
    tool_id: ?u32,
    /// 展示名。
    tool_name: []const u8,
    /// 前后台模式。
    mode: Mode,
    /// 当前状态。
    state: State,
    /// 退出码（终态后）。
    exit_code: ?i32,
    /// 开始逻辑时间。
    started_at_ms: u64,
    /// 结束逻辑时间。
    finished_at_ms: ?u64,
    /// 脱敏后的参数。
    redacted_arguments: [][]const u8,
    /// 当前指标。
    metrics: Metrics,
    /// 逻辑超时毫秒。
    timeout_ms: ?u64,
};

/// 秘密参数规则。
pub const SecretRule = struct {
    /// 长名（不含 `--`）。
    long_name: []const u8,
    /// 可选短键。
    short_key: ?u8 = null,
    /// 是否有独立值（布尔开关为 false）。
    consumes_value: bool = true,
};

/// 启动会话的输入描述。
pub const StartSpec = struct {
    /// 第一阶段工具号（若有）。
    tool_id: ?u32 = null,
    /// 工具或任务显示名。
    tool_name: []const u8,
    /// 原始参数，仅用于启动期脱敏与 job 自取；manager 不保留原值。
    arguments: []const []const u8 = &.{},
    /// 秘密参数规则。
    secret_rules: []const SecretRule = &.{},
    /// 启动选项。
    options: StartOptions = .{},
};

/// 会话资源/状态错误。
pub const SessionError = error{
    /// 上限配置非法。
    InvalidLimits,
    /// 保留会话记录达到上限。
    SessionLimitExceeded,
    /// 同时活动会话达到上限。
    ActiveSessionLimitExceeded,
    /// 会话号不存在。
    SessionNotFound,
    /// 会话已处于终态。
    SessionTerminal,
    /// 当前状态不允许该控制操作。
    InvalidState,
    /// 未读输入超过上限。
    InputLimitExceeded,
} || error{OutOfMemory};

/// 输出尝试结果。
pub const EmitResult = enum {
    /// 已入队。
    accepted,
    /// `block` 策略遇到满队列，调用方应返回 `waiting_output`。
    blocked,
    /// `drop_oldest`/`drop_newest` 丢弃事件。
    dropped,
    /// 超过单会话输出总字节上限。
    limit_exceeded,
    /// 会话终态或不存在。
    inactive,
};

/// job 完成载荷。
pub const Completion = struct {
    /// 退出码。
    exit_code: i32 = 0,
    /// 终态摘要文本（入队前脱敏）。
    text: []const u8 = "",
};

/// job 失败载荷。
pub const Failure = struct {
    /// 稳定错误码。
    code: []const u8 = "job_failed",
    /// 人类可读错误（入队前脱敏）。
    message: []const u8,
};

/// job 单个量子的结果。
pub const StepResult = union(enum) {
    /// 继续推进。
    yielded,
    /// stdin 为空且尚未关闭。
    waiting_input,
    /// 输出队列满且选择等待。
    waiting_output,
    /// 正常完成。
    completed: Completion,
    /// 失败。
    failed: Failure,
};

/// 协作式 job 回调表。
pub const Job = struct {
    /// job 私有上下文。
    context: *anyopaque,
    /// 推进一步；仅可返回 OOM。
    step: *const fn (*anyopaque, *Driver) error{OutOfMemory}!StepResult,
    /// 终态/manager 销毁时调用一次。
    deinit: ?*const fn (*anyopaque, std.mem.Allocator) void = null,
};

const EventRing = struct {
    slots: []?Event,
    head: usize = 0,
    count: usize = 0,
    bytes: usize = 0,
    max_events: usize,
    max_bytes: usize,

    fn init(
        allocator: std.mem.Allocator,
        max_events: usize,
        max_bytes: usize,
    ) !EventRing {
        const slots = try allocator.alloc(?Event, max_events);
        for (slots) |*slot| slot.* = null;
        return .{
            .slots = slots,
            .max_events = max_events,
            .max_bytes = max_bytes,
        };
    }

    fn deinit(self: *EventRing, allocator: std.mem.Allocator) void {
        for (self.slots) |slot| {
            if (slot) |event| allocator.free(event.text);
        }
        allocator.free(self.slots);
        self.* = undefined;
    }

    fn insert(self: *EventRing, event: Event) void {
        const tail = (self.head + self.count) % self.slots.len;
        self.slots[tail] = event;
        self.count += 1;
        self.bytes += event.text.len;
    }

    fn pop(self: *EventRing) ?Event {
        if (self.count == 0) return null;
        const event = self.slots[self.head].?;
        self.slots[self.head] = null;
        self.head = (self.head + 1) % self.slots.len;
        self.count -= 1;
        self.bytes -= event.text.len;
        return event;
    }

    fn evictOldest(self: *EventRing, allocator: std.mem.Allocator) usize {
        const event = self.pop().?;
        defer allocator.free(event.text);
        return event.text.len;
    }
};

const EffectiveOptions = struct {
    mode: Mode,
    timeout_ms: ?u64,
    drop_policy: DropPolicy,
    max_queue_events: usize,
    max_queue_bytes: usize,
    max_output_bytes: usize,
};

const Session = struct {
    id: SessionId,
    tool_id: ?u32,
    tool_name: []u8,
    mode: Mode,
    state: State = .running,
    exit_code: ?i32 = null,
    started_at_ms: u64,
    finished_at_ms: ?u64 = null,
    deadline_at_ms: ?u64,
    timeout_ms: ?u64,
    drop_policy: DropPolicy,
    max_output_bytes: usize,
    max_input_bytes: usize,
    redacted_arguments: [][]const u8,
    secret_values: [][]u8,
    queue: EventRing,
    input: std.ArrayList(u8) = .empty,
    input_offset: usize = 0,
    input_closed: bool = false,
    job: ?Job,
    next_seq: u64 = 2,
    accepted_events: u64 = 1,
    accepted_bytes: u64 = 0,
    dropped_events: u64 = 0,
    dropped_bytes: u64 = 0,
    backpressure_blocks: u64 = 0,
    output_bytes: u64 = 0,
    input_bytes: u64 = 0,

    fn active(self: *const Session) bool {
        return !self.state.isTerminal();
    }

    fn metrics(self: *const Session, extra_events: usize, extra_bytes: usize) Metrics {
        return .{
            .accepted_events = self.accepted_events,
            .accepted_bytes = self.accepted_bytes,
            .dropped_events = self.dropped_events,
            .dropped_bytes = self.dropped_bytes,
            .backpressure_blocks = self.backpressure_blocks,
            .output_bytes = self.output_bytes,
            .input_bytes = self.input_bytes,
            .queued_events = self.queue.count + extra_events,
            .queued_bytes = self.queue.bytes + extra_bytes,
        };
    }

    fn unreadInput(self: *const Session) usize {
        return self.input.items.len - self.input_offset;
    }
};

/// 会话运行时和控制句柄。
pub const Manager = struct {
    allocator: std.mem.Allocator,
    limits: Limits,
    sessions: std.ArrayList(*Session) = .empty,
    next_id: SessionId = 1,
    now_ms: u64 = 0,

    /// 初始化 manager；非法上限返回 `InvalidLimits`。
    pub fn init(
        allocator: std.mem.Allocator,
        limits: Limits,
    ) SessionError!Manager {
        if (limits.max_sessions == 0 or limits.max_active_sessions == 0 or
            limits.max_queue_events == 0 or limits.max_queue_bytes == 0 or
            limits.max_input_bytes == 0 or limits.max_output_bytes == 0)
        {
            return error.InvalidLimits;
        }
        return .{ .allocator = allocator, .limits = limits };
    }

    /// 停止未结束 job、释放所有队列、秘密和会话记录。
    pub fn deinit(self: *Manager) void {
        for (self.sessions.items) |session| {
            self.destroySession(session);
        }
        self.sessions.deinit(self.allocator);
        self.* = undefined;
    }

    /// 当前逻辑时钟。
    pub fn now(self: *const Manager) u64 {
        return self.now_ms;
    }

    /// 已保留会话数（含历史）。
    pub fn sessionCount(self: *const Manager) usize {
        return self.sessions.items.len;
    }

    /// 当前活动会话数。
    pub fn activeCount(self: *const Manager) usize {
        var total: usize = 0;
        for (self.sessions.items) |session| {
            if (session.active()) total += 1;
        }
        return total;
    }

    /// 启动协作式 job；成功后 manager 接管 job 及其 `deinit`。
    pub fn start(
        self: *Manager,
        spec: StartSpec,
        job: Job,
    ) SessionError!SessionId {
        if (self.sessions.items.len >= self.limits.max_sessions) {
            return error.SessionLimitExceeded;
        }
        if (self.activeCount() >= self.limits.max_active_sessions) {
            return error.ActiveSessionLimitExceeded;
        }
        const resolved = try resolveOptions(self.limits, spec.options);
        try self.sessions.ensureUnusedCapacity(self.allocator, 1);

        var redaction = try buildRedaction(
            self.allocator,
            spec.secret_rules,
            spec.arguments,
        );
        errdefer freeRedaction(self.allocator, &redaction);

        const tool_name = try self.allocator.dupe(u8, spec.tool_name);
        errdefer self.allocator.free(tool_name);

        var queue = try EventRing.init(
            self.allocator,
            resolved.max_queue_events,
            resolved.max_queue_bytes,
        );
        errdefer queue.deinit(self.allocator);

        const started_event = try self.makeStartedEvent(
            self.next_id,
            tool_name,
            redaction.redacted_arguments,
            queue.max_bytes,
        );
        var started_in_queue = false;
        errdefer if (!started_in_queue) self.allocator.free(started_event.text);
        queue.insert(started_event);
        started_in_queue = true;

        const session = try self.allocator.create(Session);
        errdefer self.allocator.destroy(session);
        session.* = .{
            .id = self.next_id,
            .tool_id = spec.tool_id,
            .tool_name = tool_name,
            .mode = resolved.mode,
            .started_at_ms = self.now_ms,
            .deadline_at_ms = if (resolved.timeout_ms) |timeout|
                self.now_ms +| timeout
            else
                null,
            .timeout_ms = resolved.timeout_ms,
            .drop_policy = resolved.drop_policy,
            .max_output_bytes = resolved.max_output_bytes,
            .max_input_bytes = self.limits.max_input_bytes,
            .redacted_arguments = redaction.redacted_arguments,
            .secret_values = redaction.secret_values,
            .queue = queue,
            .job = job,
            .accepted_bytes = started_event.metrics.accepted_bytes,
        };
        self.sessions.appendAssumeCapacity(session);
        self.next_id += 1;
        return session.id;
    }

    /// 取会话状态。
    pub fn state(self: *const Manager, id: SessionId) ?State {
        return if (self.findConst(id)) |session| session.state else null;
    }

    /// 取终态退出码。
    pub fn exitCode(self: *const Manager, id: SessionId) ?i32 {
        return if (self.findConst(id)) |session| session.exit_code else null;
    }

    /// 取当前指标快照。
    pub fn metrics(self: *const Manager, id: SessionId) ?Metrics {
        const session = self.findConst(id) orelse return null;
        return session.metrics(0, 0);
    }

    /// 取单会话历史快照。
    pub fn snapshot(self: *const Manager, id: SessionId) ?SessionSnapshot {
        const session = self.findConst(id) orelse return null;
        return self.snapshotOf(session);
    }

    /// 取全部历史快照；外层切片由调用方释放。
    pub fn history(self: *const Manager, allocator: std.mem.Allocator) ![]SessionSnapshot {
        const result = try allocator.alloc(SessionSnapshot, self.sessions.items.len);
        for (self.sessions.items, 0..) |session, index| {
            result[index] = self.snapshotOf(session);
        }
        return result;
    }

    /// 写入 stdin；`close` 后 EOF 可被 job 观察到。
    pub fn sendInput(
        self: *Manager,
        id: SessionId,
        data: []const u8,
        close: bool,
    ) SessionError!void {
        const session = self.find(id) orelse return error.SessionNotFound;
        if (!session.active()) return error.SessionTerminal;
        if (session.input_closed) return error.SessionTerminal;
        if (data.len > session.max_input_bytes - session.unreadInput()) {
            return error.InputLimitExceeded;
        }
        if (data.len > 0) {
            try session.input.appendSlice(self.allocator, data);
            session.input_bytes += data.len;
            if (session.state == .waiting_input) session.state = .running;
        }
        if (close) {
            session.input_closed = true;
            if (session.state == .waiting_input) session.state = .running;
        }
    }

    /// 暂停活动会话。
    pub fn pause(self: *Manager, id: SessionId) SessionError!void {
        const session = self.find(id) orelse return error.SessionNotFound;
        if (session.state.isTerminal()) return error.SessionTerminal;
        if (session.state == .paused) return;
        session.state = .paused;
        try self.enqueueLifecycle(session, .paused, "", null);
    }

    /// 恢复暂停会话。
    pub fn resumeSession(self: *Manager, id: SessionId) SessionError!void {
        const session = self.find(id) orelse return error.SessionNotFound;
        if (session.state.isTerminal()) return error.SessionTerminal;
        if (session.state != .paused) return error.InvalidState;
        session.state = .running;
        try self.enqueueLifecycle(session, .resumed, "", null);
    }

    /// 取消会话并清理 job。
    pub fn cancel(
        self: *Manager,
        id: SessionId,
        reason: []const u8,
    ) SessionError!void {
        const session = self.find(id) orelse return error.SessionNotFound;
        if (session.state.isTerminal()) return error.SessionTerminal;
        try self.finishSession(session, .cancelled, 130, reason);
    }

    /// 推进注入逻辑时钟并执行到期超时。
    pub fn advanceTime(self: *Manager, delta_ms: u64) SessionError!void {
        self.now_ms +|= delta_ms;
        for (self.sessions.items) |session| {
            try self.enforceTimeout(session);
        }
    }

    /// 推进会话一个量子。
    pub fn step(self: *Manager, id: SessionId) SessionError!State {
        const session = self.find(id) orelse return error.SessionNotFound;
        if (!session.active()) return session.state;
        if (session.state == .paused) return session.state;
        try self.enforceTimeout(session);
        if (!session.active() or session.state == .paused) return session.state;

        switch (session.state) {
            .waiting_input => {
                if (session.unreadInput() == 0 and !session.input_closed) {
                    return session.state;
                }
                session.state = .running;
            },
            .waiting_output => {
                if (session.queue.count >= session.queue.max_events or
                    session.queue.bytes >= session.queue.max_bytes)
                {
                    return session.state;
                }
                session.state = .running;
            },
            .running => {},
            else => return session.state,
        }

        const job = session.job orelse return session.state;
        var driver = Driver{ .manager = self, .session_id = id };
        const result = job.step(job.context, &driver) catch |err| switch (err) {
            error.OutOfMemory => {
                self.finishSession(
                    session,
                    .failed,
                    1,
                    "session job out of memory",
                ) catch |finish_err| switch (finish_err) {
                    // Only the lifecycle event could not be queued after terminalization.
                    error.OutOfMemory => {
                        session.state = .failed;
                        session.exit_code = 1;
                        session.finished_at_ms = self.now_ms;
                    },
                    else => return finish_err,
                };
                return error.OutOfMemory;
            },
        };
        switch (result) {
            .yielded => session.state = .running,
            .waiting_input => session.state = .waiting_input,
            .waiting_output => session.state = .waiting_output,
            .completed => |completion| {
                try self.finishSession(
                    session,
                    .completed,
                    completion.exit_code,
                    completion.text,
                );
            },
            .failed => |failure| {
                try self.finishSession(session, .failed, 1, failure.message);
            },
        }
        return session.state;
    }

    /// 取队首事件；调用方用 `releaseEvent` 释放文本。
    pub fn nextEvent(self: *Manager, id: SessionId) ?Event {
        const session = self.find(id) orelse return null;
        return session.queue.pop();
    }

    /// 释放已取出事件文本。
    pub fn releaseEvent(self: *Manager, event: *Event) void {
        self.allocator.free(event.text);
        event.text = &.{};
    }

    pub fn allocatorOf(self: *const Manager) std.mem.Allocator {
        return self.allocator;
    }

    fn find(self: *Manager, id: SessionId) ?*Session {
        for (self.sessions.items) |session| {
            if (session.id == id) return session;
        }
        return null;
    }

    fn findConst(self: *const Manager, id: SessionId) ?*const Session {
        for (self.sessions.items) |session| {
            if (session.id == id) return session;
        }
        return null;
    }

    fn snapshotOf(self: *const Manager, session: *const Session) SessionSnapshot {
        _ = self;
        return .{
            .id = session.id,
            .tool_id = session.tool_id,
            .tool_name = session.tool_name,
            .mode = session.mode,
            .state = session.state,
            .exit_code = session.exit_code,
            .started_at_ms = session.started_at_ms,
            .finished_at_ms = session.finished_at_ms,
            .redacted_arguments = session.redacted_arguments,
            .metrics = session.metrics(0, 0),
            .timeout_ms = session.timeout_ms,
        };
    }

    fn makeStartedEvent(
        self: *Manager,
        id: SessionId,
        tool_name: []const u8,
        arguments: []const []const u8,
        max_bytes: usize,
    ) !Event {
        var summary_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer summary_arena.deinit();
        const full_summary = try commandSummary(
            summary_arena.allocator(),
            tool_name,
            arguments,
        );
        const text_len = @min(full_summary.len, max_bytes);
        const text = try self.allocator.dupe(u8, full_summary[0..text_len]);
        return .{
            .seq = 1,
            .session_id = id,
            .kind = .started,
            .stream = .control,
            .text = text,
            .metrics = .{
                .accepted_events = 1,
                .accepted_bytes = text.len,
                .queued_events = 1,
                .queued_bytes = text.len,
            },
        };
    }

    fn enqueueLifecycle(
        self: *Manager,
        session: *Session,
        kind: EventKind,
        text_value: []const u8,
        exit_code: ?i32,
    ) !void {
        const sanitized = try sanitizeText(
            self.allocator,
            text_value,
            session.secret_values,
        );
        defer self.allocator.free(sanitized);
        const payload_len = @min(sanitized.len, session.queue.max_bytes);
        const payload = sanitized[0..payload_len];
        while (session.queue.count >= session.queue.max_events or
            session.queue.bytes + payload.len > session.queue.max_bytes)
        {
            session.dropped_bytes += session.queue.evictOldest(self.allocator);
            session.dropped_events += 1;
        }
        const text = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(text);
        session.accepted_events += 1;
        session.accepted_bytes += text.len;
        const event = Event{
            .seq = session.next_seq,
            .session_id = session.id,
            .kind = kind,
            .stream = .control,
            .text = text,
            .exit_code = exit_code,
            .metrics = session.metrics(1, text.len),
        };
        session.next_seq += 1;
        session.queue.insert(event);
    }

    fn emit(
        self: *Manager,
        id: SessionId,
        kind: EventKind,
        stream: StreamKind,
        text_value: []const u8,
    ) error{OutOfMemory}!EmitResult {
        const session = self.find(id) orelse return .inactive;
        if (!session.active()) return .inactive;

        var sanitized: ?[]u8 = null;
        defer if (sanitized) |value| self.allocator.free(value);
        const text = if (kind == .stderr) blk: {
            const value = try sanitizeText(
                self.allocator,
                text_value,
                session.secret_values,
            );
            sanitized = value;
            break :blk value;
        } else text_value;

        if (session.output_bytes +| text.len > session.max_output_bytes) {
            session.dropped_events += 1;
            session.dropped_bytes += text.len;
            return .limit_exceeded;
        }
        if (text.len > session.queue.max_bytes) {
            session.dropped_events += 1;
            session.dropped_bytes += text.len;
            return .dropped;
        }

        if (!self.queueHasRoom(session, text.len)) {
            switch (session.drop_policy) {
                .block => {
                    session.backpressure_blocks += 1;
                    return .blocked;
                },
                .drop_newest => {
                    session.dropped_events += 1;
                    session.dropped_bytes += text.len;
                    return .dropped;
                },
                .drop_oldest => {
                    while (!self.queueHasRoom(session, text.len)) {
                        session.dropped_bytes += session.queue.evictOldest(self.allocator);
                        session.dropped_events += 1;
                    }
                },
            }
        }

        const text_copy = try self.allocator.dupe(u8, text);
        errdefer self.allocator.free(text_copy);
        session.accepted_events += 1;
        session.accepted_bytes += text_copy.len;
        session.output_bytes += text_copy.len;
        const event = Event{
            .seq = session.next_seq,
            .session_id = session.id,
            .kind = kind,
            .stream = stream,
            .text = text_copy,
            .metrics = session.metrics(1, text_copy.len),
        };
        session.next_seq += 1;
        session.queue.insert(event);
        return .accepted;
    }

    fn queueHasRoom(self: *const Manager, session: *const Session, extra_bytes: usize) bool {
        _ = self;
        return session.queue.count < session.queue.max_events and
            session.queue.bytes + extra_bytes <= session.queue.max_bytes;
    }

    fn enforceTimeout(self: *Manager, session: *Session) SessionError!void {
        const deadline = session.deadline_at_ms orelse return;
        if (!session.active() or self.now_ms < deadline) return;
        try self.finishSession(session, .timed_out, 124, "session timed out");
    }

    fn finishSession(
        self: *Manager,
        session: *Session,
        final_state: State,
        exit_code: i32,
        text_value: []const u8,
    ) SessionError!void {
        if (!session.active()) return;
        const kind: EventKind = switch (final_state) {
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
            .timed_out => .timed_out,
            else => return error.InvalidState,
        };
        session.state = final_state;
        session.exit_code = exit_code;
        session.finished_at_ms = self.now_ms;
        const job = session.job;
        session.job = null;
        defer if (job) |pending| {
            if (pending.deinit) |deinit_fn| {
                deinit_fn(pending.context, self.allocator);
            }
        };
        try self.enqueueLifecycle(session, kind, text_value, exit_code);
    }

    fn rawInputRead(self: *Manager, id: SessionId, buffer: []u8) ?usize {
        const session = self.find(id) orelse return null;
        if (!session.active()) return 0;
        const unread = session.unreadInput();
        if (unread > 0) {
            const take = @min(unread, buffer.len);
            @memcpy(buffer[0..take], session.input.items[session.input_offset..][0..take]);
            session.input_offset += take;
            if (session.input_offset == session.input.items.len) {
                session.input.clearRetainingCapacity();
                session.input_offset = 0;
            }
            return take;
        }
        if (session.input_closed) return 0;
        return null;
    }

    fn inputClosed(self: *const Manager, id: SessionId) bool {
        const session = self.findConst(id) orelse return true;
        return session.input_closed or !session.active();
    }

    fn redactForSession(
        self: *const Manager,
        id: SessionId,
        allocator: std.mem.Allocator,
        text: []const u8,
    ) error{OutOfMemory}![]u8 {
        const session = self.findConst(id) orelse return allocator.dupe(u8, text);
        return sanitizeText(allocator, text, session.secret_values);
    }

    fn destroySession(self: *Manager, session: *Session) void {
        if (session.job) |job| {
            if (job.deinit) |deinit_fn| deinit_fn(job.context, self.allocator);
            session.job = null;
        }
        session.queue.deinit(self.allocator);
        session.input.deinit(self.allocator);
        for (session.redacted_arguments) |arg| self.allocator.free(arg);
        self.allocator.free(session.redacted_arguments);
        for (session.secret_values) |secret| self.allocator.free(secret);
        self.allocator.free(session.secret_values);
        self.allocator.free(session.tool_name);
        self.allocator.destroy(session);
    }
};

/// job 可见的受控运行时句柄。
pub const Driver = struct {
    manager: *Manager,
    session_id: SessionId,

    /// 向 stdout 发文本。
    pub fn emitOutput(self: *Driver, text: []const u8) error{OutOfMemory}!EmitResult {
        return self.manager.emit(self.session_id, .output, .stdout, text);
    }

    /// 向 stderr 发文本（入队前脱敏）。
    pub fn emitError(self: *Driver, text: []const u8) error{OutOfMemory}!EmitResult {
        return self.manager.emit(self.session_id, .stderr, .stderr, text);
    }

    /// 读取 stdin 到 buffer：返回字节数，`0` 为 EOF，`null` 为暂无可读。
    pub fn readInput(self: *Driver, buffer: []u8) ?usize {
        return self.manager.rawInputRead(self.session_id, buffer);
    }

    /// stdin 是否已到 EOF。
    pub fn isInputClosed(self: *Driver) bool {
        return self.manager.inputClosed(self.session_id);
    }

    /// 使用指定 allocator 脱敏文本（调用方释放返回值）。
    pub fn redactText(
        self: *Driver,
        allocator: std.mem.Allocator,
        text: []const u8,
    ) error{OutOfMemory}![]u8 {
        return self.manager.redactForSession(self.session_id, allocator, text);
    }
};

fn resolveOptions(
    limits: Limits,
    options: StartOptions,
) SessionError!EffectiveOptions {
    const queue_events = options.max_queue_events orelse limits.max_queue_events;
    const queue_bytes = options.max_queue_bytes orelse limits.max_queue_bytes;
    const output_bytes = options.max_output_bytes orelse limits.max_output_bytes;
    if (queue_events == 0 or queue_bytes == 0 or output_bytes == 0) {
        return error.InvalidLimits;
    }
    return .{
        .mode = options.mode,
        .timeout_ms = options.timeout_ms,
        .drop_policy = options.drop_policy orelse limits.drop_policy,
        .max_queue_events = queue_events,
        .max_queue_bytes = queue_bytes,
        .max_output_bytes = output_bytes,
    };
}

const Redaction = struct {
    redacted_arguments: [][]const u8,
    secret_values: [][]u8,
};

fn freeRedaction(allocator: std.mem.Allocator, redaction: *Redaction) void {
    for (redaction.redacted_arguments) |argument| allocator.free(argument);
    allocator.free(redaction.redacted_arguments);
    for (redaction.secret_values) |secret| allocator.free(secret);
    allocator.free(redaction.secret_values);
    redaction.* = undefined;
}

fn findLongRule(rules: []const SecretRule, name: []const u8) ?SecretRule {
    for (rules) |rule| {
        if (std.mem.eql(u8, rule.long_name, name)) return rule;
    }
    return null;
}

fn findShortRule(rules: []const SecretRule, key: u8) ?SecretRule {
    for (rules) |rule| {
        if (rule.short_key != null and rule.short_key.? == key) return rule;
    }
    return null;
}

fn appendSecret(
    allocator: std.mem.Allocator,
    secrets: *std.ArrayList([]u8),
    value: []const u8,
) !void {
    if (value.len == 0) return;
    for (secrets.items) |existing| {
        if (std.mem.eql(u8, existing, value)) return;
    }
    const copy = try allocator.dupe(u8, value);
    errdefer allocator.free(copy);
    try secrets.append(allocator, copy);
}

fn buildRedaction(
    allocator: std.mem.Allocator,
    rules: []const SecretRule,
    arguments: []const []const u8,
) error{OutOfMemory}!Redaction {
    const redacted = try allocator.alloc([]const u8, arguments.len);
    var filled: usize = 0;
    errdefer {
        for (redacted[0..filled]) |argument| allocator.free(argument);
        allocator.free(redacted);
    }
    var secrets: std.ArrayList([]u8) = .empty;
    errdefer {
        for (secrets.items) |secret| allocator.free(secret);
        secrets.deinit(allocator);
    }

    var redact_next = false;
    for (arguments) |argument| {
        if (redact_next) {
            try appendSecret(allocator, &secrets, argument);
            redacted[filled] = try allocator.dupe(u8, "<redacted>");
            filled += 1;
            redact_next = false;
            continue;
        }
        if (argument.len > 2 and argument[0] == '-' and argument[1] == '-') {
            if (std.mem.indexOfScalar(u8, argument, '=')) |equals| {
                const name = argument[2..equals];
                if (findLongRule(rules, name)) |rule| {
                    if (rule.consumes_value) {
                        try appendSecret(allocator, &secrets, argument[equals + 1 ..]);
                    }
                    redacted[filled] = try allocator.print(
                        "--{s}=<redacted>",
                        .{name},
                    );
                    filled += 1;
                    continue;
                }
            } else {
                const name = argument[2..];
                if (findLongRule(rules, name)) |rule| {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                    if (rule.consumes_value) redact_next = true;
                    continue;
                }
            }
        } else if (argument.len >= 2 and argument[0] == '-' and argument[1] != '-') {
            if (findShortRule(rules, argument[1])) |rule| {
                if (argument.len == 2) {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                    if (rule.consumes_value) redact_next = true;
                } else if (rule.consumes_value) {
                    try appendSecret(allocator, &secrets, argument[2..]);
                    redacted[filled] = try allocator.print(
                        "-{c}<redacted>",
                        .{argument[1]},
                    );
                    filled += 1;
                } else {
                    redacted[filled] = try allocator.dupe(u8, argument);
                    filled += 1;
                }
                continue;
            }
            var contains_secret = false;
            var final_rule: ?SecretRule = null;
            for (argument[1..], 1..) |byte, index| {
                if (findShortRule(rules, byte)) |rule| {
                    contains_secret = true;
                    if (index == argument.len - 1) final_rule = rule;
                }
            }
            if (contains_secret) {
                redacted[filled] = try allocator.dupe(u8, "<redacted>");
                filled += 1;
                if (final_rule) |rule| {
                    if (rule.consumes_value) redact_next = true;
                }
                continue;
            }
        }
        redacted[filled] = try allocator.dupe(u8, argument);
        filled += 1;
    }
    return .{
        .redacted_arguments = redacted,
        .secret_values = try secrets.toOwnedSlice(allocator),
    };
}

fn sanitizeText(
    allocator: std.mem.Allocator,
    text: []const u8,
    secrets: []const []const u8,
) error{OutOfMemory}![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var index: usize = 0;
    while (index < text.len) {
        var matched = false;
        for (secrets) |secret| {
            if (secret.len == 0 or index + secret.len > text.len) continue;
            if (std.mem.eql(u8, text[index..][0..secret.len], secret)) {
                try output.appendSlice(allocator, "<redacted>");
                index += secret.len;
                matched = true;
                break;
            }
        }
        if (!matched) {
            try output.append(allocator, text[index]);
            index += 1;
        }
    }
    return output.toOwnedSlice(allocator);
}

fn commandSummary(
    allocator: std.mem.Allocator,
    tool_name: []const u8,
    arguments: []const []const u8,
) error{OutOfMemory}![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    out.writer.writeAll(tool_name) catch return error.OutOfMemory;
    for (arguments) |argument| {
        out.writer.writeByte(' ') catch return error.OutOfMemory;
        out.writer.writeAll(argument) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

test "session_core_unit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const rules = [_]SecretRule{
        .{ .long_name = "password", .short_key = 'p', .consumes_value = true },
    };
    const raw = [_][]const u8{
        "--password",
        "hunter2",
        "-p",
        "alpha",
        "--password=hidden",
        "--keep",
    };
    const redaction = try buildRedaction(allocator, &rules, &raw);
    try std.testing.expectEqual(@as(usize, 6), redaction.redacted_arguments.len);
    try std.testing.expectEqualStrings("--password", redaction.redacted_arguments[0]);
    try std.testing.expectEqualStrings("<redacted>", redaction.redacted_arguments[1]);
    try std.testing.expectEqualStrings("-p", redaction.redacted_arguments[2]);
    try std.testing.expectEqualStrings("<redacted>", redaction.redacted_arguments[3]);
    try std.testing.expectEqualStrings("--password=<redacted>", redaction.redacted_arguments[4]);
    try std.testing.expectEqualStrings("--keep", redaction.redacted_arguments[5]);
    const sanitized = try sanitizeText(
        allocator,
        "password hunter2, alpha, hidden",
        redaction.secret_values,
    );
    try std.testing.expectEqualStrings(
        "password <redacted>, <redacted>, <redacted>",
        sanitized,
    );
}

const TestFramesJob = struct {
    frames: []const []const u8,
    index: usize = 0,
    deinit_count: *usize,
};

fn testFramesStep(context: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    const self: *TestFramesJob = @ptrCast(@alignCast(context));
    if (self.index >= self.frames.len) return .{ .completed = .{ .exit_code = 0 } };
    const result = try driver.emitOutput(self.frames[self.index]);
    return switch (result) {
        .accepted, .dropped, .limit_exceeded => blk: {
            self.index += 1;
            break :blk .yielded;
        },
        .blocked, .inactive => .waiting_output,
    };
}

fn testFramesDeinit(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestFramesJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}

const TestHoldJob = struct {
    deinit_count: *usize,
};

fn testHoldStep(context: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    _ = context;
    _ = driver;
    return .yielded;
}

fn testHoldDeinit(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestHoldJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}

const TestEchoInputJob = struct {
    read_buffer: [4]u8 = undefined,
    pending: [4]u8 = undefined,
    pending_len: usize = 0,
    deinit_count: *usize,
};

fn testEchoInputStep(context: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    const self: *TestEchoInputJob = @ptrCast(@alignCast(context));
    if (self.pending_len > 0) {
        const result = try driver.emitOutput(self.pending[0..self.pending_len]);
        return switch (result) {
            .accepted, .dropped, .limit_exceeded => blk: {
                self.pending_len = 0;
                break :blk .yielded;
            },
            .blocked => .waiting_output,
            .inactive => .yielded,
        };
    }
    const maybe_read = driver.readInput(&self.read_buffer);
    const read_len = maybe_read orelse return .waiting_input;
    if (read_len == 0) return .{ .completed = .{ .exit_code = 0 } };
    @memcpy(self.pending[0..read_len], self.read_buffer[0..read_len]);
    self.pending_len = read_len;
    const result = try driver.emitOutput(self.pending[0..self.pending_len]);
    return switch (result) {
        .accepted, .dropped, .limit_exceeded => blk: {
            self.pending_len = 0;
            break :blk .yielded;
        },
        .blocked => .waiting_output,
        .inactive => .yielded,
    };
}

const TestEmitJob = struct {
    texts: []const []const u8,
    index: usize = 0,
    finish_when_done: bool = false,
    deinit_count: *usize,
};

fn testEmitStep(context: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    const self: *TestEmitJob = @ptrCast(@alignCast(context));
    if (self.index >= self.texts.len) {
        return if (self.finish_when_done)
            .{ .completed = .{ .exit_code = 0 } }
        else
            .yielded;
    }
    const result = try driver.emitOutput(self.texts[self.index]);
    return switch (result) {
        .accepted, .dropped, .limit_exceeded => blk: {
            self.index += 1;
            break :blk .yielded;
        },
        .blocked => .waiting_output,
        .inactive => .yielded,
    };
}

const TestSecretJob = struct {
    deinit_count: *usize,
};

fn testSecretStep(_: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    const result = try driver.emitError("stderr says hunter2 and hidden");
    if (result == .blocked) return .waiting_output;
    return .{ .failed = .{
        .code = "auth_failed",
        .message = "failure says hunter2 and hidden",
    } };
}

const TestParseFramesJob = struct {
    allocator: std.mem.Allocator,
    frames: []const []const u8,
    index: usize = 0,
    emitted: usize = 0,
    deinit_count: *usize,
};

fn testParseFramesStep(context: *anyopaque, driver: *Driver) error{OutOfMemory}!StepResult {
    const nz_net = @import("nz_net");
    const self: *TestParseFramesJob = @ptrCast(@alignCast(context));
    if (self.index >= self.frames.len) return .{ .completed = .{ .exit_code = 0 } };
    const decoded = nz_net.pkt.EthernetIpv4Udp.decode(
        self.allocator,
        self.frames[self.index],
    ) catch return .{ .failed = .{ .message = "frame decode failed" } };
    defer self.allocator.free(@constCast(decoded.stack.udp.payload));
    var summary_buffer: [128]u8 = undefined;
    const summary = std.fmt.bufPrint(
        &summary_buffer,
        "frame[{d}] udp {d}->{d} payload={s}",
        .{
            self.index,
            decoded.stack.udp.source_port,
            decoded.stack.udp.destination_port,
            decoded.stack.udp.payload,
        },
    ) catch return .{ .failed = .{ .message = "summary overflow" } };
    const result = try driver.emitOutput(summary);
    return switch (result) {
        .accepted, .dropped, .limit_exceeded => blk: {
            self.index += 1;
            self.emitted += 1;
            break :blk .yielded;
        },
        .blocked => .waiting_output,
        .inactive => .yielded,
    };
}

test "m2_session_lifecycle_and_background_history" {
    const allocator = std.testing.allocator;
    var manager = try Manager.init(allocator, .{});
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestFramesJob{
        .frames = &.{ "one", "two" },
        .deinit_count = &deinit_count,
    };
    const id = try manager.start(.{
        .tool_id = 218,
        .tool_name = "stream-demo",
        .arguments = &.{ "--mode", "background", "alpha" },
        .options = .{ .mode = .background },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testFramesStep,
        .deinit = testFramesDeinit,
    });
    try std.testing.expectEqual(State.running, manager.state(id).?);
    try std.testing.expectEqual(@as(usize, 1), manager.activeCount());

    try std.testing.expectEqual(State.running, try manager.step(id));
    try std.testing.expectEqual(State.running, try manager.step(id));
    try manager.advanceTime(5);
    try std.testing.expectEqual(State.completed, try manager.step(id));
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
    try std.testing.expectEqual(@as(?i32, 0), manager.exitCode(id));

    var event_count: usize = 0;
    while (manager.nextEvent(id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
        event_count += 1;
        try std.testing.expectEqual(@as(u64, event_count), event.seq);
        if (event.kind == .completed) {
            try std.testing.expectEqual(@as(?i32, 0), event.exit_code);
        }
    }
    try std.testing.expectEqual(@as(usize, 4), event_count);

    const snapshot = manager.snapshot(id).?;
    try std.testing.expectEqual(Mode.background, snapshot.mode);
    try std.testing.expectEqual(State.completed, snapshot.state);
    try std.testing.expectEqual(@as(u64, 5), snapshot.finished_at_ms.?);
    try std.testing.expectEqual(@as(usize, 3), snapshot.redacted_arguments.len);
    try std.testing.expectEqualStrings("alpha", snapshot.redacted_arguments[2]);

    const history = try manager.history(allocator);
    defer allocator.free(history);
    try std.testing.expectEqual(@as(usize, 1), history.len);
    try std.testing.expectEqual(id, history[0].id);
}

test "m2_stream_pause_resume_cancel" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var manager = try Manager.init(allocator, .{});
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestFramesJob{
        .frames = &.{ "a", "b", "c" },
        .deinit_count = &deinit_count,
    };
    const id = try manager.start(.{
        .tool_name = "pause-stream",
        .options = .{ .mode = .background },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testFramesStep,
        .deinit = testFramesDeinit,
    });
    try drainNoEventAssertions(&manager, id);

    try std.testing.expectEqual(State.running, try manager.step(id));
    var first = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.output, first.kind);
    try std.testing.expectEqualStrings("a", first.text);
    manager.releaseEvent(&first);

    try manager.pause(id);
    try std.testing.expectEqual(State.paused, manager.state(id).?);
    var paused = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.paused, paused.kind);
    manager.releaseEvent(&paused);
    try std.testing.expectEqual(State.paused, try manager.step(id));

    try manager.resumeSession(id);
    var resumed = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.resumed, resumed.kind);
    manager.releaseEvent(&resumed);
    try std.testing.expectEqual(State.running, try manager.step(id));
    var second = manager.nextEvent(id).?;
    try std.testing.expectEqualStrings("b", second.text);
    manager.releaseEvent(&second);

    try manager.cancel(id, "operator stopped capture");
    try std.testing.expectEqual(State.cancelled, manager.state(id).?);
    try std.testing.expectEqual(@as(?i32, 130), manager.exitCode(id));
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
    var cancelled = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.cancelled, cancelled.kind);
    try std.testing.expectEqualStrings("operator stopped capture", cancelled.text);
    manager.releaseEvent(&cancelled);
    try std.testing.expectEqual(State.cancelled, try manager.step(id));
    try std.testing.expect(manager.nextEvent(id) == null);
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
}

fn drainNoEventAssertions(manager: *Manager, id: SessionId) !void {
    while (manager.nextEvent(id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
    }
}

test "m2_stdin_stream_backpressure" {
    const allocator = std.testing.allocator;
    var manager = try Manager.init(allocator, .{
        .max_queue_events = 1,
        .drop_policy = .block,
    });
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestEchoInputJob{ .deinit_count = &deinit_count };
    const id = try manager.start(.{
        .tool_name = "stdin-echo",
        .options = .{ .max_queue_events = 1, .drop_policy = .block },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testEchoInputStep,
        .deinit = testFramesDeinitAsEcho,
    });
    try drainNoEventAssertions(&manager, id);
    try manager.sendInput(id, "hello", true);

    try std.testing.expectEqual(State.running, try manager.step(id));
    _ = try manager.step(id);
    try std.testing.expectEqual(State.waiting_output, manager.state(id).?);
    try std.testing.expect(manager.metrics(id).?.backpressure_blocks >= 1);

    var chunk = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.output, chunk.kind);
    try std.testing.expectEqualStrings("hell", chunk.text);
    manager.releaseEvent(&chunk);
    try std.testing.expectEqual(State.running, try manager.step(id));
    var tail = manager.nextEvent(id).?;
    try std.testing.expectEqualStrings("o", tail.text);
    manager.releaseEvent(&tail);
    try std.testing.expectEqual(State.completed, try manager.step(id));
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
}

fn testFramesDeinitAsEcho(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestEchoInputJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}

test "m2_timeout_deterministic" {
    const allocator = std.testing.allocator;
    var manager = try Manager.init(allocator, .{});
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestHoldJob{ .deinit_count = &deinit_count };
    const id = try manager.start(.{
        .tool_name = "timeout-demo",
        .options = .{ .timeout_ms = 10 },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testHoldStep,
        .deinit = testHoldDeinit,
    });
    try drainNoEventAssertions(&manager, id);
    try std.testing.expectEqual(State.running, try manager.step(id));
    try manager.advanceTime(9);
    try std.testing.expectEqual(State.running, manager.state(id).?);
    try manager.advanceTime(1);
    try std.testing.expectEqual(State.timed_out, manager.state(id).?);
    try std.testing.expectEqual(@as(?i32, 124), manager.exitCode(id));
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
    var event = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.timed_out, event.kind);
    try std.testing.expectEqual(@as(?i32, 124), event.exit_code);
    manager.releaseEvent(&event);
    try std.testing.expectEqual(State.timed_out, try manager.step(id));
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
    try std.testing.expectEqual(@as(u64, 10), manager.snapshot(id).?.finished_at_ms.?);
}

test "m2_drop_policies_observable" {
    const allocator = std.testing.allocator;
    try verifyDropPolicy(allocator, .drop_oldest, &.{ "cccc", "ddddd" }, 2, 5);
    try verifyDropPolicy(allocator, .drop_newest, &.{ "aa", "bbb" }, 2, 9);
}

fn verifyDropPolicy(
    allocator: std.mem.Allocator,
    policy: DropPolicy,
    expected: []const []const u8,
    expected_dropped_events: u64,
    expected_dropped_bytes: u64,
) !void {
    var manager = try Manager.init(allocator, .{ .max_queue_events = 2 });
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestEmitJob{
        .texts = &.{ "aa", "bbb", "cccc", "ddddd" },
        .deinit_count = &deinit_count,
    };
    const id = try manager.start(.{
        .tool_name = "drop-policy",
        .options = .{ .drop_policy = policy, .max_queue_events = 2 },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testEmitStep,
        .deinit = testFramesDeinitAsEmit,
    });
    try drainNoEventAssertions(&manager, id);
    for (0..4) |_| _ = try manager.step(id);
    const metrics = manager.metrics(id).?;
    try std.testing.expectEqual(@as(usize, 2), metrics.queued_events);
    try std.testing.expectEqual(expected_dropped_events, metrics.dropped_events);
    try std.testing.expectEqual(expected_dropped_bytes, metrics.dropped_bytes);
    for (expected) |expected_text| {
        var event = manager.nextEvent(id).?;
        try std.testing.expectEqualStrings(expected_text, event.text);
        manager.releaseEvent(&event);
    }
    try manager.cancel(id, "done");
}

fn testFramesDeinitAsEmit(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestEmitJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}

test "m2_resource_limits_enforced" {
    const allocator = std.testing.allocator;
    var manager = try Manager.init(allocator, .{
        .max_sessions = 2,
        .max_active_sessions = 1,
        .max_queue_events = 4,
        .max_queue_bytes = 1024,
        .max_input_bytes = 4,
        .max_output_bytes = 4,
    });
    defer manager.deinit();
    var deinit1: usize = 0;
    var hold1 = TestHoldJob{ .deinit_count = &deinit1 };
    const first = try manager.start(.{ .tool_name = "hold" }, .{
        .context = @ptrCast(&hold1),
        .step = testHoldStep,
        .deinit = testHoldDeinit,
    });
    try drainNoEventAssertions(&manager, first);
    var deinit2: usize = 0;
    var hold2 = TestHoldJob{ .deinit_count = &deinit2 };
    try std.testing.expectError(error.ActiveSessionLimitExceeded, manager.start(.{
        .tool_name = "second",
    }, .{
        .context = @ptrCast(&hold2),
        .step = testHoldStep,
        .deinit = testHoldDeinit,
    }));
    try manager.cancel(first, "release slot");
    const second = try manager.start(.{ .tool_name = "second" }, .{
        .context = @ptrCast(&hold2),
        .step = testHoldStep,
        .deinit = testHoldDeinit,
    });
    try std.testing.expectError(
        error.InputLimitExceeded,
        manager.sendInput(second, "12345", false),
    );
    try manager.sendInput(second, "1234", false);

    var deinit3: usize = 0;
    var hold3 = TestHoldJob{ .deinit_count = &deinit3 };
    try std.testing.expectError(error.SessionLimitExceeded, manager.start(.{
        .tool_name = "third",
    }, .{
        .context = @ptrCast(&hold3),
        .step = testHoldStep,
        .deinit = testHoldDeinit,
    }));

    var output_manager = try Manager.init(allocator, .{
        .max_queue_events = 4,
        .max_output_bytes = 4,
    });
    defer output_manager.deinit();
    var output_deinit: usize = 0;
    var output_job = TestEmitJob{
        .texts = &.{ "abcd", "ef" },
        .finish_when_done = true,
        .deinit_count = &output_deinit,
    };
    const output_id = try output_manager.start(.{ .tool_name = "limited-output" }, .{
        .context = @ptrCast(&output_job),
        .step = testEmitStep,
        .deinit = testFramesDeinitAsEmit,
    });
    try drainNoEventAssertions(&output_manager, output_id);
    for (0..3) |_| _ = try output_manager.step(output_id);
    const output_metrics = output_manager.metrics(output_id).?;
    try std.testing.expectEqual(@as(u64, 4), output_metrics.output_bytes);
    try std.testing.expect(output_metrics.dropped_events >= 1);
    try std.testing.expectEqual(State.completed, output_manager.state(output_id).?);
}

test "m2_secret_redaction_history_errors" {
    const allocator = std.testing.allocator;
    var manager = try Manager.init(allocator, .{ .max_queue_events = 8 });
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestSecretJob{ .deinit_count = &deinit_count };
    const rules = [_]SecretRule{
        .{ .long_name = "password", .short_key = 'p', .consumes_value = true },
    };
    const id = try manager.start(.{
        .tool_name = "secret-demo",
        .arguments = &.{
            "--password",
            "hunter2",
            "-p",
            "alpha",
            "--password=hidden",
            "--ordinary",
            "visible",
        },
        .secret_rules = &rules,
    }, .{
        .context = @ptrCast(&job_state),
        .step = testSecretStep,
        .deinit = testSecretDeinit,
    });
    const snapshot = manager.snapshot(id).?;
    for (snapshot.redacted_arguments) |argument| {
        try expectNoSecret(argument);
    }
    try std.testing.expectEqualStrings("visible", snapshot.redacted_arguments[6]);

    var started = manager.nextEvent(id).?;
    try expectNoSecret(started.text);
    try std.testing.expect(std.mem.indexOf(u8, started.text, "<redacted>") != null);
    manager.releaseEvent(&started);

    try std.testing.expectEqual(State.failed, try manager.step(id));
    var event_count: usize = 0;
    while (manager.nextEvent(id)) |event_value| {
        var event = event_value;
        defer manager.releaseEvent(&event);
        event_count += 1;
        try expectNoSecret(event.text);
        try std.testing.expect(std.mem.indexOf(u8, event.text, "<redacted>") != null);
    }
    try std.testing.expectEqual(@as(usize, 2), event_count);
    try std.testing.expectEqual(@as(usize, 1), deinit_count);

    const history = try manager.history(allocator);
    defer allocator.free(history);
    for (history[0].redacted_arguments) |argument| try expectNoSecret(argument);
}

fn testSecretDeinit(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestSecretJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}

fn expectNoSecret(text_value: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, text_value, "hunter2") == null);
    try std.testing.expect(std.mem.indexOf(u8, text_value, "alpha") == null);
    try std.testing.expect(std.mem.indexOf(u8, text_value, "hidden") == null);
}

test "m2_representative_sniff_stream_flow" {
    const nz_net = @import("nz_net");
    const allocator = std.testing.allocator;
    var encoded_frames: [3][]u8 = undefined;
    for (&encoded_frames, 0..) |*encoded, index| {
        var sample = nz_net.pkt.sampleEthernetIpv4Udp();
        sample.udp.destination_port = @as(u16, @intCast(53 + index));
        encoded.* = try sample.encode(allocator);
    }
    defer for (encoded_frames) |encoded| allocator.free(encoded);
    const frames = [_][]const u8{
        encoded_frames[0],
        encoded_frames[1],
        encoded_frames[2],
    };
    var manager = try Manager.init(allocator, .{});
    defer manager.deinit();
    var deinit_count: usize = 0;
    var job_state = TestParseFramesJob{
        .allocator = allocator,
        .frames = &frames,
        .deinit_count = &deinit_count,
    };
    const id = try manager.start(.{
        .tool_name = "sniff",
        .arguments = &.{ "--simulated", "lab" },
        .options = .{ .mode = .background },
    }, .{
        .context = @ptrCast(&job_state),
        .step = testParseFramesStep,
        .deinit = testParseFramesDeinit,
    });
    try drainNoEventAssertions(&manager, id);
    try std.testing.expectEqual(State.running, try manager.step(id));
    var first = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.output, first.kind);
    try std.testing.expect(std.mem.indexOf(u8, first.text, "frame[0]") != null);
    try std.testing.expect(std.mem.indexOf(u8, first.text, "udp 12345->53") != null);
    manager.releaseEvent(&first);

    try manager.pause(id);
    try std.testing.expectEqual(State.paused, manager.state(id).?);
    try drainNoEventAssertions(&manager, id);
    try manager.resumeSession(id);
    try drainNoEventAssertions(&manager, id);
    try std.testing.expectEqual(State.running, try manager.step(id));
    var second = manager.nextEvent(id).?;
    try std.testing.expect(std.mem.indexOf(u8, second.text, "frame[1]") != null);
    manager.releaseEvent(&second);

    try manager.cancel(id, "capture complete");
    var cancelled = manager.nextEvent(id).?;
    try std.testing.expectEqual(EventKind.cancelled, cancelled.kind);
    manager.releaseEvent(&cancelled);
    try std.testing.expectEqual(State.cancelled, manager.state(id).?);
    try std.testing.expectEqual(@as(usize, 2), job_state.emitted);
    try std.testing.expectEqual(@as(usize, 1), deinit_count);
    try std.testing.expectEqual(State.cancelled, manager.snapshot(id).?.state);
}

fn testParseFramesDeinit(context: *anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const self: *TestParseFramesJob = @ptrCast(@alignCast(context));
    self.deinit_count.* += 1;
}
