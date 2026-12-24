//! M3 安全执行策略：能力 profile、目标授权、确认、dry-run 与回执。
//!
//! 本模块是唯一策略判定点；CLI、会话与进程内 API 共享同一评估结果，调用方
//! 不得复制授权逻辑。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const privacy = @import("privacy.zig");

const IpAddressSet = nz_net.net.IpAddressSet;
const IpAddressRange = nz_net.net.IpAddressRange;

/// 一次调用的安全策略。目标字符串借用调用方内存。
pub const Policy = struct {
    /// 能力 profile；默认最小权限的本机面。
    profile: contract.CapabilityProfile = .local,
    /// 显式目标授权，如 `host:192.0.2.10`、`network:192.0.2.0/24`、
    /// `device:eth0` 或 `scope:network`。
    authorized_targets: []const []const u8 = &.{},
    /// 危险操作确认。
    confirmed: bool = false,
    /// 只生成计划与回执，不执行工具。
    dry_run: bool = false,
    /// 允许 restricted 能力进入执行判定。
    enable_restricted: bool = false,
    /// 回执时间（由调用方注入，便于确定性测试）。
    now_ms: u64 = 0,
    /// 回执归属会话号。
    session_id: ?u64 = null,
};

/// 策略判定结果。
pub const Verdict = enum {
    /// 允许执行。
    allowed,
    /// 允许但只执行 dry-run。
    dry_run,
    /// 确定性拒绝。
    denied,
};

/// 计划、回执与可选拒绝说明。
pub const Evaluation = struct {
    /// 策略判定。
    verdict: Verdict,
    /// 执行计划。
    plan: contract.ExecutionPlan,
    /// 审计回执。
    receipt: contract.AuditReceipt,
    /// 拒绝错误码；允许时为空。
    denial_code: ?[]const u8 = null,
    /// 拒绝消息；允许时为空。
    denial_message: ?[]const u8 = null,
};

/// 参数检查结果。
pub const Inspection = union(enum) {
    /// 已完成策略评估。
    evaluated: Evaluation,
    /// 参数请求帮助；帮助不触发外部副作用。
    help,
    /// 参数无法解析，保留原解析失败供统一错误渲染。
    invalid_arguments: nz_arg.ParseFailure,
};

const Denial = struct {
    code: []const u8,
    message: []const u8,
};

const AuthKind = enum {
    host,
    network,
    device,
    scope_host,
    scope_network,
    scope_device,
};

const ParsedToken = struct {
    kind: AuthKind,
    value: []const u8,
};

const TargetCategory = enum {
    host,
    device,
};

const ExtractedTarget = struct {
    option: []const u8,
    category: TargetCategory,
    display_value: []const u8,
    ip_ranges: ?[]IpAddressRange = null,
};

const AuthorizationState = struct {
    ip_set: IpAddressSet = .{},
    ip_ranges: []IpAddressRange = &.{},
    hostnames: std.ArrayList([]const u8) = .empty,
    devices: std.ArrayList([]const u8) = .empty,
    scope_host: bool = false,
    scope_network: bool = false,
    scope_device: bool = false,
};

const PolicyError = error{
    OutOfMemory,
    InvalidPolicy,
};

/// 校验 `--authorize` token 语法与网络集合。
pub fn validateAuthorizationTokens(
    allocator: std.mem.Allocator,
    tokens: []const []const u8,
) error{OutOfMemory}!bool {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    _ = buildAuthorization(scratch.allocator(), tokens) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPolicy => return false,
    };
    return true;
}

/// 解析参数并执行确定性安全策略评估。
pub fn inspect(
    allocator: std.mem.Allocator,
    io: std.Io,
    descriptor: contract.ToolDescriptor,
    tool_arguments: []const []const u8,
    policy: Policy,
) error{OutOfMemory}!Inspection {
    var scratch_state = std.heap.ArenaAllocator.init(allocator);
    defer scratch_state.deinit();
    const scratch = scratch_state.allocator();

    const rules = try privacy.secretRulesForDescriptor(scratch, descriptor);
    const redaction = try privacy.buildRedaction(scratch, rules, tool_arguments);
    const summary = try privacy.commandSummary(
        scratch,
        descriptor.name,
        redaction.redacted_arguments,
    );
    var privilege_drop_requested = false;

    if (try profileDenial(scratch, descriptor, policy)) |denial| {
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            &.{},
            privilege_drop_requested,
            .denied,
            denial.code,
            denial.message,
        ) };
    }

    var parsed_value: ?nz_arg.ParsedArgs = null;
    if (descriptor.schema) |schema_value| {
        const schema = schema_value;
        var parse_failure: nz_arg.ParseFailure = .out_of_memory;
        const outcome = nz_arg.parse(
            scratch,
            io,
            &schema,
            tool_arguments,
            .cli,
            &parse_failure,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .invalid_arguments = parse_failure },
        };
        switch (outcome) {
            .help => return .help,
            .parsed => |parsed| {
                parsed_value = parsed;
                privilege_drop_requested =
                    privilegeDropRequested(descriptor.schema, parsed);
            },
        }
    }

    const targets = if (parsed_value) |parsed|
        try extractTargets(scratch, descriptor.schema, parsed)
    else
        &.{};

    const authorization = buildAuthorization(scratch, policy.authorized_targets) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPolicy => {
                const message = try scratch.dupe(u8, "invalid authorization target");
                return .{ .evaluated = try buildEvaluation(
                    allocator,
                    scratch,
                    descriptor,
                    policy,
                    redaction,
                    summary,
                    targets,
                    privilege_drop_requested,
                    .denied,
                    "invalid_policy",
                    message,
                ) };
            },
        };

    if (policy.profile != .privileged and hasUnboundedTargets(authorization)) {
        const message = try scratch.dupe(
            u8,
            "network:all requires the privileged capability profile",
        );
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            targets,
            privilege_drop_requested,
            .denied,
            "authorization_denied",
            message,
        ) };
    }

    for (targets) |target| {
        if (targetAuthorized(target, authorization)) continue;
        const display = try targetDisplay(scratch, target);
        const message = try scratch.print(
            "target {s} is outside the authorized scope",
            .{display},
        );
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            targets,
            privilege_drop_requested,
            .denied,
            "authorization_denied",
            message,
        ) };
    }

    if (missingTargetScope(
        descriptor.safety.target_scopes,
        targets,
        authorization,
        schemaHasTargetCategory(descriptor.schema, .host),
        schemaHasTargetCategory(descriptor.schema, .device),
    )) |scope| {
        const message = try scratch.print(
            "tool requires explicit authorization for the {s} target scope",
            .{scope},
        );
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            targets,
            privilege_drop_requested,
            .denied,
            "authorization_denied",
            message,
        ) };
    }

    const confirmation_required = requiresConfirmation(descriptor);
    if (policy.dry_run) {
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            targets,
            privilege_drop_requested,
            .dry_run,
            null,
            null,
        ) };
    }
    if (confirmation_required and !policy.confirmed) {
        const message = try scratch.print(
            "tool {s} is dangerous; pass --confirm after reviewing the plan",
            .{descriptor.name},
        );
        return .{ .evaluated = try buildEvaluation(
            allocator,
            scratch,
            descriptor,
            policy,
            redaction,
            summary,
            targets,
            privilege_drop_requested,
            .denied,
            "confirmation_required",
            message,
        ) };
    }

    return .{ .evaluated = try buildEvaluation(
        allocator,
        scratch,
        descriptor,
        policy,
        redaction,
        summary,
        targets,
        privilege_drop_requested,
        .allowed,
        null,
        null,
    ) };
}

/// 将计划渲染为人类 dry-run 文本；不包含秘密值。
pub fn renderPlanHuman(
    allocator: std.mem.Allocator,
    plan: contract.ExecutionPlan,
) error{OutOfMemory}![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const writer = &out.writer;
    writer.print(
        "dry-run: {s} (tool {d})\n",
        .{ plan.tool_name, plan.tool_id },
    ) catch return error.OutOfMemory;
    writer.print("capability profile: {s}\n", .{plan.capability_profile.text()}) catch
        return error.OutOfMemory;
    writer.print("risk: {s}\n", .{plan.risk.text()}) catch return error.OutOfMemory;
    writer.writeAll("effects:") catch return error.OutOfMemory;
    try writeEffectsText(writer, plan.effects);
    writer.writeByte('\n') catch return error.OutOfMemory;
    writer.writeAll("required scopes:") catch return error.OutOfMemory;
    try writeScopesText(writer, plan.required_scopes);
    writer.writeByte('\n') catch return error.OutOfMemory;
    writer.writeAll("authorized targets:") catch return error.OutOfMemory;
    for (plan.authorized_targets) |target| {
        writer.print(" {s}", .{target}) catch return error.OutOfMemory;
    }
    writer.writeByte('\n') catch return error.OutOfMemory;
    writer.writeAll("analyzed targets:") catch return error.OutOfMemory;
    for (plan.analyzed_targets) |target| {
        writer.print(" {s}", .{target}) catch return error.OutOfMemory;
    }
    writer.writeByte('\n') catch return error.OutOfMemory;
    writer.print(
        "confirmation required: {}\n",
        .{plan.requires_confirmation},
    ) catch return error.OutOfMemory;
    writer.print(
        "requires privileged backend: {}\nprivilege drop requested: {}\n",
        .{ plan.requires_privileged, plan.privilege_drop_requested },
    ) catch return error.OutOfMemory;
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn profileDenial(
    allocator: std.mem.Allocator,
    descriptor: contract.ToolDescriptor,
    policy: Policy,
) error{OutOfMemory}!?Denial {
    const safety = descriptor.safety;
    const restricted = descriptor.disposition == .restricted or
        safety.requires_explicit_enable;
    if (restricted and !policy.enable_restricted) {
        return .{
            .code = "authorization_required",
            .message = try allocator.print(
                "tool {s} is restricted; pass --enable-restricted and explicit authorization",
                .{descriptor.name},
            ),
        };
    }
    switch (policy.profile) {
        .local => {
            if (safety.effects.network_read or safety.effects.network_write or
                safety.requires_privileged or
                @backingInt(safety.risk) >= @backingInt(contract.RiskLevel.high))
            {
                return .{
                    .code = "capability_profile_denied",
                    .message = try allocator.print(
                        "capability profile local does not allow {s} ({s})",
                        .{ descriptor.name, safety.risk.text() },
                    ),
                };
            }
        },
        .lab => {
            if (safety.requires_privileged) {
                return .{
                    .code = "privileged_profile_required",
                    .message = try allocator.print(
                        "tool {s} requires the privileged capability profile",
                        .{descriptor.name},
                    ),
                };
            }
            if (safety.risk == .critical) {
                return .{
                    .code = "capability_profile_denied",
                    .message = try allocator.print(
                        "capability profile lab does not allow critical tool {s}",
                        .{descriptor.name},
                    ),
                };
            }
        },
        .privileged => {},
    }
    return null;
}

fn parseToken(token: []const u8) ?ParsedToken {
    if (std.mem.startsWith(u8, token, "host:")) {
        const value = token["host:".len..];
        if (value.len == 0) return null;
        return .{ .kind = .host, .value = value };
    }
    if (std.mem.startsWith(u8, token, "network:")) {
        const value = token["network:".len..];
        if (value.len == 0) return null;
        return .{ .kind = .network, .value = value };
    }
    if (std.mem.startsWith(u8, token, "device:")) {
        const value = token["device:".len..];
        if (value.len == 0) return null;
        return .{ .kind = .device, .value = value };
    }
    if (std.mem.startsWith(u8, token, "scope:")) {
        const value = token["scope:".len..];
        if (std.mem.eql(u8, value, "host")) return .{ .kind = .scope_host, .value = value };
        if (std.mem.eql(u8, value, "network")) {
            return .{ .kind = .scope_network, .value = value };
        }
        if (std.mem.eql(u8, value, "device")) {
            return .{ .kind = .scope_device, .value = value };
        }
    }
    return null;
}

fn buildAuthorization(
    allocator: std.mem.Allocator,
    tokens: []const []const u8,
) PolicyError!AuthorizationState {
    var state = AuthorizationState{};
    for (tokens) |token| {
        const parsed = parseToken(token) orelse return error.InvalidPolicy;
        switch (parsed.kind) {
            .host => try addHostAuthorization(allocator, &state, parsed.value),
            .network => try addNetworkAuthorization(allocator, &state, parsed.value),
            .device => try state.devices.append(allocator, parsed.value),
            .scope_host => state.scope_host = true,
            .scope_network => state.scope_network = true,
            .scope_device => state.scope_device = true,
        }
    }
    state.ip_ranges = try state.ip_set.canonicalRanges(allocator);
    return state;
}

fn addHostAuthorization(
    allocator: std.mem.Allocator,
    state: *AuthorizationState,
    value: []const u8,
) PolicyError!void {
    var saw_value = false;
    var pieces = std.mem.splitScalar(u8, value, ',');
    while (pieces.next()) |raw_piece| {
        const piece = std.mem.trim(u8, raw_piece, " \t");
        if (piece.len == 0) continue;
        saw_value = true;
        if (std.ascii.eqlIgnoreCase(piece, "all")) return error.InvalidPolicy;
        state.ip_set.add(allocator, piece) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try state.hostnames.append(allocator, try allocator.dupe(u8, piece));
            },
        };
    }
    if (!saw_value) return error.InvalidPolicy;
}

fn addNetworkAuthorization(
    allocator: std.mem.Allocator,
    state: *AuthorizationState,
    value: []const u8,
) PolicyError!void {
    var saw_value = false;
    var pieces = std.mem.splitScalar(u8, value, ',');
    while (pieces.next()) |raw_piece| {
        const piece = std.mem.trim(u8, raw_piece, " \t");
        if (piece.len == 0) continue;
        saw_value = true;
        state.ip_set.add(allocator, piece) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPolicy,
        };
    }
    if (!saw_value) return error.InvalidPolicy;
}

fn hasUnboundedTargets(authorization: AuthorizationState) bool {
    for (authorization.ip_ranges) |range| {
        if (rangeIsWholeSpace(range)) return true;
    }
    return false;
}

fn rangeIsWholeSpace(range: IpAddressRange) bool {
    if (range.start == .v4 and range.end == .v4) {
        return range.start.v4.toU32() == 0 and
            range.end.v4.toU32() == std.math.maxInt(u32);
    }
    if (range.start == .v6 and range.end == .v6) {
        return range.start.v6.toU128() == 0 and
            range.end.v6.toU128() == std.math.maxInt(u128);
    }
    return false;
}

fn extractTargets(
    allocator: std.mem.Allocator,
    maybe_schema: ?nz_arg.ArgSchema,
    parsed: nz_arg.ParsedArgs,
) error{OutOfMemory}![]ExtractedTarget {
    const schema = maybe_schema orelse return &.{};
    var targets: std.ArrayList(ExtractedTarget) = .empty;
    for (schema.specs) |spec| {
        if (spec.class == .more or spec.value_kind != .string) continue;
        if (!parsed.isset(spec.key)) continue;
        const category = classifyTargetOption(spec.long_name) orelse continue;
        const value = parsed.getString(spec.key) orelse continue;
        if (value.len == 0) continue;

        if (category == .device) {
            try targets.append(allocator, .{
                .option = spec.long_name,
                .category = .device,
                .display_value = value,
            });
            continue;
        }

        const is_uri = std.mem.eql(u8, spec.long_name, "uri") or
            std.mem.eql(u8, spec.long_name, "url");
        if (is_uri) {
            const uri = nz_net.dat.url.parseUri(allocator, value) catch {
                try targets.append(allocator, .{
                    .option = spec.long_name,
                    .category = .host,
                    .display_value = "<unparsed-uri>",
                });
                continue;
            };
            try appendHostTarget(allocator, &targets, spec.long_name, uri.host);
            continue;
        }
        try appendHostTarget(allocator, &targets, spec.long_name, value);
    }
    return targets.toOwnedSlice(allocator);
}

fn appendHostTarget(
    allocator: std.mem.Allocator,
    targets: *std.ArrayList(ExtractedTarget),
    option: []const u8,
    value: []const u8,
) error{OutOfMemory}!void {
    const parsed_set = IpAddressSet.parse(allocator, value) catch {
        try targets.append(allocator, .{
            .option = option,
            .category = .host,
            .display_value = value,
        });
        return;
    };
    const ranges = try parsed_set.canonicalRanges(allocator);
    try targets.append(allocator, .{
        .option = option,
        .category = .host,
        .display_value = value,
        .ip_ranges = ranges,
    });
}

fn classifyTargetOption(long_name: []const u8) ?TargetCategory {
    if (std.mem.eql(u8, long_name, "device") or
        std.mem.eql(u8, long_name, "device1") or
        std.mem.eql(u8, long_name, "device2"))
    {
        return .device;
    }
    const host_options = [_][]const u8{
        "agent",
        "arp-ipdst",
        "dst-ip",
        "dst-ip6",
        "gw",
        "ip",
        "ip-dst",
        "ip4-dst",
        "ip6-dst",
        "ips",
        "proxy-ip",
        "query",
        "server-ip",
        "uri",
        "url",
    };
    for (host_options) |option| {
        if (std.mem.eql(u8, long_name, option)) return .host;
    }
    return null;
}

fn schemaHasTargetCategory(
    maybe_schema: ?nz_arg.ArgSchema,
    category: TargetCategory,
) bool {
    const schema = maybe_schema orelse return false;
    for (schema.specs) |spec| {
        if (spec.class == .more or spec.value_kind != .string) continue;
        const option_category = classifyTargetOption(spec.long_name) orelse continue;
        if (option_category == category) return true;
    }
    return false;
}

fn targetAuthorized(
    target: ExtractedTarget,
    authorization: AuthorizationState,
) bool {
    switch (target.category) {
        .device => {
            for (authorization.devices.items) |device| {
                if (std.mem.eql(u8, device, target.display_value)) return true;
            }
            return false;
        },
        .host => {
            if (target.ip_ranges) |ranges| {
                return rangesSubset(ranges, authorization.ip_ranges);
            }
            for (authorization.hostnames.items) |hostname| {
                if (std.ascii.eqlIgnoreCase(hostname, target.display_value)) return true;
            }
            return false;
        },
    }
}

fn rangesSubset(targets: []const IpAddressRange, authorized: []const IpAddressRange) bool {
    if (targets.len == 0) return false;
    for (targets) |target| {
        var contained = false;
        for (authorized) |outer| {
            if (rangeContained(outer, target)) {
                contained = true;
                break;
            }
        }
        if (!contained) return false;
    }
    return true;
}

fn rangeContained(outer: IpAddressRange, inner: IpAddressRange) bool {
    if (inner.start != .v4 or inner.end != .v4) {
        if (outer.start != .v6 or outer.end != .v6) return false;
        if (inner.start != .v6 or inner.end != .v6) return false;
        return outer.start.v6.toU128() <= inner.start.v6.toU128() and
            inner.end.v6.toU128() <= outer.end.v6.toU128();
    }
    if (outer.start != .v4 or outer.end != .v4) return false;
    return outer.start.v4.toU32() <= inner.start.v4.toU32() and
        inner.end.v4.toU32() <= outer.end.v4.toU32();
}

fn missingTargetScope(
    scopes: contract.TargetScopes,
    targets: []const ExtractedTarget,
    authorization: AuthorizationState,
    has_host_option: bool,
    has_device_option: bool,
) ?[]const u8 {
    var has_host = false;
    var has_device = false;
    for (targets) |target| {
        switch (target.category) {
            .host => has_host = true,
            .device => has_device = true,
        }
    }
    if (scopes.host and has_host_option and !has_host and !authorization.scope_host) {
        return "host";
    }
    if (scopes.device and has_device_option and !has_device and !authorization.scope_device) {
        return "device";
    }
    if (scopes.network and !has_host and !has_device and !authorization.scope_network) {
        return "network";
    }
    return null;
}

fn requiresConfirmation(descriptor: contract.ToolDescriptor) bool {
    return descriptor.safety.risk == .high or
        descriptor.safety.risk == .critical or
        descriptor.safety.requires_privileged or
        descriptor.disposition == .restricted or
        descriptor.safety.requires_explicit_enable;
}

fn privilegeDropRequested(
    maybe_schema: ?nz_arg.ArgSchema,
    parsed: nz_arg.ParsedArgs,
) bool {
    const schema = maybe_schema orelse return false;
    for (schema.specs) |spec| {
        if (!std.mem.eql(u8, spec.long_name, "losepriv")) continue;
        return parsed.getBool(spec.key) orelse false;
    }
    return false;
}

fn buildEvaluation(
    allocator: std.mem.Allocator,
    scratch: std.mem.Allocator,
    descriptor: contract.ToolDescriptor,
    policy: Policy,
    redaction: privacy.Redaction,
    summary: []const u8,
    targets: []const ExtractedTarget,
    privilege_drop_requested: bool,
    verdict: Verdict,
    denial_code: ?[]const u8,
    denial_message: ?[]const u8,
) error{OutOfMemory}!Evaluation {
    const authorized_targets = try copyStringArray(
        allocator,
        policy.authorized_targets,
    );
    const analyzed_targets = try allocator.alloc([]const u8, targets.len);
    for (targets, 0..) |target, index| {
        const label = try targetDisplay(scratch, target);
        analyzed_targets[index] = try privacy.sanitizeText(
            allocator,
            label,
            redaction.secret_values,
        );
    }
    const parameter_summary = try privacy.sanitizeText(
        allocator,
        summary,
        redaction.secret_values,
    );
    const safe_denial_message: ?[]const u8 = if (denial_message) |message|
        try privacy.sanitizeText(allocator, message, redaction.secret_values)
    else
        null;

    const result: contract.ReceiptResult = switch (verdict) {
        .allowed => .pending,
        .dry_run => .dry_run,
        .denied => .denied,
    };
    const retention = privacy.defaultRetention(descriptor.safety.data_sensitivity);
    const receipt = contract.AuditReceipt{
        .capability_profile = policy.profile,
        .risk = descriptor.safety.risk,
        .required_scopes = descriptor.safety.target_scopes,
        .requires_privileged = descriptor.safety.requires_privileged,
        .privilege_drop_requested = privilege_drop_requested,
        .authorized_targets = authorized_targets,
        .analyzed_targets = analyzed_targets,
        .parameter_summary = parameter_summary,
        .time_ms = policy.now_ms,
        .session_id = policy.session_id,
        .result = result,
        .error_code = denial_code,
        .data_sensitivity = descriptor.safety.data_sensitivity,
        .retention = retention,
    };
    const plan = contract.ExecutionPlan{
        .tool_id = descriptor.id,
        .tool_name = descriptor.name,
        .risk = descriptor.safety.risk,
        .effects = descriptor.safety.effects,
        .required_scopes = descriptor.safety.target_scopes,
        .requires_privileged = descriptor.safety.requires_privileged,
        .privilege_drop_requested = privilege_drop_requested,
        .analyzed_targets = analyzed_targets,
        .authorized_targets = authorized_targets,
        .requires_confirmation = requiresConfirmation(descriptor),
        .restricted = descriptor.disposition == .restricted or
            descriptor.safety.requires_explicit_enable,
        .capability_profile = policy.profile,
    };
    return .{
        .verdict = verdict,
        .plan = plan,
        .receipt = receipt,
        .denial_code = denial_code,
        .denial_message = safe_denial_message,
    };
}

fn copyStringArray(
    allocator: std.mem.Allocator,
    items: []const []const u8,
) error{OutOfMemory}![]const []const u8 {
    const result = try allocator.alloc([]const u8, items.len);
    var filled: usize = 0;
    errdefer {
        for (result[0..filled]) |item| allocator.free(item);
        allocator.free(result);
    }
    for (items) |item| {
        result[filled] = try allocator.dupe(u8, item);
        filled += 1;
    }
    return result;
}

fn targetDisplay(
    allocator: std.mem.Allocator,
    target: ExtractedTarget,
) error{OutOfMemory}![]u8 {
    return allocator.print(
        "{s}={s}",
        .{ target.option, target.display_value },
    );
}

fn writeEffectsText(
    writer: *std.Io.Writer,
    effects: contract.Effects,
) error{OutOfMemory}!void {
    if (effects.filesystem_read) writer.writeAll(" filesystem_read") catch
        return error.OutOfMemory;
    if (effects.filesystem_write) writer.writeAll(" filesystem_write") catch
        return error.OutOfMemory;
    if (effects.network_read) writer.writeAll(" network_read") catch
        return error.OutOfMemory;
    if (effects.network_write) writer.writeAll(" network_write") catch
        return error.OutOfMemory;
    if (effects.process_control) writer.writeAll(" process_control") catch
        return error.OutOfMemory;
    if (effects.terminal) writer.writeAll(" terminal") catch return error.OutOfMemory;
    if (effects.waits) writer.writeAll(" waits") catch return error.OutOfMemory;
}

fn writeScopesText(
    writer: *std.Io.Writer,
    scopes: contract.TargetScopes,
) error{OutOfMemory}!void {
    if (scopes.local) writer.writeAll(" local") catch return error.OutOfMemory;
    if (scopes.host) writer.writeAll(" host") catch return error.OutOfMemory;
    if (scopes.device) writer.writeAll(" device") catch return error.OutOfMemory;
    if (scopes.network) writer.writeAll(" network") catch return error.OutOfMemory;
}

fn expectEvaluation(inspection: Inspection) !Evaluation {
    return switch (inspection) {
        .evaluated => |evaluation| evaluation,
        else => error.TestUnexpectedResult,
    };
}

test "m3_policy_profiles_and_default_denial" {
    const tool_model = @import("tool_model.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const sniff = tool_model.descriptorById(7) orelse return error.TestUnexpectedResult;
    const local_denied = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        sniff,
        &.{},
        .{ .now_ms = 17 },
    ));
    try std.testing.expectEqual(Verdict.denied, local_denied.verdict);
    try std.testing.expectEqualStrings(
        "capability_profile_denied",
        local_denied.denial_code.?,
    );
    try std.testing.expectEqual(contract.ReceiptResult.denied, local_denied.receipt.result);
    try std.testing.expectEqual(@as(u64, 17), local_denied.receipt.time_ms);

    const lab_denied = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        sniff,
        &.{},
        .{ .profile = .lab },
    ));
    try std.testing.expectEqualStrings(
        "privileged_profile_required",
        lab_denied.denial_code.?,
    );

    const file_md5 = tool_model.descriptorById(27) orelse return error.TestUnexpectedResult;
    const allowed = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        file_md5,
        &.{ "--src-file", "README.md" },
        .{},
    ));
    try std.testing.expectEqual(Verdict.allowed, allowed.verdict);
    try std.testing.expectEqual(contract.ReceiptResult.pending, allowed.receipt.result);
    try std.testing.expectEqual(contract.RiskLevel.low, allowed.receipt.risk);
}

test "m3_authorized_target_matching" {
    const tool_model = @import("tool_model.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const http_get = tool_model.descriptorById(118) orelse return error.TestUnexpectedResult;
    const outside = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        http_get,
        &.{ "--uri", "http://198.51.100.20/private" },
        .{
            .profile = .lab,
            .authorized_targets = &.{"host:192.0.2.10"},
        },
    ));
    try std.testing.expectEqual(Verdict.denied, outside.verdict);
    try std.testing.expectEqualStrings("authorization_denied", outside.denial_code.?);
    try std.testing.expectEqualStrings(
        "uri=198.51.100.20",
        outside.receipt.analyzed_targets[0],
    );

    const inside = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        http_get,
        &.{ "--uri", "http://198.51.100.20/private" },
        .{
            .profile = .lab,
            .authorized_targets = &.{"network:198.51.100.0/24"},
        },
    ));
    try std.testing.expectEqual(Verdict.allowed, inside.verdict);

    const hostname = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        http_get,
        &.{ "--uri", "http://Example.Test/private" },
        .{
            .profile = .lab,
            .authorized_targets = &.{"host:example.test"},
        },
    ));
    try std.testing.expectEqual(Verdict.allowed, hostname.verdict);

    const simulate = tool_model.descriptorById(73) orelse return error.TestUnexpectedResult;
    const subnet_args = &.{
        "--device",
        "eth0",
        "--ips",
        "192.0.2.0/25",
        "--eths",
        "02:00:00:00:00:10",
    };
    const subnet_ok = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        simulate,
        subnet_args,
        .{
            .profile = .privileged,
            .authorized_targets = &.{ "network:192.0.2.0/24", "device:eth0" },
            .enable_restricted = true,
            .dry_run = true,
        },
    ));
    try std.testing.expectEqual(Verdict.dry_run, subnet_ok.verdict);

    const subnet_denied = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        simulate,
        subnet_args,
        .{
            .profile = .privileged,
            .authorized_targets = &.{ "network:192.0.2.0/26", "device:eth0" },
            .enable_restricted = true,
            .dry_run = true,
        },
    ));
    try std.testing.expectEqual(Verdict.denied, subnet_denied.verdict);
    try std.testing.expectEqualStrings(
        "authorization_denied",
        subnet_denied.denial_code.?,
    );
    try std.testing.expect(!try validateAuthorizationTokens(
        allocator,
        &.{"host:all"},
    ));
    try std.testing.expect(try validateAuthorizationTokens(
        allocator,
        &.{"network:all"},
    ));
}

test "m3_restricted_enable_and_confirmation" {
    const tool_model = @import("tool_model.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const synflood = tool_model.descriptorById(76) orelse return error.TestUnexpectedResult;
    const args = &.{ "--dst-ip", "192.0.2.10", "--dst-port", "80" };
    const base = Policy{
        .profile = .privileged,
        .authorized_targets = &.{"host:192.0.2.10"},
    };

    const disabled = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        synflood,
        args,
        base,
    ));
    try std.testing.expectEqual(Verdict.denied, disabled.verdict);
    try std.testing.expectEqualStrings(
        "authorization_required",
        disabled.denial_code.?,
    );

    var dry_run_policy = base;
    dry_run_policy.enable_restricted = true;
    dry_run_policy.dry_run = true;
    const planned = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        synflood,
        args,
        dry_run_policy,
    ));
    try std.testing.expectEqual(Verdict.dry_run, planned.verdict);
    try std.testing.expect(planned.plan.requires_confirmation);
    try std.testing.expect(planned.plan.restricted);

    var unconfirmed_policy = dry_run_policy;
    unconfirmed_policy.dry_run = false;
    const unconfirmed = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        synflood,
        args,
        unconfirmed_policy,
    ));
    try std.testing.expectEqual(Verdict.denied, unconfirmed.verdict);
    try std.testing.expectEqualStrings(
        "confirmation_required",
        unconfirmed.denial_code.?,
    );

    var confirmed_policy = unconfirmed_policy;
    confirmed_policy.confirmed = true;
    const confirmed = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        synflood,
        args,
        confirmed_policy,
    ));
    try std.testing.expectEqual(Verdict.allowed, confirmed.verdict);

    var lab_policy = confirmed_policy;
    lab_policy.profile = .lab;
    const lab_denied = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        synflood,
        args,
        lab_policy,
    ));
    try std.testing.expectEqualStrings(
        "privileged_profile_required",
        lab_denied.denial_code.?,
    );
}

test "m3_receipt_secret_redaction_and_scope" {
    const tool_model = @import("tool_model.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const server = tool_model.descriptorById(217) orelse return error.TestUnexpectedResult;

    const missing_scope = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        server,
        &.{ "--password", "hunter2" },
        .{ .profile = .lab },
    ));
    try std.testing.expectEqual(Verdict.denied, missing_scope.verdict);
    try std.testing.expectEqualStrings(
        "authorization_denied",
        missing_scope.denial_code.?,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, missing_scope.receipt.parameter_summary, "hunter2") == null,
    );

    const allowed = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        server,
        &.{ "--password", "hunter2" },
        .{
            .profile = .lab,
            .authorized_targets = &.{"scope:network"},
        },
    ));
    try std.testing.expectEqual(Verdict.allowed, allowed.verdict);
    try std.testing.expect(
        std.mem.indexOf(u8, allowed.receipt.parameter_summary, "<redacted>") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, allowed.receipt.parameter_summary, "hunter2") == null,
    );
    try std.testing.expectEqual(
        contract.DataSensitivity.credential,
        allowed.receipt.data_sensitivity,
    );
    try std.testing.expectEqual(contract.Retention.ephemeral, allowed.receipt.retention);
}

test "m3_representative_authorized_sniff_dry_run" {
    const tool_model = @import("tool_model.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const sniff = tool_model.descriptorById(7) orelse return error.TestUnexpectedResult;

    const allowed = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        sniff,
        &.{ "--device", "eth0", "--losepriv" },
        .{
            .profile = .privileged,
            .authorized_targets = &.{"device:eth0"},
            .dry_run = true,
        },
    ));
    try std.testing.expectEqual(Verdict.dry_run, allowed.verdict);
    try std.testing.expect(allowed.plan.requires_confirmation);
    try std.testing.expect(allowed.plan.requires_privileged);
    try std.testing.expect(allowed.plan.privilege_drop_requested);
    try std.testing.expectEqualStrings(
        "device=eth0",
        allowed.receipt.analyzed_targets[0],
    );
    try std.testing.expectEqual(
        contract.ReceiptResult.dry_run,
        allowed.receipt.result,
    );

    const denied = try expectEvaluation(try inspect(
        allocator,
        std.testing.io,
        sniff,
        &.{ "--device", "eth0" },
        .{
            .profile = .privileged,
            .authorized_targets = &.{"device:eth9"},
            .dry_run = true,
        },
    ));
    try std.testing.expectEqual(Verdict.denied, denied.verdict);
    try std.testing.expectEqualStrings("authorization_denied", denied.denial_code.?);
}
