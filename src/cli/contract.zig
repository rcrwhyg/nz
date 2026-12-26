//! 现代化机器契约的公共类型与版本常量。
//!
//! 此模块只描述稳定接口，不包含 CLI 输出逻辑，也不反向依赖 registry 或工具实现。

const std = @import("std");
const nz_arg = @import("nz_arg");

/// 机器契约的整数 schema 版本。
pub const schema_version: u32 = 1;

/// 进程内 API 的 semver 版本。
pub const api_version = "1.0.0";

/// 工具目录 JSON 的稳定契约名。
pub const catalog_contract = "nz.catalog.v1";

/// 单工具描述 JSON 的稳定契约名。
pub const tool_contract = "nz.tool.v1";

/// 执行结果 JSON 的稳定契约名。
pub const result_contract = "nz.result.v1";

/// NDJSON 事件契约名。
pub const event_contract = "nz.event.v1";

/// 结构化错误契约名。
pub const error_contract = "nz.error.v1";

/// 会话历史 JSON 契约名。
pub const history_contract = "nz.history.v1";

/// 审计回执 JSON 契约名。
pub const receipt_contract = "nz.receipt.v1";

/// dry-run 执行计划契约名。
pub const plan_contract = "nz.plan.v1";

/// M4 确定性场景生成契约名。
pub const lab_scenario_contract = "nz.lab.scenario.v1";

/// M4 PCAPNG 分析契约名。
pub const lab_analysis_contract = "nz.lab.analysis.v1";

/// M4 过滤导出契约名。
pub const lab_filter_contract = "nz.lab.filter.v1";

/// M4 时间轴回放契约名。
pub const lab_replay_contract = "nz.lab.replay.v1";

/// M5 DHCPv6 线格式解析与构造契约名。
pub const dhcp6_contract = "nz.dhcp6.v1";

/// M5 RTP 数据包与头扩展解析/构造契约名。
pub const rtp_contract = "nz.rtp.v1";
/// IGMPv3 机器输出契约。
pub const igmp_contract = "nz.igmp.v1";
/// MLDv2 机器输出契约。
pub const mld_contract = "nz.mld.v1";
/// TLS 握手元数据解析契约。
pub const tls_contract = "nz.tls.v1";
/// DNSSEC 记录解析契约。
pub const dnssec_contract = "nz.dnssec.v1";
/// DNS over TLS 流帧契约。
pub const dot_contract = "nz.dot.v1";
/// DNS over HTTPS HTTP/1.1 消息契约。
pub const doh_contract = "nz.doh.v1";

/// 当前运行的 CLI 产品 profile。
pub const Profile = enum {
    /// 默认现代命令和机器接口。
    modern,
    /// 第一阶段 5.39.0 兼容适配面；M3 收口后仅用于识别并拒绝旧参数。
    compat,

    /// 稳定小写名。
    pub fn text(self: Profile) []const u8 {
        return switch (self) {
            .modern => "modern",
            .compat => "compat",
        };
    }

    /// 解析 profile 名。
    pub fn parse(text_value: []const u8) ?Profile {
        if (std.mem.eql(u8, text_value, "modern")) return .modern;
        if (std.mem.eql(u8, text_value, "compat")) return .compat;
        return null;
    }
};

/// `nz run` 的输出格式。
pub const OutputFormat = enum {
    /// 第一阶段人类可读输出。
    human,
    /// 单个版本化 JSON 结果。
    json,
    /// 一行版本化 NDJSON 事件。
    ndjson,

    /// 稳定小写名。
    pub fn text(self: OutputFormat) []const u8 {
        return switch (self) {
            .human => "human",
            .json => "json",
            .ndjson => "ndjson",
        };
    }

    /// 解析输出格式。
    pub fn parse(text_value: []const u8) ?OutputFormat {
        if (std.mem.eql(u8, text_value, "human")) return .human;
        if (std.mem.eql(u8, text_value, "json")) return .json;
        if (std.mem.eql(u8, text_value, "ndjson")) return .ndjson;
        return null;
    }
};

/// 工具在发布构建中的可用性。
pub const Availability = enum {
    /// 默认发布面。
    release,
    /// 显式构建开关开启后可用。
    deferred,
    /// 仅供兼容或信息入口使用，不进入普通目录。
    hidden,

    /// 稳定小写名。
    pub fn text(self: Availability) []const u8 {
        return switch (self) {
            .release => "release",
            .deferred => "deferred",
            .hidden => "hidden",
        };
    }
};

/// 工具可能产生的外部副作用。
pub const Effects = struct {
    /// 读取本地文件。
    filesystem_read: bool = false,
    /// 创建、写入或删除本地文件。
    filesystem_write: bool = false,
    /// 从网络或抓包通道读取。
    network_read: bool = false,
    /// 向网络或发包通道写入。
    network_write: bool = false,
    /// 启动、控制或终止进程。
    process_control: bool = false,
    /// 读写终端或等待用户输入。
    terminal: bool = false,
    /// 主动等待或周期运行。
    waits: bool = false,
};

/// 风险等级。
pub const RiskLevel = enum {
    /// 只读纯计算或低影响查询。
    low,
    /// 有限网络或文件影响。
    medium,
    /// 写入网络、特权操作或可能破坏目标状态。
    high,
    /// 批量、破坏性、提权或凭据攻击能力。
    critical,

    /// 稳定小写名。
    pub fn text(self: RiskLevel) []const u8 {
        return switch (self) {
            .low => "low",
            .medium => "medium",
            .high => "high",
            .critical => "critical",
        };
    }
};

/// 工具目标范围。
pub const TargetScopes = struct {
    /// 仅本进程或本机只读信息。
    local: bool = false,
    /// 单个主机或指定地址。
    host: bool = false,
    /// 网络设备/链路。
    device: bool = false,
    /// 一个或多个网络目标。
    network: bool = false,
};

/// 数据敏感级别。
pub const DataSensitivity = enum {
    /// 不含外部数据。
    none,
    /// 地址、端口、配置等元数据。
    metadata,
    /// 包载荷、文件内容或协议正文。
    payload,
    /// 口令、社群、密钥或认证材料。
    credential,

    /// 稳定小写名。
    pub fn text(self: DataSensitivity) []const u8 {
        return switch (self) {
            .none => "none",
            .metadata => "metadata",
            .payload => "payload",
            .credential => "credential",
        };
    }
};

/// 工具在 M2 运行时应提供的取消语义。
pub const CancellationMode = enum {
    /// 瞬时操作，无需取消点。
    none,
    /// 有限操作，应支持立即请求取消。
    immediate,
    /// 长时或流式操作，应支持协作取消。
    cooperative,

    /// 稳定小写名。
    pub fn text(self: CancellationMode) []const u8 {
        return switch (self) {
            .none => "none",
            .immediate => "immediate",
            .cooperative => "cooperative",
        };
    }
};

/// M0 逐工具处置。
pub const Disposition = enum {
    /// 保留稳定现代命令。
    keep,
    /// 能力保留但改造成现代命令或选项。
    rewrite,
    /// 合并进统一现代命令，不再单列旧入口。
    merge,
    /// 高强度能力，现代默认隐藏并在 M3 接入授权。
    restricted,
    /// 不进入现代目录，仅由 compat 承接至 M3。
    compat_only,
    /// 现代与 compat 均退出，仅由 v0.1.0 tag 保存。
    remove,

    /// 稳定小写名。
    pub fn text(self: Disposition) []const u8 {
        return switch (self) {
            .keep => "keep",
            .rewrite => "rewrite",
            .merge => "merge",
            .restricted => "restricted",
            .compat_only => "compat_only",
            .remove => "remove",
        };
    }
};

/// 工具在现代目录中的可见方式。
pub const ModernVisibility = enum {
    /// 现代目录显示。
    listed,
    /// 并入统一命令，不再独立显示。
    merged,
    /// 现代目录默认隐藏，需显式启用。
    restricted,
    /// 不进入现代目录。
    none,

    /// 稳定小写名。
    pub fn text(self: ModernVisibility) []const u8 {
        return switch (self) {
            .listed => "listed",
            .merged => "merged",
            .restricted => "restricted",
            .none => "none",
        };
    }
};

/// 每个工具固定的安全与执行元数据。
pub const ToolSafety = struct {
    /// 外部副作用集合。
    effects: Effects,
    /// 最高风险等级。
    risk: RiskLevel,
    /// 目标范围集合。
    target_scopes: TargetScopes,
    /// 真实路径是否需要 root/管理员能力。
    requires_privileged: bool,
    /// 允许进入历史的秘密参数长名。
    secrets: []const []const u8,
    /// 最高数据敏感级别。
    data_sensitivity: DataSensitivity,
    /// M2 运行时取消语义。
    cancellation: CancellationMode,
    /// 默认构建是否必须显式启用。
    requires_explicit_enable: bool,
};

/// 模型派生的文本帮助/示例元数据。
pub const TextMeta = struct {
    /// 帮助正文。
    help: []const u8,
    /// 示例命令行。
    example: []const u8,
    /// Usage 行。
    usage: []const u8,
};

/// 单一规范工具描述。
pub const ToolDescriptor = struct {
    /// 第一阶段工具号。
    id: u32,
    /// 现代命令名（与第一阶段建议名一致，工具 0 除外）。
    name: []const u8,
    /// 原始标题。
    title: []const u8,
    /// 发布门状态。
    availability: Availability,
    /// 当前构建是否可执行。
    available_in_current_build: bool,
    /// M1 是否提供领域类型化结果（否则为通用文本结果）。
    structured_result: bool,
    /// M0 逐工具处置。
    disposition: Disposition,
    /// M0 现代去向；移除或仅兼容时为空。
    modern_destination: ?[]const u8,
    /// 现代目录可见性。
    modern_visibility: ModernVisibility,
    /// M1 兼容窗期间的可用性；M3 收口后恒为 false，字段保留以兼容 v1。
    compat_available: bool,
    /// 类型化参数 schema。
    schema: ?nz_arg.ArgSchema,
    /// 人类文本元数据。
    text: ?TextMeta,
    /// 安全与执行元数据。
    safety: ToolSafety,
    /// 弃用窗口；为空表示当前无弃用。
    deprecation: ?Deprecation = null,
};

/// 机器契约中的弃用记录。
pub const Deprecation = struct {
    /// 首次弃用版本。
    since: []const u8,
    /// 最早移除阶段或版本。
    remove_after: []const u8,
    /// 替代入口。
    replacement: []const u8,
    /// 弃用原因。
    reason: []const u8,
};

/// M3 能力 profile。
pub const CapabilityProfile = enum {
    /// 仅本机文件、纯计算与本地查询；禁止网络、特权和高风险能力。
    local,
    /// 允许在显式授权目标内进行非特权网络操作；高危仍需确认。
    lab,
    /// 允许特权与关键能力；目标授权与危险操作确认仍不可省略。
    privileged,

    /// 稳定小写名。
    pub fn text(self: CapabilityProfile) []const u8 {
        return switch (self) {
            .local => "local",
            .lab => "lab",
            .privileged => "privileged",
        };
    }

    /// 解析稳定 profile 名。
    pub fn parse(text_value: []const u8) ?CapabilityProfile {
        if (std.mem.eql(u8, text_value, "local")) return .local;
        if (std.mem.eql(u8, text_value, "lab")) return .lab;
        if (std.mem.eql(u8, text_value, "privileged")) return .privileged;
        return null;
    }
};

/// 数据保留级别。
pub const Retention = enum {
    /// 输出载荷不写入历史或回执；仅保留当前会话控制状态。
    ephemeral,
    /// 会话控制记录保存在进程内，直到 manager 销毁。
    session,
    /// 允许由显式导出接口持久化；默认执行仍不落盘。
    persistent,

    /// 稳定小写名。
    pub fn text(self: Retention) []const u8 {
        return switch (self) {
            .ephemeral => "ephemeral",
            .session => "session",
            .persistent => "persistent",
        };
    }
};

/// 审计回执最终结果。
pub const ReceiptResult = enum {
    /// 已授权，等待实际执行结果。
    pending,
    /// 工具成功完成。
    success,
    /// 工具执行失败。
    failure,
    /// 策略拒绝，未执行工具。
    denied,
    /// dry-run 完成，未执行工具。
    dry_run,

    /// 稳定小写名。
    pub fn text(self: ReceiptResult) []const u8 {
        return switch (self) {
            .pending => "pending",
            .success => "success",
            .failure => "failure",
            .denied => "denied",
            .dry_run => "dry_run",
        };
    }
};

/// M3 审计回执；字符串归调用方 arena 所有。
pub const AuditReceipt = struct {
    /// 本轮采用的 capability profile。
    capability_profile: CapabilityProfile,
    /// 工具最高风险等级。
    risk: RiskLevel,
    /// 工具要求的目标范围。
    required_scopes: TargetScopes,
    /// 工具真实路径是否需要 root/管理员能力。
    requires_privileged: bool,
    /// 是否显式请求打开通道后降权。
    privilege_drop_requested: bool,
    /// 调用方显式提供的授权目标摘要。
    authorized_targets: []const []const u8,
    /// 从工具参数解析出的目标摘要。
    analyzed_targets: []const []const u8,
    /// 不含原始秘密的参数摘要。
    parameter_summary: []const u8,
    /// 判定或执行时间（调用方注入毫秒）。
    time_ms: u64,
    /// 归属会话号（若有）。
    session_id: ?u64 = null,
    /// 回执结果。
    result: ReceiptResult,
    /// 失败/拒绝时的稳定机器错误码。
    error_code: ?[]const u8 = null,
    /// 数据的最高敏感级别。
    data_sensitivity: DataSensitivity,
    /// 默认保留策略。
    retention: Retention,
};

/// dry-run 产出的执行计划；不包含原始秘密。
pub const ExecutionPlan = struct {
    /// 工具号。
    tool_id: u32,
    /// 现代工具名。
    tool_name: []const u8,
    /// 风险等级。
    risk: RiskLevel,
    /// 工具外部副作用。
    effects: Effects,
    /// 工具要求的目标范围。
    required_scopes: TargetScopes,
    /// 工具真实路径是否需要 root/管理员能力。
    requires_privileged: bool,
    /// 是否显式请求打开通道后降权。
    privilege_drop_requested: bool,
    /// 从参数中解析出的目标。
    analyzed_targets: []const []const u8,
    /// 调用方显式授权目标。
    authorized_targets: []const []const u8,
    /// 真正执行时是否必须显式确认。
    requires_confirmation: bool,
    /// 是否为 restricted 能力。
    restricted: bool,
    /// 计划采用的能力 profile。
    capability_profile: CapabilityProfile,
};

test "m1_contract_version_constants" {
    try std.testing.expectEqual(@as(u32, 1), schema_version);
    try std.testing.expectEqualStrings("1.0.0", api_version);
    try std.testing.expectEqual(Profile.modern, Profile.parse("modern").?);
    try std.testing.expectEqual(OutputFormat.ndjson, OutputFormat.parse("ndjson").?);
    try std.testing.expectEqual(RiskLevel.high, .high);
    try std.testing.expectEqual(CapabilityProfile.lab, CapabilityProfile.parse("lab").?);
    try std.testing.expectEqualStrings("ephemeral", Retention.ephemeral.text());
    try std.testing.expectEqualStrings("nz.dhcp6.v1", dhcp6_contract);
    try std.testing.expectEqualStrings("nz.rtp.v1", rtp_contract);
    try std.testing.expectEqualStrings("nz.igmp.v1", igmp_contract);
    try std.testing.expectEqualStrings("nz.mld.v1", mld_contract);
}
