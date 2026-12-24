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

/// 当前运行的 CLI 产品 profile。
pub const Profile = enum {
    /// 默认现代命令和机器接口。
    modern,
    /// 第一阶段 5.39.0 兼容适配面。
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
    /// M1 的 compat profile 是否仍可调用。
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

test "m1_contract_version_constants" {
    try std.testing.expectEqual(@as(u32, 1), schema_version);
    try std.testing.expectEqualStrings("1.0.0", api_version);
    try std.testing.expectEqual(Profile.modern, Profile.parse("modern").?);
    try std.testing.expectEqual(OutputFormat.ndjson, OutputFormat.parse("ndjson").?);
    try std.testing.expectEqual(RiskLevel.high, .high);
}
