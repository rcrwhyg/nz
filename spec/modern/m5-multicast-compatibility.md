# M5 单元 7：IGMPv1/v2 与 MLDv1 兼容模式

## 状态

- 状态：implemented
- 前置：M5 单元 4 线格式、单元 5 监听者/Querier、单元 6 路由器成员表已提交
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 基准：
  - RFC 9776 / STD 100 §7、§8.12-§8.13；
  - RFC 9777 / STD 101 §8、§9.12-§9.13；
  - RFC 1112 / RFC 2236 / RFC 2710 旧版报文布局。
- 范围：
  - 监听者 Host Compatibility Mode 与 Older-Version-Querier Present Timer；
  - 路由器 Group/Multicast-Address Compatibility Mode 与 Older-Host Present Timer；
  - IGMPv1/v2 与 MLDv1 报告、Leave/Done、查询响应和状态变更；
  - 旧版报文到 v3/v2 路由器状态转移的翻译；
  - 配置化旧版 Querier General Query 编码与旧版查询选举参与。
- 非目标：SSM-aware 地址范围策略开关、警告日志速率限制、真实网络收发、
  M4 PCAPNG 聚合/回放。

## 版本模型

共享 `CompatibilityVersion`：

- `.v1`：IGMPv1 或 MLDv1；
- `.v2`：IGMPv2 或 MLDv2；
- `.v3`：仅 IGMPv3。

协议当前版本由适配器提供：

- IGMP：`.v3`；
- MLD：`.v2`。

`Config.querier_version` 为显式管理员配置；`null` 表示使用协议当前版本。
接收旧版查询不会自动修改显式 Querier 发送版本，符合 RFC 7.3.1 / §8.3.1
要求的行政配置边界。

## 监听者兼容模式

### 状态与计时器

- 每个接口维护：
  - `compat_mode`；
  - IGMPv1 Querier Present Timer；
  - IGMPv2 Querier Present Timer（MLD 不使用）。
- 收到 IGMPv1 / MLDv1 General Query：
  - 设置 v1 Older-Version-Querier Present Timer；
  - 立即重新计算 Host Compatibility Mode。
- 收到 IGMPv2 General Query：
  - 设置 v2 Older-Version-Querier Present Timer；
  - 若 v1 Timer 仍在运行，模式保持 v1；否则进入 v2。
- 旧版 **Group Specific Query 不改变** Host Compatibility Mode。
- v1 Timer 到期时：
  - IGMP 若 v2 Timer 仍运行则回到 v2，否则回到 v3；
  - MLD 回到 v2。
- 每当兼容模式变化：
  - 取消 General/Group Query 响应 Timer；
  - 取消 v3 State-Change 的过滤/源重传状态；
  - 清空已编码但尚未取走的发送队列；
  - 保留活动组本身的状态。

### 计时器公式

- IGMP Older Version Querier Present Interval：
  `Robustness × Query Interval + 10 × 最近 Query 的 Max Response Time`。
- MLD Older Version Querier Present Interval：
  `Robustness × Query Interval + Query Response Interval`。
- 活动组过滤状态由现有 listener 表维护；旧版模式只改变报文协议行为。

### 查询响应

- 旧版 General Query：
  - 先更新兼容计时器和模式；
  - 再按随机响应窗口调度 General Response；
  - 到期时在旧版模式下为每个活动组生成对应的旧版 Report。
- 旧版 Group Specific Query：
  - 不改变兼容模式；
  - 仍然按当前模式产生响应。
- 旧版模式下收到 v3/v2 Group-and-Source Specific Query 时忽略源列表，
  不产生 v3 Current-State Report。
- 旧版 General Query 响应可一次生成多条旧版 Report；监听者内部使用 FIFO
  `outgoing` 队列，由 `advance` 逐条返回。
- IGMPv1 Max Resp Code=0 按 RFC 解释为 100（10 秒）；IGMPv2 使用线性
  0.1 秒单位；MLDv1 使用线性毫秒。

### 本地状态变更

- IGMPv3 / MLDv2 当前模式下继续使用单元 5 的 v3 State-Change 合并重传。
- 旧版模式下：
  - 组从不存在变为存在：立即发送 IGMPv1 / IGMPv2 / MLDv1 Report，
    并安排 `Robustness - 1` 次随机间隔重传；
  - 组从存在变为不存在：
    - IGMPv2 发送一次 Leave Group；
    - MLDv1 发送一次 Done；
    - IGMPv1 不发送旧版 Leave；
  - 组保持存在时的源/过滤模式变化不发送旧版报文；
  - 模式切换时旧版待重传 Timer 一并取消。

## 路由器兼容模式

### 每组状态

每个路由器组记录维护：

- `compat_mode`，默认协议当前版本；
- IGMPv1 Host Present Timer；
- IGMPv2 Host Present Timer（MLD 不使用）；
- Older Version Host Present Interval =
  `Robustness × Query Interval + Query Response Interval`。

兼容计时器到期时立即重新计算：

- IGMP：v1 正在运行 → v1；否则 v2 → v2；否则 v3；
- MLD：v1 正在运行 → v1；否则 v2。

### 旧版报文翻译

- IGMPv1 Report → 设置 v1 Host Present Timer，翻译为 `IS_EX({})`。
- IGMPv2 Report → 设置 v2 Host Present Timer，翻译为 `IS_EX({})`。
- IGMPv2 Leave → 仅当组兼容模式为 v2 时翻译为 `TO_IN({})`；
  v1 模式忽略。
- MLDv1 Report → 设置 v1 Host Present Timer，翻译为 `IS_EX({})`。
- MLDv1 Done → 仅当组兼容模式为 v1 时翻译为 `TO_IN({})`；
  v2 模式忽略。
- 翻译后的记录直接进入单元 6 的 Table 8/9 状态机；`IS_EX({})` 表示组处于
  EXCLUDE 且无排除源，`TO_IN({})` 触发 Last Member Query。

### v3/v2 记录兼容处理

| 组兼容模式 | `BLOCK_OLD_SOURCES` | `CHANGE_TO_EXCLUDE_MODE` 源列表 | `CHANGE_TO_INCLUDE_MODE` |
|---|---|---|---|
| IGMPv3 / MLDv2 | 处理 | 处理 | 处理 |
| IGMPv2 | 忽略 | 清空（按 `{}` 处理） | 处理 |
| IGMPv1 | 忽略 | 清空（按 `{}` 处理） | 忽略 |
| MLDv1 | 忽略 | 清空（按 `{}` 处理） | 处理 |

### 特定查询与旧版查询

- IGMP 组处于 v2 兼容模式时，Group Specific Query 使用 8 字节 IGMPv2
  线性 Max Resp Code，不使用 v3 指数编码。
- MLD 组处于 v1 兼容模式时，Querier 仍发送 MLDv2 查询（RFC 9777 §8.3.2）。
- 收到匹配当前组兼容版本的旧版 Group Specific Query 时：
  - 不改变组兼容模式；
  - Group Timer 下限为
    `Last Member Query Count × 该查询的 Maximum Response Delay`；
  - 不匹配兼容版本时忽略。
- 旧版 General Query 参与 Querier 选举，但不自动改变配置的 Querier 版本。

## Querier 旧版查询编码

- IGMPv1：8 字节 Query，Max Resp Code=0。
- IGMPv2：8 字节 Query，Max Resp Code 为 Query Response Interval 的线性
  0.1 秒值，必须 ≤ 255。
- MLDv1：24 字节 Query，Maximum Response Delay 为 Query Response Interval
  的线性毫秒值，必须 ≤ 65,535。
- MLD 不允许配置 `.v3` Querier 版本。
- 配置不可表示时在 `init` 阶段返回 `InvalidParameter`。

## 共享 API

- `nz_net.pkt.multicast_machine`：
  - `CompatibilityVersion`、`LegacyQueryEvent`、`LegacyReportEvent`、
    `LegacyReportKind`、`RecordDisposition`；
  - `legacyQueryFromIgmp`、`legacyQueryFromMld`、
    `legacyReportFromIgmp`、`legacyReportFromMld`；
  - `IgmpListener.onLegacyQuery`、`MldListener.onLegacyQuery`；
  - `currentCompatibilityMode`、`pendingActionCount`；
  - `MulticastQuerier.onLegacyQuery`。
- `nz_net.pkt.multicast_router`：
  - `IgmpRouter.onLegacyQuery`、`MldRouter.onLegacyQuery`；
  - `onReport` 自动识别旧版 Report/Leave/Done；
  - `GroupView.compat_mode` 与 Older-Host Present 截止时间。

所有转换缓存与动作都由显式 Allocator 管理；`deinit` 释放尚未取走的动作。

## 验收测试

- `multicast_listener_igmp_v1_v2_compatibility_modes`
- `multicast_listener_legacy_state_change_reports`
- `multicast_listener_mld_v1_compatibility_mode`
- `multicast_querier_legacy_general_query_versions`
- `multicast_router_igmp_v1_v2_group_compatibility`
- `multicast_router_mld_v1_group_compatibility`
- `multicast_router_legacy_queries_lower_group_timers`
- `m5_nz_net_sdk_multicast_compatibility`

## 后续单元

1. M4 PCAPNG 组播聚合、版本标记、过滤与回放已完成，见
   [m5-multicast-lab.md](m5-multicast-lab.md)。
2. SSM-aware 地址范围忽略策略、可选兼容模式禁用开关与限速结构化告警已
   完成，见 [m5-multicast-ssm.md](m5-multicast-ssm.md)。
