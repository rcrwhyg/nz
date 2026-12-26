# M5 单元 9：SSM-aware 策略、兼容模式禁用与限速告警

## 状态

- 状态：implemented
- 前置：M5 单元 4-8 的线格式、监听者/Querier、路由器、兼容模式与 M4 闭环
- 基准：
  - RFC 4604 §2.2、§3；
  - RFC 9776 / STD 100 §4.2.13、§6.4、§7.2.1、§7.3.1；
  - RFC 9777 / STD 101 §5.2.13、§7.4、§8.2.1、§8.3.1。
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不读取系统时钟、不直接写日志
- 范围：
  - 监听者与路由器的 SSM-aware 地址范围策略；
  - 兼容模式禁用开关及配置冲突校验；
  - 结构化、有界且按类型限速的警告队列；
  - SDK 类型导出与确定性单元测试
- 非目标：自定义 SSM 范围、日志后端、持久化告警、真实网络收发与 CLI 日志

## SSM 范围

`Config.ssm_policy`：

- `.disabled`：默认值，不启用 SSM 特例，保持既有 IGMP/MLD 行为；
- `.iana`：启用 SSM-aware 语义，使用 IANA 分配范围：
  - IPv4：`232.0.0.0/8`；
  - IPv6：`FF3x::/32`，其中 `x` 为组播 scope（首 32 位为
    `FF 3x 00 00`）。

只有已通过既有合法性检查的组地址才会进入 SSM 判定。自定义范围留给后续
配置扩展，本单元不引入借用切片或动态范围表。

## 监听者行为

### 本地过滤 API

- 启用 `.iana` 且组地址位于 SSM 范围时：
  - `setFilter(group, .exclude, ...)` 返回 `InvalidParameter`；
  - `setFilter(group, .include, sources, ...)` 保持正常，空源列表仍表示删除组。
- 因此正常 SSM 当前态与状态变化报告只使用 INCLUDE/源列表语义，不生成
  `MODE_IS_EXCLUDE` 或 `CHANGE_TO_EXCLUDE_MODE`。
- 若管理员已进入旧版兼容模式，本地 SSM 组变化仍按兼容规则生成旧版
  Report/Leave/Done，并产生 `ssm_legacy_message` 警告；这是 RFC 4604 所述
  错误条件。

### Query 与兼容模式

- 当前版本 Query 对 SSM 组保持正常响应语义，包括 Group-Specific 与
  Group-and-Source-Specific Query。
- `compatibility_mode_enabled = true` 时保留单元 7 的全部兼容行为；收到旧版
  Query 且：
  - Query 指向 SSM 组；或
  - General Query 到达时接口存在活动 SSM 组；

  则产生 `ssm_legacy_query` 警告，但仍按兼容规则处理。
- `compatibility_mode_enabled = false` 时忽略全部旧版 Query：
  - 不改变 Host Compatibility Mode；
  - 不设置 Older-Version-Querier Present Timer；
  - 不调度旧版响应；
  - 产生 `compatibility_mode_disabled` 警告。

## 路由器行为

### v3/v2 报告

- `.ssm_policy = .iana` 时，对 SSM 组的以下记录直接忽略：
  - `MODE_IS_EXCLUDE`；
  - `CHANGE_TO_EXCLUDE_MODE`。
- 忽略只作用于该记录，同一报告中的其他组记录继续处理。
- 被忽略记录产生 `ssm_exclude_record` 警告，不更新组成员表或兼容计时器。

### 旧版报告、Leave 与 Done

- SSM 范围内的 IGMPv1/v2 Report、IGMPv2 Leave、MLDv1 Report 与 MLDv1 Done
  全部忽略：
  - 不建立或删除转发状态；
  - 不设置组兼容模式或 Older-Host-Present Timer；
  - 不排队特定查询；
  - 产生 `ssm_legacy_message` 警告。
- `compatibility_mode_enabled = false` 时，所有组的旧版报告、Leave 与 Done
  均被忽略并产生 `compatibility_mode_disabled` 警告；当前版本报告继续处理。

### Query 与 Querier 选举

- `compatibility_mode_enabled = false` 时忽略旧版 General/Group Query，不参与
  Querier 选举、不降低组计时器，并产生 `compatibility_mode_disabled` 警告。
- 启用兼容模式时：
  - General Query 仍参与现有选举与计时器逻辑；
  - 路由器配置为旧版本却收到当前版本 Query，或配置版本低于收到的旧版
    General Query，产生 `newer_version_query` 警告；
  - 配置版本高于收到的旧版 General Query，产生 `older_version_query` 警告；
  - SSM 组的旧版 Group-Specific Query 产生 `ssm_legacy_query` 警告。
- 禁用兼容模式时，显式配置 IGMPv1/v2 或 MLDv1 `querier_version` 属于冲突
  配置，`init` 返回 `InvalidParameter`。

## 结构化警告

`WarningKind`：

- `ssm_legacy_query`
- `ssm_exclude_record`
- `ssm_legacy_message`
- `compatibility_mode_disabled`
- `older_version_query`
- `newer_version_query`

`IgmpWarning` / `MldWarning` 字段：

- `kind`；
- `group`（General Query 等无组上下文时为 `null`）；
- `timestamp_ms`（调用方注入时间）；
- `suppressed_before`（本条之前因限速被合并的同类警告数）。

配置与限额：

- `Config.warning_interval_ms` 默认 1,000 ms；必须大于 0。限速按
  `WarningKind` 分别计时。
- `MachineLimits.max_pending_warnings` 默认 64。
- 监听者与路由器均提供 `nextWarning`、`pendingWarningCount` 与
  `droppedWarningCount`。
- 警告队列满或分配失败只增加丢弃计数，不回滚协议状态，也不把警告处理变成
  协议错误。警告不参与发送动作排序，模块不直接输出日志。

## 共享 API

- `nz_net.pkt.multicast_machine`：
  - `SsmPolicy`、`WarningKind`、`Warning`、`IgmpWarning`、`MldWarning`；
  - `WarningQueue`（跨 listener/router 模块共享的有界限速队列）；
  - `Config.ssm_policy`、`Config.compatibility_mode_enabled`、
    `Config.warning_interval_ms`；
  - `IgmpAdapter.isSsmAddress/isSsmGroup` 与 `MldAdapter` 对应函数；
  - `IgmpListener` / `MldListener` 的警告读取接口。
- `nz_net.pkt.multicast_router`：
  - `IgmpRouter` / `MldRouter` 的 SSM 过滤、兼容禁用与警告读取接口。
- `nz_net.sdk.protocol` 显式导出 `SsmPolicy`、`WarningKind`、
  `IgmpWarning` 与 `MldWarning`。

## 验收测试

- `multicast_ssm_policy_rejects_host_exclude_and_warns`
- `multicast_compatibility_disable_and_warning_limits`
- `multicast_router_ssm_policy_ignores_exclude_records_and_legacy_messages`
- `multicast_router_compatibility_disable_ignores_legacy_inputs`
- `multicast_router_query_version_warnings_are_rate_limited`
- `m5_nz_net_sdk_multicast_ssm`

## 验证口径

- 确定性状态机测试覆盖 IPv4/IPv6 范围边界、混合 ASM/SSM 报告、旧版报文与
  Query、兼容模式禁用、配置冲突、限速合并和队列溢出。
- 不包含真实路由器/主机互通、内核 API 集成或日志后端验证。
