# M5 单元 5：IGMPv3 / MLDv2 监听者与 Querier 状态机

## 状态

- 状态：implemented
- 前置：M5 单元 4 IGMPv3/MLDv2 线格式与 CLI 已提交
- 后续：路由器成员表与 Last Member Query 见
  [m5-multicast-router.md](m5-multicast-router.md)
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 基准：RFC 9776 / STD 100、RFC 9777 / STD 101
- 范围：
  - 监听者组过滤状态与本地状态变更；
  - State-Change Report 立即发送、合并与 Robustness 重传；
  - General / Group Specific / Group-and-Source Specific Query 响应调度与合并；
  - Timer 到期生成 Current-State Report；
  - Querier 选举、Other-Querier-Present 计时、Startup Query 与周期查询；
  - IGMP/MLD 线格式自动编码与 SDK 导出
- 非目标：路由器成员表、Last Member Query、v1/v2 兼容模式、MLDv1、真实收发、
  IPv4/IPv6/ICMPv6 封装与 M4 PCAPNG 聚合

## 标准依据

- IGMPv3 监听者：RFC 9776 §3、§5、§8。
- IGMPv3 Querier 选举与周期查询：RFC 9776 §6.1、§6.6.2、§8.1-§8.7。
- IGMPv3 State-Change 表：RFC 9776 Table 3/Table 4。
- IGMPv3 Query 合并规则与 Current-State 表：RFC 9776 §5.2、Table 5。
- MLDv2 监听者：RFC 9777 §4、§6、§9。
- MLDv2 Querier 选举与查询发送：RFC 9777 §7.1、§7.6.2、§9.1-§9.7。
- MLDv2 State-Change 表：RFC 9777 Table 1/Table 2。
- MLDv2 Query 合并规则与 Current-State 表：RFC 9777 §6.2-§6.3、Table 3/Table 4。
- MLDv2 Querier 选举按 IPv6 地址末 64 位比较（RFC 9777 §7.6.2）。
- IGMPv3/MLDv2 现行规范已移除跨主机 Report Suppression；本实现不做跨主机抑制，
  只做同一监听者待发送 Query 响应的合并。

## 方案决策

### 备选

1. 分别实现 IGMP 与 MLD 两套监听者/Querier 状态机：状态表、集合运算与计时器
   几乎相同，重复实现会放大协议偏差。
2. 状态机直接创建定时器、套接字或读取系统时间：违背 sans-I/O 和确定性实验室
   边界，无法在固定种子下复现。
3. **共享参数化状态机 + 协议适配器（采用）**：核心处理组状态、计时器和集合
   规则；`IgmpAdapter`/`MldAdapter` 只负责地址语义、校验和与线格式编码。

### 关键取舍

- 所有时间输入均为调用方提供的单调毫秒 `now_ms`；状态机不读取系统时钟。
- 随机延迟使用 `Config.random_seed` 驱动的确定性 SplitMix64。
- 状态机输出完整线格式 RPC 报文；调用方拥有返回的 `Action.message`。
- `advance` 一次最多返回一条发送动作，便于调用方统一处理队列、回执和背压。
- 不引入后台线程或隐式队列；状态、内存和资源上限显式存储。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/multicast_machine.zig` | 共享监听者/Querier 状态机、计时器、随机延迟、协议适配器与测试 |
| `lib/nz_net/src/pkt/multicast_membership.zig` | 共享记录类型、线性/指数编码正反向转换 |
| `lib/nz_net/src/pkt/igmp.zig` | IGMPv3 Query/Report 校验和与字节编码 |
| `lib/nz_net/src/pkt/mld.zig` | MLDv2 Query/Report 的 IPv6 伪头校验和与字节编码 |
| `lib/nz_net/src/pkt.zig` | 导出并锚定状态机测试收集 |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.multicast_machine` 及四种状态机类型 |

依赖方向：`multicast_machine` → `igmp`/`mld` → `multicast_membership`/`net.ip`。
状态机不依赖 CLI、网络平台层、系统时钟或线程。

## 配置与默认值

`Config` 默认值对齐 IGMPv3 §8 / MLDv2 §9：

| 配置 | 默认值 | 说明 |
|---|---:|---|
| Robustness Variable | 2 | 可为 1；0 拒绝 |
| Query Interval | 125,000 ms | 周期 General Query |
| Query Response Interval | 10,000 ms | 周期查询响应窗口 |
| Unsolicited Report Interval | 1,000 ms | 状态变更重传随机窗口 |
| Startup Query Count | Robustness | 显式配置时不得为 0 |
| Startup Query Interval | Query Interval / 4 | 至少 1 ms |
| Other Querier Present Interval | Robustness×QueryInterval + QueryResponse/2 | 默认 255,000 ms |

- IGMP Max Resp Code 使用 0.1 秒单位；MLD Maximum Response Code 使用毫秒单位。
- 配置值不可精确表示时，按 RFC 建议编码为不大于目标值的最大可表示值。
- QRV 超过 7 时线上写 0，接收方回退到默认 Robustness。
- Query Response Interval 必须小于 Query Interval；零值配置拒绝。

## 监听者状态机

### 接口状态

- 每组保存 `(multicast-address, filter-mode, source-list)`。
- `INCLUDE` + 源列表表示只接收列表内源；`EXCLUDE` 表示接收除列表外的全部源。
- `setFilter(..., .include, &.{})` 删除该组接口状态。
- `INCLUDE`/`EXCLUDE` 源列表均校验为单播地址，排序去重；组地址必须为可报告
  组播地址：
  - IGMP：拒绝全系统 `224.0.0.1`；
  - MLD：拒绝全节点 `ff02::1` 与 scope < 2 的地址。
- 删除组的内部记录仅在等待重传的 State-Change 完成后回收；普通查询视其已删除。

### 本地状态变更

- 按 RFC 9776 Table 3 / RFC 9777 Table 1 计算：
  - INCLUDE→INCLUDE：`ALLOW(B-A)`、`BLOCK(A-B)`；
  - EXCLUDE→EXCLUDE：`ALLOW(A-B)`、`BLOCK(B-A)`；
  - INCLUDE→EXCLUDE：`TO_EX(B)`；
  - EXCLUDE→INCLUDE：`TO_IN(B)`。
- 过滤模式变更设置 Filter-Mode Retransmission Counter；
  过滤模式下发送 `TO_IN`/`TO_EX`，源列表变更发送 `ALLOW`/`BLOCK`。
- 每个变更源维护 Source Retransmission Counter；新的源变更将对应计数器重置为
  Robustness，旧计数保持并合并到后续报告。
- 每次模式/源列表变更立即产生一条 State-Change Report，随后按
  `Robustness - 1` 次重传。
- 重传截止时间从 `(0, Unsolicited Report Interval)` 中确定性随机选择；实现使用
  整数毫秒 `1..interval-1`，窗口不超过 1 ms 时固定在 1 ms。
- 过滤模式重传期间优先发送 Filter-Mode-Change Record；计数器归零后再发送
  待合并的 Source-List-Change Record。
- 只有一个组变更动作会返回给调用方；不隐式合并不同组。

### 查询响应

`QueryEvent` 支持：

- General Query：`group = null`、`sources = empty`；
- Group Specific Query：`group != null`、`sources = empty`；
- Group-and-Source Specific Query：`group != null`、`sources != empty`。

- 无对应活动组状态时不排队响应。
- Main Response Delay 从 `(0, Max Response Delay)` 确定性随机选择；实现使用
  `1..max-1` ms，最大值不超过 1 ms 时固定在 1 ms。
- 按 RFC 9776 §5.2 / RFC 9777 §6.2 规则顺序执行：
  1. 已有更早的 General Response 时不再新增响应；
  2. General Query 替换待处理的 General Response；
  3. 首次 Group Query 设置组计时器并记录查询源；
  4. 新 Group Specific Query 或既有响应源列表为空时，清空源列表并取较早截止时间；
  5. 两个 Group-and-Source Specific Query 的源列表取并集并取较早截止时间。
- 到期时：
  - General Timer：为所有活动组发送 Current-State Record；
  - Group Specific：发送该组完整 Current-State Record；
  - Group-and-Source Specific：
    - INCLUDE(A) → `IS_IN(A∩B)`；
    - EXCLUDE(A) → `IS_IN(B-A)`；
    - 结果为空则不发送；
  - 响应发送后清空对应查询源列表。
- Query 响应的 Current-State Report 不触发 State-Change 重传。

## Querier 状态机

- 初始化默认进入 Querier 状态，并在 `start_ms` 立即发送第一条 Startup Query。
- Startup Query 数量默认等于 Robustness；间隔为 Query Interval 的 1/4。
  Startup 序列结束后转为每 Query Interval 一条周期 General Query。
- 收到 General Query：
  - IGMP 按完整 IPv4 地址比较；
  - MLD 按 IPv6 地址末 64 位（接口 ID）比较；
  - 只有来源地址比本机更低时才参与选举；
  - 设置 Other-Querier-Present Timer，若原为 Querier 则切换到 Non-Querier 并
    取消待发送 General Query；
  - 收到更高地址的 General Query 不改变当前状态。
- 已处于 Non-Querier 时再次收到更低地址查询会刷新 Other-Querier-Present Timer。
- Other-Querier-Present Timer 到期后重新进入 Querier，重启 Startup Query 序列。
- Group Specific / Group-and-Source Specific Query 不参与 Querier 选举。
- MLD Querier 地址必须属于 `fe80::/64`；General Query 使用本地地址作为源、
  `ff02::1` 作为目的，并生成合法 ICMPv6 校验和。
- IGMP General Query 使用 `224.0.0.1` 目的地址语义、Max Resp Code 与 QQIC 编码。

## 时间推进与动作所有权

```zig
var listener = try multicast_machine.IgmpListener.init(
    allocator,
    local_address,
    config,
);
defer listener.deinit();

var action = (try listener.setFilter(group, .include, sources, now_ms)).?;
defer action.deinit(allocator);

// 调用方循环推进注入时间。
while (listener.nextDeadline()) |deadline| {
    if (deadline > now_ms) break;
    if (try listener.advance(now_ms)) |next| {
        var owned = next;
        defer owned.deinit(allocator);
        // 发送 owned.message
    }
}
```

- `Action.message` 是完整 IGMP 或 MLD 线格式字节；调用方必须调用
  `Action.deinit` 释放或在准备发送时转交所有权。
- `IgmpListener.advance` 返回最多一条 `state_change_report` 或
  `current_state_report`。
- `IgmpQuerier.advance` 返回最多一条 `general_query`。
- `nextDeadline` 是绝对单调时间；同一时刻多个 Timer 到期时按：
  State-Change 重传 → General Query Response → Group Query Response。
- 到期但不产生发送的 Timer（例如已删除组或空交集）会被消费并继续寻找下一条
  可发送动作。

## 资源上限

`MachineLimits` 默认值：

| 限额 | 默认值 |
|---|---:|
| 单接口组记录（含待重传空记录） | 256 |
| 单组源地址数 | 2,048 |
| 单组待重传源计数器 | 2,048 |

超过上限、组/源地址角色非法、查询源与 General Query 冲突、配置不可表示或
时间参数非法时返回 `InvalidParameter`。所有分配失败返回 `OutOfMemory`。

## SDK

- `nz_net.pkt.multicast_machine`：
  - `FilterMode`、`ActionKind`、`Action`、`MachineLimits`、`Config`；
  - `QueryEvent(Address)`、`IgmpQueryEvent`、`MldQueryEvent`；
  - `IgmpListener`、`MldListener`、`IgmpQuerier`、`MldQuerier`；
  - `queryFromIgmp`、`queryFromMld`。
- 公共 SDK：`nz_net.sdk.protocol.multicast_machine` 及四个具体类型导出。
- `queryFromIgmp` / `queryFromMld` 仅接受 IGMPv3 / MLDv2 Query；历史版本返回
  `null`，供后续兼容模式单元消费。

## 验收测试

- `multicast_membership_exponential_codes`
- `multicast_machine_igmp_listener_state_change_filters_and_delete`
- `multicast_machine_igmp_listener_merges_pending_state_change`
- `multicast_machine_filter_change_preserves_source_retransmissions`
- `multicast_machine_igmp_listener_query_scheduling_rules`
- `multicast_machine_mld_listener_report_and_query_checksum`
- `multicast_machine_igmp_querier_election_and_startup_queries`
- `multicast_machine_mld_querier_uses_link_local_checksum_and_iid_election`
- `multicast_machine_validates_config_addresses_queries_and_limits`
- `m5_nz_net_sdk_multicast_machine`

## 后续单元

1. M4 PCAPNG 聚合、协议/组过滤与 `lab replay` 回放已完成，见
   [m5-multicast-lab.md](m5-multicast-lab.md)。
2. SSM-aware 策略、兼容模式禁用与限速结构化警告已完成，见
   [m5-multicast-ssm.md](m5-multicast-ssm.md)。
3. 带故障注入的确定性组播场景已完成，见
   [m5-multicast-scenario.md](m5-multicast-scenario.md)。
4. 多接口跨边界路径诊断已完成，见
   [m5-multicast-paths.md](m5-multicast-paths.md)。
5. TShark 5.0.1 外部字段与经典 PCAP 回读差分已完成，见
   [m5-multicast-interop.md](m5-multicast-interop.md)。
6. Querier 特定查询与 Last Member Query 确定性故障场景已完成，见
   [m5-multicast-lmq.md](m5-multicast-lmq.md)。
