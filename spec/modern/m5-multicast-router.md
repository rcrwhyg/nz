# M5 单元 6：IGMPv3 / MLDv2 路由器成员表与 Last Member Query

## 状态

- 状态：implemented
- 前置：M5 单元 4 线格式、单元 5 监听者/Querier 状态机已提交
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 基准：
  - RFC 9776 / STD 100 §6.2-§6.6、Table 8/Table 9/Table 10；
  - RFC 9777 / STD 101 §7.2-§7.6、Table 7/Table 8/Table 9。
- 范围：
  - INCLUDE(A) / EXCLUDE(X,Y) 路由器成员表；
  - Current-State Record 与 State-Change Record 状态转移；
  - Group Timer、Source Timer 与 EXCLUDE→INCLUDE 转换；
  - Group Specific / Group-and-Source Specific Query 合并与重传；
  - S flag 计时器同步；
  - 复用 Querier 选举与周期 General Query。
- 非目标：IGMPv1/v2、MLDv1 兼容模式、SSM-aware 策略开关、真实网络收发、
  M4 PCAPNG 聚合/回放与跨边界路径诊断。

## 方案决策

### 备选

1. 将 Table 8/9 编码为静态状态表并直接映射：集合运算、计时器来源和
   `X/Y` 双重语义仍需要手写，表驱动不会减少复杂度。
2. 只在监听者状态机上增加计数器：监听者只有一组过滤状态；路由器需要
   Group Timer、每源计时器、Requested/Exclude 双列表和特定查询重传。
3. **共享 Adapter + 独立 Router 状态机（采用）**：复用单元 5 的地址语义、
   配置、线格式适配器与嵌入 Querier，成员表及 Table 8/9 在独立模块实现。

### 关键取舍

- `FilterMode.include` 下每个源都带运行中的绝对截止时间。
- `FilterMode.exclude` 下，`deadline_ms != null` 表示 Requested List X；
  `deadline_ms == null` 表示 Exclude List Y（Source Timer = 0）。
- 时间仍为调用方注入的绝对毫秒；不存递减计数，事件时直接与 `now_ms` 比较。
- `onReport` 可产生多条立即发送的特定查询，内部按 FIFO 队列保存已编码
  `Action`；调用方通过 `advance` 逐条取走并释放。
- Group Timer 到期后保留 X 中仍有运行计时器的源并切换到 INCLUDE；Y 被删除。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/multicast_router.zig` | Router 成员表、Table 8/9、计时器、特定查询队列与测试 |
| `lib/nz_net/src/pkt/multicast_machine.zig` | 共享 Config/Action/QueryEvent、Adapter 扩展、嵌入式 Querier |
| `lib/nz_net/src/pkt/multicast_membership.zig` | 共享 RecordType 与时间码编码 |
| `lib/nz_net/src/pkt/igmp.zig` / `mld.zig` | 线格式与校验和 |
| `lib/nz_net/src/pkt.zig` | 导出并锚定 Router 模块测试收集 |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.multicast_router`、`IgmpRouter`、`MldRouter` |

## 共享配置扩展

单元 5 的 `Config` 增加：

| 配置 | 默认值 | 说明 |
|---|---:|---|
| Last Member / Listener Query Interval | 1,000 ms | IGMP LMQI / MLD LLQI |
| Last Member / Listener Query Count | Robustness | 未显式配置时等于 Robustness |

派生值：

- Group Membership Interval / MALI =
  `Robustness × Query Interval + 2 × Query Response Interval`；
- Last Member Query Time = `Last Member Query Interval × Last Member Query Count`；
- Query Response Interval 与 Last Member Query Interval 必须可由对应协议的
  Max Response Code 表示。

`QueryEvent` 新增 `suppress_router_processing` 字段，用于区分 S=0/1 的计时器
更新语义；监听者路径不消费该字段。

## 路由器成员表

### 状态表示

- 每组记录：
  - multicast address；
  - Router Filter Mode；
  - Filter Timer / Group Timer（仅 EXCLUDE 使用）；
  - `SourceState[]`：
    - INCLUDE：全部源均有非空截止时间；
    - EXCLUDE X：Requested List，截止时间为 `> 0`；
    - EXCLUDE Y：Exclude List，截止时间编码为 `null`（timer=0）。
- 源列表始终按地址排序，最多 `MachineLimits.max_sources_per_group` 条；
  单接口组记录最多 `MachineLimits.max_groups` 条。
- 未知 Record Type 按 RFC 要求静默忽略；非法组/源地址返回
  `InvalidParameter`。

### Current-State Record（RFC Table 8 / MLD Table 7）

| Router 状态 | 收到记录 | 结果 |
|---|---|---|
| 任意 | `MODE_IS_INCLUDE(B)` | B 的 Source Timer 设为 GMI/MALI；Y 中被 B 提及的源转为 X |
| INCLUDE(A) | `MODE_IS_EXCLUDE(B)` | `EXCLUDE(A∩B, B-A)`；X 保留既有计时器，新 Y 为 0，Filter Timer=GMI |
| EXCLUDE(X,Y) | `MODE_IS_EXCLUDE(B)` | `EXCLUDE(B-Y, Y∩B)`；B-X-Y 设为 GMI，X∩B 保留原计时器，Y∩B 保持 0，Filter Timer=GMI |

### State-Change Record（RFC Table 9 / MLD Table 8）

- `ALLOW_NEW_SOURCES(B)`：
  - INCLUDE：并入 B，B 的计时器设为 GMI；
  - EXCLUDE：X∪B、Y-B，B 的计时器设为 GMI。
- `BLOCK_OLD_SOURCES(B)`：
  - INCLUDE(A)：状态不变，发送 `Q(G, A∩B)`；
  - EXCLUDE(X,Y)：B-X-Y 加入 X，计时器设为当前 Group Timer；
    发送 `Q(G, B-Y)`。
- `CHANGE_TO_EXCLUDE_MODE(B)`：
  - INCLUDE(A)：变为 `EXCLUDE(A∩B, B-A)`，Filter Timer=GMI，发送 `Q(G, A∩B)`；
  - EXCLUDE(X,Y)：变为 `EXCLUDE(B-Y, Y∩B)`，B-X-Y 使用旧 Group Timer，
    删除 X-B、Y-B，Filter Timer=GMI，发送 `Q(G, B-Y)`；
  - 新源在查询调度前保留旧 Group Timer；仅 `timer > LMQT` 的源进入
    重传状态并降到 LMQT。
- `CHANGE_TO_INCLUDE_MODE(B)`：
  - INCLUDE(A)：并入 B，B=GMI，发送 `Q(G, A-B)`；
  - EXCLUDE(X,Y)：X∪B、Y-B，B=GMI，发送 `Q(G, X-B)` 和 `Q(G)`。

## 计时器与转换

- `advance(now_ms)` 在派发网络动作前先处理所有到期成员计时器：
  - INCLUDE：删除到期源；组为空时删除组记录；
  - EXCLUDE：到期 X 源转为 Y（保留记录、timer=0）；
  - EXCLUDE 的 Filter Timer 到期时：删除 Y，把 X 转为 INCLUDE；
    X 为空时删除组记录。
- 只有执行特定查询动作时才将相关 Group/Source Timer 下限到 LMQT/LLQT。
  GMI 刷新、收到 S=0 Query 的计时器同步和 Table 9 的显式计时器赋值均按
  对应条目执行。
- 收到 S=0 的 `Q(G)` 时把 EXCLUDE Group Timer 降为 LMQT；收到 S=0 的
  `Q(G,A)` 时把 A 中运行中的 Source Timer 降为 LMQT；S=1 时不更新任何计时器。

## Last Member Query 调度

- LMQC/LLQC 次数、LMQI/LLQI 间隔，立即发送首次查询并安排剩余
  `count - 1` 次，每 `interval` 一次。
- Group Specific Query：
  - 发送前将 Group Timer 下限到 LMQT；
  - 发送时若当前 Group Timer 仍大于 LMQT，设置 S=1；否则 S=0。
- Group-and-Source Specific Query：
  - 只为 Source Timer 大于 LMQT 的源建立重传状态并降到 LMQT；
  - 每次发送拆成两条查询：
    1. S=1：当前 Source Timer 大于 LMQT 的源；
    2. S=0：其余待查询源；
  - 空源列表对应的消息不发送；
  - 每个源在一次发送周期内只递减一次重传计数。
- 同一组已有待重传查询时，新动作与新计数器合并到同一状态；
  立即发送合并后的查询并重置下一次 LMQI 截止时间。
- `onReport` 可一次生成最多三条查询（Group Query、S=1 Source Query、
  S=0 Source Query），写入内部 FIFO 动作队列；调用方用 `advance` 逐条取出。

## Querier 与动作顺序

- Router 内嵌单元 5 的 Querier 状态：
  - General Query 参与选举；
  - General Query 到达时先校验来源地址，再交给 Querier；
  - Startup Query 与周期 General Query 继续由嵌入 Querier 产生。
- `nextDeadline` 取以下最早值：
  - 待取动作的 ready 时间；
  - Querier 下一次 General Query / 选举计时器；
  - 每组的 Group Timer、特定查询重传 Timer 与全部 Source Timer。
- `advance(now_ms)` 优先级：
  1. 返回待取 FIFO 动作；
  2. 处理到期成员/源计时器；
  3. 发送到期特定查询（可能排入多条动作）；
  4. 推进嵌入 Querier 的 General Query。
- 每个返回的 `Action.message` 都由调用方释放；Router 的 `deinit` 释放尚未
  取走的队列动作和全部成员表状态。

## 资源上限

沿用 `MachineLimits`：

| 限额 | 默认值 |
|---|---:|
| 单接口组记录 | 256 |
| 单组源地址 | 2,048 |
| 单组待重传源查询 | 2,048 |

超过上限、非法组播组/单播源、无法表示的计时配置、接收 Query 来源地址非法
或 Query 源列表与 General Query 冲突时返回 `InvalidParameter`。分配失败返回
`OutOfMemory`。

## SDK

- `nz_net.pkt.multicast_router`：
  - `IgmpRouter`、`MldRouter`；
  - `FilterMode`、`Config`、`MachineLimits`、`Action`、`ActionKind`；
  - 每组的 `GroupView` / `SourceView` 只读视图（借用内部存储）。
- 公共 SDK 经 `nz_net.sdk.protocol.multicast_router`、`IgmpRouter`、
  `MldRouter` 使用同一实现。

## 验收测试

- `multicast_router_igmp_table8_current_state_and_source_timers`
- `multicast_router_igmp_queues_and_retransmits_specific_queries`
- `multicast_router_igmp_change_records_and_query_timer_updates`
- `multicast_router_group_timer_switch_and_source_expiry`
- `multicast_router_mld_specific_query_and_checksum`
- `multicast_router_rejects_invalid_reports_and_enforces_group_limit`
- `m5_nz_net_sdk_multicast_router`

## 验证口径

- 精确验证 Table 8/9 的代表转移、X/Y 计时器、LMQC 重传、S=0/1 分流、
  Group Timer 到期转换和成员表删除。
- MLD 特定查询由 `mld.checksumValid` 校验 IPv6 伪头校验和。
- 当前验证为状态机与线格式级确定性测试，不等同于真实路由器/主机互通；
  M4 PCAPNG 关联见 [m5-multicast-lab.md](m5-multicast-lab.md)，外部实现
  差分见 [m5-multicast-interop.md](m5-multicast-interop.md)。

## 后续单元

1. M4 PCAPNG 按组聚合、协议/组过滤与 `lab replay` 已完成，见
   [m5-multicast-lab.md](m5-multicast-lab.md)。
2. SSM-aware 排除记录/旧版报文忽略、兼容模式禁用与查询版本告警已完成，
   见 [m5-multicast-ssm.md](m5-multicast-ssm.md)。
3. 确定性 IGMP/MLD 场景与故障注入已完成，见
   [m5-multicast-scenario.md](m5-multicast-scenario.md)。
4. 多接口跨边界路径诊断已完成，见
   [m5-multicast-paths.md](m5-multicast-paths.md)。
5. TShark 5.0.1 外部字段与经典 PCAP 回读差分已完成，见
   [m5-multicast-interop.md](m5-multicast-interop.md)。
6. Querier 特定查询与 Last Member Query 确定性故障场景已完成，见
   [m5-multicast-lmq.md](m5-multicast-lmq.md)。
7. 组播 M5 功能计划已收口；后续仅保留真实主机/路由器互通与设备级验证。
