# M5 单元 13：Querier 特定查询与 Last Member Query 故障场景

## 状态

- 状态：implemented
- 前置：M5 单元 6/10/11/12 的路由器状态机、场景生成、路径诊断与外部差分
- 依赖决策：纯 Zig、零第三方依赖；场景直接调用 `IgmpRouter`/`MldRouter`
  生成查询，固定时间与自实现 SplitMix64
- 范围：
  - 新增 `ScenarioProfile.multicast_lmq` 确定性场景；
  - 覆盖 IGMPv3/MLDv2 General、Group-Specific、Group-and-Source-Specific Query；
  - 覆盖 LMQI/LMQC 第二次特定查询重传与故障注入；
  - 回放摘要公开 `specific`、`max_response_delay_ms` 与 S flag；
  - TShark 5.0.1 在线字段交叉验证
- 非目标：真实 Querier/主机互通、动态 host 应答驱动的自适应场景、MC 路由协议
  topology 推断

## 场景生成

`multicast-lmq` profile 使用共享路由器状态机，配置固定为：

```text
Robustness = 2
Query Interval = 100 s
Query Response Interval = 1 s
Last Member Query Interval = 1 s
Last Member Query Count = 2
Unsolicited Report Interval = 1 s
```

单一 synthetic Ethernet 接口 `nz-lab0` 上同时生成 IPv4 IGMPv3 与 IPv6 MLDv2：

### IGMP 时间线

| 时间 | 事件 |
|---:|---|
| 0 ms | Router `192.0.2.1` 发送 General Query 到 `224.0.0.1` |
| 100 ms | Host 发送 `MODE_IS_EXCLUDE({})`，组 `239.1.1.1` |
| 150 ms | Host 发送 `MODE_IS_INCLUDE({192.0.2.20,192.0.2.21})`，组 `239.2.2.2` |
| 1000 ms | Host 发送 `CHANGE_TO_INCLUDE({})` 离开 `239.1.1.1`；Router 立即发送 Group-Specific Query |
| 1500 ms | Host 对 `239.2.2.2` 发送 `BLOCK_OLD_SOURCES({192.0.2.20})`；Router 立即发送 Group-and-Source-Specific Query |
| 2000 ms | Router 重发 `239.1.1.1` Group-Specific Query |
| 2500 ms | Router 重发 `239.2.2.2` source-specific Query |

### MLD 时间线

对应事件使用偏移时间：

- 0/200/250/1200/1700/2200/2700 ms；
- 组 `ff3e::1234`、`ff3e::5678`；
- 源 `2001:db8::1`、`2001:db8::2`；
- Router `fe80::1`，Host `fe80::2`。

无故障基线固定为：

- 18 帧：IGMP 9 + MLD 9；
- 2 条 General Query；
- 8 条特定查询（IGMP 4 + MLD 4）；
- 8 条 Host Report（IGMP 4 + MLD 4）；
- 4 条基线重传查询（IGMP 2 + MLD 2）。

基线分析：

- `total_frames = 18`；
- `multicast_group_count = 6`；
- IGMP：`messages=9, queries=5, reports=4, retransmissions=2, invalid=0`；
- MLD：`messages=9, queries=5, reports=4, retransmissions=2, invalid=0`；
- `flows = 0`、`multicast_paths = 0`。

## 故障注入

沿用 `ScenarioOptions.drop/delay_ms/duplicate/reorder/truncate`，LMQ profile 的
候选集合包含 `.query`、`.report` 与 `.retransmission`：

- `drop` 只移除标记为可丢的 4 条第二次特定查询；请求超过 4 条返回
  `InvalidParameter`；
- `truncate` 在选中查询/报告前插入半长截断副本；
- `duplicate` 追加选中查询/报告副本；
- `delay_ms` 对选中帧增加时间偏移；
- `reorder` 交换时间戳不同的相邻帧。

故障仍按 `truncate → duplicate → delay → drop → reorder` 顺序执行。
默认 `seed=42` 输出：

- 19 帧、2,964 字节；
- SHA-256：
  `b1cdd722de41bb31930b53603a112f09b36e551c1bbd1b478ec007bcc0b3aa9e`；
- faults：`dropped=1, delayed=1, duplicated=1, reordered=1, truncated=1,
  retransmitted=3`；
- 分析仍为 IGMP/MLD 各 9 条消息、5 条 Query、4 条 Report、2 条重传，
  6 个组摘要。

## Replay 与边界信息

`MulticastFrameSummary` 新增：

- `specific: bool`：Query 组地址不是 General Query 的零地址时为 true；
- `max_response_delay_ms: ?u64`：由 Max Resp Code 或 Maximum Response Code
  解码得到；
- `suppress_router_processing: bool`：IGMPv3/MLDv2 Query 的 S flag。

基线中所有 Query：

- `max_response_delay_ms = 1000`；
- `suppress_router_processing = false`；
- General Query `specific = false`，8 条特定查询 `specific = true`。

CLI JSON/NDJSON 字段名为 `specific`、`max_response_delay_ms`、
`suppress_router_processing`；人类 replay 显示 `specific`、
`max-response=1000ms`，S=1 时显示 `s-flag`。

## TShark 差分

本机 TShark 5.0.1 对无故障基线查询输出：

```text
frame 1  IGMPv3 General Query: 192.0.2.1 -> 224.0.0.1, igmp.maddr=0.0.0.0,
         igmp.max_resp=10, igmp.num_src=0
frame 2  MLDv2 General Query: fe80::1 -> ff02::1,
         icmpv6.mld.maximum_response_code=1000, sources=0
frame 8  IGMPv3 Group Query: group=239.1.1.1, sources=0
frame 10 MLDv2 Group Query: group=ff3e::1234, sources=0
frame 12 IGMPv3 Source Query: group=239.2.2.2, source=192.0.2.20
frame 14 MLDv2 Source Query: group=ff3e::5678, source=2001:db8::1
...
```

IGMP Max Resp Code=10 对应 1,000 ms，MLD Maximum Response Code=1000 对应
1,000 ms；所有查询 `igmp.s = False` / `icmpv6.mld.flag.s = False`，与
`nz lab replay` 的 `specific`、`max_response_delay_ms` 和 S flag 一致。

## CLI 与 SDK

```text
nz lab scenario --profile multicast-lmq --output OUT --seed 42 [--json]
```

- `nz.lab.scenario.v1` 的 `data.profile = "multicast-lmq"`；
- `data.multicast.specific_queries = 8`；
- 人类输出：`multicast-lmq specific_queries=8 igmp_groups=2 mld_groups=2`；
- 生成文件可直接经过 `nz lab analyze|filter|replay`。

## 共享 API

- `nz_net.lab.ScenarioProfile.multicast_lmq`
- `nz_net.lab.MulticastScenarioSummary.specific_queries`
- `nz_net.lab.MulticastFrameSummary.{specific,max_response_delay_ms,suppress_router_processing}`
- SDK 经 `sdk.deterministic` 自动暴露对应类型与字段

## 验收测试

- `m5_multicast_lmq_scenario_deterministic_and_replay`
- `m5_cli_lab_multicast_lmq_scenario_analyze_and_replay`
- `m5_nz_net_sdk_multicast_lmq`
- 既有路由器测试继续覆盖 S=1 hot-source 与 S=0 cold-source 分流

## 验证口径

- 确定性测试覆盖无故障基线、默认故障 golden、seed 差异、丢包上限和帧数上限。
- 场景由状态机生成并经过 TShark 5.0.1 独立字段核对；它是确定性合成样本，
  不等同于真实 Querier/主机互通。
