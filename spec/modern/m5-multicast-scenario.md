# M5 单元 10：确定性组播场景与故障注入

## 状态

- 状态：implemented
- 前置：M5 单元 4-9 的 IGMPv3/MLDv2 线格式、状态机、兼容策略与 M4 分析回放
- 依赖决策：纯 Zig、零第三方依赖；固定时间、固定地址与自实现 SplitMix64
- 范围：
  - `lab` 场景 profile 扩展与向后兼容的分派；
  - IPv4 IGMPv1/v2/v3 与 IPv6 MLDv1/v2 确定性基线序列；
  - 截断、重复、延迟、冗余重传丢弃与文件顺序乱序；
  - CLI/JSON/人类输出与 SDK 类型导出；
  - 与 M4 `lab analyze|filter|replay` 共用同一 PCAPNG 契约。
- 非目标：真实网卡收发、任意用户提供报文脚本、跨边界路径拓扑推导、
  Querier 特定查询重传场景
- 后续：多接口跨边界路径诊断由
  [m5-multicast-paths.md](m5-multicast-paths.md) 补齐
- 外部差分：TShark 字段与 PCAP 回读见
  [m5-multicast-interop.md](m5-multicast-interop.md)
- 后续协议场景：Querier 特定查询与 LMQ 见
  [m5-multicast-lmq.md](m5-multicast-lmq.md)

## Profile 模型

`ScenarioProfile`：

- `.tcp_http`：默认值，保持既有双向 TCP/HTTP 场景及 golden 字节不变；
- `.multicast`：生成 IPv4 IGMP 与 IPv6 MLD 混合组播场景。

`ScenarioOptions` 新增 `profile: ScenarioProfile = .tcp_http`；
`generateScenario` 按 profile 分派，不改变既有调用方式。`Scenario` 新增：

- `profile`；
- `multicast: ?MulticastScenarioSummary`。

`MulticastScenarioSummary` 固定记录：

- `ipv4_host = 192.0.2.10`、`ipv4_querier = 192.0.2.1`；
- `ipv6_host = fe80::2`、`ipv6_querier = fe80::1`；
- `igmp_groups = 3`、`mld_groups = 2`。

TCP profile 保留既有 `client_ip` / `server_ip` / 端口字段；multicast profile
的这些字段仅作为兼容占位，不进入 CLI JSON 的组播视图。

## 基线序列

所有事件使用 Ethernet DLT、固定 MAC、TTL/hop-limit=1、纳秒时间戳和固定
基准时间 `1_700_000_000_000_000_000 ns`：

1. IGMPv3 General Query：`192.0.2.1 → 224.0.0.1`；
2. IGMPv3 Report：`192.0.2.10 → 224.0.0.22`，包含
   `239.1.1.1` 的 `IS_IN(192.0.2.20)` 与 `239.2.2.2` 的
   `BLOCK(192.0.2.21)` 两条记录；
3. 重复的第 2 条 Report，作为基线重传；
4. IGMPv2 Report：`192.0.2.11 → 239.3.3.3`；
5. MLDv2 General Query：`fe80::1 → ff02::1`；
6. MLDv2 Report：`fe80::2 → ff02::16`，记录 `ff3e::1234` 的
   `IS_IN(2001:db8::1)`；
7. 重复的第 6 条 Report，作为基线重传；
8. MLDv1 Report：`fe80::3 → ff3e::5678`。

无故障基线固定为 8 帧，经 M4 分析得到 7 个组摘要：

- IGMP 4 个：`224.0.0.1`、`239.1.1.1`、`239.2.2.2`、`239.3.3.3`；
- MLD 3 个：`ff02::1`、`ff3e::1234`、`ff3e::5678`；
- IGMP 消息 4（1 Query、3 Report，其中 1 条 legacy；另计 1 次重传）；
- MLD 消息 4（1 Query、3 Report，其中 1 条 legacy；另计 1 次重传）。

## 故障注入

沿用 `ScenarioOptions.drop/delay_ms/duplicate/reorder/truncate`，对 multicast
profile 的语义固定如下：

| 参数 | 注入方式 |
|---|---|
| `truncate` | 在随机选中的 Report/重传之前插入半长捕获副本，保留原始线上长度，注释 `nz-lab:fault=truncate` |
| `duplicate` | 随机复制一条 Report/重传并追加到尾部，时间戳加 3 ms，注释 `nz-lab:fault=duplicate` |
| `delay_ms` | 对随机选中的 Report/重传增加固定时间偏移；仅在原注释为空时写 `nz-lab:fault=delay` |
| `drop` | 从尾部移除 `droppable` 的基线重传事件；基线只有 2 条可丢事件，请求更多时返回 `InvalidParameter` |
| `reorder` | 在基线 Query 之后随机交换时间戳不同的相邻事件，制造文件顺序乱序 |

故障按 `truncate → duplicate → delay → drop → reorder` 顺序应用；每一步的
候选集合与随机调用顺序固定，因此相同 seed/options 产生逐字节相同输出。
`FaultSummary.retransmitted` 记录故障处理后仍保留的基线重传事件数；
`duplicate` 副本只计入 `duplicated`，但会在分析阶段自然形成额外重传指纹。

固定默认参数 `seed=42` 的 multicast profile 输出：

- 9 帧、1,460 字节；
- SHA-256：
  `90bc1c92cb16211c9aea87a8d59b41b37d012875d1fb179a68a0573e7a704b58`；
- faults：`dropped=1, delayed=1, duplicated=1, reordered=1, truncated=1,
  retransmitted=1`；
- M4 分析仍保留 7 个组摘要，并统计截断帧与时间轴乱序。

## CLI 与 JSON

```text
nz lab scenario --output OUT [--profile tcp-http|multicast]
                [--seed N] [--drop N] [--delay-ms N]
                [--duplicate N] [--reorder N] [--truncate N] [--json]
```

- 默认 `--profile tcp-http`，现有 TCP/HTTP CLI 契约保持可用；
- multicast profile 的 JSON 在既有 `nz.lab.scenario.v1` 信封中增加
  `data.profile` 和 `data.multicast` 对象；
- TCP profile 的 JSON 同样增加 `data.profile = "tcp-http"`，其余字段不变；
- 人类输出按 profile 显示 `tcp ...` 或
  `multicast igmp_groups=3 mld_groups=2`，并保留统一 faults 行；
- 未知 profile 返回退出码 2 与结构化 `invalid_arguments`。

生成的 PCAPNG 可直接交给 `nz lab analyze|filter|replay`：

- `filter --multicast-protocol igmp|mld` 与 `--multicast-group` 正常生效；
- `replay` JSON/NDJSON 包含逐帧 `multicast` 摘要；
- 截断副本按 `captured_length < original_length` 保留，不作为完整协议报文
  错误计为有效消息。

## 共享 API

- `nz_net.lab.ScenarioProfile`
- `nz_net.lab.MulticastScenarioSummary`
- `nz_net.lab.ScenarioOptions.profile`
- `nz_net.lab.Scenario.profile` / `.multicast`
- `nz_net.sdk.deterministic.ScenarioProfile`
- `nz_net.sdk.deterministic.MulticastScenarioSummary`

## 验收测试

- `m5_multicast_scenario_deterministic_faults_and_analysis`
- `m5_cli_lab_multicast_scenario_analyze_and_replay`
- `m5_nz_net_sdk_multicast_scenario`
- `m4_scenario_deterministic_and_bidirectional_analysis`（证明默认 TCP/HTTP
  golden 与行为未回退）

## 验证口径

- 确定性测试覆盖无故障基线、默认故障 golden、seed 差异、丢包上限和帧数
  上限。
- 测试为合成 PCAPNG 与分析器闭环，不包含真实组播网卡、路由器互通或跨边界
  路径诊断；边界诊断由 M5 单元 11 单独验收。
