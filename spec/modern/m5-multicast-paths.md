# M5 单元 11：组播跨边界路径诊断

## 状态

- 状态：implemented
- 前置：M5 单元 8-10 的 M4 组播分析、故障注入与确定性场景
- 依赖决策：纯 Zig、零第三方依赖；仅基于捕获中的可验证字节证据
- 范围：
  - 关联同一组播数据报文在多个抓包接口上的观测；
  - 根据 TTL/hop-limit 与源 MAC 变化分类边界转移；
  - 关联每接口 IGMP/MLD 报告证据；
  - 新增确定性 `multicast-boundary` 场景 profile；
  - `lab.analyze`、CLI JSON/人类输出和 SDK 类型导出
- 非目标：无证据拓扑推测、路由协议解析、IGMP/MLD 控制报文跨路由器转发、
  真实设备互通、跨抓包时钟同步修正
- 外部差分：TShark 接口、MAC、TTL/hop-limit 与经典 PCAP 导出验证见
  [m5-multicast-interop.md](m5-multicast-interop.md)

## 证据模型

### 路径身份

跨接口关联只处理**组播数据报文**：

- IPv4 目的地址属于 `224.0.0.0/4`，且协议号不是 2（IGMP）；
- IPv6 目的地址属于 `ff00::/8`，扩展头扫描后的上层协议不是 58（MLD）；
- 分片报文只使用 M4 重组后的完整 IP 报文；
- 截断或无法完整解码的报文不形成路径观测。

路径摘要输入固定为：

```text
SHA-256(version || transport_protocol || source-IP || group-IP || upper-payload)
```

不包含 TTL/hop-limit、IPv4 Identification、IPv6 Flow Label、MAC 地址或接口号，
因为转发会改变这些字段。同一摘要出现在不同接口时形成同一条候选证据路径。
同一接口上的重复观测不增加 hop，避免把重传或抓包镜像重复计为边界。

Hops 按 `(timestamp_ns, frame_index)` 排序；`frame_index` 是捕获中的原始帧序号。
如果报文是重组后的 IP 包，MAC 字段为 `null`，但接口、TTL 和时间仍参与诊断。

## 边界分类

对相邻 hops 计算：

- `ttl_before` / `ttl_after`：IPv4 TTL 或 IPv6 hop-limit；
- `source_mac_changed`：两侧 MAC 都存在时比较源 MAC；任一缺失则为 `null`；
- `timestamp_delta_ns = to.timestamp -| from.timestamp`。

分类规则：

| 类型 | 条件 |
|---|---|
| `routed` | TTL/hop-limit 恰好减 1，且源 MAC 已变化或无法比较 |
| `bridged` | TTL/hop-limit 不变，且源 MAC 未变化或无法比较 |
| `inconsistent` | 其余组合，例如 TTL 不变但源 MAC 变化、TTL 减 1 但源 MAC 不变、TTL 增加或一次减少多于 1 |

分类描述的是抓包证据，不等价于证明设备角色；TTL/MAC 组合矛盾会被明确标为
`inconsistent`，不会静默归类为 routed/bridged。

## 成员证据关联

分析器为每个接口记录校验和有效的 IGMP/MLD **报告**证据：

- 计入：IGMP/IGMPv3/MLDv2 中表示组或源兴趣的记录，以及非 Leave 的旧版 Report；
- 不计入：Query、Leave/Done、`BLOCK_OLD_SOURCES`、空 INCLUDE、无效校验和报文。

每个 `MulticastPathHop` 给出 `membership_observed`：

- 该接口存在对应 `(protocol, group)` 报告时为 `true`；
- 截获窗口内没有报告证据时为 `false`，表示“未观察到”，不直接断言泄漏。

路径的 `missing_membership_hops` 统计 `membership_observed = false` 的 hop 数；
入口侧没有成员报告也可能是正常现象，调用方需结合捕获位置解释。

## 分析模型

### 数据类型

- `MulticastPathTransitionKind`：`.routed` / `.bridged` / `.inconsistent`；
- `MulticastPathHop`：
  - `interface_index`、`interface_name`；
  - `frame_index`、`timestamp_ns`、`ttl`；
  - `source_mac`、`destination_mac`（仅 Ethernet DLT 可用）；
  - `membership_observed`；
- `MulticastPathTransition`：
  - `from_hop`、`to_hop`、`kind`；
  - `ttl_before`、`ttl_after`、`source_mac_changed`；
  - `timestamp_delta_ns`；
- `MulticastPathSummary`：
  - `source`、`group`、`transport_protocol`；
  - `hops`、`transitions`、`missing_membership_hops`。

只输出至少跨 2 个接口的路径；单接口报文不进入 `multicast_paths`。

### 指标

`Metrics` 新增：

- `multicast_path_count`
- `multicast_boundary_count`
- `multicast_routed_boundaries`
- `multicast_bridged_boundaries`
- `multicast_inconsistent_boundaries`
- `multicast_missing_membership_hops`

`Limits.max_multicast_paths` 默认 4,096；新路径超过上限返回
`InvalidParameter`，不返回部分结果。

### 重传口径

IGMP/MLD 重传指纹新增 `interface_index`。同一消息在不同接口出现时属于跨边界
观测，不再误计为同一接口重传；单接口既有重传语义不变。

## 确定性边界场景

`ScenarioProfile.multicast_boundary` 生成两个 Ethernet 接口：

- interface 0：`lan0` / `boundary ingress synthetic link`；
- interface 1：`wan0` / `boundary egress synthetic link`。

无故障基线固定为 13 帧、4 条路径：

| 组 | 转移 | 说明 |
|---|---|---|
| `239.1.1.1` | `routed` | TTL 16→15，源 MAC 变化；两侧均有 IGMP 报告证据 |
| `ff3e::1234` | `routed` | hop-limit 64→63，源 MAC 变化；仅入口侧有 MLD 报告证据 |
| `239.2.2.2` | `bridged` | TTL 8→8，源 MAC 不变；无成员报告证据 |
| `239.3.3.3` | `inconsistent` | TTL 4→4，但源 MAC 变化；无成员报告证据 |

基线分析结果固定为：

- `multicast_path_count = 4`
- `multicast_boundary_count = 4`
- `multicast_routed_boundaries = 2`
- `multicast_bridged_boundaries = 1`
- `multicast_inconsistent_boundaries = 1`
- `multicast_missing_membership_hops = 5`

场景复用单元 10 的故障参数与确定性顺序，故障候选包含 `.data` 事件。
默认 `seed=42` 输出：

- 14 帧、2,420 字节；
- SHA-256：
  `5942835545bdbb10d34b2f00814615b5dbf380b6fd943653bef95a886c055a9e`；
- faults：`dropped=1, delayed=1, duplicated=1, reordered=1, truncated=1,
  retransmitted=1`。

默认故障下路径分类计数保持不变，同时统计截断帧。

## CLI 与 JSON

```text
nz lab scenario --profile multicast-boundary --output OUT --seed 42 [--json]
nz lab analyze --input OUT [--json]
```

- `nz.lab.scenario.v1` 的 `data.multicast` 新增 `boundary_paths`；
- `nz.lab.analysis.v1` 新增 `multicast_paths` 数组与 6 个边界指标；
- 人类 `lab analyze` 为每条路径输出：

```text
multicast-path source=... group=... protocol=17 hops=2 boundaries=1 \
  routed=1 bridged=0 inconsistent=0 missing_membership=...
```

## 共享 API

- `nz_net.lab.MulticastPathTransitionKind`
- `nz_net.lab.MulticastPathHop`
- `nz_net.lab.MulticastPathTransition`
- `nz_net.lab.MulticastPathSummary`
- `nz_net.lab.ScenarioProfile.multicast_boundary`
- `nz_net.lab.MulticastScenarioSummary.boundary_paths`
- `nz_net.sdk.deterministic` 对应类型导出

## 验收测试

- `m5_multicast_boundary_paths_and_scenario`
- `m5_cli_lab_multicast_boundary_scenario_and_paths`
- `m5_nz_net_sdk_multicast_boundary_paths`
- 既有 `m4_scenario_deterministic_and_bidirectional_analysis`、
  `m5_multicast_scenario_deterministic_faults_and_analysis` 证明默认场景和单接口
  组播 golden 未回退

## 验证口径

- 确定性测试覆盖 2 接口 4 路径、三类转移、成员证据缺失、默认故障 golden、
  seed 差异和路径数量上限。
- 这是合成 PCAPNG 证据分析，不包含真实拓扑、跨设备时钟校准或厂商设备互通。
