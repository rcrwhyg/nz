# M5 单元 8：IGMP/MLD 的 M4 PCAPNG 分析、过滤与回放闭环

## 状态

- 状态：implemented
- 前置：M5 单元 4-7 线格式、监听者/Querier、路由器成员表、兼容模式已提交
- 依赖决策：纯 Zig、零第三方依赖；复用 M4 `pcapng`、`lab` 与现有协议编解码
- 范围：
  - `lab.analyze` 识别 IGMPv1/v2/v3 与 MLDv1/v2；
  - 按协议与组播地址聚合查询、报告、兼容版本、无效帧与重传；
  - `lab.timeline` / `lab.replay` 提供逐帧 IGMP/MLD 摘要；
  - `lab.filter` 支持按 `igmp|mld` 与组播组过滤导出；
  - CLI JSON、NDJSON 与人类输出接入同一模型；
  - `sdk.deterministic` 导出组播协议、单帧摘要与组摘要类型
- 非目标：新增组播场景生成器、故障注入脚本、跨边界路径拓扑推导、
  SSM-aware 策略与真实网络抓包集成

## 分析模型

### 报文识别

- IGMP：
  - IPv4 Protocol=2；
  - 使用 `nz_net.pkt.igmp.decode` 解析；
  - `igmp.checksumValid` 校验完整消息。
- MLD：
  - IPv6 Next Header=58，且 ICMPv6 Type 为 130/131/132/143；
  - 使用 `nz_net.pkt.mld.decode` 解析；
  - 使用 IPv6 源/目的上下文调用 `mld.checksumValid` 校验 ICMPv6 伪头校验和。
- IPv4/IPv6 分片继续复用 M4 重组器；仅对完整 IP 报文执行协议分析。
- 未知 IGMP/MLD 类型保留在协议线格式范围外，不计入已知查询/报告指标。

### 全局指标

`Metrics` 新增：

- IGMP：
  - `igmp_messages`
  - `igmp_queries`
  - `igmp_reports`
  - `igmp_legacy_messages`
  - `igmp_invalid_messages`
  - `igmp_retransmissions`
- MLD：
  - `mld_messages`
  - `mld_queries`
  - `mld_reports`
  - `mld_legacy_messages`
  - `mld_invalid_messages`
  - `mld_retransmissions`
- `multicast_group_count`

解码失败或校验和失败计入对应协议的 invalid；仍能解码但校验和失败的报文
继续进入组摘要并标记无效。

### 按组聚合

`MulticastGroupSummary` 以 `(protocol, family, address)` 为键：

- General Query 聚合键：
  - IGMP `0.0.0.0` → 全系统组 `224.0.0.1`；
  - MLD `::` → 全节点组 `ff02::1`。
- Report 按每条 Group Record / Multicast Address Record 分散聚合；
  同一条多记录报告会更新多个组摘要，但全局 `*_reports` 只计一次消息。
- Legacy Report / Leave / Done 进入对应组，并记录协议版本标志。
- 字段：
  - `queries`、`general_queries`；
  - `report_records`；
  - `legacy_messages`；
  - `current_state_records`、`change_records`；
  - `source_records`（记录中源地址条目总数）；
  - `invalid_messages`、`retransmissions`；
  - `saw_v1` / `saw_v2` / `saw_v3`；
  - `last_querier`、首末帧与首末时间戳。

### 重传指纹

- 对校验和有效的已识别消息，按
  `SHA-256(protocol || source-IP || full-payload)` 生成指纹。
- 同一指纹第二次及以后出现计为一次重传，并累加到该帧涉及的所有组摘要。
- 指纹表受 `Limits.max_multicast_fingerprints` 限制；超限失败关闭。

## 时间轴回放

`FrameSummary.multicast` 包含：

- `protocol`：`igmp|mld`；
- 原始 `message_type`、可解析时的 `version` 与 `type_name`；
- `query`、`legacy`、`checksum_valid`；
- 单记录/查询时的 `group`；
- `record_count` 与 `source_count`。

人类输出增加 `igmp=<type>` / `mld=<type>`、版本、query/report、
group、records、sources、legacy 与 checksum 状态；JSON/NDJSON 字段名固定为
`multicast`。

## 过滤导出

`FilterOptions` 新增：

- `multicast_protocol: ?MulticastProtocol`；
- `multicast_group: ?[]const u8`。

CLI 参数：

```text
nz lab filter --input IN --output OUT --multicast-protocol igmp|mld
              [--multicast-group IP] [--json]
```

- 协议/组条件之间取合取；`matched_groups` 来自分析结果中的匹配组数。
- 组过滤匹配任一相关记录；General Query 使用 `224.0.0.1` / `ff02::1`
  桶，与聚合口径一致。
- 仅提供组地址时按报文地址族匹配 IGMP 或 MLD。
- 组播过滤不能与 TCP 流过滤条件（host/port/method/status）或
  `--set-window` 混用，混用时返回 `InvalidParameter`。
- 选中帧保持原顺序、时间戳、接口元数据与截断状态；`--set-ttl` 可继续用于
  改写 IPv4 TTL / IPv6 hop-limit。
- `FilterResult` 新增 `matched_groups`；原有 `matched_flows` 保持不变。

## 资源上限

`Limits` 新增：

| 限额 | 默认值 |
|---|---:|
| 组摘要数量 | 4,096 |
| 消息指纹数量 | 65,536 |

超过任一限额返回 `InvalidParameter`，不产生部分分析结果。

## 验收测试

- `m4_multicast_analysis_replay_and_filter`
- `m5_cli_lab_multicast_analyze_filter_and_replay`

## 验证口径

- 测试捕获包含 IGMPv3 Query/Report、IGMPv3 精确重传、IGMPv2 legacy
  Report、校验和错误 IGMPv3 Report、MLDv2 General Query/Report、
  MLDv2 精确重传与 MLDv1 legacy Report。
- 验证全局指标、7 个组摘要、重复/无效统计、回放字段、协议/组过滤、
  过滤结果再分析、组与指纹资源上限以及不兼容参数组合失败关闭。
- 不包含真实网卡抓取、主机/路由器协议栈互通或跨边界路径推断。
