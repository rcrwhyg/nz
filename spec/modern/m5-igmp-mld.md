# M5 单元 4：IGMPv3 / MLDv2 线格式编解码与 CLI

## 状态

- 状态：implemented
- 前置：M0-M4 已提交并推送；M5 DHCPv6 三单元已完成；RTP/RFC 8285 已冻结
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 范围：IGMPv3 与 MLDv2 线格式、现行标准要求的 v1/v2 兼容报文、
  RFC 9279 Extension TLV 校验、SDK 与 `nz proto igmp|mld parse|build`
- 后续：监听者与 Querier 状态机见
  [m5-multicast-machine.md](m5-multicast-machine.md)
- 非目标：组员/路由器状态机、定时器、Querier 选举、MLDv1 兼容模式、
  M4 PCAPNG 聚合/回放闭环以及真实网络收发

## 标准基线

- IGMPv3：RFC 9776 / STD 100（2025-03），Obsoletes RFC 3376，
  Updates RFC 2236。
- MLDv2：RFC 9777 / STD 101（2025-03），Obsoletes RFC 3810，
  Updates RFC 2710。
- Query/Report Flags 注册表：RFC 9778 / BCP 57（2025-03）。
- Extension Additional Data：RFC 9279（2022-08）。
- 兼容历史报文：
  - IGMPv1 Report：RFC 1112；
  - IGMPv2 Query/Report/Leave：RFC 2236；
  - MLDv1 Query/Report/Done：RFC 2710。
- RFC 9776 §4.1.11/§7.1 的 Query 版本判定：
  - 长度 8 且 Max Resp Code = 0：IGMPv1 Query；
  - 长度 8 且 Max Resp Code != 0：IGMPv2 Query；
  - 长度 >= 12：IGMPv3 Query；
  - 长度 9-11：拒绝。
- RFC 9777 §5.1/§8.1 的 Query 版本判定：
  - 长度 24：MLDv1 Query；
  - 长度 25-27：拒绝；
  - 长度 >= 28：MLDv2 Query。

## 目标

1. 在 `nz_net` 内提供可直接嵌入的 IGMP/MLD sans-I/O 编解码 API，不复制
   IPv4/IPv6 地址类型。
2. 覆盖查询、v3/v2 报告、v1/v2 历史兼容报文和未知类型原样保留。
3. 校验固定头、记录边界、源数量、Auxiliary Data、Additional Data 与资源上限。
4. 按 RFC 9279 区分 Extension 标志与保留 Flags，并解析合法 TLV 列表。
5. 提供 `nz proto igmp` 与 `nz proto mld` 的 `parse|build`，输出
   `nz.igmp.v1` / `nz.mld.v1` JSON 与统一结构化错误。
6. 对截断、非法计数、超限记录、非法 TLV 与确定性变异输入失败关闭。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/multicast_membership.zig` | 共享记录类型、Query/Report 控制位、指数字段解码、扩展 TLV 校验与资源限额 |
| `lib/nz_net/src/pkt/igmp.zig` | IGMP 消息编解码、校验和、格式化与测试 |
| `lib/nz_net/src/pkt/mld.zig` | MLD 消息编解码、IPv6 伪头校验和、格式化与测试 |
| `lib/nz_net/src/pkt.zig` | 导出并锚定三个模块的全平台测试收集 |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.igmp`、`mld` 与公共消息/记录类型 |
| `src/cli/proto_common.zig` | IGMP/MLD CLI 共用参数 schema、HEX、帮助和结构化错误辅助 |
| `src/cli/proto_igmp.zig` | `nz proto igmp parse|build` 与 `nz.igmp.v1` |
| `src/cli/proto_mld.zig` | `nz proto mld parse|build` 与 `nz.mld.v1` |
| `src/cli/proto.zig` | 注册 `igmp`、`mld` 协议路由 |
| `src/cli/contract.zig` | `igmp_contract = "nz.igmp.v1"`、`mld_contract = "nz.mld.v1"` |

依赖方向：CLI → `nz_net.pkt.igmp|mld` → `nz_net.pkt.multicast_membership`
→ `nz_net.net.ip`。库层不依赖 CLI、平台层、套接字或时钟。

## 线格式契约

### IGMP

- IPv4 协议号 2；发送上下文要求 TTL=1 与 Router Alert（由未来 IP 封装层负责）。
- Membership Report 的 v3 目的地为 `224.0.0.22`；General Query 为 `224.0.0.1`。
- Query：
  - v1/v2 固定 8 字节；
  - v3 固定部分 12 字节：`type(1)+max-resp-code(1)+checksum(2)+group(4)+control(1)+qqic(1)+sources-count(2)`；
  - control 字节：`E(1)|Reserved(3)|S(1)|QRV(3)`；
  - 后续为 N 个 IPv4 源地址与可选 Extension Additional Data。
- Report：
  - 固定头 8 字节：`type(1)+reserved(1)+checksum(2)+flags(2)+record-count(2)`；
  - flags 的 bit 15 为 RFC 9279 E，低 15 位保留；
  - 每条 Group Record 固定头 8 字节：
    `record-type(1)+aux-data-len(1, 32-bit words)+sources-count(2)+multicast(4)`；
  - 后续为源地址列表与 `aux-data-len * 4` 字节辅助数据。
- RFC 9279 传输规则：E=0 时不得携带 Additional Data；E=1 时必须包含至少一个
  合法 TLV，且无尾部残片。
- 发送规范 Report 时 Auxiliary Data 必须为空；解码接受并保留已有 Auxiliary
  Data，不据其改变通用线格式结果。
- 校验和为整条 IGMP 消息的一补码和，覆盖 Additional Data。

### MLD

- ICMPv6 Next Header 58；发送上下文要求 Hop Limit=1 与 Router Alert（由未来
  IPv6 封装层负责）。
- v2 Report 目的地为 `ff02::16`；General Query 为 `ff02::1`。
- Query：
  - v1 固定 24 字节；
  - v2 固定部分 28 字节：
    `type(1)+code(1)+checksum(2)+max-response-code(2)+reserved(2)+
     multicast(16)+control(1)+qqic(1)+sources-count(2)`；
  - control 字节与 IGMPv3 相同；
  - 后续为 N 个 IPv6 源地址与可选 Extension Additional Data。
- Report：
  - 固定头 8 字节：
    `type(1)+reserved(1)+checksum(2)+flags(2)+record-count(2)`；
  - flags 的 bit 15 为 E，低 15 位保留；
  - 每条 Multicast Address Record 固定头 20 字节：
    `record-type(1)+aux-data-len(1)+sources-count(2)+multicast(16)`；
  - 后续为源地址列表与 `aux-data-len * 4` 字节辅助数据。
- 校验和是 ICMPv6 伪头覆盖，伪头包含 IPv6 源/目的、Payload Length 和
  Next Header 58；完整覆盖消息及 Additional Data。
- `Code`、`Reserved` 与保留 Flags 在解码时保留原值、在构造时按用户输入写入；
  其接收端忽略语义由后续状态机执行。

### 共享语义

- 记录类型 1-6 类型化；其他非零值保留为 `.other(u8)`。
- 未知顶层消息类型保留原始类型、Code、校验和与载荷。
- `decode` 做结构与限额校验，不以错误校验和拒绝取证分析；IGMP 使用
  `checksumValid(bytes)`，MLD 使用带 `PseudoHeader` 的
  `checksumValid(allocator, bytes, pseudo)`。
- MLD 无 IPv6 上下文时 `nz proto mld parse` 的 `checksum_valid` 为 JSON
  `null`，人类输出为 `unverified`；提供源/目的后执行验证。

## 资源限额

共享 `multicast_membership.Limits` 默认值：

| 限额 | 默认值 |
|---|---:|
| 单条消息字节 | 65,535 |
| 报告记录数 | 256 |
| 单条消息源地址总数 | 4,096 |
| 单条记录源地址数 | 2,048 |
| Auxiliary Data | 1,024 字节 |
| Additional Data / Extension | 1,024 字节 |
| Extension TLV 数 | 256 |

所有长度乘法、加法和计数均做溢出与边界检查；非法路径返回
`InvalidParameter`，分配失败返回 `OutOfMemory`。

## SDK 与 CLI

### 库 API

- `nz_net.pkt.igmp`：
  - 类型：`Message`、`LegacyMessage`、`Query`、`GroupRecord`、`Report`、
    `RawMessage`、`QueryControl`、`ReportFlags`、`RecordType`、`Limits`；
  - 编解码：`decode`、`encode`、`checksumValid`、`formatMessage`；
  - 常量：IPv4 协议号、TTL、组播地址、消息类型与固定长度。
- `nz_net.pkt.mld`：
  - 类型：`Message`、`LegacyMessage`、`Query`、`AddressRecord`、`Report`、
    `RawMessage`、`PseudoHeader`、`QueryControl`、`ReportFlags`、`RecordType`、
    `Limits`；
  - 编解码：`decode`、`encodeRaw`、`encodeWithIpv6Pseudo`、`checksumValid`、
    `formatMessage`；
  - 常量：ICMPv6 Next Header、Hop Limit、组播地址、消息类型与固定长度。
- `nz_net.pkt.multicast_membership`：
  - `RecordType`、`QueryControl`、`ReportFlags`、`ExtensionTlv`、`Limits`；
  - `decodeCode8`、`decodeCode16`、`validateExtensions`、`parseExtensions`。
- 公共 SDK 经 `nz_net.sdk.protocol.igmp`、`mld` 与对应消息/记录类型复用同一实现。

### IGMP 子命令

```text
nz proto igmp parse --input FILE [--json]
nz proto igmp build --output FILE --type TYPE [options] [-- items ...]
```

- `TYPE` 接受 `query`、`query-v1|v2|v3`、`report`、`report-v1|v2|v3`、
  `leave`/`leave-v2` 与对应数值。
- Query 选项：`--max-response-code`、`--group`；v3 另有 `--s`、`--qrv`、
  `--qqic`、`--flags`（3 位保留 Flags）。
- `query-v3` 的 `--` 后每项是一个 IPv4 源地址；General Query 禁止源列表。
- `report-v3` 的 `--` 后每项格式：
  `RECORD_TYPE|MULTICAST_IPV4|SOURCE[;SOURCE...]`。
- 构造器产生规范校验和，拒绝非空 Auxiliary Data，并在编码前检查组播/单播
  角色字段。
- 解析器保留接收到的 Auxiliary/Additional Data，并在 JSON 中展示扩展
  TLV 校验结果。

### MLD 子命令

```text
nz proto mld parse --input FILE [--source IPv6 --destination IPv6] [--json]
nz proto mld build --output FILE --type TYPE --source IPv6 --destination IPv6
                  [options] [-- items ...]
```

- `TYPE` 接受 `query`、`query-v1|v2`、`report`、`report-v1|v2`、`done`/
  `done-v1` 与对应数值。
- `build` 强制提供 `--source` / `--destination` 以计算 ICMPv6 伪头校验和。
- Query 选项：`--max-response-code`、`--multicast-address`；v2 另有
  `--suppress-router-processing`、`--qrv`、`--qqic`、`--flags`。
- `query-v2` 的 `--` 后每项是一个 IPv6 源地址；General Query 禁止源列表。
- `report-v2` 的 `--` 后每项格式：
  `RECORD_TYPE|MULTICAST_IPV6|SOURCE[;SOURCE...]`。
- `parse` 的 `--source`/`--destination` 必须成对出现；缺省时只做结构解析。

### 机器契约

`nz.igmp.v1` 与 `nz.mld.v1` 顶层包含 `schema_version=1`、`contract` 与
`data`。`data` 包含：

- `action`、`input|output`、`bytes`；
- `message_type`、`wire_type`、`version`；
- `checksum`、`checksum_hex`、`checksum_valid`；
- MLD 额外包含 `checksum_context`；
- 按消息类型展开的 `query` / `report` / `raw` 字段；
- `additional_data_hex`、`extensions_valid`、`extensions[]`；
- Report Record 的 `record_type{name,value}`、地址、源列表与辅助数据 HEX。

错误使用 `nz.error.v1` envelope：

| 退出码 | code | 场景 |
|---:|---|---|
| 0 | - | 成功或帮助 |
| 1 | `invalid_igmp`、`invalid_mld`、`io_error`、`out_of_memory` | 输入非法、读写失败或资源耗尽 |
| 2 | `invalid_arguments` | 参数缺失、非法、冲突或消息类型不匹配 |

## 非目标

- 不实现 IGMPv1/v2/v3 或 MLDv1/v2 的组员/路由器状态机、计时器、
  Querier 选举、源过滤转发规则、响应抑制或 MLDv1 兼容模式切换。
- 不创建组播套接字、不加入组播组、不生成真实网络流量。
- 不解析 RFC 9279 扩展类型的具体业务语义，只校验通用 TLV 框架。
- 不实现 RFC 5790 Lightweight IGMP/MLD。
- 不实现 M4 PCAPNG 查询、聚合、过滤、故障注入或跨边界路径诊断；该闭环为
  后续单元。
- 不把构造器作为畸形报文生成器：Auxiliary Data、非法 Extension TLV 与角色
  字段冲突在构造路径拒绝。

## 验收测试

共享语义：

- `multicast_membership_record_types_and_control_bits`
- `multicast_membership_exponential_codes`
- `multicast_membership_extensions_validate_and_parse`

IGMP 库：

- `igmp_v3_query_wire_vector_and_checksum`
- `igmp_v3_report_records_and_unknown_record_type`
- `igmp_legacy_queries_reports_and_leave`
- `igmp_extensions_aux_and_additional_data_validation`
- `igmp_rejects_truncation_bad_counts_and_limits`
- `igmp_deterministic_mutation_fuzz`

MLD 库：

- `mld_well_known_addresses_match_rfc_registries`
- `mld_v2_query_wire_vector_and_pseudo_checksum`
- `mld_v2_report_records_and_unknown_record_type`
- `mld_legacy_messages_and_query_version_distinction`
- `mld_extensions_aux_and_additional_data_validation`
- `mld_rejects_truncation_bad_counts_and_limits`
- `mld_deterministic_mutation_fuzz`

SDK：

- `m5_nz_net_sdk_igmp_mld`

CLI：

- `m5_cli_proto_igmp_build_parse_json_and_wire_vector`
- `m5_cli_proto_mld_build_parse_json_and_wire_vector`
- `m5_cli_proto_igmp_mld_reports_and_errors`

## 验证口径

- 精确字节向量覆盖 IGMP Query 与 MLDv2 Query 的固定字段、地址顺序和校验和；
  校验和经独立计算后固化为测试中的精确字节向量。
- 报告、历史兼容、Extension TLV、未知类型、截断、计数越界与资源上限由库测试
  覆盖；确定性变异 fuzz 验证任意变异不会触发崩溃、越界或泄漏。
- M4 PCAPNG 分析与回放已由 [m5-multicast-lab.md](m5-multicast-lab.md) 补充；
  Wireshark/TShark 5.0.1 代表场景差分已由
  [m5-multicast-interop.md](m5-multicast-interop.md) 完成；
  当前验证仍不等同于真实主机/路由器协议栈互通。
