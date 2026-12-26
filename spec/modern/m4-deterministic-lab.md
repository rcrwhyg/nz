# M4：确定性实验室、PCAPNG 与协议感知分析

## 状态

- 状态：implemented，已提交并推送（`bd3af51`；macOS 特权探针修复
  `d76b021`）。Ubuntu CI 通过；macOS CI 在 runner 队列取消后已重跑。M4 已
  收口并进入 M5，首个 DHCPv6 单元见 [m5-dhcpv6.md](m5-dhcpv6.md)。
- 前置：M0-M3（含 compat 收口 `0f83270`）已提交并推送；第一阶段能力封存于
  不可变 tag `v0.1.0`
- 零第三方运行时依赖；不引入 libpcap/Wireshark/Scapy 运行时依赖

## 目标

1. 将 record 从静态文件提升为可执行、可复现的确定性场景：固定种子生成带
   IPv4 分片、乱序、重传、截断、丢包、延迟与重复的 PCAPNG。
2. 提供 PCAPNG 读写与稳定元数据（section/interface/packet 注释、接口名与
   描述、OS、时间戳分辨率、DLT），小端写出的字节在 Linux/macOS 上一致。
3. 复用 `pkt.reasm` 完成 IP 分片重组，新增面向完整双向 TCP 会话的字节流
   重组、序号回绕、重传/重叠/乱序/缺字节统计和 HTTP 字段查询。
4. 支持按主机、端口、HTTP 方法与状态过滤，并导出有效 PCAPNG；支持安全字段
   改写（IPv4 TTL/IPv6 hop-limit、TCP window）及校验和重算。
5. 支持按时间轴回放，输出人类可读、`nz.lab.replay.v1` JSON 或 NDJSON。
6. 所有输入、缓存、流、帧与输出资源上限可配置，超限失败关闭并有自动化测试。

## 方案决策

### 备选

1. 只在旧 record 工具上增加选项：复用少，但旧文本协议与一工具一入口结构无法
   承载双向流、文件内过滤导出、稳定 JSON 和限额模型。
2. 通过子进程调用 tshark/Scapy：协议解析快，但引入外部运行时、平台差异与
   不可复现行为，违背零第三方依赖和确定性约束。
3. **在 `nz_net` 内建立共享实验室层 + 独立 `nz lab` 现代命令（采用）**：
   `sys.pcapng` 负责格式与限额，`lab` 负责场景/分析/过滤/回放，CLI 与 SDK
   共用同一实现；tshark 仅用于本机互操作交叉验证。

### 关键取舍

- 不另起 TCP/IP 编解码副本：构造使用 `pkt.ethernet`、`pkt.ipv4`、`pkt.tcp`、
  `pkt.ipfrag`；分析使用 `pkt.reasm`。
- `pkt.reasm.IpReassembler` 增补向后兼容的 `ReassemblyLimits`、
  `initWithLimits` 与 `pendingGroupCount`，默认限额保持既有行为。
- PCAPNG 写入固定小端、固定 option 顺序与零填充；读取按 section 的
  byte-order magic 识别大小端。未知且结构合法的块跳过，保证前向互操作。
- 分析器不读取系统时钟、环境或随机源；固定场景使用自实现 SplitMix64。
- 时间轴回放只重排视图，不修改报文字节；过滤导出保持原始捕获顺序与时间戳。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/sys/pcapng.zig` | SHB/IDB/EPB 编解码、options、大小端判断、资源上限、文件读写 |
| `lib/nz_net/src/lab.zig` | 固定种子场景、PCAPNG 分析、TCP 流重组、HTTP 查询、过滤导出、改写、回放 |
| `lib/nz_net/src/pkt/reasm.zig` | 既有 IPv4/IPv6 分片重组；新增显式缓存上限与待完成组计数 |
| `lib/nz_net/src/sdk.zig` | `sdk.deterministic` 公共 SDK 入口 |
| `src/cli/lab.zig` | `nz lab scenario|analyze|filter|replay`，全部参数走 `nz-arg` schema |
| `src/cli/contract.zig` | `nz.lab.*.v1` 机器契约常量 |

依赖方向：`nz lab` CLI → `nz_net.lab` → `nz_net.sys.pcapng` / `nz_net.pkt`；
库层不依赖 CLI，不访问真实网卡或外部网络。

## PCAPNG 契约

### 写入

- Section Header Block（`0x0A0D0D0A`）：major 1，minor 0，section length 未知
  （`0xFFFFFFFFFFFFFFFF`）；选项按固定顺序输出 `comment(1)`、`hardware(2)`、
  `os(3)`、`user_application(4)`。
- Interface Description Block（`0x00000001`）：固定 8 字节体 + options；按
  固定顺序输出 `comment(1)`、`if_name(2)`、`if_description(3)`、
  `if_tsresol(9)`（非默认 6 时）、`if_os(12)`。
- Enhanced Packet Block（`0x00000006`）：接口号、64 位时间戳、捕获长度、
  原始长度、4 字节对齐载荷与可选 `comment(1)`；支持 `original_length >
  captured_length` 表示 snaplen 截断。
- 所有整数按小端写出，所有块尾长度回填为块总长；同一输入和选项重复构造
  得到逐字节相同输出。

### 读取

- 按每个 SHB 的 byte-order magic（`0x1A2B3C4D`）识别小端/大端；验证块总长、
  4 字节对齐、尾部总长一致性、IDB 局部编号与 EPB 长度边界。
- 已知单值 option 重复出现时失败关闭；未知 option 校验长度后忽略。
- 非 SHB/IDB/EPB 的合法块按长度跳过。
- `Capture` 拥有输入副本；`Interface`/`Packet` 的字符串与字节切片引用该副本。
- `analyze`/`filter`/`replay` 输入同时识别经典 PCAP（`0xA1B2C3D4` /
  `0xA1B2CD34` 及其字节序对调），保留秒/微秒或秒/纳秒时间戳、snaplen、DLT
  与截断长度并规范化为固定小端 PCAPNG；所有输出仍为 PCAPNG。

### 时间戳与元数据

- `TimestampResolution.code` 原样保存 `if_tsresol`；默认 6 为微秒，场景使用 9
  纳秒；`toNanoseconds` 使用 `u128` 防溢出。
- 场景固定元数据：应用 `nz lab`、硬件 `nz deterministic lab`、OS `portable`、
  接口 `nz-lab0`、描述 `deterministic synthetic link`；不写入当前平台或墙钟。

## 确定性场景

默认 `.tcp_http` profile 的 `generateScenario` 构造一个完整
Ethernet/IPv4/TCP/HTTP 双向会话：

- 客户端 `10.10.0.2`、服务端 `10.10.0.1:8080`；客户端端口由种子确定性派生；
- 客户端初始序号位于 `0xFFFF_FFC0..0xFFFF_FFDF` 附近，请求跨越 32 位序号回绕；
- 三次握手；请求头/尾分段且尾段先于头段到达，形成 TCP 乱序；请求与响应
  尾段均做 IPv4 分片（每条 2 片）；
- 请求首段包含一份固定重传；`truncate>0` 将未分片数据段复制为
  `captured_length < original_length` 的截断副本并插在完整段前，由重传补全；
- `duplicate` 追加未分片数据副本；`delay_ms` 对选中数据帧增加时间戳延迟；
  `drop` 只移除纯 ACK 并拒绝超过可丢数量的请求；`reorder` 在握手后交换时间戳
  不同的相邻帧，模拟文件顺序乱序；
- 请求为 `GET /lab/items/42?view=full HTTP/1.1`，响应为 `HTTP/1.1 200 OK`、
  `application/json`，正文长度与 `Content-Length` 一致；
- 固定基准时间 `1_700_000_000_000_000_000 ns`；接口时间戳分辨率为纳秒；
- 输出可选 `sha256` 摘要用于跨平台 golden 断言。

默认 `ScenarioOptions`：`profile=tcp_http, seed=1, drop=1, delay_ms=25,
duplicate=1, reorder=1, truncate=1`。固定种子下生成顺序、PRNG 调用顺序和
PCAPNG 写出顺序完全确定。
CI 的 Linux/macOS 矩阵都断言 `seed=42` 默认场景为 2104 字节且 SHA-256 为
`1654d4ae06cc39543e3d9550d2ed01466cfd808616a2bd47ac5a5c8546a8c9ca`；
任一平台写出差异都会直接失败。

### Multicast profile

`.multicast` profile 生成固定 IGMPv3/IGMPv2 与 MLDv2/MLDv1 混合序列，复用
同一组故障参数截断、重复、延迟、丢弃冗余重传并交换相邻帧。`seed=42` 默认
参数输出固定为 9 帧、1,460 字节，SHA-256 为
`90bc1c92cb16211c9aea87a8d59b41b37d012875d1fb179a68a0573e7a704b58`。
完整基线、故障语义、限额与验收见
[m5-multicast-scenario.md](m5-multicast-scenario.md)。

`.multicast_lmq` profile 由路由器状态机生成 IGMPv3/MLDv2 General、
Group-Specific、Group-and-Source-Specific Query 及 LMQI/LMQC 重传，默认
`seed=42` 为 19 帧、2,964 字节，SHA-256 为
`b1cdd722de41bb31930b53603a112f09b36e551c1bbd1b478ec007bcc0b3aa9e`。
完整时间线、故障与 TShark 差分见 [m5-multicast-lmq.md](m5-multicast-lmq.md)。

## 分析与查询

### IP 重组

- 支持 Ethernet、RAW、RAW4、RAW6、PPP；按接口分别持有重组器。
- IPv4/IPv6 分片交给 `pkt.reasm`；完整包返回后进入 TCP 解析，未完成组计入
  `pending_ip_groups`，冲突组计入 `rejected_ip_fragments`。

### TCP 双向流

- 五元组按无序端点对归并，方向由首个无 ACK 的 SYN 确定客户端；无 SYN 时
  使用端点规范顺序。
- 每个方向独立锚定初始序号：有 SYN 时以其序号 +1 为基准；无 SYN 时取数据
  序号模差最小值作为基准。相对偏移使用 32 位回绕差值。
- 维护有序覆盖区间，保留已覆盖字节，统计未覆盖新字节；纯重复段计入
  `retransmissions`，部分重叠计入 `overlaps`，非期望偏移的新数据计入
  `out_of_order_segments`，未覆盖缺口计入 `missing_bytes`。
- 捕获的截断 TCP 段只贡献已有字节；后续重传补齐同一区间的剩余字节。
- 请求/响应流均无缺失时解析 HTTP：方法、URI、版本、Host、请求体、响应版本、
  状态码、原因、Content-Type、声明/实际正文长度与完整标志；否则 `http=null`。
- 输出请求/响应字节数与 SHA-256 摘要。

### 过滤导出与改写

- 条件 `host`（客户端或服务端 IP）、`port`、`method`、`status` 取合取；无
  匹配流时仍输出包含原 section/interface 元数据的合法空 PCAPNG。
- 根据首片 TCP 头建立 IPv4/IPv6 分片键 → 是否选中的映射，再按原顺序保留
  选中流的所有分片、重传、重复与截断帧；时间戳、注释与原始长度不变。
- `ttl` 改写 IPv4 TTL 或 IPv6 hop-limit 并重算 IPv4 头校验和；允许截断帧
  仅改头字段。
- `tcp_window` 改写 TCP window 并重算 IPv4/IPv6 伪头 TCP 校验和；要求报文
  完整捕获且未 IP 分片，否则失败关闭，避免生成不可验证的跨分片校验和。

### DHCPv6 事务分析

- 识别 IPv6/UDP 源或目的端口 546/547 的 DHCPv6 报文；IP 分片先复用 M4 的
  IPv6 重组器。
- 客户端发起消息按 `server` 角色校验，服务端响应按 `client` 校验，Relay
  包装按 `relay` 校验；未知消息类型计为 invalid。
- 按 `(transaction_id, client IPv6)` 聚合事务，输出请求/响应类型、消息数、
  有效/无效数、客户端重复发送的重传数、Advertise/Reply/Rapid Commit/Status
  Code 和首末帧/时间戳；Relay 单独计数。
- 新增 `dhcp6_messages`、`dhcp6_valid_messages`、`dhcp6_invalid_messages`、
  `dhcp6_relay_messages`、`dhcp6_exchange_count`、`dhcp6_retransmissions` 指标与
  `dhcp6_exchanges` 数组。

### IGMP/MLD 组播分析

- 识别 IPv4 Protocol=2 的 IGMPv1/v2/v3 报文，以及 IPv6 Next Header=58 且
  ICMPv6 Type 为 130/131/132/143 的 MLDv1/v2 报文；IP 分片先复用 M4 重组器。
- IGMP 校验完整消息校验和，MLD 使用 IPv6 首部上下文校验 ICMPv6 伪头校验和；
  解码失败或校验和失败计入对应协议的 invalid 指标。
- 按 `(protocol, family, group)` 聚合查询、报告记录、当前/变化记录、源条目、
  无效消息、重传、兼容版本、最近 Querier 与首末帧/时间戳。General Query
  分别归入 `224.0.0.1` 与 `ff02::1`；多记录报告按记录更新多个组，但全局报告
  指标只计一条消息。
- 校验和有效的已识别消息按 `SHA-256(protocol || source-IP || payload)`
  识别重复发送；首次之后计为重传，并累加到该消息涉及的组摘要。
- 新增 IGMP/MLD 消息、Query、Report、legacy、invalid、retransmission 指标与
  `multicast_group_count`、`multicast_groups` 数组；组和指纹表分别受
  `max_multicast_groups` 与 `max_multicast_fingerprints` 限制并在超限时失败关闭。
  详细契约见 [m5-multicast-lab.md](m5-multicast-lab.md)。

### 组播跨边界路径诊断

- 对多接口抓包中的组播数据报文建立证据路径：按
  `SHA-256(version || upper-protocol || source || group || upper-payload)`
  跨接口关联，同一接口重复观测不增加 hop；IGMP/MLD 链路控制报文不跨路由器
  转发，不作为路径数据参与关联。
- Hops 按时间和原始帧序号排序，记录接口、TTL/hop-limit、源/目的 MAC 与该接口
  是否存在校验和有效的 IGMP/MLD 报告证据。
- 相邻 hops 分类为 `routed`（TTL 减 1 且源 MAC 改变或不可比较）、`bridged`
  （TTL 不变且源 MAC 不变或不可比较）或 `inconsistent`（其他证据组合）。
- 输出只包含跨至少 2 个接口的 `multicast_paths`，并提供路径数、三类边界数、
  缺失成员证据 hop 数等指标；`max_multicast_paths` 默认 4,096，超限失败关闭。
- `ScenarioProfile.multicast_boundary` 生成 `lan0`/`wan0` 双接口确定性场景；
  详细契约见 [m5-multicast-paths.md](m5-multicast-paths.md)。

## 时间轴回放

- `lab.timeline` 按纳秒时间戳升序排序，时间戳相同按原始帧索引稳定排序。
- 每帧摘要包含原始索引、时间戳、捕获/原始长度、截断标记、接口号、DLT、
  IP 版本/地址、协议号；可见 TCP 头时附端口、序号、确认号、标志与载荷长度；
  可见 UDP 头时附端口与载荷长度，DHCPv6 帧另附消息类型、transaction-id、
  角色化校验结果与 error/warning 数；IGMP/MLD 帧附协议、类型、版本、查询/
  报告类别、`specific`、最大响应时间、S flag、组、记录/源数量、legacy 与
  校验和状态。
- CLI 支持人类可读、单个 JSON（`nz.lab.replay.v1`）与 NDJSON（每帧一条
  `type="packet"` 事件）。

## 资源上限

默认值集中定义于 `lab.Limits`，CLI 对应参数可覆盖：

| 上限 | 默认值 | CLI | 行为 |
|---|---:|---|---|
| 捕获总字节 | 64 MiB | `--max-bytes` | 解码/读取前拒绝 |
| 帧数 | 1,000,000 | `--max-frames` | PCAPNG 解码、分析、回放拒绝 |
| 单帧字节 | 16 MiB | `--max-frame-bytes` | 单包写入/解码/分析拒绝 |
| options 总字节 | 1 MiB | —（库） | 所有 SHB/IDB/EPB options 累计 |
| section / interface | 64 / 256 | —（库） | 解码/构造拒绝 |
| 流数量 | 1024 | `--max-flows` | 新流出现时拒绝 |
| DHCPv6 事务数量 | 1024 | —（库） | 新事务出现时拒绝 |
| 组播组摘要数量 | 4,096 | —（库） | 新组出现时拒绝 |
| 组播消息指纹数量 | 65,536 | —（库） | 新指纹出现时拒绝 |
| 组播路径数量 | 4,096 | —（库） | 新路径出现时拒绝 |
| 单方向流字节 | 4 MiB | `--max-flow-bytes` | TCP 重组拒绝 |
| IP 分组 / 单组分片 | 4096 / 128 | —（库） | 重组器拒绝 |
| IP 分片缓存 | 16 MiB | `--max-cache-bytes` | 重组器拒绝 |

所有超限路径返回 `err.Error.InvalidParameter`；CLI 映射为
`invalid_pcapng`/`invalid_arguments` 结构化错误，不静默截断。

## CLI 与机器契约

### 子命令

```bash
nz lab scenario --output out.pcapng \
  [--profile tcp-http|multicast|multicast-boundary|multicast-lmq] \
  [--seed 42] [--json]
nz lab analyze  --input out.pcapng [--json]
nz lab filter   --input out.pcapng --output filtered.pcapng \
  [--host IP] [--port N] [--method M] [--status N] \
  [--multicast-protocol igmp|mld] [--multicast-group IP] \
  [--set-ttl N] [--set-window N] [--json]
nz lab replay   --input out.pcapng [--json|--ndjson]
```

- 所有参数由 `nz-arg` schema 解析；`--help` 返回 0 并列出 schema 选项。
- 参数语法错误退出码 2，运行/格式/限额错误退出码 1。
- 上限参数：`--max-frames`、`--max-frame-bytes`、`--max-flows`、
  `--max-flow-bytes`、`--max-cache-bytes`、`--max-bytes`。

### 机器契约

- `nz.lab.scenario.v1`：输出路径、种子、profile、帧数、字节数、SHA-256 与
  故障注入计数；`tcp-http` 带客户端/服务端地址端口，`multicast` 带固定参与者
  与 IGMP/MLD 组数摘要，`multicast-boundary` 另带 `boundary_paths`，
  `multicast-lmq` 另带 `specific_queries`。
- `nz.lab.analysis.v1`：全局指标、流数组、双向握手与 HTTP 查询字段、
  DHCPv6 事务数组、IGMP/MLD 组摘要数组与跨接口组播证据路径。
- `nz.lab.filter.v1`：输入/输出路径、匹配流数、匹配组数、写入/总帧数、输出
  字节数。
- `nz.lab.replay.v1`：单对象 `data.packets` 或 NDJSON 逐帧 `type="packet"`；
  DHCPv6 帧带 `dhcp6` 对象，IGMP/MLD 帧带 `multicast` 对象（其它帧为
  `null`）。
- 错误统一为 `nz.error.v1`（与既有 CLI/API 信封一致）。

## 互操作验证

CI 不依赖 tshark。本机使用完整路径交叉验证：

```bash
tshark -r out.pcapng -T fields \
  -e frame.number -e frame.len -e frame.cap_len \
  -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
  -e tcp.seq_raw -e tcp.len -e http.response.code
tshark -r out.pcapng -T fields \
  -e frame.interface_name -e frame.interface_description
tshark -r out.pcapng -F pcap -w out.pcap
nz lab analyze --input out.pcap --json
```

已确认：

- tshark 可读取生成的 PCAPNG，接口元数据为 `nz-lab0` /
  `deterministic synthetic link`；
- IP 地址、TCP 端口、原始序号、捕获/线上长度与 `nz lab analyze`/`replay`
  输出一致；
- 响应被 HTTP 解析为状态码 `200`，`tcp.reassembled.length=131` 与分析的
  `response_bytes=131` 一致；
- tshark 导出的经典 PCAP 可被 `nz lab analyze` 直接导入，仍得到
  `handshake_complete=true`、`method=GET`、`status_code=200` 与
  `missing_bytes=0`；
- 请求段因乱序、截断和重叠属于刻意的故障场景，tshark 的 HTTP 请求字段可能
  不显示；响应状态、长度、IP/TCP 与接口元数据作为跨实现关键字段核对。

## 验收

- [x] `pcapng_roundtrip_metadata_limits_and_deterministic_bytes`
- [x] `pcapng_big_endian_decode_unknown_blocks_and_truncated_lengths`
- [x] `pcapng_resource_limits_and_malformed_options_fail_closed`
- [x] `pcapng_builder_enforces_write_limits`
- [x] `pcapng_multisection_byte_order_switch`
- [x] `m4_scenario_deterministic_and_bidirectional_analysis`
- [x] `m4_filter_export_rewrite_and_resource_limits`
- [x] `m4_multisection_filter_preserves_sections`
- [x] `m4_timeline_replay_monotonic_and_protocol_queries`
- [x] `m4_ipv6_fragmented_tcp_stream_analysis`
- [x] `m4_classic_pcap_input_analysis_filter_and_replay_reader`
- [x] `m4_cli_lab_scenario_analyze_filter_and_replay`
- [x] `m4_cli_lab_help_and_structured_errors`
- [x] `m4_nz_net_sdk_deterministic_lab`
- [x] `m4_dhcp6_analysis_exchanges_retransmissions_and_replay_fields`
- [x] `m5_cli_lab_dhcp6_analyze_and_replay`
- [x] `m4_multicast_analysis_replay_and_filter`
- [x] `m5_cli_lab_multicast_analyze_filter_and_replay`
- [x] `m5_multicast_scenario_deterministic_faults_and_analysis`
- [x] `m5_cli_lab_multicast_scenario_analyze_and_replay`
- [x] `m5_multicast_boundary_paths_and_scenario`
- [x] `m5_cli_lab_multicast_boundary_scenario_and_paths`
- [x] `m5_multicast_lmq_scenario_deterministic_and_replay`
- [x] `m5_cli_lab_multicast_lmq_scenario_analyze_and_replay`

## 验收命令

```bash
zig fmt --check src lib build.zig build.zig.zon
zig build
zig build test
zig build test -Denable-deferred-tools=true
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
python3 scripts/audit_structure.py --check
python3 scripts/audit_alignment.py --check
python3 scripts/gen_modern_disposition.py --check
pre-commit run --all-files
```

## 非范围

- 不实现完整 PCAPNG 块集（仅 SHB/IDB/EPB；其它合法块跳过）。
- 不实现完整 Wireshark dissector 集、真实抓包驱动或 libpcap 替代；实时抓包与
  BPF 仍属既有 `net/sniff` 与平台后端。
- 不实现 TCP 拥塞控制/窗口流控，只做离线字节流、序号与协议字段分析。
- 组播分析不实现 SSM-aware 策略、跨边界路径拓扑推导或真实网卡收发。
- 不实现 HTTP/2、QUIC、TLS 等 M5 协议。
