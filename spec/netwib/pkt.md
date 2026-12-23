# 库能力 spec

- 模块：pkt（分层编解码）
- 对照：`netwib-doc_html/netwib/pkt.html` + `pkt/*.h`
- 状态：implemented（Eth+IPv4+UDP + ARP/RARP + IPv4 options + TCP 头/options + ICMPv4 上游 11 种实现类型 + ICMPv6 11 种类型与 5 种 ND options + IPv6 固定头/扩展链/五类扩展头/分片 + conv 八类 DLT 与 IPv4/IPv6/ARP/RARP/IPX 转换 + checksum + IPv4/IPv6 重组与 TCP 序号重排 + layer/packet 统一链路/IP/传输封装）

## 能力

对字节缓冲做分层构造与解码（工具 spoof/sniff/record 共用，禁止每工具一套）。

层：

- Link：至少 Ethernet（src/dst/type）；其它 DLT 能当不透明载荷或后续扩展
- IPv4：tos、id、标志、片偏移、ttl、protocol、src/dst、options；ihl/totlen/checksum 默认自动
- IPv4 options：END、NOOP、RR、Timestamp（TS/IPTS/IPPTS）与 LSRR/SSRR 类型化编解码；Security/Stream 按上游保持未实现
- IPv6：traffic class、flow label、next header、hop limit、src/dst、extensions；payload length 默认自动
- ARP/RARP：op 与各方 Eth/IP
- UDP：sport/dport/len/checksum（默认自动，含伪头）
- TCP：端口、seq/ack、标志、window、urgent、options、doff/checksum 默认自动；options 支持 END、NOOP、MSS、Window Scale、SACK Permitted/SACK、Echo、Timestamp 与 CC 类型化编解码
- ICMPv4 / ICMPv6（含 Neighbor Solicitation/Advertisement 等邻居报文）
- Neighbor Discovery options：source/destination link-layer address、prefix
  information、redirected header、MTU；可整段迭代解析，畸形长度与未知类型
  显式失败

另：

- **layer / packet**：按 DLT 从链路或 IP 起解。组包时自动填：以太网 type、IP protocol、IPv4 ihl/totlen/checksum、IPv6 payload length、UDP len/checksum、TCP doff/checksum、ICMP checksum。
- **conv**：DLT 之间转换（工具 16）。支持 ether、raw/raw4/raw6、null、loop、ppp 与 linux-sll；PPP 使用上游 4 字节头（IP4=`0x0021`、IP6=`0x0057`、IPX=`0x002b`，fillblank 时 address/control 为零）。载荷协议覆盖 IPv4/IPv6/ARP/RARP/IPX；从无 MAC 的 ARP/RARP 载荷转 Ethernet/SLL 时，按 sender/target hardware 与 broadcast 规则补源/目的地址，无法推断时填零。缺字段策略对照 `newfield`：blank（不填）/ fill（计算）/ fillblank（能算则算，否则空白）；默认 fillblank。
- **ipfrag**：IPv4/IPv6 **分片**均已实现（对照 `ipfrag.h`）。片载荷大小向上取整到 8 字节；IPv4 首片可因 options 更大，IPv6 在 Hop-by-Hop / Destination / Routing 不可分片链后插入 Fragment 头；0 表示不限制。**重组**在对照库不在 `ipfrag` 里，但工具 7 `--ipreas` 与工具 18 需要，放进本 spec 以免每工具一套；当前重组覆盖 IPv4/IPv6，缺片丢弃，冲突重叠拒绝整组，IPv6 原子分片规范化后交付。

校验和策略见 `nz-packet-codec`：未指定高级字段则算；指定则字面写入（不必先组包再改字节）。`ip4-id`、TCP seq 未指定则随机（随机可注入 RNG 以便测）。

IPv4 options / IPv6 ext / TCP options：长度须 4 字节对齐；IPv4/TCP option 块过大归参数错误。

## Zig 形状

每层一个结构 + `encode`/`decode`；IPv4/TCP 选项分别由 `pkt/ip4opt.zig`、
`pkt/tcpopt.zig` 提供 `Option` 联合与单步解码；packet 是有序层或枚举树。
输入输出 `[]const u8` / `ByteBuffer`。禁止 `netwib_*`。本闸不加入 pcap 依赖。
## 非目标

- 不是 Wireshark 式协议树；DNS/DHCP 等「extended」解码可后置到 shw/应用 spec
- ICMPv4 只覆盖上游 `pkt/icmp4.c` 实际实现的 11 种类型；上游枚举中标注 `NI` 的其余码点不作为复刻缺口
- IPv6 Hop-by-Hop/Destination options 保持上游不透明字节，不解析 option 类型树
- 不把 TCP 字节流拼装当作 netwib 复刻能力；上游只提供序号重排，完整应用流重组不属于本 spec
- 不在本 spec 做 IO（sniff/spoof）
- 不对公网发包

## 验收

本任务（最小 Eth+IPv4+UDP）已覆盖：

- [x] `eth_ip4_udp_roundtrip`：最小 Ethernet+IPv4+UDP 编解码字节一致（自动 checksum）
- [x] `ipv4_literal_checksum_not_recomputed`：用户给定 checksum 则输出中保持该值
- [x] `ipv4_options_and_flags_roundtrip`：reserved/DF/MF、片偏移与 options 往返；
  显式 IHL > 15 与未对齐 options 拒绝
- [x] `udp_literal_length_preserves_payload`：字面 UDP length/checksum 不改写载荷

ARP/RARP（Ethernet/IPv4 形态，2026-12-08）已覆盖：

- [x] `arp_roundtrip`：request 编解码往返一致
- [x] `arp_known_vector_request`：28 字节线格式与已知向量逐字节一致
- [x] `arp_netwib_vector`：官方 netwibtest_pkt_arphdr 向量（2026-12-08 搬运）
- [x] `arp_decode_rejects_truncated_and_foreign`：截断或非 Ethernet/IPv4 形态拒绝
- [x] `arp_rarp_op_fields`：RARP 操作码 3/4 与四方地址编解码往返一致
- [x] `ipv4_netwib_literal_vector`：官方 netwibtest_pkt_iphdr 字面头向量（2026-12-08 搬运）
- [x] `udp_netwib_vector`：官方 netwibtest_pkt_udphdr 字面头向量（2026-12-08 搬运）

IPv6 固定头（2026-12-09，sniff 族用）已覆盖：

- [x] `ipv6_roundtrip`：固定头 + 载荷往返
- [x] `ipv6_netwib_vector`：官方 netwibtest_pkt_iphdr IPv6 向量逐字节一致
- [x] `ipv6_decode_rejects_truncated_and_bad_version`：截断/版本非 6/声明超长拒绝

IPv6 扩展链首期（工具 141/145 用）已覆盖：

- [x] `ipv6_extension_scan_and_upper_protocol`：遍历 0/43/44/51/60
  扩展头并改写链末上层协议
- [x] `ipv6_extension_scan_rejects_truncated_and_unknown_chain`：截断与
  无法识别链拒绝，避免旧 C 实现的无有效偏移越界写
- [x] `udp_encode_ipv6_pseudo_checksum`：IPv6 伪头、UDP 段长度与自动
  校验和

IPv6 扩展头类型化编解码与展示（`pkt/ip6ext.zig`，2026-12-10）已覆盖：

- [x] `ipv6_ext_all_header_types_roundtrip`：Hop-by-Hop、Destination、Routing、Fragment、AH 五类全字段往返
- [x] `ipv6_ext_chain_iterator_and_array_display`：链迭代与五类 array 展示字段
- [x] `ipv6_ext_iterator_stops_after_nonzero_fragment`：非零 Fragment offset 后停止解析 fragmentable 区
- [x] `ipv6_ext_rejects_malformed_headers`：未知协议、空/零长度与未对齐 Routing/AH 拒绝

TCP 头编解码（工具 8 / 36 / 142 / 146 用）已覆盖：

- [x] `tcp_decode_ports_and_flags`：端口与 SYN/ACK 等标志位（含 CWR/ECE）
- [x] `tcp_netwib_vector`：官方 netwibtest_pkt_tcphdr 向量（2026-12-09 搬运）
- [x] `tcp_decode_rejects_truncated_and_bad_offset`：截断/非法数据偏移拒绝
- [x] `tcp_syn_flags`：只置 SYN 时编码标志位正确
- [x] `tcp_encode_options_checksum_and_literal_fields`：options、伪头校验和与
  字面 doff/checksum 生效
- [x] `tcp_encode_ipv6_pseudo_checksum`：IPv6 伪头、TCP 段长自动 checksum
  与字面 doff/checksum
- [x] `tcp_encode_rejects_bad_options_and_offset`：未对齐 options 与 doff > 15 拒绝
- [x] `ethernet_netwib_vector`：官方 netwibtest_pkt_linkhdr 向量（2026-12-09 搬运）

ICMPv4（工具 37 用，C 已实现类型子集）已覆盖：

- [x] `icmp4_echo_defaults_and_checksum`：Echo 默认体与自动 checksum
- [x] `icmp4_timestamp_and_literal_checksum`：Timestamp 20 字节体与字面 checksum
- [x] `icmp4_rejects_unsupported_type_and_truncated`：未实现类型与截断拒绝

ICMPv6（工具 143/147 用）已覆盖：

- [x] `icmp6_echo_defaults_and_checksum`：Echo Request 随机 id/seq 与
  IPv6 伪头 checksum
- [x] `icmp6_all_supported_defaults`：netwib 11 种类型的默认 code、
  默认体长度与 checksum
- [x] `icmp6_neighbor_solicit_decode`：识别邻居请求并解出 target
- [x] `icmp6_message_bodies_roundtrip`：错误包、Echo、RS/RA、NS/NA、
  Redirect 的全部消息体字段与原始 options 往返
- [x] `icmp6_rejects_unsupported_and_truncated`：未支持类型与截断拒绝

ICMPv6 Neighbor Discovery options（`pkt/icmp6nd.zig`，2026-12-10）已覆盖：

- [x] `icmp6nd_init_defaults`：5 种选项默认值、类型/长度字节与全零载荷
- [x] `icmp6nd_all_five_options_roundtrip`：link、prefix、redirect、MTU 全字段往返
- [x] `icmp6nd_iterator_and_redirect_truncation`：连续迭代三条选项，redirect 坏包按 8 字节单元裁剪
- [x] `icmp6nd_rejects_malformed_options`：截断、零长度、错误固定长度与未知类型拒绝

后续分期：

- [x] `conv_ether_to_raw_strips_l2`：ether→raw 去掉以太网头
- [x] `conv_raw_to_ether_fillblank`：raw→ether 自动填 EtherType，地址位填零
- [x] `conv_ether_to_null_loop_linuxsll_vectors`：ether→null/loop/linux-sll 的官方头向量与空白地址填充
- [x] `conv_linuxsll_broadcast_to_ether_addresses`：linux-sll 广播目的与源地址映射到 Ethernet
- [x] `conv_null_loop_host_order_and_ip_family`：NULL 主机字节序回退、LOOP 地址族与 IPv4/IPv6 映射
- [x] `conv_known_dlt_matrix_roundtrip`：五种已支持 DLT 全组合往返
- [x] `conv_new_dlt_rejects_malformed`：截断、未知地址族与 ARP 等非 IPv4/IPv6 载荷拒绝
- [x] `ipfrag_reassemble_non_raw_dlt_passthrough`：重组器不把新增 DLT 误当 raw 输入
- [x] `ipfrag_split_rounds_to_8`：请求片大小 1 时按 8 字节片切
- [x] `ipfrag_reassemble_two_frags`：两片能拼回；缺片时行为有文档（丢或错误）
- [x] `ipfrag_ipv6_split_rounds_to_8`：IPv6 Fragment 头、8 字节粒度、offset/MF 与同一 identification
- [x] `ipfrag_ipv6_unfragmentable_extensions_and_fragment_id`：Routing 后插入 Fragment 头，扩展链前缀保留且分片数据正确
- [x] `ipfrag_ipv6_rejects_existing_fragment`：已含 Fragment 头的输入显式拒绝
- [x] `ipfrag_reassemble_ipv6_fragments`：乱序 IPv6 分片重组成原始上层报文
- [x] `ipfrag_reassemble_ipv6_unfragmentable_extensions`：恢复不可分片扩展链 Next Header 并移除 Fragment 头

## conv 首期（2026-12-16）

- 新增 `pkt/conv.zig`；当前只支持 `ether <-> raw`，采用 `fillblank` 语义：
  从 IP 版本推断 EtherType，无法获得的 Ethernet 地址字段填零。
- 相同 DLT 返回原包拷贝；ARP/非 IP 载荷和未实现的 DLT 组合显式失败。
- 该库切片供工具 16 `record-convert` 使用，后续可在此扩展其它 DLT。

## conv DLT 扩展

- `Dlt` 扩展为 `ether`、`raw`、`null`、`loop`、`linux_sll`；跨 DLT 转换统一
  先解码为公共 IP 协议与可选 Ethernet 地址，再按 `fillblank` 构造目标头。
- `null` 支持 4 字节主机字节序地址族并回退到 canonical EtherType；`loop`
  按 4 字节网络序解析地址族；`linux_sll` 实现 16 字节头、Ethernet 地址复制
  与广播前导映射。无法获得的目标地址位填零，非 IPv4/IPv6 载荷显式拒绝。
- `pkt/reasm.zig` 在 `.ether`/`.raw`/`.raw4`/`.raw6`/`.ppp` 下解析；
  `.null`/`.loop`/`.linux_sll` 的非 IP 固定头输入保持 `passthrough`。

## conv PPP 与 typed raw DLT（2026-12-10）

- `conv.Dlt` 补齐上游 `conv.c` 支持的 `raw4`、`raw6`、`ppp`：`raw4`/`raw6`
  强制 IP 版本匹配；PPP 解码 IP4=`0x0021`、IP6=`0x0057`，编码时按
  fillblank 写 zero address/control；源/目的以太网地址继续为零填充。
- `reasm.IpReassembler` 与 `TcpReorderer` 识别 typed raw 和 PPP；PPP
  分片重组保留首片 PPP 头，再恢复重组后的 IP 报文。
- `dlt_compat` 将 `ppp` 从 opaque 提升为实际转换类别，工具 16 可通过
  `--input-dlt/--output-dlt ppp` 与 ether/raw/null/loop/linux-sll 互转；
  工具 18 的 PPP 输入可进入 IP 重组/TCP 重排。
- [x] `conv_ppp_and_typed_raw_dlts`
- [x] `ipfrag_reassemble_typed_raw_and_ppp_dlts`

## conv ARP/RARP/IPX（2026-12-10）

- `conv` 载荷协议从 IPv4/IPv6 扩展到 ARP、RARP 与 IPX；EtherType 分别为
  `0x0806`/`0x8035`/`0x8137`，PPP 可承载 IPX `0x002b`。
- 从 null/loop 等无 MAC 头转换到 Ethernet/Linux SLL 时，ARP/RARP 请求使用
  广播目的地址，应答使用 target hardware，源地址使用 sender hardware；
  载荷不可解析时继续按 fillblank 填零。
- [x] `conv_arp_rarp_ipx_payload_and_address_inference`

## checksum 重算首期（2026-12-16）

- 新增 `pkt/checksum.zig`；重算 IPv4 头校验和，以及 IPv4/IPv6 直连
  UDP/TCP/ICMP/ICMPv6 校验和，IPv4 分片只更新 IP 头。
- 工具 11 的伪头校验和计算改为复用库函数，工具 17 使用同一实现校验和重算。
- 无法解析、分片或未支持的 IPv6 扩展头由工具 17 原样拷贝，不丢包。
- [x] `checksum_recompute_ipv4_udp_fixes_ip_and_udp`
- [x] `checksum_recompute_ipv6_udp`

## 重组与 TCP 重排首期（2026-12-16）

- 新增 `pkt/reasm.zig`：IPv4 分片按（源/目的/协议/id）分组；完整时按
  首片头部重建 IP 头并重算校验和，缺片或未覆盖完整区间时丢弃。
- `reorderTcpPackets` 按同五元组 TCP 序号重排原有记录槽位，不创建字节流；
  序号按数值升序，暂不处理回绕窗口。
- `IpReassembler`（兼容别名 `Ipv4Reassembler`）同时重组 IPv4 与 IPv6：
  IPv6 按（源/目的/Fragment Next Header/32 位 id）分组，乱序拼接后恢复
  不可分片扩展链末端 Next Header、移除 Fragment 头并保留首片 IPv6 头字段。
- `ipfrag.split` 与重组现均覆盖 IPv4/IPv6；重叠冲突策略与 IPv6 原子分片
  规范化见下一节。完整 TCP 字节流重组按非目标处理。

## 流式 TCP 重排器（2026-12-10）

- 新增 `TcpReorderer`：按 TCP 五元组维护期望序号；首包交付并建立基准；
  `push` 返回 `passthrough` / `deliver` / `pending` / `dropped`，乱序但落在
  100000 窗口内的包复制缓存，窗口外旧包和重复包丢弃。
- `popPending` 按当前期望序号连续弹出缓存；`hasPending` 供上游读过滤器在
  `ended()` 中判断是否仍有可交付包。SYN/FIN 在载荷长度外额外占 1 个序号，
  序号加法和窗口判断均按 `u32` 回绕；30 秒未按序交付的流在后续 `push`
  时清理，`deinit` 释放所有剩余缓存。
- TCP 解析同时覆盖 IPv4、IPv6 固定头及 IPv6 扩展链；含 Fragment 头或非 TCP
  的输入不参与重排。`reorderTcpPackets` 与新流式重排共用该解析。
- [x] `sniff_tcp_reorder_filter`：乱序缓存、连续弹出与重复包丢弃
- [x] `sniff_tcp_reorder_syn_and_wrap`：SYN 占号与 `0xffffffff -> 0` 回绕
- [x] `sniff_ip_reasm_tcp_reorder_stack`：IP 重组输出可继续送入 TCP 重排

## IPv4 分片首期

- 新增 `pkt/ipfrag.zig`：按载荷上限或含头总长上限拆分 IPv4 报文；
  载荷上限向上取整到 8 字节，无需分片时返回原始报文拷贝。
- 首片保留完整 IPv4 options；后续片只复制 RFC 791 可复制选项，并在长度
  未对齐时补一个 END。各片重建头长度、总长与 IP 校验和。
- 总长上限无法容纳 IP 头或分片粒度为 0 时返回 `InvalidParameter`；
  IPv6 保留不可分片扩展前缀，在 Routing 后插入 8 字节 Fragment 头并
  为全部分片复用同一确定性 identification；已含 Fragment 头时拒绝。
- `ipfrag_split_rounds_to_8`、`ipfrag_total_size_limit_and_no_fragment_passthrough`、
  `ipfrag_copies_only_fragmentable_options` 与
  `ipfrag_rejects_impossible_limit_and_ipv6` 覆盖首期契约；
  `ipfrag_ipv6_split_rounds_to_8`、
  `ipfrag_ipv6_unfragmentable_extensions_and_fragment_id` 与
  `ipfrag_ipv6_rejects_existing_fragment` 覆盖 IPv6 分片。

## 重组冲突与 IPv6 原子分片（2026-12-10）

- `IpReassembler.push` 的 `FeedResult` 增加 `rejected`：同一分片组中任意
  重叠区域字节不一致、同范围 MF 不一致或 IPv6 不可分片前缀元数据不一致时，
  释放整组缓存并丢弃当前片；完全相同的重复片幂等忽略，不重复占内存。
- IPv6 Fragment 头 `offset=0, M=0` 视为原子分片：重组入口移除 8 字节
  Fragment 头，恢复不可分片扩展链的 Next Header（无扩展链时恢复基础头
  Next Header），并按输入 DLT 保留 Ethernet/PPP 链路头。
- `sniff.ReadFilters` 与工具 18 将 `rejected` 当作丢弃继续处理后续记录，
  不终止读取循环。
- [x] `ipfrag_reassemble_overlap_policy`
- [x] `ipfrag_reassemble_normalizes_ipv6_atomic_fragments`

## IPv4 options（2026-12-10）

- 新增 `pkt/ip4opt.zig`（导出于 `nz_net.pkt.ip4opt`）：END、NOOP、
  Record Route、Timestamp、LSRR、SSRR 的类型化编码与单步解码；解码返回
  `option` 与 `consumed`，调用方可沿 IPv4 options 区迭代。
- 长度、pointer、槽位数量、Timestamp 三种 flag 与 overflow 均做边界校验；
  `security`/`stream` 和未知类型显式返回 `NotImplemented`，不静默降级。
- [x] `ip4opt_end_noop_and_defaults`
- [x] `ip4opt_record_route_vector_and_roundtrip`
- [x] `ip4opt_source_route_vectors_and_roundtrip`
- [x] `ip4opt_timestamp_all_flags_roundtrip`
- [x] `ip4opt_rejects_invalid_and_truncated_options`

## layer / packet 统一封装（2026-12-10）

- 新增 `pkt/layer.zig`：`LinkHeader` 统一 encoding 与按 DLT 解码 ether、raw/raw4/raw6、null、loop、ppp、linux-sll；`decodeTransport` / `encodeTransport` 复用现有 UDP、TCP、ICMPv4、ICMPv6 codec，并按 IPv4/IPv6 伪头自动计算校验和。
- 新增 `pkt/packet.zig`：`Packet` 组合 `LinkHeader`、`NetworkLayer`（IPv4/IPv6/ARP）与 `TransportHeader`；编码自动填 EtherType、IP protocol/Next Header、IPv4 IHL/总长/校验和、IPv6 扩展链末 Next Header；解码支持从链路或 raw IP 起解，未知传输协议保留原始载荷，IPv6 扩展链按 `ip6ext` 语义保留。
- ICMPv4 类型收口：上游 `pkt/icmp4.c` 实际实现 0/3/4/5/8/11/12/13/14/15/16 共 11 种类型，`nz` 的 `Icmp4Type` 与之逐一对应；其余码点在上游明确标注 `NI`，不再列为缺口。
- [x] `layer_link_dlts_roundtrip`
- [x] `layer_unknown_link_protocol_is_preserved`
- [x] `packet_eth_ipv4_udp_autofill_and_decode`
- [x] `packet_raw_ipv6_tcp_with_extension`
- [x] `packet_ipv4_icmp4_and_ipv6_icmp6`
- [x] `packet_link_arp_infers_type_and_decodes`
- [x] `packet_unknown_transport_preserves_payload`
- [x] `packet_rejects_mismatched_transport_and_truncated_input`

## TCP options（2026-12-10）

- 新增 `pkt/tcpopt.zig`（导出于 `nz_net.pkt.tcpopt`）：END、NOOP、MSS、
  Window Scale、SACK Permitted、SACK（最多 4 block）、Echo Request/Reply、
  Timestamp、CC/CCNEW/CCECHO 的类型化编码与单步解码。
- `initDefault` 对齐上游默认值：Window Scale 为 1，Echo Request 通过可注入
  `random.nextU16()` 生成 `1..65535`；解码严格校验固定长度、option 最大
  40 字节、SACK 块对齐与上限。
- [x] `tcpopt_defaults_and_echo_request_random`
- [x] `tcpopt_fixed_vectors_and_roundtrip`
- [x] `tcpopt_sack_blocks_and_roundtrip`
- [x] `tcpopt_rejects_invalid_and_truncated_options`

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：ICMPv4/ICMPv6 均覆盖 netwib 实际实现的
11 种报文，ICMPv6 另覆盖 5 种 Neighbor Discovery options；IPv4/IPv6 重组
允许缺片丢弃、拒绝冲突重叠并规范化 IPv6 原子分片；ARP 仅 Ethernet/IPv4
形态（其它 htype/ptype 显式拒绝）；`layer`/`packet` 已覆盖当前八类 DLT 与
IPv4/IPv6/ARP 组合，未列入的上游 `NI` ICMP 码点、IPv6 扩展内 option 语义、
完整 TCP 流重组与稀有 DLT 明确为非目标。

## 依赖

[err.md](err.md)、[dat.md](dat.md)（checksum 与 mixed 载荷）、[net-addr.md](net-addr.md)
