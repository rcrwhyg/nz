# netwibtest 对照矩阵

- 来源：`netw-ib-ox-ag-5.39.0/test/netwib/src/`（只读对照，不进 git；约 120 文件、2.6 万行）
- 原版运行：`./netwibtest 0 0 Ka`（快测）/ `./netwibtest 0`（全测）
- 既定决策（`doc/gaps.md`）：分批整理成本表，**随模块实现进度提取**；不一次性移植 C 测试框架。
- 本表是「官方用例 → nz 测试」的唯一对照；每实现一个库模块追加对应行。

状态图例：

- ✅ 已覆盖：官方用例语义已由同名/等价 Zig 测试承担，已知向量已搬
- ⚠️ 子集：API 形状不同，覆盖官方语义子集；差异写在说明列
- ⏳ 未实现：对应模块尚未实现，暂不提取（随 spec 进度）

## dat

| 原版用例 | nz 模块 / 测试 | 状态 | 说明 |
|----------|----------------|------|------|
| `dat_buf.c` | `dat/buffer.zig`：`buf_roundtrip_bytes`、`buffer_from_slice_constructor` | ✅ | 只保留 ByteBuffer 最小 API |
| `dat_checksum.c` | `dat/checksum.zig`：`checksum_*`、`checksum_netwib_vectors` | ✅ | 官方 5 条向量已搬（见下） |
| `dat_bufenc.c` | `dat/encode.zig`：`encode_*`（14 条） | ⚠️ | wrap 折行为基础实现（列宽 76）；含 `base64_wrap` 54 字节分块与 C dump 注释列对齐 |
| `dat_bufdec.c` | `dat/decode.zig`：`decode_*`（12 条，含格式名解析） | ✅ | hexa/mixed/base64 语义对齐 |
| `asn1`（netwox `modules/asn1`，netwibtest 无独立用例） | `dat/asn1.zig`：`asn1_oid_roundtrip_and_text`、`asn1_integer_and_synth_values`、`asn1_encode_value_types` | ⚠️ | 覆盖 SNMP BER TLV/OID/12 种类型化值与 synth 展示；完整 ASN.1 array 待续 |
| `dat_array/bufpool/c/c2/debug/fmt/hash/hashi/priv/ptr/regexp/ring/ringi/tlv/uint64` | — | ⏳ | dat 非目标或后续 spec（ring/tlv/regexp/uint64） |

## net

| 原版用例 | nz 模块 / 测试 | 状态 | 说明 |
|----------|----------------|------|------|
| `net_ip.c` | `net/ip.zig`：`ipv4_parse_and_format`、`ipv6_parse_compressed_and_embedded_v4`、`ip_address_union_parse_and_eql`、`ipv4_u32_and_ipv6_u128_roundtrip`；`net/host.zig`：`host_*`（9 条，含显式 DNS A/AAAA/PTR、hosts/resolv.conf 与假反向） | ⚠️ | `init_*/to_*` 映射为 parse/fromU32/fromU128；远端/真实 DNS 53 不在 CI 访问 |
| `net_ips.c` | `net/ip_set.zig`：`ip_*`（16 条）、`expandSortedUnique`、`canonicalRanges` | ⚠️ | nz 用文本语法 + 展开/规范区间；含点分掩码；官方 add/del API 不复制 |
| `net_eth.c` / `net_eths.c` / `net_ethsi.c` | `net/ethernet.zig`：`eth_*`（8 条） | ✅ | 解析、% 去端点、集合 |
| `net_port.c` / `net_ports.c` / `net_portsi.c` | `net/port_set.zig`：`port_*`（7 条） | ⚠️ | 文本语法 + 迭代；官方索引 API 不复制 |
| `net_device.c` | `net/device.zig`：`device_*`（3 条） | ⚠️ | 假表 + 真列举（CI 编译期检查） |
| `net_conf*.c`（conf/confarp/confdev/confip/confrout） | `net/conf.zig`：`conf_*`（5 条）+ `net/system_inventory.zig` | ⚠️ | 假四表覆盖语义；真读取仅平台分支，macOS 路由为派生（缺口已记） |
| `net_sniff.c` / `net_spoof.c` / `net_sock.c` | `net/sniff.zig`（Fake + Linux AF_PACKET + macOS BPF + `ReadFilters`：`sniff_ip_reassembly_filter`、`sniff_tcp_reorder_filter`、`sniff_tcp_reorder_syn_and_wrap`、`sniff_ip_reasm_tcp_reorder_stack`；`sniff_drop_privileges_sequence`）、`net/bpf_filter.zig`（子集编译器 + 解释器 + `bpf_filter_ipv6_host_and_net`、`bpf_filter_ipv6_transport_ports`、`bpf_filter_ipv6_extension_port_chain`、`bpf_filter_service_names`、`bpf_filter_length_expressions`、`bpf_filter_byte_expressions`、`bpf_filter_packet_accessors`、`bpf_filter_packet_arithmetic`）、`net/spoof.zig`（Linux AF_PACKET/raw4/raw6 + macOS BPF write/raw4 + `spoof_link_fragments_at_minimum_mtu` + `spoof_raw_ipv6_platform_matrix`）、`net/sock.zig`（本地绑定、`IP_OPTIONS`、VIRT）、`net/sock_virt.zig`（`virt_udp_packet_observation_matches_built_frame`、`virt_tcp_core_reorders_acknowledges_and_handles_fin`、`sock_virt_real_probe`）；CLI 工具 87–96 回放 | ⚠️ | 套接字覆盖 TCP/UDP 客户端、单/多客户服务端、TCP 本地绑定、IPv4 options 注入与 VIRT 打包/状态机；BPF 子集覆盖 IPv4/IPv6 host/net、TCP/UDP 端口与服务名、IPv6 扩展头链端口、`len`/`byte`、动态索引、嵌套访问器与完整载荷算术表达式；读过滤管线复用 `pkt/reasm` 重组与流式 TCP 重排；link 发送按 576/1280 最小 MTU 分片；打开通道后可用裸 syscall 降权到 `nobody`；GitHub Actions 在 Linux/macOS runner 以 sudo 真开真实后端并关闭（`require-privileged-tests` 禁止 skip），抓包内容/发送仍不在 CI；macOS raw IPv6 按 Darwin 内核限制显式 `NotAvailable`，Windows 平台非目标 |
| `remadm`（netwox `modules/remadmtcp.c`，netwibtest 无独立用例） | `net/remadm.zig`：`remadm_tlv_uint_and_buf_encoding`、`remadm_auth_hash_order`、`remadm_deterministic_random_sequence`；CLI 工具 93–96 回放 | ⚠️ | 服务端 TLV、认证、双轮 XOR、EXEC/GET/PUT；客户端已封装 cypher/auth/exec/get/put/quit；路径错误码文本与并行会话待续 |
| `nntp`（netwox `modules/nntp/`，netwibtest 无独立用例） | `net/nntp.zig`：`nntp_post_dot_stuffs_and_auths`、`nntp_list_reads_multiline_and_auths`、`nntp_parse_list_entry_matches_netwox_format`、`nntp_article_unstuffs_and_maps_not_found`、`nntp_group_reply_returns_211_message`、`nntp_parse_group_range_matches_netwox_format`、`nntp_xover_sends_range_and_unstuffs`、`nntp_xover_uses_single_number_when_last_not_greater`；`net/smtp.zig`：`mailex_newsgroup_header`；CLI 工具 107–109、172–173 回放 | ✅ | NNTP 工具族全部回放覆盖：banner/MODE READER/GROUP/POST/LIST/ARTICLE/XOVER/AUTHINFO/QUIT、点填充/反转义、NotFound 终止及 LIST/GROUP 解析；真实 TCP 互操作不在 CI |
| `irc`（netwox `modules/irc/`，netwibtest 无独立用例） | `net/irc.zig`：`irc_parse_line_prefix_command_parameters`、`irc_format_command_matches_rfc`、`irc_register_orders_pass_nick_user`、`irc_register_defaults_realname_to_username`、`irc_read_line_and_send_pong`、`irc_join_command`、`irc_wait_ready_stops_on_motd_end`、`irc_wait_ready_answers_ping_and_stops`；CLI 工具 152–154、178 回放 | ✅ | IRC 工具族全部回放覆盖：注册、READY、PING/PONG、LIST、JOIN/KICK、/join、/part、PRIVMSG、探测 QUIT；真实 TCP 与异步 Control-R 不在 CI |
| `http`（netwox `modules/http/`、`modules/url/`，netwibtest 无独立用例） | `net/http.zig`、`net/http_server.zig`、`dat/url.zig`：请求/响应、静态服务、handler POST body、query 参数解码；CLI 工具 118–126 回放 | ⚠️ | HTTP/1.0 明文客户端、静态服务与 remadm-http 动态 handler；Basic 认证、POST body、路径 jail、HTML 转义与 403 过滤；HTTPS/真实外站不在 CI |
| `perf`（netwox `modules/perf.c`，netwibtest 无独立用例） | `net/perf.zig`：`perf_roundtrip_all_messages`、`perf_reader_handles_stream_framing`、`perf_decode_rejects_unsupported_version`；CLI 工具 155–158 回放 | ⚠️ | 私有大端帧编解码、粘包/拆包 Reader、TCP/UDP 服务端与客户端状态机；假时钟校验统计行、jitter、UDP BYE 丢失与包数汇总、来源过滤；真实网络吞吐不在 CI |
| `relay`（netwox `modules/relay.c`，netwibtest 无独立用例） | CLI 工具 183–185 回放：`t183_forwards_tcp`、`t184_udp_first_packet_allow`、`t185_concurrent_relays`、随机后端与列表解析 | ⚠️ | TCP 单客户/多客户双向转发与 UDP 固定客户端过滤；真实路径 `poll` 多路等待，假连接覆盖并发会话、拒绝/失败分支与随机后端；真实双机互操作不在 CI |
| `net_debug.c` / `net_priv.c` | — | ⏳ | 展示由工具 1/2/0 承担；priv 不复制 |
| `telnet`（netwox `modules/telnet`，netwibtest 无独立用例） | `net/telnet.zig`：`telnet_encode_escapes_iac_and_normalizes_eol`、`telnet_decode_handles_negotiation_and_data`、`telnet_line_mode_negotiation`、`telnet_server_control_signals`、`telnet_server_negotiation_and_unsupported_options`、`telnet_negotiation_resumes_across_fragments`、`telnet_character_fallback_after_insist_limit`；CLI：工具 99/100/170 回放及 `t170_ctrl_d_ends_session` | ✅ | 固定命令 IAC 编解码、跨分片协商、ECHO/SGA 字符/行模式与四次坚持回退、服务端 Ctrl-C/D/Z 状态、交互客户端、自动 exec 与简化 shell 服务端；SB/SE 与 RFC 1184 LINEMODE 按上游现状保持非目标 |
| `snmp`（netwox `modules/snmp`，netwibtest 无独立用例） | `net/snmp.zig`：`snmp_v1_community_public_default`、`snmp_get_prints_synth_value`、`snmp_set_prints_set_value`、`snmp_walk_getnext_until_dataend`、`snmp_walk_v1_ends_on_errorstatus`、`snmp_trap_v1_no_reply`、`snmp_trap2_three_varbinds`、`snmp_inform_waits_response`、`snmp_bad_response_is_protocol_error`、`snmp_display_off_by_default`、`snmp_display_array_v1_response`、`snmp_display_array_wraps_long_fields`、`snmp_display_array_v1_trap`、`snmp_display_array_v3_usm`、`snmp_display_array_getbulk_fields`、`snmp_display_array_label_tables`、`snmp_v3_usm_md5_vector`、`snmp_v3_md5auth_default_on`、`snmp_v3_engine_discovery_roundtrip`、`snmp_v3_rejects_bad_md5_digest` | ✅ | v1/v2c/v3 USM/MD5 GET/GETNEXT/SET、v1 Trap、v2 Trap2/Inform 编解码与会话；完整 array 展示覆盖 v3 USM/context、GetBulk、Trap、状态/类型文字与长字段折行；真 UDP 161/162 不在 CI |
| `smb`（netwox `modules/smb/`，netwibtest 无独立用例） | `net/smb.zig`（客户端会话、Lanman/NTLMv1/NTLMv2、IPC 共享、目录/文件/递归操作与回放）、`net/smb_server.zig`（SMBv1/RAP 服务端、假 FS、`smb_server_multiple_trees_per_session`、`smb_server_extended_commands_and_metadata`、`smb_server_rap_management_subcommands`、`smb_server_serve_runs_clients_concurrently`、`smb_server_locking_andx_matches_upstream_stub`、`smb_file_get_put_roundtrip`）；CLI 工具 198–209、217 回放 | ✅ | 客户端与服务端核心/扩展 SMBv1 命令、RAP NetShare* / NetServer* / NetWksta*、多共享树、每连接并发 task 与上游兼容锁定存根；上游未实现的真实锁、安全描述符、NT_NOTIFY、DCE/RPC 命名管道及 SMB2/SMB3 明确非目标 |

## pkt

| 原版用例 | nz 模块 / 测试 | 状态 | 说明 |
|----------|----------------|------|------|
| `pkt_arphdr.c` | `pkt/arp.zig`：`arp_roundtrip`、`arp_known_vector_request`、`arp_netwib_vector`、`arp_decode_rejects_truncated_and_foreign` | ✅ | 官方向量已搬（见下） |
| `pkt_iphdr.c` | `pkt/ipv4.zig`（IPv4 向量）、`pkt/ipv6.zig`（IPv6 固定头向量）、`pkt/ip6ext.zig`（五类扩展头）、`pkt/layer.zig`、`pkt/packet.zig` | ✅ | IPv4/IPv6 固定头、扩展链与统一 layer/packet 编解码已覆盖 |
| `pkt_udphdr.c` | `pkt/udp.zig`：`udp_*`（3 条）、`udp_netwib_vector` | ✅ | 官方向量已搬 |
| `pkt_tcphdr.c` | `pkt/tcp.zig`：`tcp_decode_ports_and_flags`、`tcp_netwib_vector`、`tcp_decode_rejects_truncated_and_bad_offset`、`tcp_encode_options_checksum_and_literal_fields`、`tcp_encode_ipv6_pseudo_checksum`；`pkt/tcpopt.zig` | ✅ | 头编码/解码、options、IPv4/IPv6 伪头校验和与字面 doff/checksum |
| `pkt_linkhdr.c` | `pkt/ethernet.zig`：`ethernet_*`（4 条，含官方向量）；`pkt/layer.zig`：`layer_link_dlts_roundtrip`、`layer_unknown_link_protocol_is_preserved` | ✅ | Ethernet II + raw/raw4/raw6/null/loop/ppp/linux-sll 统一链路头 |
| `pkt_conv.c` | `pkt/conv.zig`：`conv_ether_to_null_loop_linuxsll_vectors`、`conv_linuxsll_broadcast_to_ether_addresses`、`conv_null_loop_host_order_and_ip_family`、`conv_ppp_and_typed_raw_dlts`、`conv_arp_rarp_ipx_payload_and_address_inference`、`conv_known_dlt_matrix_roundtrip`、`conv_new_dlt_rejects_malformed` | ✅ | ether/raw/raw4/raw6/null/loop/ppp/linux-sll 与 IPv4/IPv6/ARP/RARP/IPX 转换；PPP IPX 与 ARP/RARP 地址推断已覆盖 |
| `pkt_ipfrag.c` | `pkt/ipfrag.zig`：`ipfrag_split_rounds_to_8`、`ipfrag_total_size_limit_and_no_fragment_passthrough`、`ipfrag_copies_only_fragmentable_options`、`ipfrag_rejects_impossible_limit_and_ipv6`、`ipfrag_ipv6_split_rounds_to_8`、`ipfrag_ipv6_unfragmentable_extensions_and_fragment_id`、`ipfrag_ipv6_rejects_existing_fragment`；`pkt/reasm.zig`：`ipfrag_reassemble_two_frags`、`ipfrag_reassemble_typed_raw_and_ppp_dlts`、`ipfrag_reassemble_overlap_policy`、`ipfrag_reassemble_normalizes_ipv6_atomic_fragments`、`ipfrag_reassemble_ipv6_fragments`、`ipfrag_reassemble_ipv6_unfragmentable_extensions`、`TcpReorderer` 流式重排（由 sniff 过滤测试覆盖） | ✅ | IPv4/IPv6 分片、typed raw/PPP 重组、重复幂等、冲突重叠整组拒绝与 IPv6 原子分片规范化已覆盖 |
| `pkt_ip4opt.c` / `ip4opts.c` | `pkt/ip4opt.zig`：`ip4opt_end_noop_and_defaults`、`ip4opt_record_route_vector_and_roundtrip`、`ip4opt_source_route_vectors_and_roundtrip`、`ip4opt_timestamp_all_flags_roundtrip`、`ip4opt_rejects_invalid_and_truncated_options` | ✅ | END/NOOP/RR/Timestamp（TS/IPTS/IPPTS）/LSRR/SSRR 类型化编解码；Security/Stream 按上游显式未实现 |
| `pkt_tcpopt.c` / `tcpopts.c` | `pkt/tcpopt.zig`：`tcpopt_defaults_and_echo_request_random`、`tcpopt_fixed_vectors_and_roundtrip`、`tcpopt_sack_blocks_and_roundtrip`、`tcpopt_rejects_invalid_and_truncated_options` | ✅ | END/NOOP/MSS/Window Scale/SACK Permitted/SACK/Echo/Timestamp/CC/CCNEW/CCECHO；固定长度与 SACK 上限校验 |
| `pkt_icmp6nd.c` | `pkt/icmp6nd.zig`：`icmp6nd_init_defaults`、`icmp6nd_all_five_options_roundtrip`、`icmp6nd_iterator_and_redirect_truncation`、`icmp6nd_rejects_malformed_options` | ✅ | 5 种 ND options、默认值、迭代器、redirect 8 字节裁剪及畸形拒绝 |
| `pkt_ip6ext.c` / `ip6exts` | `pkt/ip6ext.zig`：`ipv6_ext_all_header_types_roundtrip`、`ipv6_ext_chain_iterator_and_array_display`、`ipv6_ext_iterator_stops_after_nonzero_fragment`、`ipv6_ext_rejects_malformed_headers` | ✅ | Hop-by-Hop/Destination/Routing/Fragment/AH 编解码、链迭代与 array 字段 |
| `pkt_icmp4/icmp6/layer/packet/debug/priv` | `pkt/icmp4.zig`（上游 11 种类型）、`pkt/icmp6.zig`（11 种类型与 ND options）、`pkt/layer.zig`、`pkt/packet.zig`（`packet_*` 8 条） | ⚠️ | ICMPv4/ICMPv6、layer/packet 组合编解码已覆盖；上游 NI 码点、debug 展示与 priv 不在本 spec |

## shw / sys

| 区域 | 状态 | 说明 |
|------|------|------|
| `sys_record` | ✅ | `sys/record.zig`：bin/pcap/文本读写（`record_*` 11 条）；dump 经 `.mixed` 往返、行内注释与引号解码、C 逐字注释头、nano pcap 双端序读取均已覆盖 |
| `sys_dirname` | ⚠️ | `dir-secure`：`t025_*` 覆盖公开可写目标/祖先、缺失路径与非目录；所有者/组信任待 sys 元数据扩展 |
| `shw_*`（18 文件） | ⏳ | 解码展示层（工具 13/14+ 后置），随 shw spec 提取 |
| `sys_*`（其余 40 文件） | ⏳ | 线程/文件/键盘/屏幕等基础设施；按需提取。`sys_time` 的本地时区口径与 nz `dat/time` v1（全 UTC）差异已记 spec |

## 官方向量搬运记录

| 来源 | 内容 | nz 测试 |
|------|------|---------|
| `dat_checksum.c` | `""→65535`、`"a"→40703`、`"ab"→40605`、`"abc"→15261`、`"abcdefghij"→1280` | `checksum_netwib_vectors` |
| `pkt_arphdr.c` | `0001 0800 06 04 0001 010203040506 11223344 000000000000 55667788` | `arp_netwib_vector` |
| `pkt_iphdr.c` | `45120014 fade0000 80061234 11223344 55667788` | `ipv4_netwib_literal_vector` |
| `pkt_udphdr.c` | `0001 0002 0008 0000` | `udp_netwib_vector` |

## 待提取队列（随实现进度）

- `layer` / `packet` 与当前八类 DLT：已覆盖；上游未列出的稀有 DLT 按非目标
- `conv` 其余 DLT：当前八类 DLT 已覆盖，新增 DLT 随 spec 扩展
- `net_conf*`：真平台读取用例，待特权/平台测试通道（pcap 回放/假接口）
- `shw_*`：工具 13/14+ 后置
- `sys_iousual`：待 IO 抽象落地（工具 14–20）

## sniff 族覆盖清单（2026-12-09）

| 工具 | 验收测试 | 状态 |
|------|----------|------|
| 7 `sniff` | `t007_*`（screen/record/pause/split/stdin/rotates/deferred/rejected/invalid encode） | 10 条全绿 |
| 8 `sniff-ports` | `t008_*` + `t008_filter_passed_to_channel` | 6 条全绿 |
| 9 `sniff-eth` | `t009_*`（IPv4/IPv6/ARP/广播跳过/non-ether 成功退出） | 6 条全绿 |
| 10 `sniff-stats` | `t010_*`（计数/每秒刷新/零分母/IPv6） | 5 条全绿 |
| 11 `sniff-csum` | `t011_*`（UDP 正常/错误/IPv6 UDP/ICMPv6/未解码/rawip） | 6 条全绿 |

官方 `net_sniff.c` 的管理员/实时用例不移植；等价语义由上述测试 + `bpf_filter` 解释器承担。
