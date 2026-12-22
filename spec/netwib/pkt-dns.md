# 库能力 spec

- 模块：pkt / dns
- 对照：`netwib-doc_html/` DNS 段 + `modules/dns/`；工具 102–105
- 状态：implemented（查询编解码、UDP/TCP query、TXT RDATA 与固定应答均已实现）

## 能力

DNS 报文编解码与查询/固定应答，供 102–105 共用：

1. **question**：组 question 段（`dnshdr` + name/type/class）；PTR 且 `--name` 可解析为 IP 时自动转 `in-addr.arpa` / `ip6.int`（`dns_inaddrarpa`）。
2. **query**：UDP/TCP 发 question、等应答（按 DNS ID 匹配）；超时返回 `NETWOX_ERR_TIMEOUT`；应答 array+dump 显示（工具 102）或回调解析（103）。
3. **fixed answer**（`dnspktex_answer`）：对 IN class、QUERY opcode 的 A/NS/PTR/MX 用固定 hostname/IP/authns 构造应答；A 用 `--hostnameip`、PTR 用 `--hostname`、MX preference 固定 10 且 exchange=`--hostname`；其余 type 或 class 非 IN 回 NOTIMP（104）或 ignore（105，`ignoreunimplemented=true`）。
4. **display**：DNS 包 array+dump（与工具 12 encode 无关）。

默认测试用**假 IO**：注入/捕获 DNS 字节，不打真 resolver。真路径 `privileged-tests`；CI 不对公网。

## Zig 形状

`DnsQuestion` + `encodeQuestion` / `decodeQuestion` / `DecodedPacket.decode` /
`buildFixedAnswer` + `queryUdp` / `queryTcp` / `decodeTxtRdata`。
禁止 `netwib_*`。本闸不加运行时依赖。

## 非目标

- 不做 DNSSEC（进 `spec/modern/`）
- 不做完整递归 resolver
- 不为每个工具复制编解码

## 验收

- [x] `dns_ptr_inaddrarpa_from_ip4`
- [x] `dns_query_matches_id_udp`
- [x] `dns_query_matches_id_tcp`
- [x] `dns_fixed_answer_a_uses_hostnameip`
- [x] `dns_fixed_answer_ptr_uses_hostname`
- [x] `dns_fixed_answer_mx_pref_10`
- [x] `dns_unimplemented_class_ch_not_in_fixed`

## 首期实现（2026-12-10）

- 新增 `pkt/dns.zig`：`DnsHeader` / `DnsQuestion` / `encodeQuestion` /
  `decodeQuestion` / `DecodedPacket` / `buildFixedAnswer` / `formatPacket`。
- 名称解码支持 RFC 1035 压缩指针，拒绝 pointer-to-pointer、越界、循环
  膨胀与截断；名称分配记入报文所有权并在 `deinit` 统一释放。
- 固定应答对齐 `dnspktex_answer`：A/NS/PTR/MX 的 question、answer、
  authority、additional 布局与压缩策略；A/AAAA 类型随 IP 家族选择，
  MX preference 固定 10，NOTIMP 与 ignore 分支由 `ignore_unimplemented`
  控制。
- `ptrNameFromIp` 对齐 `dns_inaddrarpa`：IPv4 生成 `in-addr.arpa.`，
  IPv6 生成历史 `ip6.int.`。
- `queryUdp` / `queryTcp` 按 DNS ID 跳过不匹配应答；TCP 使用两字节长度
  前缀，并在后续版本为 103 Bind version 提供 TXT 应答解码。
- `decodeTxtRdata` 解码连续长度前缀字符段并拼接（工具 103 复用）。
- 工具 103 固定查询 `version.bind.` TXT/CH，复用 UDP/TCP query 与
  `decodeTxtRdata`，仅在 RCODE OK 且存在 TXT 应答时输出首个文本。
- 工具 104 以 `ignore_unimplemented=false` 接入固定应答，工具 105 以
  `true` 接入；两者共享同一编解码、展示与安全名称解码实现。

额外测试：NS 应答 AAAA 附加与压缩往返、A 查询配 IPv6 地址时生成 AAAA
应答、恶意名字指针/循环/截断拒绝、部分解码失败所有权释放、固定报文
array 展示。

## 覆盖率

库代码目标 ≥ 95%。缺口：真实 UDP/TCP 53 在 CI 不测，仅假 IO 计入。

## 依赖

[err.md](err.md)、[dat.md](dat.md)、[pkt.md](pkt.md)、[net-addr.md](net-addr.md)
