# M5 DNSSEC 线格式与签名验证

- 状态：implemented
- 日期：2026-12-10
- 依赖决策：[ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)
- 关联：[m5-roadmap.md](m5-roadmap.md)、
  [library-selection.md](library-selection.md)

## 规范基线

- RFC 4034：DNSKEY、DS、RRSIG、NSEC 与 canonical RR form/order；
- RFC 4035：DNSSEC 记录验证语义；
- RFC 5155：NSEC3 与 NSEC3PARAM（当前 RFC Editor 记录其由 RFC 6840、
  RFC 9077、RFC 9276、RFC 9905 等更新）；
- RFC 9904：DNSSEC 密码算法建议更新流程，Obsoletes RFC 8624。

RFC 9904 要求与 IANA DNSSEC 算法注册表共同决定算法基线；本单元不把旧
RFC 8624 当作现行唯一依据。

## Provider 与算法范围

唯一默认 provider 为 `.zig_std`，算法原语来自 `std.crypto`：

验证支持：

- RSASHA1（5）与 RSASHA1-NSEC3-SHA1（7）；
- RSASHA256（8）；
- RSASHA512（10）；
- ECDSAP256SHA256（13）；
- ECDSAP384SHA384（14）；
- Ed25519（15）。

DS 摘要支持：

- SHA-1（1）：只用于兼容验证，不作为新 DS 生成建议；
- SHA-256（2）；
- SHA-384（4）。

Ed448（16）等尚无标准库原语或不在当前基线的算法必须返回
`err.Error.NotImplemented`，不能伪装为验证成功。本模块不提供签名器。

## 库能力

公共入口：`nz_net.pkt.dnssec`（SDK：`sdk.protocol.dnssec`）。

类型与解析：

- `Algorithm` / `DigestType` 与原始数值、名称、支持状态映射；
- `Dnskey`、`Ds`、`Rrsig`、`Nsec`、`Nsec3`、`Nsec3Param`；
- `TypeBitmap` 严格校验窗口递增、长度 1..32、尾字节非零；
- `decodeDnskey` / `decodeDs` / `decodeRrsig` / `decodeNsec` /
  `decodeNsec3` / `decodeNsec3Param`；
- `keyTag` 按 RFC 4034 Appendix B 计算，并保留 Algorithm 1 的历史特例；
- `dsDigest` / `dsMatches`；
- `nsec3Hash` 按 RFC 5155 的 SHA-1 迭代并设置迭代上限。

签名验证：

- `verifySignature` 按算法分派 RSA PKCS#1 v1.5 SHA-1/SHA-256/SHA-512、
  ECDSA P-256/P-384 与 Ed25519；
- `verifyRrsig` 校验覆盖类型、RRset 类/类型一致性、owner 一致性、DNSKEY
  protocol=3 与 Zone Key 位、key tag、算法和时间窗口；
- 构造 signed data 时按 RFC 4034 §6.2 展开并小写内嵌域名，按 RFC 4034 §6.3
  对 canonical RDATA 排序，并使用 RRSIG Original TTL；
- 覆盖 RFC 4034 §6.2 列出的域名型 RDATA：NS/MD/MF/CNAME/SOA/MB/MG/MR/PTR、
  MINFO、MX/NSEC/RP/AFSDB/RT/SIG/PX/NXT/NAPTR/KX、SRV、DNAME、A6、RRSIG、
  NSEC；未知类型按原始 RDATA 处理；
- 校验 `RRSIG.Labels`，当响应 RRset 由通配符展开时按 `*.<suffix>` 重建
  canonical owner；
- 时间比较采用 RFC 4034 的 32 位序列号算术处理回绕。

资源上限（`dnssec.Limits`）：

- type bitmap 8,192 字节；
- signer name 255 字节；
- NSEC3 iteration 10,000（超限拒绝，避免 CPU 滥用）。

## CLI 契约

```text
nz proto dnssec parse --input FILE [--json]
```

- 解码完整 DNS 报文并扫描 answer/authority/additional 中的 DS、RRSIG、
  NSEC、DNSKEY、NSEC3、NSEC3PARAM；
- JSON：`nz.dnssec.v1`，包含 `counts` 与逐记录字段；
- 人类输出：摘要计数和逐记录关键参数；
- 任意 DNS 名称、RDATA 或 DNSSEC 子结构错误统一返回 `invalid_dnssec`；
  文件系统错误返回 `io_error`。

## 自动化验收

已覆盖测试：

- `dnssec_type_bitmap_and_well_known_parsers`
- `dnssec_ed25519_rrsig_verification_positive_and_negative`
- `dnssec_ecdsa_p256_verification`
- `dnssec_ecdsa_p384_and_unsupported_algorithm`
- `dnssec_rsa_sha256_fixed_vector_positive_and_negative`
- `dnssec_nsec3_hash_matches_rfc5155_vector`
- `dnssec_canonicalizes_embedded_domain_names`
- `dnssec_deterministic_mutation_fuzz`
- `m5_cli_proto_dnssec_parse_json_and_errors`

RSA 固定向量由本机 OpenSSL/LibreSSL 离线生成的 1024-bit RSA 密钥与
SHA-1/SHA-256/SHA-512 签名组成；Ed25519/ECDSA 测试覆盖正向、篡改负向、
过期时间、通配符 owner 与不支持算法；NSEC3 使用 RFC 5155 Appendix A
`example.` / salt `aabbccdd` / iterations 12 的官方向量。确定性变异 fuzz
验证截断和随机变异不会触发越界、panic 或内存泄漏。

## 明确非范围

- 不实现 DNSSEC 签名器或密钥生成；
- 不实现递归解析器、信任锚分发、完整信任链逐级验证或 DS 自动轮换；
- 不实现 Ed448、DSA、GOST 等未批准算法；
- 不自动访问网络获取 DNSKEY/DS；
- 不把解析成功等同于完成信任链认证。

## 验收清单

- [x] RFC 4034/4035/5155/9904 基线写入 spec。
- [x] DNSKEY/DS/RRSIG/NSEC/NSEC3/NSEC3PARAM 线格式解析。
- [x] DS digest、NSEC3 hash、Type Bitmap 与 canonical RR 构造。
- [x] RSA、ECDSA、Ed25519 正向/负向调用及算法能力声明。
- [x] 通配符 Labels 与 canonical owner 处理。
- [x] SDK、`nz proto dnssec parse`、结构化 JSON/错误和 fuzz 覆盖。
