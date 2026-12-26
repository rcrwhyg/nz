# M5 TLS 握手元数据与密码学 provider

- 状态：implemented
- 日期：2026-12-10
- 依赖决策：[ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)
- 关联：[m5-roadmap.md](m5-roadmap.md)、
  [library-selection.md](library-selection.md)

## 规范基线

- TLS 1.2：RFC 5246（兼容观察字段）；
- TLS 1.3：RFC 8446（记录层、ClientHello/ServerHello、supported_versions、
  key_share 等扩展）；
- X.509 证书观察字段以 TLS Certificate 消息和标准库证书解析能力为准。

本单元只解析可见的线格式元数据，不执行密钥交换，也不解密 TLS 1.3 加密后的
握手消息。

## Provider 决策

默认且唯一的密码学 provider 为 `.zig_std`：

- 算法原语：`std.crypto`；
- TLS 客户端：`std.crypto.tls.Client`，显式接收熵、时间、读写缓冲、证书
  策略和可选密钥日志钩子；
- TLS 服务端：标准库不提供，能力声明为不可用；
- 客户端 ALPN：Zig 0.17.1 标准库不发送，能力声明为不可用；
- 外部库：不进入默认构建；`ianic/tls.zig` 仅保留为未来需要 TLS 服务端时的
  候选，必须先完成固定版本/哈希、安全、fuzz、资源上限与退出审查。

`nz_net.crypto` 暴露能力描述：

- `ProviderId.zig_std`；
- TLS 1.2 / TLS 1.3 客户端能力、服务端不可用、客户端 ALPN 不可用；
- DNSSEC 验证算法与 DS 摘要能力清单。

## 库能力

公共入口：`nz_net.pkt.tls`（SDK：`sdk.protocol.tls`）。

覆盖范围：

- TLS 记录层：`ContentType`、legacy version、长度、偏移；
- 握手消息跨多个 record 的边界重组；
- `ClientHello`：legacy_version、random、session_id、cipher_suites、
  extensions、supported_versions、SNI、ALPN、supported_groups、
  signature_algorithms、key_share groups；
- `ServerHello`：版本、cipher_suite、compression_method、key_share 选中组、
  ALPN、pre_shared_key 选中状态、扩展列表；
- TLS 1.2 Certificate：证书链数量、DER SHA-256、CN、有效期、公钥算法；
- Alert 与未知握手消息长度的有界表示；
- TLS 1.3 加密握手或应用数据只报告消息种类/长度，不尝试解密。

资源上限（`tls.Limits`）：

- 输入 1 MiB；
- 256 个 record；
- 64 个握手消息；
- 1 MiB 握手累积字节；
- 256 个扩展；
- 32 个证书；
- 64 个 ALPN 协议。

任何长度越界、截断、非法扩展长度、重复或超限输入都返回
`err.Error.InvalidParameter` 或对应资源错误，不使用 `unreachable`。

## CLI 契约

```text
nz proto tls parse --input FILE [--json]
```

- 人类输出：record、handshake、certificate、alert 摘要；
- JSON：`nz.tls.v1`，顶层 `schema_version`、`contract`、`data`；
- 输入错误统一输出 `nz.error.v1`，错误码 `invalid_tls` / `io_error`。

## 自动化验收

已覆盖测试：

- `crypto_provider_capabilities_match_stdlib_policy`
- `tls_decodes_client_hello_extensions_and_fragmented_record`
- `tls_decodes_server_hello_and_alert`
- `tls_decodes_tls12_certificate_metadata`
- `m5_cli_proto_tls_parse_json_and_errors`

测试包含固定记录字节、跨 record 握手重组、TLS 1.2 证书元数据、截断和错误
路径。

## 明确非范围

- 不实现 TLS 服务端；
- 不实现 ALPN 客户端扩展发送；
- 不使用系统密钥日志或自动写密钥日志；
- 不执行 TLS 1.3 解密；
- 不把证书元数据解析等同于信任链验证；
- 不在本单元实现 HTTP/2、HTTP/3 或 QUIC。

## 验收清单

- [x] TLS/crypto provider 决策写入 ADR 并导出能力描述。
- [x] ClientHello/ServerHello、扩展、证书元数据与 Alert 解析。
- [x] 跨 record 握手重组与资源上限。
- [x] SDK 与 `nz proto tls parse` 共用实现。
- [x] 结构化 JSON、统一错误路径与自动化测试。
