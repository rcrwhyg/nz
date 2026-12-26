# M5 DNS over TLS 与 DNS over HTTPS

- 状态：implemented
- 日期：2026-12-10
- 依赖决策：[ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)、
  [ADR 0002](../../doc/decisions/0002-quic-http-deferral.md)
- 关联：[m5-roadmap.md](m5-roadmap.md)、
  [m5-dnssec.md](m5-dnssec.md)

## 规范基线

- DoT：RFC 7858（Proposed Standard；当前 RFC Editor 记录其由 RFC 8310
  更新）。RFC 7858 使用 TCP/TLS 853 端口，并复用 RFC 1035 §4.2.2 的两字节
  大端长度前缀；客户端可 pipeline 多个消息。
- DoH：RFC 8484（Proposed Standard，无 obsoletes/updated_by）。DoH 使用
  HTTP GET 或 POST，媒体类型为 `application/dns-message`；GET 的 `dns`
  参数使用无填充 Base64URL；POST 将 DNS 消息放在请求体中。
- 默认 TLS provider 使用 ADR 0001 的 `.zig_std`；HTTP/2、HTTP/3 与 QUIC
  暂缓按 ADR 0002 执行。

## DoT 线格式能力

公共入口：`nz_net.pkt.dot`（SDK：`sdk.protocol.dot`）。

- `decodeStream(allocator, bytes, limits)` 按完整流切分多帧，返回每帧的
  前缀偏移与借用输入流的 payload 切片；
- `encodeFrame(allocator, message)` 写入两字节大端长度前缀与 DNS 消息；
- 单条消息最小 12 字节（DNS 头）、最大 65,535 字节；
- 流总字节默认上限 1 MiB，帧数默认上限 4,096；
- 空输入、截断前缀、截断载荷、过短消息、超过帧数和流上限都返回
  `InvalidParameter`；
- 模块不打开 TCP/TLS 连接，不读取系统熵，不自动使用端口 853；
  TLS provider 由调用方显式注入。

CLI：

```text
nz proto dot parse --input STREAMFILE [--json]
nz proto dot build --input DNSFILE --output STREAMFILE [--json]
```

- `parse` 对每帧再执行完整 DNS 报文解码，输出 `nz.dot.v1` 的帧偏移、长度、
  DNS ID、QR、opcode 与各段计数；错误码为 `invalid_dot` / `io_error`；
- `build` 先校验 DNS 报文，再写出两字节长度前缀帧。

## DoH 线格式能力

公共入口：`nz_net.pkt.doh`（SDK：`sdk.protocol.doh`）。

- 媒体类型固定为 `application/dns-message`；
- `encodeGetTarget` / `encodeRequest` 生成 RFC 8484 GET 请求目标与完整
  HTTP/1.1 请求；
- GET 的 `dns` 参数严格使用无填充 Base64URL，解码后重新编码比对，拒绝
  padding、非法字符、重复 `dns` 参数和非 canonical 尾部比特；
- `encodeRequest` 支持 GET 与 POST；POST 自动写入 `Content-Type` 与
  `Content-Length`；
- `decodeRequest` 接受 HTTP/1.1 GET/POST，要求 Host 头；POST 要求精确的
  `application/dns-message` 与匹配的 `Content-Length`；
- `decodeResponse` 只接受 HTTP/1.1 2xx、`application/dns-message` 与匹配的
  `Content-Length` 响应，返回状态码和 DNS 消息；
- `decodeMessage` 按 `HTTP/` 前缀自动区分响应与请求；
- 请求行+头默认上限 16 KiB，正文/请求目标默认上限 65,535/16 KiB；
- `dns` 的 RFC 8484 示例固定向量
  `AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB` 已作为独立字节向量测试。

边界与明确偏离：

- 当前只实现 HTTP/1.1 语义，不实现 HTTP/2 或 HTTP/3；
- 明确拒绝 `Transfer-Encoding`，请求/响应必须是带精确 `Content-Length`
  的单条 DNS 消息；
- RFC 8484 建议使用 DNS ID 0 以改善缓存，但本模块不擅自改写调用方提供的
  DNS ID；
- 不执行 TLS 握手、证书校验或网络 I/O；由调用方使用批准的 provider 承载。

CLI：

```text
nz proto doh parse --input HTTPFILE [--json]
nz proto doh build --method get|post --host HOST --input DNSFILE \
  --output HTTPFILE [--path PATH] [--json]
```

- `parse` 输出 `nz.doh.v1`，包含 kind、method/status、目标、DNS ID 与段计数；
- `build` 输出可直接观察的 HTTP/1.1 DoH 请求字节；
- 错误码为 `invalid_doh` / `invalid_arguments` / `io_error`。

## 自动化验收

已覆盖库测试：

- `dot_encodes_and_decodes_multiple_frames`
- `dot_rejects_truncated_invalid_and_over_limit_streams`
- `dot_rejects_invalid_encode_lengths`
- `dot_deterministic_mutation_fuzz`
- `doh_get_uses_rfc8484_base64url_fixed_vector`
- `doh_post_roundtrips_and_validates_media_type_and_length`
- `doh_rejects_invalid_get_padding_duplicate_and_transfer_encoding`
- `doh_decodes_success_response_and_rejects_bad_status`
- `doh_deterministic_mutation_fuzz`

已覆盖 CLI 测试：

- `m5_cli_proto_dot_build_parse_json_and_errors`
- `m5_cli_proto_doh_build_parse_json_and_errors`

## 明确非范围

- 不建立真实 DNS/DoT/DoH 网络会话，不访问外部解析器；
- 不实现 HTTP/2、HTTP/3、QUIC、TLS 服务端或 ALPN 客户端扩展发送；
- 不实现 DoH 的 HTTP 缓存、代理、重定向、认证或跨源策略；
- 不把长度前缀帧解析等同于 TLS 握手或证书验证。

## 验收清单

- [x] DoT RFC 7858 长度前缀流解析/构造与资源上限。
- [x] DoH RFC 8484 GET（无填充 Base64URL）与 POST 编码/解码。
- [x] `application/dns-message`、Content-Type、Content-Length 与响应状态校验。
- [x] SDK、`nz proto dot|doh`、结构化 JSON 和统一错误路径。
- [x] RFC 8484 固定向量、负面边界和确定性变异 fuzz。
- [x] HTTP/2/HTTP/3/QUIC 暂缓边界记录在 ADR 0002。
