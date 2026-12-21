# 库能力 spec

- 模块：pkt / ntp
- 对照：`netw-ib-ox-ag` 的 `src/netwox-src/src/modules/ntp/ntphdr.*`；工具 180/181
- 状态：partial（工具 180 所需 48 字节 SNTP 头与 NTP/Unix 时间戳换算已实现；头展示、认证与 181 服务端校验待续）

## 能力

1. **头编解码**：48 字节 NTP/SNTP 头，含 leap/version/mode、stratum、
   poll/precision、root delay/dispersion、reference ID 与四个时间戳；48 字节后
   的扩展/认证区保持不透明字节。
2. **版本与模式**：编码接受 0–7 的版本/模式三位字段；解码按对照 C 仅接受
   版本 1–4 与模式 0–5。
3. **时间戳换算**：NTP 纪元（1900-01-01）与 Unix 纪元偏移 2_208_988_800 秒；
   32 位小数部分换为 0–999_999_999 纳秒。早于 1970 的 NTP 时间戳显式失败。
4. **客户端请求**：默认构造版本 3、mode=client、其余字段为零的请求头。

## Zig 形状

`NtpHeader` + `NtpTimestamp` + `defaultRequest` / `encode` / `decode` +
`timestampToUnix` / `timestampFromUnix`。`extensions` 在解码结果中借用输入
切片；编码时由调用方显式提供。禁止 `netwib_*`。本闸不加运行时依赖。

## 非目标

- 不实现 NTP 认证或解析扩展字段语义
- 不把 NTPv4 安全扩展混进旧工具语义
- 不为 180/181 各造一套头编解码

## 验收

- [x] `ntp_default_request_version3_mode_client`
- [x] `ntp_roundtrip_all_fields_and_extensions`
- [x] `ntp_decode_rejects_truncated_and_unimplemented_version_or_mode`
- [x] `ntp_timestamp_unix_conversion`

## 覆盖率

库代码目标 ≥ 95%。缺口：扩展/认证区按字节透传而不解释，NTP 头展示与
服务端响应构造由后续工具 181 补齐。

## 依赖

[err.md](err.md)
