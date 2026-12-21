# 库能力 spec

- 模块：dat / syslog
- 对照：netwox `src/netwox-src/src/modules/syslog.c`；工具 97/188
- 状态：implemented（首期 RFC 3164 文本构造；工具 188 直接接收原始字节）

## 能力

1. **消息构造**（`netwox_syslog_msg_init`）：输出
   `<priority>Mmm dd hh:mm:ss source message`，不附加换行。
2. **字段语义**：priority 按无符号十进制直接输出；时间由调用方提供
   `DateTime`，复用 `dat/time.zig` 的 syslog 时间格式；source 为 IPv4/IPv6
   文本；message 原样追加、不转义，空消息保留源地址后的空格。
3. **测试确定性**：本模块不读取墙钟，由 CLI 注入真实或假时钟。
4. **服务端行**（工具 188）：保留收到的原始消息字节，追加
   ` [source_ip]\n`，不解析优先级或 RFC 3164 字段。

## Zig 形状

`dat/syslog.zig` 的 `formatMessage` 与 `formatServerLine` 返回分配的 `[]u8`；
禁止 `netwox_*`。本闸不加运行时依赖。

## 非目标

- 不实现 RFC 5424 structured data
- 不做 syslog TLS（modern 闸）
- 不负责 UDP 发送或服务端文件落盘

## 验收

- [x] `syslog_format_message`
- [x] `syslog_format_ipv6_and_empty_message`
- [x] `syslog_format_server_line`

## 覆盖率

库代码目标 ≥ 95%。缺口：仅覆盖 RFC 3164 文本头部构造，未解析服务端收到的
任意 syslog 文本；工具 188 仍按原始字节处理。

## 依赖

[err.md](err.md)、[dat.md](dat.md)、[net-addr.md](net-addr.md)
