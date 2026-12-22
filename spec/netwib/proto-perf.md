# 库能力 spec

- 模块：net / perf
- 对照：`modules/perf.c`、`modules/perf.h`；工具 155–158
- 状态：partial（工具 155 的 TCP 服务端与协议帧层已实现；156–158 待续）

## 能力

netwox 私有性能测量协议，所有字段为大端 uint32：

| 类型 | 值 | 总长度 | 负载 |
|------|----|--------|------|
| HELLO | 1 | 20 | version(1), durationms, datasize |
| DATA | 2 | ≥24 | sendtime(sec,nsec), recvtime(sec,nsec), 填充 |
| BYE | 3 | 12 | numdatasent |
| BYEACK | 4 | 8 | （空） |

1. **编解码**：`encode` 生成完整帧；解码校验长度、类型与 HELLO version=1；
   DATA 的 `total_size` 至少 24。
2. **流式 Reader**：从任意 `read(buffer, timeout_ms)` 通道拼接任意分片，
   处理粘包/拆包；超时为整次等待共享的期限。
3. **TCP 服务端状态机**：忽略 HELLO 前的其他合法消息；收到 HELLO 后在
   duration 内持续发送指定大小 DATA，再发送 BYE，以固定 10 秒期限等待
   BYEACK。
4. **时间戳**：DATA 写出前填充当前实时时间；填充字节清零。

## Zig 形状

`net.perf.MessageType`、`Timestamp`、`Hello`、`Data`、`Bye`、`Message`、
`encode`、`timestampNow`、`Reader(Transport)`、`serve`。

## 验收

- [x] `perf_roundtrip_all_messages`
- [x] `perf_reader_handles_stream_framing`
- [x] `perf_decode_rejects_unsupported_version`
- [x] CLI `t155_help_parses`
- [x] CLI `t155_perf_handshake`
- [x] CLI `t155_sends_data_after_hello`

## 已知缺口

- 工具 156 TCP 客户端、157 UDP 服务端、158 UDP 客户端待实现。
- TCP 服务端虚拟通道与 IP 选项返回 `NotImplemented`。
- 性能测试真实网络互操作不在 CI；当前使用假通道与短 duration。

## 依赖

[net-sock.md](net-sock.md)
