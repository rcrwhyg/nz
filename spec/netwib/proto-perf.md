# 库能力 spec

- 模块：net / perf
- 对照：`modules/perf.c`、`modules/perf.h`；工具 155–158
- 状态：partial（工具 155–157 的 TCP 服务端/客户端、UDP 服务端与协议帧层已实现；158 待续）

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
5. **TCP 客户端状态机**：发送 HELLO（duration 加 200 ms），在
   `duration + 1000 ms` 期限内接收 DATA；以本地接收时间减发送时间计算
   时延，按 RFC 1889 公式更新微秒 jitter；收到 BYE 后回复 BYEACK。
6. **客户端统计输出**：自会话开始每 1 秒输出接收字节速率、对照原版的
   近似 kbit/s 与 jitter，随后清零周期字节数；结束时按是否收到 DATA
   或 BYE 输出缺包/失联提示。
7. **UDP 服务端固定对端**：首个入站数据报来源锁定为唯一对端；只有该
   来源的数据报进入流式 Reader，输出总是发回该端点，并复用服务端状态机。

## Zig 形状

`net.perf.MessageType`、`Timestamp`、`Hello`、`Data`、`Bye`、`Message`、
`encode`、`timestampNow`、`Reader(Transport)`、`serve`、`ClientConfig`、
`TimeSource`、`runTcpClient`、`runTcpClientWithClock`。

## 验收

- [x] `perf_roundtrip_all_messages`
- [x] `perf_reader_handles_stream_framing`
- [x] `perf_decode_rejects_unsupported_version`
- [x] CLI `t155_help_parses`
- [x] CLI `t155_perf_handshake`
- [x] CLI `t155_sends_data_after_hello`
- [x] CLI `t156_help_parses`
- [x] CLI `t156_sends_hello_v1`
- [x] CLI `t156_chunksize_duration_defaults`
- [x] CLI `t156_prints_stats_line`
- [x] CLI `t157_help_parses`
- [x] CLI `t157_udp_perf_handshake`

## 已知缺口

- 工具 158 UDP 客户端待实现。
- TCP 服务端虚拟通道与 IP 选项返回 `NotImplemented`。
- TCP 客户端本地绑定、虚拟通道与 IP 选项返回 `NotImplemented`。
- UDP 服务端虚拟通道与 IP 选项返回 `NotImplemented`。
- 性能测试真实网络互操作不在 CI；当前使用假通道与短 duration。

## 依赖

[net-sock.md](net-sock.md)
