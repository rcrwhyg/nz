# 库能力 spec

- 模块：net / tftp
- 对照：`modules/tftp/`；工具 165–167、176
- 状态：implemented（客户端 GET/PUT/MD5、服务器 TID 与会话）

## 能力

UDP TFTP（RFC 1350 子集，对齐 netwox）：

1. **客户端**：UDP 69；`--mode` 缺省 `octet`（或 `netascii`）；`--timeout` 缺省 **10000 ms**（**176 为 60000**）；`--retry` 缺省 **3**。
2. **get/put**：RRQ/WRQ + DATA/ACK 块传输；176 get 后比 MD5。
3. **服务端**（167）：UDP mulser 69；`--allow-get`/`--allow-put` **C 默认开**；`--allowed-clients` 缺省 all；`--rootdir` 可选。

默认测试用**假 TFTP 通道**。

## Zig 形状

`net.tftp.Opcode` + `Mode` + `Config` + `Packet` +
`encodeRequest`/`encodeAck`/`encodeData`/`decodePacket` +
`Client.getFile`/`Client.getFileMd5`/`Client.putFile` +
`net.tftp_server.Server`/`RealBackend`。

## 首期实现（2026-12-10）

- `Opcode`/`Packet` 覆盖 RRQ、WRQ、DATA、ACK、ERROR 的编解码；请求与
  ERROR 以 NUL 分隔字段，块号使用网络字节序。
- `Client.getFile` 发送 RRQ，按首次应答锁定服务器 TID；逐块写入本地
  文件并 ACK，512 字节满块继续、短块结束。
- `timeout_ms` 缺省 10000，`retry` 缺省 3；等待超时重发最近 RRQ/ACK。
  ERROR 包可选输出 `Received error <code>: <message>` 并返回协议错误。
- `Client.putFile` 发送 WRQ，收到 `ACK 0` 后锁定 TID，按 512 字节块
  发送 DATA 并等待同块号 ACK；精确整块文件以空 DATA 终结，超时重发
  最近 WRQ/DATA。
- `Client.getFileMd5` 复用 RRQ/DATA/ACK 接收循环，把块数据直接送入
  MD5 hasher，不创建本地临时文件（工具 176；缺省等待 60000 ms 由工具
  配置传入）。
- `tftp_server.Server` 接收 RRQ/WRQ，为每个请求创建独立临时端口，
  在 `rootdir` 内执行 512 字节分块 GET/PUT；支持客户端集合过滤、
  `allow-get`/`allow-put` 开关以及 ERROR 1/2/4 应答（工具 167）。
- `UdpClient.sendTo` 与 `FakeUdpClient.sendTo` 支持向同地址族新端点发送，
  用于 TFTP 服务端临时端口切换；假客户端记录最后发送端点。

## 非目标

- 不做 TFTP 选项扩展（blocksize 等）除非 C 已有
- 不对公网未授权 TFTP

## 验收

- [x] `tftp_octet_mode_default`
- [x] `tftp_retry_default_3`
- [x] `tftp_get_roundtrip_fake`
- [x] `tftp_put_roundtrip_fake`
- [x] `tftp_put_exact_block_sends_empty_final`
- [x] `tftp_server_allow_get_put_default_on`
- [x] `tftp_server_get_and_put_fake`
- [x] `tftp_server_rejects_forbidden_and_disabled`
- [x] `tftp_server_rejects_path_escape`
- [x] `tftp_get_md5_fake`
- [x] `tftp_get_md5_176_timeout_60000`（工具层 `t176_timeout_default_60000`）

## 覆盖率

库代码目标 ≥ 95%。当前缺口：真实外部 TFTP 客户端/服务器互操作不在
CI；当前协议验收使用假 UDP 通道及本地临时目录。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)、[hash.md](hash.md)
