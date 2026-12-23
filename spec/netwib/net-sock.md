# 库能力 spec

- 模块：net / sock
- 对照：`netwib-doc_html/` socket 段 + `net/sock*.h`；netwox `modules/sock.c`
- 状态：partial（首期：UDP 客户端/服务端、TCP 客户端远端连接、TCP 监听服务端与对应假通道；VIRT、TCP 客户端本地绑定与 IP 选项注入待续）

## 能力

打开 TCP/UDP 客户、单客户服、多客户服通道。三条初始化路径（对照 `netwox_sockinit`）：

1. **REALEASY**（默认）：系统套接字，不填 `--src-ip` 时服务端用 `--iptype`（缺省 `ip4`）+ `*_easy` 绑定。
2. **REAL**：显式 `--src-ip` 和/或 `--ip4opts` / `--ip6exts` 时用 `*_full`。
3. **VIRT**：客户侧给出 `--device` / `--src-eth` / `--dst-eth` 任一，或服务端给出 `--device` / `--src-eth` 时，走 sniff+spoof 虚拟套接字（`sockv_*`）。

客户 `--src-port` 为 `0` 时系统分配；虚拟客户为 `0` 时在 1024–65535 随机。TCP 多客户服（`TCP_MULSER`）不走 `sock_init`，单独 `tcp_mulser` / `sockv_tcp_mulser`。

默认测试用**假套接字**：记录 connect/bind/read/write/close，不打真网。真路径 `privileged-tests`；CI 不对公网、不依赖 root。

## Zig 形状

`SockInfo`（类型、init 路径、地址、opts）+ `openClient` / `openServer` / `acceptMulser` + `Io` 接口（read/write/wait，comptime 约定）。禁止 `netwib_*`。本闸不加运行时依赖。

## 首期实现（2026-12-10）

- 新增 `net/sock.zig`：`SockInfo`、`SocketType`、`InitMode`、
  `AddressFamily`、`clientInitMode` / `serverInitMode` 纯分类、`UdpClient`、
  `UdpServer` 与对应假通道。
- `UdpClient` 基于 `std.Io.net.Socket`：按远端地址族绑定未指定/显式本地地址，
  `send` 向固定远端发数据报，`sendTo` 向同地址族新端点发送（TFTP TID），
  `receive` 以 `std.Io.Timeout` 等待，`close` 幂等关闭；
  保存系统分配的实际本地端口。Linux 由 `std.posix` 路由到裸 syscall，
  macOS 走既有 libSystem 路径。
- `UdpServer` 绑定指定地址族/端口后接收任意客户端数据报，并用 `sendTo`
  向请求来源回写；`FakeUdpServer` 记录每次发送与超时请求并支持 `ended()`
  结束测试回放。
- 新增 `TcpClient`：基于 `std.Io.net.IpAddress.connect(..., .tcp)` 建立远端
  TCP 流，`write` 写完并刷新，`read` 以可空毫秒超时等待可读并返回
  `.data` / `.ended` / `.timeout`，`localPort` / `localIp` 返回系统分配
  的本地端口与本端 IP，
  `close` 幂等；首期仅支持非虚拟远端连接。macOS/Linux 使用
  `std.posix.poll` 等待，Windows 暂显式返回 `NotImplemented`。
- `FakeTcpClient` 记录每次写出与超时参数，按 `FakeTcpEvent` 脚本分片回放
  数据、EOF 或超时，并用 `local_port` / `local_ip` 提供测试本地端点；
  超出调用方缓冲的数据保留到后续读取。
- `FakeUdpClient` 同时记录每次写出、超时参数及最近一次 `sendTo` 目标
  端点，支持 TFTP TID 切换回放。
- 新增 `TcpLineReader(Reader)` 与 `LineReadResult`：在任意具备
  `read(buffer, ?u32)` 的 TCP 通道上提供文本行读取，识别 LF、CRLF 与裸
  CR，跨分片保留未消费数据并在 EOF 时交付非空尾行；每次 `readLine` 的
  多个底层读取共享同一 deadline；`read` 可先排空行解析预读缓冲再续读
  原始字节，用于 HTTP headers 后的 body 等混合场景。
- 新增 `TcpServer`：基于 `std.Io.net.IpAddress.listen` 监听 IPv4/IPv6
  TCP，`accept` 返回带真实对端地址、本端地址与本地端口的 `TcpClient`，
  `localPort` 返回系统绑定端口，`close` 幂等；`FakeTcpServer` 按脚本交付
  `FakeTcpConnection` 并在脚本耗尽时返回 `DataEnded`。
- 当前 VIRT、TCP 客户端本地绑定与 IPv4/IPv6 选项注入显式返回
  `NotImplemented` 或保持后续切片，不静默降级。TCP 多客户服务端首期按
  顺序接受/处理连接，每连接线程化待后续切片。
- 本机一次性回环冒烟分别验证真实 UDP 客户端与服务端收发/端口匹配；CI
  仍只依赖假通道，不对公网、不依赖 root。
- `serverLocalIp` 统一 Udp/Tcp 服务端未指定 `local_ip` 时的地址族选择；
  `sock_server_realeasy_ip4` 用默认 `.ip4` 真实绑定 `0.0.0.0:0`，与 IPv4
  客户端在回环完成 request/response 往返。
- `effectiveClientInitMode` 同时检查 `init_mode` 与 `device` / 源/目的 MAC；
  虚拟字段存在时，即使调用方保留默认 `.real`，UDP/TCP 客户端也按 VIRT
  显式返回 `NotImplemented`，不静默走真实套接字。
- `FakePortAllocator` 在 1024–65535 循环分配确定性端口；
  `FakeUdpClient.initWithInfo` / `FakeTcpClient.initWithInfo` 按 REAL 配置
  模拟 `local_port == 0` 时由系统分配临时端口。
- `sock_real_ignored_in_ci` 直接打开真实 UDP 客户端绑定 `0.0.0.0:0`，
  断言系统分配非零本地端口并关闭；端点仅为 `127.0.0.1:9` 的本地配置，
  不发包、不访问外网，平台不支持时显式跳过。

## 非目标

- 不在本 spec 定义 perf 消息格式（见 [transport/_common.md](../netwox/transport/_common.md)）
- 不为每个工具复制 keyboard 循环
- 不对公网连未授权目标

## 验收

- [x] `sock_udp_init_mode_routing`：REAL/REALEASY/VIRT 分类
- [x] `sock_udp_client_rejects_virt_options_and_family_mismatch`：未实现路径与地址族冲突显式失败
- [x] `sock_fake_udp_records_send_and_replies`：假客户端记录发送、超时并回放响应
- [x] `sock_std_address_mapping_preserves_family_and_port`：地址族与端口映射
- [x] `sock_udp_server_rejects_virt_options_and_wrong_type`：服务端类型/未实现路径显式失败
- [x] `sock_fake_udp_server_records_reply_to_requester`：假服务端按来源回写
- [x] `sock_tcp_client_rejects_virt_local_bind_and_options`：首期未实现的 TCP 路径与非法端点显式失败
- [x] `sock_fake_tcp_records_query_and_streams_replies`：假 TCP 记录写出、按缓冲分片回放并报告超时/EOF
- [x] `sock_tcp_line_reader_handles_lf_crlf_bare_cr_and_fragments`：跨分片文本行与三种行结束符
- [x] `sock_tcp_line_reader_strips_trailing_cr_at_eof`：EOF 非空尾行清洗
- [x] `sock_tcp_line_reader_timeout_zero_expires_immediately`：零超时立即到期与已缓冲完整行
- [x] `sock_tcp_line_reader_raw_read_drains_buffered_body`：行解析后原始续读不丢预读字节
- [x] `sock_tcp_server_rejects_virt_options_and_wrong_type`：监听首期未实现路径与错误类型显式失败
- [x] `sock_tcp_server_loopback_accept_roundtrip`：真实回环监听、接受、对端/本地端口与双向收发
- [x] `sock_tcp_server_accepted_local_address_on_wildcard_bind`：通配监听接受后保留实际本端 IP
- [x] `sock_fake_tcp_server_yields_scripted_clients`：假服务端按脚本交付连接并结束
- [x] `sock_server_realeasy_ip4`：未给 `--src-ip` + 缺省 `--iptype` 走 ip4 REALEASY，通配绑定并完成 IPv4 UDP 往返
- [x] `sock_virt_when_device_set`：客户给 `--device` 时或字段推导为 VIRT，UDP/TCP 真实客户端均显式拒绝
- [x] `sock_src_port_zero_system`：REAL UDP/TCP 客户 `--src-port 0` 由假后端分配非零临时端口；UDP 显式端口保留，TCP 显式端口按当前真实路径拒绝
- [x] `sock_real_ignored_in_ci`：真实回环 UDP 客户端由系统分配非零本地端口；不支持平台跳过

## 覆盖率

库代码目标 ≥ 95%。缺口：特权网络路径在 CI 不计入覆盖；TCP 客户端本地
绑定、每客户端线程化、VIRT 与 IP 选项尚待后续切片，Windows TCP 读取
超时也待迁移到 `std.Io` 可移植等待接口。

## 依赖

[err.md](err.md)、[net-addr.md](net-addr.md)、[net-device.md](net-device.md)、[net-sniff.md](net-sniff.md)、[net-spoof.md](net-spoof.md)、[pkt.md](pkt.md)
