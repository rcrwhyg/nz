# 库能力 spec

- 模块：net / sock
- 对照：`netwib-doc_html/` socket 段 + `net/sock*.h`；netwox `modules/sock.c`
- 状态：implemented（REAL/REALEASY/VIRT 的 UDP/TCP 客户与单/多客户服务端；TCP 客户端本地绑定、IPv4 `IP_OPTIONS` 注入、假通道、VIRT 链路状态机与 TCP 多客户端并行回显）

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
  `close` 幂等；支持 REAL、REALEASY 与 VIRT。macOS/Linux 使用
  `std.posix.poll` 等待；TCP 客户端显式本地地址/端口时在 Unix 先绑定再连接，
  并可用 `IP_OPTIONS` 在连接前注入 IPv4 options。Windows `std.Io` 无本地绑定/
  socket option 注入路径仍返回 `NotImplemented`；Unix 已支持本地绑定与
  IPv4 options 注入。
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
- TCP 客户端本地绑定已落地：显式 `local_ip`/`local_port` 或 IPv4 options
  存在时，Unix 先按 `std.Io.net.IpAddress.bind` 绑定流套接字，再通过 POSIX
  `connect` 连接；绑定 `local_port == 0` 后从 `getsockname` 读回系统分配端口。
  UDP 客户/服务端、TCP 客户/监听在 Unix 均通过 `setsockopt(IP_OPTIONS)` 注入
  合法（≤40 字节、4 字节对齐）的 IPv4 options，并用 `getsockopt` 验证。
- VIRT 已落地到 `net/sock_virt.zig`：`SockInfo` 的完整虚拟配置（网卡、本地 IP、
  本地 MAC、客户端远端 IP/MAC）打开 `Sniff` + `LinkSpoof` 组合通道，直接构造
  Ethernet/IP/UDP 或 Ethernet/IP/TCP 帧；UDP 客户/服务端支持端口匹配、来源学习
  与 `sendTo` 回写，TCP 状态机覆盖三次握手、序号确认、最多 16 段有限乱序缓存、
  PSH/ACK、FIN/RST 与 5 次重传。虚拟端口为 0 时随机取 1024–65535。
- TCP 多客户服务端在 `TcpServer.accept` 层面可并发接受连接，每连接返回独立的
  `TcpClient`；工具 91 `tcp-mulser` 通过 `std.Io.Group` 为每个连接并行运行
  echo 状态机，并用互斥锁串行化屏幕输出。`sock_virt_real_probe` 在 Linux/macOS
  真机上按候选设备探测并打开/关闭 Sniff+LinkSpoof 通道（优先 `en*`，逐个
  验证真实通道并立即关闭，不发送帧）；不依赖 macOS 粗略设备分类的首项。
  CI 特权步骤以 `-Drequire-privileged-tests=true` 禁止跳过，任一候选都打不开
  时失败而非跳过。
- 本机一次性回环冒烟分别验证真实 UDP 客户端与服务端收发/端口匹配；CI
  仍只依赖假通道，不对公网、不依赖 root。
- `serverLocalIp` 统一 Udp/Tcp 服务端未指定 `local_ip` 时的地址族选择；
  `sock_server_realeasy_ip4` 用默认 `.ip4` 真实绑定 `0.0.0.0:0`，与 IPv4
  客户端在回环完成 request/response 往返。
- `effectiveClientInitMode` 同时检查 `init_mode` 与 `device` / 源/目的 MAC；
  虚拟字段存在时，即使调用方保留默认 `.real`，UDP/TCP 客户端也按 VIRT
  路由；缺少设备/本地 IP/必要 MAC 时返回 `InvalidParameter`，完整配置进入虚拟
  通道，不静默走真实套接字。
- `FakePortAllocator` 在 1024–65535 循环分配确定性端口；
  `FakeUdpClient.initWithInfo` / `FakeTcpClient.initWithInfo` 按 REAL 配置
  模拟 `local_port == 0` 时由系统分配临时端口；显式本地 IP/端口原样保留。
- `sock_real_ignored_in_ci` 直接打开真实 UDP 客户端绑定 `0.0.0.0:0`，
  断言系统分配非零本地端口并关闭；端点仅为 `127.0.0.1:9` 的本地配置，
  不发包、不访问外网，平台不支持时显式跳过。

## 非目标

- 不在本 spec 定义 perf 消息格式（见 [transport/_common.md](../netwox/transport/_common.md)）
- 不为每个工具复制 keyboard 循环
- 不对公网连未授权目标
- IPv6 extensions 对照上游 `net/sock.c` 仅保存字段，不注入系统套接字，不把该字段
  伪装成已生效能力
- Windows 的 `std.Io` 无本地绑定/socket option/VIRT 后端；Linux/macOS 为 CI 与
  特权探针覆盖的受支持平台

## 验收

- [x] `sock_udp_init_mode_routing`：REAL/REALEASY/VIRT 分类
- [x] `sock_udp_client_virt_family_and_ip_options`：VIRT 缺参、地址族冲突、非法 options 显式失败；REAL `IP_OPTIONS` 成功注入
- [x] `sock_fake_udp_records_send_and_replies`：假客户端记录发送、超时并回放响应
- [x] `sock_std_address_mapping_preserves_family_and_port`：地址族与端口映射
- [x] `sock_udp_server_virt_ip_options_and_wrong_type`：服务端类型/非法 options 显式失败；合法 IPv4 options 注入且 IPv6 extension 字段保留
- [x] `sock_fake_udp_server_records_reply_to_requester`：假服务端按来源回写
- [x] `sock_tcp_client_rejects_virt_and_supports_local_bind_options`：VIRT 缺参/非法端点显式失败；Unix 本地绑定 + IPv4 options 后完成回环 TCP 往返
- [x] `sock_fake_tcp_records_query_and_streams_replies`：假 TCP 记录写出、按缓冲分片回放并报告超时/EOF
- [x] `sock_tcp_line_reader_handles_lf_crlf_bare_cr_and_fragments`：跨分片文本行与三种行结束符
- [x] `sock_tcp_line_reader_strips_trailing_cr_at_eof`：EOF 非空尾行清洗
- [x] `sock_tcp_line_reader_timeout_zero_expires_immediately`：零超时立即到期与已缓冲完整行
- [x] `sock_tcp_line_reader_raw_read_drains_buffered_body`：行解析后原始续读不丢预读字节
- [x] `sock_tcp_server_virt_ip_options_and_wrong_type`：监听类型/非法 options 显式失败；合法 IPv4 options 注入
- [x] `sock_tcp_server_loopback_accept_roundtrip`：真实回环监听、接受、对端/本地端口与双向收发
- [x] `sock_tcp_server_accepted_local_address_on_wildcard_bind`：通配监听接受后保留实际本端 IP
- [x] `sock_fake_tcp_server_yields_scripted_clients`：假服务端按脚本交付连接并结束
- [x] `sock_server_realeasy_ip4`：未给 `--src-ip` + 缺省 `--iptype` 走 ip4 REALEASY，通配绑定并完成 IPv4 UDP 往返
- [x] `sock_virt_when_device_set`：客户给 `--device`/MAC 时推导为 VIRT；缺完整虚拟参数显式 `InvalidParameter`，不静默走 REAL
- [x] `sock_src_port_zero_system`：REAL UDP/TCP 客户 `--src-port 0` 由假后端分配非零临时端口；显式 UDP/TCP 本地端口保留
- [x] `virt_udp_packet_observation_matches_built_frame`：VIRT UDP 构造帧可由链路解码器还原端点和载荷
- [x] `virt_tcp_core_reorders_acknowledges_and_handles_fin`：VIRT TCP 乱序缓存、ACK 序号推进与 FIN 占号
- [x] `sock_virt_real_probe`：Linux/macOS 特权步骤真实打开/关闭 VIRT Sniff+LinkSpoof 通道，禁止跳过
- [x] `sock_real_ignored_in_ci`：真实回环 UDP 客户端由系统分配非零本地端口；不支持平台跳过

## 覆盖率

库代码目标 ≥ 95%。缺口：特权网络路径在 CI 不计入覆盖；VIRT 真实报文交互
依赖网卡权限，CI 只做通道打开/关闭探针，协议打包与 TCP 状态机由纯协议测试
覆盖；Windows `std.Io` 平台能力按非目标隔离。

## 依赖

[err.md](err.md)、[net-addr.md](net-addr.md)、[net-device.md](net-device.md)、[net-sniff.md](net-sniff.md)、[net-spoof.md](net-spoof.md)、[pkt.md](pkt.md)
