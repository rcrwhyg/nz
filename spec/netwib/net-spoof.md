# 库能力 spec

- 模块：net / spoof
- 对照：`netwib-doc_html/` sniff/spoof 段 + `net/spoof*.h`
- 状态：implemented（假后端 + Linux AF_PACKET/raw IPv4+IPv6 + macOS BPF
  链路写/raw IPv4 + 全部 spoofip 策略、link 分片与平台能力探测；macOS raw
  IPv6 由 Darwin 内核限制明确返回 `NotAvailable`，Windows 属平台非目标）

## 能力

打开伪造发送通道，把已组好的帧写出去。两条路径：

1. **链路**：按网卡打开；工具 32–37、140–143 要求 DLT 为 `ether`，否则失败。
2. **IP**：`--spoofip`（缺省 `best`=`linkraw`）决定先 raw 还是先 link、源 MAC 填还是留空；通道按报文首字节选择 IPv4 或 IPv6 后端。取值与别名见 [spoof/_common.md](../netwox/spoof/_common.md) 与工具 12。

组包本身走 [pkt.md](pkt.md)（自动 checksum vs 字面高级字段；`ip4-id` / `tcp-seqnum` 未指定则随机）。本 spec 只负责发出去。

默认测试用**假后端**：记下发出的字节与选用的路径，不打真网。真路径由
`privileged-tests` 控制；GitHub Actions 的 Linux/macOS runner 以 sudo 执行
打开/关闭探针，`require-privileged-tests` 禁止跳过，不向网络发送帧。仅本机 /
实验室 / 书面授权目标。

## Zig 形状

`openSpoofLink(device) !Spoof` + `openSpoofIp(...) !Spoof` + `send(data)`。禁止 `netwib_*`。本闸不加运行时依赖。

### 已实现（首期切片，2026-12-08）

- `LinkSpoof.open(io, device)`：Linux 走 AF_PACKET 裸 syscall（零 libc，
  `socket(AF_PACKET, SOCK_RAW)/ioctl(SIOCGIFINDEX)/sendto`，见
  `doc/syscall-surface.md`）；macOS 打开可写 `/dev/bpfN`、绑定设备并设置
  `BIOCSHDRCMPLT` 后 `write()` 伪造帧；只接受 `DLT_EN10MB`，非 Ethernet
  DLT 的接口返回 `NotAvailable`（后端已实现，该接口不提供 Ethernet 链路，
  不误报 `NotImplemented`）；其他平台返回 `NotAvailable`。
- `LinkSpoof.dlt()` / `FakeSpoof.dlt()`：报告通道 DLT；链路通道当前为 `ether`。
- `send(frame)`：帧须含完整以太网头（≥ 14 字节）；目标 MAC 与 ethertype
  取自帧本身（`sockaddr_ll` 的 `sll_halen/address/protocol`）。
- `sendLinkFrame(channel, frame)` 在发送前强制通道 `dlt() == .ether`；
  非 Ethernet（如假 raw 通道）返回 `InvalidParameter` 且不写出；`IpSpoof`
  的 link 路径及假后端验收复用该护栏。
- `spoof_real_privileged_probe` 逐个探测候选 Ethernet 设备打开真实链路，并
  打开 raw IPv4 后端；Linux 同时打开 raw IPv6 后端；不做真实发包。三项探针
  不能互相掩盖失败。本地无权限时跳过；GitHub Actions Linux/macOS runner 以
  sudo 运行且 `-Drequire-privileged-tests=true` 禁止 skip，权限/设备失败即
  失败。
- `FakeSpoof.init(allocator)`：记录发出的帧，供测试断言。
- 真路径需 CAP_NET_RAW/root；CI 特权步骤真实打开并关闭后端，不发送数据。

### IP 路径首期

- `IpSpoofStrategy.parse` 覆盖全部名称与别名：`raw`、`linkf`、`linkb`、
  `linkfb`、`rawlinkf/b/fb`、`linkf/b/fbraw`、`link`、`rawlink`、`linkraw`、
  `best`；`best` 等计划按 link/raw 顺序与源 MAC 模式表示。
- `IpSpoof.open` 惰性选择后端；`RawIpSpoof` 在 Linux 按报文版本走
  `AF_INET` 或 `AF_INET6` 的 `SOCK_RAW/IPPROTO_RAW`，分别设置
  `IP_HDRINCL` / `IPV6_HDRINCL` 裸 syscall；macOS 通过 libc raw socket
  支持 IPv4 `IP_HDRINCL` 打开与发送。Darwin `man 4 ip6` 明确说明 raw IPv6
  发送缓冲不会被检查为含 IPv6 头，内核始终自行构造头，因此无法伪造源地址；
  macOS raw IPv6 返回 `NotAvailable`，link/`best` 策略继续可用。Windows
  不在本仓库零依赖、Linux/macOS CI 平台范围，公共入口返回 `NotAvailable`。
- link 路径按目的 IPv4/IPv6 查询本机路由与 ARP/邻居，按版本写
  EtherType `0x0800` / `0x86DD` 并构造 Ethernet 头后复用 `LinkSpoof`；
  主路径失败按策略回退。
- link 路径按上游最小 MTU 分片：IPv4 `576`、IPv6 `1280`（含 IP 头）；
  超限报文经 `pkt.ipfrag.split` 切成 IP 分片后逐片补 Ethernet 头并发送，
  未超限仍单帧直发；不读取设备 MTU（对齐 C 注释）。
- 平台边界：macOS raw IPv6 的不可用来自内核接口语义，不是未完成代码；
  `supportsRawIpv6()` 仅在 Linux 返回 true，`best` 在 macOS 经 BPF 链路发送。

## 非目标

- 不在本 spec 解析 BPF（那是 sniff）
- 不为每个工具复制编解码
- 不对公网发包
- macOS 不提供 raw IPv6（Darwin 禁止应用传入 IPv6 头；link/BPF 路径保留）
- Windows PacketDLL/WinPcap 外部驱动与 Winsock raw 路由栈不在本仓库零依赖平台范围

## 验收

首期切片已覆盖：

- [x] `spoof_link_fake_records_frame`：假链路通道记下完整以太网帧
- [x] `spoof_ip_strategy_parses_all_names`：全部 14 个 spoofip 名称/别名解析
- [x] `spoof_ip_best_is_link_then_raw`：`best` 首选 link、回退 raw
- [x] `spoof_ip_packet_family_and_link_targets`：IPv4/IPv6 报文版本、
  link 目的地址与 EtherType
- [x] `spoof_ip_link_frame_ipv6`：IPv6 Ethernet 封装逐字节正确
- [x] `spoof_link_fragments_at_minimum_mtu`：IPv4 超 576、IPv6 超 1280 自动
  分片并逐片封 Ethernet；假链路帧限长、EtherType、重组还原与小包单帧
- [x] `spoof_link_rejects_non_ether`：假 raw DLT 通道失败且不记录发送；ether 通道正常发送
- [x] `spoof_real_privileged_probe`：逐个探测 Ethernet 的真实链路并打开/关闭
  raw IPv4 后端；Linux 同时验证 raw IPv6 后端；三项均须成功、不发帧；CI 用
  `-Drequire-privileged-tests=true` 禁止跳过
- macOS `LinkSpoof.open` 对非 Ethernet DLT 接口返回 `NotAvailable`，由 VIRT
  特权探针逐个探测可用 Ethernet 接口；不把接口类型不匹配伪装成未实现。
- [x] `spoof_raw_ipv6_platform_matrix`：Linux 支持 raw IPv6，macOS raw IPv6
  明确返回 `NotAvailable`

常规本地 CI 以假后端验证行为；GitHub Actions 特权步骤真开平台后端并关闭，
不向网络发送帧。

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：真实发送内容不在 CI 执行，平台后端仅验证
打开/关闭探针；macOS raw IPv6 的 OS 限制和 Windows 外部驱动边界已明确记录。

## 依赖

[err.md](err.md)、[net-device.md](net-device.md)、[pkt.md](pkt.md)
