# 库能力 spec

- 模块：net / sniff
- 对照：`netwib-doc_html/netwib/net.html` sniff 段 + `net/sniff*.h`
- 状态：partial（假后端 + Linux AF_PACKET + macOS BPF + BPF 子集过滤器 +
  rawip 链路剥离；重组/重排读过滤器、过滤器扩展与降权待续）

## 能力

打开嗅探通道，按网卡与 BPF/pcap 过滤读包，并报告该通道 DLT。可选挂上 IP 重组与 TCP 序号重排（语义见 [pkt.md](pkt.md)，允许丢包）。

默认测试走**假后端**：注入事先准备的帧（或 [record.md](record.md) 回放），不打开真网卡。真路径可 `cfg` + `privileged-tests`；CI 不依赖 root、不对公网。macOS CI 不假设 BPF 设备可用。

过滤语义对齐 libpcap BPF 的常用子集（`host`/`net`/`port`/`portrange`/`tcp`/`udp`/`icmp`/`arp`、`and/or/not`、括号）。**决策（2026-12-09，方案 A）**：自研 BPF 子集编译器（纯 Zig，Linux `SO_ATTACH_FILTER` 与 macOS `BIOCSETF` 共用字节码），不链 libpcap；超出子集显式报错。假后端可用预过滤夹具代替。

`--rawip` 时通道 DLT 为 `raw`（从 IP 头起）；否则为该网卡 sniff DLT（工具 13）。

Linux 打开通道后可降权到 nobody（工具 7 `--losepriv`）；降权失败则报错。测试不要求真降权。

## Zig 形状

`openWithOptions(device, OpenOptions{ filter, rawip }) !Sniff` + `dlt()` + 读下一帧；
旧 `open(device, filter)` 保持等价默认路径。重组/重排是可叠的读过滤器，不是
每工具一份。禁止 `netwib_*`。本闸不加运行时依赖。

### 已实现（首期切片，2026-12-08）

- `Sniff.open(io, allocator, device, filter)`：Linux 走 AF_PACKET 裸 syscall
  （零 libc，`socket/bind/ioctl(SIOCGIFINDEX)`）；macOS 走 `/dev/bpf`
  （`BIOCSBLEN/BIOCSETIF/BIOCIMMEDIATE/BIOCGDLT`，libc 触点已登记
  `doc/syscall-surface.md`），一读多帧由 `bpf.FrameIterator` 切分，DLT 按
  `BIOCGDLT` 映射 ether/raw/other。`filter` 经 `bpf_filter.compile` 编为经典
  BPF（方案 A 子集：host/net/port/portrange/tcp/udp/icmp/icmp6/arp/rarp/ip/ip6/
  ether host + and/or/not/括号），Linux `SO_ATTACH_FILTER`、macOS `BIOCSETF`
  共用字节码；超出子集返回参数错误。
- `dlt()` 返回通道 DLT（Linux 恒 ether；macOS 按 `BIOCGDLT` 映射
  ether/raw/other；`Dlt.asText` 供工具 13 展示）；`read(buffer, timeout_ms)`
  带 poll 超时，超时返回 null。
- `FakeSniff.fromFrames(frames)`：按序交出预置帧，返回类型与真通道一致
  （错误联合），同一段调用代码可注入两种后端；`FakeSniff.withFilter`
  在构造时编译同一套 BPF 程序，读取时跳过不匹配帧，`close()` 释放程序。
- 真路径需 CAP_NET_RAW/root；CI 全走假后端。
- `OpenOptions.rawip`：底层仍按原链路 DLT 打开并挂接 BPF；读路径按源 DLT
  剥离 Ethernet 头，只交付 IPv4/IPv6 报文，非 IP 帧继续读下一帧；`dlt()`
  固定报告 `raw`。Linux/macOS 共用提取逻辑，未知 DLT 不伪装为 raw。

### 待续

- 重组/重排读过滤器
- 过滤器扩展（IPv6 host/port、服务名、`len`/`byte` 表达式）
- `--losepriv` 降权

## 非目标

- 不实现 spoof 发送（后续 `net-spoof`）
- 不在本 spec 解析 DNS/DHCP（shw）
- 不对公网抓包

## 验收

首期切片已覆盖：

- [x] `sniff_fake_yields_injected`：假通道按序交出注入的两帧
- [x] `sniff_fake_dlt_ether`：假 ether 网卡 DLT 为 `ether`
- [x] `sniff_filter_compiles_and_attaches_on_real_path`：非法过滤器在打开通道前报参数错误
- [x] `sniff_filter_host_predicate`：`host 1.2.3.4` 的 BPF 语义（解释器求值）
- [x] `bpf_filter_*`：端口/裸端口/host/net/ether host/portrange/否定/组合/拒绝子集外语法
- [x] `bpf_filter_official_ip_or_not_ip`：官方 net_sniff 过滤器 `ip or not ip`（恒真）
- [x] `sniff_rawip_dlt_raw`：rawip 模式 DLT 为 `raw`；Ethernet IPv4/IPv6 帧剥链后交付 IP 包，非 IP 帧跳过

CI 全走假后端；Linux/macOS 真路径只做编译期与 ABI 检查（BPF 头布局经 C 探针核对），真机捕获需 root（本机 /dev/bpf* 600）。

后续分期：

- [x] `sniff_fake_filter_host_predicate`：假后端使用编译后的 `host 1.2.3.4` 只交付匹配帧
- [x] `sniff_real_ignored_in_ci`：无权限/BPF 或设备不可用时跳过；有权限时打开本机回环/以太网通道验证 DLT 并关闭

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：真 BPF 过滤器与 macOS BPF 后端在 CI 测不到；Linux AF_PACKET 路径仅编译期检查（CI 无 root），缺口写「仅假后端计入覆盖」。

## 落地记录

2026-12-10：新增 `OpenOptions` 与 `Sniff.openWithOptions`；Linux AF_PACKET /
macOS BPF 仍按底层链路 DLT 捕获并挂接过滤器，rawip 读路径剥离 Ethernet 头，
只返回从 IPv4/IPv6 头开始的切片，`dlt()` 报告 `raw`。旧 `Sniff.open` 签名
保持不变。工具 7 暂未切换，等待 record DLT 与展示层配套。

- `FakeSniff.withFilter` 复用 `bpf_filter.compile` 与解释器执行过滤，构造后
  拥有程序并由 `close()` 释放；`sniff_fake_filter_host_predicate` 回放
  host 匹配、host 不匹配与 ARP 三帧，只交付目标 IPv4 帧。
- `sniff_real_ignored_in_ci` 通过系统设备表选第一块 loopback/ethernet；
  真实打开失败于权限、设备或平台能力时跳过，成功时验证 DLT 与 `ended()`
  并通过 `defer` 关闭。CI 仍不要求 root 或 BPF 设备。

## 依赖

[err.md](err.md)、[net-device.md](net-device.md)、[pkt.md](pkt.md)、[record.md](record.md)
