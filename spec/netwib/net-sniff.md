# 库能力 spec

- 模块：net / sniff
- 对照：`netwib-doc_html/netwib/net.html` sniff 段 + `net/sniff*.h`
- 状态：implemented（假后端 + Linux AF_PACKET + macOS BPF + BPF 子集过滤器 +
  IPv4/IPv6 地址、IPv6 扩展头链端口与服务名过滤 + rawip 链路剥离 + 可叠加 IP 重组/
  TCP 重排读过滤器 + Linux 打开后降权 + `len`/`byte` 与完整载荷算术表达式）

## 能力

打开嗅探通道，按网卡与 BPF/pcap 过滤读包，并报告该通道 DLT。可选挂上 IP 重组与 TCP 序号重排（语义见 [pkt.md](pkt.md)，允许丢包）。

本地默认测试走**假后端**：注入事先准备的帧（或 [record.md](record.md) 回放），
不打开真网卡。GitHub Actions 在 Linux/macOS runner 上通过 `sudo` 运行
`lib/nz_net` 测试并传 `-Drequire-privileged-tests=true`；真实 AF_PACKET /
BPF 探测权限不足会失败而不会跳过，仍不对公网。

过滤语义对齐 libpcap BPF 的常用子集（IPv4/IPv6 `host`/`net`、
TCP/UDP `port`/`portrange` 数值或服务名、IPv6 最多 4 个扩展头链端口追踪、
`tcp`/`udp`/`icmp`/`icmp6`/`arp`/`rarp`、
`ip`/`ip6`、`len` 常量关系与 `less`/`greater`、`byte offset (=|==|<|>) value`、
`ether|ip|ip6[expr(:size)] relop expr` 动态索引、嵌套访问器、括号与算术运算、
`ether host`、`and/or/not`、括号）。服务名在真实通道打开时读取
`/etc/services`，假后端/纯编译器使用内置常用表或调用方注入表；协议限定名
会同时检查端口与 TCP/UDP。**决策（2026-12-09，方案 A）**：
自研 BPF 子集编译器（纯 Zig，Linux `SO_ATTACH_FILTER` 与 macOS `BIOCSETF`
共用字节码），不链 libpcap；`tcp[...]`/`udp[...]`、`protochain` 等未纳入本
子集的语法显式报错。假后端可用预过滤夹具代替。

`--rawip` 时通道 DLT 为 `raw`（从 IP 头起）；否则为该网卡 sniff DLT（工具 13）。

Linux 打开通道后可降权到 nobody（工具 7 `--losepriv`）；降权失败则报错。测试不要求真降权。

## Zig 形状

`openWithOptions(device, OpenOptions{ filter, rawip }) !Sniff` + `dlt()` + 读下一帧；
旧 `open(device, filter)` 保持等价默认路径。重组/重排是可叠的读过滤器，不是
每工具一份。禁止 `netwib_*`。本闸不加运行时依赖。

读过滤 API 为 `ReadFilters(Source).init(allocator, io, source, ReadFilterOptions)`，
保持 `dlt()`、`read(buffer, timeout_ms)`、`ended()` 形状；`ip_reassembly` 与
`tcp_reorder` 可分别开启或叠加，顺序固定为先 IP 重组、再 TCP 重排（对照
`netwib_io_init_sniff_ip`）。`deinit()` 只释放过滤器缓存，底层 `source` 仍由
调用方关闭。

### 已实现（首期切片，2026-12-08）

- `Sniff.open(io, allocator, device, filter)`：Linux 走 AF_PACKET 裸 syscall
  （零 libc，`socket/bind/ioctl(SIOCGIFINDEX)`）；macOS 走 `/dev/bpf`
  （`BIOCSBLEN/BIOCSETIF/BIOCIMMEDIATE/BIOCGDLT`，libc 触点已登记
  `doc/syscall-surface.md`），一读多帧由 `bpf.FrameIterator` 切分，DLT 按
  `BIOCGDLT` 映射 ether/raw/other。`filter` 经 `bpf_filter.compile` 编为经典
  BPF（方案 A 子集：IPv4/IPv6 host/net 与 TCP/UDP port/portrange 数值或服务名、
  IPv6 扩展头链最多 4 跳端口追踪、tcp/udp/icmp/icmp6/arp/rarp/ip/ip6、ether host +
  `len <op> N`/`less N`/`greater N`、`byte offset op value`、
  `ether|ip|ip6[offset(:size)] [& mask] op value`、and/or/not/括号），IPv6 地址
  支持 128 位 host 与 0–128 位任意前缀 CIDR；
  Linux `SO_ATTACH_FILTER`、macOS `BIOCSETF` 共用字节码；超出子集返回参数错误。
- `dlt()` 返回通道 DLT（Linux 恒 ether；macOS 按 `BIOCGDLT` 映射
  ether/raw/other；`Dlt.asText` 供工具 13 展示）；`read(buffer, timeout_ms)`
  带 poll 超时，超时返回 null。
- `FakeSniff.fromFrames(frames)`：按序交出预置帧，返回类型与真通道一致
  （错误联合），同一段调用代码可注入两种后端；`FakeSniff.withFilter`
  在构造时编译同一套 BPF 程序，读取时跳过不匹配帧，`close()` 释放程序。
- 真路径需 CAP_NET_RAW/root；CI 的 Linux/macOS runner 以受控 root 身份执行
  真实打开/关闭探针，本地无权限时仍可跳过。
- `OpenOptions.rawip`：底层仍按原链路 DLT 打开并挂接 BPF；读路径按源 DLT
  剥离 Ethernet 头，只交付 IPv4/IPv6 报文，非 IP 帧继续读下一帧；`dlt()`
  固定报告 `raw`。Linux/macOS 共用提取逻辑，未知 DLT 不伪装为 raw。

### 读过滤管线（2026-12-10）

- `ReadFilters(Source)` 可包装 `Sniff` 或 `FakeSniff` 等读源；`ReadFilterOptions`
  控制 IPv4/IPv6 分片重组与 TCP 序号重排。未知/其它 DLT 下两者均透传。
- 一次 `read` 的参数 `timeout_ms` 作为整次等待预算；分片未齐、乱序缓存、
  窗口外、重复 TCP 包或冲突重叠分片组会继续向底层读取。`ended()` 在底层
  读尽但仍有可按序交付的 TCP 缓存时返回 false。
- 重组结果或重排缓存超过调用方 `buffer` 时返回 `InvalidParameter`，已分配
  包均在返回前释放。TCP 窗口、30 秒过期与 SYN/FIN 占号语义由
  [pkt.md](pkt.md) 的 `IpReassembler` / `TcpReorderer` 统一实现，不在嗅探层
  复制协议逻辑。

## 非目标

- 不实现 spoof 发送（后续 `net-spoof`）
- 不在本 spec 解析 DNS/DHCP（shw）
- 不对公网抓包
- 不实现本子集外的 `tcp[...]`/`udp[...]` 传输层下标访问、`protochain`、网关/
  广播等完整 libpcap 语法；遇到时显式返回错误

## 验收

首期切片已覆盖：

- [x] `sniff_fake_yields_injected`：假通道按序交出注入的两帧
- [x] `sniff_fake_dlt_ether`：假 ether 网卡 DLT 为 `ether`
- [x] `sniff_filter_compiles_and_attaches_on_real_path`：非法过滤器在打开通道前报参数错误
- [x] `sniff_filter_host_predicate`：`host 1.2.3.4` 的 BPF 语义（解释器求值）
- [x] `bpf_filter_*`：端口/裸端口/host/net/ether host/portrange/否定/组合/拒绝子集外语法
- [x] `bpf_filter_ipv6_host_and_net`：IPv6 128 位 host、src/dst、非整字 `/33` CIDR；
  `::/0` 全 IPv6 匹配与 IPv4 帧隔离
- [x] `bpf_filter_ipv6_transport_ports`：IPv6 固定头 TCP/UDP `port`/`portrange`、
  `src`/`dst`、双栈 `tcp`/`udp`/`port` 及 `ip6 and tcp port` 组合
- [x] `bpf_filter_ipv6_extension_port_chain`：最多 4 个
  Hop-by-Hop/Destination/Routing/AH 扩展头、AH 长度、`tcp`/`udp`/裸端口、
  五扩展头边界与 Fragment 停止
- [x] `bpf_filter_service_names`：默认服务名、协议限定、别名、自定义
  `/etc/services` 文本、同名多端口显式拒绝与未知服务名报错
- [x] `bpf_filter_length_expressions`：`len` 六种关系、`less`/`greater`、
  无空格/十六进制常量、布尔组合及非法/算术表达式拒绝
- [x] `bpf_filter_byte_expressions`：单字节偏移加载、`=`/`==`/`<`/`>`、
  十六进制常量、越界读取、布尔组合及旧版 libpcap 不支持语法拒绝
- [x] `bpf_filter_packet_accessors`：`ether`/`ip`/`ip6` 1/2/4 字节常量偏移、
  位掩码与六种关系比较，越界和不支持层显式处理
- [x] `bpf_filter_packet_arithmetic`：索引/宽度常量算术表达式、`+ - * / % & | ^ << >>`
  运算链、C 优先级、除零拒绝、动态索引、嵌套访问器与多访问器括号表达式
- [x] `bpf_filter_official_ip_or_not_ip`：官方 net_sniff 过滤器 `ip or not ip`（恒真）
- [x] `sniff_rawip_dlt_raw`：rawip 模式 DLT 为 `raw`；Ethernet IPv4/IPv6 帧剥链后交付 IP 包，非 IP 帧跳过

默认与无特权本地测试走假后端；Actions 的 Linux/macOS runner 以 sudo 实际
执行 `sniff_real_privileged_probe` 打开/关闭本机 Ethernet 或回环通道并验证
DLT，`require-privileged-tests` 禁止把权限失败降级为 skip。真实抓包内容与
发送仍不在 CI 进行。

后续分期：

- [x] `sniff_fake_filter_host_predicate`：假后端使用编译后的 `host 1.2.3.4` 只交付匹配帧
- [x] `sniff_ip_reassembly_filter`：乱序 IPv4 分片经读过滤器重组后完整交付
- [x] `sniff_tcp_reorder_filter`：TCP 100/103/102/101 重排为 100/101/102/103，重复 100 丢弃
- [x] `sniff_tcp_reorder_syn_and_wrap`：SYN 占序号、`0xffffffff -> 0` 回绕和缓存弹出
- [x] `sniff_ip_reasm_tcp_reorder_stack`：IP 重组后接 TCP 重排，顺序固定为先进重组、再重排
- [x] `sniff_drop_privileges_sequence`：从 `/etc/passwd` 解析 `nobody`，按
  `setgid → setgroups(0) → setuid` 顺序执行；任一步失败立即停止并报错
- [x] `sniff_real_privileged_probe`：优先选 Ethernet、其次回环，打开真实
  AF_PACKET/BPF 通道验证 DLT 并关闭；CI 开启 `require-privileged-tests`
  后权限不足直接失败，不再跳过

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：真实 BPF 过滤执行与数据帧接收仍只在假后端
计入覆盖；真实平台分支只在 Actions 特权步骤做打开/关闭探针。

## 落地记录

2026-12-10：新增 `OpenOptions` 与 `Sniff.openWithOptions`；Linux AF_PACKET /
macOS BPF 仍按底层链路 DLT 捕获并挂接过滤器，rawip 读路径剥离 Ethernet 头，
只返回从 IPv4/IPv6 头开始的切片，`dlt()` 报告 `raw`。旧 `Sniff.open` 签名
保持不变。工具 7–11 已接入相应 DLT、`FilteredChannel` 与过滤器能力。

- `FakeSniff.withFilter` 复用 `bpf_filter.compile` 与解释器执行过滤，构造后
  拥有程序并由 `close()` 释放；`sniff_fake_filter_host_predicate` 回放
  host 匹配、host 不匹配与 ARP 三帧，只交付目标 IPv4 帧。
- BPF 编译器扩展 IPv6 `host`/`net`：解析完整或 `::` 压缩地址及 0–128 位
  前缀，在 Ethernet 帧偏移 22/38 对源/目的地址做分字掩码比较；IPv4 地址
  谓词同步补 EtherType 约束。IPv6 端口、IPv4/IPv6 协议组合冲突显式报
  `Unsupported`，避免按 IPv4 偏移误判。
- BPF 端口编译器支持双栈语义：无扩展头时读取 IPv6 固定头端口偏移 54/56；
  `icmp port` 与 `protochain` 等未支持组合显式返回 `Unsupported`。
- IPv6 扩展头链端口追踪：BPF 解释器扩展 X 寄存器、16 字 M 暂存、`LD|IND`、
  `ST`/`LDX MEM`、`TAX`/`TXA` 与 ALU X；编译器从固定头 next-header 起
  有界展开最多 4 个 Hop-by-Hop/Routing/Destination（8×(len+1)）与
  AH（4×(len+2)）扩展头，定位 TCP/UDP 端口；Fragment 头或更深链停止。
- 服务名解析：`bpf_filter.compileWithServices` 接受注入条目，
  `compileWithServiceText` 解析 `/etc/services`（忽略注释、支持别名、忽略非
  TCP/UDP 行），`Sniff.open` 读取系统 `/etc/services` 并在读取失败时回退
  内置常用表。服务名端口与协议绑定，`udp port http`、未知服务或同名多端口
  显式失败，不静默按错误协议匹配。
- BPF 长度表达式：`len` 支持 `= == != < <= > >=` 对比 u32 常量，
  `less`/`greater` 分别映射 `<=`/`>=`；编译使用 `BPF_LD|BPF_W|BPF_LEN`
  与既有 `JEQ/JGT/JGE`，支持无空格和 `0x`/`0o`/`0b` 常量。
- BPF `byte` 表达式：按旧版 libpcap 语法实现
  `byte <offset> (=|==|<|>) <value>`，使用 `BPF_LD|BPF_B|BPF_ABS` 单字节
  加载与 `JEQ/JGT/JGE` 比较；越界读取由解释器按加载失败处理。`!=`、
  位运算与算术操作数保持语法错误。
- BPF 载荷算术表达式：解析为递归 AST 与后置节点，`ether`/`ip`/`ip6` 访问器
  支持动态索引、嵌套访问器、括号、任意多个访问器、`len` 与
  `+ - * / % & | ^ << >>`；编译用 M 槽栈和 X 寄存器发射 BPF，比较阶段以
  `JEQ/JGT/JGE | BPF_X` 跳转。常量传播拒绝除零/越界移位；栈超过 16 槽、
  `tcp[...]`/`udp[...]` 等上层访问显式 `Unsupported`。
- 新增 `ReadFilters(Source)` 与 `ReadFilterOptions`，按 IP 重组→TCP 重排顺序
  串接库层过滤器；`TcpReorderer` 独立实现首个包定基准、窗口内缓存、按序
  弹出、重复/旧包丢弃、SYN/FIN +1 与 32 位回绕。四组 sniff 读过滤测试
  使用 `FakeSniff` 回放，验证缓冲所有权与输出顺序。
- 新增 `dropPrivilegesToNobody`：Linux 读取 `/etc/passwd` 的 `nobody`
  uid/gid，经注入操作抽象完成 `setgid`、清空附加组、`setuid`；真实路径只用
  `std.os.linux` 裸 syscall，非 Linux 与上游同为无操作。测试注入假操作验证
  调用顺序与逐步失败，不真实修改测试进程凭据。
- `sniff_real_privileged_probe` 通过系统设备表优先选 Ethernet、否则回环；
  默认本地无权限时跳过；GitHub Actions 特权步骤使用
  `-Drequire-privileged-tests=true` 在 Linux/macOS 上以 sudo 真开 AF_PACKET /
  BPF，权限或设备失败即测试失败，成功后验证 DLT 与 `ended()` 并关闭。

## 依赖

[err.md](err.md)、[net-device.md](net-device.md)、[pkt.md](pkt.md)、[record.md](record.md)
