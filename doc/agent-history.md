# Agent 迁移与项目记忆

本仓库从 Cursor 起步，随后用 Claude Code 推进，现在由 Codex 继续工作。为避免出现三套漂移的 agent 配置，规则与技能仍以仓库内 `.cursor/rules/` 与 `.cursor/skills/` 为 canonical 来源：这些路径是旧工具适配留下的目录名，不代表规则只属于某个 IDE。任何 agent（包括 Codex）在开始任务前都必须先读 `AGENTS.md`、`spec/_index.md`、对应 rule/skill 和本文件的当前状态。

## 迁移地图

| 旧 agent 位置 | 迁移后作用 |
|---|---|
| `AGENTS.md` | 总入口：产品边界、闸门、复刻口径、必须与禁止事项 |
| `.cursor/rules/*.mdc` | 通用治理细则：决策、范围、工作流、测试、git、Zig、编码与 nz-arg |
| `.cursor/skills/*/SKILL.md` | 工作流与领域技能正文；由 `skills/README.md` 索引 |
| `doc/gaps.md` | 已拍板决策、作废决策和待拍板事项 |
| `doc/syscall-surface.md` | libc/syscall 触点台账 |
| `doc/perf-baselines.md` | 性能基线；netwox 同机对照列仍待补 |
| `doc/capability-ledger.md` | 工具能力对账；状态源是 `src/cli/registry.zig` |

没有可见的 Claude 项目级 `CLAUDE.md`；Claude 侧的 durable memory 已经逐项沉淀到本文件和上述台账里。个人用户偏好不进入公开仓库。

## 历史阶段

1. **2026-08-18，闸 0 关闭**：建立 `AGENTS.md`、规则、目录骨架、工具索引和 skill 草案。源树随后换成完整发行版 `netw-ib-ox-ag-5.39.0/`。
2. **2026-08-19，闸 1–3 快速推进**：抽取 netwib / netwox / netwag 摘录，落成工作流与领域 skills，再按模板写库、CLI、工具和 GUI spec。
3. **Rust 期**：闸 4 与少量工具用 Rust 实现。没有书面记录说明为什么偏离最初的纯 Zig 意图；当时拉力主要是 egui 和 Rust 生态质量门，但这些决策已在 Zig 迁移时作废或重议。
4. **2026-12-07，回归 Zig 拍板**：以 2% 工具进度为最便宜切换点，把闸 4 成果按既有 spec 全量移植回 Zig，删除 Rust 期文件；doc/spec/skills 复用。迁移随 PR #6 合入 main。
5. **2026-12-08 起，syscall-first 与测试基建**：Linux 用 netlink 和 AF_PACKET 裸 syscall；macOS 因 ABI 现实保留 libc；建立能力对账、性能基线骨架和 pcap 语料约定。
6. **2026-12-09，sniff 族推进**：record/pcap reader，工具 7–11，IPv6 header codec，macOS BPF capture backend，BPF 子集 filter compiler，官方向量回放。当前 capability ledger 为 17/186 已实现。
7. **2026-12-16，record 族完成**：工具 14–20 复用 record/pkt/dat 能力，补齐显示、切片、转换、校验和、逐包发送、重组重排与整包搜索；capability ledger 更新为 24/186。
8. **2026-12-16，非网络/文件族起步**：工具 21 `conv-num` 完成数字进制转换，并修正原摘录中的十六进制示例算术错误；capability ledger 更新为 25/186。
9. **哈希库与工具 22 落地**：`dat.hash` 补齐 MD2/MD4/RIPEMD 并统一 MD5/SHA-1/SHA-2 流式接口；工具 22 `conv-str` 完成四种编码输入输出与十种摘要显示；capability ledger 更新为 26/186。
10. **工具 23 落地**：`ascii-table` 完成 0–127 与 128–255 六列表格，保留 `--all` 隐含 extended 并显示高位控制字节的原版语义；capability ledger 更新为 27/186。
11. **工具 24 落地**：`IpAddressSet.canonicalRanges` 补齐不展开大 CIDR 的合并/排除区间输出与 IPv4 点分掩码；`ip-calc` 完成 range/prefix/mask/hostname 四种形态；capability ledger 更新为 28/186。
12. **工具 25 落地**：`dir-secure` 检查目标与绝对路径祖先链的公开可写位，Windows 确认存在后视为安全；所有者/组信任缺口写入 spec；capability ledger 更新为 29/186。
13. **工具 26 落地**：`dat.encode` 补齐 `base64_wrap` 54 字节分块；`file-dump` 完成默认十六进制/ASCII dump、Base64 与其他 encode 的文件输出；capability ledger 更新为 30/186。
14. **工具 27 落地**：`file-md5` 复用 `dat.hashFile(.md5)` 顺序流式计算并输出小写十六进制；capability ledger 更新为 31/186。
15. **错误模型改造**：`ParseError`/`err.Error` 继续作为 error set 控制流，
    `nz_arg.ParseFailure` 与 CLI `Fail` 改为带类型化负载的 `union(enum)`；
    移除固定 512 字节错误缓冲与 `ParseErrorKind` 重复状态，文案改为按负载延迟渲染。
16. **工具 28 落地**：`bin-to-mixed` 按 C 实际行为输出 `dump` 文本并追加换行；提取文件类
    工具共用 streaming 读取/写入辅助；capability ledger 更新为 32/186。
17. **工具 29 落地**：`mixed-to-bin` 复用 `RecordReader(.mixed)` 顺序还原工具 28 的 dump
    文本并写出二进制；对齐 C dump 注释列与 record 行内 `#`/引号解码；capability ledger
    更新为 33/186。
18. **工具 30 落地**：`unix2dos` 按 C line IO 语义识别 LF/CRLF/CR 并统一输出 CRLF；
    文件工具辅助补齐同目录临时文件原子替换；capability ledger 更新为 34/186。
19. **工具 31 落地**：`dos2unix` 复用抽取出的 `line_endings` 行尾转换，将每行统一输出
    LF，并补齐 30↔31 往返；capability ledger 更新为 35/186。
20. **工具 127 落地**：`nz-net` 新增 C 对齐的 MD5 链式 XOR 密钥派生与状态化变异变换；
    工具 `file-xor` 通过原子写入完成可逆文件变换；capability ledger 更新为 36/186。
21. **工具 128 落地**：`file-split` 以流式缓冲按 `.1` 起编号独占写出块文件，保持
    空输入 `.1` 与整除不多建空块语义；capability ledger 更新为 37/186。
22. **工具 129 落地**：`file-join` 顺序流式拼回编号块并在首个缺号处停止，补齐
    128↔129 多位数块号往返；capability ledger 更新为 38/186。
23. **工具 186 落地**：`sleep-ms` 通过 `std.Io.sleep` 等待并提供注入 sleeper；
    测试假时钟不进行真实等待；capability ledger 更新为 39/186。
24. **工具 190 落地**：`coffee` 复用假时钟 sleeper，按杯输出进度与 ASCII 咖啡；
    capability ledger 更新为 40/186。
25. **工具 191 落地**：`gen-password` 内嵌英/法/西固定词表，复刻图像拼接、可发音
    状态机与字符绑定 variation；测试注入确定性 RNG；capability ledger 更新为 41/186。
26. **工具 216 落地**：`beep` 以 stdout BEL 作为真实蜂鸣副作用，`-a` 按
    800/600/400/200ms 间隔共响 5 次；测试使用注入 beeper 与假时钟；capability ledger
    更新为 42/186。
27. **工具 219 落地**：`file-hash` 复用流式文件哈希，按工具 22 的十种算法与开关
    输出摘要；默认全开规则保持 C 语义；capability ledger 更新为 43/186。
28. **工具 220 落地**：`file-b64-enc` 使用 54 字节 wrap 编码并补 C 对齐尾随换行，
    空输入保持空文件；capability ledger 更新为 44/186。
29. **工具 221 落地**：`file-b64-dec` 逐行 strip 后解码，并收紧 `dat` Base64
    解码的长度/填充/尾位校验；补齐 220↔221 往返；capability ledger 更新为 45/186。
30. **工具 32 落地**：非网络/文件族完成，进入 spoof 族；`spoof-eth` 使用库层
    Ethernet 组帧、mixed 载荷、array+dump 显示和假通道测试；capability ledger
    更新为 46/186。
31. **工具 33 落地**：`spoof-eth-arp` 复用库层 ARP/Ethernet 组包，补齐
    `ArpOperation` 的 RARP 3/4；抽出 spoof 共用默认 MAC 与 array 显示，
    capability ledger 更新为 47/186。
32. **工具 34 落地**：`spoof-eth-ip4` 使用库层 IPv4/Ethernet 组包，补齐
    reserved 位与 IHL 校验，实现高级字段按字面重装、可注入随机 ID 和
    IPv4 array/原始 dump 显示；capability ledger 更新为 48/186。
33. **工具 35 落地**：`spoof-eth-ip4-udp` 使用分层 Eth+IPv4+UDP 组包，
    补齐 UDP 字面长度保留完整载荷语义、UDP array 显示与共享 RNG；
    capability ledger 更新为 49/186。
34. **工具 36 落地**：`spoof-eth-ip4-tcp` 补齐 `TcpHeader` 编码、options
    与伪头校验和，支持全部标志/保留位和字面 doff/checksum；capability
    ledger 更新为 50/186。
35. **工具 37 落地**：`spoof-eth-ip4-icmp4` 补齐 ICMPv4 11 种已实现类型、
    默认消息体、校验和与 ICMP4 显示；capability ledger 更新为 51/186。
36. **工具 38 落地**：`spoof-ip4` 接入 IP 级发送通道、全部 `spoofip` 策略
    解析与 Linux raw/link 回退；capability ledger 更新为 52/186。
37. **工具 39 落地**：`spoof-ip4-udp` 复用 IP 级策略通道与 UDP 字面长度语义，
    完成 IP+UDP 组包、高级字段重装与相关测试；capability ledger 更新为
    53/186。
38. **工具 40 落地**：`spoof-ip4-tcp` 复用 IP 级策略通道与 TCP 编解码，
    完成 IP+TCP 组包、高级字段字面重装与相关测试；capability ledger 更新为
    54/186。
39. **工具 41 落地**：`spoof-ip4-icmp4` 复用 IP 级策略通道与 ICMPv4 编解码，
    完成 IP+ICMPv4 组包、高级字段字面重装与相关测试；capability ledger
    更新为 55/186。
40. **工具 42 落地**：库层补 IPv4 分片并抽取 spoof 样本共享构造器；
    `spoof-sample` 完成五个硬编码样本、8 字节取整分片、逐片显示与发送；
    capability ledger 更新为 56/186。
41. **工具 43 落地**：抽取 spoof 样本共享运行器，`spoof-sample-noop`
    复用样本构造与分片链路并固定附加 `01 01 01 00` IPv4 options；
    capability ledger 更新为 57/186。
42. **工具 44 落地**：抽出样本 IPv4 options 常量，`spoof-sample-rr`
    固定附加满长 Record Route；补齐首片保留、后续片不复制 RR 的分片验证；
    capability ledger 更新为 58/186。
43. **工具 45 落地**：样本运行器支持动态 IPv4 options；`spoof-sample-lsrr`
    实现 IPS_U 地址解析与最多 9 地址的 LSRR 编码，capability ledger
    更新为 59/186。
44. **工具 46 落地**：`spoof-sample-ts` 复用共享运行器与样本构造器，
    固定附加无 END 的满长 Timestamp 选项并补齐不可复制分片验证；
    capability ledger 更新为 60/186。
45. **工具 47 落地**：`spoof-sample-ipts` 固定附加 36 字节 IP Timestamp
    选项（flag IPTS），补齐 IHL=14 与不可复制分片验证；capability ledger
    更新为 61/186。
46. **工具 48 落地**：`spoof-sample-ippts` 解析 `--ip4opt-ip` 并固定
    附加 12 字节 IP Prespecified Timestamp 选项；capability ledger
    更新为 62/186。
47. **工具 140 落地**：进入 IPv6 spoof 族，`spoof-eth-ip6` 复用 IPv6
    固定头与 Ethernet 组包，实现扩展协议首字节解析、高级字段字面重装与
    IPv6 array 显示；capability ledger 更新为 63/186。
48. **工具 141 落地**：抽出 Ethernet/IPv6 spoof 共用解析与组包；库层补
    IPv6 扩展链扫描、上层协议改写与 UDP IPv6 伪头校验和；
    `spoof-eth-ip6-udp` 完成链路组包、扩展链末层强制 UDP、高级字段字面
    重装与显示；capability ledger 更新为 64/186。
49. **工具 142 落地**：库层补 TCP IPv6 伪头编码；
    `spoof-eth-ip6-tcp` 复用 IPv6 链路公共层，完成可注入随机序列号、
    扩展链末层强制 TCP、全部标志/options/载荷、高级字段字面重装与显示；
    capability ledger 更新为 65/186。
50. **工具 143 落地**：库层新增 ICMPv6 11 种类型的编解码、默认体、
    邻居发现头与 IPv6 伪头 checksum；`spoof-eth-ip6-icmp6` 完成默认
    Echo Request、可注入 id/seq、扩展链末层强制 ICMPv6、字面字段重装与
    ICMP6 array 显示；capability ledger 更新为 66/186。
51. **工具 144 落地**：IP 级 spoof 通道扩展为按报文版本选择 IPv4/IPv6
    raw 或 Ethernet link 路径；抽出 IPv6 IP 组包 helper；
    `spoof-ip6` 完成 `--spoofip` 策略、扩展+data 与字面 payload length；
    capability ledger 更新为 67/186。
52. **工具 145 落地**：`spoof-ip6-udp` 复用 IPv6 伪头 UDP 与 IP spoof
    通道，完成扩展链末层强制 UDP、可注入高级字段字面重装和 IPv6/UDP
    array 显示；capability ledger 更新为 68/186。
53. **工具 146 落地**：`spoof-ip6-tcp` 复用 TCP IPv6 伪头与 IP spoof
    通道，完成可注入随机序列号、扩展链末层强制 TCP、options/data、字面
    字段重装及 IPv6/TCP array 显示；capability ledger 更新为 69/186。
54. **工具 147 落地**：`spoof-ip6-icmp6` 复用 ICMPv6 11 类型与 IP spoof
    通道，完成默认 Echo Request、扩展链末层强制 ICMPv6、字面字段重装与
    IPv6/ICMPv6 array 显示；capability ledger 更新为 70/186。
55. **工具 192 落地**：`spoof-sample-ssrr` 复用共享样本运行器，解析
    `--ip4opt-ips` 并编码类型 137 SSRR、最多 9 地址，补齐分片与重组；
    spoof 族 `32–48、140–147、192` 全部落地；capability ledger 更新为
    71/186。
56. **工具 49 落地**：进入 `diagnose` 族，`ping-icmp` 组合本机路由、
    `Sniff` 与 `IpSpoof`，实现 IPv4/IPv6 Echo Request、reply 匹配、
    `display01`/beep 与 raw/Ethernet DLT 解包；capability ledger 更新为
    72/186。
57. **工具 50 落地**：共享 Ping 循环参数化 Ethernet 模板与期望目的
    MAC；`ping-icmp-eth` 强制 device/src-eth/dst-eth/src-ip，经
    `Sniff + LinkSpoof` 完成 IPv4/IPv6 Echo 探测；capability ledger
    更新为 73/186。
58. **工具 51 落地**：共享 Ping 循环泛化为 Probe 适配器并抽出
    `runRouted`；`ping-tcp` 完成 IPv4/IPv6 TCP SYN、随机源端口、
    SYN+ACK/RST+ACK 匹配与 `display01`；capability ledger 更新为
    74/186。
59. **工具 52 落地**：`ping-tcp-eth` 复用显式 EthIP 字段和 TCP Probe，
    命中 SYN+ACK 后回送 RST+ACK（RST+ACK 不重复回送），覆盖 IPv4/IPv6
    与 Ether DLT；capability ledger 更新为 75/186。
60. **工具 53 落地**：`ping-udp` 复用 Probe 化 Ping 循环，发送 IPv4/IPv6
    UDP 探针并仅匹配带内嵌原始 IP/UDP 头的 ICMP 端口不可达；
    capability ledger 更新为 76/186。
61. **工具 54 落地**：`ping-udp-eth` 复用 `UdpProbe` 与显式 EthIP 字段，
    经 `Sniff + LinkSpoof` 发送 Ethernet 封装 IPv4/IPv6 UDP 探针，并校验
    Ethernet 目的 MAC 与 ICMP 端口不可达；capability ledger 更新为
    77/186。
62. **工具 55 落地**：`ping-arp` 按本机路由选择以太网端点与源 MAC，
    经 `Sniff + LinkSpoof` 发送广播 ARP Request，并严格匹配 Ethernet
    目的 MAC 与 ARP Reply 地址字段；capability ledger 更新为 78/186。
63. **工具 56 落地**：抽出共享 `runArpLoop`；`ping-arp-eth` 使用显式
    device/src-eth/src-ip，保留可省略并校验的 `--dst-eth`，完成 EthIP
    广播 ARP 探测与 Replies 匹配；capability ledger 更新为 79/186。
64. **工具 57 落地**：`trace-icmp` 实现 IPv4/IPv6 逐 TTL Echo、Time
    Exceeded 中间跳与目标 Echo Reply 匹配，抽出可复用的 `runTraceLoop`；
    `--resolve` 先接本地 `/etc/hosts`；capability ledger 更新为
    80/186。
65. **工具 58 落地**：`trace-icmp-eth` 复用 `runTraceLoop`，完成显式
    EthIP 必填、Ethernet 封装、目的 MAC 校验与 IPv4/IPv6 逐跳探测；
    capability ledger 更新为 81/186。
66. **工具 59 落地**：通用化 `runTraceLoopWithProbe` / `runTraceRouted`；
    `trace-tcp` 实现逐 TTL TCP SYN、随机源端口与目标
    SYN+ACK/RST+ACK 匹配；capability ledger 更新为 82/186。
67. **工具 60 落地**：抽出共享 `ethCaptureFilter`；`trace-tcp-eth` 复用
    `TcpProbe` 与 `runTraceLoopWithProbe`，完成显式 EthIP TCP Traceroute
    及 SYN+ACK 后 RST+ACK 回送；capability ledger 更新为 83/186。
68. **工具 61 落地**：`trace-udp` 复用通用逐跳引擎，发送 IPv4/IPv6
    UDP 探针并匹配随机源端口与 ICMP/ICMPv6 端口不可达；
    capability ledger 更新为 84/186。
69. **工具 62 落地**：`trace-udp-eth` 复用 `UdpProbe`、
    `runTraceLoopWithProbe` 与共享 EthIP 过滤器，完成显式 EthIP UDP
    Traceroute 与端口不可达终止；capability ledger 更新为 85/186。
70. **工具 63 落地**：共享逐跳引擎加入协议错误 Note 与可中断检查点；
    `trace-ipproto` 完成任意 IP 协议号、mixed 载荷和 ICMP/ICMPv6
    错误终止；capability ledger 更新为 86/186。
71. **工具 64 落地**：`trace-ipproto-eth` 复用 `IpprotoProbe`、
    EthIP 过滤器与可中断逐跳循环，完成显式 EthIP 自定义协议 Traceroute
    及协议错误 Note/终止；capability ledger 更新为 87/186。
72. **工具 65 落地**：进入 scan 族；`scan-icmp` 实现 200 槽位并发目标、
    发包间隔、应答期限、ICMPv4/v6 Echo Reply 匹配和 useful 输出控制；
    capability ledger 更新为 88/186。
73. **工具 66 落地**：`scan-icmp-eth` 复用扫描辅助，完成逐目标邻居 MAC
    解析、未知邻居告警、Ethernet 封装 Echo 及 ARP/NS 本地应答；
    capability ledger 更新为 89/186。
74. **工具 67 落地**：`scan-tcp` 实现 IP×端口笛卡尔迭代、200 槽位并发
    TCP SYN 扫描、SYN+ACK/RST+ACK 判定及 useful 输出控制；
    capability ledger 更新为 90/186。
75. **工具 68 落地**：`scan-tcp-eth` 复用邻居解析、ARP/NS 应答与 TCP
    扫描辅助，完成 EthIP SYN 扫描及 SYN+ACK 后 RST+ACK 回送；
    capability ledger 更新为 91/186。
76. **工具 69 落地**：`scan-udp` 复用 IP×端口迭代与共享 UDP 组包/端口
    不可达解码，完成 UDP closed/timeout 扫描与 useful 输出规则；
    capability ledger 更新为 92/186。
77. **工具 70 落地**：`scan-udp-eth` 复用邻居解析、ARP/NS 应答与共享 UDP
    组包/端口不可达解码，完成 Ethernet UDP 扫描与 useful/timeout 规则；
    capability ledger 更新为 93/186。
78. **工具 71 落地**：`scan-arp` 复用工具 55 的本地端点选择与 ARP 组包/
    回复校验，完成 IPv4 ARP 并发扫描、useful/unreached 输出与 DLT 约束；
    capability ledger 更新为 94/186。
79. **工具 72 落地**：`scan-arp-eth` 复用邻居解析、ARP 组包/回复校验与
    工具 71 输出，完成显式 EthIP、内部固定 20 槽位的 IPv4 ARP 扫描；
    capability ledger 更新为 95/186。
80. **工具 150 落地**：工具 73 属 netaudit deferred，转推进 scan 族下一项
    `scan-nsolic`；实现 IPv6 端点选择、NS 组包、NA 选项解码与扫描输出；
    capability ledger 更新为 96/186。
81. **工具 151 落地**：`scan-nsolic-eth` 复用 NS/NA 与邻居解析门槛，完成
    显式 EthIP、内部固定 20 槽位的 IPv6 Neighbor Discovery 扫描；
    capability ledger 更新为 97/186。
82. **工具 148 落地**：`ping-nsolic` 复用共享 Ping 循环与 NS/NA 辅助，
    完成 routed IPv6 Neighbor Solicitation Ping、`Ok`/`display01` 输出；
    capability ledger 更新为 98/186。
83. **工具 149 落地**：`ping-nsolic-eth` 复用 `NsolicProbe` 与共享 Ping
    循环，完成显式 EthIP、可选且不生效的 `--dst-eth` 兼容；
    capability ledger 更新为 99/186。
84. **工具 214 落地**：`trace-map` 扩展共享 traceroute 记录循环，完成
    ICMP/TCP/UDP 多轮采集、拓扑图聚合、端口状态与 unconfirmed 终点；
    capability ledger 更新为 100/186。
85. **工具 215 落地**：`trace-map-eth` 复用共享图执行器并增加 EthIP
    通道模板，完成显式 device/src-eth/dst-eth/src-ip 的全协议拓扑发现；
    capability ledger 更新为 101/186。
86. **工具 110 落地**：`eth-bridge` 建立双 Sniff/LinkSpoof 交叉通道，完成
    MAC 学习过滤、双向 FIFO 限速状态机、POSIX 双 fd 轮询与假通道驱动；
    capability ledger 更新为 102/186。
87. **工具 133 落地**：新增 `dat/url.zig` 补齐 scheme 分类、authority 与
    IPv4/IPv6 主机、路径折叠、query 变量和 fragment 规范化；`url-convert`
    完成单行 canonical URL 输出与未知/非法 URI 失败映射；capability ledger
    更新为 103/186。
88. **工具 134 落地**：新增 `dat/html.zig`，实现 netwox 元素/属性白名单、
    命名与数值实体解码、兼容空白裁剪、`meta refresh` 顺序规则、`script`
    与 `style` 跳过及源码位置保留；`html-urls` 完成 scheme 过滤输出；
    capability ledger 更新为 104/186。
89. **工具 135 落地**：扩展 `dat/url.zig` 的页面/`base href` 相对解析和
    `dat/html.zig` 的源码区间改写、`base` 删除与 `meta refresh` 规范化；
    `html-abs` 完成输入/输出文件映射；capability ledger 更新为 105/186。
90. **工具 222 落地**：扩展 `dat/html.zig` 新增 `unlinkLocal`，删除本地/
    未知 scheme 与 `base`、非单 URI 属性所在开始标签，保留远端与 `#`
    锚点并按 C 规则重写值；`proto-html` 库能力闭环；capability ledger
    更新为 106/186。
91. **工具 137 落地**：新增 `net/spider.zig` 的 `SpiderConfig.writeSample`，
    逐字生成 netwox spider 样例配置（帮助头、ACL 示例、83 条 MIME 映射）；
    `spider-conf-sample` 完成配置写出；capability ledger 更新为 107/186。
92. **工具 211 落地**：扩展 `net/spider.zig` 的 conffile 读取、默认根目录、
    引号转义与 ACL/MIME 块跳过，新增 `urllist.txt` 双向查表；
    `spider-file-to-url` 完成本地路径到原 URL 映射；capability ledger
    更新为 108/186。
93. **工具 212 落地**：复用 `SpiderConfig` 与 `urlToLocal`，新增
    `spider-url-to-file` 完成原 URL 到本地相对文件名映射；capability
    ledger 更新为 109/186。
94. **工具 105 落地**：新增 `pkt/dns.zig` 完成 DNS 头/查询编解码、安全
    压缩名称解码、A/NS/PTR/MX 固定应答与 array 展示；`dns-answer` 复用
    sniff/IP spoof 通道完成 UDP/53 应答、地址端口交换与未实现查询忽略；
    capability ledger 更新为 110/186。
95. **工具 180 落地**：新增 `pkt/ntp.zig` 完成 48 字节 SNTP 头与 NTP/Unix
    时间戳换算；`net/sock.zig` 建立首个真实 UDP 客户端与假通道切片；
    `sntp-client` 完成请求、超时筛选与五种时间展示；capability ledger
    更新为 111/186。
96. **工具 181 落地**：扩展 `net/sock.zig` 的 `UdpServer` / `FakeUdpServer`
    完成绑定、任意来源接收与 `sendTo` 回写；`sntp-server` 实现请求筛选、
    固定 SNTP 响应与可注入本机时钟；capability ledger 更新为 112/186。
97. **工具 104 落地**：`dns-fixed` 复用 `pkt/dns` 固定应答与 `net/sock`
    UDP 多客户服务端，完成收包显示、按来源回写与 NOTIMP 分支；
    capability ledger 更新为 113/186。
98. **工具 97 落地**：新增 `dat/syslog.zig` 实现 RFC 3164 文本构造；
    `syslog-client` 复用 UDP 客户端与路由源地址解析，完成一次发送、
    假时钟与完整 socket 参数处理；capability ledger 更新为 114/186。
99. **工具 188 落地**：扩展 `dat/syslog.zig` 服务端行格式化；
    `syslog-server` 复用 UDP 多客户服务端，完成来源 IP 过滤、默认屏幕
    显示、日志文件创建/追加与假服务端验收；capability ledger 更新为
    115/186。
100. **工具 196 落地**：扩展 `net/sock.zig` 新增 TCP 客户端首期
    `TcpClient` / `FakeTcpClient`，完成远端连接、写出、shared-deadline
    读取、EOF/超时与假通道分片回放；`whois` 发送 `query + CRLF` 并原样
    流式显示响应，覆盖 `--timeout 0` 与未实现传输路径；
    capability ledger 更新为 116/186。
101. **工具 197 落地**：新增 `net/host.zig` 系统主机名解析首期与
    `FakeHostResolver`；抽取共享 `whois.queryWithClient`，`whois-guess`
    按 IPv4/IPv6/2–3 位小写 TLD/回落规则选择服务器、解析前输出提示并以
    REAL_EASY TCP/43 查询；capability ledger 更新为 117/186。
102. **工具 193 落地**：扩展 `net/sock.zig` 新增通用 TCP 文本行读取器，
    覆盖 LF/CRLF/裸 CR、分片、EOF 尾行与共享 deadline；`ident-query`
    发送 `remoteport,localport\r\n`，读取并输出一行响应，覆盖立即到期
    语义与完整 TCP 参数；capability ledger 更新为 118/186。
103. **工具 194 落地**：扩展 `TcpClient` / `FakeTcpClient` 的
    `localPort()`；抽取共享 `identQuery.queryWithClient`，`ident-probe`
    先建立并保持服务连接、取得系统分配本地端口，再创建 IDENT 连接查询
    该会话，按 C 顺序关闭两条连接；capability ledger 更新为 119/186。
104. **工具 195 落地**：新增 `TcpServer` / `FakeTcpServer` 首期监听与
    接受能力、实际缺少的 `remoteIp` 和 `IpAddress.writeText`；`ident-server`
    实现来源 IP 过滤、单行查询读取、固定用户名/HIDDEN-USER 回写和超时
    关闭；首期顺序处理连接，线程化 mulser 仍列为缺口；capability ledger
    更新为 120/186。
105. **工具 198 落地**：进入 SMB 族；新增 `net/smb.zig` 首期，完成
    NetBIOS 会话与裸 4 字节分帧、SMBv1 Negotiate、SessionSetupAndX
    （Lanman/NTLMv1/NTLMv2）、IPC$ TreeConnect、Transaction
    `NetShareEnum`、TreeDisconnect/Logoff 及 DES/LM/NTLM 已知向量；
    `smb-shares` 接入 CLI、schema 与 registry，139/445 分帧选择和共享块
    输出均有测试；capability ledger 更新为 121/186。
106. **工具 199 落地**：扩展 `net/smb.zig` 新增
    `SMB_COM_CREATE_DIRECTORY`、ASCII/Unicode 路径编码、`/`→`\`
    转换与 `CommandFailed`；抽取 `smb_common.zig` 统一 SMB 族 CLI
    参数、配置和 TCP 会话，工具 198 已复用；`smb-mkdir` 完成 share
    模式创建目录及假会话/脚本线协议验收；capability ledger 更新为
    122/186。
107. **工具 200 落地**：扩展 `net/smb.zig` 新增
    `SMB_COM_DELETE_DIRECTORY`（`0x01`），与创建目录共用目录命令
    执行器；`smb_common.zig` 增加单目录路径工具共用解析、运行器和
    帮助，工具 199/200 均复用；`smb-rmdir` 完成 share 模式删除空目录
    与假会话/脚本线协议验收；capability ledger 更新为 123/186。
108. **工具 201 落地**：扩展 `net/smb.zig` 新增
    `SMB_COM_RENAME`（`0x07`）与 `Client.renameDirectory`，按目录属性
    `0x0036` 编码旧/新两个路径；`smb_common.zig` 新增双路径重命名解析
    和运行器；`smb-mv-dir` 完成 share 模式目录重命名与假会话/脚本线协议
    验收；capability ledger 更新为 124/186。
109. **工具 202 落地**：扩展 `net/smb.zig` 新增 Transaction2
    `FIND_FIRST2`/`FIND_NEXT2`、跨 SMB 消息拼接、分页、搜索模式、
    `FIND_BOTH_DIRECTORY_INFO` 解析与 `DirectoryEntry`；`smb-ls`
    实现 C 的文件/目录行格式、`.` 与 `..` 过滤及大文件哨兵；
    capability ledger 更新为 125/186。
110. **工具 203 落地**：扩展 `net/smb.zig` 新增
    `SMB_COM_DELETE`（`0x06`）与 `Client.deleteFile`，按
    `HIDDEN|SYSTEM|ARCHIVE` 属性编码单路径；`smb_common.zig`
    泛化单路径选项/操作并新增文件帮助；`smb-rm` 完成 share 模式文件
    删除与假会话/脚本线协议验收；capability ledger 更新为 126/186。
111. **工具 204 落地**：扩展 `net/smb.zig` 新增 `Client.renameFile`，
    复用 `SMB_COM_RENAME` 双路径编码并采用文件属性
    `HIDDEN|SYSTEM|ARCHIVE`（`0x0026`）；`smb_common.zig` 新增
    `RenameOperation`、目录/文件共用重命名运行器与文件重命名帮助；
    `smb-mv` 完成 share 模式文件重命名与假会话/脚本线协议验收；
    capability ledger 更新为 127/186。
112. **工具 205 落地**：扩展 `net/smb.zig` 新增 `RemoteFile` 与
    `Client.openFileForRead` / `readFile` / `closeFile`，实现
    `OPEN_ANDX`、1024 字节分块 `READ_ANDX`（含 64 位偏移与数据对齐）
    及 `CLOSE`；`smb_common.zig` 增加双文件传输参数、205 帮助和
    `TcpSession` 文件适配；`smb-get` 完成父目录创建、流式写入本地文件、
    缺失参数与假会话/脚本线协议验收；capability ledger 更新为 128/186。
113. **工具 206 落地**：把 `OPEN_ANDX` 读/写模式收敛到共享执行器，
    扩展 `net/smb.zig` 新增 `Client.openFileForWrite` / `writeFile`，
    实现写模式属性、当前创建时间、1024 字节 `WRITE_ANDX`（含 64 位
    偏移、对齐数据区与 WrittenSize 校验）并复用 `CLOSE`；`smb_common.zig`
    增加 206 帮助与 `TcpSession` 写适配；`smb-put` 完成本地流式读取、
    缺失参数与假会话/脚本线协议验收；capability ledger 更新为 129/186。
114. **工具 207 落地**：扩展 `net/smb.zig` 新增 `Error.FileIo` 与
    `Client.getDirectoryRecursive`，复用目录列举与单文件读取递归落盘，
    拒绝含路径分隔符的子项名，并用 `smb_dirrec_get_fake_tree` 覆盖
    嵌套文件与空目录；`smb_common.zig` 增加 207 帮助与目录适配；
    `smb-get-dir` 完成缺失参数和假会话验收；capability ledger 更新为
    130/186。
115. **工具 208 落地**：扩展 `net/smb.zig` 新增
    `Client.putDirectoryRecursive`、`SMB_COM_QUERY_INFORMATION` 探测和
    本地目录遍历，缺失远端目录时创建；普通文件复用写打开/分块写入/
    关闭链路，跳过符号链接与特殊项，并以
    `smb_dirrec_put_fake_tree` / `smb_dirrec_put_empty_directory`
    覆盖嵌套文件与空目录；`smb_common.zig` 增加 208 帮助与目录适配；
    `smb-put-dir` 完成缺失参数和假会话验收；capability ledger 更新为
    131/186。
116. **工具 209 落地**：扩展 `net/smb.zig` 新增
    `Client.deleteDirectoryRecursive`，复用目录列举与文件/目录删除
    按后序递归清空目录树，任一子项失败即停止，并保护共享根路径不被
    删除；`smb_common.zig` 增加递归删除路径操作与会话适配；
    `smb-rm-dir` 完成缺失参数、假会话和脚本化树删除验收；
    capability ledger 更新为 132/186。
117. **工具 217 落地**：新增 `net/smb_server.zig`，实现 SMBv1 服务端
    Negotiate、Lanman/NTLMv1/NTLMv2 SessionSetup、共享树、IPC$
    NetShareEnum、文件查询/创建/删除/重命名、`OPEN_ANDX` /
    `READ_ANDX` / `WRITE_ANDX` / `CLOSE` / `FLUSH` 及 Transaction2
    目录列举/路径信息/文件系统信息；加入路径越界与符号链接约束、
    `--allow-put` 默认开、客户端 IP 过滤及 SMB 跟踪/报文调试。
    `smb-server` 完成假 mulser 握手、默认共享和临时目录协议往返验收；
    capability ledger 更新为 133/186。
118. **工具 111 落地**：进入 FTP 族；新增 `net/ftp.zig` 首期，完成
    多行 FTP 应答、USER/PASS 登录、IPv4 PASV/PORT、IPv6 EPSV/EPRT、
    LIST 与 Unix `ls -l` 目录行解析，并为 `TcpClient` / `FakeTcpClient`
    补齐本端 IP 查询；`ftp-ls` 完成帮助、被动目录列表与缺省匿名主动
    模式验收；capability ledger 更新为 134/186。
119. **工具 112 落地**：扩展 `net/ftp.zig` 新增 `TYPE I`、`RETR`
    （`550` → `NotFound`）和 `receiveFileData` 二进制落盘；抽取
    `ftp_common.zig` 共享 FTP CLI 参数、错误映射与真实主动/被动数据
    通道，并重构工具 111 复用。`ftp-get` 完成帮助、被动二进制下载与
    缺省匿名主动下载验收；capability ledger 更新为 135/186。
120. **工具 113 落地**：扩展 `net/ftp.zig` 新增 `STOR` 与
    `sendFileData`，按 8192 字节块把本地文件写入数据通道；新增
    `ftp-put` 复用主动/被动数据后端，完成帮助、被动二进制上传与缺省
    匿名主动上传验收；capability ledger 更新为 136/186。
121. **工具 114 落地**：扩展 `net/ftp.zig` 新增 `DELE`（要求 `250`），
    仅走控制连接、不发送 `TYPE I` 或建立数据通道；新增 `ftp-rm` 复用
    `ftp_common.zig`，完成帮助与远端文件删除验收；capability ledger
    更新为 137/186。
122. **工具 115 落地**：扩展 `net/ftp.zig` 新增 `CWD` 与
    `getDirectoryRecursive`，逐层 LIST/RETR、创建本地目录/符号链接、
    保留空目录、隔离条目级错误并限制递归深度；新增 `ftp-get-dir`
    复用 FTP 公共层，库与 CLI 均完成多层树与空目录回放验收；
    capability ledger 更新为 138/186。
123. **工具 116 落地**：扩展 `net/ftp.zig` 新增 `MKD` 与
    `putDirectoryRecursive`，按本地名称排序递归执行 MKD/CWD/STOR、
    保留空目录并跳过特殊项；新增 `ftp-put-dir` 复用 FTP 公共层，
    库与 CLI 均完成多层上传序列和空目录验收；capability ledger
    更新为 139/186。
124. **工具 117 落地**：扩展 `net/ftp.zig` 新增 `RMD` 与
    `deleteDirectoryRecursive`，不切换二进制模式，逐层 LIST 后删除
    文件、链接与子目录，保留顶层清理失败语义；新增 `ftp-rm-dir`
    复用 FTP 公共层，库与 CLI 均完成多层删除序列和空目录验收；
    capability ledger 更新为 140/186。
125. **工具 174 落地**：扩展 `net/ftp.zig` 新增 `getFileMd5` 与
    `receiveFileMd5`，复用主动/被动 RETR 数据通道并流式计算 MD5，
    不落本地临时文件；新增 `ftp-get-md5`，完成帮助、主动匹配与被动
    不匹配验收；capability ledger 更新为 141/186。
126. **工具 168 落地**：新增 `net/ftp_server.zig`，实现多客户接受
    循环、可选账号认证、虚拟根目录隔离、主动/被动数据通道与常用
    RFC 959 命令；新增 `ftp-server` 薄封装，覆盖帮助、默认参数、
    完整会话、写禁用、允许客户端和主动模式验收；修正被接受
    `TcpClient` 的本端地址记录，确保被动模式返回可达监听 IP；
    capability ledger 更新为 142/186。
127. **工具 165 落地**：新增 `net/tftp.zig`，实现 RRQ/DATA/ACK/ERROR
    编解码、服务器 TID 锁定、512 字节分块下载与超时重发；扩展 UDP
    客户端 `sendTo`，新增 `tftp-get` CLI，覆盖帮助、octet 默认值、
    重试默认值、多块下载和远程错误跟踪；capability ledger 更新为
    143/186。
128. **工具 166 落地**：扩展 `net/tftp.zig` 新增 `Client.putFile`，
    复用包编解码、TID 切换与重试，支持多块 WRQ/DATA/ACK 上传及整块
    文件空 DATA 终结；新增 `tftp-put` CLI，完成帮助与上传回放验收；
    capability ledger 更新为 144/186。
129. **工具 167 落地**：新增 `net/tftp_server.zig`，实现主监听循环、
    每请求独立临时 UDP 端口（服务器 TID）、根目录隔离、客户端过滤、
    GET/PUT 读写开关与超时重试；新增 `tftp-server` CLI 和假传输端口
    后端，覆盖默认开关、越界路径、错误码及 GET/PUT 回放；capability
    ledger 更新为 145/186。
130. **工具 176 落地**：扩展 `net/tftp.zig` 新增 `Client.getFileMd5`，
    抽取文件/MD5 两种 sink 共用的 RRQ/DATA/ACK 接收循环，流式计算
    MD5 而不落临时文件；新增 `tftp-get-md5` CLI，覆盖 60000 ms 默认
    超时、摘要匹配/不匹配与 `BadValue`；capability ledger 更新为
    146/186。FTP/TFTP 族全部登记工具至此完成。
131. **工具 118 落地**：新增 `dat.url.parseUri`、`net/http.zig` 与
    HTTP/1.0 GET 客户端能力，支持直连/代理、Host/Basic/User-Agent 头、
    响应状态/头解析及 Content-Length/EOF body；`TcpLineReader.read`
    补齐行解析后原始续读；新增 `http-get` CLI，覆盖屏幕/文件输出与
    文件覆盖 display 语义；capability ledger 更新为 147/186。
132. **工具 119 落地**：复用 `net.http.Client` 的 HEAD 方法，新增
    `http-head` CLI；仅读取状态行与响应头、不读取 body，并完成
    分段假响应“不消费 body 事件”验收；capability ledger 更新为
    148/186。
133. **工具 120 落地**：扩展 `net.http.Client` 支持固定请求体与
    Content-Type/Content-Length；抽取 `http_common.zig` 统一 HTTP CLI
    连接与响应输出并回归 118/119；新增 `http-post`，完成参数体请求与
    显示验收；capability ledger 更新为 149/186。
134. **工具 121 落地**：扩展 `net.http.Client` 新增仅声明
    Content-Length 的请求构造与本地文件流式发送；复用 `http_common.zig`
    的连接/认证/响应头输出路径，新增 `http-put`，完成精确长度、文件体
    字节与不读取响应 body 的回放验收；capability ledger 更新为 150/186。
135. **工具 122 落地**：复用 `Method.delete` 与 HTTP 公共路径新增
    `http-delete`；完成 DELETE 请求行、状态/响应头显示以及不消费响应
    body 的分段回放验收；capability ledger 更新为 151/186。
136. **工具 123 落地**：复用 `Method.trace` 与 HTTP 公共响应 body 输出
    路径新增 `http-trace`；完成 TRACE 请求行、状态/头与跨事件响应 body
    输出的回放验收；capability ledger 更新为 152/186。
137. **工具 124 落地**：复用 `Method.options` 与 headers-only 响应路径
    新增 `http-options`；完成 OPTIONS 请求行、`Allow`/状态响应头显示及
    不消费响应 body 的分段回放验收；capability ledger 更新为 153/186。
138. **工具 125 落地**：新增 `dat.url.decodeRequestTargetPath` 与
    `net.http_server`，实现 GET-only 静态文件、目录列表/重定向、符号
    链接说明页、rootdir/中间符号链接隔离、Basic 认证、客户端过滤和
    多客户接受循环；新增 `http-server` CLI，完成帮助、默认根目录、
    静态文件、认证、目录与拒绝客户端回放验收；capability ledger 更新为
    154/186。
139. **工具 136 落地**：新增 `net.url_download.Target`/`parseTarget`
    与 `ftp.Session.getFile`；新增 `web-get` CLI，按 scheme 复用 HTTP
    GET 或 FTP active/passive RETR 下载到本地文件，支持代理统一路由、
    URL 凭据、passive 与状态输出；完成 HTTP/FTP 落盘及状态回放验收；
    capability ledger 更新为 155/186。
140. **工具 175 落地**：新增 `http.Client.executeHash` 与共享 URL
    下载辅助；新增 `web-get-md5` CLI，HTTP 流式摘要、FTP 复用
    `Session.getFileMd5`，不一致打印实际/期望值并以 `BADVALUE` 失败；
    完成 HTTP/FTP 匹配与 HTTP 不匹配回放验收；capability ledger 更新为
    156/186。
141. **工具 182 落地**：新增 `ftp.Session.fileSize` 与 HTTP 公共
    `loadSizeReal`/`loadSizeInjected`；新增 `web-size` CLI，HTTP 复用
    HEAD Content-Length（不消费正文），FTP 复用 SIZE；完成 HTTP/FTP
    大小回放验收；capability ledger 更新为 157/186。
142. **工具 139 落地**：新增 `net.spider_pipeline`，实现 HTTP 抓取、
    `files` 本地映射、HTML 重链、index/urllist 与 tmp 清理；新增
    `spider-full` CLI 与真实 HTTP fetcher，完成默认 rootdir 和两页递归
    假抓取验收；capability ledger 更新为 158/186。
143. **工具 210 落地**：抽取 `spider_common`，在 139 共用抓取流水线上
    启用起始目录 ACL；新增 `spider-dir` CLI，完成同目录抓取、
    `/dir2/` 前缀碰撞拒绝与站外链接拒绝回放验收；capability ledger
    更新为 159/186。
144. **工具 138 落地**：扩展 `SpiderConfig` 保存 URL 列表及代理/UA/
    超时/递归/日志字段，扩展 `spider_common` 支持代理和多起始 URL；
    新增 `spider-conf` CLI，完成配置驱动流水线与回放验收；capability
    ledger 更新为 160/186。HTTP 工具页全部工具完成。
145. **工具 102 落地**：扩展 `pkt.dns` 新增 UDP/TCP query、类型/类解析
    与 TXT RDATA 解码；新增 DNS 客户公共套接字层与 `dns-query` CLI，
    完成默认 UDP、TCP 长度前缀、错误 ID 跳过、PTR 反向转换和报文展示
    回放验收；capability ledger 更新为 161/186。
146. **工具 103 落地**：新增 `dns-bind-version` CLI，复用 DNS 客户
    公共套接字层与 UDP/TCP query，完成固定 `version.bind.` TXT/CH 查询、
    TXT 解码单行输出、非 OK RCODE 静默和 TCP 长度前缀回放验收；
    capability ledger 更新为 162/186。
147. **工具 106 落地**：新增 `net.smtp` 发送会话、信封回退与 MIME
    构造（正文、附件、multipart、Q 编码和 Base64 折行），新增
    `smtp-send` CLI；完成最小头、正文+附件、信封回退和首应答超时回放
    验收；capability ledger 更新为 163/186。
148. **工具 177 落地**：为 `net.smtp.Client` 新增仅 220→QUIT→221 的
    `probe`，新增 `smtp-probe` CLI，完成成功、非 220、默认端口 25 与
    60000 ms 超时回放验收；capability ledger 更新为 164/186。
149. **工具 223 落地**：扩展 `MimeMessage.build` 支持单段
    `message/rfc822` 转发与说明正文+转发 multipart，新增 `smtp-fwd`
    CLI；完成必填转发文件、嵌入原文、可选正文和信封回退验收；
    capability ledger 更新为 165/186。
150. **工具 189 落地**：新增 `net.smtp_server` 与 `smtp-server` CLI，
    实现按会话创建 `maildir/msg{N}.txt`、SMTP 命令回复、DATA 点终止、
    可选客户端过滤及 554 拒绝；完成多会话、落盘内容与拒绝路径回放
    验收；SMTP 族全部完成；capability ledger 更新为 166/186。
151. **工具 171 落地**：新增 `pkt.dhcp` 编解码与 `net.dhcp` 客户端
    会话，完成 DISCOVER 广播、首个匹配 OFFER、REQUEST/ACK、租约/3
    续租与 q RELEASE；新增 `dhcp-client` CLI 和假传输/按键回放；
    capability ledger 更新为 167/186。
152. **工具 179 落地**：扩展 `net.dhcp` 新增 INFORM 帧构造与单次 ACK
    等待，扩展报文展示解析网关/DNS 等 IPv4 选项；新增 `dhcp-inform`
    CLI，完成已有 IP、ACK 展示、超时与无 stdin 轮询验收；DHCP 族
    全部完成；capability ledger 更新为 168/186。
153. **工具 159 落地**：新增 `dat.asn1` BER TLV/OID/基础值与 synth 展示、
    `net.snmp` v1/v2c GET 编码/解码及可注入 UDP 会话；新增 `snmp-get`
    CLI，完成帮助、单值展示、坏应答错误映射与默认 `public` community
    回放验收；SNMPv3 USM 当前显式返回 `NotImplemented`；capability ledger
    更新为 169/186。
154. **工具 160 落地**：扩展 `net.snmp` 新增 GETNEXTREQUEST 编码与
    `Session.getNext`；新增 `snmp-walk` CLI，循环处理 v1 非零 error-status
    与 v2c 返回同 OID 两种正常结束条件，逐行输出 `oid: value`；完成帮助、
    多行输出和两种结束条件回放验收；capability ledger 更新为 170/186。
155. **工具 161 落地**：扩展 `dat.asn1` 新增 12 种 `oidtype` 类型化值编码，
    扩展 `net.snmp` 新增 v1 Trap 编码/解码/展示与 `Session.sendTrap` 单向
    发送；新增 `snmp-trap` CLI、162 默认端口、默认 generic trap 3 与 IPv4
    agent 校验；完成无应答发送和 varbind 类型验收；capability ledger 更新为
    171/186。
156. **工具 162 落地**：扩展 `net.snmp` 新增 `Trap2`/`encodeTrap2`/
    `Session.sendTrap2`，固定生成 `sysUpTime.0`、`snmpTrapOID.0` 与用户
    varbind；新增 `snmp-trap2` CLI，完成帮助、三 varbind、无应答处理及
    enterprise→`snmpTrapOID` 映射验收；capability ledger 更新为 172/186。
157. **工具 163 落地**：扩展 `net.snmp` 新增 `Inform`/`encodeInformRequest`/
    `Session.inform`，复用三 varbind 布局并等待匹配 RESPONSE，只校验
    error-status 与第三 varbind OID；新增 `snmp-inform` CLI，完成等待响应、
    错误第三 OID 与错误状态回放验收；capability ledger 更新为 173/186。
158. **工具 164 落地**：泛化单 varbind 请求编码器支持 SET 用户值，新增
    `SetResult`/`encodeSetRequest`/`Session.set`；新增 `snmp-set` CLI，完成
    SET 回显、坏应答与全部 12 种 `oidtype` 验收；SNMP 族 159–164 的工具页
    全部完成，v3 USM 作为共用后续缺口保留；capability ledger 更新为 174/186。
159. **工具 99 落地**：新增 `net.telnet.Decoder`，实现 RFC 854 IAC 转义/
    反转义、CR NUL→CR LF 规范化、ECHO/SGA 字符模式协商与行模式回退；新增
    `telnet-client` CLI，保留 registry stdin 标记，完成默认字符模式与
    `-L` 行模式的协商/发送回放验收；capability ledger 更新为 175/186。
160. **工具 100 落地**：复用 TELNET 协议层，新增 `telnet-exec` CLI，
    实现大小写不敏感 login/username、password、shell prompt 与
    `login incorrect` 匹配，按命令独立 deadline 顺序执行、裁剪回显/提示符并
    logout；完成多命令、用户名提示、超时和默认 60000 ms 验收；
    capability ledger 更新为 176/186。
161. **工具 170 落地**：新增 `telnet-server` CLI，在 TCP mulser 上实现
    可选登录/密码、`--allowed-clients` IP 集合过滤、字符/行协商、字符回显/
    退格、简化 shell 循环、逐会话超时和可注入命令执行器；完成帮助、多连接
    服务、拒绝客户端和默认 180000 ms 验收；TELNET 族全部完成；capability
    ledger 更新为 177/186。
162. **工具 87 落地**：为 `dat.DecodeFormat` 增加 `parse`，新增
    `tcp-client` CLI，默认 `data` 编解码双向转发、行输入补换行，并映射
    TCP 套接字错误；完成帮助、目的端点、默认 data 往返、显式 hexa 往返与
    registry stdin 假通道验收；capability ledger 更新为 178/186。
163. **工具 88 落地**：抽取 `transport_client_common` 共用键盘编解码与显示
    循环，87 同步迁移复用；新增 `udp-client` CLI 与 `UdpTransport` 数据报
    适配器，支持 stdin 发送、回包显示、`src-ip`/`src-port` 透传；完成帮助、
    stdin 发送、目的端点/默认 data 与 registry stdin 假 UDP 验收；
    capability ledger 更新为 179/186。
164. **工具 89 落地**：新增 `tcp-server` CLI，构造单客户 `tcp_server`
    监听配置（必填 `src-port`、缺省 `iptype ip4`、支持 `src-ip`），接受
    客户端后复用共享键盘循环；完成帮助、绑定端口、默认 IPv4、假连接双向
    转发与 registry stdin 验收；capability ledger 更新为 180/186。
165. **工具 90 落地**：新增 `udp-server` CLI 与 `SingleUdpPeer` 适配器，
    首个入站来源固定为对端并据此过滤/回写，复用共享键盘循环；完成帮助、
    UDP 绑定、首个对端学习与回写、registry stdin 假服务端验收；capability
    ledger 更新为 181/186。
166. **工具 91 落地**：新增 `tcp-mulser` CLI，监听 `tcp_mulser` 并按连接
    复用 `showecho`（`--showscreen` 原样显示与 `--echoback` 默认回显）；
    完成帮助、默认回显、双连接顺序回显、屏幕显示/禁回显假通道验收；
    capability ledger 更新为 182/186。
167. **工具 92 落地**：新增 `udp-mulser` CLI，监听 `udp_mulser`，每个
    数据报按来源执行 `--showscreen`/`--echoback`（默认回显），1000 ms
    轮询并借 `ended()` 结束假回放；完成帮助、默认回显、双来源分别回写与
    屏幕显示/禁回显验收；capability ledger 更新为 183/186。
168. **工具 93 落地**：新增 `net.remadm` 协议库（TLV、随机数 MD5 认证、
    双轮 XOR 弱流、EXEC/GET/PUT 分块与错误码）和 `remadm-server` CLI；
    完成默认权限/口令、双连接认证、客户端过滤、EXEC/GET/PUT 往返与加密
    QUIT 验收；capability ledger 更新为 184/186。
169. **工具 94 落地**：扩展 `net.remadm.ClientSession` 提供 cypher、auth、
    exec、quit；新增 `remadm-exec` CLI，支持默认口令、100 秒超时、输出
    文件与先加密后认证顺序；完成帮助、命令执行、输出文件与加密往返验收；
    capability ledger 更新为 185/186。
170. **工具 95 落地**：抽取 `remadm_client_common` 统一 94–96 连接与输出，
    94 同步迁移；扩展 `ClientSession.get` 并新增 `remadm-get` CLI，完成
    帮助、下载到标准输出与 `-F` 文件验收；capability ledger 更新为
    186/186。
171. **工具 96 落地**：扩展 `ClientSession.put` 并新增 `remadm-put` CLI，
    复用公共客户端层完成本地文件分块上传；完成帮助与上传内容验收。
    同时修正 ledger 分母：deferred 已不在 `TOOL_ENTRIES`，不再重复扣除；
    当前覆盖为 187/205（91.2%），另有 19 个未登记 deferred。
172. **工具 107 落地**：新增 `net.nntp` 文本协议客户端（多行应答、banner、
    MODE READER、GROUP、POST 点填充、480 按需 AUTHINFO、QUIT），扩展
    MIME 构造器支持 Newsgroups 头并省略 To；新增 `nntp-post` CLI，完成
    默认端口/超时、正文+附件 multipart 与 480 认证重试验收；capability
    ledger 更新为 188/205（91.7%）。
173. **工具 108 落地**：扩展 `net.nntp` 新增 `Lines`/`ListEntry`、
    `parseListEntry` 和 `Client.list`；实现 LIST 215 后多行读取、
    空行保留与 480 认证重试；新增 `nntp-list` CLI，按原版格式输出
    `first`/`last`/`canpost`，非标准行原样回退；capability ledger
    更新为 189/205（92.2%）。
174. **工具 109 落地**：扩展 `net.nntp` 新增 `Client.article` 与
    `NotFound`，共享 480 认证重试请求路径并支持 ARTICLE 正文反转义；
    新增 `nntp-get` CLI，按 `<newsgroup>_<n>.txt` 以 CRLF 写入消息，
    完成包含范围、423/430 正常停止与默认参数验收；capability ledger
    更新为 190/205（92.7%）。
175. **工具 172 落地**：扩展 `net.nntp` 新增 `groupReply` 与
    `parseGroupRange`，保留 211 文本并按原版格式提取 low/high；新增
    `nntp-range` CLI，完成范围输出、解析失败回退与默认参数验收；
    capability ledger 更新为 191/205（93.2%）。
176. **工具 173 落地**：扩展 `net.nntp` 新增 `Client.xover`，复刻单编号/
    区间 XOVER 命令、224 多行正文反转义与 480 认证重试；新增
    `nntp-over` CLI，按源码实际语义在 `-N` 缺省时使用 `last=first`，
    NNTP 工具族 107–109、172–173 全部完成；capability ledger 更新为
    192/205（93.7%）。
177. **工具 152 落地**：新增 `net.irc` 行解析、命令编码、PASS/NICK/USER
    注册与客户端行读取；新增 `irc-client` CLI，实现 PING/PONG、服务端
    TEXT 显示、`/join`/`/part` 频道状态与 PRIVMSG，保持 stdin 标记；
    capability ledger 更新为 193/205（94.1%）。
178. **工具 153 落地**：抽取 `irc_common` 统一 IRC 连接与错误映射；
    扩展 `net.irc` 新增 `waitReady`，新增 `irc-list` CLI，完成注册等待、
    LIST 322 频道输出、PING 自动 PONG、323 结束与 QUIT；
    capability ledger 更新为 194/205（94.6%）。
179. **工具 154 落地**：扩展 `net.irc` 新增 `join`；新增 `irc-listen`
    CLI，复用 `irc_common` 与 `waitReady`，实现 JOIN、原始行刷新输出、
    PING 自动 PONG 及精确匹配 `<channel> <nickname> ` 的 KICK 退出；
    capability ledger 更新为 195/205（95.1%）。
180. **工具 178 落地**：新增 `irc-probe` CLI，复用 `irc_common`、
    `register`、`waitReady` 与 `quit`，完成注册、READY 和 QUIT 探测流程；
    IRC 工具族 152–154、178 全部完成；capability ledger 更新为
    196/205（95.6%）。
181. **工具 155 落地**：新增 `net.perf` 私有性能协议，完成大端帧
    编解码、流式 Reader、时间戳与 TCP 单客户服务端状态机；新增
    `perf-tcp-server` CLI，完成 HELLO/DATA/BYE/BYEACK 回放验收；
    capability ledger 更新为 197/205（96.1%）。
182. **工具 156 落地**：扩展 `net.perf` 新增 `ClientConfig`、`TimeSource`
    与 TCP 客户端状态机，实现 HELLO 加时、DATA 吞吐/RFC 1889 jitter、
    BYE/BYEACK 和缺包/失联提示；新增 `perf-tcp-client` CLI，用假时钟
    完成统计输出与默认参数验收；capability ledger 更新为
    198/205（96.6%）。
183. **工具 157 落地**：新增 `perf-udp-server` CLI，首个数据报来源锁定为
    唯一对端，过滤其他来源并将 UDP 数据报适配为流式通道以复用
    `net.perf.serve`；完成握手与非对端过滤回放验收；capability ledger
    更新为 199/205（97.1%）。
184. **工具 158 落地**：扩展 `net.perf` 共享客户端状态机，新增
    `ClientMode` 与 UDP 客户端入口，实现 BYE 丢失提示及服务器/客户端
    包数汇总；新增 `perf-udp-client` CLI，以 65535 字节数据报缓冲、
    目标来源过滤和本地绑定接入；完成 BYE 丢失、BYEACK 与外来数据报
    过滤验收；perf 工具族 155–158 全部完成，capability ledger 更新为
    200/205（97.6%）。
185. **工具 183 落地**：新增 `tcp-relay` CLI，完成单客户 TCP 监听、
    允许列表检查、单个后端连接与双向转发；真实路径用 `poll` 同时等待
    两端，假监听器/连接器覆盖转发、拒绝、单后端与连接失败；capability
    ledger 更新为 201/205（98.0%）。
186. **工具 184 落地**：新增 `udp-relay` CLI，首个数据报锁定固定客户端并
    检查允许列表，只转发固定来源且只接受配置后端来源，后端响应回写客户端；
    真实路径用 `poll` 双路等待，假 UDP 回放覆盖首包允许/拒绝、来源过滤、
    后端目标与响应；capability ledger 更新为 202/205（98.5%）。
187. **工具 185 落地**：新增 `tcp-mulrelay` CLI，解析规范化的后端 IP
    列表，每个客户随机选择后端并维护独立会话；真实路径用单轮 `poll`
    同时服务监听端与所有会话，单会话结束独立清理；假多会话回放覆盖
    并发转发、列表解析与随机后端顺序；中继族 183–185 全部完成，
    capability ledger 更新为 203/205（99.0%）。
188. **工具 126 落地**：扩展 `net.http_server` 支持可注入 `Handler`、POST
    body 读取与自定义响应，扩展 `dat.url` 支持请求 target query 提取与
    表单参数解码；新增 `remadm-http` CLI，完成 GET/POST 命令表单、Basic
    认证、客户端过滤、HTML 转义与结果输出；提取 remadm 共用命令执行器，
    capability ledger 更新为 204/205（99.5%）；剩余 218 为 hidden 无 CLI
    契约。
189. **对齐审计基线落地**：新增 `scripts/audit_alignment.py`、224 工具
     upstream 契约 JSON、当前审计报告与矩阵，并把入口台账改称 CLI 入口
    台账，不再把 204/205 入口覆盖当作功能对齐完成。首轮自动基线：19 项
    已排期、1 项仅登记、44 项自动候选、160 项需复核、0 项人工 verified；
    schema 选项键缺失/多余为 0，发现长名差异 1、必填差异 2、advanced
    差异 40、默认值差异 123、101 个工具含生产 `NotImplemented` 返回证据，
    10 个 partial 库 spec 共 12 条未勾选验收；`alignment-matrix` hook 纳入
    本地质量门。
190. **工具 218 信息型入口落地**：保留 `nz 218` / `nz internal-validation`，
    发布级别改为 release，进入工具目录与 `info-netw` Search；新增空参数
    schema 与独立 `tool218.zig`，调用只输出验证命令、24 组原版自测映射及
    `No tests were executed.`，不运行 C 测试执行器或子进程。映射如实记录
    11 直接、8 相关、5 缺口，明确 MIME、rulesfile、rules、SMB 8.3 与
    SMB case-fold 仍待实现，相关项的完整原版向量仍待补齐。
191. **`net-device` 真列举验收归位**：移除 `device.zig` 中只调用假后端的
    同名测试，把 `device_list_real_ignored_in_ci` 落到 `system_inventory.zig`
    的真实 Linux/macOS 路径；CI 不依赖 root，不支持平台显式跳过。spec
    勾选后库 spec 未勾选数由 12 降为 11，10 个 partial 库 spec 仍待补齐。
192. **`net-host` 全地址前向解析**：新增 `ResolvedHost` 与 `resolveAll`，
    系统后端消费全部 lookup 结果并保留 IPv4/IPv6 地址与 canonical name，
    假后端支持多地址与规范名回放；非法名称错误路径同时覆盖两套 API。
    `net-host` 仍是 partial，显式 DNS server 与反向解析待后续补齐。
193. **`net-sniff` rawip DLT**：新增 `Sniff.OpenOptions` 与
    `openWithOptions`，保留旧 `open`；rawip 读路径按源 DLT 剥离 Ethernet
    头、滤除非 IPv4/IPv6 帧并报告 DLT `raw`。库验收补齐
    `sniff_rawip_dlt_raw`，库 spec 未勾选数由 11 降为 10；工具 7 仍待接入
    record DLT 与展示层配套。
194. **`net-sniff` 假后端过滤**：新增 `FakeSniff.withFilter`，复用
    `bpf_filter` 编译器和解释器，读取时跳过非匹配帧并由 `close()` 释放
    程序；`sniff_fake_filter_host_predicate` 覆盖 host 匹配、非匹配与 ARP
    三帧。库 spec 未勾选数由 10 降为 9。
195. **`net-sniff` 真路径 CI 验收**：`sniff_real_ignored_in_ci` 选取本机
    第一块 loopback/ethernet 设备尝试真实打开；权限、设备或平台能力不可用
    时显式跳过，有权限时断言 DLT/未结束状态并关闭。库 spec 未勾选数由
    9 降为 8；`net-sniff` 已无未勾选验收，但重组/重排与过滤器扩展仍列 partial。
196. **`net-sock` REALEASY IPv4 服务端**：抽出 `serverLocalIp` 统一未指定
    本地 IP 时的地址族绑定；`sock_server_realeasy_ip4` 用默认 `ip4` 真实绑定
    `0.0.0.0:0`，并在 IPv4 回环完成 UDP request/response 往返。库 spec
    未勾选数由 8 降为 7。
197. **`net-sock` 客户端 VIRT 判定**：新增 `effectiveClientInitMode`，
    UDP/TCP 客户端打开前同时检查显式 `init_mode` 与 `device`/源/目的 MAC；
    虚拟字段存在时即使默认 `.real` 也显式 `NotImplemented`，避免静默打开
    真实 socket。库 spec 未勾选数由 7 降为 6。
198. **`net-sock` 临时源端口假分配**：新增 `FakePortAllocator` 与
    UDP/TCP `initWithInfo`；REAL 客户 `local_port == 0` 获得 1024–65535
    确定性非零端口。UDP 显式端口保留，TCP 显式端口维持当前
    `NotImplemented`。库 spec 未勾选数由 6 降为 5。
199. **`net-sock` 真套接字 CI 验收**：`sock_real_ignored_in_ci` 真实打开
    IPv4 UDP 客户端绑定 `0.0.0.0:0`，断言系统分配非零本地端口并关闭；
    仅配置本地回环端点，不发包、不依赖 root，平台不支持时跳过。库 spec
    未勾选数由 5 降为 4；`net-sock` 已无未勾选验收但仍保留 VIRT、本地绑定、
    IP 选项与 Windows TCP 读取缺口。
200. **`net-spoof` 链路 DLT 护栏**：新增 `sendLinkFrame`，发送前强制
    `dlt() == .ether`；假 raw 通道返回 `InvalidParameter` 且不记录帧，
    `IpSpoof` link 路径复用该护栏。库 spec 未勾选数由 4 降为 3。
201. **`net-spoof` 真后端 CI 验收**：`spoof_real_ignored_in_ci` 仅尝试
    打开 Linux 链路与 raw IPv4 后端，不发送真实帧；权限、设备或平台不可用
    时跳过，任一成功即立即关闭。库 spec 未勾选数由 3 降为 2；`net-spoof`
    已无未勾选验收，分片与 macOS/Windows 后端仍列 partial。
202. **`pkt-ntp` array 展示落地**：新增 `NtpHeader.formatArray` 与
    `formatPacket`，映射全部头字段、poll/precision 指数、rootdelay /
    rootdispersion 定点秒与纳秒/皮秒、refid 的 hex/ASCII/IPv4、四个时间戳
    及 `extsauth` 十六进制摘要；扩展/认证保持上游不透明语义。
    `pkt-ntp` 从 partial 转为 implemented，partial 库 spec 由 10 降为 9。
203. **`pkt` IPv6 分片落地**：`ipfrag.split` 支持 IPv6，按 8 字节粒度切片，
    保留 Hop-by-Hop/Destination/Routing 不可分片前缀，在 Routing 后插入
    8 字节 Fragment 头，并让全部分片使用同一确定性 identification；
    已含 Fragment 头的输入显式拒绝。补充普通报文、扩展链与既有分片拒绝
    三组验收；`pkt` 的剩余缺口收缩为 IPv6 重组、扩展头展示与 ND options 等。
204. **`pkt` IPv6 重组落地**：新增 `IpReassembler`（保留 `Ipv4Reassembler`
    兼容别名），按源/目的/Fragment Next Header/32 位 id 分组的 IPv6 乱序
    分片可拼回；组装时恢复不可分片扩展链末端 Next Header、移除 Fragment 头
    并保留首片固定头字段。补充普通分片与不可分片扩展链两组往返验收。
205. **`pkt` ICMPv6 ND options 落地**：新增 `pkt/icmp6nd.zig`，覆盖
    source/destination link-layer、prefix information、redirected header
    与 MTU 五类的默认值、编码、严格解码及连续迭代器；redirect 坏 IP 包按
    上游语义向下对齐到 8 字节单元。补充默认值、五类往返、迭代/裁剪与畸形
    拒绝四组测试，并从 `pkt` 缺口移除 ND options。
206. **`pkt` IPv6 扩展头展示落地**：新增 `pkt/ip6ext.zig`，覆盖
    Hop-by-Hop、Destination Options、Routing、Fragment 与 AH 的类型化
    编解码、链迭代和 netwox array 展示；处理 Fragment 非零 offset 终止、
    选项填充、Routing/AH 对齐与 AH 最短长度校验。补充四组测试并从 `pkt`
    未完成能力中移除逐扩展展示，保留扩展内 option 语义解析。
207. **`pkt/conv` 新增 DLT 转换**：`conv.Dlt` 扩展为 `ether`、`raw`、
    `null`、`loop`、`linux_sll`，按上游 `pkt/conv.c` 与 `pkt/linkhdr.c`
    实现公共协议/地址提取、NULL 主机序回退、LOOP 地址族映射和 16 字节
    Linux SLL 头；无法获得的地址按 `fillblank` 填零。重组器只在
    `.ether`/`.raw` 下解析，其余 DLT 明确透传；工具 16 与 `dlt_compat`
    同步接通五个 DLT 名称，补充库向量、五类矩阵往返与 CLI 往返验收。
208. **SMB 客户端/服务端端到端回环**：在 `smb_server.zig` 增加测试用
    单线程内存通道，将真实 `smb.Client` 的分帧请求送入真实
    `smb_server.Server` 的 `SessionState.dispatch`，服务端响应直接回灌
    客户端读取路径。`smb_file_get_put_roundtrip` 覆盖写入 1500 字节、
    关闭后重新只读打开、分块读至 EOF 与关闭，断言客户端结果和服务端
    落盘文件均逐字节一致；`proto-smb` 未勾选验收由 1 降为 0。
209. **SNMPv3 USM/MD5 落地**：`net/snmp.zig` 扩展 RFC 3412 v3 消息头、
    scoped PDU、USM 参数、RESPONSE 编码和 12 字节 HMAC-MD5 认证，按 RFC 3414
    实现 1 MiB 密码扩展与 engine 本地化；`Session` 增补 engine ID 探测、
    boots/time 缓存、认证响应校验与篡改拒绝。新增 USM 向量、默认开启认证、
    engine 探测往返与坏摘要四组库测试，并更新工具 159–164 的 v3 会话/发送
    测试与 spec；`snmp_v3_md5auth_default_on` 勾选后库 spec 未勾选验收降为 0。
210. **`net-host` 补全**：`resolveFirstIp` 改为等待 IPv4 或队列结束，对齐
     `netwib_ip_init_buf_best` 的 HN4→HN6 顺序；`SystemHostResolver` 增加
     显式 DNS server 的 A/AAAA 前向查询、TCP 截断回退与反向 PTR 查询，
     并解析 `/etc/hosts`/别名及 `/etc/resolv.conf` nameserver。新增
     `DnsQuery` 注入点与 `ReverseResolution`、假后端反向回放，覆盖前向
     顺序、PTR、hosts/resolv.conf 与假解析器四组测试；`net-host` 从
     partial 转为 implemented，partial 库 spec 由 9 降为 8。
211. **真实 sniff/spoof 平台分支进入 Actions**：`lib/nz_net/build.zig` 增加
     `-Drequire-privileged-tests=true`，Linux/macOS CI job 以 `sudo` 和隔离
     的临时 Zig 缓存运行 `nz_net` 测试，权限不足时不再接受
     `SkipZigTest`。补齐 macOS BPF O_RDWR/`BIOCSHDRCMPLT` 链路写与 raw IPv4
     `IP_HDRINCL` 后端；`sniff_real_privileged_probe` 与
     `spoof_real_privileged_probe` 优先选择 Ethernet、否则回环，并在特权
     Actions 中真实打开/关闭 AF_PACKET/BPF/raw 后端（不发送帧、不访问公网）。
212. **`net-sniff` 可叠加读过滤管线**：新增 `ReadFilters(Source)` 与
     `ReadFilterOptions`，按 `netwib_io_init_sniff_ip` 顺序先接
     `IpReassembler`、再接 `TcpReorderer`，可包装 `Sniff` / `FakeSniff` 并
     保持 `dlt()`、`read(buffer, timeout_ms)`、`ended()` 形状；一次超时预算
     覆盖多轮底层读取，缓存与重组包均按调用方缓冲检查后释放。`pkt/reasm.zig`
     新增流式 `TcpReorderer`：首个包定基准、5 元组维护期望序号、100000
     窗口内乱序缓存、连续弹出、重复/旧包丢弃、SYN/FIN 额外占 1、32 位回绕、
     30 秒流清理，并统一 IPv4/IPv6 扩展链 TCP 解析。四组 sniff 过滤测试
     覆盖 IP 重组、TCP 100/103/102/101 重排与重复丢弃、SYN/回绕及两段叠加；
     `net-sniff` 与 `pkt` 仍为 partial，剩余过滤器扩展/降权与完整 TCP 字节流
     重组。
213. **BPF 过滤器 IPv6 地址谓词**：`bpf_filter.zig` 支持 IPv6 `host` 与
     `net` CIDR（含 `::` 压缩、0–128 位非整字掩码、src/dst 方向），并对
     IPv4 / IPv6 地址谓词补齐 EtherType 约束；`ip6 port`、IPv4/IPv6 协议
     冲突等未支持组合显式返回 `Unsupported`，不再按 IPv4 偏移静默误判。
     新增 `bpf_filter_ipv6_host_and_net` 覆盖正反例、源/目的方向与 `/33`
     掩码；`net-sniff` 仍有 IPv6 端口/扩展头链、服务名、表达式与降权待续。
214. **BPF 过滤器 IPv6 固定头端口**：`tcp`/`udp`/`port`/`portrange` 改为
     双栈语义；未限定地址族时按 EtherType 分派 IPv4 协议 23/端口 34、36
     与 IPv6 next-header 20/端口 54、56，`ip6 tcp/udp` 与 `ip6 and tcp port`
     可组合匹配。IPv6 扩展头链仍不追踪，`icmp port`、`ip6 protochain` 等
     显式拒绝。新增 `bpf_filter_ipv6_transport_ports` 覆盖 TCP/UDP、
     src/dst、端口范围、双栈组合与反例；剩余服务名、`len`/`byte` 表达式、
     扩展头链与降权。
215. **BPF 过滤器服务名端口**：新增 `ServiceEntry`、
     `compileWithServices` 与 `compileWithServiceText`；解析 `/etc/services`
     的注释、别名与 TCP/UDP 条目，真实 `Sniff.open` 从系统文件加载并在失败时
     回退内置常用表，假后端/纯编译器使用内置表。服务名同时约束端口与协议，
     `port domain` 允许 TCP/UDP 53，`port http` 只匹配 TCP 80；未知服务、
     协议冲突或同名多端口显式失败。新增 `bpf_filter_service_names` 覆盖双栈、
     别名、自定义服务文本、冲突与未知服务；剩余 IPv6 扩展头链、`len`/`byte`
     表达式与降权。
216. **`net-sniff`/工具 7 降权**：新增 `dropPrivilegesToNobody`，Linux 从
     `/etc/passwd` 解析 `nobody` 的 uid/gid，经可注入操作按
     `setgid → setgroups(0) → setuid` 顺序执行裸 syscall，任一步失败即返回
     `System`；非 Linux 与上游一致为无操作。工具 7 `-Q` 在通道打开后触发
     通道工厂降权，失败关闭通道并输出 `drop privileges failed`；假工厂只
     记录调用或注入失败。新增 `sniff_drop_privileges_sequence`、
     `t007_losepriv_invokes_dropper` 与 `t007_losepriv_failure`，不真实修改
     测试进程凭据。`net-sniff` 仍余 IPv6 扩展头链与 `len`/`byte` 表达式。
217. **BPF 过滤器 `len` 表达式**：编译层新增 `RelOp`/`LengthCheck`，支持
     `len` 的 `= == != < <= > >=` 与 `less`/`greater` 别名，常量支持
     decimal/`0x`/`0o`/`0b`；tokenizer 支持无空格关系运算符，BPF 发射复用
     `BPF_LD|BPF_W|BPF_LEN` 与既有 `JEQ/JGT/JGE`。新增
     `bpf_filter_length_expressions` 覆盖六种关系、别名、无空格语法、十六进制、
     布尔组合与非法/算术表达式拒绝；剩余 IPv6 扩展头链与 `byte`/算术载荷
     表达式。
218. **BPF 过滤器 `byte` 表达式**：按系统 libpcap 实测语法实现
     `byte <offset> (=|==|<|>) <value>`，使用单字节 `BPF_LD|BPF_B|BPF_ABS`
     与 `JEQ/JGT/JGE`；支持十六进制/二进制/八进制常量、越界自然不匹配与
     布尔组合。`!=`、`&` 与算术操作数按旧版语法拒绝；`ether[...]`/`ip[...]`
     算术载荷访问显式 `Unsupported`。新增 `bpf_filter_byte_expressions`；
     `net-sniff` 剩余 IPv6 扩展头链端口追踪与 packet accessor 算术表达式。
219. **BPF 常量载荷访问**：新增 `PacketAccess`，支持
     `ether[...]`/`ip[...]`/`ip6[...]` 默认 1 字节及 `:1`/`:2`/`:4` 常量偏移
     加载、可选 `& mask` 与六种关系比较；`ip`/`ip6` 同步约束 EtherType，
     `ether` 以帧起点为基址。新增 `bpf_filter_packet_accessors` 覆盖 IHL、
     片偏移掩码、EtherType、IPv6 next-header、越界与不支持层/算术形式；
     动态偏移与完整算术表达式仍待续。
220. **BPF IPv6 扩展头链端口追踪**：解释器新增 X 寄存器、16 字 M 暂存、
     `LD|IND`、`ST`/`LDX MEM`、`TAX`/`TXA` 与 ALU X；端口编译器从 IPv6
     固定头 next-header 起有界展开最多 4 个 Hop-by-Hop/Routing/Destination
     （8×(len+1)）和 AH（4×(len+2)）扩展头，定位 TCP/UDP 端口，Fragment
     头或更深链停止。新增 `bpf_filter_ipv6_extension_port_chain` 覆盖
     0/2/4 扩展头、AH 长度、TCP/UDP/裸端口、组合谓词、5 跳边界与 Fragment
     拒绝；剩余动态偏移与完整算术载荷表达式。
221. **BPF 载荷算术表达式**：载荷访问方括号内支持常量算术表达式（括号、
     `+ - * / % & | ^ << >>`），访问值后支持运算链并按 C 优先级经
     shunting-yard 归约为 BPF ALU 指令；解释器补齐 SUB/MUL/DIV/MOD/OR/XOR/NEG
     ALU 语义。新增 `bpf_filter_packet_arithmetic` 覆盖索引/宽度表达式、
     位/移位/乘除/优先级、除零拒绝与动态索引拒绝；剩余动态索引与多访问器
     嵌套表达式。
222. **`record` 文本注释头与 nano pcap 收口**：`RecordWriter` 对新文本文件
     写出与上游 `sys/record.c` 逐字一致的固定注释头，追加不重复写；pcap
     读取的 `0xA1B2CD34` 与字节序对调 nano 魔数补双端序验收（时间戳按
     spec 明确忽略）。新增 `record_text_writes_netwib_header` 与
     `record_read_sniffs_pcap_nano_magic`；`record` 从 partial 转为
     implemented，partial 库 spec 由 8 降为 7。
223. **`net-spoof` link 路径最小 MTU 分片**：按上游 `iospoof_ip.c` 常量，
     IPv4 以 576、IPv6 以 1280（含 IP 头）为阈值，超限时调用
     `pkt.ipfrag.split` 生成分片并逐片封装 Ethernet 后发送；小包仍单帧，
     不复用设备 MTU。新增 `spoof_link_fragments_at_minimum_mtu` 覆盖假链路
     帧限长、EtherType、IPv4/IPv6 重组还原和小包直发；`net-spoof` 仍有
     macOS raw IPv6 与 Windows 后端待续。
224. **BPF 载荷完整算术表达式**：将载荷访问升级为递归 AST 与后置节点，
     支持动态索引、嵌套访问器、`len`、括号、任意多访问器及
     `+ - * / % & | ^ << >>`；编译器用 16 字 M 槽栈与 X 寄存器生成
     BPF ALU/JMP X，解释器补齐 X 源比较。新增动态 `len-1` 索引、嵌套索引、
     经典 IPv4 总长/首部差、括号整体、混合 EtherType OR、除零与越界移位
     验收；`net-sniff` 从 partial 转为 implemented，partial 库 spec 由
     7 降为 6。
225. **SNMP 完整 array 展示**：`net/snmp.zig` 的 `formatMessage` 改为 64 列
     netwox array 框线，覆盖 v1/v2c/v3 版本、community / v3 全局头与 USM、
     context、普通 PDU 与 GetBulk 字段、v1 Trap、varbind OID + synth 值、
     全部 error-status / trap-type / SNMPv3 flags / security-model 文字与长
     字段折行。新增 6 组 array 展示验收；`proto-snmp` 从 partial 转为
     implemented，partial 库 spec 由 6 降为 5。
226. **TELNET 服务端控制状态与协议收口**：`net/telnet.zig` 新增
     `ServerState`，将 `IAC IP/SUSP` 与输入数据 `0x03/0x04/0x1A` 映射到
     `ctrl_c/ctrl_d/ctrl_z`；工具 170 按原版在行读取前清除 `ctrl_d` 并以
     Ctrl-D 结束会话。新增服务端协商角色、不支持选项回复、跨分片协商、
     坚持上限回退与工具 170 Ctrl-D 验收；核实上游 `telnet.c` 明确不实现
     RFC 855 SB/SE、LINEMODE 回退字符模式，修正为非目标后 `proto-telnet`
     从 partial 转为 implemented，partial 库 spec 由 5 降为 4。
227. **SMB 服务端每会话多共享树**：`net/smb_server.zig` 将单一树状态替换为
     活动 `TreeState` 列表，按请求 `treeid` 分派并执行 IPC 树权限约束；
     文件句柄与搜索状态绑定所属树，TreeDisconnect 只释放目标树资源，
     Logoff 清理全部树。新增 `smb_server_multiple_trees_per_session` 覆盖
     三个并发树、IPC 限制、无效树拒绝与单树断开隔离；`proto-smb` 仍有
     并发连接、锁定/安全描述符/命名管道与非核心命令缺口，保持 partial
     （库 spec 计数 4 不变）。
228. **IPv4 options 类型化编解码**：新增 `pkt/ip4opt.zig`，覆盖 END、NOOP、
     Record Route、Timestamp（TS/IPTS/IPPTS）、LSRR/SSRR 的编码、单步解码
     与 `initDefault`；Security/Stream 和未知类型按上游显式未实现，长度、
     pointer、槽位、overflow 与畸形输入均有校验。新增 5 组向量/往返/拒绝
     验收并从 `pkt.zig` 导出；`pkt` 仍因 TCP options、IPv6 扩展内 option、
     重叠分片、稀有 DLT 与完整 TCP 流重组保持 partial（计数 4 不变）。
229. **TCP options 类型化编解码**：新增 `pkt/tcpopt.zig`，覆盖 END、NOOP、
     MSS、Window Scale、SACK Permitted、SACK（最多 4 block）、Echo
     Request/Reply、Timestamp 与 CC/CCNEW/CCECHO 的编码、单步解码和
     `initDefault`（Window Scale 缺省 1，Echo Request 使用可注入随机初值）。
     新增 4 组默认值/向量/SACK/畸形拒绝验收并从 `pkt.zig` 导出；`pkt` 仍因
     IPv6 扩展内 option、重叠分片、稀有 DLT 与完整 TCP 流重组保持 partial
     （计数 4 不变）。
230. **PPP 与 typed raw DLT 补齐**：`conv.Dlt` 增加 `raw4`、`raw6`、`ppp`，
     PPP 按上游 4 字节头和 IP4/IP6 protocol 编码；`IpReassembler` 与
     `TcpReorderer` 识别 typed raw/PPP，PPP 分片重组保留原链路头。
     `dlt_compat` 将 ppp 提升为实际转换类别，工具 16/18 可映射 PPP。
     新增 conv、重组和 record-convert 验收；`pkt` 仍因 ARP/RARP/IPX 跨
     DLT 转换、重叠分片与 IPv6 原子分片规范化保持 partial（计数 4 不变），
     并将 IPv6 扩展内 option 语义和完整 TCP 字节流重组更正为上游非目标。
231. **conv ARP/RARP/IPX 载荷转换**：`pkt/conv.zig` 将协议集合扩展到
     ARP、RARP、IPX，PPP 增加 IPX protocol `0x002b`；从 null/loop 等无 MAC
     头转换到 Ethernet/Linux SLL 时，按 ARP/RARP sender/target hardware
     与 request broadcast / reply target 规则推断地址。新增 ARP 请求、ARP
     应答、RARP 请求、IPX PPP/null 往返验收；`pkt` 仍因重叠片策略与 IPv6
     原子分片规范化保持 partial（计数 4 不变）。
232. **重组冲突策略与 IPv6 原子分片规范化**：`FeedResult` 增加
     `rejected`；同组重复片幂等忽略，重叠字节/MF/IPv6 前缀元数据冲突时
     释放整组并丢弃当前片，sniff 过滤与工具 18 继续处理后续记录。IPv6
     原子分片（offset=0、M=0）移除 Fragment 头并恢复扩展链/基础头
     Next Header，保留 Ethernet/PPP 链路头；新增冲突与原子分片验收。
     `pkt_ipfrag.c` 对齐项转为完整，`proto pkt` 仍因 layer/packet 与完整
     ICMP 码点保持 partial（计数 4 不变）。
233. **SMB `LOCKING_ANDX` 上游兼容路径**：`net/smb_server.zig` 新增 command
     `0x24` 分发，按上游要求校验活动树、regular-file FID、AndX 后 16 字节
     参数、unlock/lock 各最多 16 项及 10/20 字节范围数据长度，随后返回空
     成功；不维护实际锁状态，忠实保持上游“locking is not implemented”的
     行为。新增 `smb_server_locking_andx_matches_upstream_stub` 覆盖有效与
     非法请求；`proto-smb` 仍为 partial（计数 4 不变）。
234. **`pkt` layer/packet 统一封装**：新增 `pkt/layer.zig` 与
     `pkt/packet.zig`，统一 ether/raw/raw4/raw6/null/loop/ppp/linux-sll
     链路头、IPv4/IPv6/ARP 网络层与 UDP/TCP/ICMP 传输层组合；组包自动填
     EtherType、IP protocol/Next Header、长度与校验和，解包支持未知协议
     透传和 IPv6 扩展链。核实上游 `pkt/icmp4.c` 仅实现 11 种类型、其余
     枚举明确标注 `NI`，据此修正非目标口径。新增 layer/packet 8 条验收；
     `pkt` 转为 implemented，partial 库 spec 由 4 降为 3。
235. **`net-sock` 本地绑定、IP options 与 VIRT**：Unix TCP 客户端显式
     `local_ip/local_port` 或 IPv4 options 存在时先 bind 再 connect；UDP/TCP
     客户与服务端通过 `IP_OPTIONS` 注入 4 字节对齐 options，`FakeTcpClient`
     保留显式本地端点。新增 `net/sock_virt.zig`：基于 Sniff+LinkSpoof 组合
     UDP/UServer 与 TCP 三次握手/ACK/有限乱序/FIN/RST 状态机；缺完整虚拟参数
     显式 `InvalidParameter`。工具 87–92 移除 VIRT/IPv4 options 的预拒绝，
     工具 91 `tcp-mulser` 改为 `std.Io.Group` 每连接并行并用互斥锁保护屏幕。
     新增 `sock_virt_real_probe` 在 CI 特权模式打开/关闭真实通道；`net-sock`
     转为 implemented，partial 库 spec 由 3 降为 2。
236. **`net-spoof` 平台能力矩阵收口**：Linux 保留 AF_PACKET 与 raw
     IPv4/IPv6，macOS 保留 BPF 与 raw IPv4；Darwin `man 4 ip6` 证明 raw IPv6
     发送缓冲不允许携带 IPv6 头，故 macOS raw IPv6 改为显式 `NotAvailable`
     且 `best` 继续走 BPF；privileged probe 在 Linux 同步验证 raw IPv6。
     新增 `spoof_raw_ipv6_platform_matrix`；Windows 外部 PacketDLL/Winsock
     路由栈明确为非目标。`net-spoof` 转为 implemented，partial 库 spec 由
     2 降为 1。
237. **`proto-smb` 服务端扩展命令与并发**：`Server.serve` 改由
     `std.Io.Group` 并行服务每连接，用原子锁把调用方 allocator 包装为线程
     安全视图并用 `std.Io.Mutex` 串行化 trace。服务端补齐 `CREATE*`、
     `CHECK_DIRECTORY`、`SEEK`、`QUERY/SET_INFORMATION2`、
     `CLOSE_AND_TREE_DISCONNECT`、`NT_CREATE_ANDX`/`NT_CANCEL`/`NT_RENAME`、
     `NT_TRANSACT` NTIOCTL，以及 RAP NetShareGetInfo/NetServerGetInfo/
     NetWkstaGetInfo/NetServerEnum2；新增三项协议与并发验收。上游明确未实现
     的真实锁、安全描述符、NT_NOTIFY 与 DCE/RPC 命名管道改为精确边界；
     `proto-smb` 转为 implemented，partial 库 spec 由 1 降为 0。
238. **19 个后置工具收口**：实现 73–86（presence、随机 IP 分片、CAM/SYN
     flood、ISN、TCP reset/ack-syn、周期 ARP、ICMP4 timestamp、82–86 ICMP
     错误）、98（syslog flood）、101（TELNET）、130（FTP）与 131–132
     （HTTP/代理）并接入 CLI、schema、help、准入测试和 feature gate。
     默认构建仍隐藏；显式 `-Denable-deferred-tools=true` 后注册、列目录、
     进 Search 树并可分发，CI/pre-commit 同时验证两条构建路径。
     101/130/131/132 的 `--numthread > 1` 改用 `std.Io.Group` 真正并行执行
     词表笛卡尔积，保持单线程/多线程两套上游输出语义与停止条件。
239. **工具 schema 与传输路径全量对齐**：按 `alignment-baseline.json` 同步
     全部工具参数的长名、默认值、required、advanced 与 legacy alias；修复
     `conv-num`/`conv-str` radio 默认项冲突、`record-grep` 默认值、
     `remadm-put --file`、`remadm-get/exec` 只在显式 `-F` 时写文件、
     DNS/SNMP 必填参数；`sniff -o` 未显式传入时不创建 `dstfile.txt`，
     HTTP/FTP/TFTP/remadm/SMB 服务端未传 `--rootdir` 时按上游 `isset`
     语义保留 `.`（schema 仍保留 netwib 类型展示默认 `/tmp`）。未实现的
     ICMPv6 默认类型改为 128，`dns-fixed` 对不支持类型返回协议 NOTIMP。
     移除工具层虚拟通道/IP 选项预拒绝，统一由 `SockInfo` 进入 `net/sock`；
     平台或后端不支持的路径以结构化 `Unsupported` 返回。补齐 raw-IP
     嗅探/重组/TCP 重排适配、`record-spoof` raw 发送、`dlt-info` 真实 raw
     探针、IPv6 `IpAddressSet` 范围/CIDR 迭代与全 1 端点终止、`dns-answer`
     IPv4/IPv6 分片重组、`sniff-stats`/`sniff-csum` IPv6 扩展头链、
     `sniff-eth` RARP、`diagnose --resolve` 系统 PTR、IDENT 第二连接本地
     IP 绑定与服务端并发。
240. **人工对齐与文档收口**：逐工具复核 224 项的参数、CLI、spec、验收测试
     与平台边界，写入 `doc/alignment-verified.json`；`audit_alignment.py`
     新增“验收测试名必须真实存在”检查，`gen_capability_ledger.py` 区分
     默认发布 205 与 feature-gated 19。当前审计为 `review=0`、
     `candidate=0`、`verified=224`，无未勾选 spec、无生产 `NotImplemented`
     返回、无 partial 库 spec；台账、矩阵和报告已重新生成。
241. **第一阶段封存与 CLI 结构体检**：功能提交 `7a42d52` 的 Ubuntu CI
     全绿；GitHub 托管 macOS runner 连续在排队 15 分钟后被取消且未进入
     任何步骤，用户确认以 Ubuntu 通过为阶段放行条件，不打折扣地保留本地
     macOS 全检记录与失败原因。按第一阶段 tag 后体检计划，将 234 个 CLI
     模块按 `spec/netwox/` 的 23 个协议族归入子目录，跨族支撑模块收进
     `common/`；新增 `src/cli/runtime.zig` 切断工具对包根 `cli.zig` 的
     反向依赖；把 223 路执行分发从 `registry.zig` 迁入 `tools.zig::invoke`。
     对齐脚本改读新分发边界，继续审计 `tools=224 cli=224 verified=224`。
     新增 `scripts/audit_structure.py`，由 pre-commit 与 GitHub Actions
     同时执行，检查包依赖、runtime 边界、导入可解析性、目录映射和孤立模块；
     CI 同时补上此前缺失的对齐审计步骤。两次完整 `pre-commit run --all-files`
     全绿，结构/对齐审计、根包默认/deferred 测试、`nz_net` 与 `nz_arg`
     测试均通过。该结构体检提交封存为不可变 tag `v0.1.0`。
242. **现代化 M0 契约与 M1 工具模型**：按用户确认 `1A + 2A + 3A` 落盘
     `spec/modern/m0-contracts.md`、`spec/modern/dispositions.json` 与 224 项
     `doc/modern-disposition.md`（`keep=15`、`rewrite=17`、`merge=102`、
     `restricted=19`、`compat_only=55`、`remove=16`）：
     `modern` 为默认 profile，`compat` 仅显式进入、承接未标为 `remove` 的
     208 项并在 M3 后退出；机器接口
     采用 CLI `catalog`/`schema`/`doc`/`complete`/`form`/`run` 加进程内
     Zig API；统一 `nz.catalog.v1`/`nz.tool.v1`/`nz.result.v1`/
     `nz.event.v1`/`nz.error.v1` 契约与逐工具安全元数据。M1 新增
     `contract.zig`、224 项 `tool_security.zig`、生成式 `tool_disposition.zig`、
     `tool_model.zig`、
     `api.zig`、`protocol.zig`、`app.zig`；根包导出 `nz` 模块，`nz_net`
     导出 `sdk`（假后端、packet/filter 类型、golden 断言）。现代 CLI 支持
     catalog/schema/doc/complete/form/run，`run` 支持 human/json/ndjson；
     `modern` 目录按去向表聚合来源并执行同一准入过滤：`merge` 不单列旧入口，
     `compat_only`/`remove` 在 `modern` 不可解析，`remove` 同时退出 `compat`，
     `restricted` 即使显式构建启用也须等待 M3 授权；`sniff` 聚合 7–11 五项来源。
     `file-md5` 与 `mixed-to-bin` 提供类型化结果并同时经 CLI 与库 API 测试。
     `-Denable-compat-profile=false` 可从构建裁掉旧兼容入口；版本升至
     `0.2.0`（根包与 `nz_net`）。12 条 M1 验收测试全部落地，用户 review
     后已提交并推送（M0 文档 `1fab908`、M1 功能 `002b662`），随后进入 M2。
243. **现代化 M2 会话运行时与资源模型**：按用户“提交并推送，进入 M2”的
     指令，在 M1 已推送基线上新增 `src/cli/session.zig` 与
     `src/cli/session_protocol.zig`。运行时把 running/paused/waiting_input/
     waiting_output/completed/failed/cancelled/timed_out 状态、协作式 Job/
     Driver、事件环、有界 stdin、逻辑时钟、并发/历史上限、输出与输入字节
     上限、`block`/`drop-oldest`/`drop-newest` 背压策略和指标定义为进程内
     正式对象；取消/超时不依赖真实 sleep 或 OS 子进程，终态与资源释放由
     manager 统一拥有。秘密规则按 M1 schema/安全元数据生成，启动摘要、
     历史、stderr 与错误事件脱敏；无 descriptor 的未知/聚合命令不把原始
     参数写入历史。新增 `nz.history.v1` 与 `nz.event.v1` 会话事件渲染，
     其中 `type = "session_event"`。`nz run` 经会话协议执行并支持
     `--timeout-ms`、`--drop-policy`、`--queue-events`、`--queue-bytes`、
     `--max-output-bytes`；结果事件先 `yielded`、消费端排空后再入终态，
     保证队列容量为 1 时仍能输出结果。`compat` 分支继续保留工具 0 命令文件
     路径，modern 分支不再读写命令文件或二次拉起 `kill`。10 条 M2 验收
     测试及对应 spec 已落地，用户 review 后提交并推送为 `90485c2`，随后进入
     M3。
244. **现代化 M3 安全执行、隐私与接口边界**：在不加入第三方依赖的前提下
     新增 `src/cli/security.zig` 与 `src/cli/privacy.zig`，并把秘密脱敏从
     session 抽成共享实现。策略引擎默认 `local` profile，只允许本机低/中风险
     能力；`lab` 只开放授权范围内非特权网络操作；`privileged` 才开放特权与
     critical 能力。目标授权支持 `host:` / `network:` / `device:` /
     `scope:`，IP 集合复用 `nz_net.net.IpAddressSet` 做规范化区间子集匹配，
     URI host 复用 `nz_net.dat.url`；`network:all` 仅允许在 privileged
     profile 下使用，`host:all` 非法。restricted 同时要求构建开关与单次调用
     `--enable-restricted`；高危、关键、特权和 restricted 真实执行要求
     `--confirm`，dry-run 跳过确认但仍强制 profile 与目标授权。`nz run`
     新增 `--capability-profile`、`--authorize`、`--dry-run`、`--confirm`、
     `--enable-restricted`；`api.call`/`callById`/`callDescriptor` 默认最小
     权限，新增 `*WithPolicy` 显式入口，会话与 CLI 共用。根 `nz` 模块不再导出
     `app`/`tools`/`registry`/`tool0`/`surface`/`command_file` 直通执行入口。
     结果/错误附带
     `nz.receipt.v1`，dry-run 输出 `nz.plan.v1`；回执记录 capability profile、
     风险、目标范围、脱敏参数摘要、时间、会话、结果、特权需求与降权请求。
     会话历史增加 `data_sensitivity` 与 `retention`，写 `m3-security-boundary.md`。
     13 条 M3 验收测试与默认/deferred 根包测试通过；用户 review 后提交并推送为
     `f0d09e9`，随后进入 M3 compat 收口。
245. **M3 compat 收口**：按用户确认移除生产 `compat` profile 与
     `-Denable-compat-profile` 构建开关。`nz compat` / `--profile compat`
     现在确定性返回 M3 移除错误，裸数字入口继续拒绝；删除 `runCompat`
     与 `compatCatalogText`，`contract.Profile.compat` 仅用于识别并拒绝旧
     参数。`ToolDescriptor.compat_available` 作为 v1 JSON 字段保留但 224 项
     均恒为 false；`tool_disposition` 历史 M0 数据仍供审计。CI、pre-commit
     测试脚本与验收命令移除 compat 构建步骤；默认、deferred、两个子包和
     Linux/macOS 矩阵保留。第一阶段 `tool0`/命令文件/行协议源码与对齐测试
     仅作为 test-only 归档证据，不在生产二进制或根模块路由中；旧行为由
     `v0.1.0` tag 唯一保存。新增 `m3_compat_profile_removed` 与
     `m3_descriptors_compat_retired`，M3 验收共 15 条；当前等待用户 review，
     尚未提交。

## 当前闸与状态

- 第一阶段已完成并封存于不可变 tag `v0.1.0`；M0-M4 已提交并推送（M3
  安全核心 `f0d09e9`、compat 收口 `0f83270`、M4 `bd3af51`/`d76b021`）。
  M5 的 DHCPv6、IGMP/MLD、组播诊断/场景、TLS provider 与握手元数据、
  DNSSEC、DoT/DoH 已实现；QUIC/HTTP/2/HTTP/3 按 ADR 0002 在 M5 暂缓，
  非 RTC 队列已收口到 `rivulet` 共享库接入之前，尚未开始接入 `rivulet`。
- `IMPLEMENTED_TOOL_IDS` 已覆盖 0–223，共 224 项；19 个后置审计/爆破工具
  默认隐藏，仅 `-Denable-deferred-tools=true` 发布；工具 218 是只输出验证
  说明与映射的信息型入口。
- `doc/alignment-verified.json` 已逐项登记 224 个工具；当前审计为
  `tools=224 cli=224 review=0 candidate=0 verified=224`，schema 差异、
  未勾选 spec、验收测试名缺失、生产 `NotImplemented` 与 partial 库 spec
  均为 0。补齐 19 个 feature-gated 工具及具名/数字入口均在发布门控制下。
- 第一阶段功能对齐提交 `7a42d52` 的 Ubuntu CI 与本地全质量门通过；macOS
  托管 runner 连续因容量排队被 GitHub 取消。按用户确认，结构体检提交以
  Ubuntu 通过作为阶段放行条件并封存为 `v0.1.0`；macOS 排队事实保留在记录中。
- M1 代表场景已闭环：机器消费者可读取 `nz catalog --json` 与单工具
  `nz schema ... --json`，再执行 `nz run --output json|ndjson`；相同
  `file-md5` / `mixed-to-bin` 用例可经根包 `nz` 模块调用且不启动 CLI。
- M2 代表场景已闭环：预置 UDP 帧流经 `nz_net.pkt` 解码并以协作式抓包/解析
  job 产出事件，消费端中途暂停、恢复、取消；manager 释放队列与 job，不产生
  临时命令文件或子进程。`nz run` 与库测试共用同一会话协议，无 descriptor 的
  参数不进入历史，秘密字段在摘要、历史与错误中均替换为 `<redacted>`。
- M3 代表场景已闭环：默认 `local` 拒绝 sniff，越界 URI/CIDR/device 目标在
  执行前被拒绝；`privileged + device:eth0 + dry-run` 可检查 sniff 计划与
  回执且不触发抓包；`--confirm` 缺失时真实高危调用在执行前拒绝。回执与参数
  摘要不含秘密，载荷/凭据默认 `ephemeral`，导出可整体脱敏。
- M3 compat 收口已移除生产 `compat` profile 与构建开关；`v0.1.0` tag 保存
  第一阶段数字接口、工具 0 行协议和兼容实现，当前源码/测试仅作对齐归档。
  现代代码不得再回导 CLI 包根或重新引入第二套 schema。
- M4 已实现并提交推送（`bd3af51`；macOS 特权探针修复 `d76b021`）：
  `nz_net.sys.pcapng` 与
  `nz_net.lab` 覆盖 SHB/IDB/EPB、大小端、接口/注释元数据、经典 PCAP 输入、
  固定种子场景、丢包/延迟/重复/乱序/截断、IP/TCP 双向流与 HTTP 查询、
  过滤导出、TTL/TCP window 改写、时间轴回放和可配置资源上限；
  `nz lab scenario|analyze|filter|replay` 已接入 modern CLI。
  `seed=42` 默认场景有固定 2104 字节/SHA-256 golden 断言；本机 tshark 已与
  PCAPNG/经典 PCAP 双向核对，全量质量门通过；Ubuntu CI 通过，macOS 特权
  探针作业因 runner 队列取消后已重跑。
- M5 首个协议单元已实现并提交（`cbfa12c`）：`nz_net.pkt.dhcp6` 按 RFC 9915 /
  STD 102 提供 sans-I/O DHCPv6 线格式编解码、DUID/IA/ORO/Status 类型化入口、
  废弃选项识别和资源限额；`sdk.protocol.dhcp6` 与
  `nz proto dhcp6 parse|build` 共用实现并输出 `nz.dhcp6.v1`。当前范围止于
  线格式与构造/解析，状态机、重传、RKAP 验证和实际收发留作后续单元；详见
  `spec/modern/m5-dhcpv6.md`。
- M5 第二个协议单元已实现：`nz_net.pkt.rtp` 按 RFC 3550/8285 提供 RTP
  固定头、CSRC、单个头扩展、padding 与 one-byte/two-byte 通用扩展编解码；
  `nz proto rtp parse|build` 输出 `nz.rtp.v1`，SDK 入口为
  `sdk.protocol.rtp`；本机 TShark 已核对固定头和 `0xbede` 扩展字段。当前不含
  RTCP、RTP/RTCP 复用、payload 编解码、SRTP/DTLS 或媒体状态机；详见
  `spec/modern/m5-rtp.md`。
- 2026-12-10 M5 范围纠偏：用户明确要求暂停 `nz` 内所有 RTC/流媒体相关
  网络协议开发，避免与更完善的 `rivulet` 重复造轮子。RTP 单元冻结且不再
  扩展；`rivulet` 负责实现、完善并拆分为独立共享 Zig 库，`nz` 仅在发布、
  许可证/链接、安全和依赖决策通过后做薄适配。M5 后续按
  `spec/modern/m5-roadmap.md` 推进非 RTC 协议；给 `rivulet` 的能力、拆库、
  API、测试与交付清单在 `spec/modern/rivulet-requirements.md`。
- M5 DHCPv6 角色化语义校验已实现：新增
  `nz_net.pkt.dhcp6_validation` 与 `nz proto dhcp6 validate`，覆盖 RFC 9915
  §16 角色准入、§21 选项作用域/重复/ORO/IA 语义、DUID/transaction-id 匹配、
  Relay hop-count 与 Relay Message 内层递归校验；问题区分 error/warning，
  不验证 Authentication/RKAP 密码学。详见
  `spec/modern/m5-dhcpv6-validation.md`。
- M5 DHCPv6 状态机与 M4 回放闭环已实现：新增
  `nz_net.pkt.dhcp6_machine` 客户端状态机（Solicit/Advertise/Request/Reply、
  Rapid Commit、Preference=255、Information-request 与单步交换）和 RFC 9915
  §15 确定性重传调度；M4 `lab.analyze` 聚合 DHCPv6 事务/重传/无效消息，
  `lab.replay` 输出逐帧 DHCPv6 字段。详见
  `spec/modern/m5-dhcpv6-machine.md`。
- M5 单元 4 IGMPv3/MLDv2 线格式已实现：新增共享
  `nz_net.pkt.multicast_membership`、`nz_net.pkt.igmp` 与
  `nz_net.pkt.mld`，按 RFC 9776 / STD 100 与 RFC 9777 / STD 101 覆盖
  IGMPv3/MLDv2 查询/报告、v1/v2 兼容报文、RFC 9279 Extension TLV 校验、
  查询版本长度判定、校验和与资源上限；`nz proto igmp|mld parse|build`
  输出 `nz.igmp.v1` / `nz.mld.v1`，SDK 经 `sdk.protocol.igmp|mld` 暴露。
  当前范围止于 sans-I/O 线格式；组员/路由器状态机、计时器、Querier 选举、
  MLDv1 兼容模式与 M4 聚合/回放/路径诊断留作后续单元。详见
  `spec/modern/m5-igmp-mld.md`。
- M5 单元 5 IGMPv3/MLDv2 监听者与 Querier 状态机已实现：新增
  `nz_net.pkt.multicast_machine`，覆盖 INCLUDE/EXCLUDE 过滤状态、
  State-Change Report 立即发送与合并重传、General/Group/Group-and-Source
  Query 响应调度规则、Current-State 报告，以及 Querier 选举、Startup
  Query 与周期 General Query。调度使用调用方注入的毫秒时间与确定性种子，
  输出完整线格式 `Action.message`；SDK 经
  `sdk.protocol.multicast_machine` 暴露。路由器成员表、Last Member Query、
  v1/v2/MLDv1 兼容模式与 M4 分析回放留作后续单元；详见
  `spec/modern/m5-multicast-machine.md`。
- M5 单元 6 IGMPv3/MLDv2 路由器成员表已实现：新增
  `nz_net.pkt.multicast_router`，覆盖 INCLUDE(A)/EXCLUDE(X,Y)、
  RFC Table 8/9（MLD Table 7/8）、Group/Source Timer、EXCLUDE→INCLUDE
  转换、Last Member Query 重传合并、S=0/1 源列表分流和收到特定查询时的
  计时器同步。Router 内嵌 Querier 选举与周期查询，通过 FIFO 队列逐条输出
  特定查询 `Action.message`；SDK 经 `sdk.protocol.multicast_router`、
  `IgmpRouter`、`MldRouter` 暴露。仅剩 v1/v2/MLDv1 兼容模式、SSM-aware
  策略与 M4 PCAPNG 聚合/回放；详见 `spec/modern/m5-multicast-router.md`。
- M5 单元 7 兼容模式已实现：监听者维护 Host Compatibility Mode 与
  Older-Version-Querier Present Timer，旧版 General/Group Query 按
  IGMPv1/v2 或 MLDv1 生成 Report/Leave/Done 并取消待发 Timer；路由器按组
  维护 Compatibility Mode、Host Present Timer，并翻译旧 Report/Leave/Done
  与过滤 v3/v2 记录。`Config.querier_version` 支持配置化 IGMPv1/v2 /
  MLDv1 General Query；旧版 General Query 参与选举但不自动改配置。
  本单元不含 SSM-aware 策略与速率限制告警，M4 PCAPNG 聚合/回放由单元 8
  补齐；详见 `spec/modern/m5-multicast-compatibility.md`。
- M5 单元 8 组播 M4 闭环已实现：`nz_net.lab` 识别 IGMPv1/v2/v3 与
  MLDv1/v2，复用 IP 重组并校验协议校验和，按协议/地址族/组聚合查询、报告
  记录、兼容版本、无效消息与 SHA-256 重传指纹；`lab filter` 支持
  `--multicast-protocol` / `--multicast-group`，`lab analyze|replay` 与
  CLI JSON/NDJSON/人类输出提供组摘要和逐帧摘要，SDK 经
  `sdk.deterministic` 导出类型。组与指纹限额分别为 4,096 / 65,536。
  带故障注入的组播场景由单元 10 补齐，跨边界路径诊断由单元 11 补齐；详见
  `spec/modern/m5-multicast-lab.md`。
- M5 单元 9 SSM 策略与兼容控制已实现：`Config.ssm_policy = .iana` 按
  IPv4 `232/8` / IPv6 `FF3x::/32` 拒绝监听者本地 EXCLUDE，并让路由器忽略
  SSM 排除记录、旧版报告/Leave/Done，同时继续处理同报告其他记录；
  `Config.compatibility_mode_enabled = false` 时监听者/路由器忽略旧版输入且
  拒绝冲突的旧版 `querier_version`。新增 `WarningKind`、`IgmpWarning`、
  `MldWarning` 与有界限速 `WarningQueue`，覆盖 SSM、兼容禁用和新旧 Query
  版本告警，SDK 显式导出类型。详见 `spec/modern/m5-multicast-ssm.md`。
- M5 单元 10 确定性组播场景已实现：`ScenarioProfile.multicast` 生成固定
  IGMPv3/v2 与 MLDv2/v1 查询、双记录报告、基线重传与 legacy 报文，并按
  `truncate → duplicate → delay → drop → reorder` 注入故障；`drop` 仅移除
  2 条可丢基线重传，超量失败关闭。默认 `seed=42` golden 为 9 帧、1,460
  字节、SHA-256 `90bc1c92...7a704b58`。`nz lab scenario --profile multicast`
  与 SDK 导出同步，默认 TCP/HTTP golden 保持不变；详见
  `spec/modern/m5-multicast-scenario.md`。
- M5 单元 11 组播跨边界路径诊断已实现：`lab.analyze` 对多接口组播数据报文
  按协议/源/组/上层载荷摘要形成证据路径，记录接口、TTL/hop-limit、MAC 与
  每接口成员报告证据，并分类 `routed` / `bridged` / `inconsistent` 转移；
  新增 `multicast_paths`、6 个边界指标与 `max_multicast_paths` 上限。
  `ScenarioProfile.multicast_boundary` 生成 `lan0`/`wan0` 场景，默认
  `seed=42` 为 14 帧、2,420 字节、SHA-256 `59428355...c055a9e`，得到 4 条
  路径与 5 个缺失成员证据 hop；CLI/SDK 与 M4/M5 规格已同步。详见
  `spec/modern/m5-multicast-paths.md`。
- M5 单元 12 组播外部差分已完成：使用本机 TShark 5.0.1 验证单接口
  IGMPv3/v2、MLDv2/v1 与双接口边界场景的字段、校验和、接口、MAC、
  TTL/hop-limit 和经典 PCAP 回读。差分发现 `mld.all_mldv2_routers` 十进制
  `16` 错误并修复为 `ff02::16`，新增 RFC 地址回归测试，更新 multicast
  场景 golden 为 `90bc1c92...704b58`、边界场景为 `59428355...c055a9e`。
  经典 PCAP 不保留多接口归属，跨边界路径诊断要求 PCAPNG。详见
  `spec/modern/m5-multicast-interop.md`。
- M5 单元 13 Querier 特定查询与 LMQ 故障场景已实现：
  `ScenarioProfile.multicast_lmq` 用路由器状态机生成 IGMPv3/MLDv2
  General、组特定、组-源特定查询及第二次 LMQI 重传，无故障基线 18 帧、
  8 条特定查询；故障候选覆盖 Query/Report/重传，`drop` 最多移除 4 条第二次
  查询。默认 `seed=42` 为 19 帧、2,964 字节、SHA-256
  `b1cdd722...b3aa9e`。`MulticastFrameSummary` 新增 `specific`、
  `max_response_delay_ms` 与 `suppress_router_processing`，并由 TShark 5.0.1
  验证源列表与 1,000 ms 响应窗口；详见 `spec/modern/m5-multicast-lmq.md`。
- M5 单元 14 TLS/密码学 provider 与握手元数据已实现：ADR 0001 定案
  `.zig_std` provider，导出 `nz_net.crypto` 能力描述；`nz_net.pkt.tls` 与
  `nz proto tls parse` 覆盖记录层、跨 record 握手重组、ClientHello/
  ServerHello、SNI/ALPN/版本/组/签名算法/key_share、TLS 1.2 证书元数据与
  Alert，明确不解密 TLS 1.3 加密握手；详见
  `spec/modern/m5-tls-metadata.md` 与 `doc/decisions/0001-tls-crypto-provider.md`。
- M5 单元 15 DNSSEC 已实现：`nz_net.pkt.dnssec` 覆盖 DNSKEY/DS/RRSIG/NSEC/
  NSEC3/NSEC3PARAM、Type Bitmap、key tag、DS digest、NSEC3 hash、RFC 4034
  canonical RR/排序与 wildcard owner；验证支持 RSA SHA-1/SHA-256/SHA-512、
  ECDSA P-256/P-384 与 Ed25519，算法基线为 RFC 9904（Obsoletes RFC 8624），
  Ed448 明确 `NotImplemented`；`nz proto dnssec parse` 输出
  `nz.dnssec.v1`，并补充 OpenSSL 离线 RSA 固定向量与变异 fuzz；详见
  `spec/modern/m5-dnssec.md`。
- M5 单元 16 DoT/DoH 已实现：`nz_net.pkt.dot` 按 RFC 7858 切分/构造两字节
  长度前缀流，`nz_net.pkt.doh` 按 RFC 8484 处理 HTTP/1.1 GET/POST、
  `application/dns-message`、无填充 Base64URL 与 2xx 响应；接入
  `nz proto dot|doh parse|build` 与 `nz.dot.v1`/`nz.doh.v1`。DoH 明确只做
  HTTP/1.1 `Content-Length` 单消息并拒绝 `Transfer-Encoding`；详见
  `spec/modern/m5-dot-doh.md`。
- M5 单元 17 QUIC/HTTP/2/HTTP/3 准入决策已落 ADR 0002：Zig 0.17.1 标准库
  仅支持 HTTP/1.0/1.1，`std.crypto.tls.Client` 无 ALPN/QUIC TLS 导出，现有
  纯 Zig 候选未完成版本/哈希/链接/安全/退出审查，因此 M5 暂缓该组协议。
  M5 非 RTC 队列至此停在 `rivulet` 共享库接入之前；未经独立发布、许可证/
  链接审计与依赖决策不得开始接入。
- 工具 218 已接信息型 CLI，不复刻内部测试执行器；24 组映射及其中
  5 个未覆盖项在入口输出与 spec 中明确记录。
- 闸 4 已在 Zig 包上完成：`lib/nz_net`、`lib/nz_arg`、根 CLI、registry 和工具 0。
- 后续工具必须先读对应 spec 与对齐报告，再实现/接库层，更新验收和审计产物。
- GUI 闸未开，native 选型待拍板。
- **现代化口径**：第一阶段已封存于 `v0.1.0` 并作为差分基线；主线只维护
  `modern` 契约、进程内会话运行时与统一安全/隐私边界，旧数字入口/工具 0
  行协议已在 M3 收口退出主线。旧设计/取舍/兼容载体按
  `doc/modernization.md` 的 M0-M5 退出条件处理。

## 已固化的工作流

用户在 2026-12-09 要求固定以下流程，不跳步：

1. 确认本次只做一个可验收单元。
2. 实现与测试：spec 验收同名测试、库向量、假后端；特权路径用回放或假接口。
3. 全量验证：`zig fmt --check src lib`、`typos`、三个包的 `zig build test`、Linux cross-compile；平台分支行为只有 CI Linux 实跑才算证实。
4. 更新 spec 状态、验收勾选、落地记录、capability ledger、test matrix。
5. 展示 diff 并等用户 review。
6. 用户明确说提交后才提交一次；pre-commit 全绿，禁止 `--no-verify`。
7. 用户明确说推送后才 push；随后看 CI 并汇报。
8. 已 push 的提交若 CI 失败，修进同一笔并用 `git push --force-with-lease`；功能集完成或已有后续提交则新开提交。

## 已固化的决策

- **纯 Zig，零第三方运行时依赖**：引入任何包/C 库必须走决策协议。libc/内核 ABI 是 OS 边界，不算第三方运行时依赖；造轮子的对象是 netwib 能力层。
- **syscall-first**：Linux 尽量不链 libc，直接走 `std.os.linux`；所有 libc 触点登记 `doc/syscall-surface.md`。macOS 保留 libc 是 ABI 现实，不是债务。
- **工具 0 契约**：`--formupdate` / `--run` / `--run-key` 读命令文件成功即删除；GUI 不要求 Tcl，但信息面必须可测。
- **CLI 双模式（第一阶段/兼容面）**：数字工具号 + 建议名保留在 `v0.1.0`
  与 `compat` profile；现代默认使用 `nz run <name>`，不再默认暴露数字命令。
- **测试优先**：spec 每条验收都要自动化测试；Zig 行覆盖率是参考指标，不作为硬门。
- **性能/压力/覆盖率配套**：性能基线、能力对账、pcap 回放语料是正式工作项；第二期还差 pcap replay harness、协议 fuzz 和 netwox 同机对照。
- **GUI 禁止 webview/Tauri/Wry/Tcl-Tk 移植**；选型在闸 6 前重新拍板。

## 必须记住的技术陷阱

- `/proc/net/*` 是 seq_file，不支持 pread。`Dir.readFileAlloc` 和 `File.Reader` 走 positional 槽会静默读空；必须用 `File.readStreaming`。
- Zig lazy test collection：只被平台分支引用的文件，其测试在其他平台可能不被收集。用容器级 `comptime { _ = @import(...); }` 锚定。
- 静态示例数据不要在函数体里以 `&[_]T{...}` 返回；容器级常量才有稳定切片。
- `std.builtin.Optimize` 成员是小写 `debug/safe/fast/small`；`std.mem.trimEnd` 替代旧 `trimRight`；时间取值用 `std.Io.Timestamp.now`。
- 三个包都要跑测试：根 CLI、`lib/nz_net`、`lib/nz_arg`。根包全绿不代表子包测试跑过。
- 长会话后先看 `git log`、capability ledger 和本文件，不要把旧 agent memory 里已经过期的“下一步”当作当前任务。
