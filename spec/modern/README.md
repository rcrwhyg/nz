# 现代化阶段

第一阶段已由不可变 tag `v0.1.0` 封存。本目录记录主线现代化 M0-M5 的
契约、决策与验收；M6/M7 分别在 GUI 主线开始前和开始后另开 spec。

| 单元 | 说明 | 状态 |
|------|------|------|
| [m0-contracts.md](m0-contracts.md) | 产品面、机器接口、版本、安全元数据与依赖边界决策 | implemented |
| [m1-tool-model.md](m1-tool-model.md) | 单一规范工具模型、版本化契约与核心测试 SDK | implemented |
| [m2-session-runtime.md](m2-session-runtime.md) | 协作式会话、流事件、背压、资源上限与秘密隔离 | implemented |
| [m3-security-boundary.md](m3-security-boundary.md) | 能力 profile、目标授权、确认、dry-run、回执、隐私与 compat 收口 | implemented |
| [m4-deterministic-lab.md](m4-deterministic-lab.md) | 固定种子场景、PCAPNG 读写、IP/TCP 流分析、过滤导出、改写与回放 | implemented（`bd3af51`；macOS 路径修复 `d76b021`） |
| [m5-dhcpv6.md](m5-dhcpv6.md) | DHCPv6 线格式编解码、资源限额、SDK 与 `nz proto dhcp6` | implemented |
| [m5-dhcpv6-validation.md](m5-dhcpv6-validation.md) | DHCPv6 角色化语义校验、问题列表与 `nz proto dhcp6 validate` | implemented |
| [m5-dhcpv6-machine.md](m5-dhcpv6-machine.md) | DHCPv6 sans-I/O 客户端状态机、重传调度与 M4 分析回放闭环 | implemented |
| [m5-igmp-mld.md](m5-igmp-mld.md) | IGMPv3/MLDv2 与 v1/v2 兼容报文线格式、RFC 9279 扩展校验、SDK 与 `nz proto igmp` / `mld` | implemented |
| [m5-multicast-machine.md](m5-multicast-machine.md) | IGMPv3/MLDv2 监听者状态、查询响应、State-Change 重传与 Querier 选举 | implemented |
| [m5-multicast-router.md](m5-multicast-router.md) | IGMPv3/MLDv2 路由器成员表、Table 8/9、计时器与 Last Member Query | implemented |
| [m5-multicast-compatibility.md](m5-multicast-compatibility.md) | IGMPv1/v2 与 MLDv1 兼容模式、旧版报文翻译与 Querier 版本 | implemented |
| [m5-multicast-ssm.md](m5-multicast-ssm.md) | SSM-aware 策略、兼容模式禁用开关与限速结构化警告 | implemented |
| [m5-multicast-lab.md](m5-multicast-lab.md) | IGMP/MLD 的 M4 PCAPNG 按组聚合、过滤、回放与 CLI | implemented |
| [m5-multicast-scenario.md](m5-multicast-scenario.md) | 确定性 IGMP/MLD 场景生成、故障注入与 CLI profile | implemented |
| [m5-multicast-paths.md](m5-multicast-paths.md) | 多接口组播边界路径诊断、成员证据关联与边界场景 | implemented |
| [m5-multicast-interop.md](m5-multicast-interop.md) | TShark 5.0.1 组播字段、路径证据与经典 PCAP 差分 | implemented |
| [m5-multicast-lmq.md](m5-multicast-lmq.md) | Querier 特定查询、Last Member Query 场景与故障注入 | implemented |
| [m5-tls-metadata.md](m5-tls-metadata.md) | TLS/crypto provider 决策、ClientHello/ServerHello、扩展与证书元数据解析 | implemented |
| [m5-dnssec.md](m5-dnssec.md) | DNSSEC 记录解析、canonical RR、算法验证与 `nz proto dnssec` | implemented |
| [m5-dot-doh.md](m5-dot-doh.md) | DoT 长度前缀帧、DoH HTTP/1.1 消息与 DoT/DoH CLI | implemented |
| [m5-rtp.md](m5-rtp.md) | RTP 数据包、RFC 8285 头扩展、padding、SDK 与 `nz proto rtp` | frozen（范围调整前实现） |
| [m5-roadmap.md](m5-roadmap.md) | M5 活动队列、依赖门、已暂停 RTC/流媒体范围 | active |
| [rivulet-requirements.md](rivulet-requirements.md) | 给 `rivulet` 的共享库能力、拆库、API、测试与发布需求 | active |

M0 的逐工具去向表见 [doc/modern-disposition.md](../../doc/modern-disposition.md)。
规范数据在 [dispositions.json](dispositions.json)，由
`scripts/gen_modern_disposition.py` 生成 Markdown 与 `src/cli/tool_disposition.zig`；运行
`python3 scripts/gen_modern_disposition.py --check` 校验 224 项覆盖、处置
类别、现代去向和 restricted 集合。

现代化产品定位、三个价值支柱、与 pcap/tcpdump/Wireshark/tshark/Scapy 的
生态边界以及新协议原生分析准入门槛见
[doc/positioning.md](../../doc/positioning.md)。

依赖与 Zig 生态选型调研见 [library-selection.md](library-selection.md)。
TUI/GUI 技术栈定案见 [ui-stack.md](ui-stack.md)。
动态强参考项目与持续协作边界见
[reference-projects.md](reference-projects.md)。
