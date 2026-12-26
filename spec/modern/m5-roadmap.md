# M5 现代协议包路线与当前排期

## 状态

- 生效日期：2026-12-10
- 范围决策：`nz` 暂停全部 RTC/流媒体相关网络协议的独立开发；能力由
  `rivulet` 实现、完善并拆分为共享 Zig 库，`nz` 只做依赖决策、薄适配和
  互操作验证。
- 既有实现：M5 单元 1 DHCPv6 线格式/CLI（`cbfa12c`）保留；M5 单元 2
  DHCPv6 角色化语义校验已实现；M5 单元 3 DHCPv6 客户端状态机、重传调度与
  M4 回放闭环已实现；M5 单元 4 IGMPv3/MLDv2 线格式、RFC 9279 扩展校验与
  `nz proto igmp|mld` 已实现；M5 单元 5 监听者过滤状态、State-Change
  重传、查询响应调度与 Querier 选举已实现；M5 单元 6 路由器成员表、
  Table 8/9、组/源计时器与 Last Member Query 已实现；M5 单元 7
  IGMPv1/v2、MLDv1 兼容模式与旧版报文翻译已实现；M5 单元 8 的 M4
  IGMP/MLD 聚合、过滤与回放闭环已实现；M5 单元 9 的 SSM-aware 策略、
  兼容模式禁用开关与限速结构化警告已实现；M5 单元 10 的确定性组播场景
  生成与故障注入已实现；M5 单元 11 的多接口跨边界组播路径诊断已实现。
  M5 单元 12 的 TShark 5.0.1 外部差分修复了 MLDv2 路由器目的地址并完成
  字段/PCAP 回读验证；M5 单元 13 的 Querier 特定查询/LMQ 场景与故障注入
  已实现；M5 单元 14 的 TLS/密码学 provider 决策（ADR 0001）与 TLS 握手
  元数据解析已实现；M5 单元 15 的 DNSSEC 记录解析、canonical RR、签名验证
  与 `nz proto dnssec` 已实现；M5 单元 16 的 DoT 帧与 DoH HTTP/1.1 消息
  编解码及 `nz proto dot|doh` 已实现；M5 单元 17 的 QUIC/HTTP/2/HTTP/3
  准入决策已落 ADR 0002（M5 暂缓）。RTP/RFC 8285
  线格式/CLI（`828a5da`）在决策前完成，现冻结，不再扩展。
- 关联：
  [rivulet-requirements.md](rivulet-requirements.md)、
  [reference-projects.md](reference-projects.md)、
  [m5-dhcpv6.md](m5-dhcpv6.md)、[m5-rtp.md](m5-rtp.md)、
  [m5-igmp-mld.md](m5-igmp-mld.md)、
  [m5-multicast-machine.md](m5-multicast-machine.md)、
  [m5-multicast-router.md](m5-multicast-router.md)、
  [m5-multicast-compatibility.md](m5-multicast-compatibility.md)、
  [m5-multicast-ssm.md](m5-multicast-ssm.md)、
  [m5-multicast-lab.md](m5-multicast-lab.md)、
  [m5-multicast-scenario.md](m5-multicast-scenario.md)、
  [m5-multicast-paths.md](m5-multicast-paths.md)、
  [m5-multicast-interop.md](m5-multicast-interop.md)、
  [m5-multicast-lmq.md](m5-multicast-lmq.md)、
  [m5-tls-metadata.md](m5-tls-metadata.md)、
  [m5-dnssec.md](m5-dnssec.md)、
  [m5-dot-doh.md](m5-dot-doh.md)、
  [ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)、
  [ADR 0002](../../doc/decisions/0002-quic-http-deferral.md)、
  [modernization.md](../../doc/modernization.md)

## 原则

1. `nz` 不再新增或扩展 RTP、RTCP、SDP、STUN、TURN、ICE、SRTP、DTLS、
   RTSP、RTMP、SRT、媒体 RTP 载荷封装等协议实现。
2. `rivulet` 是这些共享库的上游所有者；协议库保持独立定位，不承载 `nz`
   工具模型、JSON schema、安全策略、Agent 记忆或产品概念。
3. 未完成独立发布、许可证/链接审计、`nz` 依赖决策和安全评估前，不把
   `rivulet` 库加入 `build.zig.zon`。
4. `nz` 继续负责自己的 schema、会话、安全、隐私、错误 envelope、PCAPNG、
   SDK 适配和互操作测试；共享库提供协议能力，不提供产品工作流。
5. 依赖共享库时只做薄适配，不在 `nz-net` 复制第二套协议逻辑。

## 当前可推进队列

### 无外部依赖阻塞

1. **DHCPv6 后续单元**
   - 角色化消息校验与 RFC 9915 §16 准入已完成，见
     [m5-dhcpv6-validation.md](m5-dhcpv6-validation.md)；
   - 客户端发起交换的 sans-I/O 状态机、RFC 9915 §15 重传调度和 M4
     `lab analyze|replay` 闭环已完成，见
     [m5-dhcpv6-machine.md](m5-dhcpv6-machine.md)；
   - 后续再评估服务端租约策略、Relay 状态机、速率限制与认证/RKAP；
   - TLS/密码学 provider 决策已完成；RKAP/认证验证仍作为后续独立能力评估。

2. **IGMP/MLD 与组播诊断**
   - IGMPv3/MLDv2 与 v1/v2 兼容报文解析/构造已完成，见
     [m5-igmp-mld.md](m5-igmp-mld.md)；
   - 监听者源过滤、State-Change 重传、Query 响应合并、计时器与 Querier
     选举已完成，见 [m5-multicast-machine.md](m5-multicast-machine.md)；
   - 路由器成员表、Table 8/9 状态转移、Group/Source Timer 与 Last Member
     Query 重传已完成，见 [m5-multicast-router.md](m5-multicast-router.md)；
   - IGMPv1/v2 与 MLDv1 兼容模式、旧版报文翻译和配置化 Querier 版本已完成，
     见 [m5-multicast-compatibility.md](m5-multicast-compatibility.md)；
   - 查询/报告语义已接入 M4 PCAPNG 按组聚合、协议/组过滤与确定性回放，
     见 [m5-multicast-lab.md](m5-multicast-lab.md)；
   - IANA SSM 范围策略、兼容模式禁用开关、查询版本告警与限速结构化警告已
     完成，见 [m5-multicast-ssm.md](m5-multicast-ssm.md)；
   - 带故障注入的确定性 IGMP/MLD 场景已完成，见
     [m5-multicast-scenario.md](m5-multicast-scenario.md)；
   - 多接口跨边界路径诊断、边界分类与成员证据关联已完成，见
     [m5-multicast-paths.md](m5-multicast-paths.md)；
   - TShark 5.0.1 字段、校验和、接口/TTL/MAC 与经典 PCAP 回读差分已完成，
     并修复 `ff02::16` 常量；见
     [m5-multicast-interop.md](m5-multicast-interop.md)；
   - Querier 特定查询、Last Member Query 时序与故障场景已完成，见
     [m5-multicast-lmq.md](m5-multicast-lmq.md)；
   - 组播 M5 计划功能已收口；后续在真实主机/路由器环境做协议栈互通与设备级
     样本验证；
   - 不涉及媒体编解码、RTP/RTCP 或流媒体会话。

3. **通用协议接入闭环**
   - 每个准入协议至少提供：SDK、`nz proto`、PCAP/PCAPNG 分析或回放入口；
   - 字段过滤、结构化错误、资源限额、安全元数据和一致性测试；
   - 与现有 M4 lab/session/security 边界共用实现。

### M5 非 RTC 协议收口（已完成，停在 rivulet 接入前）

1. **TLS/密码学 provider**：已定案 `.zig_std`，见
   [ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)；标准库无 TLS
   服务端、客户端不发 ALPN、Ed448 未实现等限制均显式暴露。
2. **TLS 握手元数据**：`nz_net.pkt.tls`、`sdk.protocol.tls` 与
   `nz proto tls parse` 已覆盖明文 ClientHello/ServerHello、扩展、SNI/ALPN、
   TLS 1.2 证书元数据与 Alert，见 [m5-tls-metadata.md](m5-tls-metadata.md)。
3. **DNSSEC**：DNSKEY/DS/RRSIG/NSEC/NSEC3/NSEC3PARAM、DS digest、
   NSEC3 hash、RFC 4034 canonical RR 与 wildcard owner、RSA/ECDSA/Ed25519
   验证已实现，见 [m5-dnssec.md](m5-dnssec.md)。
4. **DoT / DoH**：DoT 两字节长度前缀流帧与 DoH HTTP/1.1 GET/POST
   `application/dns-message` 编解码已实现，见
   [m5-dot-doh.md](m5-dot-doh.md)。
5. **QUIC / HTTP/2 / HTTP/3**：标准库缺少 ALPN、HTTP/2/3 与 QUIC TLS 导出；
   当前候选未完成 0.17.1/链接/安全/退出审计，M5 明确暂缓，见
   [ADR 0002](../../doc/decisions/0002-quic-http-deferral.md)。

下一道停线是 `rivulet` 共享库接入；在 `rivulet` 完成独立发布、固定包哈希、
许可证/链接审计与 `nz` 依赖决策前，不开始该接入。

## 已暂停并移交 rivulet

| 能力 | 状态 | `nz` 后续动作 |
|---|---|---|
| RTP/RTCP、RFC 8285、RTCP 反馈、RTX | 已提交的 RTP 线格式冻结 | 等 `rivulet` 发布共享库后评估替换/复用 |
| SDP、Offer/Answer、ICE/DTLS 属性 | 暂停 | 只做依赖决策和适配 |
| STUN、ICE、TURN | 暂停 | 复用 `rivulet` 协议核与状态机 |
| SRTP/SRTCP、DTLS-SRTP、DTLS 1.2/1.3 | 暂停；provider 决策已完成 | 等待 `rivulet` 发布并通过依赖/安全审查后接入 |
| H.264/Opus/VP8/VP9/AV1 的 RTP 载荷封装 | 暂停 | 只消费不透明载荷封装库，不做编解码 |
| RTSP 消息/会话/交错封装 | 暂停 | 复用独立库，不复制服务端产品层 |
| RTMP、SRT 等流媒体协议核 | 暂停 | 按 `rivulet` 拆库进度与 `nz` 准入再决定 |

## rivulet 库接入流程

1. `rivulet` 提供独立包名、SemVer 发布、固定包哈希、许可证/来源说明和
   独立测试命令。
2. `nz` 记录依赖决策：纯 Zig/静态链接、无平台外溢、无第三方动态依赖、
   API/所有权/限额/安全审查和许可证兼容。
3. 在 `nz-net` 建立薄适配层，并在 `nz proto`/PCAP 分析/SDK 暴露统一契约。
4. 运行双方 golden/负面/fuzz/互操作样本；外部工具交叉验证只作为补充。
5. 通过后才替换或扩展现有产品面；失败时回到上游修复，不在 `nz` 建立分叉。

## M5 退出条件

- 每个活动协议有 RFC 基线、依赖决策、资源上限、错误模型、自动化 conformance
  和 fuzz 覆盖。
- 每个活动协议至少通过 SDK 与 CLI 完成解析、构造、过滤、回放或分析闭环。
- `nz` 源码树不新增 RTC/流媒体协议实现；冻结的 RTP 单元不继续扩展。
- 任何来自 `rivulet` 的库都有独立版本、固定哈希、许可证/链接审计和
  `nz` 依赖记录。
- 进入 M6 前完成活动 M5 清单的验收；被暂缓或依赖门阻塞的项目必须明确保留
  状态，不能伪装为已完成。
