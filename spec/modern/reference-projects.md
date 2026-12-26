# RTC 与媒体协议共享库上游与参考边界

- 状态：`rivulet` 为 RTC/流媒体共享协议库上游；`rtc-zig` 为 RFC/向量/负面
  用例参考。2026-12-10 起 `nz` 暂停相关协议自研；两者当前均非 `nz` 依赖或
  vendored 源码
- 生效范围：M4 确定性实验室、M5 共享库接入与互操作、M7 分发
- 关联：[m0-contracts.md](m0-contracts.md)、[library-selection.md](library-selection.md)、[m5-roadmap.md](m5-roadmap.md)、[rivulet-requirements.md](rivulet-requirements.md)、[positioning.md](../../doc/positioning.md)、[modernization.md](../../doc/modernization.md)

## 动态关系

- **`rivulet`**：RTC/流媒体协议实现与共享库上游。它负责实现、完善并拆分
  RTP/RTCP、SDP、STUN/TURN/ICE、SRTP/DTLS、RTSP、RTMP、SRT 与媒体 RTP
  载荷封装等共享 Zig 库；`nz` 不再建立第二套实现。共享库按
  [rivulet-requirements.md](rivulet-requirements.md) 独立发布后，再由
  `nz` 完成依赖决策和薄适配。
- **`rtc-zig`**：RTP/RTCP、SRTP、SDP、ICE/STUN 等协议的标准跟进、字节向量、
  负面用例和差分验证参考。它是测试与规范对照来源，不再作为 `nz` 启动
  RTC/流媒体协议自研的依据。
- 两者都不是当前依赖。每次相关任务优先查看它们的最新提交、工作区状态和
  相关设计/RFC 文档；任务内为了可复现性记录实际查看的提交，但不把一次快照
  当成永久锁死版本。

## 最近审计快照

参考项目位于 `nz` 仓库之外，不进入 `nz` 的 git、依赖图或发布物。以下提交是
本次建立强参考时的审计快照，不代表未来只能停在该版本。

| 参考 | 本次审计提交 | Zig / 依赖 | 许可证 | 当时 HEAD 规模 |
|---|---|---|---|---|
| `rtc-zig` | `bd9fe89161bc9f35e8c2a9938546e1fb1075e413` | Zig 0.17.1；无 Zig 依赖 | Apache-2.0 OR MIT | 133 个 Zig 文件，392 个测试声明 |
| `rivulet` | `f7d55bdbedd548a8c70513a08e4860513bfb35c9` | Zig 0.17.1；无 Zig 依赖 | Apache-2.0 OR MIT | 128 个 Zig 文件，448 个测试声明 |

相关任务应先读取参考仓库当前 HEAD、状态文档和对应模块状态。若工作区有未提交
改动，除非用户明确把这些改动指定为本次参考，否则只以当前提交为参考，避免把
未确认行为带进 `nz`。

本轮只做静态核查和 Git 对象统计，没有在参考目录内执行构建或测试，避免污染
参考工作区。后续需要运行其测试时，必须把构建缓存显式放到独立临时目录。

## `rtc-zig`：协议字节、RFC 基线与负面用例强参考

### 强项

- 按课程和模块覆盖 SDP、STUN、ICE、TURN、DTLS 1.2、X.509、RTP、RTCP、
  NACK/PLI/FIR/REMB/TWCC、SRTP/SRTCP、SCTP/DCEP、拥塞控制、pacing、
  jitter buffer、FEC 和媒体流水线背压。
- 每个协议模块包含精确字节布局、正常/截断/畸形输入、负向认证或篡改用例；
  RFC 索引同时登记“项目基线”和 RFC Editor 当前状态。
- `doc/rtcbook/reference-defects.md` 记录上游缺陷、刻意偏差和修复边界，对
  `nz` 做差分对照和迁移决策很有价值。
- 纯 Zig、无第三方依赖，符合 `nz` 的代码阅读参考边界。

### 持续演进方式

- 新协议、标准替代关系和互操作缺口出现时，优先补齐 `rtc-zig` 的 RFC 索引、
  课程、测试向量和负面用例，再作为 `nz` 的新参考快照。
- `rtc-zig` 不满足需求时，先向用户报告具体缺口；由用户确认是在 `rtc-zig`
  推进、只保留为反向参考，还是由 `rivulet` 上游实现；`nz` 不自行建立分叉。

### 必须同时读取的标准偏差

参考实现是教学型基线，不等于现行协议标准。共享库实现及 `nz` 消费验收前，
必须以 RFC Editor / Datatracker 为准核对，明确兼容基线或迁移目标：

| 参考中的基线 | 当前状态 | 共享库/`nz` 规则 |
|---|---|---|
| SDP RFC 4566 | 已被 RFC 8866 替代 | 不得把 4566 行为直接宣称为当前 SDP |
| STUN RFC 5389 | 已被 RFC 8489 替代 | 若保留 SHA-1 兼容，必须显式登记 |
| TURN RFC 5766 | 已被 RFC 8656 替代 | 现代新实现先核对 8656 |
| SCTP RFC 4960 | 已被 RFC 9260 替代 | 不得静默改变线格式，按协议包版本决策 |
| DTLS 1.2 RFC 6347 | 已被 RFC 9147 替代 | DTLS 1.2 与 DTLS 1.3 分任务 |
| ECC TLS 套件 RFC 4492 | 经 RFC 8422 到 RFC 9846 | 以 ADR 0001 的 provider/算法决策为准，旧套件文档不充当现行 TLS 基线 |
| TWCC / REMB 草案 | 属于部署草案或非等价反馈 | 不得在文档中称为 RFC；标注草案与替代关系 |

### 参考使用边界

- 用其 RFC 索引、协议字段布局、负面用例和偏差记录设计共享库需求与
  `nz` 侧互操作/差分测试，不据此在 `nz` 新建协议实现。
- 用其官方/生成向量做对照时，必须确认向量来源、许可证和是否绑定旧基线。
- 不把教学实现的存在等同于完整一致性或生产安全性；共享库与 `nz` 仍需
  互操作、fuzz、资源上限和安全边界验证。
- 视频颜色、采集、WASAPI、OpenH264、音频预处理、解码器、容器教学和播放器
  课程不属于 `nz` 核心或媒体网络辅助包，不移植到 `nz`。
- `rtc-zig` 不是 `nz` 的运行时依赖，也不作为路径依赖或 git submodule。

## `rivulet`：共享协议库上游

### 强项

- 以明确的不变量组织代码：应用协议是适配器、协议状态机 sans-I/O、传输
  适配器持有 socket 和事件循环、媒体所有权显式、协议模块不得直接依赖 socket。
- 区分 `net`、`media`、协议核、格式核、crypto-transport、server 适配器、
  observability 和应用组合，可借鉴到 `nz-net` 与协议包边界。
- WebRTC/媒体传输覆盖强：DTLS 1.2、RFC 5705/5764 DTLS-SRTP 导出、RFC 7714
  SRTP/SRTCP、重放窗口、ROC/索引连续性、ICE-lite、STUN、TURN UDP 客户端
  与服务端策略、SCTP/DCEP、RTP/RTCP、RTX、TWCC/REMB、密钥请求调度。
- 含显式资源上限、有界队列、背压、重传缓存、超时/截止时间、错误路径和真实
  loopback 测试，可作为拆库后的共享实现基础。

### 持续演进与库拆分

- `rivulet` 负责把可复用协议能力从流媒体服务器产品中拆出。拆库按依赖切片
  进行：线格式、sans-I/O 状态机、密码学传输、平台适配器和产品服务层不得
  被强制打包在一起。
- 库被 `nz` 依赖前必须满足：独立包名/SemVer/固定包哈希、独立发布与测试、
  许可证及来源可核对、完整 API/所有权/限额文档、纯 Zig/无 libc 外溢、
  第三方动态依赖为零、平台适配器隔离，并通过 `nz` 自己的依赖与安全决策。
- `rivulet` 当前缺少某个 `nz` 所需能力或发现缺陷时，在 `rivulet` 上游补充
  或修正；`nz` 不再为相同完整能力建立第二条实现路径。
- `rivulet` 仍按完整媒体服务器持续演进；给 `nz` 的共享库必须保持独立定位，
  不承载 `nz` 工具模型、安全策略、JSON schema、审计回执或 Agent 记忆。

### `nz` 消费边界

- `nz` 暂停 RTP/RTCP、SDP、STUN/TURN/ICE、SRTP/DTLS、RTSP、RTMP、SRT
  及媒体 RTP 载荷封装的本地开发；已有 RTP 实现冻结，只作范围调整前基线。
- 共享库通过 `nz` 依赖决策后，只用于无状态解析/构造、sans-I/O 状态机、
  密码学传输和 M4 分析/回放；协议库提供动作和结果，不接管 `nz` 的会话、
  安全 profile、授权、审计或 JSON/CLI 输出。
- `rivulet` 的媒体流水线、GOP 缓存、服务器注册表、Control API、配置、
  观测、容器格式、录制和产品组合不进入 `nz`。
- 不把 `rivulet` 作为路径依赖、git submodule 或未发布源码树；只消费通过
  审批的独立发布包，并把固定版本/哈希写入 `nz` 依赖决策。
- 不复制未授权代码；若需要移植或借鉴具体实现，先记录固定提交、文件、
  许可证、修改点和审批记录。

## 能力归属映射

| `nz` 需求域 | `rtc-zig` 用途 | `rivulet` 上游能力 | `nz` 动作 |
|---|---|---|---|
| 确定性实验室 / M4 | 负面输入、状态转换、协议案例 | 有界队列、背压、重传、loopback 失败模式 | 只转成 `nz` 自有 golden/NDJSON/PCAPNG 场景与测试 |
| RTP/RTCP 与反馈 | 头部、扩展、SR/RR/SDES/BYE、反馈向量 | RTP/RTCP、RFC 8285、反馈、RTX、分析与反馈调度 | 由 `rivulet` 拆库；现有 RTP 冻结；依赖决策后薄适配 |
| DTLS / SRTP / X.509 | DTLS 1.2、认证、MKI/KDR、AES-GCM 向量 | DTLS-SRTP 导出、重放窗口、ROC、重密钥、证书验证 | 独立密码学/依赖审查后消费，不在 `nz` 复写 |
| SDP / STUN / ICE / TURN | 消息布局、Offer/Answer、认证负面用例 | 结构化 SDP、STUN/ICE/TURN 线格式与 sans-I/O 状态机 | 由 `rivulet` 拆库；`nz` 只做分析/适配 |
| SCTP / DCEP / DataChannel | 分片、SACK、DCEP、重传与 AUTH 基础 | 关联、流重置、DataChannel 组合和限额 | 仅在 `nz` 明确准入且共享库发布后适配 |
| 媒体载荷封装 | 媒体时间、队列、载荷边界 | H.264 NAL/FU-A/`STAP-A` 与后续不透明载荷封装 | 由 `rivulet` 拆库；不做音视频编解码 |
| RTSP / RTMP / SRT | 消息、握手、状态机向量 | 独立消息/会话/传输协议核 | 仅消费拆出的核，不引入媒体服务器产品层 |
| 外部格式与媒体服务 | 非核心参考 | MP4/fMP4/TS/HLS、录制、控制面、Registry | 不进入 `nz` 核心或 M5 消费范围 |

## 使用流程

1. 先读取 `rivulet` 已发布库的版本/包哈希、README、RFC 索引、API/所有权
   文档和测试命令；研发阶段只读已提交内容，不把未提交草稿直接带入依赖。
2. 把 `nz` 需求映射到独立库的 wire/state/crypto/payload 边界；如果库仍强
   绑定 `rivulet-net`、`rivulet-media` 或服务器，先在上游完成拆库。
3. 用 RFC Editor、Datatracker、IANA 和独立实现确认现行标准及兼容偏差。
4. `rivulet` 缺失能力或发现缺陷时，更新
   [rivulet-requirements.md](rivulet-requirements.md) 并在上游推进；`nz`
   不复制一份替代实现。
5. 通过依赖/许可证/静态链接/安全审查后，在 `nz-net` 建立薄适配层；
   测试同时覆盖库自身向量、`nz` schema/错误映射和 M4 分析/回放。
6. 与 Wireshark/tshark、浏览器、OpenSSL 等独立工具互操作只作补充证据，
   不接受“本地 round-trip”替代完整协议验证。
7. 未经单独批准，不把 `rivulet` 产品代码、控制面、容器格式或媒体流水线
   带入 `nz`，也不把 `nz` 的产品契约反向写入共享库。

## 与依赖规则的边界

当前这两个项目都不是自动依赖；默认不进入 `nz` 的 `build.zig.zon`、运行时、
发布物或源码树。`rivulet` 拆出的正式库只有在完成版本化、独立测试、许可证、
平台/静态链接审计并通过 `nz` 依赖决策后，才可以转为依赖；`rtc-zig` 保持
参考/测试向量定位。任何方式都不得借共享关系引入第三方动态库、违反平台
运行库白名单或复制未经确认的实现。
