# `rivulet` 共享库能力需求（供 `nz` 消费）

## 状态与目的

- 需求方：`nz`
- 上游实现方：`rivulet`
- 建立日期：2026-12-10
- 依据快照：`rivulet` HEAD `f7d55bdbedd548a8c70513a08e4860513bfb35c9`
  （只读已提交内容；工作区未提交改动不作为本清单依据）
- 目的：`nz` 暂停 RTC/流媒体协议自研，列出可独立拆库、独立发布、可被
  `nz` 经依赖决策消费的能力需求。`nz` 不要求 `rivulet` 复制自身产品或
  Agent 工作流，库仍按独立协议库演进。

## 总体边界

`nz` 需要的是协议线格式、sans-I/O 状态机、确定性分析器和按需密码学传输
能力，不是媒体服务器产品层。共享库不得要求 `nz` 引入 `rivulet` 的
Control API、注册表、配置模型、事件总线、Prometheus、媒体流水线、GOP
缓存、容器格式或录制系统。

### 包与依赖切片

1. 协议线格式库只依赖 Zig 标准库；不得依赖 `rivulet-net`、`rivulet-media`、
   `rivulet-server`、`rivulet-config`、`rivulet-observability` 或应用入口。
2. 状态机库只依赖对应线格式库与标准库；时间、随机数、定时器、传输动作
   全部由调用方注入，不直接打开 socket、不读取系统时钟。
3. 密码学传输库必须是可选依赖，独立于明文线格式和状态机；未显式导入时
   不得把加密库带入构建或产物。
4. 平台适配器独立于协议核；`nz` 不需要强制引入 UDP/事件循环适配器。
5. 每个可消费库必须能独立 `zig build test`、独立声明 `build.zig.zon`、
   独立发布 SemVer 版本与固定包哈希。可在 `rivulet` monorepo 孵化，但
   `nz` 只依赖独立发布物，不接受路径依赖、submodule 或跨仓库私有源码引用。
6. 许可证保持 Apache-2.0 OR MIT 或与 GPL-3.0 兼容的明确声明；包含来源、
   NOTICE（如有）和第三方依赖清单。

### 公共 API 与行为要求

1. 所有分配显式传入 `std.mem.Allocator`；解码优先借用输入切片，编码/状态
   动作返回调用方拥有的数据，并有明确 `deinit`/所有权说明。
2. 无模块级可变全局状态；多个实例可并发使用；不依赖 `std.debug.print`、
   日志或环境变量。
3. 外部输入不得触发 panic、`unreachable` 或未检查索引；所有字段、长度、
   计数、嵌套、队列、缓存和输出都有显式上限。
4. 错误必须有稳定分类和可供 `nz` 映射的字段/偏移/限额诊断；不得依赖
   `nz_net.err.Error`、`nz` 的 JSON envelope 或 `rivulet` 产品错误类型。
5. 线格式解析保留未知扩展/属性/头字段的原始字节与位置，不因未来扩展而
   丢弃数据；构造器只写入调用方明确指定的字段。
6. 同一输入、选项和注入时间/随机值应产生逐字节相同输出；编解码和状态机
   必须可离线确定性测试。
7. 每个协议库提供 RFC 基线、现行标准替代关系、已知偏差、资源限额、
   失败行为和最小使用示例；版本变更遵守 SemVer 并记录破坏性迁移。
8. 测试覆盖精确字节布局、截断、超长、非法 TLV/属性、重复/乱序、边界值、
   未知字段、确定性 fuzz 和独立实现互操作；库测试不得依赖网络、root、
   浏览器或外部服务。
9. Zig 0.17.1 下 Linux/macOS 测试通过，Windows x86_64/FreeBSD x86_64
   至少交叉编译通过；协议核链接审计不得出现 libc 外溢或第三方动态库。

## 能力需求

### P0：首批拆库和 `nz` 优先接入

#### R01：RTP/RTCP 线格式与反馈

- RFC 3550 RTP 数据包：固定头、CSRC、padding、单个头扩展、未知 profile
  原始保留。
- RFC 8285 one-byte/two-byte 头扩展；未知 profile、保留 ID、提前终止原因
  可观察。
- RTCP compound 解析/构造：SR、RR、SDES、BYE、APP、未知 packet type 保留；
  明确 RFC 5506 reduced-size RTCP 行为。
- RFC 5761 的 RTP/RTCP 区分辅助函数，与包解析分离，允许调用方显式指定
  上下文。
- 常用反馈：NACK、PLI、FIR、REMB、TWCC；必须标清楚正式 RFC 与部署草案，
  不得把草案字段标成现行 RFC。
- RFC 4588 RTX 封装/解封装的纯数据路径，不依赖媒体流水线。
- 输出：无状态 codec、未知字段保留、原始切片、字段偏移、可选严格/宽松
  验证模式；默认严格但不静默丢弃未知扩展。

#### R02：RTP/RTCP 会话分析核

- 无 I/O 的序列号/扩展序号、timestamp 展开、回绕、不连续、丢包、重复、
  重排、抖动与到达间隔统计。
- SSRC/CSRC 流表、RTP/RTCP 关联、SR/RR 统计换算和报告字段读取。
- 注入时间与随机源的重传缓存、反馈调度和 RTCP 间隔计算；不拥有媒体队列。
- 输出分析事件和快照，便于 `nz` 映射到 JSON/NDJSON、过滤器和回放。

#### R03：SDP 结构化编解码

- 以 RFC 8866 为现行基线，明确区分旧 RFC 4566 兼容行为。
- 解析/渲染会话与 media section：`rtpmap`/`fmtp`、方向、带宽、ICE
  credentials/candidates、DTLS fingerprint/setup、RTP header `extmap`、
  RTP/RTCP mux、simulcast/RID 等常用属性。
- 保留未知行、属性顺序和原始文本片段；提供结构化字段的只读视图。
- 资源限制覆盖总字节、行数、属性数、media section 数和字段长度。
- 不依赖 `rivulet-media` 的 Track/Pipeline/Stream 类型；Offer/Answer
  匹配可作为同库独立 P1 模块。

#### R04：STUN、ICE、TURN 线格式

- RFC 8489 STUN：消息头、method/class、属性、XOR address、error code、
  message integrity、unknown comprehension-required 处理；未知属性保留。
- RFC 8445 常见 ICE 属性：priority、controlled/controlling、use-candidate、
  nomination、fingerprint、ice-lite/role 相关字段。
- RFC 8656 TURN：Allocate/Refresh/CreatePermission/ChannelBind/Send/Data
  indication、ChannelData、long-term credential/integrity 字段和错误码。
- 仅提供 sans-I/O 编解码与分析视图；不得打开 socket、绑定地址或写入权限表
  之外的全局状态。

### P1：状态机、密码学传输与载荷封装

#### R05：ICE/TURN 状态机

- RFC 8445 ICE checklist/pair 状态、优先级、角色冲突、提名、consent
  freshness 与失败回收，时间/随机/传输发送动作由调用方注入。
- 支持 ICE-lite 与完整 ICE 的明确范围标记，不把 ICE-lite 行为伪装为完整
  ICE。
- TURN allocation、permission、channel、refresh、重试/认证状态机；socket
  适配器留在 `rivulet-net` 或独立适配器包。

#### R06：DTLS-SRTP 与安全网关

- SRTP/SRTCP：RFC 3711、RFC 7714 AES-GCM、RFC 5764 密钥导出、MKI/ROC、
  重放窗口、索引连续性和密钥清零。
- DTLS 1.2：RFC 6347 记录/握手状态机、分片重组、重传/超时、证书验证
  回调、fingerprint binding；DTLS 1.3 / RFC 9147 单列为后续差距。
- RNG、时间、证书信任策略、密钥日志回调全部显式注入；不得隐式收集密钥、
  记录敏感数据或依赖平台信任库。
- 必须提供威胁模型、负面/篡改测试和安全审查说明；`nz` 只在独立安全与
  依赖决策通过后消费。

#### R07：RTP 媒体载荷封装

- 只处理不透明媒体载荷封装，不实现音视频编解码。
- 首批：RFC 6184 H.264 single NAL、FU-A、`STAP-A` 的 packetize/depacketize、
  序列/时间戳辅助和边界/截断测试。
- 后续按需求评估 Opus、VP8、VP9、AV1；每项都要独立 RFC 基线、负面测试和
  资源上限。
- 不引入播放器、渲染、采集、重采样、转码或容器复用。

#### R08：RTSP 消息与会话核

- RTSP 1.0（RFC 2326）消息解析/渲染、头字段、Content-Length、SDP 关联、
  Transport 协商、UDP/TCP interleaved `$` framing。
- OPTIONS/DESCRIBE/SETUP/PLAY/PAUSE/TEARDOWN 的 sans-I/O 会话状态转换；
  不包含服务器注册表、路由、媒体分发或进程管理。
- 若补充 RTSP 2.0（RFC 7826），独立标明版本、差异和兼容边界。

### P2：条件性流媒体协议核

#### R09：RTMP 核

- 握手状态、chunk stream、AMF0/必要命令对象、音视频消息与 codec sequence
  header 结构；未知/扩展 AMF 保留。
- 不包含 FLV 容器、服务器 Registry、录制或播放器。

#### R10：SRT 核

- 数据/控制包、streamid、caller/listener/rendezvous 握手、ACK/NAK、
  有限重传和 TSBPD 核心；时间、随机和发送动作显式注入。
- 不包含 UDP listener、Prometheus、控制 API 或应用组合；是否进入 `nz`
  由后续协议准入决定。

## 建议拆库与交付批次

库名由 `rivulet` 自行决定，但依赖切片必须满足：

- 线格式包：只含 R01、R03、R04 及后续协议纯字节 codec，不依赖媒体/网络/
  服务端包。
- 协议状态包：R02、R05、R08，只依赖对应线格式包与标准库。
- 密码学传输包：R06，独立可选，不进入明文 codec/状态包的默认依赖。
- 载荷封装包：R07，独立于通用 RTP 线格式和媒体流水线。
- 流媒体扩展包：R09/R10，独立发布，避免拉入 `nz` 不需要的依赖。

建议第一批交付顺序：

1. **批次 A**：R01 + R02 + R03 + R04。先完成独立包边界、公开 API、限额、
   未知保留、RFC 向量、Wireshark/tshark 与独立实现交叉验证和包级测试。
2. **批次 B**：R07 + R05 + R08。优先交付不涉及密码学责任的 H.264 封装和
   会话状态机。
3. **批次 C**：R06。`nz` 的密码学/TLS provider 决策已完成（ADR 0001）；
   仍须等 `rivulet` 发布独立包并完成链接/安全审查与 `nz` 依赖决策后接入。
4. **批次 D**：R09、R10 及额外 payload codec，按 `nz` 需求和 `rivulet`
   上游成熟度另排期。

## `nz` 侧验收清单

对每个拟消费的库，`nz` 必须额外确认：

1. 独立发布包、固定版本/哈希、许可证和来源可核对。
2. `nz` 只导入所需模块；链接审计无第三方动态库和平台外溢。
3. 通过官方/golden 向量、畸形/截断/超限/乱序测试、确定性 fuzz 与独立工具
   互操作。
4. `nz_net` 只做错误映射和协议查询适配；不复制一份协议实现，不把
   `rivulet` 产品的 schema、URL、事件名或 Agent 资料带进库或 CLI。
5. 先建立只读分析/解析路径，再决定是否启用构造、发送、加密或状态机。

## 明确不要求 `rivulet` 为 `nz` 拆出的内容

- `rivulet-media` 的 Frame/Track/Stream/Consumer/Producer、GOP cache、
  RingBuffer、播放/发布流水线和背压策略；
- `rivulet-formats` 的 FLV、HTTP-FLV、MP4/fMP4/CMAF、MPEG-TS、HLS/LL-HLS、
  录制 journal/index；
- 媒体服务器、Control API、Registry、配置加载、SSE、审计/指标/持久化；
- 音视频编解码、渲染、采集、转码、字幕、DRM、播放器和产品部署层；
- 任何把 `nz` 的工具目录、安全 profile、审计回执、JSON 契约或 Agent
  记忆写入共享库的设计。
