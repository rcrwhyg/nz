# 现代化依赖与 Zig 生态选型

- 状态：TUI/GUI 与 TLS/密码学 provider 已定案；QUIC/HTTP/2/HTTP/3 在 M5
  暂缓；未接入 `rivulet` 或其他第三方项目依赖
- 当前基线：Zig 0.17.1，M4 继续执行零第三方运行时依赖
- 硬约束：核心与工具逻辑 pure Zig，允许内嵌汇编；OS 平台运行库只在隔离适配层白名单内使用；禁止第三方动态库、用户安装的运行时依赖和运行时加载器；第三方依赖只有完全静态嵌入且经批准时才可考虑
- 关联：[m0-contracts.md](m0-contracts.md)、[m3-security-boundary.md](m3-security-boundary.md)、[positioning.md](../../doc/positioning.md)
- UI 定案：[ui-stack.md](ui-stack.md)
- 上游与参考边界：[reference-projects.md](reference-projects.md)（`rivulet` 为
  RTC/流媒体共享协议库上游；`rtc-zig` 为 RFC/向量/负面用例参考；当前均非依赖）

## 结论摘要

纯 Zig 生态已经足以支撑核心，但不足以让所有高价值子系统都直接依赖成熟
第三方库：

- 标准库已提供较完整的密码学原语、TLS 客户端、HTTP/1.0-1.1 客户端与服务端、
  DEFLATE/gzip/zlib 压缩、zstd 解压、JSON、`std.Io` 和测试基础设施。
- TUI 已定案为 `libvaxis` v0.6.0 的 Zig 模块；native GUI 已定案为
  `dvui` 固定提交 + `wio` + OpenGL，并通过本机 Zig 0.17.1 构建与 macOS
  链接审计。
- TLS/密码学采用 Zig 标准库 provider，不引入第二套算法或第三方 TLS 库；
  标准库没有 TLS 服务端、客户端不发 ALPN 等缺口已显式记录。
- QUIC/HTTP/3 等外部协议库仍年轻或不完整；RTC/流媒体协议实现已改由
  `rivulet` 内部形成并拆库，`nz` 暂停重复实现。
- 核心继续只依赖 Zig 标准库；协议和界面依赖放在可选适配层，按里程碑逐项批准。

星标数只表示检索时的采用度信号，不作为正确性或安全性的证明。

## 必须先守住的选型边界

1. 核心、协议、工具逻辑和默认构建坚持 pure Zig；允许有明确理由的内嵌汇编。
2. 便携核心不得直接调用 libc 或平台 API；平台能力必须收敛到隔离的平台适配层。
3. 操作系统自带的平台运行库/ABI 只允许在平台适配层受控使用：Linux 优先裸
   syscall；macOS 使用系统 `libSystem`/OS framework；Windows 使用系统 DLL；
   FreeBSD 使用裸 syscall 或系统 libc。平台依赖必须登记白名单并接受链接审计。
4. 禁止第三方动态库、共享库、用户安装的运行时依赖和运行时加载器。
5. 第三方外部依赖只有在能够完全静态嵌入产物、且不引入未经批准的动态依赖时
   才可进入依赖决策；否则直接排除。静态链接是必要条件，不是自动批准条件；
   纯 Zig 实现始终优先。
6. M1-M4 核心保持零第三方运行时依赖；本调研不改变 M4 范围。
7. 任何依赖必须对应一个真实协议、平台或 UI 需求，不能因“生态里有”而引入。
8. 核心依赖 Zig 标准库和本仓库 `nz-net`/`nz-arg`；第三方库只能位于可替换的
   协议包或界面后端之后。
9. 优先 MIT、Apache-2.0、BSD 等宽松许可证；MPL 或未知许可证必须单独复核。
10. Zig 0.17.1 实测、固定 tag 或 commit、固定包哈希，三项缺一不可。
11. 密码学与 TLS 不以星标数批准；必须核对原生实现的生产声明、测试向量、
    互操作、fuzz、内存上限和维护者安全政策。
12. 禁止 webview 路线；不把 Wireshark、tcpdump、Scapy 或 FFmpeg 变成核心运行时依赖。
13. Zig 0.17 已移除 `@cImport`；未来若批准完全静态嵌入的 C 依赖，
    `translate_c` 也只能是构建期依赖，且不能引入第三方动态库。

## 本轮检索与本地验证

本地验证环境为 Zig 0.17.1。验证只写入 `/private/tmp`，没有修改仓库依赖。

| 候选 | 结果 |
|---|---|
| `ianic/tls.zig` | `zig build test` 通过；未设置 `link_libc`，保留候选 |
| `zig-utils/zig-tls` | `zig build test` 通过；但库自身强制 `link_libc = true`，把平台依赖带入第三方协议库；有纯 Zig 候选时不采用 |
| `rockorager/libvaxis` v0.6.0 | `zig build test` 通过；Zig 模块未设置 `link_libc`，C API/测试产物使用 libc；仅考虑 Zig 模块并做链接审计 |
| `meszmate/zigzag` v0.1.7 | `zig build test` 通过；`build.zig` 未设置 `link_libc`，保留候选，仍需最终产物链接审计 |
| `karlseguin/websocket.zig` | 39/39 测试通过；但模块设置 `link_libc = true`，把平台依赖带入第三方协议库；不采用 |
| `lalinsky/zio` v0.20.1 | 编译成功、867/868 测试通过；但模块在非 freestanding 目标设置 `link_libc = true`；`std.Io` 已满足基线，不采用 |
| `Arwalk/zig-protobuf` v7.0.0 | 外部 `protoc` 下载超时，待复测；运行时模块需链接审计，构建期 C++ `protoc` 不进入默认路径 |
| `david-vanderson/dvui` + `wio` + OpenGL | 固定精简配置构建通过；macOS `otool -L` 仅出现系统框架、`libSystem.B`、`libobjc.A`，无第三方动态库 |
| `baskingspot/tls` v0.10.0 | Git 密码学依赖拉取失败；native 后端自身声明不面向生产，生产后端为动态 C 库，当前不进入候选 |

下载超时只表示环境未能完成验证，不等同于候选不兼容。

### TLS 本地互操作补测

使用 OpenSSL 4.1.1 客户端连接两个 Zig TLS 服务端的本机 loopback：

| 候选 | 本地握手 / 回显结果 | 额外观察 |
|---|---|---|
| `ianic/tls.zig` | TLS 1.3 握手、ALPN `h2`、回显通过；TLS 1.2 服务端按设计不支持 | 无 libc、无包依赖；Client/Server Options 显式接收 `rng` 和 `now`；无正式 tag |
| `zig-utils/zig-tls` | TLS 1.3 ALPN `h2` 与 TLS 1.2 回显通过；TLS 1.2 下 ALPN 未返回 | 构建链接 libc 并使用汇编加速；平台依赖进入协议库，有纯 Zig 候选时不采用 |

OpenSSL/AWS-LC C 后端属于第三方动态库，不进入候选，不再安排独立构建和性能复测。

## 1. 密码学、X.509 与 TLS

### 标准库基线

- `std.crypto` 已包含 AES-GCM/SIV/OCB、ChaCha20-Poly1305、SHA-2/SHA-3、
  BLAKE2/3、HMAC/HKDF/PBKDF2/scrypt/Argon2、X25519、Ed25519、ECDSA、
  ML-KEM/ML-DSA、X.509 证书解析与 TLS 客户端等。
- `std.crypto.tls` 只提供客户端，不提供完整 TLS 服务端。
- 结论：算法原语优先用标准库；不再引入第二套通用密码学算法集合。

### TLS 候选

| 候选 | 许可证 / Zig 门槛 | 能力与判断 |
|---|---|---|
| `std.crypto.tls` | 标准库 | 零依赖 TLS 客户端；适合作为基础客户端路径。无 TLS 服务端。 |
| `ianic/tls.zig` | MIT；最低 0.17.0 | TLS 1.2/1.3 客户端、TLS 1.3 服务端，支持客户端证书和密钥日志；实测通过，无 libc。没有正式 release/tag，需固定 commit。 |
| `zig-utils/zig-tls` | MIT；最低 0.17.0 | 功能完整但 `link_libc = true`，把平台依赖带入第三方协议库；有纯 Zig 候选时不采用。 |
| `baskingspot/tls` | Apache-2.0；最低 0.17.0 | native 后端自身声明不面向生产；生产后端依赖 OpenSSL/AWS-LC 第三方动态库，不进入候选。 |
| OpenSSL / AWS-LC / BoringSSL | 外部 C 库 | 当前均为第三方动态/系统库形态，不进入候选；只有未来出现完全静态嵌入且经批准的形态才可重新评估。 |

### TLS 与密码学 provider 结论（已定案）

定案记录见 [ADR 0001](../../doc/decisions/0001-tls-crypto-provider.md)，代码入口
为 `nz_net.crypto`：

1. **默认且唯一 provider 为 `.zig_std`**：哈希、MAC、HKDF、AEAD、公钥签名、
   证书解析与 TLS 客户端统一来自 `std.crypto`，不引入第二套通用算法集合；
   熵、时间和缓冲由调用边界显式注入。
2. **TLS 客户端能力**：`std.crypto.tls.Client` 支持 TLS 1.2/1.3，可承担 DoT
   与 HTTP/1.1 DoH 的协议核；标准库客户端不发送 ALPN，QUIC TLS 导出也不可用。
3. **TLS 服务端缺口**：标准库不提供，默认 provider 明确声明
   `server = false`。`ianic/tls.zig` 是未来 pure-Zig 服务端候选，但无正式
   tag、仅 TLS 1.3 服务端，尚未通过安全、fuzz、资源上限和退出审计，不加入
   默认构建。
4. **排除项**：`zig-utils/zig-tls` 因模块强制 `link_libc` 排除；
   OpenSSL/AWS-LC/BoringSSL 当前为第三方动态库形态，排除。
5. **DNSSEC 基线**：按 RFC 9904（Obsoletes RFC 8624）确认 RSA/ECDSA/Ed25519
   验证与 SHA-1/SHA-256/SHA-384 DS 摘要能力；Ed448 明确返回不支持。

## 2. TUI 与 native GUI

### TUI（已定案：libvaxis v0.6.0，仅 Zig 模块）

| 候选 | 许可证 / Zig 门槛 | 判断 |
|---|---|---|
| `rockorager/libvaxis` v0.6.0 | MIT；最低 0.17.0 | 2k+ 星标；Zig 模块未设置 `link_libc`，但 C API/测试产物使用 libc。只允许导入 Zig 模块；不得使用其 C API/共享库，必须通过平台依赖隔离与链接审计。 |
| `meszmate/zigzag` v0.1.7 | MIT；无第三方依赖 | 40+ 组件、Model-Update-View、表格/表单/图表等；实测通过，`build.zig` 未设置 `link_libc`。保留候选，仍需最终产物链接审计。 |
| `xyaman/mibu` | MIT | 零分配 ANSI 渲染基础库；不提供完整组件框架，不单独作为主方案。 |

定案：M6 TUI 使用 `libvaxis` v0.6.0 的 Zig 模块，不采用 `vxfw.App` 作为
主运行时；`ZigZag` 与 `mibu` 不选。完整固定提交、`uucode` 依赖和验收条件
见 [ui-stack.md](ui-stack.md)。

### Native GUI（已定案：dvui + wio + OpenGL）

| 候选 | 许可证 / Zig 门槛 | 判断 |
|---|---|---|
| `david-vanderson/dvui` main | MIT；最低 0.17.0 | **已选**固定提交 + `wio` + OpenGL；禁用 FreeType/Tree-sitter/AccessKit/tinyfiledialogs/SDL 后端。静态 `stb-image`/`stb_truetype` 与 `svg2tvg`/`xml`/`opengl` 固定依赖清单待 M6 接入审计，未使用的 SDL2 依赖树项须移除。 |
| `capy-ui/capy` | MPL-2.0；最低 0.14.1 | 原生 OS 框架路线本身可讨论，但构建门槛仍为 0.14.1、依赖与平台边界未审计；0.17 适配前不进入候选。 |
| `rcalixte/libqt6zig` | MIT | Qt 6 是第三方系统动态库，不进入候选。 |
| `ianprime0509/zig-gobject` | 0BSD | GTK/GObject 是第三方系统动态库，不进入候选。 |
| `webui-dev/zig-webui`、`webview-zig` | 不适用 | 属于 webview 路线，按项目约束排除。 |
| `raylib-zig`、`sokol` 等图形/应用框架 | 不直接替代 UI 工具包 | 依赖第三方 C/图形库，且不等同于表单、树表、焦点、辅助功能等工具 GUI；不进入候选。 |

定案：M6 native GUI 使用 `dvui` 固定提交 + `wio` + OpenGL，并采用
`-Dbackend=wio -Drenderer=opengl -Dfreetype=false -Dtiny-file-dialogs=false
-Dstb-image=true -Dtree-sitter=false -Daccesskit=off`。本机 Zig 0.17.1 构建
通过，macOS 产物只链接系统框架和系统运行库；没有第三方动态依赖。
SDL3、Qt、GTK、Raylib、Sokol 与 webview 路线均不选。完整固定提交、依赖边界
与 M6 前置条件见 [ui-stack.md](ui-stack.md)。

## 3. 运行时、HTTP、WebSocket、QUIC

### 运行时与并发

- `std.Io` 是核心基线；当前会话运行时已经基于它建立确定性状态机和资源上限。
- `lalinsky/zio` v0.20.1：编译和绝大多数测试通过，但模块在非 freestanding
  目标设置 `link_libc = true`，把平台依赖带入第三方运行时；`std.Io` 已满足
  基线，因此不采用。
- `mitchellh/libxev`：当前 `build.zig.zon` 最低版本仍为 0.16.0，且需链接
  审计；不进入候选。
- `tardy-org/zzz`、`tardy`：框架与运行时耦合较强，不优先于标准库。

### HTTP 与 WebSocket

- `std.http`：已提供 HTTP/1.0-1.1 的 Client 和 Server，可覆盖基础 HTTP 工作流；
  不提供 HTTP/2、HTTP/3 或完整 QUIC；当前 DoH 协议核限定为 HTTP/1.1。
- `karlseguin/websocket.zig`：测试 39/39 通过，但模块设置 `link_libc = true`，
  把平台依赖带入第三方协议库；有纯 Zig 实现路径时不采用。
- `karlseguin/http.zig`：采用度高、活跃，但当前标准库已覆盖 HTTP/1；
  只有出现 std.http 无法满足的性能或服务端能力需求时再评估。

### QUIC 与 HTTP/3

| 候选 | 判断 |
|---|---|
| `zigstack/zquic` | MIT，20 星标；纯 Zig QUIC/HTTP3/QPACK、零依赖方向明确，但最低 Zig 0.16.0，且仍需核对分支/维护归属、0.17 状态和平台/第三方依赖审计。 |
| `c4milo/colibri` | Apache-2.0，sans-I/O HTTP/1-3 + QUIC + 确定性仿真，研究报告充分；但仅 9 星标、最低 Zig 0.16.0，含 `stdx` 等依赖，需先完成 0.17 适配、平台/第三方依赖审计与复测。 |
| `ghostkellz/zquic`、`endel/quic-zig` 等 | 活跃度或成熟度不足；只保留观察，不进入默认依赖。 |

结论：M5 不预设 QUIC 库。若协议价值通过准入，先做独立 spike，比较自研
最小子集、`zigstack/zquic`、`colibri`，并验证互操作与资源上限。当前本地
Zig 0.17.1 核对显示 `std.http.Version` 只有 HTTP/1.0/1.1、标准库无 QUIC 且
TLS 客户端无 ALPN/QUIC 导出，因此 M5 按
[ADR 0002](../../doc/decisions/0002-quic-http-deferral.md) 明确暂缓
QUIC/HTTP/2/HTTP/3；DoH 当前范围限定为 HTTP/1.1。

## 4. 媒体网络协议

2026-12-10 范围决策后，`nz` 暂停 RTC/流媒体相关网络协议开发，不再在本仓
自建 RTP/RTCP、SDP、RTSP、STUN/TURN/ICE、SRTP/DTLS、RTMP、SRT 或媒体
载荷封装。`rivulet` 是这些共享库的上游实现与拆库方；`nz` 只在独立发布、
许可证/链接审计、安全和依赖决策通过后消费其发布版本。具体需求与交付顺序见
[rivulet-requirements.md](rivulet-requirements.md) 和
[m5-roadmap.md](m5-roadmap.md)。

- `zigouat/media-protocols` v0.3.0：MIT、最低 Zig 0.17.1，包含 RTP/RTCP、
  SRTP、SDP、RTSP、STUN、ICE 模块；但仅 12 星标，README 明确说明实现未完成、
  接口频繁破坏，且尚未完成平台/第三方依赖审计。可作为协议参考和 spike 对象，
  不能整体直接依赖。
- `gx14ac/icez` 等 ICE 项目体量很小，不具备生产依赖条件。
- `rivulet` 已提交代码覆盖 SDP、RTP/RTCP、RFC 8285、RTP 反馈/RTX、
  STUN/ICE-lite/TURN、DTLS 1.2/SRTP、RTSP/RTMP、SRT 和 H264 RTP 载荷封装；
  但当前是 monorepo 产品库族，必须先完成独立包、依赖切片、发布和公开 API
  整理后再由 `nz` 按包审核。

结论：不在 `nz-net` 建设第二套媒体协议栈；等待 `rivulet` 拆出独立库并完成
依赖决策。DTLS/SRTP 等密码学路径仍需通过 `nz` 的独立安全与依赖审查。

## 5. 其他支撑库

| 领域 | 现状与建议 |
|---|---|
| HTTP/JSON/NDJSON | 标准库足够；核心不引入第三方 JSON。 |
| Protobuf | `Arwalk/zig-protobuf` v7.0.0（MIT、Zig 0.17.1、458 星标）运行时模块需平台/第三方依赖审计；其构建期 `protoc` 使用 C++/libc，不进入默认路径。只有协议包确需 Protobuf 且能采用预生成代码/纯 Zig 生成器时再评估。 |
| XML | `nektro/zig-xml`、`ianprime0509/zig-xml` 可选；需平台/第三方依赖审计，核心无 XML 需求，延后。 |
| 压缩 | `std.compress` 的 DEFLATE 模块支持 gzip/zlib 压缩与解压；zstd 模块只有解压。zstd 压缩、Brotli、Snappy 暂不引入；C 包装或动态依赖直接排除，纯 Zig 候选仍需验证。 |
| 图片与字体 | `dvui` 精简配置保留静态 `stb-image`/`stb_truetype`，关闭 FreeType；`libvaxis` 不解码图片。UI 资产优先构建期预转换，不增加第三方动态图像库。 |
| 辅助功能 | `dvui` 的 AccessKit 路径依赖系统/C 库，按硬约束排除；M6 必须单列纯 Zig 键盘导航、焦点、标签和读屏评估。 |
| 日志/参数/时间/测试 | `std.log`、`nz-arg`、`std.Io`、`std.testing` 和本仓库质量门足够，不引入替代库。 |

## 建议的推进顺序

1. **M4 期间不引入依赖**：继续当前确定性实验室、PCAPNG、record、回放和查询。
2. **TLS provider 决策已完成**：采用 `.zig_std`，见 ADR 0001；服务端、ALPN
   与 QUIC 导出缺口继续保留为显式能力门。`zig-utils/zig-tls` 与 C 动态后端
   不进入候选。
3. **M5 协议包按需选型**：HTTP 优先标准库；WebSocket 需纯 Zig 且平台依赖经适配层；
   QUIC 先做满足硬约束的 spike；RTC/流媒体协议不再在 `nz-net` 自建，直接
   跟踪 `rivulet` 拆库并按 [rivulet-requirements.md](rivulet-requirements.md)
   验收。
4. **M6 实现已定案 UI 栈**：TUI 接 `libvaxis` v0.6.0 的 Zig 模块；GUI 接
   `dvui` 固定提交 + `wio` + OpenGL。进入 M6 前完成依赖清单、SDL2 无关
   依赖清理、Tier 1 构建与链接审计。
5. **M7 只做外部工具衔接**：`tshark`、`ffprobe`/`ffmpeg` 等保持可选导出或
   适配，不进入核心运行时依赖。

## 后续评估门槛

任何候选进入依赖清单前必须提供：

1. 先通过平台与链接门槛：便携核心不直接调用平台库；OS 平台运行库只在隔离
   适配层并列入白名单；禁止第三方动态库和运行时加载器；第三方依赖必须完全
   静态嵌入且经批准；
2. 明确的需求、替代方案和不引入的后果；
3. 许可证与 GPL-3.0 项目的兼容性核对；
4. Zig 0.17.1 干净缓存下的构建、测试和跨平台结果；
5. 依赖树、是否懒加载、包哈希和可固定版本；
6. 安全声明、fuzz/互操作证据、资源上限和错误模型；
7. 性能与内存基准，不能只引用维护者自报数字；
8. 退出策略：如何替换、禁用或退回标准库实现。

## 当前项目平台链接登记

`build.zig` 与 `lib/nz_net/build.zig` 当前在 macOS 设置 `link_libc = true`；
`zig-out/bin/nz` 只动态链接系统 `/usr/lib/libSystem.B.dylib`。按当前规则，
这是允许的 OS 平台运行库，不是第三方依赖；仍需固化平台白名单和最终产物
链接审计，确保不出现第三方 `.dylib`/`.so`/`.dll`。Linux 继续优先裸 syscall。
