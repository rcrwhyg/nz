# 缺口

第 0 闸（骨架 + 开源基础设施）已关闭。已关闭项见文末。

## 待拍板

- GUI/TUI 技术选型（M0-M5 后、闸 6/M6 前）：egui 决策已随 Rust→Zig 迁移作废；候选 native 方案在现代化核心契约稳定后按决策协议重议（禁止 webview/Tauri/Wry/Tcl-Tk）。
- 工具 0 最终呈现/传输形态及是否删除或降为兼容适配器：在现代化 M0 决定；规范模型、会话和机器接口由 M1/M2 承接能力面，详见 [interface-architecture.md](interface-architecture.md)。
- 仓库/CLI 名 `nz`：产品与 CLI 仍叫 `nz`；若发布包管理器再另取发布名。
- **现代化 M0 契约决策（第一阶段 tag 后）**：5.39.0 CLI / 工具 0 行协议删除或兼容适配范围、默认产品面和命名空间、API/schema 版本与弃用规则、旧明文工具默认可见性、后置审计位置、平台与依赖门槛。M0 必须给出逐项删除/保留清单和退出验收，见 [modernization.md](modernization.md)。当前闸 5 不提前改旧语义。

## 已关闭

- **两阶段路线与现代化顺序（2026-12-23 拍板）**：闸 5 完整收口即第一阶段完成并打 tag 永久保留；随后主线按 `M0 → M1 → M2 → M3 → M4 → M5 → 闸 6/M6（TUI/GUI）→ M7` 进入现代化。下一阶段主旨是现代化工具，过时兼容和载体果断删除，现代接口、安全模型和协议果断新增；契约/版本、测试基础设施、安全元数据和性能基线在 M0-M4 按 [modernization.md](modernization.md) 的退出条件落地。
- **工具接口架构（方案 C，2026-12-21 拍板）**：人类、机器/AI、GUI 同为一等消费者；由单一工具模型（registry + `ArgSchema` + 文本/执行元数据）派生多视图；机器/AI 使用机器可读 schema 与显式 opt-in 的 JSON/NDJSON 及结构化错误；工具 0 能力面保留但最终形态待定。详见 [interface-architecture.md](interface-architecture.md)。
- **实现语言**：**纯 Zig**（2026-12-07 拍板）。仓库初期以 Rust 起步（无书面弃 Zig 记录）；语言迁移把闸 4 成果按既有 spec 移植回 Zig，doc/spec/skills 全量复用。随迁作废的决策见下方对应条目的更新。
- netwib 源码与 HTML 手册：已在对照树内
- netwox 每工具 HTML：`tools/N.html`
- 工具 0 协议：netwag Tcl 调用点已定位
- 参考树是否入库：**不进 git**（`.gitignore`）
- GUI 是否用 webview：**不用**
- git 节奏：提交前 review；确认后一笔；同笔可 amend。CI 失败则修进同一笔，已 push 时用 `--force-with-lease`。功能集完成或已有后续功能则新提交
- 复刻口径：走“能力全集覆盖、非 1:1 克隆”路线
- 许可证：按 GPL-3 路线推进（当前阶段不走 MIT/Apache）
- ~~native GUI crate：egui~~（**作废**：Rust 独占生态；闸 6 前重新选型，见待拍板）
- CLI 调用方式：**双模式**（`nz 49` 数字兼容 + `nz ping-icmp` 命名，维护静态映射表）
- 目标平台：Tier 1 = macOS aarch64 + Linux x86_64；Tier 2 = Windows + FreeBSD（不阻塞提交）
- 包结构切分：**现在就拆**（Zig 路径依赖包：`lib/nz_net` + `lib/nz_arg` + 根包 CLI；GUI 包闸 6 建）
- 工具参数解析：**自研 `nz-arg` 包**（MVP 含长名前缀 / argfile / MORE；`--kbd`/RADIO/Generate 后置）
- 工具 0：命令文件读成功即删；输出稳定行协议+结构化类型；分期实现；form 元数据按需挂 ArgSchema
- 原 `test/netwibtest`：**分批整理成测试对照表**（随模块实现进度提取，放 `doc/netwib/test-matrix.md`，确保不遗漏边界用例）
- 工具链：**Zig 0.17.x**，`minimum_zig_version` 锁下限；升级仅在闸与闸之间
- 发布名：产品/CLI 仍叫 `nz`
- GitHub：仓库 `rcrwhyg/nz`，默认分支 `main`；~~release-plz~~（随 Rust 弃用，版本升级手动改 `build.zig.zon`）。第 1–3 闸只本地提交；文档阶段结束、编码前统一 push
- 本地质量门：**pre-commit 唯一入口**（commit 钩子 + `pre-commit run --all-files`）；GitHub Actions 做远端对照，不另写平行 sh
- 覆盖率：**降为参考指标**（Zig 无可靠强制工具；CI 硬门 = 全包测试绿 + spec 验收全覆盖；缺口记 spec）
- 工具 5（arp-scan）主动解析：**分层落地（方案 C，2026-12-08）**——工具壳 + 注入式 resolver 已交付，生产 v1 被动查系统 ARP 表（Linux）；主动 ARP/ND 探测依赖原始套接字收发层（Linux AF_PACKET/macOS BPF）+ pkt ARP 编解码。**该库层为下一任务（用户拍板 2026-12-08，工具族推进先停一步）**：先决策协议定层形态，落地后 arp-scan resolver 原地升级主动（工具壳不动）。该层是嗅探/伪造/ping/traceroute 族的公共地基
- 原始套接字库层（方案 3，2026-12-08 用户确认「同意，开工」）：**能力接口 + Linux AF_PACKET 后端 + pkt ARP 编解码首期已落地**。`net/sniff.zig`（`Sniff`/`FakeSniff`）、`net/spoof.zig`（`LinkSpoof`/`FakeSpoof`）双后端；`pkt/arp.zig`（Ethernet/IPv4，request/reply）。arp-scan 已原地升级主动 v4（每目标 300 ms，对齐 netwib；原始通道不可用回落被动表）。零第三方依赖；Linux 零 libc（裸 syscall，见 `doc/syscall-surface.md`）。待续：真过滤器（BPF）、rawip DLT、IPv6 ND 主动探测、macOS BPF 后端、路由感知源选择
- 参数形态（2026-12-08 拍板，方案 1A）：**维持数字工具号 + 建议名双模式与短键/长名并存**，不把 spec 里对照源同义词（如工具 5 的 `host, mac`）映射成 CLI 硬别名——原版 netwox CLI 只收数字，同义词是 netwag 搜索词，且跨工具冲突（`mac` 同属工具 5/6）。同义词留给闸 6 工具 0 Search。
- 官方测试对齐（2026-12-08 拍板 2A+C）：建立 `doc/netwib/test-matrix.md` 分批对照 `netwibtest`（120 文件），首批搬运 checksum/ARP/IPv4/UDP 官方向量；参数质量检查（原 `checkparams.sh`）以 `tool_schemas_have_unique_keys` 落地。其余随模块实现进度提取，不一次性移植 C 测试框架。
