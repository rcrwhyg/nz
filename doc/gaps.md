# 缺口

第 0 闸（骨架 + 开源基础设施）已关闭。已关闭项见文末。

## 待拍板

- 仓库/CLI 名 `nz`：产品与 CLI 仍叫 `nz`；若发布包管理器再另取发布名。

## 平台链接登记与审计

- **macOS 系统运行库**：`build.zig` 与 `lib/nz_net/build.zig` 在 macOS 设置
  `link_libc = true`，当前 `zig-out/bin/nz` 只动态链接系统
  `/usr/lib/libSystem.B.dylib`。按“纯 Zig、平台边界与外部依赖”规则，这属于
  受控的 OS 平台运行库；不得引入任何第三方动态库，仍需将平台依赖登记与
  构建产物链接审计固化到质量门。
- **Linux 裸 syscall 路径**：继续优先保持无 libc 的裸 syscall/内核 ABI；
  若平台适配层确需系统 libc，必须单独登记与审计。

## 待 review

- **M3 compat 收口（待 review）**：生产 `compat` profile、`runCompat`、
  `compatCatalogText` 与 `-Denable-compat-profile` 已移除；`compat`
  子命令与 `--profile compat` 明确返回 M3 移除错误；224 个 descriptor 的
  当前 `compat_available` 恒为 false。第一阶段源码与对齐测试保留为
  test-only 的 `v0.1.0` 审计证据，不进入生产路径。
- **M3 安全执行、隐私与外部接口边界（安全核心已提交 `f0d09e9`）**：统一策略引擎
  `security.zig` 提供 `local`/`lab`/`privileged` profile、目标范围授权、
  restricted 显式启用、危险操作确认、dry-run 计划与 `nz.receipt.v1` 回执；
  `privacy.zig` 统一秘密脱敏、载荷导出与保留策略；`api` 所有入口强制经过
  策略，根模块隐藏内部执行直通。15 条验收测试详见
  [m3-security-boundary.md](../spec/modern/m3-security-boundary.md)。

## 已关闭

- **TUI/GUI 技术选型**：TUI 选定 `libvaxis` v0.6.0（仅 Zig 模块）；native GUI
  选定固定提交的 `dvui` + `wio` + OpenGL；macOS 产物链接审计通过，禁止
  webview 与第三方动态库。详见 [ui-stack.md](../spec/modern/ui-stack.md)。
- **现代化 M0 契约（方案 `1A + 2A + 3A`）**：默认 `modern` profile；`compat`
  曾显式承接未标为 `remove` 的 208 项，已在 M3 收口移除；机器接口为
  `catalog`/`schema`/`doc`/`complete`/
  `form`/`run` 加共享 Zig 库 API；统一 `nz.*.v1` 契约、结构化错误和逐工具
  安全元数据。224 项去向见 [modern-disposition.md](modern-disposition.md)，
  决策见 [m0-contracts.md](../spec/modern/m0-contracts.md)。
- **M1 规范工具模型与核心 SDK（已提交并推送）**：统一 224 项 descriptor、
  `nz.catalog.v1`/`nz.tool.v1`/`nz.result.v1`/`nz.event.v1`/`nz.error.v1`
  契约、现代 CLI、进程内 API、M0 去向准入/合并映射、类型化只读/副作用代表
  工具结果及 `nz_net.sdk` 假后端；验收沉淀于
  [m1-tool-model.md](../spec/modern/m1-tool-model.md)。
- **M2 会话运行时与资源模型（已提交并推送 `90485c2`）**：协作式会话状态机、
  有界事件/输入队列、显式背压与丢弃策略、逻辑时钟、取消/超时、资源指标和
  秘密隔离；`nz run` 无命令文件/二次 kill，M2 时的 `compat` 工具 0 路径
  已在 M3 移除。
  验收沉淀于 [m2-session-runtime.md](../spec/modern/m2-session-runtime.md)。
- **两阶段路线与现代化顺序（2026-12-23 拍板）**：闸 5 完整收口即第一阶段完成并打 tag 永久保留；随后主线按 `M0 → M1 → M2 → M3 → M4 → M5 → 闸 6/M6（TUI/GUI）→ M7` 进入现代化。下一阶段主旨是现代化工具，过时兼容和载体果断删除，现代接口、安全模型和协议果断新增；契约/版本、测试基础设施、安全元数据和性能基线在 M0-M4 按 [modernization.md](modernization.md) 的退出条件落地。
- **工具接口架构（方案 C，2026-12-21 拍板；M0/M1/M2/M3 落地）**：人类、机器/AI、GUI 同为一等消费者；由单一 `ToolDescriptor` 派生 catalog/schema/doc/complete/form/help 与执行视图；机器/AI 使用版本化 JSON/NDJSON 和结构化错误；工具 0 能力由现代内置命令承接，旧行协议已在 M3 收口移除并由 `v0.1.0` 保存。详见 [interface-architecture.md](interface-architecture.md) 与 [m1-tool-model.md](../spec/modern/m1-tool-model.md)。
- **实现语言**：**纯 Zig**（2026-12-07 拍板）。仓库初期以 Rust 起步（无书面弃 Zig 记录）；语言迁移把闸 4 成果按既有 spec 移植回 Zig，doc/spec/skills 全量复用。随迁作废的决策见下方对应条目的更新。
- netwib 源码与 HTML 手册：已在对照树内
- netwox 每工具 HTML：`tools/N.html`
- 工具 0 协议：netwag Tcl 调用点已定位
- 参考树是否入库：**不进 git**（`.gitignore`）
- GUI 是否用 webview：**不用**
- git 节奏：提交前 review；确认后一笔；同笔可 amend。CI 失败则修进同一笔，已 push 时用 `--force-with-lease`。功能集完成或已有后续功能则新提交
- 复刻口径：走“能力全集覆盖、非 1:1 克隆”路线
- 许可证：按 GPL-3 路线推进（当前阶段不走 MIT/Apache）
- ~~native GUI crate：egui~~（**作废**：Rust 独占生态；已由 TUI/GUI 选型
  `libvaxis` + `dvui/wio/OpenGL` 取代，见 [ui-stack.md](../spec/modern/ui-stack.md)）
- CLI 调用方式：第一阶段数字接口与工具 0 仅保存在 `v0.1.0`；M3 收口移除 `compat`，现代 CLI 只使用 `nz run <name>` 等现代命令（M0 `1A`）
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
- 工具 5（arp-scan）主动解析：**分层落地（方案 C）**——工具壳 + 注入式 resolver；主动 ARP 与 IPv6 ND 经原始通道收发。原始通道不可用或系统查询失败时回落被动表/空表，不落假数据。
- 原始套接字库层（方案 3）：能力接口、Linux AF_PACKET、macOS BPF、`pkt` ARP/IPv6 ND、BPF 子集过滤器、rawip DLT 与 IPv6 ND 主动探测均已落地；零第三方依赖、Linux 零 libc（裸 syscall，见 `doc/syscall-surface.md`）。剩余长期改进为多接口路由感知源地址选择。
- 参数形态（2026-12-08 拍板，方案 1A）：**维持数字工具号 + 建议名双模式与短键/长名并存**，不把 spec 里对照源同义词（如工具 5 的 `host, mac`）映射成 CLI 硬别名——原版 netwox CLI 只收数字，同义词是 netwag 搜索词，且跨工具冲突（`mac` 同属工具 5/6）。同义词留给闸 6 工具 0 Search。
- 官方测试对齐（2026-12-08 拍板 2A+C）：建立 `doc/netwib/test-matrix.md` 分批对照 `netwibtest`（120 文件），首批搬运 checksum/ARP/IPv4/UDP 官方向量；参数质量检查（原 `checkparams.sh`）以 `tool_schemas_have_unique_keys` 落地。其余随模块实现进度提取，不一次性移植 C 测试框架。
