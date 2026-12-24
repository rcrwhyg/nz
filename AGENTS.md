# nz

Zig 复兴 Laurent Constantin 的 **netwib + netwox + netwag 5.39.0** 能力全集，并以第一阶段完整复刻为基线进入现代化。

对照源（只读、不进 git）：`netw-ib-ox-ag-5.39.0/`。细则见 `.cursor/rules/`；agent 迁移、历史决策与当前进展见 `doc/agent-history.md`。

## 三层产品

| 层 | 原组件 | nz | 对齐对象 |
|----|--------|-----|----------|
| 库 | netwib | `nz-net` | `dat/sys/net/pkt/shw` **能力**，不复制 C API |
| 解析 | toolarg/arg | `nz-arg` | netwox 风格参数语义（无第三方参数库） |
| CLI | netwox | `nz` | 223 个工具能力全覆盖 + **工具 0**（GUI 契约） |
| GUI | netwag | 计划中的 `nz-gui` | lessons 工作流；现代化 M0-M5 后、闸 6/M6 前选型（禁止 webview） |

依赖方向：`nz-arg` / `nz-net` → CLI → GUI。禁止在库能力未定义时堆工具特例。`nz-arg` ↛ `nz-net`（MVP）。设计见 `doc/nz-arg/`。

## 闸门

0. 骨架（本文件与 `doc/` `spec/` `skills/`）
1. 从 HTML/源码抽详细文档
2. 写 `.cursor/skills/` 正文
3. 按模板写 spec（先库，再工具族）
4. 包 + CLI 注册表 + 工具 0 — **已完成**（Rust 期实现；2026-12 迁移 Zig 时按既有 spec 移植回 Zig）
5. 按族实现工具 — **已完成并封存于 `v0.1.0`**（224 项 CLI 入口全部接通；19 个后置审计/爆破工具由 `-Denable-deferred-tools=true` 控制，默认隐藏；工具 218 是只输出验证说明与映射的信息型入口。人工行为审计记录在 `doc/alignment-verified.json`，当前 `verified=224`；Ubuntu CI 与本地全质量门通过后封存）
6. native GUI（在现代化 M0-M5 完成后进入；对应 M6）

第一阶段已打不可变 tag `v0.1.0` 永久保留。M0-M3 已提交并推送
（M3 安全核心 `f0d09e9`、compat 收口 `0f83270`）。M4 确定性实验室
（PCAPNG、固定种子场景、IP/TCP 流分析、过滤/改写/回放与 `nz lab`）已实现
并通过全量质量门，当前作为 M4 收口提交；尚未进入 M5。主线仍按
`M3 → M4 → M5 → 闸 6/M6 → M7` 推进。

未经确认不进入下一闸。对齐完成前禁止用「现代化」改旧工具语义。

## 复刻口径

- 能力口径：覆盖 netwox/netwib/netwag 的功能全集，不遗漏工具和关键工作流
- 产品口径：允许非 1:1 克隆（命令组织、内部架构、UI 呈现可现代化）
- 兼容口径：工具参数语义、协议行为、工具 0 契约必须可映射并可验证
- 许可证口径：按 GPL-3 路线推进；除非后续有法律层面的新决议

## 纯 Zig、平台边界与外部依赖

- 核心、协议、工具逻辑和默认构建坚持 pure Zig；允许有明确理由的内嵌汇编。
- 便携核心、协议包、会话、安全和工具逻辑不得直接调用 libc 或平台 API；
  平台能力必须收敛到隔离的平台适配层。
- 操作系统自带的平台运行库/ABI 只在平台适配层内受控使用：
  Linux 优先裸 syscall；macOS 使用系统 `libSystem`/OS framework；Windows
  使用系统 DLL；FreeBSD 使用裸 syscall 或系统 libc。若平台适配层必须使用
  libc，只能使用目标系统提供的那一份，不能打包或替换。
- 禁止第三方动态库、共享库、用户安装的运行时依赖和运行时加载器。第三方
  外部依赖只有在能够完全静态嵌入产物、且不引入未经批准的动态依赖时才可
  进入依赖决策；否则直接排除，不进入候选。纯 Zig 实现始终优先。
- 该约束适用于产品代码、库和发行产物；开发期脚本与 CI 工具不作为产品
  运行时依赖。
- 平台运行库必须列入平台白名单，并对最终产物执行链接审计：允许目标 OS
  自带运行库，禁止出现第三方 `.so`/`.dylib`/`.dll` 或运行时加载器。

## 必须做

- 非琐碎决策：问题 + 2～3 方案 + 优缺点 + 推荐；等确认再落盘
- 一次任务 = 一个可验收完整功能（测试全绿、零告警）
- 本地质量门以 **pre-commit** 为准。克隆后必须 `pre-commit install`；未装钩子禁止提交（禁止 `--no-verify`）。全量复跑用 `pre-commit run --all-files`。不要另写平行 sh 脚本。CI 是远端对照
- 提交前用户 review（可多轮）；确认无误后才提交一次。第 1–3 闸只本地提交；文档阶段全部结束后、编码前统一 push；第 4 闸起写代码后再问是否每笔都 push
- 提交后若只改这一笔且尚未开始后续功能，发现问题可 `--amend`；若该笔已 push 且 GitHub Actions 失败，修进同一笔后用 `git push --force-with-lease`。功能集已完成或后面已有别的功能提交则必须新提交，不 amend
- `zig build` / `zig build test` / `zig fmt --check` 全绿
- 嗅探/伪造/扫描仅本机、实验室或书面授权目标
- 编码标准见 `.cursor/rules/06-coding-standards.mdc`：见名知意、完整注释、合理拆分、成熟依赖先商量、测试守住

## 禁止

- **当前闸**：按族实现用户工具（一次一工具）。禁止 GUI、后置审计；运行时依赖须先商量再引入
- 便携核心直接调用 libc/平台 API，或平台依赖散落到非平台适配层
- 第三方动态库、共享库、用户安装的运行时依赖和运行时加载器
- 未经批准或不能完全静态嵌入的第三方依赖
- `git add netw-ib-ox-ag-5.39.0/`
- 修改对照源；把 C 大段贴进 `doc/`
- GUI 使用 Tauri / Wry / webview
- 未单独批准就实现后置审计工具（见 `spec/netaudit/_deferred.md`）
- 针对未授权系统编写利用过程；对公网做集成测试
- 为凑测试改生产行为；无 spec 理由的 `std.debug.assert` 兜底或静默吞错

## 测试「100%」

硬门槛：该单元 spec 每条验收都有自动化测试且全绿。库代码行覆盖目标 ≥ 95%（缺口写进 spec）。Zig 侧暂无可靠的强制覆盖率工具：**覆盖率降为参考指标**（本地 kcov 可选，不进 CI 硬门），CI 硬门为「全包 `zig build test` 全绿 + spec 验收全覆盖 + `python3 scripts/audit_alignment.py --check` 通过」。对齐认证还必须逐工具人工核验行为后写入 `doc/alignment-verified.json`；不得把参数/spec 自动检查或 CLI 入口存在称为完整对齐。特权路径用 pcap 回放 / 假接口 / 构建开关隔离，CI 不依赖 root。

## 工程基础设施

- **包结构**（Zig 路径依赖包）：`lib/nz_net`（库）+ `lib/nz_arg`（参数解析）+ 根包 `src/`（CLI `nz`）；GUI 包闸 6 再建
- **CLI 工具布局**：`src/cli/tools/tools.zig` 负责聚合/分发；实现按 `spec/netwox/` 族放入 `src/cli/tools/<family>/`，跨族支撑放 `common/`。工具只导入 `src/cli/runtime.zig`，禁止回导 `src/cli.zig`；结构门为 `python3 scripts/audit_structure.py --check`
- **modern 契约**：`modern` 是唯一运行时 profile；`compat` profile 与
  `-Denable-compat-profile` 已在 M3 收口移除，`v0.1.0` tag 是旧数字接口与
  工具 0 行协议的唯一归档。现代命令、库 API 和机器视图统一经
  `src/cli/tool_model.zig` / `tool_security.zig` 读取 224 项规范描述；新增工具
  缺 schema 或安全元数据会失败。机器契约名为 `nz.*.v1`，破坏性变更必须升版本
  并保留弃用窗口。M0 去向由 `spec/modern/dispositions.json` 生成
  `src/cli/tool_disposition.zig`，`catalog`/`schema`/`doc`/`complete`/`form`/
  `run` 共用准入：`merge` 不单列旧入口，`compat_only`/`remove` 不进入 modern，
  descriptor 当前 `compat_available` 恒为 false，`restricted` 须经 M3 授权
- **M3 安全边界**：所有执行入口统一经 `src/cli/security.zig`；默认 `local`
  capability profile 只允许本机低/中风险能力。网络、设备、特权、高危与
  restricted 能力必须显式 profile、目标授权、确认或 dry-run；根 `nz` 模块
  不导出 `tools`/`registry`/`tool0` 等执行直通入口。秘密脱敏、导出脱敏与
  保留策略统一由 `src/cli/privacy.zig` 处理，禁止在工具层复制第二套规则
- **工具链**：Zig 0.17.x，`minimum_zig_version` 锁下限；升级仅在闸与闸之间，走决策协议
- **CI**：GitHub Actions（`ci.yml` fmt/build/test/typos、deferred 构建、结构与对齐审计，macOS + Linux 矩阵）；无第三方依赖，不再需要 Dependabot
- **Release**：git-cliff changelog + GitHub Release（tag `v*` 触发）；版本升级手动改 `build.zig.zon`（release-plz 已随 Rust 弃用）
- **本地钩子**：pre-commit 是唯一本地质量门（fmt → build → test → typos；每次 commit 全跑）
- **供应链**：执行“纯 Zig、平台边界与外部依赖”硬约束；第三方动态依赖禁止，第三方静态依赖须决策协议批准，OS 平台运行库只在隔离适配层白名单内登记
- **覆盖率**：参考指标（本地 kcov 可选），不进 CI 硬门；缺口记录进 spec
- **格式**：zig fmt（默认配置）
- **Commit 规范**：Conventional Commits（`feat/fix/docs/refactor/test/ci`）

## 文档地图

- `doc/` 对照摘录与缺口；对齐基线/报告/矩阵见 `doc/alignment-baseline.json`、`doc/alignment-report.json`、`doc/alignment-matrix.md`
- `doc/agent-history.md` Cursor/Claude Code → Codex 的 agent 记忆迁移与当前状态
- `doc/architecture-audit.md` 第一阶段基线的代码、目录、包边界与质量门体检
- `doc/modernization.md` 对齐后现代化的已确认路线、契约、M0-M7 退出条件与代表场景
- `spec/modern/` M0 契约、M1 工具模型、M2 会话运行时与 M3 安全边界 spec
- `doc/evolution.md` 复刻完成后的演进方向、扩展层级与边界
- `spec/` 任务说明（库 / `nz-arg` / 工具 / GUI）
- `skills/README.md` 技能索引；正文在 `.cursor/skills/`（含 `nz-arg-parser`）
- `README.md` 仓库首页（英文默认）；`README.zh.md` 中文。两份改动必须同步
