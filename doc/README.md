# doc

从对照发行版摘录、分类后的说明。不是源码镜像。

对照根目录（本地、gitignore）：`netw-ib-ox-ag-5.39.0/`。

## 本目录

| 文件 | 内容 |
|------|------|
| [architecture.md](architecture.md) | 三层对照与源码/HTML 指针 |
| [architecture-audit.md](architecture-audit.md) | 第一阶段基线的代码、目录、包边界和质量门体检记录 |
| [modern-disposition.md](modern-disposition.md) | 224 项第一阶段能力的现代化去向与 M3 compat 退出窗口 |
| [positioning.md](positioning.md) | 现代化产品定位、三个价值支柱、开源生态分工与能力准入门槛 |
| [interface-architecture.md](interface-architecture.md) | 工具接口与多视图架构决策（人类/机器/AI/GUI；工具 0 形态待定） |
| [inventory.md](inventory.md) | netwib 模块、223 工具、netwag 功能面 |
| [gaps.md](gaps.md) | 动手写代码前仍待拍板的缺口 |
| [nz-arg/](nz-arg/README.md) | 自研参数解析 crate：调研 / 设计 / 路线 |
| [agent-history.md](agent-history.md) | agent 迁移、项目记忆与当前进展 |
| [alignment-baseline.json](alignment-baseline.json) | 从本地 netwox 5.39.0 源码提取的 224 工具机器可读契约 |
| [alignment-report.json](alignment-report.json) | 基线对当前 Zig 入口、schema、spec、树与源码证据的结构化审计 |
| [alignment-matrix.md](alignment-matrix.md) | 对齐审计状态模型与 224 工具矩阵 |
| [evolution.md](evolution.md) | 完整复刻完成后的演进方向与能力边界 |
| [modernization.md](modernization.md) | 已并入主线的现代化路线、契约原则与 M0-M7 验收日程 |
| [netwib/](netwib/README.md) | 库能力摘录（进行中） |
| [netwox/](netwox/README.md) | 工具/协议摘录（进行中） |
| [netwag/](netwag/README.md) | GUI 工作流摘录（进行中） |

## 抽取规则（第 1 闸才执行）

- 金标准优先：`src/netwox-doc_html/tools/N.html`（Usage / Parameters / Examples）
- 库 API 优先：`src/netwib-doc_html/` + `src/netwib-src/src/netwib.h` 模块头
- GUI 优先：`src/netwag-doc_html/html/lessons.html` + 工具 0 的 Tcl 调用点
- 禁止把 `.c` 整文件贴进本目录；只摘行为、参数、能力边界
- 不修改对照树
