# 第一阶段基线与结构体检

- 基线：第一阶段不可变 tag `v0.1.0`（提交 `7a42d52`）
- 范围：`nz_arg`、`nz_net`、根 CLI 包、构建/测试入口、CI、pre-commit、生成脚本、对齐产物和工具实现布局
- 结论：功能契约不变；目录分组、依赖方向、分发边界和远端质量门已完成结构化收口

## 体检发现与处置

| 发现 | 证据 | 处置 |
|------|------|------|
| CLI 工具实现平铺在单目录 | `src/cli/tools/` 原有 235 个 Zig 文件，难以按协议族导航 | 234 个模块按 `spec/netwox/` 的 23 个族归入子目录；跨族支撑模块进入 `common/`，根目录只保留 `tools.zig` |
| 工具模块反向依赖 CLI 包根 | 工具文件普遍导入 `../../cli.zig`，形成回边 | 新增 `src/cli/runtime.zig` 承载 `RunCtx`、`Fail`、`parseArgs` 和 `Tool0Hooks`；工具只依赖 runtime，包根仅做重导出 |
| 224 路执行分发压在 registry | `registry.zig` 同时维护目录/选择、工具 0 和执行分发，并在每个分支重复导入聚合器 | 执行分发迁入 `tools/tools.zig::invoke`；registry 只保留选择、目录与结果呈现边界 |
| 对齐脚本绑定旧分发位置 | `audit_alignment.py` 从 registry 的巨型 switch 推导源码路径 | 改为读取 `tools.zig::invoke` 和模块聚合表；224 项源码映射继续自动生成与校验 |
| `tool_schemas.zig` 仍较大 | 5111 行参数与帮助元数据集中在一文件 | 本轮不机械拆分：M1 将用单一规范工具模型接管 schema/帮助导出，提前拆文件只会增加过渡期迁移量 |
| 远端 CI 缺少对齐审计 | pre-commit 运行对齐脚本，但 GitHub Actions 只跑格式/构建/测试/typos | 在 CI 增加 `audit_alignment.py --check` 与新的 `audit_structure.py --check` |
| 包依赖方向依赖人工记忆 | Zig 只约束显式模块 import，不能阻止工具再次导入包根 | 结构审计检查 `nz_arg`、`nz_net` 与工具层的禁止依赖、导入可解析性、目录映射和孤立模块 |

## 保留的边界

- `nz_arg` 只处理参数描述与解析，不依赖 `nz_net` 或 CLI。
- `nz_net` 只承载网络能力，不依赖 `nz_arg`、CLI 或 schema。
- `nz-arg` / `nz-net` → CLI → 未来 GUI 的依赖方向保持不变。
- `scripts/test_all_packages.sh` 仅作为 pre-commit hook 的入口，不是与
  pre-commit 并列的第二套本地质量门。
- `doc/alignment-*.json`、`doc/alignment-matrix.md` 和
  `doc/capability-ledger.md` 继续由脚本生成，禁止手改。
- `.zig-cache/`、`zig-out/`、`netw-ib-ox-ag-5.39.0/` 等本地/对照产物继续排除在版本控制外。

## 自动检查

```bash
python3 scripts/audit_structure.py --check
python3 scripts/audit_alignment.py --check
```

结构审计同时被 `.pre-commit-config.yaml` 与 GitHub Actions 调用。包与行为验证
仍以 `pre-commit run --all-files`、根包测试、两个子包测试及跨平台 CI 为准。
