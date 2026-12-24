# M1：规范工具模型、版本化契约与核心测试 SDK

## 状态

- 状态：implemented（已提交并推送；M3 收口后移除生产 compat profile）
- 前置：M0 已完成；实现不得改变 `compat` profile 保留项的 5.39.0 行为

## 范围

1. 建立唯一 `ToolDescriptor`：身份、schema、文本帮助、可用性、执行特征与
   安全元数据都来自该对象；模型同时保留第一阶段来源 ID 与 M0 去向，供
   catalog 准入、审计和迁移使用。
2. 导出 `nz.catalog.v1` 与 `nz.tool.v1` JSON；`doc`、`complete`、`form`、
   `help` 均为模型派生视图。
3. root `nz` 包导出稳定 Zig API；`nz-net` 导出 `sdk` 假后端、样例和
   golden 字节断言。
4. modern CLI 提供 `catalog`、`schema`、`doc`、`complete`、`form`、`run`；
   `run` 支持 `human|json|ndjson`。`compat` 为显式 profile，可由构建关闭。
5. 结构化结果至少覆盖：
   - 只读代表：`file-md5`，返回算法、文件和十六进制摘要；
   - 有副作用代表：`mixed-to-bin`，返回来源、目标、记录数和写入字节数；
   - 失败统一返回 `nz.error.v1`，不把人类文本当唯一错误接口。
6. 224 项第一阶段能力全部保留完整安全/执行元数据供审计；现代目录只暴露
   `keep`、`rewrite` 与显式启用的 `restricted`。缺项必须在测试失败。
7. API/schema 版本和弃用窗口用快照测试固定。
8. M0 去向进入模型准入：`merge` 只作为映射来源，不在 `modern` 目录生成
   独立命令；`compat_only` 只在 `compat` 解析；`remove` 在 `modern` 与
   `compat` 都解析失败。多个第一阶段 ID 可以合并到同一现代命令。

## 非范围

- 会话、取消、背压和历史属于 M2。
- 授权范围强制执行、秘密生命周期和脱敏属于 M3。
- 新现代协议和第三方依赖属于 M5。
- GUI/TUI 属于 M6。

## 契约要点

- JSON 结果：

  ```json
  {
    "schema_version": 1,
    "contract": "nz.result.v1",
    "tool": {"id": 27, "name": "file-md5"},
    "data": {
      "source": "README.md",
      "algorithm": "md5",
      "digest": "..."
    }
  }
  ```

- NDJSON 单次执行发射一行 `nz.event.v1`，事件类型为 `result` 或 `error`。
- catalog 的 `contract` 为 `nz.catalog.v1`；单工具 schema 为 `nz.tool.v1`。
- M0 去向真源为 [dispositions.json](dispositions.json)；模型实现不得另维护
  第二份硬编码处置表。
- `compat` profile 下旧命令和工具 0 行协议继续遵从第一阶段契约；
  `modern` profile 不默认暴露数字命令语法。
- M3 收口后生产 `compat` profile 已移除；上述兼容行为仅由 `v0.1.0` tag
  保存，现代主线保持 `modern` 单 profile。
- `modern` 的 catalog、schema、doc、complete、form、run 使用同一准入过滤；
  不得只在 catalog 隐藏 `compat_only`/`remove`，却允许 schema 或 run 绕过。
- `restricted` 在 `modern` 中始终默认不可执行；构建显式启用只放开编译和
  发现，不代替 M3 的授权范围与确认。

## 验收

- [x] `m1_catalog_json_matches_model`
- [x] `m1_schema_json_matches_model`
- [x] `m1_all_tools_have_security_metadata`
- [x] `m1_model_views_are_derived`
- [x] `m1_modern_compat_profiles`
- [x] `m1_disposition_visibility_and_merge`
- [x] `m1_json_ndjson_contracts`
- [x] `m1_file_md5_cli_json_and_library`
- [x] `m1_mixed_to_bin_cli_json_and_library`
- [x] `m1_structured_error_envelope`
- [x] `m1_api_compatibility_snapshot`
- [x] `m1_nz_net_sdk_fake_backends`

验收命令：

```bash
python3 scripts/gen_modern_disposition.py --check
zig build test
zig build test -Denable-deferred-tools=true
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
pre-commit run --all-files
```

## 覆盖说明

Zig 侧行覆盖率继续是参考指标，不是 CI 硬门；本单元全部验收名必须有真实
自动化测试并由对齐/结构审计保证可达。
