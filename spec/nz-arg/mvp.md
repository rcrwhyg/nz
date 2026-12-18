# 库能力 spec：nz-arg MVP

- 模块：CLI 参数解析（对齐 netwox `toolarg`/`arg` 能力子集）
- 对照：`modules/tool/toolarg.h`、`arg.c`、`conffile.c`（argfile 行规则）、`cmdline.c`（引号分词）
- 摘录：[`doc/nz-arg/research.md`](../../doc/nz-arg/research.md)
- 状态：implemented
- Crate：`nz-arg`

## 能力

可复用的参数**描述表**与 **argv 解析**，行为对齐 netwox：

- 短/长选项；布尔三态（`-x` / `+x` / `--no-x`）；短布尔连写
- 长名**无冲突前缀**缩写（精确优先；多匹配则冲突错误）
- `--help`/`--?` 与 `--help2`/`--??` 分流（库返回结果，不打印）
- `--argfile PATH`：读文件（跳过空行与 `#` 注释行），拼成命令行再解析并入当前结果
- `MORE`：`--` 之后或全部 required 已满足后的尾部位置参数列表
- 位置参数填槽：非选项 token 优先填第一个未设置的 `Required`
- `isset`（用户是否显式设置）与取值（bool / string / u32）
- `FormUpdate`：抑制 help / argfile / kbd 特殊分支
- Required：Cli 模式下未设置且无默认 → 错误
- 保留长名：`help` / `kbd` / `argfile` 不可作为普通参数名

不复制 C API；不依赖 `nz-net`。

## Zig 形状

- `ArgSpec` / `ArgSchema` / `ParseMode` / `ParsedArgs` / `ParseOutcome`
- `ParseError` error set 负责控制流；`ParseFailure` 是 `union(enum)`，按变体携带 token/option/raw 等结构化负载
- `parse(allocator, io, schema, args, mode, failure) ParseError!ParseOutcome`（`args` **不含**程序名；诊断写入 `?*ParseFailure`，按负载延迟渲染）
- MVP `value_kind`：`boolean`、`string`、`uint32`

详见 [`doc/nz-arg/design.md`](../../doc/nz-arg/design.md)。
## 非目标（本闸后置）

- `--kbd` / `--kbd-*` 交互补全（遇到时返回明确错误，不假装成功）
- RADIO 组语义、命令行 Generate、derive 宏、子命令框架
- 全部 BUF/IP/Eth/Port 类型校验（字符串取出后由 `nz`/`nz-net` 处理）
- 在库内渲染帮助正文或删除命令文件
- clap 兼容 API

## 验收

- [x] `schema_rejects_duplicate_keys`
- [x] `schema_rejects_reserved_long_names`
- [x] `parse_long_string_and_u32`
- [x] `bool_triple_short_long`
- [x] `bool_cluster_short`
- [x] `long_name_unique_prefix`
- [x] `long_name_ambiguous_prefix_errors`
- [x] `help_flags_basic`
- [x] `help_flags_advanced`
- [x] `formupdate_ignores_help`
- [x] `formupdate_ignores_argfile`
- [x] `required_missing_errors`
- [x] `unknown_option_errors`
- [x] `value_option_missing_value_errors`
- [x] `more_after_double_dash`
- [x] `more_after_required_satisfied`
- [x] `positional_fills_required`
- [x] `argfile_loads_and_merges`
- [x] `argfile_quoted_tokens`
- [x] `kbd_not_supported_errors`
- [x] `parse_failure_keeps_structured_payload` — 错误标签与字段负载同时保留
- [x] `parse_failure_render_is_not_truncated` — 700 字节 token 完整延迟渲染
- [x] `registry_bool_triple_parses` — 见 `spec/netwox/registry.md`
- [x] `registry_help_and_help2_flags_exist` — 同上

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：无。

## 依赖

- 无第三方依赖
- 无其它 nz crate

## 约束交叉引用

- `.cursor/rules/07-nz-arg.mdc`
- `.cursor/skills/nz-arg-parser/SKILL.md`
