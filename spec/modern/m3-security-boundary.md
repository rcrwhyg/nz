# M3：安全执行、隐私与外部接口边界

## 状态

- 状态：implemented（安全核心已提交 `f0d09e9`；compat 收口已实现、待 review；未进入 M4）
- 前置：M0/M1/M2 已提交并推送；旧 `compat` 5.39.0 行为仅由 `v0.1.0`
  tag 保存，M3 收口移除生产入口

## 目标

1. 目标范围、能力 profile、restricted 启用、危险操作确认、dry-run 与
   审计回执成为正式执行契约，CLI、会话和进程内 API 共用同一判定。
2. 默认最小权限：未显式授权的网络、设备、特权与 restricted 操作在产生
   外部副作用前确定性拒绝。
3. 机器/Agent 入口不能绕过 CLI 策略；根 `nz` 模块不再暴露可直接执行
   工具的 `app`、`tools`、`registry`、`tool0`、`surface` 或
   `command_file`。
4. 秘密字段、载荷导出与保留策略由共享 privacy 模块处理；回执、历史、
   错误和 dry-run 计划默认不泄露秘密。
5. 特权后端与降权请求在计划/回执中显式标记，便于审计。

## 方案决策

### 备选

1. 只在 `nz run` CLI 增加参数检查：实现最快，但库 API、会话和未来 GUI
   可直接绕过。
2. 在每个工具内复制授权逻辑：贴近调用点，但 224 项工具必然漂移，且策略
   无法统一测试。
3. **单一策略引擎，所有执行入口强制经过（采用）**：`security.zig` 读取
   同一 `ToolDescriptor`、schema 与 argv，输出计划、判定和回执；CLI 只
   负责解析策略选项，API 与 `session_protocol` 复用同一函数。

### 默认能力 Profile

| profile | 允许范围 | 仍拒绝 |
|---|---|---|
| `local`（默认） | 纯计算、本机文件/系统查询、风险 `low/medium` | 网络读写、特权、`high/critical`、restricted |
| `lab` | 非特权网络操作，风险不高于 `high`，但仍需目标授权 | 特权工具、`critical` |
| `privileged` | 允许特权与 `critical`，但仍需目标授权与确认 | 未启用 restricted、未授权目标、未确认高危操作 |

`requires_privileged`、`risk in {high, critical}`、restricted 或
`requires_explicit_enable` 任一为真时，真实执行必须显式 `--confirm`。
dry-run 不要求确认，但能力 profile、restricted 启用与目标授权仍然强制。

### 目标授权语法

`nz run` 可重复传入 `--authorize <token>`：

- `host:<hostname|IP|CIDR|range>`：精确主机名或一个/多个 IP 目标；
- `network:<IP set>`：单个 IP、范围、CIDR、逗号集合或 `all`；
- `device:<name>`：网卡/设备名；
- `scope:host|network|device`：工具确实没有显式目标参数、或使用默认目标
  时的显式范围授权。

`network:all` 仅在 `privileged` profile 下允许；`host:all` 非法。IP 集合
复用 `nz-net` 的 `IpAddressSet`，目标集合必须是授权集合的子集；CIDR 与
范围按规范化区间比较，不做字符串前缀匹配。URI 通过
`nz-net.dat.url.parseUri` 提取 host，解析失败的 URI 按失败关闭处理。
hostname 采用 ASCII 大小写不敏感精确匹配。

目标参数从 schema 解析后的显式值中提取，覆盖地址、URI host、代理 IP、
网关、SNMP agent 与 device 参数；默认占位值不自动视为已授权目标。若工具
存在某类目标参数但未提供，必须用对应 `scope:*` 授权。未知目标字段不允许
借道：工具安全元数据中的 host/device/network scope 仍会要求至少一个明确
目标或范围授权。

### dry-run、确认与回执

- CLI：
  `nz run --capability-profile local|lab|privileged [--authorize ...]
  [--dry-run] [--confirm] [--enable-restricted] ...`
- 库 API：
  `api.callWithPolicy`、`api.callByIdWithPolicy`、
  `api.callDescriptorWithPolicy`，策略类型为 `security.Policy`。
- `--enable-restricted` 是单次调用显式启用；构建仍需
  `-Denable-deferred-tools=true` 才能发现/编译 restricted 能力。
- dry-run 在参数解析、能力与目标授权通过后返回 `status = "dry_run"`，
  输出 `nz.plan.v1`，不调用工具实现。
- 真实结果/错误信封附带 `nz.receipt.v1`，字段包括：
  capability profile、风险、数据敏感级别、保留级别、required scopes、
  authorized/analyzed targets、脱敏参数摘要、注入时间、会话 ID、结果与
  错误码。
- 计划和回执显式记录 `requires_privileged` 与
  `privilege_drop_requested`；`--losepriv` 请求在 sniff 等支持降权的
  工具中可审计。

### 隐私与保留

- `privacy.zig` 是唯一秘密脱敏实现：`SecretRule` 来自工具安全元数据，
  用于历史、错误、回执和导出。
- 默认保留级别：`none/metadata -> session`，
  `payload/credential -> ephemeral`。会话不保存 stdout/stderr 原文；
  ephemeral 载荷只存在于当前队列，不进入历史或回执。
- `privacy.renderExport(.redact_payload)` 对 payload/credential 导出整体
  替换为 `<redacted:payload>`；`.standard` 仍执行已知秘密值替换。
- 会话历史 JSON 增加 `data_sensitivity` 与 `retention`，向后兼容。

## 状态码

- `capability_profile_denied`
- `authorization_required`
- `privileged_profile_required`
- `authorization_denied`
- `confirmation_required`
- `invalid_policy`

## 非范围

- 不做 OS 级沙箱、驱动权限替代或真实远端身份认证；平台权限边界仍由 OS
  决定。
- M3 收口已移除生产 `compat` 入口与构建开关：`compat` 子命令、`--profile
  compat`、`runCompat`、`compatCatalogText` 与 `-Denable-compat-profile`
  均退出主线；`v0.1.0` tag 保存旧数字接口、工具 0 行协议和兼容实现。
  第一阶段源码与对齐测试保留为 test-only 回归证据，不再进入生产路径。
- 不实现 M4 的 record 回放/PCAPNG 导出；M3 提供其必须复用的脱敏与保留
  策略。
- 不引入常驻 Agent 服务、网络监听式控制面或第三方依赖。

## Compat 收口

- 生产 CLI 对 `compat` / `--profile compat` 返回明确 M3 移除错误；`help`
  不再列出 compat，裸数字命令继续拒绝。
- `-Denable-compat-profile` 已从 `build.zig`、pre-commit 测试脚本和 CI
  矩阵删除；默认、deferred 与两个子包测试保留。
- `ToolDescriptor.compat_available` 作为 v1 JSON 字段保留但恒为 `false`；
  `compatCatalogText` 已删除。M0 处置表仍是历史决策数据。
- `tool0`/命令文件等第一阶段源码仅作为 `v0.1.0` 对齐审计证据保留在测试
  导入中；生产二进制与根 `nz` 模块没有 compat 路由。

## 验收

- [x] `m3_policy_profiles_and_default_denial`
- [x] `m3_authorized_target_matching`
- [x] `m3_restricted_enable_and_confirmation`
- [x] `m3_receipt_secret_redaction_and_scope`
- [x] `m3_representative_authorized_sniff_dry_run`
- [x] `m3_machine_api_cannot_bypass_policy`
- [x] `m3_dry_run_no_side_effects`
- [x] `m3_audit_receipt_contract`
- [x] `m3_api_denial_structured_error`
- [x] `m3_capture_export_redaction_and_retention`
- [x] `m3_cli_policy_options_and_receipt`
- [x] `m3_confirmation_required_before_execution`
- [x] `m3_internal_execution_not_exported`
- [x] `m3_compat_profile_removed`
- [x] `m3_descriptors_compat_retired`

## 验收命令

```bash
zig build test
zig build test -Denable-deferred-tools=true
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
python3 scripts/audit_structure.py --check
python3 scripts/audit_alignment.py --check
python3 scripts/gen_modern_disposition.py --check
pre-commit run --all-files
```
