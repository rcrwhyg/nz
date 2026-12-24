# M0：现代化契约决策

## 状态

- 状态：implemented（用户确认方案 `1A + 2A + 3A`）
- 基线：第一阶段不可变 tag `v0.1.0`（`cc838d7`）
- 生效范围：M1-M7；旧工具语义不再作为主线默认入口

## D0-1 产品面与兼容 profile（方案 A）

**结论**

- 默认 profile 为 `modern`。
- `compat` 是显式可选 profile：CLI 用 `--profile compat` 或 `compat`
  子命令进入，构建可用 `-Denable-compat-profile=false` 完全编译裁掉。
- `compat` 只承接逐项去向中允许兼容的入口（`keep`、`rewrite`、`merge`、
  `restricted`、`compat_only`），继续使用 5.39.0 的数字工具号、建议名和
  工具 0 行协议；`remove` 不进入 `compat`。它只作差分参照与迁移适配，
  不作为现代默认面；M3 收口时删除，除非另有书面延期决定。
- **M3 收口执行**：生产 CLI 已拒绝 `compat` 与 `--profile compat`；
  `-Denable-compat-profile`、`runCompat` 与 `compatCatalogText` 已移除，
  descriptor 当前 `compat_available` 恒为 false。`v0.1.0` tag 是第一阶段
  数字接口、工具 0 行协议与 `compat_only`/`remove` 能力的唯一归档。

**备选**

1. `modern` 默认 + 显式 `compat`（采用）：清晰分开新旧契约，保留有限迁移期。
2. 旧兼容继续默认到 M5：风险低，但两套默认入口会拖慢契约稳定。
3. M1 直接删除旧入口：最简洁，但失去第一阶段差分调试入口。

**影响**

- `nz` 顶层新增 `catalog`、`schema`、`doc`、`complete`、`form`、`run`。
- 旧 `nz 49 ...` 仅经 `compat` profile 或可执行入口别名使用，不再作为
  `modern` 的默认语法。
- 垂直切分阶段不长期维护双默认面；删除 `compat` 不删除 `nz-net` 能力。

## D0-2 机器接口承载（方案 A）

**结论**

机器与库消费者共用同一规范模型和进程内 Zig API：

- `nz catalog --json`：版本化工具目录。
- `nz schema <selector> --json`：单个工具的版本化 schema 与安全元数据。
- `nz doc <selector>`、`nz complete <selector>`、`nz form <selector>`：
  从同一模型派生的人类文档、补全和表单视图。
- `nz run [--output human|json|ndjson] <selector> [tool args...]`：执行并按
  指定契约渲染结果。
- 根包导出 `nz` 模块；调用方不启动 CLI 进程即可读取 catalog/schema 并执行
  工具。`nz-net` 通过 `nz_net.sdk` 暴露假后端、虚拟 I/O 与 golden 断言。

**备选**

1. CLI 子命令 + Zig 库 API（采用）：无守护进程，便於 CLI、测试、Agent 和
   未来 GUI 共享模型。
2. JSON-RPC stdio 服务：适合独立进程消费者，但 M1 尚无会话模型，额外引入
   生命周期问题。
3. 本地 HTTP 服务：跨语言方便，但端口、鉴权、发现和后台进程都超出 M1。

**影响**

- 现代 CLI 在 M1 使用稳定的 `nz.*.v1` JSON envelope。
- M2 会话/取消在同一 API 上扩展流事件，不建立第二套业务模型。

## D0-3 版本、错误与安全元数据（方案 A）

**结论**

- 机器契约使用整数 `schema_version = 1` 与稳定契约名
  `nz.catalog.v1`、`nz.tool.v1`、`nz.result.v1`、`nz.event.v1`、
  `nz.error.v1`。
- 同一主版本内只做向后兼容的字段增加；破坏性变化必须升级契约主版本，
  至少保留一个次版本的弃用窗口并给出迁移字段。
- `nz_net`、`nz_arg` 和根 `nz` 包各自遵循 semver；API 模块名不绑定 CLI
  内部文件布局。
- 每个工具描述固定携带：
  - `effects`：文件读写、网络收发、进程控制、终端等待；
  - `risk`：`low|medium|high|critical`；
  - `target_scopes`：本地、主机、设备、网络；
  - `requires_privileged`；
  - `secrets`：不得进入历史/默认日志的参数键；
  - `data_sensitivity`：`none|metadata|payload|credential`；
  - `cancellation`：`none|immediate|cooperative`；
  - `requires_explicit_enable`。
- 结构化错误固定为：

  ```json
  {
    "schema_version": 1,
    "contract": "nz.error.v1",
    "error": {
      "code": "invalid_arguments",
      "message": "invalid ..."
    }
  }
  ```

- M3 之前只声明秘密字段，不宣称完整秘密生命周期已完成；M3 负责隐藏、
  脱敏、日志和外部接口防绕过。

**备选**

1. 统一版本化 descriptor + envelope（采用）：目录、schema、执行与错误共用
   同一模型。
2. 先做最小字段后续补：启动快，但会立即出现不兼容缺字段。
3. 独立安全 manifest：安全职责分离，但容易与工具模型漂移。

## D0-4 逐工具去向

224 项第一阶段能力逐项记录在
[doc/modern-disposition.md](../../doc/modern-disposition.md)，规范数据源为
[dispositions.json](dispositions.json)，由
`scripts/gen_modern_disposition.py` 生成并校验：

- `keep`（15 项）：进入 `modern` 目录，保留稳定命令名并补齐现代契约。
- `rewrite`（17 项）：进入 `modern` 目录，淘汰旧载体或旧交互面后重做接口；
  工具 `0` 由此改为 `builtins`，不再承接 Tcl、行协议或命令文件。
- `merge`（102 项）：不保留独立 `modern` 入口，能力并入表中指定的统一
  命令、子命令或参数模式；目标命令实现时必须保留对应能力。
- `restricted`（19 项）：即第一阶段 deferred 工具，全部保留为现代受限
  能力，默认隐藏，在 M3 接入显式启用、授权范围和确认后才允许执行；它们
  不是删除项。
- `compat_only`（55 项）：不进入 `modern`；M3 收口后生产面不再提供，行为由
  `v0.1.0` tag 永久保存。
- `remove`（16 项）：`modern` 与 `compat` 均不提供，只存在于 `v0.1.0`
  tag；每个移除项都必须在清单中给出明确原因。

`218` 保留为 information-only 现代入口，只解释第一阶段验证与现代化映射，
不恢复旧测试执行器。没有任何能力被静默删除：每项旧能力必须有且仅有一条
去向，`merge` 必须指向真实目标命令，`remove`/`compat_only` 必须有原因。
本地校验命令为 `python3 scripts/gen_modern_disposition.py --check`。

## D0-5 平台、权限与依赖门槛

- Tier 1：Linux x86_64、macOS arm64；Tier 2：Windows x86_64、FreeBSD x86_64。
- 核心、协议、工具逻辑和默认构建坚持 pure Zig；允许有明确理由的内嵌汇编。
- 便携核心、协议包、会话、安全和工具逻辑不得直接调用 libc 或平台 API；
  平台能力必须收敛到隔离的平台适配层。
- OS 自带平台运行库/ABI 只在平台适配层受控使用：Linux 优先裸 syscall；
  macOS 使用系统 `libSystem`/OS framework；Windows 使用系统 DLL；FreeBSD
  使用裸 syscall 或系统 libc。平台运行库必须列入白名单并纳入最终产物链接
  审计，禁止出现第三方动态库或运行时加载器。
- M1-M4 保持零第三方运行时依赖；测试使用标准库假后端与注入式 I/O。
- M5 每个现代协议先写依赖决策：纯 Zig、平台设施或暂缓。第三方外部依赖
  只有在能够完全静态嵌入产物、且不引入未经批准的动态依赖时才可进入审批；
  第三方动态依赖直接排除，不进入候选。TLS、QUIC、DNSSEC 等不得在未批准
  依赖前偷渡外部库。
- macOS 当前通过 `link_libc` 使用系统 `libSystem` 属于受控平台运行库；
  Linux 继续优先裸 syscall。最终产物审计必须确认没有第三方 `.so`/
  `.dylib`/`.dll` 或运行时加载器。

## 退出条件

- [x] 第一阶段 tag 与基线提交已登记。
- [x] 默认面、兼容 profile、机器接口承载与删除时点已决定。
- [x] 版本、错误 envelope、弃用规则和安全元数据字段已定义。
- [x] 224 项能力有逐项去向表和可执行覆盖校验。
- [x] Tier 1/Tier 2、权限路径和密码学依赖门槛已定义。
- [x] M1 spec、代表场景与验收命令已冻结。
