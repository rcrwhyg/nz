# M2：运行时、会话与资源模型

## 状态

- 状态：implemented（已提交并推送 `90485c2`；M3 收口后移除 compat profile）
- 前置：M0/M1 已提交并推送

## 目标

1. 把运行、stdin、stdout、stderr、暂停、恢复、取消、超时、前后台和会话
   历史定义成进程内正式对象，CLI、库和未来 native UI 共用。
2. `modern` 的 `nz run` 通过会话运行时执行，不再使用命令文件或二次拉起
   `kill`；工具 0 兼容路径只保留在 `compat` profile。
3. 事件队列、输入队列、输出总量和并发会话都有硬上限；背压策略必须显式，
   丢弃和阻塞次数必须可观测。
4. 秘密参数只保存在会话私有状态；展示命令、历史、结构化错误和默认日志
   统一脱敏，不写出临时命令文件。
5. 会话是协作式、可注入步骤的确定性状态机：测试可控制时间、输入、队列
   消费与调度顺序，不依赖真实网卡、真实睡眠或子进程。

## 核心模型

- `SessionId`：单次 manager 内单调递增。
- `SessionState`：`running`、`paused`、`waiting_input`、`waiting_output`、
  `completed`、`failed`、`cancelled`、`timed_out`。
- `RunMode`：`foreground` 由调用方持循环推进；`background` 表示对象可留在
  manager 中跨 API 调用推进，不创建 OS 后台进程。
- `EventKind`：`started`、`output`、`stderr`、`paused`、`resumed`、
  `completed`、`failed`、`cancelled`、`timed_out`。
- `Metrics`：接收事件/字节、输出总字节、丢弃事件/字节、背压阻塞次数、
  当前队列事件/字节、已入队输入字节。
- `Job`：由上下文、`step` 回调和 `deinit` 回调组成。一次 `step` 只消费一个
  量子并返回 `yielded`、`waiting_input`、`waiting_output`、`completed` 或
  `failed`；运行时负责状态转移、队列和最终清理。
- `Manager`：拥有会话、逻辑时钟 `now_ms`、并发/历史/资源上限。`deinit` 停止
  所有未结束任务并释放队列、秘密、参数和 job。

## 背压与资源上限

默认限制：

| 项 | 默认值 |
|---|---:|
| 会话记录上限 | 64 |
| 同时活动会话上限 | 8 |
| 事件队列容量 | 64 条 |
| 事件队列字节 | 262144 |
| 输入排队字节 | 262144 |
| 单会话输出总字节 | 4194304 |

- 每个会话在 `StartOptions` 可覆盖队列和输出上限。
- `drop_policy = block`：队列满时 `emit` 返回 `blocked`，job 返回
  `waiting_output`；消费端取出事件后再推进。
- `drop_policy = drop_oldest`：淘汰队首旧事件并累计丢弃指标。
- `drop_policy = drop_newest`：保留队列，丢弃新事件并累计丢弃指标。
- 单个事件大于队列字节上限时按 `drop_newest` 丢弃，不得永久阻塞。
- 状态/终态事件强制入队：必要时淘汰最旧输出事件，保证暂停、取消、失败
  和完成始终可观察。
- 超过输出总字节上限后丢弃后续输出并累计指标；超过输入/会话上限返回
  结构化错误。

## 输入、控制与时间

- `sendInput(id, bytes, close)` 写入有界 stdin 队列；空队列未关闭时 `read`
  返回 `null`（would block），关闭且排空后返回 `0`（EOF）。
- `pause(id)` 从活动状态转入 `paused`；`resume(id)` 转回 `running`。
- `cancel(id, reason)` 进入终态、调用 job `deinit`、排空并释放句柄；不杀
  OS 子进程，因为 M2 会话不依赖子进程承载。
- `advanceTime(ms)` 推进注入逻辑时钟；活动或暂停会话越过 `timeout_ms`
  期限即转 `timed_out`。测试无需真实 sleep。
- 会话终态后不再运行 `step`；所有回调与队列内存由 manager allocator
  统一释放。

## 事件与历史契约

- 会话事件使用 `nz.event.v1`，`type = "session_event"`，包含：
  `schema_version`、`contract`、`type`、`event`、`session_id`、`seq`、
  `stream`、`text`、`exit_code`、`metrics`。
- 历史使用 `nz.history.v1`，每条包含：会话 ID、工具 ID/名、模式、状态、
  开始/结束逻辑时间、退出码、脱敏后的参数列表与指标。历史不提供原始
  参数访问器。
- 命令行事件输出按 NDJSON 一行一个事件；CLI `run` 保留 `--output
  human|json|ndjson` 的 M1 单次结果格式。

## 秘密隔离

- `SecretRule` 标注长名、可选短键和是否消费值。manager 在启动时生成
  脱敏 argv、收集私有秘密值；原始 argv 仅在 job 自己生命周期内存在。
- 展示命令、`started` 事件、`history` 和参数查询只使用脱敏值
  `<redacted>`。
- `stderr`、失败事件和结构化错误在入队前按完整秘密值替换；工具成功
  stdout 不做破坏性改写。
- `deinit` 释放秘密值；管理器不把它们写入 PID 文件、命令邮箱或默认日志。

## CLI 接线

- `nz run [--output human|json|ndjson] [--timeout-ms N]
  [--drop-policy block|drop-oldest|drop-newest] [--queue-events N]
  [--queue-bytes N] [--max-output-bytes N] <selector> [args...]`
  通过 `session_protocol.startTool` 创建会话并推进到终态。
- 适配层先提交结果事件并返回 `yielded`，消费端排空队列后再推进到终态；
  因而即使 `--queue-events 1 --drop-policy block`，结果事件也不会被终态
  控制事件挤掉。
- `compat` profile 继续使用第一阶段工具 0 协议；现代默认路径不读取或删除
  命令文件，不调用 `kill`/`taskkill`。
- M3 收口后 `compat` profile 已从生产面移除；本 spec 的 compat 描述属于
  M2 历史范围，旧工具 0 路径只在 `v0.1.0` tag 保存。
- 当前进程不提供常驻 daemon；未来 UI/Agent 在同一进程内持有 manager，
  以 `start`/`step`/`pause`/`resume`/`cancel`/事件队列驱动长时会话。

## 落地

- `src/cli/session.zig`：会话状态机、协作式 `Job`/`Driver`、事件环、
  stdin 队列、逻辑时钟、资源限制、指标、脱敏及 `Manager` 生命周期。
- `src/cli/session_protocol.zig`：M1 API 与 M2 会话适配、秘密规则映射、
  `nz.event.v1` 事件与 `nz.history.v1` 历史渲染。
- `src/cli/app.zig`：`nz run` 选项解析、会话推进、流事件呈现与退出码；
  `compat` 分支保持原样。
- `src/cli/contract.zig`：新增稳定历史契约 `nz.history.v1`。

## 验收命令

```bash
zig build test
zig build test -Denable-deferred-tools=true
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
python3 scripts/audit_structure.py --check
python3 scripts/audit_alignment.py --check
pre-commit run --all-files
```

## 验收

- [x] `m2_session_lifecycle_and_background_history`
- [x] `m2_stream_pause_resume_cancel`
- [x] `m2_stdin_stream_backpressure`
- [x] `m2_timeout_deterministic`
- [x] `m2_drop_policies_observable`
- [x] `m2_resource_limits_enforced`
- [x] `m2_secret_redaction_history_errors`
- [x] `m2_cli_run_uses_session_without_files`
- [x] `m2_session_event_and_history_contracts`
- [x] `m2_representative_sniff_stream_flow`

## 代表场景

长时抓包/解析会话由预置帧流 job 驱动：启动后逐个产生输出事件，消费端
中途暂停、恢复，再在下一批帧前取消；管理器释放 job 与队列且无子进程、
无临时命令文件。秘密错误注入验证展示、历史和错误中只出现
`<redacted>`。同一 manager API 由库测试和 `nz run` 共用。

## 非范围

- 授权范围、dry-run、危险确认和审计回执属于 M3。
- PCAP/PCAPNG 导入、故障注入网络实验室属于 M4。
- native TUI/GUI 交互属于 M6。
