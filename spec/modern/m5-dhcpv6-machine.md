# M5 单元 3：DHCPv6 sans-I/O 状态机、重传调度与 M4 回放闭环

## 状态

- 状态：implemented（本地全量质量门通过，待提交）
- 前置：M5 DHCPv6 线格式（`cbfa12c`）与角色化语义校验（`1ebcb31`）已完成
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取系统时钟
- 范围：客户端发起交换的 sans-I/O 状态机、RFC 9915 §15 确定性重传调度，
  以及 M4 `lab.analyze`/`lab.replay` 的 DHCPv6 事务分析和逐帧字段

## 标准基线

- RFC 9915 §15：`RT = IRT + RAND*IRT`，后续
  `RT = 2*RTprev + RAND*RTprev`，`RAND` 在 `-0.1..+0.1`；
  `MRT` 上限按 `MRT + RAND*MRT` 截断，`MRC`/`MRD` 任一到达即失败。
- RFC 9915 §7.6 表 1：
  - Solicit：IRT=1s、MRT=3600s、MRC=0、MRD=0、首次延迟 0..1s；
  - Request：IRT=1s、MRT=30s、MRC=10；
  - Information-request：IRT=1s、MRT=3600s、首次延迟 0..1s；
  - Confirm：IRT=1s、MRT=4s、MRD=10s、首次延迟 0..1s；
  - Renew/Rebind：IRT=10s、MRT=600s；
  - Release/Decline：IRT=1s、MRC=4。
- RFC 9915 §18.2.1：Solicit 首次 RT 严格大于 IRT；收集 Advertise，收到
  Preference=255 时立即发起 Request；否则在首个 RT 到期且已有 Advertise 时
  发起 Request；支持 Rapid Commit 的 Reply 快速完成。
- RFC 9915 §18.2.2：Request 生成新 transaction-id、携带 Server Identifier、
  Client Identifier、Elapsed Time、IA 和 ORO。
- RFC 9915 §15：重传时更新 Elapsed Time；状态机每次构建新报文而不保留过期
  时间戳。
- 本模块不实现 `RAND` 的密码学随机性；调用方提供 `random_seed`，使用确定性
  SplitMix64 产生调度随机数，便于离线测试与回放。

## 状态机范围

支持客户端发起交换：

| `Exchange` | 状态序列 |
|---|---|
| `address` | Soliciting → Requesting → Complete（可选 Rapid Commit 直接完成） |
| `information_request` | Information-requesting → Complete |
| `confirm` | Confirming → Complete |
| `renew` | Renewing → Complete |
| `rebind` | Rebinding → Complete |
| `release` | Releasing → Complete |
| `decline` | Declining → Complete |

`State` 还包含 `idle` 与 `failed`。状态机不维护地址池或租约数据库；服务端
响应策略、Relay 状态机、Reconfigure 客户端处理和认证/RKAP 验证不在本单元范围。

### API 与所有权

`nz_net.pkt.dhcp6_machine` 公开：

- `Exchange`、`State`、`FailureReason`、`RetransmissionParams`；
- `Retransmission`：`init`、`onDeadline`、`stop`、`rtMs`、
  `transmissionsCount`、`nextDeadlineMs`；
- `Config`、`Client`、`SendAction`、`Action`；
- `Client.init`、`start`、`poll`、`receive`、`deinit`、`currentState`、
  `transactionId`、`nextDeadlineMs`、`lastStatusCode`。

`SendAction.message` 借用状态机内部缓冲，在下一次 `poll`/`receive`/`deinit`
前有效。`Config` 中的 DUID、IA option 和 ORO 切片借用调用方内存；状态机在
收到 Advertise 时复制所需 Server DUID，并在 `deinit` 释放。

### 发送与接收流程

1. `Client.start(now_ms)` 选择事务 ID、初始化当前阶段调度器，并调用
   `poll(now_ms)`；若初始延迟未到则返回 `.none`。
2. 调用方在 `poll` 返回 `.send` 时发送 `message`，在下一次
   `next_deadline_ms` 再调用 `poll`。
3. `poll` 到期时计算新的 RT 并重传当前消息；若处于 soliciting 且已缓存有效
   Advertise，则转为 Request，而不是继续重传 Solicit。
4. `receive(now_ms, bytes)` 先做线格式解码和角色化校验；角色/事务号/DUID
   不符的输入返回 `.ignored`，不改变当前事务状态或重传截止时间。
5. 收到有效 Reply 后记录顶层 Status Code（缺省为 Success）并进入
   `complete`；`Release`/`Decline` 的 NoBinding Reply 也按完成处理，由调用方
   解释状态码。
6. Rapid Commit 的 Solicit 在 Request 期间仍可接受匹配原始 Solicit
   transaction-id 的 Rapid Commit Reply；其他 Advertise/Reply 按状态忽略。

## 重传调度细节

- `max_delay_ms` 使用确定性随机数产生首次发送延迟，Solicit/Info-request 默认
  0..1000ms；Request 无初始延迟。
- 首次发送 RT 使用 `IRT ± 10%`；Solicit 强制随机因子严格大于 0。
- 后续 RT 使用 `2*RTprev ± 10%`，超过 `MRT` 时改为 `MRT ± 10%`。
- `MRC` 到期语义：已发送 `MRC` 次后继续等待最后一次 RT；下一次超时判为
  `retransmission-count-exhausted`。
- `MRD` 到期语义：下一次截止时间取 `now + RT` 与
  `first_tx + MRD` 的较小值；到期时判为 `max-duration-exhausted`。
- 所有时间运算使用毫秒并做饱和加法，不读取墙钟；同一 seed、输入和调用序列
  产生相同 RT、截止时间和报文。

## M4 回放分析闭环

### 分析

- `lab.analyze` 识别 IPv6/UDP 源或目的端口 546/547 的 DHCPv6 消息；
  IPv4/UDP 和非 546/547 报文不按 DHCPv6 分析。
- 识别客户端发起消息（1/3/4/5/6/8/9/11）、服务端响应
  （2/7/10）和 Relay 消息（12/13）；未知消息类型计为 invalid。
- 按 `(transaction_id, client IPv6)` 聚合 `Dhcp6ExchangeSummary`：
  - 请求/响应类型、客户端/服务端消息数、总消息数；
  - 有效/无效消息数；
  - 同一客户端消息类型重复出现的次数计为 `retransmissions`；
  - `saw_advertise`、`saw_reply`、`rapid_commit`、`status_code`；
  - 首/末帧号、首/末纳秒时间戳和可观察的 Server IPv6。
- 每条消息按推断的接收角色复用 `dhcp6_validation`：客户端发起消息按
  `server` 校验，服务端响应按 `client` 校验，Relay 包装按 `relay` 校验。
- 新增指标：`dhcp6_messages`、`dhcp6_valid_messages`、
  `dhcp6_invalid_messages`、`dhcp6_relay_messages`、`dhcp6_exchange_count`、
  `dhcp6_retransmissions`。
- 事务数量受 `Limits.max_dhcp6_exchanges` 限制，默认 1024；超限返回
  `InvalidParameter`。

### 回放

- `lab.timeline` 为 DHCPv6 帧补充 `Dhcp6FrameSummary`：消息类型、
  transaction-id（Relay 为 null）、角色化校验是否通过、error/warning 数。
- 同时填充 UDP source/destination port 与 `payload_length`，不改变已有 TCP
  字段。
- `nz lab replay` 的 JSON/NDJSON 增加 `dhcp6` 对象（非 DHCPv6 帧为 null）；
  人类输出显示消息类型、xid 与 valid 状态。

## 机器契约增量

- `nz.lab.analysis.v1` 新增 `dhcp6_*` 指标与 `dhcp6_exchanges` 数组；
  原字段保持兼容。
- `nz.lab.replay.v1` 帧对象新增 `dhcp6` 字段；非 DHCPv6 帧为 `null`。
- DHCPv6 客户端状态机通过 `nz_net.sdk.protocol.dhcp6_machine` 暴露，不新增
  CLI 子命令；M4 通过 `nz lab analyze|replay` 完成分析回放闭环。

## 验收测试

库/状态机：

- `dhcp6_retransmission_schedule_backoff_and_limits`
- `dhcp6_client_solicit_request_retransmission_and_validation`
- `dhcp6_client_rapid_commit_preference_and_information_request`
- `dhcp6_client_one_step_exchanges_and_invalid_configuration`
- `dhcp6_retransmission_schedule_is_deterministic`
- `m5_nz_net_sdk_dhcp6_machine`

M4 与 CLI：

- `m4_dhcp6_analysis_exchanges_retransmissions_and_replay_fields`
- `m5_cli_lab_dhcp6_analyze_and_replay`

## 验收命令

```sh
pre-commit run --all-files
zig build test
zig build test -Denable-deferred-tools=true
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
zig build -Dtarget=x86_64-linux-gnu
zig fmt --check src lib build.zig build.zig.zon
python3 scripts/audit_structure.py --check
python3 scripts/audit_alignment.py --check
```

## 非范围

- 不实现服务端租约分配策略、地址池、持久租约、Relay 状态机、Reconfigure
  客户端响应、速率限制器或真实 UDP 收发。
- 不验证 Authentication/RKAP；M4 只做结构/角色/语义校验。
- 不把状态机随机数用于密码学用途；真实客户端必须注入高熵随机种子或替换
  调度随机源。
- M4 不对 Relay Message 内的嵌套客户端事务建立独立 exchange；Relay 包装
  计入 `dhcp6_relay_messages` 并校验外层角色语义。

## 退出条件

- [x] RFC 9915 §15 重传算法、MRC/MRD/MRT 与初始延迟有确定性测试。
- [x] 客户端 Solicit/Advertise/Request/Reply、Rapid Commit、Preference=255、
      Information-request 与单步交换有状态机测试。
- [x] M4 `lab.analyze` 输出 DHCPv6 事务/重传/无效消息摘要。
- [x] M4 `lab.replay` JSON/NDJSON/人类输出包含逐帧 DHCPv6 字段。
- [x] SDK 与 CLI 端到端测试及全量质量门通过。
