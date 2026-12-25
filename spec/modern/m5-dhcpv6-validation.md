# M5 单元 2：DHCPv6 角色化语义校验

## 状态

- 状态：implemented（本地全量质量门通过，待提交）
- 前置：M5 单元 1 DHCPv6 线格式/CLI（`cbfa12c`）已完成
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 范围：RFC 9915 §16 消息准入、§21 选项语义、§19.1.2 Relay hop-count
  与 Relay Message 内层消息校验

## 标准基线

- RFC 9915 / STD 102（2026-01），取代 RFC 8415。
- 角色表示接收方：`client`、`server`、`relay`。
- 关键规则：
  - §16.2-§16.14：不同角色必须丢弃的消息类型与必需/禁止选项；
  - §16.1：Advertise/Reply 的 transaction-id 关联；
  - §16.3/§16.4/§16.6/§16.8/§16.9/§16.10/§16.11：DUID 匹配；
  - §16.11：Reconfigure 必须包含 Authentication 选项且通过单播接收；
  - §21.7：ORO 禁止请求的 option code 列表；
  - §21.4/§21.6/§21.21/§21.22：IA_NA/IAADDR/IA_PD/IAPREFIX 作用域与
    T1/T2、preferred/valid lifetime 语义；
  - §21.18/§21.19：Interface-Id 仅 Relay 消息，Reconfigure Message 仅
    Reconfigure 消息；
  - §21.5/§21.12/§21.13：IA_TA、Server Unicast、UseMulticast 已废弃；
  - §19.1.2：Relay-forward `hop-count >= HOP_COUNT_LIMIT(8)` 时丢弃。
- 校验器不验证 Authentication/RKAP 的密码学内容；只检查 Reconfigure 是否
  携带 Authentication 选项。调用方必须另行完成认证验证。
- 单播/组播来源、原始请求是否包含 Client Identifier 等传输/会话上下文无法
  从单条消息推导，由调用方通过 `Options` 显式提供；未提供时不猜测。

## 目标

1. 在 `nz_net.pkt.dhcp6_validation` 提供独立于线格式解码的角色化语义校验。
2. 一次校验收集多个结构化问题，区分消息级 `error` 与选项级 `warning`。
3. 对 Relay-forward 的 Relay Message 递归校验内层消息，并限制递归深度。
4. 通过 `nz proto dhcp6 validate` 暴露人类输出、`nz.dhcp6.v1` JSON 和稳定
   退出码。
5. 对未知选项保持前向兼容；不因未知选项丢弃消息。

## 方案决策

### 备选

1. 把角色规则塞进 `pkt.dhcp6.decode`：会让线格式解析依赖接收角色和会话
   上下文，抓包分析无法先保留原始消息。
2. 只返回第一个错误：无法一次展示消息中的全部语义问题，也不利于 CLI/测试。
3. **独立 `dhcp6_validation` 模块收集结构化问题（采用）**：线格式解码保持
   无角色、可分析；校验器按角色和调用方上下文输出问题列表。

### 关键取舍

- `ValidationResult.valid()` 只表示没有 `error`；`warning` 不使消息无效。
- 问题列表有上限：默认 64，库上限 1024；超过后继续统计 `error_count`/
  `warning_count` 并设置 `truncated=true`，不会因截断把有错消息误报为有效。
- 未知选项不参与已知选项作用域/重复检查，保持前向兼容。
- 重复 IAID 按 IA_NA/IA_PD 类型分别检查；Vendor Class/Vendor-specific
  Information 按 Enterprise Number 检查重复。
- 校验器不修改输入，不分配消息副本；问题数组由调用方 `deinit`。

## 角色与消息矩阵

| 接收角色 | 允许的顶层消息 |
|---|---|
| `client` | Advertise、Reply、Reconfigure |
| `server` | Solicit、Request、Confirm、Renew、Rebind、Decline、Release、Information-request、Relay-forward |
| `relay` | 客户端发起的消息、Relay-forward、Relay-reply；未知消息类型按 §19.1 允许转发 |

客户端/服务端收到未知消息类型时产生 `unknown_message_type` error；已知但不属于
该角色的消息产生 `message_not_allowed` error。

## 语义规则

### 必需与禁止选项

- Solicit（server）：必需 Client ID、ORO；禁止 Server ID。
- Request（server）：必需 Client ID、Server ID、ORO；Server ID 可按期望 DUID
  匹配。
- Confirm（server）：必需 Client ID；禁止 Server ID。
- Renew（server）：必需 Client ID、Server ID、ORO；Server ID 可按期望 DUID
  匹配。
- Rebind（server）：必需 Client ID、ORO；禁止 Server ID。
- Decline/Release（server）：必需 Client ID、Server ID；Server ID 可按期望
  DUID 匹配。
- Information-request（server）：必需 ORO；禁止 IA_NA、IA_PD、IA_TA；
  Server ID 存在时可按期望 DUID 匹配。
- Advertise（client）：必需 Server ID、Client ID；Client ID 可按期望 DUID
  匹配，transaction-id 可按期望值匹配。
- Reply（client）：必需 Server ID；Client ID 由 `client_id_expected` 上下文
  决定必需/禁止；存在时可按期望 DUID 匹配，transaction-id 可按期望值匹配。
- Reconfigure（client）：必需 Server ID、Client ID、Reconfigure Message、
  Authentication；Client ID 可按期望 DUID 匹配；`received_unicast=false` 时
  产生 error。
- Relay-forward（server/relay）：必需 Relay Message；relay 角色检查
  `hop_count >= 8`。
- Relay-reply（relay）：必需 Relay Message。

### 作用域与重复

- IAADDR 只能位于 IA_NA；IAPREFIX 只能位于 IA_PD。
- IA_NA/IA_PD 只能位于顶层；Relay Message/Interface-Id 只能位于 Relay 消息；
  Reconfigure Message 只能位于 Reconfigure；ORO、Client/Server ID、时间/偏好
  等已知顶层选项不得嵌套。
- 单例已知选项在同一选项列表中出现多次产生 `duplicate_singleton` error。
- IA_NA/IA_PD 同类型重复 IAID 产生 `duplicate_iaid` error。
- Vendor Class/Vendor-specific Information 重复 Enterprise Number 产生
  `duplicate_enterprise` error。
- ORO 请求 §21.7 禁止的 option code 时产生 `oro_forbidden_code` error。
- IA_TA、Server Unicast、UseMulticast 产生 `obsolete_*` warning。
- IA_NA/IA_PD `T1 > T2` 且两者非零、IAADDR/IAPREFIX
  `preferred > valid` 产生 warning，表示接收方应丢弃对应 IA/地址/前缀。

### Relay 内层

- `server` 角色收到 Relay-forward 时，解码 Relay Message 并按 `server` 角色
  递归校验内层消息；内层问题带 `depth=1`。
- 递归深度上限 8；超过时产生 `relay_nesting_limit` error。
- `relay` 角色只检查外层 Relay-forward/Relay-reply 和 hop-count，不替服务端
  解释内层消息。

## 模块与 API

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/dhcp6_validation.zig` | 角色矩阵、选项语义、问题收集、格式化与测试 |
| `lib/nz_net/src/pkt.zig` | 导出 `nz_net.pkt.dhcp6_validation` |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.dhcp6_validation`、角色与结果类型 |
| `src/cli/proto_dhcp6.zig` | `validate` 子命令、JSON 问题列表与退出码 |

公开类型/函数：

- `Role`、`Severity`、`Options`、`Detail`、`Issue`、`ValidationResult`；
- `validate`、`validateBytes`、`formatResult`、`issueCode`、`issueMessage`、
  `primaryOptionCode`；
- `hop_count_limit`、`max_relay_depth`、`max_issues_limit`。

## CLI 与机器契约

```text
nz proto dhcp6 validate --input FILE --role client|server|relay [options]
```

上下文选项：

- `--client-duid HEX`、`--server-duid HEX`：期望 DUID；
- `--transaction-id HEX`：期望 24 位 transaction-id；
- `--client-id-expected true|false`：Reply 的 Client-ID 上下文；
- `--received-unicast true|false`：Reconfigure 的传输上下文；
- `--json`：输出 `nz.dhcp6.v1` 的 `action="validate"` 对象。

退出码：

- `0`：校验完成且没有 error（warning 允许）；
- `1`：校验完成但存在 error，或输入线格式/IO 失败；
- `2`：参数错误。

JSON `data` 包含 `action`、`input`、`role`、`valid`、`error_count`、
`warning_count`、`truncated`、`message_type` 与 `issues`。每条 issue 包含
`severity`、`code`、`depth`、`message` 和该问题对应的结构化字段。

## 验收测试

库层：

- `dhcp6_validation_role_message_matrix`
- `dhcp6_validation_required_forbidden_duid_and_transaction`
- `dhcp6_validation_scope_duplicates_oro_and_semantics`
- `dhcp6_validation_relay_inner_message_and_hop_limit`
- `dhcp6_validation_deterministic_mutation_fuzz`

SDK：

- `m5_nz_net_sdk_dhcp6_validation`

CLI：

- `m5_cli_proto_dhcp6_validate_json_and_exit_codes`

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

- 不验证 Authentication/RKAP 密钥、MAC、重放或证书；只检查选项存在性。
- 客户端状态机、重传调度与 M4 回放闭环由
  [m5-dhcpv6-machine.md](m5-dhcpv6-machine.md) 实现；本模块仍不实现服务端
  租约策略、Relay 状态机、速率限制或实际收发。
- 不根据 IP/UDP 来源判断单播/组播；由调用方提供 `received_unicast`。
- 不覆盖 RFC 9915 之外的 IANA Option Details 全表、Leasequery 例外或
  厂商私有选项语义；未知选项保留并跳过已知规则。
- 不把 warning 当作消息丢弃；调用方按 RFC 语义决定忽略/丢弃对应 IA 或
  地址/前缀。

## 退出条件

- [x] 角色矩阵、必需/禁止选项、DUID/事务号匹配与上下文规则有测试。
- [x] 作用域、重复、ORO、IA 语义、废弃项和 Relay 内层规则有测试。
- [x] CLI、JSON 契约、退出码和 SDK 入口已接通。
- [x] 确定性变异 fuzz 与全量质量门通过。
