# M5 单元 1：DHCPv6 线格式编解码与 CLI

## 状态

- 状态：implemented（M5 首个协议单元；已提交 `cbfa12c`）
- 前置：M0-M4 已提交并推送；第一阶段能力封存于不可变 tag `v0.1.0`
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 范围：DHCPv6 报文线格式、已知基础选项解码、资源限额、SDK 与
  `nz proto dhcp6 parse|build`；角色化语义校验见
  [m5-dhcpv6-validation.md](m5-dhcpv6-validation.md)，客户端状态机与 M4
  回放闭环见 [m5-dhcpv6-machine.md](m5-dhcpv6-machine.md)

## 标准基线

- 现行标准：RFC 9915 / STD 102（2026-01），Obsoletes RFC 8415。
- RFC 8415 只作为历史基线，不用于恢复已被 RFC 9915 移除的线格式能力。
- RFC 9915 明确废弃：
  - IA_TA option 4；
  - Server Unicast option 12；
  - UseMulticast status code 5。
- 解码保留 option 4/12 和 status 5 的原始值，供旧抓包分析识别；JSON 标记
  `obsolete=true`，不提供 typed 编码器或协议状态语义。
- 关键格式依据 RFC 9915 §7.1/§7.2（地址与端口）、§8（客户端/服务端头）、
  §9（Relay 头）、§11（DUID）与 §21（选项）：
  - UDP 客户端端口 546，服务端/中继端口 547；
  - `All_DHCP_Relay_Agents_and_Servers` 为 `ff02::1:2`；
  - 客户端/服务端固定头 4 字节：`msg-type(1)` + `transaction-id(3)`；
  - Relay 固定头 34 字节：`msg-type(1)` + `hop-count(1)` +
    `link-address(16)` + `peer-address(16)`；
  - option 为无填充 TLV：`code(2)` + `length(2)` + `data(length)`。
- 为保持与现代抓包分析一致，未知消息类型和未知 option 原样保留，不因未来扩展
  或厂商选项而拒绝整条消息；`msg-type=0` 和 option code 0 作为保留值拒绝。
- `SOL_MAX_RT`/`INF_MAX_RT` 在线上只校验 4 字节长度。RFC 9915 要求接收端忽略
  小于 60 或大于 86400 的值，因此解码器保留该值，不把整条消息判为坏包。

## 目标

1. 在 `nz_net` 内提供可直接嵌入的 DHCPv6 sans-I/O 编解码 API，不复制 IPv6
   地址实现。
2. 解码客户端/服务端与 Relay-forward/Relay-reply 两类消息，检查固定头、
   TLV 边界、已知嵌套结构、UTF-8 状态文本与资源上限。
3. 提供 DUID、IA_NA/IA_PD、IAADDR、IAPREFIX、ORO、Status 与时间选项的类型化
   编解码入口，同时保留原始 option 以支持未知和旧式选项。
4. 提供 `nz proto dhcp6 parse` 与 `nz proto dhcp6 build`，支持人类输出和稳定
   `nz.dhcp6.v1` JSON。
5. 对截断、非法长度、非法嵌套、超额选项和过深 Relay 嵌套失败关闭；提供确定
   性变异 fuzz 测试。

## 方案决策

### 备选

1. 复用 `pkt.dhcp` 的 DHCPv4 实现扩展：二者报文布局、选项编码、IPv6 地址与
   中继结构均不同，强行共用会引入大量分支和错误语义。
2. 依赖外部 DHCPv6 解析库或调用 tshark：违背 pure Zig/零动态依赖边界，且
   CLI 与 SDK 无法共享同一确定性实现。
3. **在 `nz_net.pkt.dhcp6` 建立独立 sans-I/O 编解码层，CLI 只做 I/O 与契约
   适配（采用）**：端口、消息、DUID、IA、状态、限额和错误全部归库层；
   tshark 只用于本机交叉验证。

### 关键取舍

- `DecodedPacket`、`DecodedIa`、`IaAddress`、`IaPrefix` 的选项切片借用原始输入；
  解码方必须保持输入存活，`deinit` 只释放选项数组。
- `encode`/`encodeDuid`/`encodeIaPayload` 等返回调用方拥有的分配，失败返回
  `nz_net.err.Error`，长度为 0 或语义非法时返回 `InvalidParameter`。
- 解码不静默截断、不跳过坏 TLV；结构错误 map 为 CLI `invalid_dhcp6`。
- 重复 option 按 RFC 语义保留为独立条目，不在通用线格式层合并；消息角色相关
  校验由后续状态机处理。
- 未知 option 的 `data` 原样保留；CLI JSON 同时给 `code`、`name`、`length`、
  `obsolete`、`raw_hex` 与 `decoded`（不支持类型时为 `null`）。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/dhcp6.zig` | DHCPv6 报文、选项、DUID、IA 编解码、校验、限额与文本格式 |
| `lib/nz_net/src/pkt.zig` | 导出 `nz_net.pkt.dhcp6` 并进入包聚合测试 |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.dhcp6`、`Dhcp6Message`、`Dhcp6Duid` |
| `src/cli/proto.zig` | `nz proto <protocol>` 路由与帮助 |
| `src/cli/proto_dhcp6.zig` | `parse`/`build` 子命令、参数 schema、JSON 与错误映射 |
| `src/cli/contract.zig` | `dhcp6_contract = "nz.dhcp6.v1"` |
| `src/cli/app.zig` | 注册 `proto` 子命令并覆盖端到端 CLI 测试 |

依赖方向：`nz proto dhcp6` → `nz_net.pkt.dhcp6` → `nz_net.net.ip`；库层不
依赖 CLI、平台层、套接字或时钟。

## 线格式契约

### 消息

- 客户端/服务端头固定 4 字节；24 位 transaction-id 按大端数值保存，范围
  `0..0xFFFFFF`。
- Relay 头固定 34 字节；Relay-forward/Relay-reply 必须包含 Relay Message
  option 9，嵌套内容递归按完整 DHCPv6 消息校验。
- 支持 RFC 9915 已定义消息类型 1-13；其他非零类型存为 `.other`，保留原始
  数值。客户端/服务端消息不能用 Relay 类型；Relay 消息不能用其他类型。
- 单条消息上限 65,535 字节，与 UDP 最大载荷约束一致。

### DUID

- 支持类型 1 DUID-LLT、2 DUID-EN、3 DUID-LL、4 DUID-UUID；未知类型存为
  `.raw`。
- RFC 9915 §11.1 要求类型码之后的标识部分为 1-128 字节，因此完整 DUID 为
  3-130 字节。
- 各 typed 编码器的边界由固定字段推导：
  - DUID-LLT 地址 1-122 字节；
  - DUID-EN identifier 1-124 字节；
  - DUID-LL 地址 1-126 字节；
  - DUID-UUID 固定 16 字节；
  - 未知类型 raw data 1-128 字节。

### 选项

- IA_NA（3）和 IA_PD（25）：`IAID(4)` + `T1(4)` + `T2(4)` + 嵌套 option。
- IAADDR（5）：IPv6 地址 + preferred lifetime + valid lifetime + 嵌套 option，
  固定部分 24 字节。
- IAPREFIX（26）：preferred lifetime + valid lifetime + prefix length +
  IPv6 prefix + 嵌套 option，固定部分 25 字节；prefix length 必须不超过 128。
- ORO（6）必须为偶数长度，按大端 `u16` 列表解码。
- Status Code（13）为 `status(2)` + UTF-8 message；非法 UTF-8 拒绝。
- Preference（7）固定 1 字节；Elapsed Time（8）固定 2 字节。
- Rapid Commit（14）、Reconfigure Accept（20）必须为 0 字节。
- User Class（15）、Vendor Class（16）检查长度前缀项边界；Vendor Class 还要求
  至少 4 字节 Enterprise Number。
- Vendor-specific Information（17）检查 Enterprise Number 与子 TLV 边界。
- Authentication（11）至少 11 字节，只做结构解码，不验证认证算法或密钥。
- Reconfigure Message（19）固定 1 字节，值为 5、6 或 11。
- Information Refresh Time（32）、SOL_MAX_RT（82）、INF_MAX_RT（83）固定 4
  字节；后两者越界值保留，交由协议消费方忽略。
- Interface-Id（18）为不透明字节；Relay Message（9）递归校验消息结构。
- IA_TA（4）、Server Unicast（12）允许旧抓包出现并标记 obsolete；
  UseMulticast status 5 同样标记 obsolete。

### 资源限额

`dhcp6.Limits` 默认值：

| 限额 | 默认值 | 行为 |
|---|---:|---|
| 单条消息字节 | 65,535 | 编解码拒绝超限 |
| 选项总数 | 512 | 顶层与嵌套选项共享预算，拒绝超限 |
| Relay 嵌套深度 | 8 | 编解码与 JSON 递归均拒绝更深嵌套 |
| DUID 线长度 | 3-130 | 编解码拒绝越界 |

所有超限路径返回 `InvalidParameter`；CLI 输入文件读取同样以 65,535 字节为
硬上限，不产生部分输出。

## SDK 与 CLI

### 库 API

`lib/nz_net/src/pkt/dhcp6.zig` 公开：

- 类型与常量：`MessageType`、`option_code`、`status_code`、`Limits`、`Option`、
  `Kind`、`DecodedPacket`、`MessageInput`、`Duid`、`DecodedIa`、`IaAddress`、
  `IaPrefix`、`Status`；
- 消息编解码：`decode`、`encode`、`encodeOptions`、`validateOptions`；
- DUID：`decodeDuid`、`encodeDuid`、`duidTypeName`；
- IA/选项：`decodeIa`、`encodeIaPayload`、`decodeIaAddress`、
  `encodeIaAddressPayload`、`decodeIaPrefix`、`encodeIaPrefixPayload`、
  `decodeOro`、`encodeOro`、`decodeStatus`、`encodeStatus`；
- 展示：`formatPacket`、`formatDecodedPacket`、`optionName`、`statusName`、
  `optionIsObsolete`、`statusIsObsolete`。

公共 SDK 通过 `nz_net.sdk.protocol.dhcp6`、`Dhcp6Message` 与 `Dhcp6Duid`
访问同一实现。

### 子命令

```text
nz proto dhcp6 parse --input FILE [--json]
nz proto dhcp6 build --output FILE --type TYPE [options] [-- CODE=HEX ...]
```

- `parse` 读取原始 DHCPv6 消息文件；默认输出人类可读摘要，`--json` 输出单个
  `nz.dhcp6.v1` 对象。
- `build` 构造并先经库解码复核，再写原始消息文件并输出摘要。
- `--type` 接受消息名或数值；`--transaction-id` 为 24 位十六进制，仅用于
  客户端/服务端消息。
- Relay 类型必须提供 `--link-address` 和 `--peer-address`；客户端/服务端消息
  拒绝 Relay 地址与 `--hop-count`。
- 额外 option 使用 `CODE=HEX`（代码为十进制或 `0x` 十六进制，数据为偶数位
  HEX），可放在 `--` 之后。所有 option 经 `encodeOptions` 校验，未知 option
  保留原始字节。
- 参数解析统一使用 `nz-arg` schema，不走手写参数扫描。

### 机器契约

`nz.dhcp6.v1` 顶层包含 `schema_version=1`、`contract` 与 `data`。`data` 包含
`action`、`message_type`、`transaction_id`、`relay` 与 `options`；`build` 还
包含 `output`、`bytes`，`parse` 包含 `input`。

错误使用 `nz.error.v1` envelope：

| 退出码 | code | 场景 |
|---:|---|---|
| 0 | - | 成功或帮助 |
| 1 | `invalid_dhcp6`、`io_error`、`out_of_memory` | 输入非法、读写失败或资源耗尽 |
| 2 | `invalid_arguments` | 参数缺失、非法、互相冲突 |

## 互操作验证

本机使用 TShark 5.0.1（Wireshark）对 `nz proto dhcp6 build` 产出的字节做
独立解析。验证脚本只在本地把原始消息包入 Ethernet/IPv6/UDP 经典 PCAP，
不进入产品或 CI：

```text
nz proto dhcp6 build --output /tmp/nz-dhcp6-solicit.raw --type solicit \
  --transaction-id 123456 --json -- \
  1=0003000102005e100001 8=0000 \
  3=0000000100000000000000000005001820010db800000000000000000000123400000e1000001c20 \
  6=00170018 14=
```

tshark 读取 Ethernet + IPv6 + UDP 546→547 捕获后的关键字段：

```text
udp 546 -> 547
dhcpv6.msgtype = 1
dhcpv6.xid = 0x123456
option types = 1,8,3,5,6,14
DUID type = 3, hardware type = 1, Ethernet = 02:00:5e:10:00:01
IAID = 00000001
IAADDR = 2001:db8::1234, preferred = 3600, valid = 7200
ORO = 23,24
```

Relay-forward 的 Ethernet + IPv6 + UDP 547→547 捕获同时验证：

```text
dhcpv6.msgtype = 12,1
dhcpv6.hopcount = 1
dhcpv6.linkaddr = 2001:db8::1
dhcpv6.peeraddr = fe80::1
dhcpv6.option.type = 9,18
dhcpv6.interface_id = 65746830
```

该结果证明代表字节布局与独立实现互通。它是合成样本的差分验证，不等同于与
真实 DHCPv6 客户端/服务端、RKAP 或跨厂商中继的完整互操作认证。

## 验收测试

库层：

- `dhcp6_solicit_wire_vector_roundtrip`
- `dhcp6_duid_roundtrip_types`
- `dhcp6_ia_address_prefix_oro_and_status_roundtrip`
- `dhcp6_relay_roundtrip_and_missing_relay_message_rejected`
- `dhcp6_rejects_malformed_inputs_and_resource_limits`
- `dhcp6_deterministic_mutation_fuzz`

SDK：

- `m5_nz_net_sdk_dhcp6`

CLI：

- `m5_cli_proto_dhcp6_build_parse_json_and_wire_vector`
- `m5_cli_proto_dhcp6_relay_and_obsolete_options`
- `m5_cli_proto_dhcp6_help_and_structured_errors`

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

- 客户端状态机、重传调度与 M4 回放分析由
  [m5-dhcpv6-machine.md](m5-dhcpv6-machine.md) 实现；本线格式模块不绑定
  UDP 546/547、不发送组播，也不实现服务端租约策略、Relay 状态机、速率限制
  或计时器持久化。
- RFC 9915 §16 的角色化消息准入、DUID/IAID 唯一性、ORO 禁止代码、单例
  option 重复检查或 option 所在消息/容器限制由
  [m5-dhcpv6-validation.md](m5-dhcpv6-validation.md) 的独立校验单元实施；
  本线格式模块保持无角色、可先保留原始抓包。
- 不验证 Authentication/RKAP 密钥与 MAC，不实现 Reconfigure 安全通道。
- 不实现 DHCPv4、DHCP4o6、Leasequery、DNS/域名选项的语义解析；未知或扩展
  option 保留原始字节。
- 不接入抓包过滤器、流分析、回放发送或 GUI；这些在后续 M5 单元按准入推进。

## 退出条件

- [x] RFC 9915 / STD 102 基线、废弃能力和实现偏差已记录。
- [x] 客户端/服务端、Relay、DUID、IA、常见 option 与限额均有库测试。
- [x] SDK 与 CLI 共用同一库实现，JSON 契约和结构化错误已固定。
- [x] 代表样本经 TShark 独立解析验证。
- [x] 全量 fmt/build/test/审计质量门通过。
