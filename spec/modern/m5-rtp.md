# M5 历史单元（原单元 2，已冻结）：RTP 数据包与 RFC 8285 头扩展

## 状态

- 状态：frozen（2026-12-10 范围调整前实现并提交 `828a5da`；不再扩展）
- 前置：M0-M4 与 M5 单元 1 已完成；第一阶段能力封存于不可变 tag `v0.1.0`
- 依赖决策：纯 Zig、零第三方依赖；sans-I/O，不打开套接字、不读取时钟
- 范围：RFC 3550 RTP 数据包、CSRC、单个头扩展、padding、RFC 8285
  one-byte/two-byte 通用扩展、SDK 与 `nz proto rtp parse|build`
- 后续边界：`nz` 暂停 RTC/流媒体协议开发；本实现保留为已提交冻结基线，
  后续 RTP/RTCP/SDP 等能力由 `rivulet` 拆库，经依赖决策后再决定替换或复用。

## 标准基线与参考边界

- RTP 基线：RFC 3550，Internet Standard，取代 RFC 1889；没有被后续 RFC
  废止。
- RFC Editor 元数据列出的更新为 RFC 5506、5761、6051、6222、7022、7160、
  7164、8083、8108、8860。它们主要涉及 RTCP、RTP/RTCP 复用、负载格式或
  拥塞控制，不改变本单元实现的 RTP 数据包固定头、CSRC、单头扩展和 padding
  布局。
- 通用头扩展基线：RFC 8285，Proposed Standard，取代 RFC 5285。
- 关键条款：
  - RFC 3550 §5.1：12 字节固定头、字段位宽、0-15 个 CSRC；
  - RFC 3550 §5.3.1：单个头扩展的 profile、32 位 word 计数和边界；
  - RFC 3550 §5.1 padding：末字节为 padding 计数；
  - RFC 8285 §4.1.2：扩展元素唯一 ID、padding 与提前终止规则；
  - RFC 8285 §4.2：one-byte profile `0xBEDE`；
  - RFC 8285 §4.3：two-byte profile `0x1000..0x100F` 与 appbits。
- 参考项目只读其 Git `HEAD` 内容，不作为依赖并复制代码：
  - `rtc-zig` 观察提交 `3e0c550fbb5f5f090f03f35ad389c59f575f1c3b`；
  - `rivulet` 观察提交 `f7d55bdbedd548a8c70513a08e4860513bfb35c9`。
  两者审计时工作区均有未提交改动，本单元只以已提交内容作行为对照。
- 本单元不改变 RFC 3550/8285 线格式，也不引入证书、SRTP、DTLS 或密码学库。

## 目标

1. 在 `nz_net.pkt.rtp` 提供 sans-I/O RTP 数据包编解码，精确保留未知头扩展与
   padding 字节。
2. 对 RFC 8285 one-byte/two-byte 扩展提供有界解析、提前终止原因和类型化构造。
3. 对版本、CSRC、扩展长度、padding 计数、元素数量与包大小失败关闭。
4. 提供 `nz proto rtp parse|build`、`nz.rtp.v1` JSON、公共 SDK 入口及确定性
  变异 fuzz 测试。

## 方案决策

### 备选

1. 在 M4 TCP/HTTP 分析器内增加 RTP 特例：会把媒体协议语义反向污染流分析核心，
   也无法直接作为 SDK 编解码使用。
2. 引入媒体协议库：媒体协议库生态尚不成熟，本能力只需固定头与通用扩展，
   自研纯 Zig 实现的依赖和维护成本更低。
3. **新增独立 `pkt.rtp` 线格式模块并由 `nz proto rtp` 适配（采用）**：
   库面保持可嵌入、确定性与无平台依赖；CLI 只负责参数、文件 I/O 和 JSON。

### 关键取舍

- `DecodedPacket` 的 `payload`、`padding` 与扩展数据借用输入；仅 `csrc` 数组由
  `deinit` 释放。
- padding 保留原始字节；编码要求非空 padding 的最后一个字节严格等于长度。
  CLI build 的 `--padding-len` 生成零填充并将计数写入末字节。
- 未知 extension profile 保持 opaque 原始字节，不做假定解释。
- RFC 8285 解析按规范在 ID 15 或 one-byte 的 ID 0 且长度大于 0 时提前终止，
  保留已解析元素与停止偏移，不把剩余字节误解释为元素。
- `encodeExtensionElements` 拒绝重复 ID、非法 ID、one-byte 空数据与越界长度；
  解码保留线中可能出现的重复元素供分析。
- RTP 与 RTCP 的复用分类不属于本单元；调用方应先按会话/RFC 5761 上下文选择
  解码器。本模块只按 RTP 数据包格式解析输入。

## 模块边界

| 模块 | 职责 |
|---|---|
| `lib/nz_net/src/pkt/rtp.zig` | RTP/CSRC/扩展/padding 编解码、RFC 8285 解析构造、限额与格式化 |
| `lib/nz_net/src/pkt.zig` | 导出 `nz_net.pkt.rtp` 并锚定测试 |
| `lib/nz_net/src/sdk.zig` | 导出 `sdk.protocol.rtp`、`RtpPacket`、`RtpExtensionElement` |
| `src/cli/proto_rtp.zig` | `parse`/`build` schema、JSON、人类输出与错误映射 |
| `src/cli/proto.zig` | 注册 `rtp` 协议 |
| `src/cli/contract.zig` | `rtp_contract = "nz.rtp.v1"` |
| `src/cli/app.zig` | 覆盖 RTP build/parse/help/error 端到端测试 |

依赖方向：`nz proto rtp` → `nz_net.pkt.rtp`；库层不依赖 CLI、平台 API 或时钟。

## 线格式契约

### RTP 固定头

| 字节 | 字段 |
|---:|---|
| 0 | `V=2`（2 位）、P（1 位）、X（1 位）、CC（4 位） |
| 1 | M（1 位）、PT（7 位） |
| 2-3 | 16 位 sequence number |
| 4-7 | 32 位 timestamp |
| 8-11 | 32 位 SSRC |

- 版本不是 2 拒绝。
- CC 为 0-15；后接 CC 个大端 32 位 CSRC。
- X 为 1 时必须存在一个 4 字节扩展头：16 位 profile + 16 位 word count，
  后接 `word_count * 4` 字节。
- P 为 1 时 payload 末尾必须有 1-255 字节 padding，最后字节等于 padding 总长；
  padding 计数为 0 或超过剩余长度时拒绝。
- RTP 包总长度上限 65,535 字节。

### RFC 8285 扩展

- one-byte：profile `0xBEDE`；每元素为 1 字节 `ID(4)|len_minus_1(4)` + 1-16
  字节数据；ID 范围 1-14。
- one-byte 的 `ID=15` 必须终止扩展解析；`ID=0` 且长度字段大于 0 也必须终止，
  之前已解析元素保留。
- two-byte：profile `0x1000..0x100F`，低 4 位为 appbits；每元素为
  `ID(8)` + `length(8)` + 0-255 字节数据；ID 范围 1-255。
- 两种格式中的零字节为 padding，解析器逐字节跳过；扩展数据必须整体按 4 字节
  对齐。
- 元素长度越过扩展末尾时失败关闭；解析元素数量默认上限 256。
- 未知 profile 不解析为元素，原始扩展数据完整保留。

### 资源限额

| 限额 | 默认值 | 行为 |
|---|---:|---|
| 单包字节 | 65,535 | 编解码拒绝超限 |
| CSRC 数量 | 15 | 编码拒绝超限 |
| padding 长度 | 1-255 | 解码校验计数；编码校验末字节 |
| RFC 8285 元素 | 256 | 解析拒绝超限 |

## SDK 与 CLI

### 库 API

`pkt.rtp` 公开：

- 常量/限额：`max_packet_bytes`、`fixed_header_len`、`max_csrc_count`、
  `max_padding_len`、`max_extension_elements`、`Limits`；
- 消息：`PacketInput`、`DecodedPacket`、`encode`、`decode`；
- 扩展：`HeaderExtension`、`ExtensionFormat`、`ExtensionKind`、
  `ExtensionElement`、`DecodedExtension`、`EncodedExtension`、
  `parseExtension`、`encodeExtensionElements`；
- 展示：`extensionKindName`、`stopReasonName`、`formatPacket`、
  `formatDecodedPacket`。

公共 SDK 通过 `nz_net.sdk.protocol.rtp`、`RtpPacket` 与
`RtpExtensionElement` 访问同一实现。

### 子命令

```text
nz proto rtp parse --input FILE [--json]
nz proto rtp build --output FILE --payload-type N --ssrc HEX [options] [-- ID=HEX ...]
```

`build` 支持：

- `--sequence`、`--timestamp`（十进制或 `0x` 十六进制）；
- `--marker`、`--csrc`（逗号分隔 32 位值）、`--payload-hex`；
- `--padding-len`（0-255，零填充并写入末字节计数）；
- `--extension-format one-byte|two-byte` + `--extension-appbits` +
  `-- ID=HEX ...` 构造 RFC 8285 扩展；
- `--extension-profile` + 可选 `--extension-data` 构造任意 profile 的不透明
  扩展；不能与 `--extension-format` 混用；
- `--json` 输出 `nz.rtp.v1`。

参数统一经 `nz-arg` schema 解析。非法参数退出码 2；非法线格式、扩展或 I/O
失败退出码 1；成功与帮助退出码 0。

### 机器契约

`nz.rtp.v1` 顶层包含 `schema_version=1`、`contract` 与 `data`。`data` 包含
`action`、`input` 或 `output`、`bytes`、`version`、`padding`、
`padding_length`、`padding_hex`、`marker`、`payload_type`、`sequence_number`、
`timestamp`、`ssrc`、`csrc`、`extension`、`payload_length`、`payload_hex`。

扩展对象包含 `profile`、`profile_hex`、`kind`、`app_bits`、`raw_hex`、
`elements`、`stop_reason`、`stop_offset`。未知 profile 的 `kind` 为
`opaque`，`elements` 为空且终止字段为 `null`。

## 互操作验证

使用 TShark 5.0.1 对本项目 CLI 生成的 RTP 样本做独立解析。样本参数：

```text
--payload-type 96 --sequence 0x1234 --timestamp 0x01020304 --ssrc deadbeef
--marker --extension-format one-byte --payload-hex 68656c6c6f --padding-len 3
-- 1=6d6964 2=6964
```

把 32 字节 RTP 包包入 Ethernet/IPv4/UDP 5004 经典 PCAP 后，TShark 输出：

```text
rtp.version = 2
rtp.padding = True
rtp.ext = True
rtp.cc = 0
rtp.marker = True
rtp.p_type = 96
rtp.seq = 4660
rtp.timestamp = 16909060
rtp.ssrc = 0xdeadbeef
rtp.ext.profile = 0xbede
rtp.ext.len = 2
rtp.ext.rfc5285.id = 1,2
rtp.ext.rfc5285.len = 3,2
rtp.ext.rfc5285.data = 6d6964,6964
rtp.padding.count = 3
rtp.payload = 68656c6c6f
```

该独立解析确认固定头、扩展与 padding 字节布局与 Wireshark 一致。它是合成
样本的差分验证，不等同于真实 RTP 会话或媒体互通认证。

## 验收测试

库层：

- `rtp_fixed_header_and_csrc_wire_vector_roundtrip`
- `rtp_extension_and_padding_wire_vector_roundtrip`
- `rtp_rfc8285_one_byte_extension_vector_and_termination`
- `rtp_rfc8285_two_byte_extension_vector`
- `rtp_rejects_malformed_inputs_and_resource_limits`
- `rtp_deterministic_mutation_fuzz`

SDK：

- `m5_nz_net_sdk_rtp`

CLI：

- `m5_cli_proto_rtp_build_parse_json_and_wire_vector`
- `m5_cli_proto_rtp_extensions_padding_and_two_byte`
- `m5_cli_proto_rtp_help_and_structured_errors`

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

- 不实现 RTCP、RTCP BYE/SR/RR/SDES、NACK/PLI/FIR/REMB/TWCC 或复合报告。
- 不实现 RTP/RTCP 复用分类（RFC 5761）、会话建立、SSRC 冲突处理、抖动缓冲、
  丢包重排、RTX、FEC、拥塞控制或发送调度。
- 不解析或编码具体 payload（Opus、PCMU、H.264、VP8/VP9 等），不解释 marker
  的 profile 语义，也不把 payload type 静态映射到编码名称。
- 不实现 SRTP/DTLS、认证、加密或密钥日志关联。
- 不读取墙钟、生成随机 SSRC/sequence/timestamp，不打开 UDP 端口。

## 退出条件

- [x] RFC 3550 / RFC 8285 基线、更新关系与参考快照已记录。
- [x] 固定头、CSRC、扩展、padding 与 RFC 8285 均有精确字节和负面测试。
- [x] SDK 与 CLI 共用同一实现，JSON 契约和结构化错误已固定。
- [x] 代表样本经 TShark 独立解析验证。
- [x] 全量 fmt/build/test/审计质量门通过。
