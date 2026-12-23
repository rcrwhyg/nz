# 库能力 spec

- 模块：net / snmp + asn1
- 对照：`modules/snmp/`、`modules/asn1/`；工具 159–164
- 状态：implemented（v1/v2c/v3 USM/MD5 的 GET/GETNEXT/SET、v1 Trap、v2
  Trap2 与 Inform 的 BER 编解码、类型化值、请求/发送封装、Walk 终止、
  engine 探测、可注入 UDP 会话与完整 netwox array 展示均已实现）

## 能力

SNMP over UDP 编解码与会话（v1 / v2c / v3 USM）：

1. **版本**：`--version` 1/2/3，缺省 **1**；v1/v2 `--community` 缺省 **`public`**；v3 `--md5auth` **默认开**，需 `--username`/`--password`，可选 engine/context 字段（`authoritativeengineid/boots/time`、`contextengineid/name`）。v3 未给 engine 时先发 **Reportable GET** 探 engine。
2. **超时/显示**：`--timeout` **10000 ms**；`--display` 缺省 **关**（array 打包打屏）。
3. **PDU**：GET / GETNEXT / SET / TRAP(v1) / TRAP2 / INFORM；BER 编解码；varbind 列表。
4. **OID 值类型**（`--oidtype`/`--type`）：`i,s,m,n,o,a,c,g,t,M,u,U`（对照 `asn1data_init_arg`）。
5. **Walk**（160）：循环 GETNEXT；打印 `oid: value`；v1 以 errorstatus≠0 结束，v2 以返回 oid 与当前 oid **相等**结束（`DATAEND`）。
6. **Trap2/Inform**（162/163）：固定 varbind `sysUpTime.0` + `snmpTrapOID.0`（enterprise）+ 用户 oid/value。

默认测试用**假 UDP SNMP 通道**，不对公网。

## Zig 形状

`dat.asn1` 提供 TLV/OID/基础值编解码与 synth 展示；`net.snmp.Session(Transport)`
提供 `get`/`getNext`/`set`，`decodeMessage`/`encodeGetRequest`/
`encodeGetNextRequest`/`encodeSetRequest`/`encodeResponse`/
`encodeResponseVarbinds`/`encodeTrap`/`encodeTrap2`/`encodeInformRequest`
负责 v1/v2c/v3 报文与 PDU；v3 在缺少 engine ID 时先发 Reportable GET 探测
并保存权威 engine/boots/time，USM 参数支持 MD5 认证与 12 字节 HMAC 截断。
`formatMessage` 按 netwox array 框线输出版本、community / v3 全局头与 USM、
context、全部 PDU/状态文字与 varbind synth 值，长字段按 63 列内容宽度折行。

## 非目标

- 不做 SNMP over TCP/TLS（modern）
- v3 仅对齐 C 已有 USM/MD5 子集
- 不对未授权设备查询/改 MIB

## 验收

- [x] `snmp_v1_community_public_default`
- [x] `snmp_v3_md5auth_default_on`
- [x] `snmp_get_prints_synth_value`
- [x] `snmp_walk_getnext_until_dataend`
- [x] `snmp_trap_v1_no_reply`
- [x] `snmp_trap2_three_varbinds`
- [x] `snmp_inform_waits_response`
- [x] `snmp_set_prints_set_value`
- [x] `snmp_display_off_by_default`
- [x] `snmp_display_array_v1_response`
- [x] `snmp_display_array_wraps_long_fields`
- [x] `snmp_display_array_v1_trap`
- [x] `snmp_display_array_v3_usm`
- [x] `snmp_display_array_getbulk_fields`
- [x] `snmp_display_array_label_tables`

## 覆盖率

库代码目标 ≥ 95%。缺口：真 UDP 161/162 在 CI 不测。

## 落地记录

- `dat/asn1.zig`：BER TLV 长度编解码、OID 解析/比较/文本与 base-128 往返，
  INTEGER/OCTET STRING/NULL/SNMP application 值的 synth 展示。
- `net/snmp.zig`：SNMPv1/v2c GET/GETNEXTREQUEST 编码、消息与 PDU 解码、基于
  注入传输的 `Session.get`/`getNext`；`getNext` 在非零 error-status 或返回 OID
  等于当前 OID 时结束，否则返回独立持有的下一 OID 与 synth 值。
- `asn1.encodeValue`：12 种 `oidtype` 字母到正确 ASN.1/SNMP application tag 的
  编码；`net/snmp.zig` 新增 v1 Trap 编码、Trap 字段解码/展示与不等待应答的
  `Session.sendTrap`。
- `net/snmp.zig` 新增 `Trap2`/`encodeTrap2`/`Session.sendTrap2`：生成
  `sysUpTime.0`、`snmpTrapOID.0` 和用户 varbind 三个固定顺序条目，并保持
  Trap2 无响应等待语义。
- `net/snmp.zig` 新增 `Inform`/`encodeInformRequest`/`Session.inform`：复用
  三 varbind 布局与请求/响应交换路径，只校验 error-status 和第三个 varbind
  OID，不额外约束原版未检查的字段。
- `net/snmp.zig` 单 varbind 请求编码器新增 SET 值路径，新增
  `SetResult`/`encodeSetRequest`/`Session.set`；响应继续要求 error-status=0、
  唯一 varbind 且 OID 匹配，并打印返回值的 synth 文本。
- SNMPv3 USM/MD5（`snmp_v3_md5auth_default_on`）：新增 RFC 3412 消息头/作用域
  PDU 与 RFC 3414 USM 参数编解码，支持 1 MiB 密码扩展 Ku、engine 本地化 Kul
  与 HMAC-MD5 12 字节认证；`Session` 自动执行 Reportable GET engine 探测、
  boots/time 缓存、认证响应校验和篡改拒绝。`snmp_v3_usm_md5_vector` 覆盖
  Ku/Kul/HMAC 向量，`snmp_v3_engine_discovery_roundtrip` 覆盖探测与正式请求，
  `snmp_v3_rejects_bad_md5_digest` 覆盖坏摘要。
- 完整 array 展示：`formatMessage` 以 64 列 array 框线输出 SNMPv1/v2c/v3
  报文，覆盖 v3 flags/securitymodel/USM/context、普通 PDU 的
  requestid/errorstatus/errorindex、GetBulk 的 nonrepeaters/maxrepetitions、
  v1 Trap 的 enterprise/agent/traptype/specifictrap/timestamp，以及 varbind
  OID + synth 值；全部 error-status、trap-type、SNMPv3 flags 与 security-model
  文字映射，以及长 community/长标题字段的数据折行均有自动化验收。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)
