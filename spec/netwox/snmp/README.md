# SNMP 工具 spec

相位：`spec/_index.md` 第 10 项（SNMP 族）。对照 [doc/netwox/proto-misc.md](../../../doc/netwox/proto-misc.md) SNMP 段。共用：[\_common.md](_common.md)。库：[proto-snmp.md](../../netwib/proto-snmp.md)。

CI 假通道，不对公网。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [159.md](159.md) | 159 | `snmp-get` |
| [160.md](160.md) | 160 | `snmp-walk` |
| [161.md](161.md) | 161 | `snmp-trap` |
| [162.md](162.md) | 162 | `snmp-trap2` |
| [163.md](163.md) | 163 | `snmp-inform` |
| [164.md](164.md) | 164 | `snmp-set` |

状态：159–163（`snmp-get`、`snmp-walk`、`snmp-trap`、`snmp-trap2`、
`snmp-inform`）为 `implemented`（v1/v2c GET/GETNEXT、v1 Trap、v2 Trap2
与 Inform）；164 仍为 `draft`。SNMPv3 USM 是 SNMP 族的共用后续缺口。
