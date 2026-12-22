# DHCP 工具 spec

相位：`spec/_index.md` 第 10 项（DHCP 族）。对照 [doc/netwox/proto-misc.md](../../../doc/netwox/proto-misc.md) DHCP 段。共用：[\_common.md](_common.md)。库：[pkt-dhcp.md](../../netwib/pkt-dhcp.md)、[net-sniff.md](../../netwib/net-sniff.md)、[net-spoof.md](../../netwib/net-spoof.md)。

需 sniff+spoof。171 registry stdin。CI 假通道。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [171.md](171.md) | 171 | `dhcp-client` |
| [179.md](179.md) | 179 | `dhcp-inform` |

状态：171 为 `implemented`（2026-12-10）；179 仍为 `draft`。
