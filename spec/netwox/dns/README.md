# DNS 工具 spec

相位：`spec/_index.md` 第 10 项（DNS 族）。对照 [doc/netwox/dns.md](../../../doc/netwox/dns.md)。共用：[\_common.md](_common.md)。库：[pkt-dns.md](../../netwib/pkt-dns.md)、[net-sock.md](../../netwib/net-sock.md)。

CI 假套接字/假通道，不对公网。105 需 sniff+spoof，仅实验室。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [102.md](102.md) | 102 | `dns-query` |
| [103.md](103.md) | 103 | `dns-bind-version` |
| [104.md](104.md) | 104 | `dns-fixed` |
| [105.md](105.md) | 105 | `dns-answer` |

状态：104/105 为 `implemented`（2026-12-10）；102–103 仍为 `draft`。
