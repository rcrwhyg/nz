# ping / traceroute / scan 工具 spec

相位：`spec/_index.md` 第 8 项。对照 [doc/netwox/diagnose.md](../../../doc/netwox/diagnose.md)。共用：[\_common.md](_common.md)。库：[net-sniff.md](../../netwib/net-sniff.md)、[net-spoof.md](../../netwib/net-spoof.md)、[pkt.md](../../netwib/pkt.md)、[net-addr.md](../../netwib/net-addr.md)。

CI 假通道，不对公网。偶数号为 EthIP spoof。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [049.md](049.md) | 49 | `ping-icmp` |
| [050.md](050.md) | 50 | `ping-icmp-eth` |
| [051.md](051.md) | 51 | `ping-tcp` |
| [052.md](052.md) | 52 | `ping-tcp-eth` |
| [053.md](053.md) | 53 | `ping-udp` |
| [054.md](054.md) | 54 | `ping-udp-eth` |
| [055.md](055.md) | 55 | `ping-arp` |
| [056.md](056.md) | 56 | `ping-arp-eth` |
| [057.md](057.md) | 57 | `trace-icmp` |
| [058.md](058.md) | 58 | `trace-icmp-eth` |
| [059.md](059.md) | 59 | `trace-tcp` |
| [060.md](060.md) | 60 | `trace-tcp-eth` |
| [061.md](061.md) | 61 | `trace-udp` |
| [062.md](062.md) | 62 | `trace-udp-eth` |
| [063.md](063.md) | 63 | `trace-ipproto` |
| [064.md](064.md) | 64 | `trace-ipproto-eth` |
| [065.md](065.md) | 65 | `scan-icmp` |
| [066.md](066.md) | 66 | `scan-icmp-eth` |
| [067.md](067.md) | 67 | `scan-tcp` |
| [068.md](068.md) | 68 | `scan-tcp-eth` |
| [069.md](069.md) | 69 | `scan-udp` |
| [070.md](070.md) | 70 | `scan-udp-eth` |
| [071.md](071.md) | 71 | `scan-arp` |
| [072.md](072.md) | 72 | `scan-arp-eth` |
| [148.md](148.md) | 148 | `ping-nsolic` |
| [149.md](149.md) | 149 | `ping-nsolic-eth` |
| [150.md](150.md) | 150 | `scan-nsolic` |
| [151.md](151.md) | 151 | `scan-nsolic-eth` |
| [214.md](214.md) | 214 | `trace-map` |
| [215.md](215.md) | 215 | `trace-map-eth` |

状态：工具 49 `ping-icmp`、50 `ping-icmp-eth`、51 `ping-tcp`、
52 `ping-tcp-eth`、53 `ping-udp`、54 `ping-udp-eth`、55 `ping-arp`
56 `ping-arp-eth`、57 `trace-icmp`、58 `trace-icmp-eth`、59 `trace-tcp`
60 `trace-tcp-eth`、61 `trace-udp`、62 `trace-udp-eth`、63
`trace-ipproto`、64 `trace-ipproto-eth`、65 `scan-icmp`、66
`scan-icmp-eth`、67 `scan-tcp`、68 `scan-tcp-eth`、69 `scan-udp`、70
`scan-udp-eth`、71 `scan-arp`、72 `scan-arp-eth`、148 `ping-nsolic`、
149 `ping-nsolic-eth`、150 `scan-nsolic`、151 `scan-nsolic-eth`、214
`trace-map`、215 `trace-map-eth` 已实现；其余工具仍为 `draft`。
