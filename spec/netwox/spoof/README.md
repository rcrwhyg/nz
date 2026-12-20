# spoof 工具 spec

相位：`spec/_index.md` 第 7 项。对照 [doc/netwox/spoof.md](../../../doc/netwox/spoof.md)。共用字段与 C 口径：[\_common.md](_common.md)。库：[net-spoof.md](../../netwib/net-spoof.md)、[pkt.md](../../netwib/pkt.md)。

分层工具 Usage 很长：本目录各文件钉 HTML Usage 与特有语义；字段长名不逐工具重复。CI 假通道，不向真网发送。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [032.md](032.md) | 32 | `spoof-eth` |
| [033.md](033.md) | 33 | `spoof-eth-arp` |
| [034.md](034.md) | 34 | `spoof-eth-ip4` |
| [035.md](035.md) | 35 | `spoof-eth-ip4-udp` |
| [036.md](036.md) | 36 | `spoof-eth-ip4-tcp` |
| [037.md](037.md) | 37 | `spoof-eth-ip4-icmp4` |
| [038.md](038.md) | 38 | `spoof-ip4` |
| [039.md](039.md) | 39 | `spoof-ip4-udp` |
| [040.md](040.md) | 40 | `spoof-ip4-tcp` |
| [041.md](041.md) | 41 | `spoof-ip4-icmp4` |
| [042.md](042.md) | 42 | `spoof-sample` |
| [043.md](043.md) | 43 | `spoof-sample-noop` |
| [044.md](044.md) | 44 | `spoof-sample-rr` |
| [045.md](045.md) | 45 | `spoof-sample-lsrr` |
| [046.md](046.md) | 46 | `spoof-sample-ts` |
| [047.md](047.md) | 47 | `spoof-sample-ipts` |
| [048.md](048.md) | 48 | `spoof-sample-ippts` |
| [140.md](140.md) | 140 | `spoof-eth-ip6` |
| [141.md](141.md) | 141 | `spoof-eth-ip6-udp` |
| [142.md](142.md) | 142 | `spoof-eth-ip6-tcp` |
| [143.md](143.md) | 143 | `spoof-eth-ip6-icmp6` |
| [144.md](144.md) | 144 | `spoof-ip6` |
| [145.md](145.md) | 145 | `spoof-ip6-udp` |
| [146.md](146.md) | 146 | `spoof-ip6-tcp` |
| [147.md](147.md) | 147 | `spoof-ip6-icmp6` |
| [192.md](192.md) | 192 | `spoof-sample-ssrr` |

状态：工具 32 `spoof-eth`、33 `spoof-eth-arp`、34 `spoof-eth-ip4`、
35 `spoof-eth-ip4-udp`、36 `spoof-eth-ip4-tcp`、37 `spoof-eth-ip4-icmp4`、
38 `spoof-ip4`、39 `spoof-ip4-udp`、40 `spoof-ip4-tcp`、
41 `spoof-ip4-icmp4`、42 `spoof-sample`、43 `spoof-sample-noop`、
44 `spoof-sample-rr`、45 `spoof-sample-lsrr`、46 `spoof-sample-ts` 已实现；
47 `spoof-sample-ipts`、48 `spoof-sample-ippts`、140 `spoof-eth-ip6`、
141 `spoof-eth-ip6-udp`、142 `spoof-eth-ip6-tcp`、
143 `spoof-eth-ip6-icmp6`、144 `spoof-ip6`、
145 `spoof-ip6-udp`、146 `spoof-ip6-tcp`、147 `spoof-ip6-icmp6`
已实现；其余 spoof 工具仍为 `draft`。
