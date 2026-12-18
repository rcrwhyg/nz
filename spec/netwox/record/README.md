# record / pcap 工具 spec

相位：`spec/_index.md` 第 5 项。对照 [doc/netwox/record.md](../../../doc/netwox/record.md)。读写走 [record.md](../../netwib/record.md)，不要私有编解码。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [014.md](014.md) | 14 | `record-spoof` |
| [015.md](015.md) | 15 | `record-show` |
| [016.md](016.md) | 16 | `record-convert` |
| [017.md](017.md) | 17 | `record-csum` |
| [018.md](018.md) | 18 | `record-reasm` |
| [019.md](019.md) | 19 | `record-slice` |
| [020.md](020.md) | 20 | `record-grep` |

库：[record.md](../../netwib/record.md)、[pkt.md](../../netwib/pkt.md)、[dat.md](../../netwib/dat.md)。

状态：工具 14 `record-spoof`、15 `record-show`、16 `record-convert`、
17 `record-csum`、19 `record-slice` 已实现；工具 18、20 仍为 `draft`。
