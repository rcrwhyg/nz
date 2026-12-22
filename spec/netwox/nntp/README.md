# NNTP 工具 spec

相位：`spec/_index.md` 第 10 项（NNTP 族）。对照 [doc/netwox/proto-misc.md](../../../doc/netwox/proto-misc.md) NNTP 段。库：[proto-nntp.md](../../netwib/proto-nntp.md)。

端口缺省 **119**。可选 `--user`/`--pass`（`-u`/`-a`）。`--timeout` **60000** ms。

| 文件 | 号 | 建议名 | 状态 |
|------|----|--------|------|
| [107.md](107.md) | 107 | `nntp-post` | `implemented` |
| [108.md](108.md) | 108 | `nntp-list` | `implemented` |
| [109.md](109.md) | 109 | `nntp-get` | `implemented` |
| [172.md](172.md) | 172 | `nntp-range` | `implemented` |
| [173.md](173.md) | 173 | `nntp-over` | `implemented` |

CI 假通道，不对公网执行 NNTP 会话。
