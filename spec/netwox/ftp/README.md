# FTP / TFTP 工具 spec

相位：`spec/_index.md` 第 10 项（FTP/TFTP 族）。对照 [doc/netwox/ftp.md](../../../doc/netwox/ftp.md)。共用：[\_common.md](_common.md)。库：[proto-ftp.md](../../netwib/proto-ftp.md)、[proto-tftp.md](../../netwib/proto-tftp.md)。

CI 假通道，不对公网。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [111.md](111.md) | 111 | `ftp-ls` |
| [112.md](112.md) | 112 | `ftp-get` |
| [113.md](113.md) | 113 | `ftp-put` |
| [114.md](114.md) | 114 | `ftp-rm` |
| [115.md](115.md) | 115 | `ftp-get-dir` |
| [116.md](116.md) | 116 | `ftp-put-dir` |
| [117.md](117.md) | 117 | `ftp-rm-dir` |
| [168.md](168.md) | 168 | `ftp-server` |
| [174.md](174.md) | 174 | `ftp-get-md5` |
| [165.md](165.md) | 165 | `tftp-get` |
| [166.md](166.md) | 166 | `tftp-put` |
| [167.md](167.md) | 167 | `tftp-server` |
| [176.md](176.md) | 176 | `tftp-get-md5` |

状态：111 `ftp-ls`、112 `ftp-get`、113 `ftp-put`、114 `ftp-rm`、
115 `ftp-get-dir`、116 `ftp-put-dir`、117 `ftp-rm-dir`、
165 `tftp-get`、166 `tftp-put`、167 `tftp-server`、168 `ftp-server`、
174 `ftp-get-md5` 已实现；其余工具仍为 `draft`。
