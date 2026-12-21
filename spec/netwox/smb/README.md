# SMB / CIFS 工具 spec

相位：`spec/_index.md` 第 10 项（SMB 族）。对照 [doc/netwox/smb.md](../../../doc/netwox/smb.md)。共用：[\_common.md](_common.md)。库：[proto-smb.md](../../netwib/proto-smb.md)。

CI 假通道，不对公网。

| 文件 | 号 | 建议名 |
|------|----|--------|
| [198.md](198.md) | 198 | `smb-shares` |
| [199.md](199.md) | 199 | `smb-mkdir` |
| [200.md](200.md) | 200 | `smb-rmdir` |
| [201.md](201.md) | 201 | `smb-mv-dir` |
| [202.md](202.md) | 202 | `smb-ls` |
| [203.md](203.md) | 203 | `smb-rm` |
| [204.md](204.md) | 204 | `smb-mv` |
| [205.md](205.md) | 205 | `smb-get` |
| [206.md](206.md) | 206 | `smb-put` |
| [207.md](207.md) | 207 | `smb-get-dir` |
| [208.md](208.md) | 208 | `smb-put-dir` |
| [209.md](209.md) | 209 | `smb-rm-dir` |
| [217.md](217.md) | 217 | `smb-server` |

198–209（`smb-shares`、`smb-mkdir`、`smb-rmdir`、`smb-mv-dir`、
`smb-ls`、`smb-rm`、`smb-mv`、`smb-get`、`smb-put`、`smb-get-dir`、
`smb-put-dir`、`smb-rm-dir`）与 217（`smb-server`）均为 `implemented`。
