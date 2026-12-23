# 库能力 spec

- 模块：net / smb
- 对照：`modules/smb/`；工具 198–209、217
- 状态：partial（首期：SMBv1 客户端 TCP 会话、NetBIOS/裸分帧、IPC$ 共享列表、目录创建/删除/重命名/列举、文件删除/重命名/读写、递归上下传与删除；SMBv1 服务端核心命令已实现）

## 能力

SMB/CIFS over TCP（缺省端口 **139**）客户端与服务端：

1. **客户端会话**：negotiate → sessionsetup（Lanman/NTLMv1/NTLMv2）→ treeconnect；ASCII 文件名 only（Unicode/重音不支持）。
2. **IPC**（198）：无 `--share`，连 IPC$ 列 share/comment/sharetype。
3. **文件/目录**：mkdir/rmdir/rename、ls、get/put、rm/mv、递归 get/put/rm-dir。
4. **服务端**（217）：TCP mulser 139；`--share` 缺省 `share`；`--rootdir` 可选；可选 user/password；`--allow-put` **C 默认开**；`--allowed-clients` 缺省 all；`--timeout` **600000 ms**；假 FS 统计（见 `smbser.h`）。
   每连接可同时建立多个共享树，按 SMB 头 `treeid` 分派；IPC$ 树限制非
   IPC 命令，文件和搜索句柄绑定所属树，TreeDisconnect 只关闭目标树及
   其资源，Logoff 关闭全部树。
5. **调试**：`--verbose` SMB 跟踪、`--debug` 报文；均缺省 **关**。

默认测试用**假 SMB 通道**，不对公网。

## Zig 形状

`net.smb.Client`（`begin` / `listShares` / `createDirectory` /
`deleteDirectory` / `renameDirectory` / `listDirectory` / `deleteFile` /
`renameFile` / `openFileForRead` / `openFileForWrite` / `readFile` /
`writeFile` / `closeFile` / `getDirectoryRecursive` /
`putDirectoryRecursive` / `deleteDirectoryRecursive` / `end`）+
`RemoteFile` + `DirectoryEntry` + `nz_net.net.smb_server.Server` 多客户端 serve。

## 首期实现（2026-12-10）

- `Config` / `Share` / `AuthVersion` / `Client` 与显式 `Error` 集合。
- NetBIOS 会话请求（缺省 139）与裸 4 字节大端长度前缀（445 等非 139
  端口）两条分帧路径。
- SMBv1 Negotiate（`NT LM 0.12`、拒收 Extended Security）和
  SessionSetupAndX：Lanman、NTLMv1、NTLMv2；`unset` 按
  NTLMv2 → NTLMv1 → Lanman 回退。
- 自实现 textbook DES、LM hash/challenge response、NTLMv1 hash/response、
  NTLMv2 blob/HMAC-MD5，并用 C 源已知向量校验。
- TreeConnectAndX IPC$、Transaction `\PIPE\LANMAN` +
  `NetShareEnum`（fmt 1，`WrLeh` / `B13BWz`）多响应按 displacement
  拼接，TreeDisconnect 与 LogoffAndX 收尾。
- `FakeTcpClient` 脚本回放覆盖 7 个请求命令、2 个共享解析及分片
  Transaction 响应拼接；本机不访问外部 SMB 主机。
- `Client.createDirectory` / `deleteDirectory`（工具 199/200）：分别发送
  `SMB_COM_CREATE_DIRECTORY`（`0x00`）与
  `SMB_COM_DELETE_DIRECTORY`（`0x01`），共用 ASCII `0x04`、协商
  Unicode `0x05` 路径编码、`/`→`\` 转换、空成功响应校验和
  `CommandFailed` 错误映射；脚本回放覆盖共享树创建/删除目录及收尾命令。
- `Client.renameDirectory`（工具 201）：发送 `SMB_COM_RENAME`（`0x07`），
  SearchAttributes 固定 `0x0036`，依次编码旧/新路径并校验空成功响应；
  脚本回放覆盖路径归一化、第二路径 Unicode 对齐、属性字及收尾命令。
- `Client.listDirectory`（工具 202）：通过 Transaction2
  `FIND_FIRST2` / `FIND_NEXT2` 列举目录，支持跨 SMB 消息的
  parameter/data displacement 拼接、多页 `FIND_NEXT2`、搜索模式构造、
  `FIND_BOTH_DIRECTORY_INFO` 解析和 `.`/`..` 过滤；返回
  `DirectoryEntry` 数组。
- `Client.deleteFile`（工具 203）：发送 `SMB_COM_DELETE`（`0x06`），
  SearchAttributes 固定 `0x0026`（`HIDDEN | SYSTEM | ARCHIVE`），
  复用单路径 ASCII/Unicode 编码与空成功响应校验；脚本回放覆盖路径
  编码、属性字及收尾命令。
- `Client.renameFile`（工具 204）：复用 `SMB_COM_RENAME`（`0x07`）双路径
  编码与空成功响应校验，SearchAttributes 固定 `0x0026`
  （`HIDDEN | SYSTEM | ARCHIVE`）；脚本回放覆盖属性字、旧/新路径和
  收尾命令。
- `Client.openFileForRead` / `readFile` / `closeFile`（工具 205）：
  发送 `SMB_COM_OPEN_ANDX`（`0x2d`）只读打开、按 1024 字节循环
  `SMB_COM_READ_ANDX`（`0x2e`）读取至零长度 EOF，再用
  `SMB_COM_CLOSE`（`0x04`）关闭；覆盖 64 位偏移、AndX 帧头、数据
  偏移/对齐、CreateAction 校验和两数据块回放。
- `Client.openFileForWrite` / `writeFile`（工具 206）：复用
  `SMB_COM_OPEN_ANDX` 写模式创建或截断远端文件，按 1024 字节循环
  `SMB_COM_WRITE_ANDX`（`0x2f`）上传并按 WrittenSize 校验；覆盖
  `DesiredAccess=1`、`OpenFunction=0x12`、64 位偏移、数据区对齐及
  CLOSE 收尾。
- `Client.getDirectoryRecursive`（工具 207）：复用目录列举与单文件
  读取，把远端树递归下载到本地；创建或复用本地目录、创建父目录、
  截断覆盖同名文件、保留空目录，并拒绝含路径分隔符的目录项名；
  `smb_dirrec_get_fake_tree` 用假树覆盖嵌套文件与空目录回放。
- `Client.putDirectoryRecursive`（工具 208）：递归遍历本地目录，先用
  `SMB_COM_QUERY_INFORMATION`（`0x08`）探测远端目录并在缺失时调用
  `createDirectory`；普通文件复用 1024 字节写打开/写入/关闭链路，
  跳过符号链接与特殊项并拒绝含路径分隔符的项名；脚本回放覆盖根目录
  创建、嵌套文件上传与空目录创建。
- `Client.deleteDirectoryRecursive`（工具 209）：复用目录列举、
  `deleteFile` 与 `deleteDirectory` 后序删除目录树；任一子项失败即
  停止，共享根 `/` 或 `\` 仅清空内容，脚本回放覆盖嵌套文件、空目录、
  后序删除和根目录保护。
- 服务端 `smb_server.Server`（工具 217）：NetBIOS 会话请求或非 139
  裸长度前缀；Negotiate `NT LM 0.12`、Lanman/NTLMv1/NTLMv2 会话认证、
  TreeConnect/TreeDisconnect、Logoff、Echo、IPC$ NetShareEnum；
  `OPEN_ANDX` / `READ_ANDX` / `WRITE_ANDX` / `CLOSE` / `FLUSH`；
  `LOCKING_ANDX`；
  QueryInformation/SetInformation、文件与目录创建/删除/重命名；
  Transaction2 FIND_FIRST2/FIND_NEXT2、QueryPathInformation、
  QueryFsInformation。假 FS 元数据保持 `smbser.h` 固定值；路径拒绝
  `..` 与符号链接组件，`--allow-put` 缺省开，关闭时写命令返回
  `DEVICEWRITEPROTECTED`。
- 服务端多树：`SessionState` 保存活动 `TreeState` 列表，TreeConnect 每次
  分配唯一 `treeid` 且可同时保留普通共享树与 IPC$ 树；请求按 `treeid`
  查找树并执行 IPC 权限约束，无效或已断开的 `treeid` 返回失败。文件句柄
  和搜索状态记录 `treeid`，TreeDisconnect 仅关闭匹配树及其句柄/搜索，
  Logoff 清理全部树。`smb_server_multiple_trees_per_session` 覆盖三个并发
  树、IPC 限制、无效树拒绝与单树断开隔离。
- `LOCKING_ANDX`：按上游服务端语义校验活动树、regular-file FID、unlock/lock
  范围数量（各最多 16）、10/20 字节范围数据总长度与 AndX 头部后返回空成功
  应答；上游本身未实现锁区间语义，因此不维护锁表或阻塞冲突请求。
  `smb_server_locking_andx_matches_upstream_stub` 覆盖普通大范围、小范围、
  非法数据长度/数量和无效 FID。
- 客户端与服务端端到端回环（`smb_file_get_put_roundtrip`）：测试用单线程
  内存通道把真实 `smb.Client` 的帧送入真实 `smb_server.Server` 分发，
  `openFileForWrite` → 两块各 1024/476 字节 `writeFile` → `closeFile` 后，
  再以 `openFileForRead` → 循环 `readFile` → EOF → `closeFile` 读回；
  客户端累计结果和磁盘文件均与原始 1500 字节载荷逐字节一致，并在结束时
  正常执行 TreeDisconnect/Logoff。

## 已知缺口

- 服务端 217 首期覆盖 SMBv1 核心命令；Windows/Samba 完整客户端互操作、
  实际锁语义（上游本身也未实现）、安全描述符、命名管道与非核心 SMBv1
  命令尚未覆盖。
- 服务端现在支持每连接多个活动共享树，但仍按接受顺序处理并发连接。
- 不支持 Extended Security、SMB2/SMB3、签名或加密；服务器强制这些
  能力时返回 `Protocol`。
- 文件名/共享名按 ASCII 单字节处理，不做 Unicode 全字符集转码。
- 真实 TCP 139 与 Windows/Samba 冒烟不在 CI；依赖 `net/sock` 当前平台能力。

## 非目标

- 不做 SMB3/加密（modern）
- 不支持 Unicode/非 ASCII-127 文件名
- 217 不做 share 级认证（仅 user 级）

## 验收

- [x] `smb_client_authversion_default_2`
- [x] `smb_ipc_lists_shares`
- [x] `smb_dir_create`
- [x] `smb_dir_delete`
- [x] `smb_dir_rename`
- [x] `smb_dir_ls_file_and_dir_lines`
- [x] `smb_file_delete`
- [x] `smb_file_rename`
- [x] `smb_file_get`
- [x] `smb_file_put`
- [x] `smb_file_get_put_roundtrip`：客户端写入 1500 字节后重新打开读回，
  内容与真实服务端落盘文件一致
- [x] `smb_dirrec_get_fake_tree`
- [x] `smb_dirrec_put_fake_tree`
- [x] `smb_dirrec_delete_fake_tree`
- [x] `smb_server_allow_put_default_on`
- [x] `smb_server_allowed_clients_reject`
- [x] `smb_server_multiple_trees_per_session`
- [x] `smb_server_locking_andx_matches_upstream_stub`

## 覆盖率

库代码目标 ≥ 95%。缺口：真 TCP 139 与 Windows/Samba 客户端互操作在 CI
不测；多树已覆盖，并发连接仍按接受顺序处理。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)
