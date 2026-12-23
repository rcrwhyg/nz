# 库能力 spec

- 模块：net / smb
- 对照：`modules/smb/`；工具 198–209、217
- 状态：implemented（SMBv1 客户端完整会话与文件/目录/递归操作；SMBv1 服务端会话、共享树、文件系统命令、RAP/NT Transaction、并发连接与上游兼容的锁定存根）

## 能力

SMB/CIFS over TCP（缺省端口 **139**）客户端与服务端：

1. **客户端会话**：negotiate → sessionsetup（Lanman/NTLMv1/NTLMv2）→ treeconnect；ASCII 文件名 only（Unicode/重音不支持）。
2. **IPC**（198）：无 `--share`，连 IPC$ 列 share/comment/sharetype。
3. **文件/目录**：mkdir/rmdir/rename、ls、get/put、rm/mv、递归 get/put/rm-dir。
4. **服务端**（217）：TCP mulser 139；`--share` 缺省 `share`；`--rootdir` 可选；可选 user/password；`--allow-put` **C 默认开**；`--allowed-clients` 缺省 all；`--timeout` **600000 ms**；假 FS 统计（见 `smbser.h`）。
   每连接可同时建立多个共享树，按 SMB 头 `treeid` 分派；IPC$ 树限制非
   IPC 命令，文件和搜索句柄绑定所属树，TreeDisconnect 只关闭目标树及
   其资源，Logoff 关闭全部树。每连接由 `std.Io.Group` 并行运行，共享分配器
   与 trace 输出均受锁保护；支持 CREATE / CREATE_TEMPORARY / CREATE_NEW、
   CHECK_DIRECTORY、SEEK、QUERY/SET_INFORMATION2、CLOSE_TREE_DISCONNECT、
   NT_CREATE_ANDX / NT_CANCEL / NT_RENAME 与 NT_TRANSACT NTIOCTL 的
   IS_VOLUME_MOUNTED/GET_REPARSE_POINT 分支。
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
- 扩展 SMBv1 命令：`CREATE`（0x02）、`CREATE_TEMPORARY`（0x03）、
  `CREATE_NEW`（0x0a）、`CHECK_DIRECTORY`（0x10）、`SEEK`（0x12）、
  `QUERY_INFORMATION2`（0x22）、`SET_INFORMATION2`（0x23）、
  `CLOSE_AND_TREE_DISCONNECT`（0x2c）、`NT_CREATE_ANDX`（0xa2）、
  `NT_CANCEL`（0xa3）、`NT_RENAME`（0xa5）与 `NT_TRANSACT`（0xa0）NTIOCTL。
  `NT_CREATE_ANDX` 覆盖六种 CreateDisposition、目录/文件目标判定、读写权限、
  delete-on-close、64 位时间与 64 字节响应；`SEEK` 支持 BEGIN/CURRENT/END
  并维护打开句柄偏移；`NTRENAME` 与文件改名同样限制在共享根目录内。
- RAP Transaction（`0x25`）：按上游解析 PLM 子命令与描述符，覆盖
  NetShareEnum、NetShareGetInfo、NetServerGetInfo、NetWkstaGetInfo、
  NetServerEnum2；响应参数/数据布局使用上游 fake 值（`server`、`Netwox server`
  等），非 PLM/未知子命令显式返回未实现。
- 并发服务端：`Server.serve` 以 `std.Io.Group` 将每个 accepted transport
  交给独立 worker；`Server` 内部用原子锁把调用方 allocator 包装为线程安全
  视图，`std.Io.Mutex` 串行化 trace writer，`clientAllowed` 仍在入会话前拒绝
  未授权来源。假/真监听器共用同一循环，脚本耗尽后等待全部 worker 再返回。
- 客户端与服务端端到端回环（`smb_file_get_put_roundtrip`）：测试用单线程
  内存通道把真实 `smb.Client` 的帧送入真实 `smb_server.Server` 分发，
  `openFileForWrite` → 两块各 1024/476 字节 `writeFile` → `closeFile` 后，
  再以 `openFileForRead` → 循环 `readFile` → EOF → `closeFile` 读回；
  客户端累计结果和磁盘文件均与原始 1500 字节载荷逐字节一致，并在结束时
  正常执行 TreeDisconnect/Logoff。

## 对齐边界与限制

- `LOCKING_ANDX` 按上游保持存根：校验请求形状与 regular-file FID 后返回成功，
  不实现真实锁区间、阻塞或 oplock；上游源码明确 `locking is not implemented`。
- `NT_TRANSACT` 的 `NT_NOTIFY`、`QUERY_SECURITY_DESCRIPTOR`、
  `SET_SECURITY_DESCRIPTOR` 在上游即返回 `NOTIMPLEMENTED`；`NT_IOCTL`
  仅 `FSCTL_IS_VOLUME_MOUNTED` 成功、`FSCTL_GET_REPARSE_POINT` 返回
  `NOT_A_REPARSE_POINT`，`nz` 按同一能力边界实现。命名管道只覆盖
  `\PIPE\LANMAN` RAP，不实现 DCE/RPC 命名管道。
- Windows/Samba 真实客户端互操作由帧级协议测试代表，不在 CI 连真实主机；
  Extended Security、SMB2/SMB3、签名/加密不支持，强制这些能力时返回 `Protocol`。
- 文件名/共享名按 ASCII 单字节处理；Unicode 请求的 UTF-16LE ASCII 子集可解码，
  不做完整 Unicode 全字符集转码。
- 真实 TCP 139 监听依赖 socket 特权，不在 CI 对公网或外机测试；依赖
  [net-sock.md](net-sock.md) 的 Linux/macOS 平台实现。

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
- [x] `smb_server_extended_commands_and_metadata`：CREATE/CREATE_NEW/
  CREATE_TEMPORARY/CHECK_DIRECTORY/SEEK/INFO2/CLOSE_TREE/NT_CREATE/NT_CANCEL/
  NT_RENAME/NT_TRANSACT IS_VOLUME_MOUNTED 与 GET_REPARSE_POINT
- [x] `smb_server_rap_management_subcommands`：NetShareGetInfo/NetServerGetInfo/
  NetWkstaGetInfo/NetServerEnum2 的 RAP 参数与响应
- [x] `smb_server_serve_runs_clients_concurrently`：两个连接在 `Server.serve`
  中真实重叠执行并由组等待回收

## 覆盖率

库代码目标 ≥ 95%。缺口：真 TCP 139 与 Windows/Samba 客户端互操作在 CI
不测；上游本身未实现的真实锁、安全描述符、NT_NOTIFY 与命名管道维持非目标。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)
