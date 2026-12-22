# 库能力 spec

- 模块：net / ftp
- 对照：`modules/ftp/`；工具 111–117、168、174
- 状态：implemented（客户端控制会话与主动/被动数据通道、LIST/递归 GET/PUT/RM、GET MD5；多客户 FTP 服务端）

## 能力

FTP 控制连接 + 数据通道（主动/被动）：

1. **客户端**：TCP 连 `--dst-ip`:`--dst-port`（缺省 21）；登录 `--user`/`--pass` 缺省 `anonymous`/`user@`；`--passive` 缺省关。
2. **操作**：LIST 目录（111）；RETR/STOR/DELE 单文件（112–114）；递归 get/put/rm 目录（115–117）。
3. **MD5 get**（174）：RETR 数据流式计算 MD5 并比对 `--md5`，不匹配 `BadValue`。
4. **服务端**（168）：TCP mulser 21；`--timeout` **180000 ms**；`--allow-put` **C 默认开**；`--allowed-clients` 缺省 all；可选 rootdir + login/password；支持认证、根目录约束及 RFC 959 常用命令。

默认测试用**假 FTP 通道**，不对公网。

## Zig 形状

`net.ftp.Config` + `Reply` + `DirectoryEntry` +
`net.ftp.Session(Transport)`（greeting/login/PASV/PORT/LIST/QUIT）+
`readDirectoryEntries` + `receiveFileData` + `sendFileData` +
`getDirectoryRecursive` + `putDirectoryRecursive` +
`deleteDirectoryRecursive` + `getFile` + `fileSize` + `getFileMd5` +
`receiveFileMd5` +
`net.ftp_server.Server` + `net.ftp_server.RealBackend`。

## 首期实现（2026-12-10）

- `Config` 缺省端口 21、`anonymous` / `user@`、主动模式和 60000 ms。
- 多行 FTP 应答按三位码与 `-`/空格规则拼接，处理 USER 直接 230、
  USER 331 后 PASS、530 认证失败与 220/150/226/227/229 校验。
- IPv4 `PASV` 支持带/不带括号的六元组；IPv6 `EPSV` 解析分隔符端口；
  主动模式生成 IPv4 `PORT` 与 IPv6 `EPRT`。
- LIST 数据逐行解析 Unix `ls -l` 风格输出，识别文件、目录、链接及
  其他类型，忽略 `total`、`.`、`..` 与无法解析的行。
- `Session.binary` 发送 `TYPE I`，`startRetr` 发送 `RETR` 并接受 `150`、
  将 `550` 映射为 `NotFound`；`receiveFileData` 把数据通道原始字节流
  写入本地文件（工具 112）。CLI 主动/被动下载共用 `ftp_common.zig`。
- `Session.startStor` 发送 `STOR` 并接受 `150`；`sendFileData` 按
  8192 字节块将本地文件写入数据通道（工具 113），结束后校验 `226`。
- `Session.deleteFile` 发送 `DELE` 并接受 `250`；操作只走控制连接
  （工具 114），不要求 `TYPE I` 或数据通道。
- `Session.changeDirectory` 使用 `CWD`（`550` → `NotFound`）；
  `getDirectoryRecursive` 逐层 LIST/RETR、创建本地目录与符号链接、
  忽略条目级错误、保留空目录，并限制递归深度 64（工具 115）。
- `Session.makeDirectory` 使用 `MKD`（按 C 语义接受
  `250/257/521/550`）；`putDirectoryRecursive` 按本地名称排序遍历、
  递归 MKD/CWD/STOR、跳过非普通文件与目录，错误向上返回（工具 116）。
- `Session.removeDirectory` 发送 `RMD` 并接受 `250`；
  `deleteDirectoryRecursive` 不要求 `TYPE I`，逐层 LIST 后删除文件、
  链接与子目录，空目录保留到 `RMD`，顶层清理失败时按 C 语义打印
  `Directory not deleted.` 并正常结束（工具 117）。
- `Session.getFileMd5` 复用主动/被动 RETR 流程，`receiveFileMd5` 把
  数据通道原始字节流式送入 MD5 上下文，不落临时文件（工具 174）。
- `Session.getFile` 复用主动/被动 RETR 流程，把数据通道原始字节流
  写入已打开本地文件并校验 226（供 URL 下载复用）。
- `Session.fileSize` 发送 `SIZE`，接受 `213 <uint32>` 并将 `550` 映射
  为 `NotFound`（供 web-size 复用）。
- `ftp_server.Server` 提供多客户接受循环与逐连接会话，认证、虚拟根
  目录隔离、主动/被动数据通道及 `USER/PASS/CWD/CDUP/PWD/TYPE`、
  `STRU/MODE/PORT/EPRT/PASV/EPSV/RETR/STOR/LIST`、
  `NLST/DELE/MKD/RMD/RNFR/RNTO/SIZE/NOOP/SYST/QUIT` 命令；
  `allow_put` 与允许客户端过滤按 C 版
  状态码处理（工具 168）。
- `TcpClient.localIp` / `FakeTcpClient.local_ip` 提供控制连接本端地址，
  供主动模式创建数据监听通道。

## 非目标

- 不做 FTPS/SFTP（modern）
- 匿名默认不当安全配置

## 验收

- [x] `ftp_login_anonymous_default`
- [x] `ftp_passive_off_by_default`
- [x] `ftp_get_writes_local_file`
- [x] `ftp_put_uploads_local_file`
- [x] `ftp_delete_file_command`
- [x] `ftp_recursive_get_fake_tree`
- [x] `ftp_recursive_put_fake_tree`
- [x] `ftp_recursive_delete_fake_tree`
- [x] `ftp_recursive_delete_top_level_failure_is_nonfatal`
- [x] `ftp_get_md5_passive`
- [x] `ftp_size_reply_u32`
- [x] `ftp_server_allow_put_default_on`（工具层 `t168_allow_put_default_on`）
- [x] `ftp_get_md5_mismatch_badvalue`（工具层 `t174_md5_mismatch`）
- [x] `ftp_server_commands_and_auth`
- [x] `ftp_server_allow_put_blocks_writes`
- [x] `ftp_server_epsv_and_eprt`
- [x] `ftp_server_port_command`
- [x] `ftp_server_rejects_unlisted_client`

## 覆盖率

库代码目标 ≥ 95%。缺口：真实 FTP 客户端/服务端外部互操作不在 CI；
当前客户端与服务端分别使用假控制/数据通道及临时目录完成协议验收，
`net.sock` 另有本机 socket 回环基础测试。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)、[hash.md](hash.md)
