# 库能力 spec

- 模块：net / remadm
- 对照：`modules/remadmtcp.c`、`modules/remadmtcp.h`
- 状态：implemented（服务端与 94–96 客户端协议）

## 能力

1. **TLV 帧**：4 字节大端类型 + 4 字节大端长度 + 数据；类型 1 为 BUF、
   类型 2 为 UINT。UINT 按值编码 1/2/4 字节，解码兼容 8 字节高 32 位为 0。
2. **认证**：命令 1；双方各发送 32 字节随机数并计算
   `MD5(client_random || server_random || password)`，口令缺省 `netwox`。
3. **弱流加密**：命令 3；读写方向各自重新握手生成独立 MD5 种子，再用
   `dat.xor` 派生 1024 字节流密钥；确认帧之后整条连接的两个方向独立加解密。
4. **操作命令**：命令 2 QUIT；4 EXEC；5 GET；6 PUT。数据采用连续 BUF
   分块、空 BUF 结束、跟随 UINT 状态码的结构。
5. **服务端会话**：未认证或策略禁止时返回 netwox 错误码；
   EXEC 输出和返回码分离；GET/PUT 路径限制在 `rootdir` 内并拒绝符号链接
   穿越；单个会话错误不终止 mulser。

## Zig 形状

`net.remadm.Config`、`ExecOutcome`、`RandomSource`、`DeterministicRandom`、
`computeAuthHash`、`appendBuf` / `appendUint32` 与
`serve(allocator, io, transport, config, random_source, executor)`，以及
`ClientSession(Transport)` 的 `cypher` / `auth` / `exec` / `get` / `put` /
`quit`。
传输只要求 `read(buffer, timeout_ms)` 与 `write(bytes)`，复用 TCP 客户端与
假连接。`executor` 由 CLI 注入，库层不直接拼接 shell。
`ExecOutcome.exited_normally` 区分返回码与信号中断，供 126 输出结果。

## 验收

- [x] `remadm_tlv_uint_and_buf_encoding`
- [x] `remadm_auth_hash_order`
- [x] `remadm_deterministic_random_sequence`
- [x] CLI `t093_serve_mulser`：双连接认证与 QUIT
- [x] CLI `t093_exec_get_put_roundtrip`：EXEC、GET、PUT 完整往返
- [x] CLI `t093_cypher_handshake_and_encrypted_quit`：双轮密钥与加密 QUIT
- [x] CLI `t094_executes_command`：客户端认证、命令执行与输出
- [x] CLI `t094_cypher_roundtrip`：客户端先 cypher 后 auth 的完整加密往返
- [x] CLI `t095_gets_remote_file`：客户端下载到标准输出与本地文件
- [x] CLI `t096_puts_file`：客户端上传本地文件分块

## 已知缺口

- 路径限制为词法 jail 加符号链接检查，尚不复刻 netwib 生成的错误码文本。

## 依赖

[dat.md](dat.md)、[hash.md](hash.md)、[net-sock.md](net-sock.md)
