# 库能力 spec

- 模块：net / telnet
- 对照：`modules/telnet/telnet.c`、`telnet.h`；工具 99、100
- 状态：partial（RFC 854 基础 IAC、ECHO/SGA 协商、客户端数据路径、
  login/exec/logout 客户端会话与简化 shell 服务端已实现；子协商 SB/SE、
  LINEMODE 与并行服务端会话待续）

## 能力

1. **IAC 编码**：用户数据中的 `0xFF` 重复为 `FF FF`，裸 LF 前插入 CR，
   已有 CR LF 不重复插入。
2. **IAC 解码**：剥离固定命令，`FF FF` 还原为单字节 `0xFF`，将服务端
   `CR NUL` 规范化为 `CR LF`；跨读取的未完整命令保留到下一次。
3. **模式协商**：客户端缺省请求字符模式（`DO ECHO`、`DO SGA`），收到
   `WILL ECHO` 后确认；`WONT` 最多坚持 4 次后回退到行模式（`DONT ECHO`、
   `DONT SGA`）。
4. **其他选项**：不支持的 `DO/DONT` 回复 `WONT`，`WILL/WONT` 回复 `DONT`。

默认测试使用注入 TCP 事件与脚本键盘，不访问公网。

## Zig 形状

`net.telnet.Decoder` 保存协商状态、待处理 IAC 尾片与已解码输出；
`encodeUserData` 负责写入侧转义；工具 99 通过可注入输入源调用。

## 非目标

- 不解析 RFC 855 子协商参数
- 不实现 RFC 1184 LINEMODE
- 不做 TELNET 加密或现代终端协议

## 验收

- [x] `telnet_encode_escapes_iac_and_normalizes_eol`
- [x] `telnet_decode_handles_negotiation_and_data`
- [x] `telnet_line_mode_negotiation`

## 覆盖率

库代码目标 ≥ 95%。缺口：子协商、跨更多分片的协商完整性和服务端状态机待续。

## 依赖

[err.md](err.md)、[net-sock.md](net-sock.md)

## 落地记录

- 新增 `lib/nz_net/src/net/telnet.zig`：IAC 数据编解码、跨包尾片保存、
  ECHO/SGA 字符/行模式协商、重复坚持计数与行模式回退。
- 接入工具 99 `telnet-client`：默认字符模式、`-L` 行模式、真实 TCP 客户端、
  可注入输入源、registry stdin 标记与网络输出显示。
- 工具 100 `telnet-exec` 复用协议层，完成大小写不敏感登录/密码/shell
  提示符匹配、逐命令输出裁剪与 logout；命令等待使用各自 deadline。
- 工具 170 `telnet-server` 新增服务端协商角色、字符模式回显/退格、
  可选认证、IP 集合过滤、简化 shell 循环与可注入命令执行器；真实 TCP
  mulser 顺序接受多个连接。
