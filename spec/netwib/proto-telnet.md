# 库能力 spec

- 模块：net / telnet
- 对照：`modules/telnet/telnet.c`、`telnet.h`；工具 99、100、170
- 状态：implemented（RFC 854 固定命令 IAC、数据路径、ECHO/SGA 协商与回退、
  服务端控制事件，以及工具 99/100/170 的收发路径均已实现；上游自身不实现
  RFC 855 SB/SE 子协商参数和 RFC 1184 LINEMODE）

## 能力

1. **IAC 编码**：用户数据中的 `0xFF` 重复为 `FF FF`，裸 LF 前插入 CR，
   已有 CR LF 不重复插入。
2. **IAC 解码**：剥离固定命令，`FF FF` 还原为单字节 `0xFF`，将服务端
   `CR NUL` 规范化为 `CR LF`；跨读取的未完整命令保留到下一次。
3. **模式协商**：客户端缺省请求字符模式（`DO ECHO`、`DO SGA`），收到
   `WILL ECHO` 后确认；`WONT` 最多坚持 4 次后回退到行模式（`DONT ECHO`、
   `DONT SGA`）。
4. **其他选项**：不支持的 `DO/DONT` 回复 `WONT`，`WILL/WONT` 回复 `DONT`。
5. **服务端控制事件**：服务端收到 `IAC IP` 置位 `ctrl_c`，`IAC SUSP` 置位
   `ctrl_z`；输入数据中的 `0x03`、`0x04`、`0x1A` 分别置位 `ctrl_c`、
   `ctrl_d`、`ctrl_z`。客户端模式保持这些标志关闭；工具 170 在行读取开始
   清除 `ctrl_d`，收到 Ctrl-D 后结束当前会话。

默认测试使用注入 TCP 事件与脚本键盘，不访问公网。

## Zig 形状

`net.telnet.Decoder` 保存协商状态、服务端 `ServerState` 控制事件、待处理
IAC 尾片与已解码输出；`encodeUserData` 负责写入侧转义；工具 99/100/170
通过可注入通道调用。

## 非目标

- 不解析 RFC 855 SB/SE 子协商参数（对照 `telnet.c` 顶部注释明确不使用）
- 不实现 RFC 1184 LINEMODE（对照 `telnet.h` 与 `telnet.c` 明确未实现，
  原版请求 LINEMODE 时回退字符模式）
- 不做 TELNET 加密或现代终端协议

## 验收

- [x] `telnet_encode_escapes_iac_and_normalizes_eol`
- [x] `telnet_decode_handles_negotiation_and_data`
- [x] `telnet_line_mode_negotiation`
- [x] `telnet_server_control_signals`
- [x] `telnet_server_negotiation_and_unsupported_options`
- [x] `telnet_negotiation_resumes_across_fragments`
- [x] `telnet_character_fallback_after_insist_limit`
- [x] `t170_ctrl_d_ends_session`

## 覆盖率

库代码目标 ≥ 95%。真实 TCP 互操作不在 CI；SB/SE 与 RFC 1184 LINEMODE 按
上游现状保持非目标。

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
- 补齐服务端控制状态：`IAC IP/SUSP` 与数据 `0x03/0x04/0x1A` 映射到
  `ServerState`，工具 170 的读取循环按原版在每轮开始时清除 `ctrl_d`，
  收到 Ctrl-D 后结束会话。新增服务端协商角色、不支持选项回复、跨分片协商、
  四次坚持回退和 `t170_ctrl_d_ends_session` 验收；SB/SE 与 RFC 1184
  LINEMODE 更正为上游同口径非目标，`proto-telnet` 转为 implemented。
