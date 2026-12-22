# 库能力 spec

- 模块：net / irc
- 对照：`modules/irc/irc.c`、`modules/irc/ircses.c`；工具 152–154、178
- 状态：implemented（IRC 工具族所需会话均已实现）

## 能力

IRC 文本协议（缺省端口 6667）：

1. **行解析**：按 `[:prefix] command <parameters>` 解析；识别 JOIN、KICK、
   NICK、NOTICE、PART、PING、PRIVMSG、QUIT（大小写不敏感）及三位数字
   应答码，其余归入 unknown；`:` 前缀缺少空格时返回协议错误。
2. **命令编码**：输出 `command [parameter] [:trailing]\r\n`；拒绝包含
   CR/LF 的命令与参数。
3. **注册**：可选 PASS（仅非空）、NICK、USER；USER 参数使用本地与远端
   IPv4/IPv6 文本，realname 为空时回退到 username。
4. **会话**：支持发送原始命令行（追加 CRLF）、PONG、PRIVMSG、JOIN、QUIT，
   以及从 TCP 文本流按行读取；`waitReady` 在注册后自动回复 PING 并等待
   PING 或 376 结束 READY。

## Zig 形状

`net.irc.Command`、`ParsedLine`、`LineEvent`、`parseLine`、
`formatCommand`、`net.irc.Client(Transport).register/waitReady/sendRaw/pong/privmsg/join/quit/readLine`。

传输要求与 `net.sock.TcpLineReader` 兼容；测试使用 `FakeTcpClient`。

## 验收

- [x] `irc_parse_line_prefix_command_parameters`
- [x] `irc_format_command_matches_rfc`
- [x] `irc_register_orders_pass_nick_user`
- [x] `irc_register_defaults_realname_to_username`
- [x] `irc_read_line_and_send_pong`
- [x] `irc_join_command`
- [x] `irc_wait_ready_stops_on_motd_end`
- [x] `irc_wait_ready_answers_ping_and_stops`
- [x] CLI `t152_help_parses`
- [x] CLI `t152_registry_stdin`
- [x] CLI `t152_nick_user_registration`
- [x] CLI `t152_answers_ping`
- [x] CLI `t152_join_privmsg_and_part`
- [x] CLI `t153_help_parses`
- [x] CLI `t153_lists_channels`
- [x] CLI `t153_defaults_parse`
- [x] CLI `t154_help_parses`
- [x] CLI `t154_joins_and_listens`
- [x] CLI `t154_defaults_parse`
- [x] CLI `t178_help_parses`
- [x] CLI `t178_probe_quit`
- [x] CLI `t178_defaults_parse`

## 已知缺口

- 不做 IRC over TLS/STARTTLS。
- 真实 TCP 互操作不在 CI；本轮使用假通道回放。
- 交互循环在每次 stdin 读取前轮询网络，未实现终端 Control-R 异步刷新。

## 依赖

[net-sock.md](net-sock.md)
