# 库能力 spec

- 模块：net / nntp
- 对照：`modules/nntp/nntp.c`、`modules/nntp/nntpses.c`；工具 107–109
- 状态：partial（工具 107–109 所需会话已实现；172/173 待续）

## 能力

基于 TCP 文本通道的 NNTP 客户端（缺省端口 119、等待 60000 ms）：

1. **应答解析**：读取三位状态码与单行/多行正文；校验数字状态码和
   `-`/空格分隔符。
2. **会话**：`banner` 接受 200/201；`modeReader` 发送 `MODE READER`；
   `group` 发送 `GROUP` 并等待 211；`post` 执行 `POST` → 340 → 点填充
   文章 → 结束点 → 240；`list` 发送 `LIST`、接受 215 并读取直到单独
   `"."` 的正文行；`article` 发送 `ARTICLE`、接受 220 并读取反转义点填充
   的正文，423/430 映射为 `NotFound`；`quit` 等待 205。
3. **认证**：任一命令收到 480 时发送 `AUTHINFO USER`；收到 381 后发送
   `AUTHINFO PASS`，收到 281 后重试原命令。无用户名时不发认证命令并
   返回 `AuthRequired`。
4. **点填充**：每条以 `.` 开头的行写出时额外添加一个 `.`，正文结束后
   发送单行 `.\r\n`。
5. **文章构造**：复用 `net.smtp.MimeMessage`，设置 `newsgroups` 时输出
   `Newsgroups` 而不输出 `To`，并继续支持正文、附件与 multipart。
6. **LIST 行解析**：`parseListEntry` 按 `name last first status` 的十进制
   uint32 口径解析标准行；不符合该形状时由 CLI 原样输出。

## Zig 形状

`net.nntp.Reply`、`Lines`、`ListEntry`、`parseListEntry`、`Config`、
`net.nntp.Client(Transport).banner/modeReader/group/post/list/article/quit`；
`smtp.MimeOptions.newsgroups`。

传输只要求与 `net.sock.TcpLineReader` 兼容的 `read/write` 通道，测试使用
`FakeTcpClient` 回放全部应答。

## 验收

- [x] `nntp_post_dot_stuffs_and_auths`
- [x] `nntp_list_reads_multiline_and_auths`
- [x] `nntp_parse_list_entry_matches_netwox_format`
- [x] `nntp_article_unstuffs_and_maps_not_found`
- [x] `mailex_newsgroup_header`
- [x] CLI `t107_help_parses`
- [x] CLI `t107_posts_message`
- [x] CLI `t107_defaults_parse`
- [x] CLI `t107_authenticates_on_480`
- [x] CLI `t108_help_parses`
- [x] CLI `t108_lists_newsgroups`
- [x] CLI `t108_authenticates_on_480`
- [x] CLI `t108_defaults_parse`
- [x] CLI `t109_help_parses`
- [x] CLI `t109_downloads_articles`
- [x] CLI `t109_defaults_parse`

## 已知缺口

- 当前覆盖 107–109 所需会话命令；XOVER 及对应 CLI 随 173 扩展，
  172 复用现有 GROUP；HEAD/BODY 暂不单独提供。
- 不做 NNTPS/STARTTLS。
- 真实 TCP 互操作不在 CI；本轮使用假通道回放，不访问公网。
- 虚拟客户端、非零本地绑定和 IP 选项映射到现有 `NotImplemented` 边界。

## 依赖

[net-sock.md](net-sock.md)、[proto-smtp.md](proto-smtp.md)
