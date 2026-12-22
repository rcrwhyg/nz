# 库能力 spec

- 模块：net / nntp
- 对照：`modules/nntp/nntp.c`、`modules/nntp/nntpses.c`；工具 107–109、172–173
- 状态：implemented（NNTP 工具族所需会话均已实现）

## 能力

基于 TCP 文本通道的 NNTP 客户端（缺省端口 119、等待 60000 ms）：

1. **应答解析**：读取三位状态码与单行/多行正文；校验数字状态码和
   `-`/空格分隔符。
2. **会话**：`banner` 接受 200/201；`modeReader` 发送 `MODE READER`；
   `groupReply`/`group` 发送 `GROUP` 并接受 211，前者返回 owned `Reply`
   以读取 `<count> <low> <high> <group>`；`post` 执行 `POST` → 340 →
   点填充文章 → 结束点 → 240；`list` 发送 `LIST`、接受 215 并读取直到
   单独 `"."` 的正文行；`article` 发送 `ARTICLE`、接受 220 并读取反转义
   点填充的正文，423/430 映射为 `NotFound`；`xover` 发送
   `XOVER <first>[-<last>]`、接受 224 并读取反转义后的摘要行；`quit`
   等待 205。
3. **认证**：任一命令收到 480 时发送 `AUTHINFO USER`；收到 381 后发送
   `AUTHINFO PASS`，收到 281 后重试原命令。无用户名时不发认证命令并
   返回 `AuthRequired`。
4. **点填充**：每条以 `.` 开头的行写出时额外添加一个 `.`，正文结束后
   发送单行 `.\r\n`。
5. **文章构造**：复用 `net.smtp.MimeMessage`，设置 `newsgroups` 时输出
   `Newsgroups` 而不输出 `To`，并继续支持正文、附件与 multipart。
6. **LIST 行解析**：`parseListEntry` 按 `name last first status` 的十进制
   uint32 口径解析标准行；不符合该形状时由 CLI 原样输出。
7. **GROUP 范围解析**：`parseGroupRange` 按原版
   `%{*;uint32:08} %{uint32:08} %{uint32:08} ` 规则提取 low/high；
   不符合时由 CLI 原样输出 211 文本。
8. **XOVER 区间**：仅当 `last > first` 时写出 `first-last`，否则只写
   `first`；224 多行正文反转义点填充。

## Zig 形状

`net.nntp.Reply`、`Lines`、`ListEntry`、`parseListEntry`、`ArticleRange`、
`parseGroupRange`、`Config`、
`net.nntp.Client(Transport).banner/modeReader/groupReply/group/post/list/article/xover/quit`；
`smtp.MimeOptions.newsgroups`。

传输只要求与 `net.sock.TcpLineReader` 兼容的 `read/write` 通道，测试使用
`FakeTcpClient` 回放全部应答。

## 验收

- [x] `nntp_post_dot_stuffs_and_auths`
- [x] `nntp_list_reads_multiline_and_auths`
- [x] `nntp_parse_list_entry_matches_netwox_format`
- [x] `nntp_article_unstuffs_and_maps_not_found`
- [x] `nntp_group_reply_returns_211_message`
- [x] `nntp_parse_group_range_matches_netwox_format`
- [x] `nntp_xover_sends_range_and_unstuffs`
- [x] `nntp_xover_uses_single_number_when_last_not_greater`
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
- [x] CLI `t172_help_parses`
- [x] CLI `t172_prints_range`
- [x] CLI `t172_falls_back_to_raw_reply`
- [x] CLI `t172_defaults_parse`
- [x] CLI `t173_help_parses`
- [x] CLI `t173_downloads_overview`
- [x] CLI `t173_defaults_parse`

## 已知缺口

- 不做 NNTPS/STARTTLS。
- HEAD/BODY 暂不单独提供 CLI。
- 真实 TCP 互操作不在 CI；本轮使用假通道回放，不访问公网。
- 虚拟客户端、非零本地绑定和 IP 选项映射到现有 `NotImplemented` 边界。

## 依赖

[net-sock.md](net-sock.md)、[proto-smtp.md](proto-smtp.md)
