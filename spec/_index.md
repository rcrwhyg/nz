# 相位与功能族

闸门：骨架 → 抽文档 → skills 正文 → spec → 包/CLI/工具 0 → 按族实现 → 第一阶段 tag → 现代化 M0-M5 → GUI/TUI（闸 6/M6）→ M7。

一次任务 = 表中一行里的**一个**可验收单元（一个工具或一块库能力），不要整族一次做完。确认后才提交；同笔修补可 amend（含 CI 失败），见 `.cursor/rules/04-git.mdc`。

验收口径：本项目是“能力全集覆盖”而非“逐项 1:1 克隆”。只要功能不遗漏、语义可映射、契约可测，即可通过；不要求保留原命令分组、内部实现路径或 Tcl/Tk 交互细节。

## 相位

1. 库骨架：err/dat 子集、pkt 编解码、net 地址/设备 — draft 见 [netwib/README.md](netwib/README.md)
2. CLI 注册表 + **`nz-arg` MVP** + **工具 0** — 注册表见 [netwox/registry.md](netwox/registry.md)；解析器见 [nz-arg/README.md](nz-arg/README.md)；工具 0 见 [netwox/README.md](netwox/README.md)
3. 信息：1–6、12–13、169、187、213、218 — 状态见 [netwox/info/README.md](netwox/info/README.md)
4. 非网络/文件：21–31、127–129、186、191、216、219–221、190 — draft 见 [netwox/files/README.md](netwox/files/README.md)
5. record：14–20 — draft 见 [netwox/record/README.md](netwox/record/README.md)
6. sniff：7–11 — draft 见 [netwox/sniff/README.md](netwox/sniff/README.md)
7. spoof：32–48、140–147、192 — draft 见 [netwox/spoof/README.md](netwox/spoof/README.md)
8. ping / traceroute / scan：49–72、148–151、214–215 — draft 见 [netwox/diagnose/README.md](netwox/diagnose/README.md)
9. 通用 client/server/relay/perf/bridge：87–92、110、155–158、183–185 — draft 见 [netwox/transport/README.md](netwox/transport/README.md)
10. 应用协议按族（一族一闸，族内仍一工具一提交）：DNS — draft 见 [netwox/dns/README.md](netwox/dns/README.md)；HTTP — draft 见 [netwox/http/README.md](netwox/http/README.md)；FTP/TFTP — draft 见 [netwox/ftp/README.md](netwox/ftp/README.md)；DHCP — draft 见 [netwox/dhcp/README.md](netwox/dhcp/README.md)；SMTP — draft 见 [netwox/smtp/README.md](netwox/smtp/README.md)；SNMP — draft 见 [netwox/snmp/README.md](netwox/snmp/README.md)；SMB — draft 见 [netwox/smb/README.md](netwox/smb/README.md)；TELNET — draft 见 [netwox/telnet/README.md](netwox/telnet/README.md)；SYSLOG — draft 见 [netwox/syslog/README.md](netwox/syslog/README.md)；IRC — draft 见 [netwox/irc/README.md](netwox/irc/README.md)；NNTP — draft 见 [netwox/nntp/README.md](netwox/nntp/README.md)；SNTP — draft 见 [netwox/sntp/README.md](netwox/sntp/README.md)；IDENT — draft 见 [netwox/ident/README.md](netwox/ident/README.md)；WHOIS — draft 见 [netwox/whois/README.md](netwox/whois/README.md)
11. remadm：93–96、126 — draft 见 [netwox/remadm/README.md](netwox/remadm/README.md)
12. 现代化 M0-M5（闸 5 后、闸 6 前）：M0 契约与 M1 统一模型已落盘（M1 待 review），M2-M5 待后续；详见 [modernization.md](../doc/modernization.md) 与 [modern/README.md](modern/README.md)
13. GUI/TUI（闸 6/M6）：在现代化 M0-M5 后实施 Search / Form / Run / History / Clipboard / Local_info / Remote_info（native 包，选型待拍板）— draft 见 [netwag/README.md](netwag/README.md)
14. M7：在 GUI 主线后完成打包、跨平台分发、生态互操作和可选外部接口
注：73–86、98、101、130–132 的 19 个 deferred 原版工具属于第一阶段闸 5 收口范围，按既有单独批准与授权规则补齐并进入 verified；不得推迟到 M7 之后。

应用协议工具号见 [doc/inventory.md](../doc/inventory.md)。

## 依赖

库能力 → CLI → 无特权工具 → record/sniff/spoof → 诊断 → 通用传输 → 协议族 → remadm → 第一阶段 tag → 现代化 M0-M5 → GUI/TUI（闸 6/M6）→ M7。
