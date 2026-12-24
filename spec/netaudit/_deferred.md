# 审计与暴力破解：feature-gated 实现

用户已明确要求补齐全部条目；实现已完成，但保持默认不进入发布二进制：
只有显式 `zig build -Denable-deferred-tools=true` 才注册、列目录、进入 Search
树并可分发。默认构建仍隐藏这些工具，避免把高风险实验工具无意带入发布面。

所有条目仅用于本机、隔离实验室或书面授权目标；禁止对未授权系统执行或进行公网
演示测试。自动化验收全部使用假嗅探/假发送/假流/脚本化回调，CI 不访问真实目标。

| 号 | 标题 | 原树节点（约） |
|----|------|----------------|
| 73 | Simulate presence (arp and ping) | netaudit / alive |
| 74 | Flood random fragments | netaudit IP |
| 75 | Switch CAM flood | netaudit ETH |
| 76 | Synflood | netaudit TCP |
| 77 | Predictable seqnum check | netaudit TCP |
| 78 | Reset every TCP packet | netaudit TCP |
| 79 | Acknowledge every TCP SYN | netaudit TCP |
| 80 | Periodically send ARP replies | netaudit ARP |
| 81 | Send ICMP4 timestamp | netaudit ICMP |
| 82 | Sniff + ICMP dest unreachable | netaudit ICMP |
| 83 | Sniff + ICMP time exceeded | netaudit ICMP |
| 84 | Sniff + ICMP parameter problem | netaudit ICMP |
| 85 | Sniff + ICMP source quench | netaudit ICMP |
| 86 | Sniff + ICMP redirect | netaudit ICMP |
| 98 | Flood syslog messages | syslog + flood |
| 101 | Brute force telnet | bruteforce |
| 130 | Brute force ftp | bruteforce |
| 131 | Brute force http (site) | bruteforce |
| 132 | Brute force http (proxy) | bruteforce |

实际为 19 个：73–86（14 个）+ 98 + 101 + 130–132（4 个）。

## 覆盖清单

| 号 | 默认发布 | 显式开启 | spec | 验收 |
|---:|---|---|---|---|
| 73 | 隐藏 | CLI + 测试 | [073](../netwox/netaudit/073.md) | 绑定/应答/参数错误 |
| 74 | 隐藏 | CLI + 测试 | [074](../netwox/netaudit/074.md) | IPv4/IPv6 首片+中间片 |
| 75 | 隐藏 | CLI + 测试 | [075](../netwox/netaudit/075.md) | 增量源 MAC / 固定载荷 |
| 76 | 隐藏 | CLI + 测试 | [076](../netwox/netaudit/076.md) | 随机 SYN / 端口范围 |
| 77 | 隐藏 | CLI + 测试 | [077](../netwox/netaudit/077.md) | SYN-ACK 匹配 / 超时输出 |
| 78 | 隐藏 | CLI + 测试 | [078](../netwox/netaudit/078.md) | RST+ACK / window=0 / 过滤 |
| 79 | 隐藏 | CLI + 测试 | [079](../netwox/netaudit/079.md) | SYN 范围过滤 / SYN+ACK |
| 80 | 隐藏 | CLI + 测试 | [080](../netwox/netaudit/080.md) | 周期 ARP reply |
| 81 | 隐藏 | CLI + 测试 | [081](../netwox/netaudit/081.md) | timestamp reply / 超时 |
| 82–86 | 隐藏 | CLI + 测试 | 共享 ICMP 错误编码与循环 | v4/v6 类型、code、pointer、redirect |
| 98 | 隐藏 | CLI + 测试 | [098](../netwox/syslog/098.md) | 16 字节随机可打印后缀 |
| 101 | 隐藏 | CLI + 测试 | [101](../netwox/telnet/101.md) | TELNET 会话与词表矩阵 |
| 130 | 隐藏 | CLI + 测试 | [130](../netwox/ftp/130.md) | FTP USER/PASS 结果分类 |
| 131 | 隐藏 | CLI + 测试 | [131](../netwox/http/131.md) | 站点 Basic Auth URL/状态分类 |
| 132 | 隐藏 | CLI + 测试 | [132](../netwox/http/132.md) | 代理 Basic Auth/407 分类 |

## 构建与测试

- 默认：`zig build test` 验证发布面不包含 19 个 deferred 入口。
- 显式：`zig build test -Denable-deferred-tools=true` 验证入口、help、schema、
  参数与回放行为。
- 两条路径都在 CI 与本地 pre-commit 脚本中执行。
