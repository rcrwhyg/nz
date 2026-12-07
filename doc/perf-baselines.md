# 性能基线（手工维护，非生成）

`zig build bench`（强制 ReleaseFast）的基线记录。数字随机器变化，仅用于：
同机回归对比、与 netwox 5.39 同机对照（对照值补「netwox」列）。
**不进 CI 硬门**。每次记录注明日期与机器。

## 基线 1 — 2026-12-07，Apple M 系列（macOS，Darwin 27）

| 基准 | min ns/op | mean ns/op | ops/s (min) | netwox 5.39 对照 |
|---|---:|---:|---:|---|
| checksum/64B | 14 | 17 | 71.4 M | 待补 |
| checksum/1500B | 439 | 444 | 2.28 M | 待补 |
| checksum/9000B | 2773 | 2790 | 361 k | 待补 |
| packetgen/eth+ipv4+udp/1500B | 532 | 537 | 1.88 M | 待补 |

## netwox 同机对照方法

1. 用对照源编译 netwox 5.39.0（只读目录外另行 build）。
2. 选定等价操作（如 tool 39/139 类包生成、校验和路径），同机同负载计时。
3. 数据写入上表「netwox 5.39 对照」列，注明 netwox 侧命令与口径。
