# 技术决策记录

本目录保存跨模块、安全敏感或难以回滚的工程决策。小型实现选择仍留在对应
`spec/modern/` 文档中，不为每个细节建立 ADR。

| ADR | 标题 | 状态 |
|---|---|---|
| [0001](0001-tls-crypto-provider.md) | TLS 与密码学 provider | accepted |
| [0002](0002-quic-http-deferral.md) | M5 暂缓 QUIC、HTTP/2 与 HTTP/3 | accepted |
