# ADR 0002：M5 暂缓 QUIC、HTTP/2 与 HTTP/3

- 状态：accepted
- 日期：2026-12-10
- 范围：M5 协议准入；QUIC、HTTP/2、HTTP/3 与依赖 QUIC 的协议栈
- 关联：[0001-tls-crypto-provider.md](0001-tls-crypto-provider.md)、
  [library-selection.md](../../spec/modern/library-selection.md)、
  [m5-roadmap.md](../../spec/modern/m5-roadmap.md)

## 背景

M5 排期中，QUIC/HTTP/2/HTTP/3 需要单独的依赖与实现边界决策。当前环境使用
Zig 0.17.1，项目硬约束要求默认构建 pure Zig、零第三方动态依赖，并且协议
实现必须有明确标准、资源上限、负面测试、模糊测试和可退出策略。

本地标准库核对结果：

1. `std.http.Version` 仅包含 HTTP/1.0 与 HTTP/1.1，没有 HTTP/2、HTTP/3 或
   QPACK 实现；
2. `std.crypto.tls.Client.Options` 不接收 ALPN 列表；
3. `std.crypto.tls.Client` 不提供 QUIC 所需的 TLS 1.3 密钥导出、握手消息
   输出和传输参数接口；
4. 标准库没有 `std.quic`、HTTP/2 或 HTTP/3 模块。

外部候选仍有未关闭的准入门：

- `zigstack/zquic` 与 `c4milo/colibri` 的公开最低版本均低于当前 0.17.1；
- 尚未完成 0.17.1 干净缓存构建、固定发布版本/包哈希、LICENSE/链接审计、
  安全声明、fuzz、互操作和退出策略审查；
- `zig-utils/zig-tls` 因强制 `link_libc` 已按 ADR 0001 排除。

## 选项

### A. 在 M5 引入第三方 QUIC/HTTP 库

可以在已有调研候选上做 spike，但当前没有候选同时满足 0.17.1、版本固定、
纯 Zig/静态嵌入、无隐式平台依赖、安全审查和可退出策略。直接写入默认构建
会绕过项目依赖门。

### B. 在 `nz-net` 自研 QUIC/HTTP/2/HTTP/3

协议状态机、拥塞控制、恢复、0-RTT、QPACK、流调度与 TLS 1.3 导出都需要
独立工程和安全审查。该项超出 M5 的非 RTC 协议收口范围，也会重复建设已有
候选生态。

### C. M5 明确暂缓，保留可复核的重新准入条件（采用）

M5 不实现、不引入 QUIC/HTTP/2/HTTP/3，也不提供半成品入口；DoH 只交付
RFC 8484 的 HTTP/1.1 消息与 DNS 语义，不依赖 ALPN 或 HTTP/2。

## 决策

M5 暂缓 QUIC、HTTP/2 与 HTTP/3：

- 不把任何 QUIC/HTTP/2/HTTP/3 包加入 `build.zig.zon`；
- 不新增 `std.http` 之外的自研传输栈；
- DoH 的当前契约为 HTTP/1.1、`Content-Length` 单消息，明确拒绝
  `Transfer-Encoding`；
- 重新准入前，至少满足以下任一能力条件：
  1. Zig 标准库提供可用的 ALPN、QUIC TLS 导出与 HTTP/2 或 HTTP/3 基础；
  2. 某个纯 Zig 候选发布固定版本与包哈希，通过 0.17.1 构建、平台/链接审计、
     许可证、资源上限、fuzz、互操作、安全和退出策略审查。

## 后果

- M5 非 RTC 队列可以在不偷渡依赖的情况下收口到 `rivulet` 共享库接入边界；
- DoT/DoH、TLS 元数据与 DNSSEC 不受该决定阻塞；
- HTTP/2/HTTP/3 的现代协议能力保留为显式未准入项，未来以新 ADR 重开，
  不通过修改本 ADR 的实施范围暗中引入。
