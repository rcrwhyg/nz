# ADR 0001：TLS 与密码学 provider

- 状态：accepted
- 日期：2026-12-10
- 范围：`nz-net` 密码学原语、TLS 客户端/服务端能力、DNSSEC 与 TLS 相关协议
- 关联：[library-selection.md](../../spec/modern/library-selection.md)、
  [m5-roadmap.md](../../spec/modern/m5-roadmap.md)

## 背景

DNSSEC、DoT、DoH 与 TLS 握手元数据都需要明确的密码学 provider。项目同时
受以下硬约束：

1. 核心与协议逻辑保持 pure Zig，默认构建零第三方依赖；
2. 禁止第三方动态库、运行时加载器和协议库内隐式 libc 依赖；
3. 解析与状态机需要显式 RNG、时间和内存上限；
4. Zig 0.17.1 的标准库 API 是现行基线；
5. 未通过许可证、链接、安全、互操作和退出策略审查的库不能进入构建。

## 选项

### A. Zig 标准库 provider（采用）

- 密码学原语：`std.crypto`；
- TLS 客户端：`std.crypto.tls.Client`；
- TLS 服务端：不提供；
- 包依赖：无；
- 客户端显式接收 240 字节熵、当前时间、读写缓冲、主机/CA 策略与可选密钥
  日志钩子；
- 局限：0.17.1 客户端不发送 ALPN，不提供 TLS 服务端，也不提供 QUIC 所需
  TLS 1.3 导出接口。

### B. 增加 `ianic/tls.zig`

- MIT，无 libc；本地 OpenSSL TLS 1.3 服务端与 ALPN 回显验证通过；
- 可补 TLS 1.3 服务端与 ALPN；
- 风险：无正式 release/tag，必须锁 commit；服务端不支持 TLS 1.2；尚未完成
  针对本项目的安全政策、模糊测试、资源上限和退出审计。

结论：保留为未来独立 provider 候选，不在本决策中接入默认构建。

### C. `zig-utils/zig-tls`

- 功能较全，但库模块强制 `link_libc = true`，把平台依赖带入协议库；
- 违反平台依赖隔离约束，且存在无 libc 候选。

结论：排除。

### D. OpenSSL / AWS-LC / BoringSSL 或运行时加载器

- 当前均引入第三方动态库或系统安装依赖；
- 违反默认发行物与平台白名单约束。

结论：排除。只有未来出现完全静态嵌入且通过独立安全/链接决策的形态才重开。

## 决策

### 1. 默认 provider

`nz` 的默认且唯一密码学 provider 为 `.zig_std`：

- 哈希、MAC、HKDF、AEAD、公钥签名与证书解析统一来自 `std.crypto`；
- 不引入第二套通用算法集合；
- 协议模块不得在默认路径内直接获取系统熵或墙钟；熵、时间和缓冲必须由调用
  边界显式注入。

### 2. TLS 能力

- 客户端：`std.crypto.tls.Client`，协商 TLS 1.2/1.3；
- 主机验证与 CA 策略沿用标准库选项；
- 密钥日志默认 `null`，只有显式启用才写出；
- 服务端：默认 provider 不支持；
- ALPN：默认 provider 不支持发送；TLS 线上元数据解析仍可识别 ALPN 扩展。

因此：

- DoT 与 HTTP/1.1 DoH 的协议核可基于标准库客户端场景设计；
- HTTP/2、HTTP/3 与 TLS 服务端不因本决策自动准入，仍需各自的依赖/能力门。

### 3. DNSSEC 验证算法基线

依据 RFC 9904（Obsoletes RFC 8624）的 DNSSEC Validation 列：

- 必须支持并采用：
  - RSASHA1（5）与 RSASHA1-NSEC3-SHA1（7）验证；
  - RSASHA256（8）；
  - RSASHA512（10）；
  - ECDSAP256SHA256（13）；
  - ECDSAP384SHA384（14）；
  - Ed25519（15）；
- DS 摘要：
  - SHA-1（1）仅用于兼容验证，禁止用于新生成 DS；
  - SHA-256（2）；
  - SHA-384（4）；
- Ed448（16）在标准库没有现成原语，先明确返回不支持，不伪装验证成功；
- SHA-1 的“可验证”与“可签名”分离；本工具箱不实现 DNSSEC 签名器。

## 后果

- DNSSEC、TLS 握手元数据与 DoT/DoH 协议核不需要新增依赖即可推进；
- 默认构建继续为零第三方依赖；
- TLS 服务端与 ALPN 客户端能力明确标为不可用，不通过隐式 libc 或动态库补齐；
- 未来若需要 `ianic/tls.zig`，必须先固定 commit、完成安全/链接/模糊与退出
  审查，并通过 `nz` 依赖决策，不能直接从本轮决策推导为自动批准。

## 重新评估条件

1. 标准库 TLS 客户端出现安全或互操作缺陷，阻断 DoT/DoH；
2. 需要 TLS 1.2/1.3 服务端或 ALPN 客户端能力且没有纯 Zig 标准库路径；
3. `ianic/tls.zig` 发布固定 tag 并完成安全与资源上限审查；
4. Zig 标准库增加 ALPN、服务端或 QUIC TLS 导出接口。
