# nz

[English](README.md)

分两阶段复兴 Laurent Constantin 的 **netwib + netwox + netwag 5.39.0**：先完整复刻能力全集，再进化为现代化网络工具箱。

仓库：<https://github.com/rcrwhyg/nz>
许可证：[GPL-3.0-only](LICENSE)

## 三层产品

| 层 | 原组件 | 包 | 说明 |
|----|--------|-----|------|
| 库 | netwib | `nz-net` | 网络能力，不复制 C API |
| 解析 | toolarg/arg | `nz-arg` | nz 风格参数解析（无第三方参数库） |
| CLI | netwox | `nz` | 数字工具号 + 具名子命令（双模式） |
| GUI | netwag | `nz-gui` | 现代化 M0-M5 后、闸 6/M6 实施的 native GUI 工作台，不用 webview |

第一阶段已完成并由不可变 tag `v0.1.0` 封存，其中包括全部 224 个数字入口与旧工具 0 行协议。该 tag 中 19 个后置审计/爆破工具受 feature gate 控制，需显式使用 `-Denable-deferred-tools=true`，审计状态见 `doc/alignment-matrix.md`。

现代化 M0-M4 已提交并推送，M5 的非 RTC 协议队列已实现至 `rivulet` 共享库接入边界。M3 新增统一安全网关：`local`/`lab`/`privileged` 能力 profile、目标范围授权、restricted 显式启用、危险操作确认、dry-run 计划、版本化审计回执、隐私/保留策略与 API 防绕过边界；compat 收口已从现代产品移除 `nz compat` 与 `-Denable-compat-profile`。M4 新增 `nz_net.sys.pcapng` 与 `nz_net.lab`，提供确定性 PCAPNG 生成、故障注入、IP/TCP 流重组、HTTP 字段查询、过滤导出、TTL/TCP window 改写与时间轴回放，并通过 `nz lab scenario|analyze|filter|replay` 暴露；macOS 特权探针修复见 `d76b021`。M5 已在 `cbfa12c` 落地 RFC 9915 DHCPv6 线格式编解码，并新增角色化语义校验、sans-I/O 客户端状态机、确定性重传调度以及 M4 DHCPv6 事务分析/回放字段；同时提供 RFC 9776 IGMPv3 与 RFC 9777 MLDv2 线格式编解码、v1/v2 兼容报文、RFC 9279 扩展校验、SDK 导出与 `nz proto igmp|mld parse|build`。组播 sans-I/O 状态机现已覆盖监听者过滤、State-Change 重传、查询响应调度、Querier 选举、路由器 INCLUDE/EXCLUDE 成员表、Table 8/9 状态转移、组/源计时器、Last Member Query 调度、IGMPv1/v2 与 MLDv1 兼容模式翻译、IANA SSM-aware 策略、可配置兼容模式禁用开关以及有界限速结构化警告。M4 组播分析现已按组聚合 IGMP/MLD、校验协议校验和、统计重传、按协议/组过滤并提供逐帧回放。`nz lab scenario --profile multicast` 可生成带故障注入的确定性 IGMP/MLD 场景，`--profile multicast-boundary` 生成多接口证据路径，`--profile multicast-lmq` 通过 Querier 状态机生成组/源特定查询与 Last Member Query 重传；`lab analyze` 可分类 routed/bridged/inconsistent 转移并关联成员证据，replay 暴露特定查询、最大响应时间与 S flag。TShark 5.0.1 差分确认了线上字段和路径证据，并发现修复 MLDv2 `ff02::16` 目的地址常量；组播 M5 功能计划现已收口，真实环境互通保留为后续验证。M5 还通过 ADR 0001 定案 Zig 标准库 TLS/密码学 provider，新增明文 TLS 握手元数据解析、基于 RFC 4034/4035/5155/9904 的 DNSSEC 记录解析与 RSA/ECDSA/Ed25519 验证，并通过 `nz proto tls|dnssec|dot|doh` 提供 DoT 帧与 RFC 8484 HTTP/1.1 DoH 消息编解码。由于 Zig 0.17.1 缺少 ALPN、HTTP/2-3 与 QUIC TLS 导出接口，QUIC、HTTP/2 与 HTTP/3 按 ADR 0002 明确暂缓。早期 RTP/RFC 8285 编解码已冻结，RTC 与流媒体网络协议实现统一由 `rivulet` 共享库负责。下一道停线是接入经审批的 `rivulet` 共享库，目前尚未添加任何 `rivulet` 依赖。M5 收口后再进入闸 6/M6，详见 `doc/modernization.md`、`spec/modern/m5-roadmap.md`、`spec/modern/rivulet-requirements.md`、`doc/decisions/` 与 `doc/architecture-audit.md`。

`README.md`（英文，默认）与 `README.zh.md` 必须同步更新。

## 构建

需要 Zig 0.17.x（`build.zig.zon` 的 `minimum_zig_version` 为下限）。零第三方运行时依赖。

```bash
zig build
zig build test
pre-commit install
pre-commit run --all-files
```

对照源 `netw-ib-ox-ag-5.39.0/` 仅本地只读，不进 git。

## 现代 CLI

`modern` 是唯一运行时 profile。第一阶段数字命令与工具 0 只保留在不可变 `v0.1.0` tag：

```bash
nz catalog --json
nz schema file-md5 --json
nz doc file-md5
nz run --output json --timeout-ms 10000 --drop-policy block file-md5 -f README.md
nz run --output json --capability-profile privileged --authorize device:eth0 --dry-run sniff --device eth0
nz run --output ndjson file-md5 -f README.md
nz lab scenario --output lab.pcapng --seed 42 --json
nz lab analyze --input lab.pcapng --json
nz lab filter --input lab.pcapng --output filtered.pcapng --host 10.10.0.2 --port 8080 --json
nz lab replay --input lab.pcapng --ndjson
nz proto igmp parse --input igmp-query.raw --json
nz proto mld build --output mld-query.raw --type query-v2 --source fe80::1 --destination ff02::16 --json
```

根包导出共享的 `nz` 库模块（`api`、`tool_model`、`contract`、`protocol`、`privacy`、`security`、`session`、`session_protocol`），`nz_net.sdk` 暴露确定性假后端、报文/过滤器类型、golden 字节断言与 `sdk.deterministic` 实验室入口。

## 授权使用

嗅探、伪造、扫描仅用于本机、实验室或书面授权目标。

## 文档

- [AGENTS.md](AGENTS.md) — 范围、闸门、约束
- [CONTRIBUTING.md](CONTRIBUTING.md) — 贡献与质量门
- [SECURITY.md](SECURITY.md) — 漏洞报告
- [doc/](doc/README.md) — 对照摘录
- [spec/](spec/README.md) — 任务说明
- [skills/](skills/README.md) — 技能索引
