# 库能力 spec

- 模块：net / host
- 对照：`netwib-doc_html/` 主机名解析语义 + `netwib_ip_init_buf_best`
- 状态：implemented

## 能力

- 接受 RFC 1123 主机名，通过 Zig 标准库 `std.Io.net.HostName.lookup`
  走操作系统 resolver（后端支持 hosts、DNS 与平台配置）。
- `resolveFirstIp` 对齐 `netwib_ip_init_buf_best` 的 HN4→HN6 顺序：存在
  IPv4 时优先返回 IPv4，仅存在 IPv6 时返回 IPv6；不在这一层做端口连接。
- 非法主机名返回 `InvalidParameter`；未知主机、无地址、nameserver 失败或
  resolver 配置失败统一映射为 `NotAvailable`。
- `FakeHostResolver` 提供单组主机名映射并记录最后一次查询，供工具测试
  和回放注入。
- `resolveAll(allocator, hostname)` 按 resolver 顺序返回全部 IPv4/IPv6 地址
  及可选 canonical name；不缓存、不建立应用层连接。
- `FakeHostResolver` 支持主地址 + 追加地址和 canonical name，供多地址回放。
- 设置 `dns_server` / `dns_port` / `dns_timeout_ms` 时绕过系统 resolver，
  复用 `pkt/dns` 直接查询显式 DNS server 的 A、AAAA 与 PTR；UDP 截断自动
  回退 TCP。
- `resolveNames` 先查 `/etc/hosts`，再按 `/etc/resolv.conf` nameserver 顺序
  查询 PTR，返回主名与别名/额外 PTR 名称列表；显式 server 时直接查询 PTR。
- `DnsQuery` 查询回调与 `resolveAllWithDnsQuery` / `resolveNamesWithDnsQuery`
  提供无网络注入点；`ReverseResolution` 由调用方 `deinit` 释放。

## Zig 形状

`SystemHostResolver{ .io, .allocator?, .dns_server?, .dns_port?, .dns_timeout_ms? }` 与
`FakeHostResolver` 均暴露 `resolveFirstIp` / `resolveAll`；系统后端还提供
`resolveAllAt` / `resolveNamesAt` / `resolveNames`。`resolveAll` 返回
`ResolvedHost{ addresses, canonical_name }`；`resolveNames` 返回
`ReverseResolution{ allocator, names }`，均由调用方 `deinit`。首地址路径
等待 IPv4 或队列结束，避免错误地优先返回 IPv6；全地址路径消费至队列关闭
并等待 lookup 完成，保证栈上队列与 canonical name 缓冲生命周期安全。

## 非目标

- 不在本 spec 实现 DNS 报文编解码（见 [pkt-dns.md](pkt-dns.md)）
- 不实现 SRV/MX/独立 CNAME 查询（A/AAAA 应答内 CNAME 链仅用于 canonical name）
- 不缓存结果，不更改系统 hosts/resolver 配置

## 验收

- [x] `host_system_resolver_resolves_localhost`：系统后端解析本机回环地址
- [x] `host_system_resolver_rejects_invalid_name`：非法主机名显式失败
- [x] `host_fake_resolver_records_query_and_returns_mapping`：假解析器记录查询并返回映射
- [x] `host_system_resolver_collects_all_addresses_and_canonical_name`：系统后端收集全部地址与规范名
- [x] `host_fake_resolver_returns_all_addresses_and_canonical_name`：假解析器回放多地址与规范名
- [x] `host_explicit_dns_forward_a_then_aaaa`：显式 DNS server 依次查询 A/AAAA 并保留 IPv4 优先顺序
- [x] `host_explicit_dns_reverse_ptr`：显式查询 PTR 并解码反向名称
- [x] `host_hosts_and_resolv_conf_parsers`：hosts 别名与 resolv.conf nameserver 解析
- [x] `host_fake_resolver_returns_reverse_names`：假后端回放主名/别名并约束地址匹配

## 覆盖率

CI 不访问公网。`localhost` 覆盖系统 resolver 调度、IPv4 优先与 canonical
name；显式 DNS A/AAAA/PTR、hosts、resolv.conf 与假反向解析由注入查询器
覆盖；真实 UDP/TCP 53 与远端 DNS 路径不在 CI 制造网络请求。

## 落地记录

2026-12-10：新增 `ResolvedHost` 与 `resolveAll`；系统后端完整消费
`HostName.lookup` 结果队列，保留全部 IPv4/IPv6 地址并复制 canonical name；
假后端新增 `additional_addresses` / `canonical_name`。首地址路径保持不变。

后续补齐：`resolveFirstIp` 改为等待 IPv4 或队列结束，对齐 HN4 优先；
`SystemHostResolver` 增加显式 `dns_server` 与反向 `resolveNames`，通过
`pkt/dns` 查询 A/AAAA/PTR、解析 hosts/resolv.conf 并在 UDP truncated 时
回退 TCP；`DnsQuery` 注入点覆盖无网络测试。`net-host` 转为 implemented。

## 依赖

[err.md](err.md)、[net-addr.md](net-addr.md)
