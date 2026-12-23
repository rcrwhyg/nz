# 库能力 spec

- 模块：net / host
- 对照：`netwib-doc_html/` 主机名解析语义 + `netwib_ip_init_buf_best`
- 状态：partial（首期：系统主机名到首个 IPv4/IPv6 地址解析 + 假解析器；
  已补全部地址与 canonical name；显式 DNS server 与反向解析待续）

## 能力

- 接受 RFC 1123 主机名，通过 Zig 标准库 `std.Io.net.HostName.lookup`
  走操作系统 resolver（后端支持 hosts、DNS 与平台配置）。
- 返回解析结果中的首个 IPv4 或 IPv6 地址；不在这一层做端口连接。
- 非法主机名返回 `InvalidParameter`；未知主机、无地址、nameserver 失败或
  resolver 配置失败统一映射为 `NotAvailable`。
- `FakeHostResolver` 提供单组主机名映射并记录最后一次查询，供工具测试
  和回放注入。
- `resolveAll(allocator, hostname)` 按 resolver 顺序返回全部 IPv4/IPv6 地址
  及可选 canonical name；不缓存、不建立应用层连接。
- `FakeHostResolver` 支持主地址 + 追加地址和 canonical name，供多地址回放。

## Zig 形状

`SystemHostResolver{ .io }` 与 `FakeHostResolver` 均暴露
`resolveFirstIp(hostname) err.Error!IpAddress`；`resolveAll(allocator, hostname)`
返回由调用方 `deinit` 的 `ResolvedHost{ addresses, canonical_name }`。首地址
路径取到首个地址后取消剩余任务；全地址路径消费至队列关闭并等待 lookup
完成，确保栈上队列与 canonical name 缓冲生命周期安全。

## 非目标

- 不在本 spec 实现 DNS 报文编解码（见 [pkt-dns.md](pkt-dns.md)）
- 不在此阶段实现反向解析、SRV/MX/CNAME 查询或显式 nameserver 配置
- 不缓存结果，不更改系统 hosts/resolver 配置

## 验收

- [x] `host_system_resolver_resolves_localhost`：系统后端解析本机回环地址
- [x] `host_system_resolver_rejects_invalid_name`：非法主机名显式失败
- [x] `host_fake_resolver_records_query_and_returns_mapping`：假解析器记录查询并返回映射
- [x] `host_system_resolver_collects_all_addresses_and_canonical_name`：系统后端收集全部地址与规范名
- [x] `host_fake_resolver_returns_all_addresses_and_canonical_name`：假解析器回放多地址与规范名

## 覆盖率

CI 不访问公网。系统解析的远端 DNS 路径不在单元测试内制造网络请求；
`localhost` 覆盖 resolver 调度与首个地址提取，错误与真实工具路径由
`FakeHostResolver` 覆盖；多地址与规范名由系统 `localhost` 和假多地址样例
分别覆盖。

## 落地记录

2026-12-10：新增 `ResolvedHost` 与 `resolveAll`；系统后端完整消费
`HostName.lookup` 结果队列，保留全部 IPv4/IPv6 地址并复制 canonical name；
假后端新增 `additional_addresses` / `canonical_name`。首地址路径保持不变。

## 依赖

[err.md](err.md)、[net-addr.md](net-addr.md)
