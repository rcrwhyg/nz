# 库能力 spec

- 模块：net / 地址
- 对照：`netwib-doc_html/netwib/net.html` + `net/{ip,eth,port,ips,eths,ports}.h`
- 状态：implemented

## 能力

1. **单值**：IPv4/IPv6、Ethernet 6 字节、TCP/UDP 端口。
2. **集合**：列表 + 范围 + 排除。IP 文本形态（对照 `ips.h` 注释）：
   - 单地址；`a-b` 闭区间
   - `addr/mask` 或 `addr/prefix`；缺末段时补 0（如 `1.2.3/24`）
   - `addr%mask` 或 `addr%prefix`：同 `/` 但**去掉网络/广播端点**
   - 逗号拼接；`all`；`!` 排除
   - 主机名范围用 `=`（因 `-` 可出现在主机名里）
3. 加入已存在或删除不存在的值：**忽略，不当成错误**。
4. 可迭代展开（工具 213、扫描 `--ips`）。
5. **规范化区间**：`canonicalRanges` 按 v4 先于 v6、同族数值排序合并重叠与相邻项，
   扣除 `!` 排除地址，且不展开大 CIDR，供工具 24 直接输出范围/掩码。

Ethernet 集合另支持 `/prefix` 与 `%prefix`（`%` 去掉两端广播地址）。端口集合：单值、`a-b`、逗号、`all`、`!` 排除。

## Zig 形状

单值：`IpAddress`（本仓库 union，RFC 5952 输出）；Ethernet 用 6 字节 newtype（文本如 `e0:69:95:6f:ed:9a`）；`u16` 端口。集合：本仓库类型，解析文本 → 规范化区间（`IpAddressRange` + `canonicalRanges`），迭代器产出单值。禁止 `netwib_*`。零第三方依赖。
## 非目标

- 不在本 spec 做 DNS 解析（工具 3 另依赖）
- 不在本 spec 读本机 conf（见后续 `net-conf` spec）
- 不把 hostname 解析绑死在集合类型里；解析失败归 err

## 验收

- [x] `ip_parse_single_and_cidr`：`1.2.3.4`、`1.2.3.0/24` 展开正确
- [x] `ip_percent_excludes_ends`：`1.2.3.0%24` 不含 `.0` 与 `.255`
- [x] `ip_list_all_not_and_comma`：`all,!1.2.3.4` 不含该地址
- [x] `ip_add_duplicate_ok`：重复加入成功且集合不变
- [x] `eth_parse_colon`：`aa:bb:cc:dd:ee:ff` 大小写均可读可写
- [x] `eth_percent_excludes_ends`：`a:b:c:d:e:0%40` 不含 `…:00` 与 `…:ff`
- [x] `port_range_iter`：`80-82` 产出 80、81、82
- [x] `ip_expand_sorted_unique_orders_and_dedupes`：IPS_SU 排序去重（补充项，2026-12-08）
- [x] `ip_expand_sorted_unique_empty_and_single`：空集与单地址（补充项）
- [x] `ip_v4_dotted_mask_parse`：`1.2.3.0/255.255.255.0` 等价 `/24`，拒绝非连续掩码
- [x] `ip_canonical_ranges_merge_and_exclude`：重叠/相邻项合并，排除地址拆分区间
- [x] `ip_canonical_ranges_ipv6_and_all`：IPv6 CIDR 与 `all,!` 规范化不展开
- [x] `ip_iterator_expands_v6_range_and_cidr`：IPv6 范围与 CIDR 按序展开
- [x] `ip_iterator_terminates_at_max_address`：范围端点含全 1 时正常终止

## 覆盖率

库代码目标 ≥ 95%。CI `-p nz-net --fail-under-lines 95` 强制。v4/v6 范围与
v6 CIDR/`%` 均已覆盖；hostname `=` 范围仍留待工具侧对齐。

## 依赖

[err.md](err.md)
