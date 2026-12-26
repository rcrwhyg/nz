# M5 单元 12：组播外部实现差分验证

## 状态

- 状态：implemented
- 前置：M5 单元 4-11 的 IGMP/MLD 编解码、状态机、场景与分析
- 外部工具：TShark 5.0.1（Wireshark 5.0.1，macOS arm64）
- 质量门边界：tshark 仅用于本机交叉验证，不进入构建、产品运行时或 CI 依赖
- 范围：
  - 单接口 IGMP/MLD 确定性场景字段与校验和差分；
  - 双接口边界场景接口、MAC、TTL/hop-limit 与路径分类差分；
  - TShark 导出经典 PCAP 后的 `nz lab analyze` 回读检查；
  - 差分发现的 MLDv2 路由器地址缺陷修复与 golden 更新

## 生成样本

```bash
nz lab scenario --profile multicast \
  --output /tmp/nz-multicast-interop.pcapng --seed 42
nz lab scenario --profile multicast-boundary \
  --output /tmp/nz-multicast-boundary-interop.pcapng --seed 42
```

修复 MLDv2 常量为 `ff02::16` 后，默认 `seed=42` golden：

| profile | frames | bytes | SHA-256 |
|---|---:|---:|---|
| `multicast` | 9 | 1,460 | `90bc1c92cb16211c9aea87a8d59b41b37d012875d1fb179a68a0573e7a704b58` |
| `multicast-boundary` | 14 | 2,420 | `5942835545bdbb10d34b2f00814615b5dbf380b6fd943653bef95a886c055a9e` |

## 单接口 IGMP/MLD 差分

使用 TShark 读取两张 Ethernet PCAPNG 的协议字段：

```bash
tshark -r /tmp/nz-multicast-interop.pcapng -T fields \
  -e frame.number -e frame.interface_name -e eth.src -e eth.dst \
  -e ip.src -e ip.dst -e ip.ttl -e igmp.type -e igmp.version \
  -e igmp.checksum.status -e igmp.maddr -e igmp.record_type \
  -e igmp.saddr -e ipv6.src -e ipv6.dst -e ipv6.hlim \
  -e icmpv6.type -e icmpv6.checksum.status \
  -e icmpv6.mld.multicast_address \
  -e icmpv6.mldr.mar.multicast_address \
  -e icmpv6.mldr.mar.record_type -e icmpv6.mldr.mar.source_address
```

关键结果：

- 接口名均为 `nz-lab0`；
- IGMP 帧 `1,2,4,5`：
  - frame 1：IGMPv3 General Query，type `0x11`，version 3，
    `192.0.2.1 → 224.0.0.1`；
  - frame 2/5：IGMPv3 Report，type `0x22`，version 3，
    `192.0.2.10 → 224.0.0.22`，记录
    `239.1.1.1`（record type 1、源 `192.0.2.20`）与
    `239.2.2.2`（record type 6、源 `192.0.2.21`）；
  - frame 4：IGMPv2 Report，type `0x16`，version 2，组 `239.3.3.3`；
  - IGMP 帧 `igmp.checksum.status = 1`；
- MLD 帧 `6,7,8,9`：
  - frame 6：MLDv2 Query，ICMPv6 type 130，`fe80::1 → ff02::1`；
  - frame 7/9：MLDv2 Report，type 143，目的 `ff02::16`，MAC
    `33:33:00:00:00:16`，记录 `ff3e::1234`，源 `2001:db8::1`；
  - frame 8：MLDv1 Report，type 131，目的/组 `ff3e::5678`，
    MAC `33:33:00:00:56:78`；
  - MLD 帧 `icmpv6.checksum.status = 1`；
- frame 3 是刻意插入的半长截断副本，TShark 不再把它解析为完整 IGMP/MLD
  报文，与 `nz` 的截断统计一致。

上述字段与 `nz lab analyze` 的 `igmp_queries=1`、`igmp_reports=3`、
`igmp_retransmissions=1`、`mld_queries=1`、`mld_reports=3`、
`mld_retransmissions=1`、7 个组摘要一致。

## 双接口边界场景差分

```bash
tshark -r /tmp/nz-multicast-boundary-interop.pcapng -T fields \
  -e frame.number -e frame.interface_name -e eth.src -e eth.dst \
  -e ip.src -e ip.dst -e ip.ttl -e ipv6.src -e ipv6.dst -e ipv6.hlim \
  -e udp.srcport -e udp.dstport
```

TShark 观测与 `nz lab analyze` 的四条路径一致：

| 组 | TShark 证据 | `nz` 分类 |
|---|---|---|
| `239.1.1.1` | `lan0` TTL 16、源 MAC `02:00:00:00:00:11`；`wan0` TTL 15、源 MAC `02:00:00:00:00:99`；UDP 5000→5380 | `routed` |
| `ff3e::1234` | `lan0` hop-limit 64、源 MAC `02:00:00:00:00:12`；`wan0` hop-limit 63、源 MAC `02:00:00:00:00:99`；UDP 6000→5380 | `routed` |
| `239.2.2.2` | 两侧 TTL 8、源 MAC 均为 `02:00:00:00:00:13`；UDP 5001→5380 | `bridged` |
| `239.3.3.3` | 两侧 TTL 4，但源 MAC 从 `02:00:00:00:00:14` 变为 `02:00:00:00:00:99`；UDP 5002→5380 | `inconsistent` |

接口名为 `lan0` / `wan0`，目的 MAC 与组播 IP 映射一致；故障注入产生的截断副本
和重复副本不影响四条路径的分类计数。

## 经典 PCAP 回读

```bash
tshark -r /tmp/nz-multicast-interop.pcapng -F pcap \
  -w /tmp/nz-multicast-export.pcap
nz lab analyze --input /tmp/nz-multicast-export.pcap --json

tshark -r /tmp/nz-multicast-boundary-interop.pcapng -F pcap \
  -w /tmp/nz-multicast-boundary-export.pcap
nz lab analyze --input /tmp/nz-multicast-boundary-export.pcap --json
```

结果：

- 单接口经典 PCAP 回读保留 9 帧、7 个组摘要和全部 IGMP/MLD 统计；
- 双接口经典 PCAP 回读保留数据报文指标，但经典 PCAP 不编码多接口归属，
  所有帧归入同一接口，因此 `multicast_path_count = 0`；
- 结论：跨边界路径诊断必须使用 PCAPNG（多 IDB）输入；经典 PCAP 只用于
  单接口协议字段与报文统计回读。

## 差分发现与修复

首次差分发现 `mld.all_mldv2_routers` 使用了十进制 `16`，实际生成
`ff02::10`，而 RFC 9777 注册地址为 `ff02::16`。已修复为 `0x16`，并新增：

- `mld_well_known_addresses_match_rfc_registries`：固定回归覆盖
  `ff02::1`、`ff02::2`、`ff02::16`；
- 两张组播场景 golden 已按修复后的线上字节更新。

## 限制

本验证证明代表字节布局、校验和、PCAPNG 多接口元数据和分析结果与独立实现
Wireshark 5.0.1 一致。它是合成样本差分，不等同于真实主机/路由器协议栈、
跨厂商设备或长时间网络抓取的完整互操作认证。
