# 库能力 spec

- 模块：pkt / dhcp4
- 对照：`modules/dhcp4/`；工具 171、179
- 状态：implemented（DHCPv4 编解码、发现/续租/释放与 INFORM 均已实现）

## 能力

DHCPv4 over Ethernet/UDP（67/68）编解码与客户端状态机：

1. **报文**：BOOTREQUEST/REPLY、`dhcp4hdr` + options（msgtype、clientid、parameter request list 等）；array+dump 显示。
2. **sniff+spoof 通道**：filter `udp and (port 67 or port 68)`；`snispo_init_eth`。
3. **171 DISCOVER 流程**：DISCOVER（广播）→ **首个匹配 OFFER 即接受**（不选最优）→ REQUEST → ACK → 租约续期 REQUEST（间隔 `ipLeaseTime/3`，缺省 30s）→ 用户按 `q` RELEASE。
4. **179 INFORM**：带已有 `--ip-src` 发 INFORM → 等 ACK（无租约续期、无 stdin 循环）。
5. **clientid**：type 1，id 为 client MAC。

默认测试用**假 sniff/spoof 通道**，注入 OFFER/ACK，不对公网。

## Zig 形状

`pkt.dhcp.Header` / `Option` encode/decode + `net.dhcp.Session.discover` /
`extendLease` / `release` / `inform` + `runDiscoverClient` /
`runInformClient`。

### 首期实现（2026-12-10）

- 新增 `pkt/dhcp.zig`：236 字节固定头、magic cookie、TLV 选项解析；
  支持 msgtype、clientid、parameter request list、租约时间等常用选项，
  并拒绝截断 TLV、非 Ethernet htype/hlen 和未终止 sname/file。
- 新增 `net/dhcp.zig`：完整构造 DISCOVER、接受 REQUEST、续租 REQUEST 与
  RELEASE 的 Ethernet/IPv4/UDP 帧；按 UDP 67/68、xid、Ethernet/IP 来源
  过滤 OFFER/ACK；默认续租间隔为 30 秒或 option 51 的 `lease / 3`。
- 179 复用同一会话发送一次 INFORM（已有 `ciaddr`），按 UDP 67/68、xid
  与 msgtype ACK 接收应答；无重发、无 stdin 续租循环。
- 报文展示解析网关、DNS、NTP、WINS 等服务端 IPv4 列表选项。
- 支持真实 `Sniff + LinkSpoof` 通道、`FakeTransport` 回放与按键源注入；
  `q/Q` 触发 RELEASE，非 `q` 键继续等待。
## 非目标

- 不做 DHCPv6
- 171 不改成「选最优 OFFER」
- 不对未授权 LAN 发 DISCOVER

## 验收

- [x] `dhcp4_discover_encode_broadcast`
- [x] `dhcp4_first_offer_accepted`
- [x] `dhcp4_inform_requires_client_ip`
- [x] `dhcp4_extend_lease_third_of_leasetime`
- [x] `dhcp4_release_on_q_key`

## 覆盖率

库代码目标 ≥ 95%。缺口：真网卡 sniff/spoof 在 CI 不测，默认网卡/
MAC/IP 解析只在真实路径使用。

## 依赖

[err.md](err.md)、[pkt.md](pkt.md)、[net-sniff.md](net-sniff.md)、[net-spoof.md](net-spoof.md)、[net-addr.md](net-addr.md)
