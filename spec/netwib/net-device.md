# 库能力 spec

- 模块：net / 网卡
- 对照：`netwib-doc_html/netwib/net.html` + `net/device.h` + `net/confdev.h`
- 状态：implemented

## 能力

列举本机网卡（对照 `conf_devices`），供 sniff/spoof/socket 选设备。每块至少：

- 编号
- 易记名（原 `deviceeasy`，CLI 例 `Eth0`）
- 真实设备名
- 硬件类型：unknown / ether（含 Wi-Fi，原注来不及单列）/ loopback / ppp / 过时 parallel 与 serial
- MTU
- Ethernet 地址（`hwtype` 为 ether 时；否则可空）

DLT 枚举与 `device.h` 同模块，但**各卡 sniff/spoof 能否用及 DLT** 是打开通道时探测的（工具 13），不在本列举里。

不在本 spec 做键盘选设备（那是 CLI）。

## Zig 形状

`Device` 结构 + `listDevices(allocator) ![]const Device`；`HardwareType` 提供 `asText`/`asNumber`（netwib 内部编号，工具 13 展示用）。测试用假列表，不要求 CI 有真网卡。禁止 `netwib_*`。读真网卡的平台分支按 comptime 隔离，默认测试不调用。
## 非目标

- 不在本 spec 实现 sniff/spoof IO，也不探测每卡 DLT
- 不在本 spec 实现 IP/ARP/路由 conf（后续 `net-conf`，服务工具 1/6/169）
- 不暴露 libpcap 类型到公共 API

## 验收

- [x] `device_hwtype_roundtrip`：各硬件类型可显示且解析
- [x] `device_list_fake`：假后端返回至少一块 ether 与一块 loopback，字段齐全
- [x] `device_list_real_ignored_in_ci`：Linux/macOS 在 CI 无 root 实跑真列举路径；其它平台跳过
- [x] `mac_af_link_parser_maps_type_and_mac`：macOS `AF_LINK`/`sockaddr_dl`
  解析 `IFT_ETHER`/`IFT_PPP`/`IFT_LOOP`、按 `sdl_nlen` 定位 MAC，并拒绝越界地址

## 覆盖率

库代码目标 ≥ 95%。Linux 走 netlink 裸 syscall，macOS 走 `getifaddrs`；
`device_list_real_ignored_in_ci` 在两类 CI 平台均不依赖 root 实跑。其它平台
跳过。macOS 解析 `getifaddrs` 的 `AF_LINK`/`sockaddr_dl`，按 `IFT_*` 回填
真实硬件类型与 MAC；MTU 在 macOS 真路径仍暂用占位值。

## 依赖

[err.md](err.md)
