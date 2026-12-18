# 库能力 spec

- 模块：net / spoof
- 对照：`netwib-doc_html/` sniff/spoof 段 + `net/spoof*.h`
- 状态：partial（首期切片：假后端 + Linux AF_PACKET 链路发送；IP 路径/macOS BPF 待续）

## 能力

打开伪造发送通道，把已组好的帧写出去。两条路径：

1. **链路**：按网卡打开；工具 32–37、140–143 要求 DLT 为 `ether`，否则失败。
2. **IP**：`--spoofip`（缺省 `best`=`linkraw`）决定先 raw 还是先 link、源 MAC 填还是留空。取值与别名见 [spoof/_common.md](../netwox/spoof/_common.md) 与工具 12。

组包本身走 [pkt.md](pkt.md)（自动 checksum vs 字面高级字段；`ip4-id` / `tcp-seqnum` 未指定则随机）。本 spec 只负责发出去。

默认测试用**假后端**：记下发出的字节与选用的路径，不打真网。真路径 `privileged-tests`；CI 不对公网、不依赖 root。仅本机 / 实验室 / 书面授权目标。

## Zig 形状

`openSpoofLink(device) !Spoof` + `openSpoofIp(...) !Spoof` + `send(data)`。禁止 `netwib_*`。本闸不加运行时依赖。

### 已实现（首期切片，2026-12-08）

- `LinkSpoof.open(io, device)`：Linux 走 AF_PACKET 裸 syscall（零 libc，
  `socket(AF_PACKET, SOCK_RAW)/ioctl(SIOCGIFINDEX)/sendto`，见
  `doc/syscall-surface.md`）；其他平台返回 `NotImplemented`（macOS BPF 待交付）。
- `LinkSpoof.dlt()` / `FakeSpoof.dlt()`：报告通道 DLT；链路通道当前为 `ether`。
- `send(frame)`：帧须含完整以太网头（≥ 14 字节）；目标 MAC 与 ethertype
  取自帧本身（`sockaddr_ll` 的 `sll_halen/address/protocol`）。
- `FakeSpoof.init(allocator)`：记录发出的帧，供测试断言。
- 真路径需 CAP_NET_RAW/root；CI 全走假后端。

### 待续

- IP 路径 `openSpoofIp` 与 `--spoofip` 策略（`best`/`linkraw`/raw 源 MAC 填充）
- `spoof_link_rejects_non_ether`（DLT 校验在 conv/packet 层接入后）
- macOS BPF 后端（net-spoof 1b）

## 非目标

- 不在本 spec 解析 BPF（那是 sniff）
- 不为每个工具复制编解码
- 不对公网发包

## 验收

首期切片已覆盖：

- [x] `spoof_link_fake_records_frame`：假链路通道记下完整以太网帧

后续分期：

- [ ] `spoof_link_rejects_non_ether`：假 raw DLT 通道失败
- [ ] `spoof_ip_best_alias`：`best` 与 `linkraw` 同一策略
- [ ] `spoof_real_ignored_in_ci`：真发送路径 feature/忽略

CI 全走假后端；Linux 真路径只做编译期检查，不发真帧。

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：真 raw socket 发送在 CI 测不到（无 root），Linux AF_PACKET 路径仅编译期检查；缺口写「仅假后端计入覆盖」。

## 依赖

[err.md](err.md)、[net-device.md](net-device.md)、[pkt.md](pkt.md)
