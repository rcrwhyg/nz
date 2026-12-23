# libc 接触面台账（syscall-first 政策）

政策（2026-12-07 用户拍板）：**尽可能直接走内核 syscall**；macOS 是唯一例外
（Apple 不保证 syscall 层 ABI 稳定，libSystem 是唯一稳定接口）。任何 libc 触点
必须登记本文件并注明原因。

## 机制事实（Zig 0.17.1）

- `std.posix` 的底层符号选择（`std/posix.zig:36`）：
  `pub const system = if (use_libc) std.c else switch (native_os) { .linux => linux, ... }`
- 即：`link_libc = true` 时**所有** `std.posix` 调用（open/read/socket/close…）都经 libc 包装；`link_libc = false` 且 Linux 时全部走 `std.os.linux` 裸 syscall。

## 现状清单（2026-12-07，netlink 落地后）

| 触点 | 位置 | 原因 | 状态 |
|------|------|------|------|
| `link_libc`（条件） | 根 `build.zig` ×3、`lib/nz_net/build.zig` | macOS 的 getifaddrs 需要 | **仅 macOS = true；Linux 等其余 = false** |
| `extern "c" getifaddrs/freeifaddrs` | `lib/nz_net/src/net/system_inventory.zig`（仅 macOS 分支） | 接口枚举 | Apple 平台保留；Linux 已由 netlink 替代 |
| `extern "c" open/ioctl/read/write/close` | `lib/nz_net/src/net/bpf.zig`（仅 macOS 分支） | /dev/bpf 捕获与链路伪造：BPF 设备无稳定裸 syscall ABI，只能 open/ioctl/read/write | Apple 平台保留；Linux 用 AF_PACKET 裸 syscall |
| `extern "c" socket/setsockopt/sendto/close` | `lib/nz_net/src/net/spoof.zig`（仅 macOS raw IPv4 分支） | macOS raw IPv4 `IP_HDRINCL` 发送；Apple 平台保留 libc ABI | macOS only；Linux 继续 `std.os.linux` 裸 syscall |
| `std.posix.system` connect/setsockopt/getsockopt/getsockname | `lib/nz_net/src/net/sock.zig`（Unix） | TCP 本地绑定、`IP_OPTIONS` 注入与实际本地端点读取 | macOS 经 libSystem；Linux 由 `std.posix` 路由到裸 syscall，不新增 libc 依赖 |
| `std.posix.poll` | `lib/nz_net/src/net/bpf.zig`、`src/cli/tools/sniff.zig`（macOS） | 捕获/键盘就绪等待 | 同上（Linux 侧用于 `af_packet` 的是 `std.os.linux.poll`） |
| `lib/nz_arg` | — | 纯解析 | 零触点 |

Linux 侧现状：**零 libc**。接口/IP 枚举走 `netlink_inventory.zig`
（AF_NETLINK dump，`std.os.linux` 裸 syscall，对齐 glibc getifaddrs 的实现
路线）；文件/procfs 走 std（不链 libc 时自动路由裸 syscall）；产物为静态
自包含二进制。

## 攻克路径

1. ~~getifaddrs 自实现~~ **已完成（2026-12-07）**：netlink
   RTM_GETLINK/RTM_GETADDR；MTU/MAC 同时从 IFLA_MTU/IFLA_ADDRESS 取真值，
   优于旧 getifaddrs 路径的占位值。
2. ~~Linux 关 link_libc~~ **已完成（2026-12-07）**：4 处 build 配置改为
   `target.result.os.tag == .macos` 条件链接。
3. macOS：保留 libc——这不是债务而是 ABI 现实；无攻克项。

## 登记纪律

新代码引入任何 libc 触点（`extern "c"`、`std.c.*`、`link_libc`）前：登记本文件（触点、位置、原因、消除方向），走决策协议。
