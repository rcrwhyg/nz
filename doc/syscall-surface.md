# libc 接触面台账（syscall-first 政策）

政策（2026-12-07 用户拍板）：**尽可能直接走内核 syscall**，目标是 Linux 不链 libc——静态自包含二进制，不吃 glibc 版本地狱。任何 libc 触点必须登记本文件并注明原因，后期按「攻克路径」逐个消除。

## 机制事实（Zig 0.17.1）

- `std.posix` 的底层符号选择（`std/posix.zig:36`）：
  `pub const system = if (use_libc) std.c else switch (native_os) { .linux => linux, ... }`
- 即：`link_libc = true` 时**所有** `std.posix` 调用（open/read/socket/close…）都经 libc 包装；`link_libc = false` 且 Linux 时全部走 `std.os.linux` 裸 syscall。
- macOS 无直插选项：Apple 不保证 syscall ABI 稳定，唯一稳定接口是 libSystem，必须链 libc。Windows 的边界是 Win32 API，本台账不适用。

## 现状清单（2026-12-07 审计）

| 触点 | 位置 | 原因 | 消除方向 |
|------|------|------|----------|
| `link_libc = true` | 根 `build.zig`（exe_mod、lib_mod）、`lib/nz_net/build.zig` | `getifaddrs` 需要 | 攻克路径第 2 步后关闭（仅 Linux） |
| `extern "c" getifaddrs/freeifaddrs` | `lib/nz_net/src/net/system_inventory.zig` | 接口枚举 | netlink（RTM_GETLINK/RTM_GETADDR）或 `/proc/net/dev`，对齐原项目 conflinux.c |
| `lib/nz_arg` | — | 纯解析 | 零触点，保持 |

二阶效应：因 `link_libc = true`，nz_net 与 CLI 里全部 std 层文件/socket 操作当前都经 glibc 包装。消除唯一直接触点并关闭 `link_libc` 后，这些调用**自动**变为裸 syscall——不需要逐个改代码，这正是 Zig 此设计的价值。

## 攻克路径（后期重点）

1. `getifaddrs` 自实现：netlink RTM_GETLINK/RTM_GETADDR（glibc 的 getifaddrs 本身就是 netlink 实现），或读 `/proc/net/dev`（对齐原项目 conflinux.c 路线）。完成后 `lib/nz_net` 去掉 `link_libc`。
2. 根包 Linux 目标关 `link_libc` → `std.posix` 自动走 `std.os.linux` → 静态二进制。macOS 保持链 libc（平台分支隔离）。
3. 每步之后全量测试 + CI Linux 实跑验证（见 03-testing 平台分支规则）。

## 登记纪律

新代码引入任何 libc 触点（`extern "c"`、`std.c.*`、`link_libc`）前：登记本文件（触点、位置、原因、消除方向），走决策协议。
