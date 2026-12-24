# TUI 与 Native GUI 技术栈选型

- 状态：已决定；实现归属 M6，进入 M6 后不得再次无决策更换
- 前置约束：M0 平台/依赖边界、M1-M5 规范模型、会话与安全契约
- 关联：[library-selection.md](library-selection.md)、[m0-contracts.md](m0-contracts.md)、[interface-architecture.md](../../doc/interface-architecture.md)、[modernization.md](../../doc/modernization.md)

## 决策摘要

- **TUI**：`rockorager/libvaxis` v0.6.0，只使用 Zig 模块。
- **Native GUI**：`david-vanderson/dvui` 固定 commit + `ypsvlq/wio` + OpenGL。
- 禁止 webview/Tauri/Wry/Tcl-Tk。
- 禁止第三方动态库；只允许隔离平台适配层内的 OS 平台运行库。
- UI 只消费 `nz` 的 schema、会话、权限和事件契约，不拥有独立业务逻辑。

## TUI 决策

| 项 | 决定 |
|---|---|
| 库 | `rockorager/libvaxis` v0.6.0 |
| 固定提交 | `e596c1c44b6cf7669a020fb9a004cc6a65e5c534` |
| 许可证 | MIT |
| Zig 要求 | 最低 0.17.0；本机 0.17.1 构建测试通过 |
| 必要传递依赖 | `jacobsandlund/uucode` 0.2.0，提交 `1fb73433bba5d93366c57f23ff2e9d7939746500`，MIT，零依赖，最低 Zig 0.17.0 |
| 使用边界 | 只导入 `vaxis` Zig 模块；不使用 C ABI、静态 C API 或共享库 |
| 运行时边界 | 使用其终端探测、渲染、输入和组件基础；`vxfw.App` 不作为主运行时，事件循环、会话和业务状态由 `nz` 掌管 |

选择原因：

- 终端特性探测、Unicode grapheme、输入解析、剪贴板、鼠标、图片协议和
  跨平台 TTY 覆盖完整。
- 低层模块与业务运行时分离，能接入 `nz` 自身的会话与事件循环。
- Zig 0.17.1 测试已通过；`uucode` 是纯 Zig 零依赖包。

未选方案：

- `meszmate/zigzag`：组件丰富，但 MVU 应用运行时与 `nz` 会话模型重叠，
  且采用度低于 `libvaxis`。
- `xyaman/mibu`：低层 ANSI 库，不提供完整组件与终端特性能力。

## Native GUI 决策

| 项 | 决定 |
|---|---|
| GUI 工具包 | `david-vanderson/dvui` |
| 固定提交 | `39a36ee57854aaaf6fa394623b2dd3c0aa74524f`（`0.6.0-dev`） |
| 许可证 | MIT |
| Zig 要求 | 最低 0.17.0；本机 0.17.1 构建通过 |
| 平台后端 | `ypsvlq/wio`，提交 `20e07efd2d767fff9c03522c3ec3a6c40965cb79`，MIT，最低 Zig 0.17.0 |
| 渲染器 | OpenGL |
| 固定构建选项 | `-Dbackend=wio -Drenderer=opengl -Dfreetype=false -Dtiny-file-dialogs=false -Dstb-image=true -Dtree-sitter=false -Daccesskit=off` |
| 平台运行库 | macOS 系统 framework/`libSystem`/`libobjc`；Linux 仅登记系统显示/GL 库；Windows 仅系统 DLL |

选择原因：

- `dvui` 是当前 Zig 0.17 生态中最成熟、功能最完整的跨平台 native GUI
  候选，支持 immediate-mode、键盘/鼠标/触控、布局、主题和可替换后端。
- `wio` 是纯 Zig 的窗口/输入平台抽象，比引入 SDL3、GLFW 或 Qt 更贴近项目
  的纯 Zig 与平台隔离约束。
- OpenGL 后端可覆盖当前目标桌面平台，不需要将浏览器引擎或 webview 带入产品。
- 本机 Zig 0.17.1 下，上述固定选项完整构建通过。macOS 产物 `otool -L` 只出现
  Cocoa、AppKit、Foundation、CoreGraphics、CoreFoundation、`libSystem.B` 和
  `libobjc.A`，没有第三方动态库。

依赖与边界说明：

- `wio` 在 Linux 只能通过项目登记的系统显示库接入；需要显式系统链接或等价
  白名单审计，禁止由未登记的第三方动态库提供窗口/输入能力。
- `stb-image=true` 是当前固定 commit 的必需项；`stb_image` 与 `stb_truetype`
  作为随源码静态编译的公共领域/MIT 组件使用，不形成运行时动态依赖。
- 不使用 FreeType、Tree-sitter、AccessKit、tinyfiledialogs 和 SDL 后端。
- `dvui` 当前依赖声明仍会解析未使用的 SDL2 包。进入 M6 时须通过上游修复或
  已批准的最小依赖封装移除该无关依赖树项；不得启用 SDL2 后端。
- 传递组件须在进入 M6 的依赖决策中逐一固定：
  `svg2tvg`（MIT）、`xml`（ISC 风格许可）、`opengl`（MIT）、官方
  `translate_c` 构建期包及 `dvui` 内置的静态 stb 源码。

未选方案：

- `dvui + SDL3`：SDL3 更重且引入额外 C 依赖；`wio + OpenGL` 已满足需求。
- `capy`：使用度较高，但最低 Zig 0.14.1，尚未完成 0.17 适配。
- `libqt6zig`、`zig-gobject`：依赖第三方动态库，不符合当前链接边界。
- `raylib-zig`、`sokol`：偏游戏/图形应用框架，缺少工具 GUI 所需的完整控件模型。
- `webview-zig`、`zig-webui`：属于明确禁止的 webview 路线。

## 产品边界

- `nz-gui` 在 M6 作为独立 Zig 包创建；TUI 和 GUI 共享 `nz` 的模型、schema、
  会话、授权、错误和 NDJSON 事件。
- UI 不解析人类帮助文本，不持有第二套参数、权限、会话或协议事实源。
- GUI/TUI 只负责导航、表单、历史、抓包/回放视图和结果呈现。
- 所有 UI 组件必须能在无真实显示器的 CI 模式下用假后端或测试 TTY 验证。

## 版本与升级规则

- 上述 commit 必须通过 `build.zig.zon` 固定哈希，不得跟随分支。
- TUI/GUI 升级只在 M6 前后或明确任务中进行；升级后必须重新执行 Zig 0.17
  构建、平台链接审计、无 webview 检查、会话集成和 UI 回归测试。
- 出现以下情况必须重新决策：
  - `dvui` 无法提供 0.17 稳定版本或固定 commit 消失；
  - 任一依赖引入第三方动态库、libc 外溢到非适配层或无法静态嵌入；
  - 目标平台（macOS/Linux）不再能通过无第三方动态库审计。

## 进入 M6 的前置验收

- `libvaxis` 与 `uucode` 的固定包哈希和许可证复核完成；
- `dvui`、`wio`、`svg2tvg`、`xml`、`opengl`、`translate_c`、stb 组件形成
  完整依赖清单，并移除未使用的 SDL2 依赖树项；
- macOS、Linux Tier 1 构建通过，并输出链接审计结果；
- 无 webview、无 SDL3/GLFW/Qt/GTK 动态运行时；
- TUI 的测试 TTY 与 GUI 的 testing/fake backend 在 CI 无显示环境下通过；
- UI 不解析人类帮助文本，不维护独立业务逻辑；
- 代表性工作流可从 GUI/TUI 进入，并经同一 schema、会话、权限和错误契约完成。
