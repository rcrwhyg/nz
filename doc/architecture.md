# 架构对照

原栈与 nz 目标（能力对齐，不是 C ABI 对齐）。

```
netwib (C 库)     -->  nz-net（Zig 等价能力）
toolarg / arg     -->  nz-arg（参数描述+解析；CLI/工具0/GUI 共用）
     |
netwox (CLI)      -->  nz（数字工具号 + 具名子命令，双模式）
     |
netwag (Tcl/Tk)   -->  nz-gui（native 包，选型闸 6 前拍板，禁止 webview）
```

`nz-arg` 设计见 [`doc/nz-arg/`](nz-arg/README.md)。MVP 不依赖 `nz-net`。

安装/运行依赖（原版）：libpcap 或 WinPcap、可选 libnet、Tcl/Tk（仅 GUI）。Zig 侧零第三方运行时依赖，平台能力走系统 API/libc，不链原 `libnetwib`。

## 指针

发行版根：`netw-ib-ox-ag-5.39.0/`（README 只指向 Unix/Windows 安装说明）。

### 库 netwib

- 源码：`netw-ib-ox-ag-5.39.0/src/netwib-src/`
- 入口：`src/netwib-src/src/netwib.h` → `err` `dat` `sys` `net` `pkt` `shw`
- HTML：`src/netwib-doc_html/index.html`
- 自述：`src/netwib-src/doc/presentation.txt`（作者声明 API 不稳定、取各平台最小公倍数）

### 工具 netwox

- 源码：`src/netwox-src/`（`src/tools/000NNN.c`，`modules/` 协议实现）
- 分类树：`src/netwox-src/src/modules/tool/tooltree.h` / `tooltree.c`
- 扁平清单：`src/netwox-src/doc/toollist.txt`
- HTML：`src/netwox-doc_html/index.html`，每工具 `src/netwox-doc_html/tools/N.html`
- 未实现：`src/netwox-src/doc/unimplemented.txt`

### GUI netwag

- 源码：`src/netwag-src/src/*.tcl`
- 通过 `netwox 0` 驱动：`--tools` `-h` `-f` `-r` `-R` `-k` `-c` `-v`
- 课表：`src/netwag-doc_html/html/lessons.html`

### 原测试

- `netw-ib-ox-ag-5.39.0/test/README.TXT`：`netwibtest`、netwox `checkparams`
- 第 1 闸可摘能力清单；不移植 C 测试框架

### 不复刻

- `src/*-bin_windows/` 预编译包
- `installwindows.exe` 安装器
- 对照树本身的构建系统（`genemake`）

## Zig 工程布局

结构体检后的主线布局如下：

```text
lib/nz_arg/src/               参数描述、解析与参数侧测试
lib/nz_net/src/{dat,net,pkt,sys}/  可复用网络能力与注入式测试后端
lib/nz_net/src/sdk.zig        公共假后端、packet/filter 类型与 golden 断言
src/main.zig                  CLI 进程入口
src/cli.zig                   CLI 库面与公共重导出
src/cli/runtime.zig           RunCtx / Fail / 参数解析适配边界
src/cli/registry.zig          v0.1.0 登记/审计元数据；生产不再走 compat 分发
src/cli/tool_model.zig        单一规范工具描述与派生视图
src/cli/tool_security.zig     224 项安全/执行元数据
src/cli/tool_disposition.zig  由 dispositions.json 生成的 M0 去向/准入表
src/cli/api.zig               进程内 modern 调用面
src/cli/protocol.zig          JSON / NDJSON / 结构化错误 envelope
src/cli/privacy.zig           秘密脱敏、导出策略与数据保留级别
src/cli/security.zig          M3 能力 profile、目标授权、dry-run 与回执
src/cli/session.zig           M2 会话状态机、事件队列、背压与资源限制
src/cli/session_protocol.zig  M1 工具 API 与 M2 会话的事件/历史适配
src/cli/app.zig               modern CLI 路由与 compat 移除提示
src/cli/tools/tools.zig       工具聚合与执行分发
src/cli/tools/<family>/       与 spec/netwox/<family>/ 对齐的工具实现
src/cli/tools/common/         跨协议族内部支撑模块
```

工具模块只能依赖 `runtime.zig` 及其所需的能力包，不反向导入 `cli.zig`。
`python3 scripts/audit_structure.py --check` 固化目录映射、导入可解析性和
禁止依赖；逐工具对齐仍由 `scripts/audit_alignment.py --check` 负责。
