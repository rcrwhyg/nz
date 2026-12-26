# 对齐后的现代化改造指导

- 状态：M0-M3 已提交并推送（M3 compat 收口 `0f83270`）；M4 已提交并推送
  （`bd3af51`，macOS 特权探针修复 `d76b021`）；M5 已启动，首个单元 DHCPv6
  线格式编解码、SDK 与 `nz proto dhcp6` 已实现，角色化语义校验已实现，
  客户端状态机/重传调度/M4 分析回放闭环已实现；IGMPv3/MLDv2 与 v1/v2
  兼容报文线格式、RFC 9279 扩展校验及 `nz proto igmp|mld` 已实现；
  监听者过滤状态、State-Change 重传、查询响应合并与 Querier 选举已实现；
  路由器成员表、Table 8/9、组/源计时器与 Last Member Query 已实现；
  IGMPv1/v2、MLDv1 兼容模式与旧版报文翻译已实现；
  IGMP/MLD 的 M4 PCAPNG 按组聚合、协议/组过滤与回放闭环已实现；
  IANA SSM 范围策略、兼容模式禁用开关与限速结构化警告已实现；
  确定性 IGMP/MLD 场景生成与故障注入已实现；
  多接口组播跨边界路径诊断与成员证据关联已实现；
  组播 TShark 5.0.1 外部差分已完成并修复 MLDv2 路由器目的地址；
  Querier 特定查询与 Last Member Query 确定性故障场景已实现；
  TLS/密码学 provider 已按 ADR 0001 定案为 `.zig_std`，TLS 握手元数据、
  DNSSEC 与 DoT/DoH 协议核及 CLI 已实现；QUIC/HTTP/2/HTTP/3 按 ADR 0002 在
  M5 暂缓，非 RTC 队列已收口到 `rivulet` 共享库接入前；
  RTP/RFC 8285 已实现但按 2026-12-10 范围决策冻结。`nz` 暂停 RTC/流媒体
  协议自研，改由 `rivulet` 实现、完善并拆库，见
  [m5-roadmap.md](../spec/modern/m5-roadmap.md)
- 生效点：闸 5 完整收口并打第一阶段 tag 之后（已满足）
- 主线顺序：`闸 5 → 第一阶段 tag → M0 → M1 → M2 → M3 → M4 → M5 → 闸 6/M6（TUI/GUI）→ M7`
- 关联：[evolution.md](evolution.md)、[interface-architecture.md](interface-architecture.md)、[architecture.md](architecture.md)、[gaps.md](gaps.md)

## 已确认路线

1. **第一阶段：完整复刻**
   - 闸 5 按既有对齐口径补齐并完成人工验证，即为第一阶段完成。
   - 完成后打不可变 tag 保留，作为正式交付物、能力底账和差分参照。
   - 完整复刻本身有独立价值，不是一次性脚手架；tag 永久保留，但后续主线不再承诺持续维护旧外壳。

2. **第二阶段：现代化**
   - 主线进化为现代化 Zig 网络工具箱：过时且不再需要的载体果断删除，现代接口、安全模型、工作流和协议果断新增。
   - 数字工具号、旧 CLI 文本协议、旧明文协议入口不再默认天然保留；由 M0 逐项决定删除或降为可选兼容适配器。
   - 旧兼容不默认双轨长期维护。若保留适配器，必须有明确范围、退出条件和维护成本。

3. **现代化位于闸 5 与闸 6 之间**
   - M0-M5 是闸 6 之前的现代化阶段。
   - TUI/native GUI 是 M6，也是原闸 6，必须在规范模型、会话、安全与结构化契约稳定后实施。
   - M7 负责打包、跨平台分发、生态互操作和可选外部接口，排在 GUI 主线之后。

## 根因

原版是 1999-2012 年的三件套：

```
netwib (C 库，平台最小公倍数)
  └─ netwox (数字工具 CLI，人类文本输出)
       └─ netwag (Tcl/Tk GUI，反复 exec netwox，eval stdout)
```

作者自述 netwib API 不稳定，功能取各平台最小公倍数，适合小工具，不适合长期项目。netwag 不链该库，只把 `netwox 0` 当后端子进程。后续大量别扭设计，都在给跨进程边界、C 运行时和 Tcl 字符串接口打补丁。

命令文件是典型例子：GUI 把命令写入临时文件，工具 0 读成功即删。跨进程投递不是 formupdate/run 能力本身必须落盘。同类问题还出现在 IPC、文本数据面、表单模型、错误模型、终端交互和协议年代上。

## 问题清单

每条区分**能力**和**旧载体**。现代化保留能力价值，不机械保留其历史包装。

### 1. 进程边界与 IPC

| 旧载体 | 原版做法 | 应保留的能力 | 改造方向 |
|--------|----------|--------------|----------|
| 命令文件 | GUI 写临时文件，工具 0 读成功即删 | 按命令回填表单、按命令执行 | 进程内模型或结构化 IPC；文件不再作为主路径 |
| GUI 驱动一切 | Search/Help/Form/Conf/Version 都 `exec netwox 0` | 目录、帮助、表单、配置、版本 | 进程内 API 或稳定机器接口 |
| 工具 0 输出 Tcl | stdout 是 `set`/`proc`，GUI `eval` | 同等信息面 | 结构化数据；禁止再把代码当输出 |
| 杀进程 | 再启动 `netwox 0 -k -u PID` | 中断运行中的工具 | 会话对象持有句柄并取消 |
| 新窗口运行 | `--run-key` + 终端 + `sh -c` | 前台/独立上下文运行 | 明确的运行会话模型 |
| 内嵌运行 | `popen` 管道并回写 stdin | 流式输出与交互输入 | 双向结构化事件流与背压 |
| Local_info | 绕过工具 1，改走文本不可解析的别名路径 | 本机设备/IP/ARP/路由 | 同一配置模型，多种视图 |
| Remote_info | 再跑工具 3，刮人类输出 | 主机名/地址查询 | 查询 API 返回字段 |

当前工具 0 的 `--kill` 仍会拉起 `kill` / `taskkill`；对齐期保留，现代化时替换为会话生命周期管理。

### 2. 文本当唯一数据面

| 旧载体 | 问题 | 改造方向 |
|--------|------|----------|
| 表单与命令行来回翻译 | Generate 拼 CLI，Update 再解析，引号和默认值易丢 | 表单直接持有类型化参数，CLI 只是导出视图 |
| 密码占位符 | 运行前替换并写入临时文件 | 秘密走独立字段，不进入展示命令和日志 |
| 参数全程字符串 | IP/端口/集合/枚举先当 BUF 再解析 | 库与 schema 使用类型化值 |
| mixed 报文文本 | 机器侧反复编解码 | 结构化包对象为主，文本 dump 为视图 |
| 难记枚举 | 依赖工具 12 列合法值 | schema 自带枚举与说明 |
| 人类输出兼任机器接口 | 脚本/Agent 必须刮屏 | 显式 JSON/NDJSON 和结构化错误 |
| 帮助承担 schema | GUI/脚本解析 `--help` | 帮助是人类视图，契约来自唯一模型 |

### 3. GUI 被 CLI 绑架

- 原版 `--toolhelp`/`--tools` 输出 Tcl 代码和 C 内部偏移。
- `-b` 同时表示文件路径和 kill 等待毫秒；`-u` 同时表示工具号、PID、错误码。
- `--run` 把子工具输出嵌进文本块，GUI 再按标记行切开。
- 剪贴板、会话、窗口几何与工具能力和 Tcl 会话文件缠绕。

人类、机器/AI、GUI 都是一等消费者，但必须共享规范模型。TUI/GUI 不做业务逻辑副本，不复刻 Tk 工作流外壳。

### 4. C 库与最小公倍数

- 万能 `buf`、缓冲池、自研链表/哈希、`uint64` 仿真、便携线程锁。
- 整数错误分区，GUI 再用单独命令翻译。
- 进程级 init/end、全局配置。
- `FILE*`、fd、Unix/Windows 特化漏入公共层。
- 抓包和发包依赖 libpcap/WinPcap、可选 libnet。
- 自建构建系统与预编译包。
- `shw` 解码后直接打印，缺少结构化报文对象。

Zig 侧的显式分配器、error set、类型化地址和报文、注入式 I/O 继续保留并演化为公共契约；不恢复 C API 形状。

### 5. 终端交互模型

交互能力保留，但不假设存在真实 TTY。GUI、脚本、CI 和 Agent 都走可注入键盘、假 TTY 和结构化事件。无参数打印总目录等已拍板行为继续有效。

### 6. 错误、权限、安全与隐私

- 原版错误是整数加事后翻译，缺少字段级原因和稳定分类。
- 特权工具默认面向管理员，`--losepriv` 是事后补丁。
- 嗅探、伪造、扫描缺少授权范围、dry-run、确认和回执。
- 明文协议和旧安全常识不再适合现代默认入口。
- 抓包文件、日志、CLI 参数、Agent 调用都可能泄露秘密或敏感流量。

现代化必须同时保留强能力并默认降低误用成本：能力声明、最小权限、授权范围、dry-run、取消、审计回执、秘密隔离和抓包脱敏都进入核心契约。

### 7. 可测试性、鲁棒性与性能

原版依赖真系统、真网卡、真时间和文本输出。Zig 侧已有假后端、record 回放和注入时钟，但现代化还需要把以下内容作为公共接口的一部分：

- 可注入时间、随机、文件、网络和权限；
- 协议解析 fuzz、畸形包和资源耗尽测试；
- 最大包、流、队列、内存和处理时间限制；
- 抓包背压、丢包指标、取消语义和长期运行稳定性；
- 可复现吞吐、延迟和内存基准；
- 跨 OS 字节一致的 golden pcap/pcapng 断言。

### 8. 产品切分与分发

原版库不稳定、CLI 是唯一正式接口、GUI 依赖寻找 `netwox` 路径。现代化产品应明确四种消费者：

- 人类 CLI；
- 脚本/Agent 的结构化接口；
- Zig 库/SDK；
- TUI/native GUI。

同时补齐 Tier 1/Tier 2 平台矩阵、抓包驱动与权限边界、安装包、签名发布、升级和兼容策略。

## 闸 5 仍须遵守

在第一阶段 tag 打出之前：

- 工具号、参数语义、默认值、协议行为和工具 0 契约继续按 5.39.0 对齐。
- 工具 0 的 `-b FILE` 读成功即删除继续按既有契约测试。
- 旧工具默认人类可读输出不改，现代协议不混入旧工具语义。
- 后置审计工具仍按既有批准和授权规则处理。
- 实现继续保留扩展点：统一 `pkt`/`shw`、参数走 schema、I/O 可注入。
- 发现旧设计问题只记入现代化文档，不在闸 5 顺手改变旧语义。

第一阶段完成以 `doc/alignment-matrix.md` 的人工 `verified` 和 deferred 补齐为收口，不以 CLI 入口数量为完成依据。收口后打 tag，开始 M0。

## 现代化总原则

1. **第一阶段是正式资产。** tag 保留完整复刻；现代化在其上做新的主线，不假装第一阶段从未存在。
2. **能力保留，载体果断淘汰。** 命令文件、Tcl 输出、刮屏、二次拉起 kill、临时密码邮箱等不再保留为默认路径。
3. **兼容不默认永久化。** 旧数字工具号、短选项、行协议和明文协议逐项决定删除或可选适配，不长期维护两套默认产品。
4. **新增必须服务于现代工作流。** 现代接口、确定性实验室、安全执行、现代协议和 GUI 都按能力价值和硬验收推进。
5. **共享内核。** 新能力长在 `nz-net`、`nz-arg`、规范工具模型和会话模型上，禁止复制私有解析器或协议栈。
6. **契约先行。** 公共 API、schema、JSON/NDJSON、错误、安全元数据和版本规则先定义再扩张实现。
7. **安全、确定性和性能是接口的一部分。** 不只写在文档或测试脚本里。
8. **依赖必须显式决策。** 核心、协议、工具逻辑和默认构建坚持 pure Zig；
   允许内嵌汇编。OS 平台运行库只在隔离的平台适配层白名单内受控使用；禁止
   第三方动态库、用户安装的运行时依赖和运行时加载器。第三方依赖只有完全
   静态嵌入且经批准时才可考虑；TLS 与 DNSSEC 的 provider 决策已落
   ADR 0001，QUIC/HTTP/2/HTTP/3 等仍须先做构建、密码学和供应链决策。
9. **一次一项、硬验收、可回退。** 每个里程碑先写 spec 和 exit criteria，再实现。
10. **生态有边界。** 与 pcap/tcpdump/Wireshark/tshark/Scapy 的关系、原生协议
    分析准入门槛与工作流衔接以 [positioning.md](positioning.md) 为准。

## M0-M7 日程与验收

每个里程碑都必须有可验证 exit criteria 和至少一个端到端代表场景。未满足退出条件，不进入下一里程碑。

### M0：改造启动与契约决策

**产出**
- 记录第一阶段 tag 和基线引用。
- 决定默认产品面、命令命名空间和 profile；逐项列出删除、保留为可选兼容适配器或重做的能力载体。
- 决定工具 0、GUI、TUI、SDK 和机器接口的承载方式。
- 定义 `nz-net` 公共 API 边界和 semver 规则。
- 定义 schema、JSON/NDJSON、错误 envelope、弃用和迁移窗口。
- 定义每类工具的能力、权限、副作用、目标范围、秘密和数据敏感元数据。
- 定义平台、打包、抓包驱动和权限模型目标。
- 建立 cryptography/TLS/QUIC 依赖的决策门槛。

**退出条件**
- 所有会锁定 M1-M7 的基础决定均有书面结论、备选方案和影响范围。
- 删除清单与保留清单可逐项映射到原 224 工具能力，不出现静默遗漏。
- 版本、弃用和安全元数据规则能写出示例并覆盖破坏性变更。
- M1 的 spec、代表场景和验收命令已冻结。

**代表场景**
从一份旧工具目录出发，能明确看到每项能力在新产品中的去向：删除、兼容适配、重做为现代命令或进入 SDK；同时确定其权限、输出契约和迁移方式。

### M1：规范模型、版本化契约与核心测试 SDK

**范围**
- 单一工具模型导出 schema、帮助、补全、文档、表单和执行特征。
- 稳定的进程内库接口与版本化机器视图。
- 类型化参数、过滤器、协议字段、结构化错误和至少一条 JSON/NDJSON 主路径。
- 从 M1 起把测试假后端、虚拟 I/O、golden record 断言作为公共 SDK 能力，不等 M7。
- 每个工具注册时携带副作用、权限、目标范围、秘密和取消相关元数据。

**退出条件**
- 工具目录与单工具 schema 可版本化导出，生成物与规范模型一致。
- 至少一个只读工具和一个有副作用工具同时通过 CLI 与库 API 执行，并产出结构化结果和结构化错误。
- 所有已登记工具均有完整能力/安全元数据；缺失会在 CI 失败。
- 核心 SDK 可在不依赖 `nz` CLI 的独立测试中构造假接口并断言结果。
- API/schema 的兼容和弃用测试进入 CI。

**代表场景**
机器消费者先读取目录和单工具 schema，再调用同一工具模型执行代表性文件或网络操作，得到稳定 JSON/NDJSON 结果；同一用例还能由独立 `nz-net` 测试直接完成，不刮任何人类文本。

### M2：运行时、会话与资源模型

**范围**
- 运行、输入流、输出流、错误流、暂停、取消、超时、前后台和会话历史成为正式对象。
- 替换命令文件和二次拉起 kill。
- 秘密字段与展示命令、日志、历史分离。
- 定义并发、背压、资源上限和长时间抓包行为。

**退出条件**
- 会话启动、流式输出、stdin、取消和超时均有确定测试；取消后无泄漏、无孤儿进程和悬空句柄。
- 所有输出通道都有背压或明确丢弃策略，抓包丢包可观测。
- 临时命令邮箱和 pid 文件不再是主执行路径。
- 秘密不出现在 argv 展示、帮助、历史、错误或默认日志中。

**代表场景**
程序启动一个长时抓包/解析会话，持续读取事件流，中途暂停与取消；同一流程能由 CLI、库和未来 UI 驱动，不产生临时命令文件，不泄漏秘密，也不遗留子进程。

**M2 落地（已提交 `90485c2`）**
- `src/cli/session.zig` 提供协作式状态机、事件环、有界 stdin、逻辑时钟、
  指标、取消/超时、资源上限与秘密脱敏；`session_protocol.zig` 把 M1 API
  适配到会话并渲染 `nz.event.v1` / `nz.history.v1`。
- `nz run` 默认经会话执行，支持 `--timeout-ms`、`--drop-policy`、
  `--queue-events`、`--queue-bytes` 和 `--max-output-bytes`；`compat`
  仍是唯一保留工具 0 命令文件路径的 profile。
- 10 条同名验收测试覆盖生命周期、暂停/恢复/取消、stdin 背压、超时、
  丢弃策略、资源上限、秘密隔离、CLI 无文件接入、事件/历史契约与抓包
  帧流代表场景。

### M3：安全执行、隐私与外部接口边界

**范围**
- 授权目标范围、能力 profile、dry-run、危险操作确认和审计回执。
- 本地 Agent/机器接口的显式 opt-in、最小权限、调用授权和防绕过。
- 抓包、record、日志和导出数据的脱敏、敏感标记与保留策略。
- 特权后端和降权步骤的显式审计。

**退出条件**
- 未授权目标在高风险操作前被确定性拒绝；dry-run 不产生外部副作用。
- 审计回执包含能力、目标范围、时间、参数摘要和结果，且默认不泄露秘密。
- Agent/机器接口不能绕过 CLI 的能力与授权检查。
- 抓包脱敏和秘密生命周期有自动化测试。

**代表场景**
在授权范围内发起一次 sniff/spoof 类的 dry-run，检查计划、权限和回执；越界目标被拒绝，实际执行记录可关联到同一会话，敏感字段在日志和导出中按策略脱敏。

**M3 落地（安全核心 `f0d09e9` 与 compat 收口 `0f83270` 已提交并推送）**
- `src/cli/security.zig` 是唯一策略判定点：默认 `local` profile；`lab` 允许
  授权范围内非特权网络操作；`privileged` 才允许特权/关键能力。目标授权使用
  `host:` / `network:` / `device:` / `scope:` token，并由 `nz-net` 做 IP 集合
  子集匹配与 URI host 提取。
- `api.call`/`callById`/`callDescriptor` 默认最小权限，显式 `*WithPolicy`
  才能启用更高能力；会话与 `nz run` 复用同一策略；根模块不导出
  `app`/`tools`/`registry`/`tool0`/`surface`/`command_file` 直通入口。
- dry-run 返回 `nz.plan.v1` 且不执行工具；真实结果/错误附带
  `nz.receipt.v1`；高危/特权/restricted 操作必须确认或 dry-run。
- `src/cli/privacy.zig` 统一秘密脱敏、载荷导出策略与保留级别；会话历史携带
  `data_sensitivity` 与 `retention`，计划/回执记录特权与降权请求。
- compat 收口移除生产 `compat` profile、`runCompat`、`compatCatalogText`
  与 `-Denable-compat-profile`；descriptor 的当前 `compat_available`
  恒为 `false`，`v0.1.0` tag 是旧数字接口/工具 0 行协议的唯一边界。
- 15 条同名验收测试覆盖 profile、目标匹配、restricted、确认、dry-run、
  回执、API/根模块防绕过、CLI、隐私保留与 compat 移除。

### M4：确定性实验室、record 与协议感知分析

**范围**
- pcap/record 可执行场景、时间轴回放、字段改写和故障注入。
- 固定种子下的丢包、延迟、重复、乱序和截断。
- IP/TCP 重组、重传、双向会话和协议字段查询。
- PCAPNG 读写、注释/接口元数据及 tshark/Wireshark 互操作。

**退出条件**
- 同一输入、种子和平台矩阵下输出字节确定；差异会导致 CI 失败。
- 故障注入与协议查询覆盖至少一个完整双向会话。
- 生成的 pcapng 可被 tshark 读取，关键字段与工具输出一致。
- 帧大小、流数量、缓存和内存上限可配置并有资源耗尽测试。

**代表场景**
用固定种子生成带分片、乱序、重传、截断和丢包的 pcapng，完成重组和协议查询，再导出过滤后的 pcapng；重复运行结果一致，并与 tshark 的代表字段交叉验证。

**M4 落地（已提交并推送 `bd3af51`；macOS 路径修复 `d76b021`）**
- `lib/nz_net/src/sys/pcapng.zig` 提供 SHB/IDB/EPB、options 与大小端解码，
  固定小端写出和显式资源上限；`nz_net.lab` 提供固定种子场景、故障注入、
  IP/TCP 双向流分析、HTTP 字段查询、过滤导出、TTL/TCP window 改写与时间轴回放。
- `src/cli/lab.zig` 接入 `nz lab scenario|analyze|filter|replay`，参数走
  `nz-arg`，输出 `nz.lab.{scenario,analysis,filter,replay}.v1` JSON/NDJSON。
- 场景覆盖 IPv4 分片、乱序、重传、截断、丢包、延迟与重复；分析覆盖序号回绕、
  重传、重叠、缺失字节与双向 HTTP 查询；限额包括帧数、单帧、流数量、流字节、
  IP 重组缓存与捕获总字节。
- macOS VIRT/spoof 特权探针改为逐个探测真实 Eth 链路，非 EN10MB 接口返回
  `NotAvailable`；UDP/TCP 链路探针不再用 raw 后端成功掩盖 LinkSpoof 失败。
- 详细契约、互操作核对与验收测试见 [spec/modern/m4-deterministic-lab.md](../spec/modern/m4-deterministic-lab.md)。

### M5：现代协议包

**范围**
- RTC/流媒体协议实现不在 `nz` 内重复建设：RTP/RTCP、SDP、STUN/TURN/ICE、
  SRTP/DTLS、RTSP、RTMP、SRT 及媒体 RTP 载荷封装由 `rivulet` 实现并拆分为
  共享 Zig 库；`nz` 只在独立发布、许可证/链接审计、依赖决策和安全审查通过后
  做薄适配与互操作验证。已有 RTP 单元冻结，不再扩展。
- 共享库需求、拆库边界和交付批次见
  [rivulet-requirements.md](../spec/modern/rivulet-requirements.md)；当前活动排期见
  [m5-roadmap.md](../spec/modern/m5-roadmap.md)；关系边界见
  [reference-projects.md](../spec/modern/reference-projects.md)。
- 复用现有 IPv6 扩展头、ND、NTP、DNS、DHCP 等基础，不重复造已有能力。
- `nz` 只推进非 RTC/流媒体的真实协议缺口，例如 DHCPv6 后续、IGMP/MLD、
  DoT/DoH、DNSSEC、QUIC、HTTP/2、HTTP/3、TLS 握手元数据等，按价值与依赖门
  逐项准入。
- 每个协议先决定纯 Zig、平台设施、批准第三方库或暂缓，并记录密码学与供应链风险。

**退出条件**
- 准入协议有规范引用、互操作样本、自动化 conformance 和 fuzz 覆盖。
- 任一协议都不因“现代”绕过权限、资源上限、错误模型和结构化输出。
- 依赖决策完成后再写代码；没有批准依赖时不偷渡系统外库。
- 每个协议提供至少一个解析展示、构造/发送或回放分析闭环。

**代表场景**
选取一个新准入的现代协议，完成抓包/构造、结构化展示、协议字段过滤和故障包处理，并与外部实现或标准样本互操作；同一能力可经 SDK 和 CLI 使用。

**M5 单元 1 落地（DHCPv6 线格式）**
- `nz_net.pkt.dhcp6` 按 RFC 9915 / STD 102 实现客户端/服务端与 Relay 消息、
  DUID、IA_NA/IA_PD、IAADDR、IAPREFIX、ORO、Status 及常见选项编解码；IA_TA、
  Server Unicast 和 UseMulticast 作为 RFC 9915 废弃项保留只读分析识别。
- `src/cli/proto.zig` 与 `src/cli/proto_dhcp6.zig` 接入
  `nz proto dhcp6 parse|build`，参数走 `nz-arg`，输出 `nz.dhcp6.v1` JSON 与
  统一结构化错误。
- 库与 CLI 共用 `nz_net.sdk.protocol.dhcp6`，带 65,535 字节消息、512 选项、
  8 层 Relay 嵌套和 DUID 3-130 字节限额，以及确定性变异 fuzz 测试。
- 本机 TShark 5.0.1 已对 Solicit 和 Relay-forward 代表捕获做字段交叉验证。
- 本单元只覆盖 sans-I/O 线格式和构造/解析；客户端/服务端/中继状态机、
  重传、RKAP 认证与实际收发留作后续单元。
- 详细契约、验收和非范围见 [spec/modern/m5-dhcpv6.md](../spec/modern/m5-dhcpv6.md)。

**M5 单元 2 落地（DHCPv6 角色化语义校验）**
- `nz_net.pkt.dhcp6_validation` 按 RFC 9915 §16/§21/§19.1.2 校验接收角色、
  必需/禁止选项、选项作用域、单例/IAID/Enterprise 重复、ORO 禁止代码、
  DUID/transaction-id 匹配、IA 语义、废弃项、Relay hop-count 与内层消息。
- `nz proto dhcp6 validate` 支持 `client|server|relay`、期望 DUID/事务号、
  Reply Client-ID 上下文和 Reconfigure 单播上下文，输出 `nz.dhcp6.v1`
  `action="validate"` JSON 与结构化问题列表。
- 校验器区分消息级 error 与选项级 warning，保留未知选项前向兼容，不验证
  Authentication/RKAP 密码学；详细契约见
  [spec/modern/m5-dhcpv6-validation.md](../spec/modern/m5-dhcpv6-validation.md)。

**M5 单元 3 落地（DHCPv6 客户端状态机、重传调度与 M4 回放闭环）**
- `nz_net.pkt.dhcp6_machine` 提供 sans-I/O 客户端状态机，覆盖
  Solicit/Advertise/Request/Reply、Rapid Commit、Preference=255、
  Information-request 及 Confirm/Renew/Rebind/Release/Decline；时间、随机种子
  和发送动作由调用方注入。
- `Retransmission` 按 RFC 9915 §15 实现 IRT/RT/MRT/MRC/MRD、±10% 确定性和
  首次延迟；M4 `lab.analyze` 按 transaction-id + client IPv6 聚合事务并统计
  重传/无效/Relay；`lab.replay` 提供逐帧 DHCPv6 字段。
- 详细契约与测试见
  [spec/modern/m5-dhcpv6-machine.md](../spec/modern/m5-dhcpv6-machine.md)。

**M5 单元 4 落地（IGMPv3 / MLDv2 线格式与 CLI）**
- `nz_net.pkt.multicast_membership` 统一记录类型、Query/Report 控制位、
  指数时间码解码与 RFC 9279 扩展 TLV 校验；`nz_net.pkt.igmp` 与
  `nz_net.pkt.mld` 按 RFC 9776 / STD 100 和 RFC 9777 / STD 101 实现
  sans-I/O 编解码，并保留 IGMPv1/v2、MLDv1 兼容报文与未知类型。
- `nz proto igmp` 与 `nz proto mld` 接入 `parse|build`，参数走 `nz-arg`，
  输出 `nz.igmp.v1` / `nz.mld.v1` 和统一结构化错误；MLD 校验和强制使用
  IPv6 伪头源/目的上下文。
- 库层覆盖精确线向量、校验和、查询版本长度判定、报告记录、未知记录、
  Extension TLV、辅助/附加数据、资源上限与确定性变异 fuzz。
- 该单元仅完成线格式层；监听者与 Querier 状态机见单元 5，路由器成员表、
  MLDv1 兼容模式与 M4 PCAPNG 聚合/回放/路径诊断留作后续单元。详细契约见
  [spec/modern/m5-igmp-mld.md](../spec/modern/m5-igmp-mld.md)。

**M5 单元 5 落地（IGMPv3 / MLDv2 监听者与 Querier 状态机）**
- 新增 `nz_net.pkt.multicast_machine`，共享 IGMPv3/MLDv2 监听者状态与
  Querier 逻辑；协议适配器只处理地址语义、校验和与线格式编码。
- 监听者覆盖 INCLUDE/EXCLUDE 过滤状态、RFC Table 3/Table 4 状态变更、
  Filter/Source 重传计数器合并、Robustness-1 次随机间隔重传、Query 合并
  规则 1-5 与 Table 5 Current-State 响应。
- Querier 覆盖 IPv4/MLD 接口 ID 选举、Other-Querier-Present Timer、
  Startup Query 序列、周期 General Query、MLD `fe80::/64` 与 ICMPv6 伪头
  校验和。
- 所有时间、随机种子与待发送报文由调用方注入；`Action.message` 由调用方
  释放。v1/v2/MLDv1 兼容模式与 M4 分析回放留作后续单元。详细契约见
  [spec/modern/m5-multicast-machine.md](../spec/modern/m5-multicast-machine.md)。

**M5 单元 6 落地（IGMPv3 / MLDv2 路由器成员表与 Last Member Query）**
- 新增 `nz_net.pkt.multicast_router`，覆盖 INCLUDE(A) 与 EXCLUDE(X,Y)
  成员表、RFC Table 8/9（MLD Table 7/8）状态转移、X/Y 计时器和
  Group Timer 到期后的 EXCLUDE→INCLUDE 转换。
- 实现 Group Specific 与 Group-and-Source Specific Query 的合并重传、
  S=0/1 源列表分流、Group Timer 抑制标志与收到特定查询时的计时器同步。
- Router 内嵌单元 5 的 Querier；`onReport` 可排队多条立即特定查询，
  `advance` 按 FIFO 取出并释放所有权，所有组/源计时器使用调用方注入时间。
- 当前不含 v1/v2/MLDv1 兼容模式、SSM-aware 策略开关与 M4 PCAPNG 聚合/
  回放。详细契约见
  [spec/modern/m5-multicast-router.md](../spec/modern/m5-multicast-router.md)。

**M5 单元 7 落地（IGMPv1/v2 与 MLDv1 兼容模式）**
- 监听者新增 Host Compatibility Mode、Older-Version-Querier Present
  Timer、兼容模式切换取消待发 Timer，以及旧版 General/Group 查询响应和
  IGMPv1/v2 Report/Leave、MLDv1 Report/Done 状态变更。
- 路由器新增每组 Compatibility Mode 与 Older-Host Present Timer，自动
  识别旧版 Report/Leave/Done 并翻译为 `IS_EX({})` / `TO_IN({})`；按
  IGMPv1/v2、MLDv1 规则忽略 BLOCK/TO_IN 或清空 TO_EX 源列表。
- `Config.querier_version` 支持显式 IGMPv1/v2 与 MLDv1 General Query 编码；
  接收旧版 General Query 参与选举但不自动改变管理员配置。
- 本单元不含 SSM-aware 策略开关与速率限制告警；M4 PCAPNG 聚合/回放已由
  单元 8 补齐。详细契约见
  [spec/modern/m5-multicast-compatibility.md](../spec/modern/m5-multicast-compatibility.md)。

**M5 单元 8 落地（IGMP/MLD 的 M4 分析、过滤与回放闭环）**
- `nz_net.lab` 识别 IPv4 Protocol=2 的 IGMP 与 IPv6 Next Header=58 的
  MLDv1/v2，复用 M4 IP 重组器，并按校验和判断无效报文。
- 按 `(protocol, family, group)` 聚合查询、报告记录、当前/变化记录、源条目、
  兼容版本、无效消息、重传、最近 Querier 与首末帧/时间戳；General Query
  使用 `224.0.0.1` / `ff02::1` 桶，校验和有效的重复消息通过 SHA-256 指纹
  识别并同时累加全局与组级重传。
- `lab.filter` 新增 `--multicast-protocol igmp|mld` 与
  `--multicast-group IP`，`lab.analyze` 输出 `multicast_groups`，
  `lab.replay` 的 JSON/NDJSON 与人类输出提供逐帧 `multicast` 摘要；SDK 经
  `sdk.deterministic` 暴露组播摘要类型。
- 组摘要与消息指纹分别受 4,096 / 65,536 默认上限约束，超限失败关闭。
  带故障注入的确定性组播场景由单元 10 补齐；跨边界路径诊断由单元 11 补齐。详细契约见
  [spec/modern/m5-multicast-lab.md](../spec/modern/m5-multicast-lab.md)。

**M5 单元 9 落地（SSM-aware 策略、兼容模式禁用与限速告警）**
- `Config.ssm_policy` 新增 `.disabled` 与 `.iana`：启用 `.iana` 时，监听者
  拒绝 IANA SSM 范围（IPv4 `232/8`、IPv6 `FF3x::/32`）内的本地 EXCLUDE；
  路由器忽略该范围的 `MODE_IS_EXCLUDE` / `CHANGE_TO_EXCLUDE_MODE` 记录与
  IGMPv1/v2、MLDv1 报告/Leave/Done，且不影响同一报告中的其他记录。
- `Config.compatibility_mode_enabled` 默认启用；关闭后监听者与路由器忽略
  旧版 Query/Report/Leave/Done，不切换兼容模式、不参与旧版 Querier 选举，
  显式配置旧版 `querier_version` 在初始化时失败关闭。
- 新增 `WarningKind`、`IgmpWarning`、`MldWarning` 与有界 `WarningQueue`：
  覆盖 SSM 旧版消息/排除记录、兼容禁用及新旧 Query 版本告警；默认按类型每
  1 秒最多输出一条并记录合并数，队列默认上限 64，溢出仅计数、不回滚协议
  状态。SDK 显式导出相关策略与警告类型。
- 跨边界路径诊断由单元 11 补齐。详细契约见
  [spec/modern/m5-multicast-ssm.md](../spec/modern/m5-multicast-ssm.md)。

**M5 单元 10 落地（确定性组播场景与故障注入）**
- `ScenarioProfile` 新增 `.multicast`，默认 `.tcp_http` 的既有 golden 字节与
  CLI 行为保持不变；`Scenario`/`ScenarioOptions` 与 SDK 暴露 profile 和
  组播场景摘要。
- 组播基线固定生成 IGMPv3 General Query、带两条记录的 IGMPv3 Report、重传、
  IGMPv2 Report，以及 MLDv2 Query、Report、重传和 MLDv1 Report；无故障为
  8 帧、7 个组摘要。
- `drop/delay_ms/duplicate/reorder/truncate` 按确定性顺序作用于
  Report/重传事件：截断副本保留原始线上长度，重复副本追加到末尾，延迟修改
  时间戳，`drop` 只移除 2 条可丢基线重传，乱序交换相邻事件。默认 `seed=42`
  固定输出 9 帧、1,460 字节与
  `90bc1c92cb16211c9aea87a8d59b41b37d012875d1fb179a68a0573e7a704b58`。
- `nz lab scenario --profile multicast` 输出 `profile` 与 `multicast` 摘要，
  生成文件可直接经 `lab analyze|filter|replay` 验证；未知 profile 返回结构化
  `invalid_arguments`。详细契约见
  [spec/modern/m5-multicast-scenario.md](../spec/modern/m5-multicast-scenario.md)。

**M5 单元 11 落地（组播跨边界路径诊断）**
- `lab.analyze` 对多接口捕获中的组播数据报文按
  `version || upper-protocol || source || group || upper-payload` 建立跨接口
  证据路径；同一接口重复观测不增加 hop，IGMP/MLD 链路控制报文不参与转发
  路径关联。
- Hops 按时间与原始帧排序，记录接口、TTL/hop-limit、MAC 与成员报告证据；
  相邻 hops 分类为 `routed` / `bridged` / `inconsistent`，缺失成员证据的
  hop 单独计数但不断言为泄漏。
- 新增 `multicast_paths`、6 个边界指标和 `max_multicast_paths` 上限；
  `ScenarioProfile.multicast_boundary` 生成 `lan0`/`wan0` 双接口场景，默认
  `seed=42` 为 14 帧、2,420 字节、SHA-256
  `5942835545bdbb10d34b2f00814615b5dbf380b6fd943653bef95a886c055a9e`，
  固定得到 4 条路径（2 routed、1 bridged、1 inconsistent）与 5 个缺失成员
  证据 hop。详细契约见
  [spec/modern/m5-multicast-paths.md](../spec/modern/m5-multicast-paths.md)。

**M5 单元 12 落地（组播外部实现差分）**
- 本机使用 TShark 5.0.1 对单接口 `multicast` 与双接口
  `multicast-boundary` 场景做字段、校验和、MAC、TTL/hop-limit、接口名和
  经典 PCAP 回读验证；tshark 不进入构建、运行时或 CI。
- 差分发现 `mld.all_mldv2_routers` 误用十进制 `16` 生成 `ff02::10`，
  已修复为 RFC 9777 的 `ff02::16`，新增
  `mld_well_known_addresses_match_rfc_registries` 并更新组播场景 golden。
- 验证确认 IGMPv3/IGMPv2、MLDv2/MLDv1 字段与校验和、`lan0`/`wan0` 接口归属
  及 routed/bridged/inconsistent 证据一致；经典 PCAP 保存单接口字段统计，
  但无法保留多接口归属，跨边界路径诊断仍要求 PCAPNG。详细报告见
  [spec/modern/m5-multicast-interop.md](../spec/modern/m5-multicast-interop.md)。

**M5 单元 13 落地（Querier 特定查询与 LMQ 故障场景）**
- `ScenarioProfile.multicast_lmq` 直接调用 `IgmpRouter`/`MldRouter` 生成
  General、Group-Specific、Group-and-Source-Specific Query 与 LMQI/LMQC
  重传；无故障基线 18 帧，含 IGMP/MLD 各 5 条 Query、4 条 Report、2 条重传。
- 故障注入候选覆盖 Query/Report/重传，`drop` 仅移除 4 条第二次特定查询；
  默认 `seed=42` 为 19 帧、2,964 字节、SHA-256
  `b1cdd722de41bb31930b53603a112f09b36e551c1bbd1b478ec007bcc0b3aa9e`。
- `MulticastFrameSummary` 新增 `specific`、`max_response_delay_ms` 与
  `suppress_router_processing`，CLI JSON/NDJSON/人类 replay 同步暴露；
  TShark 5.0.1 确认 8 条特定查询、1,000 ms 响应窗口与源列表。
- 组播 M5 计划功能已收口；真实主机/路由器环境互通与设备级样本验证留作后续。
  详细契约见 [spec/modern/m5-multicast-lmq.md](../spec/modern/m5-multicast-lmq.md)。

**M5 单元 14 落地（TLS/密码学 provider 与握手元数据）**
- ADR 0001 定案默认且唯一 provider 为 `.zig_std`：`std.crypto` 提供算法原语，
  `std.crypto.tls.Client` 提供 TLS 1.2/1.3 客户端；TLS 服务端、客户端 ALPN
  发送与 Ed448 明确标记不可用。`ianic/tls.zig` 仅保留为未来服务端 provider
  候选，`zig-utils/zig-tls` 因隐含 libc 排除，OpenSSL/AWS-LC/BoringSSL 当前
  形态排除。
- 新增 `nz_net.crypto` 能力声明、`nz_net.pkt.tls` 明文握手元数据解析、
  `sdk.protocol.tls` 与 `nz proto tls parse`，覆盖记录层、跨 record 握手重组、
  ClientHello/ServerHello、SNI/ALPN/版本/组/签名算法/key_share、TLS 1.2
  证书元数据与 Alert。详细契约见
  [spec/modern/m5-tls-metadata.md](../spec/modern/m5-tls-metadata.md)。

**M5 单元 15 落地（DNSSEC 线格式与签名验证）**
- 新增 `nz_net.pkt.dnssec`，实现 DNSKEY/DS/RRSIG/NSEC/NSEC3/NSEC3PARAM 解析、
  Type Bitmap、key tag、DS digest、NSEC3 hash、RFC 4034 canonical RR 与
  wildcard owner 重建，以及 RSA/ECDSA/Ed25519 验证。算法基线依据 RFC 9904
  （Obsoletes RFC 8624）；Ed448 等未实现算法明确返回 `NotImplemented`。
- 新增 `nz proto dnssec parse` 与 `nz.dnssec.v1`，并补齐 OpenSSL 离线 RSA
  SHA-1/SHA-256/SHA-512 固定向量、Ed25519/ECDSA 正负向、通配符与确定性变异
  fuzz 测试。详细契约见 [spec/modern/m5-dnssec.md](../spec/modern/m5-dnssec.md)。

**M5 单元 16 落地（DoT 与 DoH 消息层）**
- 新增 `nz_net.pkt.dot`，按 RFC 7858 处理两字节长度前缀多帧流，提供
  `nz proto dot parse|build`；新增 `nz_net.pkt.doh`，按 RFC 8484 处理
  HTTP/1.1 GET/POST、`application/dns-message`、无填充 Base64URL 与 2xx 响应，
  提供 `nz proto doh parse|build`。
- DoH 当前范围明确为 HTTP/1.1 单消息 `Content-Length`，拒绝
  `Transfer-Encoding`；HTTP/2、HTTP/3 与 QUIC 不在本单元实现。详细契约见
  [spec/modern/m5-dot-doh.md](../spec/modern/m5-dot-doh.md)。

**M5 单元 17 落地（QUIC/HTTP/2/HTTP/3 准入决策与停线）**
- 本地 Zig 0.17.1 核对确认 `std.http.Version` 仅支持 HTTP/1.0/1.1，
  `std.crypto.tls.Client.Options` 无 ALPN 或 QUIC TLS 导出接口，标准库无
  QUIC/HTTP/2/HTTP/3。现有外部候选未完成 0.17.1、固定版本/哈希、链接与安全
  审查，因此 ADR 0002 决定 M5 暂缓该组协议。
- M5 非 RTC 队列在 `rivulet` 共享库接入前收口。下一步停线为 `rivulet`
  独立发布、许可证/链接审计与 `nz` 依赖决策；在此之前不把其源码或包加入
  `build.zig.zon`。

**M5 历史单元（已冻结：RTP 与 RFC 8285 头扩展）**
- `nz_net.pkt.rtp` 按 RFC 3550 实现 RTP 固定头、CSRC、单个头扩展与 padding，
  并按 RFC 8285 解析/构造 one-byte 与 two-byte 通用头扩展。
- `src/cli/proto_rtp.zig` 接入 `nz proto rtp parse|build`，输出 `nz.rtp.v1`
  JSON 和统一结构化错误；公共 SDK 经 `nz_net.sdk.protocol.rtp` 使用同一实现。
- 未知 profile 保留原始字节；RFC 8285 提前终止原因、停止偏移、padding 计数、
  65,535 字节包上限和 256 元素上限均有测试与确定性变异 fuzz 覆盖。
- 本机 TShark 5.0.1 已对 RTP 固定头、marker、PT、seq、timestamp、SSRC、
  `0xbede` one-byte 扩展、padding 和 payload 做字段交叉验证。
- 本单元不含 RTCP、RTP/RTCP 复用、具体 payload、SRTP/DTLS 或媒体状态机；
  详细契约见 [spec/modern/m5-rtp.md](../spec/modern/m5-rtp.md)。
- 2026-12-10 范围决策后冻结：`nz` 不再扩展该模块或新写其他 RTC/流媒体
  协议；后续等待 `rivulet` 共享库完成依赖决策后替换或复用。

### M6：TUI 与 native GUI（闸 6）

**范围**
- TUI 技术栈已定案：`libvaxis` v0.6.0，仅使用 Zig 模块；具体固定提交、
  `uucode` 依赖和运行时边界见 [ui-stack.md](../spec/modern/ui-stack.md)。
- native GUI 技术栈已定案：`dvui` 固定提交 + `wio` + OpenGL，禁用
  FreeType/Tree-sitter/AccessKit/tinyfiledialogs/SDL 后端；仅允许系统平台
  运行库和静态嵌入依赖，禁止第三方动态库与 webview。
- 消费稳定 schema、会话和机器事件，不维护独立业务逻辑。
- 覆盖 Search、Form、Run、History、Clipboard、Local_info、Remote_info 和实时抓包/回放。
- native 方案，禁止 webview/Tauri/Wry/Tcl-Tk。

**退出条件**
- UI 不解析人类帮助文本，不依赖命令文件或二次拉起 kill。
- 代表性工作流与 CLI/库使用同一能力、授权和错误契约。
- 取消、超时、背压、秘密隐藏、键盘注入和跨平台 smoke 测试通过。
- 删除旧 UI 适配后不影响核心库和其他消费者。

**代表场景**
通过 schema 驱动的表单选择授权目标和参数，启动长时会话，实时查看事件、取消任务、查看脱敏历史，再在 CLI 或 SDK 中复现同一实验。

### M7：打包、生态与外部接口

**范围**
- Tier 1/Tier 2 安装包、发布签名、升级和卸载策略。
- Linux capabilities、macOS BPF、Windows 抓包后端的安装与权限体验。
- `nz-net` 外部项目使用、PCAPNG/Wireshark/Scapy 互操作和公开示例。
- C ABI、动态插件和更多 Agent 适配器仅按独立决策推进。

**退出条件**
- 全新机器可按公开文档安装、验证签名为真、运行 schema/replay 示例并卸载。
- 发布矩阵和权限前置条件明确；权限失败有可操作错误。
- 外部 Zig 项目可依赖 `nz-net` 完成一个文档化示例，不依赖仓库私有接口。
- C ABI/插件若未获独立批准，不进入发布面。

**代表场景**
在干净平台环境安装发布包，验证版本与 schema，回放黄金记录并完成一次只读抓包；升级后再跑同一场景，结果与兼容规则一致。

## 明确不作为改造目标

- 不以替代 Wireshark/Scapy 为唯一成功标准；它们是互操作对象。
- 不自研抓包驱动、完整 libpcap 替代品或完整 BPF 编译器；不复制 Wireshark
  完整 dissector 目录。
- 不让便携核心直接调用 libc/平台 API；平台运行库只在隔离适配层白名单内
  使用并接受最终产物链接审计；第三方动态依赖不进入候选。
- 不为怀旧保留 Tcl/Tk、webview、C ABI 形状或 netwib 最小公倍数限制。
- 不在 schema、会话和安全模型稳定前先做插件系统或复杂 GUI。
- 不对已有协议能力换皮重写；先做能力去重。
- 不因现代化改写 GPL-3 口径，除非另有法律层面决议。

## 与现有文档的关系

| 文档 | 关系 |
|------|------|
| [evolution.md](evolution.md) | 宏观演进原则；具体执行顺序以本文 M0-M7 为准 |
| [positioning.md](positioning.md) | 产品定位、价值支柱、生态分工与能力准入硬边界 |
| [interface-architecture.md](interface-architecture.md) | 方案 C 继续有效；工具 0、machine view、会话、安全边界和 GUI 在 M0-M3/M6 落地 |
| [gaps.md](gaps.md) | M0 残留决策仍登记为待拍板；对齐后路线已关闭 |
| `AGENTS.md`、`spec/_index.md` | 已并入主线：闸 5 收口 → M0-M5 → 闸 6/M6 → M7 |
| `spec/` | 闸 5 仍只执行既有对齐 spec；现代化 spec 从 M0-M3 开始另开 |

闸 5 完成前不执行本文的实现项；闸 5 完成后按 M0 开始现代化，不再把第一阶段 tag 当作长期维护分支。
