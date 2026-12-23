# 库能力 spec

- 模块：sys / record
- 对照：`netwib-doc_html/` 中 record 相关 + `sys/record.h`、`sys/record.c`
- 状态：implemented（bin/pcap/文本读写与追加规则；文本注释头与 C 逐字一致，
  pcap nano 魔数双端序读取已验收）

## 能力

捕获文件的读/写。工具 14–20、7（落盘）、29（文本当 record 读）共用，禁止每工具一套编解码。

### 读

按**文件内容**识别，不必指定输入 `recordencode`：

| 前 4 字节（大端看） | 格式 |
|---------------------|------|
| `0xA1B2C3D4` / `0xA1B2CD34` 及其字节序对调 | pcap（tcpdump/libpcap） |
| `0xA84C1FE6` | bin |
| 其它 | 文本（dump / hexa / mixed 等；包之间空行；`#` 注释） |

bin 包：魔数之后反复 `u32` 长度（与 C 同字节序）+ 载荷。空长度表示空包。文本允许文件不以空行结束。pcap 时间戳读入后可忽略（工具不依赖）。

### 写

由 `recordencode` 决定。CLI 缺省 **`bin`**。建议值：`bin`、`pcap`、`mixed_wrap`。

CLI 枚举（与工具 12 一致）：`bin` `dump` `hexa` `hexa_wrap` `mixed` `mixed_wrap` `mixedh_wrap` `pcap`。HTML「7 种」漏了 `mixedh_wrap`。

- **bin**：先写魔数，每包长度+载荷
- **pcap**：libpcap 经典头（实现闸钉 DLT 字段；无工具 DLT 参数时缺省 **ether**）
- **文本**：新文件先写与 C 逐字一致的固定注释头；每包按对应 encode 写出，
  包间空行；追加不重复写头

DLT **不**存在 bin/文本里；由工具参数告诉解码器包从哪一层开始。pcap 文件头自带链路类型，但 netwox 工具仍用 CLI `--dlt` 解释包（不必自动覆盖 CLI）。

### 追加

文本/bin 可追加。pcap 追加对照 C：**未实现**，nz 同样失败。

## Zig 形状

`RecordEncode` 枚举 + `openRead(path)` 迭代帧 + `openWrite(path, encode)`。禁止 `netwib_*`。本闸不加 pcap 运行时依赖（实现闸再选，候选 `@cImport` libpcap）。测试用临时文件，不抓真网。
## 非目标

- 不实现 sniff/spoof IO
- 不解释或规范化用户自定义注释内容（读取时跳过 `#` 行）
- 不在本 spec 做 IP 重组（见 [pkt.md](pkt.md)）

## 验收

- [x] `record_bin_roundtrip`：两包（含一空包）写 bin 再读回
- [x] `record_mixed_blank_separates`：mixed 空行分两包
- [x] `record_read_sniffs_pcap_magic`：合法 pcap 魔数走 pcap 路径（可用最小夹具）
- [x] `record_read_sniffs_bin_magic`：`0xA84C1FE6` 走 bin
- [x] `record_pcap_append_fails`：对 pcap 追加失败
- [x] `record_dump_readable_as_text`：dump 写出的文件能当文本 record 读回（工具 28/29）
- [x] `record_text_skips_comments`：文本 `#` 注释行跳过（补充项）
- [x] `record_dump_decodes_with_mixed_reader`：dump 文本经 `.mixed` 解码恢复原字节（工具 28/29 链路）
- [x] `record_mixed_skips_inline_comments_and_decodes_quotes`：行内 `#` 注释、引号与 `''` 转义（补充项）
- [x] `record_text_writes_netwib_header`：新文本文件逐字写出 C 固定注释头，
  追加不重复写头且仍可读回
- [x] `record_read_sniffs_pcap_nano_magic`：`0xA1B2CD34` 大端/字节序对调 nano
  pcap 均识别为 pcap 并读回数据包

## 落地记录（2026-12-08）

- 新增 `sys` 模块：`lib/nz_net/src/sys/record.zig`，`RecordEncode` /
  `RecordFormat` / `RecordReader` / `RecordWriter`；`root.zig` 导出 `sys`。
- 线格式对齐 C：bin 为大端 4 字节魔数 `0xA84C1FE6` + 反复大端 `u32` 长度 +
  载荷（空长度合法）；pcap 为经典 24 字节全局头（DLT=ether、snaplen 65535）
  + 16 字节包记录（时间戳取墙钟，写入不依赖系统库）；文本按 `dat` 编码
  逐包写出、包间空行。读取按魔数嗅探 bin/pcap，否则按文本（`#` 注释与
  空行分隔；可选 `DecodeFormat`，缺省原样返回块文本）。
- 追加：文本/bin 允许（在文件末尾定位写）；`pcap` 追加返回参数错误
  （对照 C 未实现）。pcap 小端（魔数对调）读取已支持。
- nano/微秒 pcap 魔数均按上游识别；按本 spec 能力定义，时间戳读入后忽略，
  不暴露精度转换。新文本文件写出与 C `sys/record.c` 逐字一致的固定注释头，
  追加不重复写头。
- 工具 28/29 往返补齐（2026-12-10）：`.mixed` 解码按 C 逐行语义处理行内 `#` 注释、
  单引号文本与 `''` 转义；dump 行写出格式与 C 注释列对齐。
- 该切片是工具 7（落盘）与工具 14–20（record 族）的地基。

## 覆盖率

库代码目标 ≥ 95%。缺口与理由：真实抓包时间戳按能力定义忽略，不使用 pcap
运行时库。

## 依赖

[err.md](err.md)、[dat.md](dat.md)
