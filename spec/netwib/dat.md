# 库能力 spec

- 模块：dat 子集（buf、编解码、checksum、time、hash）
- 对照：`netwib-doc_html/netwib/dat.html` + `dat/{buf,bufenc,bufdec,checksum,time}.h`
- 状态：implemented

## 能力

相位 1 只要工具与 pkt 立刻依赖的部分：

1. **缓冲**：可变字节缓冲，可读可写。
2. **编码写出**（工具 12 / 屏幕 / record 文本）：至少 CLI 表单那组别名——`data`、`hexa`、`mixed`、`base64`、`base64_wrap`、`text`、`nothing`、`synth`、`dump`、`array`、以及 `*_wrap`、`mixedh_wrap`、`lowercase`、`uppercase`。`hexa`=`hexa1`（字节间空格），`mixed`=`mixed1`，`array`=`array8`，`base64_wrap` 每 54 个输入字节折行。
3. **解码读入**：`data`、`hexa`、`mixed`、`base64`。mixed：十六进制无 `0x` 前缀；文本用单引号；`''` 表示一个 `'`。例：`'hello' 09 'bob'`、`'a''b'` → `a'b`。非法 hex/mixed/base64 归参数错误（见 err）。
4. **TCP/IP checksum**：Internet 一补码，结果为**主机序** `u16`（对照 `checksum.h`）。支持整块计算与分段 update/close，供 IP/TCP/UDP 伪头使用。空缓冲对照实现为 `0xFFFF`。
5. **日历时间**（对照 `time.h` 最小切片，2026-12-08）：Unix 秒 → UTC 日历分解与三种展示格式（RFC 822 / date(1) / human，工具 187 用）。v1 仅 UTC（zone 恒 `+0000`），本地时区待 TZif 解析。
6. **字节级正则**（2026-12-16）：Thompson NFA 子集，支持字面量、`.`、`^`/`$`、`[...]`/`[^...]`、`*`/`+`/`?`、`|`、分组和转义；默认按 ASCII 大小写匹配，供工具 20 `record-grep` 使用。
7. **密码学哈希**：MD2、MD4、MD5、RIPEMD-128、RIPEMD-160、SHA-1 与 SHA-2
   统一流式入口，供工具 22 及后续工具 27/219 共用；细则见 [hash.md](hash.md)。

## Zig 形状

缓冲：`ByteBuffer`（ArrayList 后备，不暴露 C buf 窗）。编码：`EncodeFormat` 枚举 + `encode(data, format)`（或写进缓冲）。解码：`decode(data, format) ![]u8`。checksum：`InternetChecksum` 与 hasher 式 API。time：`DateTime` + `fromUnixSeconds(sec, nsec)`，格式化方法接任意 writer。禁止 `netwib_*`。零第三方依赖。
## 非目标

- C 字符串、裸指针、bufpool、fmt/sprintf、uint64 仿真
- ring/hash/array 独立类型（用标准库）
- 完整 POSIX/Unicode 正则语法（前视/反向引用/locale 字符类等）；当前只做零依赖字节级子集
- TLV：后续 dat spec
- quoted 编解码（C 主要用于参数解析，归 CLI）
- 文件哈希算法细则单列于 [hash.md](hash.md)

## 验收

- [x] `buf_roundtrip_bytes`：写入再读出与原字节相等
- [x] `encode_hexa1_spaces`：`[0x01,0x02]` → `01 02` 一类
- [x] `decode_mixed_quoted_and_hex`：`'AB' 00` → `b"AB\x00"`；`'a''b'` → `b"a'b"`
- [x] `decode_bad_hex_is_param_error`：奇数长度或非法字符失败
- [x] `decode_base64_requires_canonical_length_and_padding`：长度、填充位置与尾位非规范时失败
- [x] `encode_base64_wrap_54_byte_blocks`：按 54 字节输入块插入换行
- [x] `checksum_empty_is_ffff`：空缓冲结果为 `0xFFFF`
- [x] `checksum_incremental_matches_oneshot`：分段 update 与一次计算相同
- [x] `checksum_netwib_vectors`：官方 netwibtest 5 条向量（`""→65535` 等，2026-12-08 搬运）
- [x] `time_epoch_formats`：纪元三种格式逐字对齐（补充项）
- [x] `time_day_rollover_and_leap`：跨天/非闰年月末/闰年后星期（补充项）

### regexp 首期（2026-12-16）

- [x] `regexp_empty_and_literal`：空模式与字面量搜索
- [x] `regexp_case_insensitive`：默认 ASCII 不区分大小写
- [x] `regexp_class_quantifiers_and_anchors`：字符类、量词与锚点
- [x] `regexp_alternation_dot_and_escapes`：择一、`.` 与转义
- [x] `regexp_rejects_invalid_syntax`：非法表达式显式失败

当前用 Thompson NFA，不回溯；支持范围见能力第 6 条。完整 POSIX/Unicode 语义仍是后续缺口，错误自动机不保证与 libc `regexec` 完全一致。

## 覆盖率

库代码目标 ≥ 95%。CI `-p nz-net --fail-under-lines 95` 强制；wrap 折行为基础实现（列宽 76），与 netwib 像素级差异若有则在工具 12 验收时再对齐。

`dump` 输出已对齐 C 的 16 字节行、四字节分组与索引 52 的 `# ` ASCII 注释列
（`encode_dump_aligns_ascii_comment_column`），供工具 28/29 往返使用。

## 依赖

[err.md](err.md)
