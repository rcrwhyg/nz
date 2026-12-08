# 库能力 spec

- 模块：dat 子集（buf、编解码、checksum、time）
- 对照：`netwib-doc_html/netwib/dat.html` + `dat/{buf,bufenc,bufdec,checksum,time}.h`
- 状态：implemented

## 能力

相位 1 只要工具与 pkt 立刻依赖的部分：

1. **缓冲**：可变字节缓冲，可读可写。
2. **编码写出**（工具 12 / 屏幕 / record 文本）：至少 CLI 表单那组别名——`data`、`hexa`、`mixed`、`base64`、`text`、`nothing`、`synth`、`dump`、`array`、以及 `*_wrap`、`mixedh_wrap`、`lowercase`、`uppercase`。`hexa`=`hexa1`（字节间空格），`mixed`=`mixed1`，`array`=`array8`。
3. **解码读入**：`data`、`hexa`、`mixed`、`base64`。mixed：十六进制无 `0x` 前缀；文本用单引号；`''` 表示一个 `'`。例：`'hello' 09 'bob'`、`'a''b'` → `a'b`。非法 hex/mixed/base64 归参数错误（见 err）。
4. **TCP/IP checksum**：Internet 一补码，结果为**主机序** `u16`（对照 `checksum.h`）。支持整块计算与分段 update/close，供 IP/TCP/UDP 伪头使用。空缓冲对照实现为 `0xFFFF`。
5. **日历时间**（对照 `time.h` 最小切片，2026-12-08）：Unix 秒 → UTC 日历分解与三种展示格式（RFC 822 / date(1) / human，工具 187 用）。v1 仅 UTC（zone 恒 `+0000`），本地时区待 TZif 解析。

## Zig 形状

缓冲：`ByteBuffer`（ArrayList 后备，不暴露 C buf 窗）。编码：`EncodeFormat` 枚举 + `encode(data, format)`（或写进缓冲）。解码：`decode(data, format) ![]u8`。checksum：`InternetChecksum` 与 hasher 式 API。time：`DateTime` + `fromUnixSeconds(sec, nsec)`，格式化方法接任意 writer。禁止 `netwib_*`。零第三方依赖。
## 非目标

- C 字符串、裸指针、bufpool、fmt/sprintf、uint64 仿真
- ring/hash/array 独立类型（用标准库）
- regexp、TLV：后续 dat spec
- quoted 编解码（C 主要用于参数解析，归 CLI）
- 不在本 spec 实现文件哈希算法（见 [hash.md](hash.md)）

## 验收

- [x] `buf_roundtrip_bytes`：写入再读出与原字节相等
- [x] `encode_hexa1_spaces`：`[0x01,0x02]` → `01 02` 一类
- [x] `decode_mixed_quoted_and_hex`：`'AB' 00` → `b"AB\x00"`；`'a''b'` → `b"a'b"`
- [x] `decode_bad_hex_is_param_error`：奇数长度或非法字符失败
- [x] `checksum_empty_is_ffff`：空缓冲结果为 `0xFFFF`
- [x] `checksum_incremental_matches_oneshot`：分段 update 与一次计算相同
- [x] `checksum_netwib_vectors`：官方 netwibtest 5 条向量（`""→65535` 等，2026-12-08 搬运）
- [x] `time_epoch_formats`：纪元三种格式逐字对齐（补充项）
- [x] `time_day_rollover_and_leap`：跨天/非闰年月末/闰年后星期（补充项）

## 覆盖率

库代码目标 ≥ 95%。CI `-p nz-net --fail-under-lines 95` 强制；wrap 折行为基础实现（列宽 76），与 netwib 像素级差异若有则在工具 12 验收时再对齐。

## 依赖

[err.md](err.md)
