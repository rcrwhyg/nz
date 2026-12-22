# 库能力 spec

- 模块：net / webspider
- 对照：`modules/webspider/`；工具 137–139、210–212
- 状态：implemented（webspidercf、138 配置执行、139/210 流水线与 urllist 双向映射）

## 能力

站点镜像 spider 与本地路径映射：

1. **webspidercf**：137 写样例配置；138/211/212 读配置（localrootdir 等）。
2. **run 流水线**（138/139/210）：`run` → `relink` → `index` → `createurllist` → `deltmp`。
3. **139**：全递归；`--rootdir` 缺省 `./spider`（canon 后作 localrootdir）；`--verbose` 关时 loglevel=SCALE，开=NORMAL。
4. **210**：同 139 参数；额外 ACL：`defaulttarget=reject`，仅允许与起始 URL **同目录** 的 URL（stay in directory）。
5. **211/212**：用 spider 配置的 `localrootdir` 做本地文件名 ↔ 原 URL 互查（`urllocalbdd`）。

registry **backspace**：138、139、210（工具 0）。

## Zig 形状

`SpiderConfig` + `spider_pipeline.run` + `localToUrl` / `urlToLocal`。

## 流水线实现（2026-12-10）

- `spider_pipeline.run` 接收起始 URL、配置与注入 fetcher；按 BFS 抓取
  HTTP HTML，`html.makeAbsolute` 后复用 `html.extractUrls` 入队。
- 本地映射写入 `rootdir/files`，按文件序号高位 6 位分组生成十六进制
  子目录；HTML relink 将已下载绝对 URL 改为相对本地文件路径并保留
  fragment。
- 收尾生成 `index.html`、按 URL 排序的 `urllist.txt`，删除 `tmp`；
  `stay_in_start_dir` 为 210 提供同目录过滤（目录前缀含末尾 `/`，
  防止 `/dir2/` 前缀碰撞）。
- `SpiderConfig` 保存多个 `urltodownload`、`localrootdir`、代理/UA、
  超时、递归、日志与抓取开关；138 将配置映射为 HTTP fetcher 与
  pipeline 参数。
## 非目标

- 不对公网做 spider 集成测试
- 不做 robots.txt 现代扩展（对齐 5.39.0 行为为准）

## 验收

- [x] `spider_cf_write_sample`
- [x] `spider_139_full_recursive_fake`
- [x] `spider_210_rejects_outside_dir`
- [x] `spider_url_local_roundtrip`
- [x] `registry_backspace_138_139_210`

## 覆盖率

库代码目标 ≥ 95%。缺口：大规模真站抓取在 CI 不测。

## 依赖

[err.md](err.md)、[proto-http.md](proto-http.md)、[proto-html.md](proto-html.md)
