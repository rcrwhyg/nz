# 库能力 spec

- 模块：net / http + url
- 对照：`modules/http/`、`modules/url/`；工具 118–125、136、175、182
- 状态：implemented（HTTP/1.0 客户端/静态服务端、URL 下载摘要/大小与 spider 入口）

## 能力

HTTP/1.x 明文客户端与服务端（**不含 TLS**；HTTPS 进 `spec/modern/`）及 `http://` / `ftp://` 下载：

1. **httpclictx**：timeout 缺省 60000 ms；proxy 仅 `--proxy-ip` isset 时启用；`--proxy-port` 缺省 3128；proxy 凭据 sensitive；`ftp_passive` 仅 isset 时开。
2. **请求**：解析 URI（scheme/authority/path/query）；直连仅 `http://`（否则 `NOTCONVERTED`）；经 proxy 时发完整 URL。方法 GET/HEAD/DELETE/TRACE/OPTIONS/POST/PUT。`--user-agent` **仅 isset** 才发 User-Agent 头（帮助示例 `Mozilla/5.0`，非自动默认）。
3. **响应**：读 status + headers；可选写 headers/body 到 screen 或 `--file-headers` / `--file-body`（缺省文件名 `filehdr.txt` / `filebody.txt`）。`--display-*` 与 file isset 互斥：isset file 时不走 display 分支（对照 118 core）。
4. **下载**：`url_download_file` / `url_download_io` / `url_download_size`；136/175 共用 ctx；182 只打 size 一行。
5. **httpserctx**：TCP mulser；`rootdir` init 为 `"."`；`timeoutms` 60000；`allowed-clients` NULL=全允许；可选 basic auth login/password。

默认测试用**假 HTTP/FTP 通道**与假 DNS cache，不对公网。

## Zig 形状

`net.http.Config` + `Method` + `Client` + `PreparedRequest` +
`ResponseInfo` + `dat.url.parseUri` + `net.url_download.Target` +
`net.http_server.Server`。禁止 `netwox_*`。

## 首期实现（2026-12-10）

- `dat.url.parseUri` 输出 scheme、解码后的 user/password/host、端口、
  path?query（去 fragment）及不含 userinfo 的完整 URL。
- `http.Client.prepareRequest` 生成 HTTP/1.0 请求行、Host、可选
  Authorization/Proxy-Authorization Basic 与仅非空才发送的 User-Agent；
  直连只接受 `http://`，代理模式使用完整 URL。
- `http.Client.execute` 读状态行与响应头，记录首个 Content-Length、
  Location、Content-Type；可选输出原始状态行与头。
- `Method.head` 复用同一请求构造；`execute` 的 body sink 为 null 时
  不读取响应正文，只消费到 headers 结束（工具 119）。
- `prepareRequestWithBody` 支持固定请求体，按需发送 Content-Type 与
  精确 Content-Length；POST 发送原样
  `application/x-www-form-urlencoded` 参数（工具 120）。
- `prepareRequestWithContentLength` 与 `executeWithFile` 支持文件请求体：
  PUT 按文件大小发精确 Content-Length，再以 8 KiB 块流式发送内容，
  不添加 Content-Type（工具 121）。
- `Method.delete` 复用同一请求构造，无请求体；`execute` 的 body sink
  为 null 时只读取状态行与响应头，不消费正文（工具 122）。
- `Method.trace` 复用同一请求构造并经可选 body sink 读取响应正文；
  display/file 目标遵循同一输出优先级（工具 123）。
- `Method.options` 复用同一请求构造且无请求体；响应只读状态行与头，
  不消费正文（工具 124）。
- `decodeRequestTargetPath` 提取 HTTP 服务端 origin-form path（percent
  解码、丢弃 query/fragment，保留 `+`）。
- `net.http_server.Server` 实现 GET-only 静态多客户服务：rootdir 路径
  隔离、常规文件、目录列表/尾斜杠 301、最终符号链接说明页、可选 Basic
  认证、客户端 IP 过滤与超时（工具 125）。
- `net.url_download.parseTarget` 识别 `http://`/`ftp://`，拆分解码后的
  userinfo、主机、端口与 path；HTTP 下载复用 `http.Client`，FTP 下载
  复用 `ftp.Session.getFile`（工具 136）。
- `http.Client.executeHash` 通过 `std.Io.Writer.Hashing` 将响应 body
  流式送入 MD5 等摘要算法，不落临时文件（工具 175）。
- HTTP 大小查询复用 `HEAD`，仅返回 `200` 的 Content-Length，不读取
  正文；CLI 公共入口为 `loadSizeReal` / `loadSizeInjected`（工具 182）。
- `net.url_download.parseTarget`、`http.Client` 与 `net.spider_pipeline`
  共同覆盖 HTTP 配置抓取、递归镜像与链接重写（工具 138/139/210）。
- body 按 Content-Length 精确读取，缺省读至 EOF；`TcpLineReader.read`
  先排空行解析预读缓冲，避免 headers 与 body 交界丢字节。
## 非目标

- 不做 HTTPS/TLS（modern 闸）
- 不做 HTTP/2
- 不为每个工具复制 URL 解析

## 验收

- [x] `http_get_fake_status_and_body`
- [x] `http_no_user_agent_when_unset`
- [x] `http_proxy_full_url_when_enabled`
- [x] `http_non_http_scheme_fails_direct`
- [x] `http_head_no_body_io`
- [x] `http_post_sends_parameters`
- [x] `http_put_streams_file_body`
- [x] `url_download_parse_target`
- [x] `http_download_hash_streams_body`
- [x] `url_download_size_prints_uint32`（工具层 `t182_prints_size_line`）
- [x] `http_server_rootdir_default_dot`

## 覆盖率

库代码目标 ≥ 95%。缺口：真实外站互操作不在 CI，真 TCP 80 在 CI 不测，
HTTPS 属 modern。

## 依赖

[err.md](err.md)、[dat.md](dat.md)、[net-sock.md](net-sock.md)、[hash.md](hash.md)
