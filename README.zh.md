# nz

[English](README.md)

分两阶段复兴 Laurent Constantin 的 **netwib + netwox + netwag 5.39.0**：先完整复刻能力全集，再进化为现代化网络工具箱。

仓库：<https://github.com/rcrwhyg/nz>
许可证：[GPL-3.0-only](LICENSE)

## 三层产品

| 层 | 原组件 | 包 | 说明 |
|----|--------|-----|------|
| 库 | netwib | `nz-net` | 网络能力，不复制 C API |
| 解析 | toolarg/arg | `nz-arg` | nz 风格参数解析（无第三方参数库） |
| CLI | netwox | `nz` | 数字工具号 + 具名子命令（双模式） |
| GUI | netwag | `nz-gui` | 现代化 M0-M5 后、闸 6/M6 实施的 native GUI 工作台，不用 webview |

当前处于第 5 闸对齐审计：224 个 CLI 入口已全部接入，其中工具 218 是只输出验证说明与映射的信息型入口。19 个后置审计/爆破工具受 feature gate 控制，需显式使用 `-Denable-deferred-tools=true`。入口覆盖不等于功能对齐，224 个工具的当前审计状态见 `doc/alignment-matrix.md`。

闸 5 完整收口后第一阶段结束并打不可变 tag；随后主线执行现代化 M0-M5，再进入闸 6/M6，详见 `doc/modernization.md`。

`README.md`（英文，默认）与 `README.zh.md` 必须同步更新。

## 构建

需要 Zig 0.17.x（`build.zig.zon` 的 `minimum_zig_version` 为下限）。零第三方运行时依赖。

```bash
zig build
zig build test
pre-commit install
pre-commit run --all-files
```

对照源 `netw-ib-ox-ag-5.39.0/` 仅本地只读，不进 git。

## 授权使用

嗅探、伪造、扫描仅用于本机、实验室或书面授权目标。

## 文档

- [AGENTS.md](AGENTS.md) — 范围、闸门、约束
- [CONTRIBUTING.md](CONTRIBUTING.md) — 贡献与质量门
- [SECURITY.md](SECURITY.md) — 漏洞报告
- [doc/](doc/README.md) — 对照摘录
- [spec/](spec/README.md) — 任务说明
- [skills/](skills/README.md) — 技能索引
