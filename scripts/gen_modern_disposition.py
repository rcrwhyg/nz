#!/usr/bin/env python3
"""Generate and verify the phase-1 to modern disposition ledger."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True

from gen_capability_ledger import parse_entries, parse_id_list


ROOT = Path(__file__).resolve().parents[1]
REGISTRY_ENTRIES = ROOT / "src" / "cli" / "registry_entries.zig"
SOURCE = ROOT / "spec" / "modern" / "dispositions.json"
OUTPUT = ROOT / "doc" / "modern-disposition.md"
ZIG_OUTPUT = ROOT / "src" / "cli" / "tool_disposition.zig"

ALLOWED_DISPOSITIONS = (
    "keep",
    "rewrite",
    "merge",
    "restricted",
    "compat_only",
    "remove",
)

LABELS = {
    "keep": "保留",
    "rewrite": "重做",
    "merge": "合并",
    "restricted": "受限保留",
    "compat_only": "仅兼容",
    "remove": "移除",
}

DEFINITIONS = {
    "keep": (
        "modern 显示",
        "至 M3",
        "现代主线仍直接需要，保留稳定命令名并补齐统一契约。",
    ),
    "rewrite": (
        "modern 显示",
        "至 M3",
        "保留能力，淘汰旧载体或旧交互面并重做现代接口。",
    ),
    "merge": (
        "不单列",
        "至 M3",
        "能力并入统一现代命令，旧独立入口退出 modern 目录。",
    ),
    "restricted": (
        "modern 默认隐藏",
        "至 M3（需构建开关）",
        "高强度审计与爆破能力保留，显式启用并在 M3 接受授权和确认。",
    ),
    "compat_only": (
        "无",
        "仅 compat，至 M3",
        "不进入现代产品；只作迁移和差分参照，M3 随 compat 移除。",
    ),
    "remove": (
        "无",
        "无（仅 v0.1.0 tag）",
        "现代与 compat 均不再提供；第一阶段 tag 永久保留原始能力。",
    ),
}


def compact_ids(ids: list[int]) -> str:
    """Format sorted ids as comma-separated ranges."""
    if not ids:
        return "-"
    ordered = sorted(ids)
    parts: list[str] = []
    start = previous = ordered[0]
    for current in ordered[1:]:
        if current == previous + 1:
            previous = current
            continue
        parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = current
    parts.append(str(start) if start == previous else f"{start}-{previous}")
    return ", ".join(parts)


def modern_visibility(disposition: str) -> str:
    if disposition in ("keep", "rewrite"):
        return "显示"
    if disposition == "merge":
        return "并入"
    if disposition == "restricted":
        return "默认隐藏"
    return "无"


def compat_visibility(disposition: str) -> str:
    if disposition in ("keep", "rewrite", "merge"):
        return "至 M3"
    if disposition == "restricted":
        return "至 M3（构建开关）"
    if disposition == "compat_only":
        return "仅 compat 至 M3"
    return "无"


def modern_visibility_code(disposition: str) -> str:
    if disposition in ("keep", "rewrite"):
        return "listed"
    if disposition == "merge":
        return "merged"
    if disposition == "restricted":
        return "restricted"
    return "none"


def unique_targets(ids: list[int], items: dict[int, dict[str, object]]) -> str:
    targets = []
    for tool_id in sorted(ids):
        destination = items[tool_id]["destination"]
        if isinstance(destination, str):
            command = destination.split(" ", 1)[0]
            if command not in targets:
                targets.append(command)
    if not targets:
        return "-"
    if len(targets) <= 3:
        return ", ".join(f"`{target}`" for target in targets)
    return f"{len(targets)} 个现代命令（见逐项表）"


def load_and_validate() -> tuple[
    list[dict[str, object]],
    list[dict[str, object]],
    dict[int, dict[str, object]],
    dict[str, object],
]:
    entries = parse_entries(REGISTRY_ENTRIES.read_text(encoding="utf-8"))
    if len(entries) != 224:
        raise SystemExit(f"expected 224 registry entries, found {len(entries)}")
    entries_by_id = {int(entry["id"]): entry for entry in entries}
    expected_ids = set(range(224))
    if set(entries_by_id) != expected_ids:
        raise SystemExit("registry entries do not cover ids 0-223 exactly")

    deferred_ids = set(
        parse_id_list(
            REGISTRY_ENTRIES.read_text(encoding="utf-8"),
            "DEFERRED_TOOL_IDS",
        )
    )

    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise SystemExit("unsupported disposition schema_version")
    if data.get("source_tag") != "v0.1.0":
        raise SystemExit("disposition source_tag must be v0.1.0")
    groups = data.get("groups")
    if not isinstance(groups, list):
        raise SystemExit("disposition groups must be an array")

    flattened: dict[int, dict[str, object]] = {}
    normalized_groups: list[dict[str, object]] = []
    for group_index, group in enumerate(groups, start=1):
        if not isinstance(group, dict):
            raise SystemExit(f"group {group_index} must be an object")
        disposition = group.get("disposition")
        reason = group.get("reason")
        destinations = group.get("destinations")
        if disposition not in ALLOWED_DISPOSITIONS:
            raise SystemExit(
                f"group {group_index} has invalid disposition: {disposition!r}"
            )
        if not isinstance(reason, str) or not reason:
            raise SystemExit(f"group {group_index} must have a reason")
        if not isinstance(destinations, dict) or not destinations:
            raise SystemExit(
                f"group {group_index} must have non-empty destinations"
            )

        group_ids: list[int] = []
        for raw_id, destination in destinations.items():
            try:
                tool_id = int(raw_id)
            except ValueError as error:
                raise SystemExit(
                    f"group {group_index} has non-integer id: {raw_id!r}"
                ) from error
            if tool_id in flattened:
                raise SystemExit(f"duplicate disposition for tool {tool_id}")
            if tool_id not in expected_ids:
                raise SystemExit(f"disposition references unknown tool {tool_id}")
            if disposition in ("remove", "compat_only"):
                if destination is not None:
                    raise SystemExit(
                        f"{disposition} tool {tool_id} must not have a destination"
                    )
            elif not isinstance(destination, str) or not destination:
                raise SystemExit(
                    f"tool {tool_id} must have a non-empty destination"
                )
            item = {
                "id": tool_id,
                "disposition": disposition,
                "destination": destination,
                "reason": reason,
            }
            flattened[tool_id] = item
            group_ids.append(tool_id)

        normalized_groups.append(
            {
                "ids": sorted(group_ids),
                "disposition": disposition,
                "reason": reason,
            }
        )

    missing = sorted(expected_ids - set(flattened))
    if missing:
        raise SystemExit(f"missing disposition ids: {missing}")

    restricted_ids = {
        tool_id
        for tool_id, item in flattened.items()
        if item["disposition"] == "restricted"
    }
    if restricted_ids != deferred_ids:
        raise SystemExit(
            "restricted dispositions must match DEFERRED_TOOL_IDS exactly; "
            f"only-in-ledger={sorted(restricted_ids - deferred_ids)}, "
            f"only-in-registry={sorted(deferred_ids - restricted_ids)}"
        )

    if flattened[0]["disposition"] != "rewrite":
        raise SystemExit("tool 0 must be rewritten into modern builtins")
    if flattened[218]["disposition"] != "keep":
        raise SystemExit("tool 218 must remain an information-only entry")

    return entries, normalized_groups, flattened, data


def render(
    entries: list[dict[str, object]],
    groups: list[dict[str, object]],
    items: dict[int, dict[str, object]],
    data: dict[str, object],
) -> str:
    entries_by_id = {int(entry["id"]): entry for entry in entries}
    counts = Counter(str(item["disposition"]) for item in items.values())
    lines: list[str] = [
        "<!-- Generated by scripts/gen_modern_disposition.py from "
        "spec/modern/dispositions.json. -->",
        "<!-- Regenerate: python3 scripts/gen_modern_disposition.py -->",
        "<!-- Check: python3 scripts/gen_modern_disposition.py --check -->",
        "",
        "# 224 项能力现代化去向",
        "",
        f"本表把第一阶段 `{data['source_tag']}` 的 224 个工具能力逐项映射到"
        "现代化主线。第一阶段 tag 永久保留完整复刻；本表决定哪些能力进入"
        "现代产品、哪些并入统一命令、哪些只由 `compat` 临时承接，以及哪些"
        "彻底退出主线。",
        "",
        "`compat` 不是 224 项快照：它只承接处置为保留、重做、合并、受限保留"
        f"或仅兼容的入口，并在 {data['compat_removed_at']} 退出。完整 5.39.0"
        f" 行为由 `{data['source_tag']}` tag 保存。",
        "",
        "## 处置模型",
        "",
        "| 处置 | 数量 | 现代目录 | compat | 含义 |",
        "|---|---:|---|---|---|",
    ]
    for disposition in ALLOWED_DISPOSITIONS:
        modern, compat, meaning = DEFINITIONS[disposition]
        lines.append(
            f"| `{disposition}`（{LABELS[disposition]}） | "
            f"{counts[disposition]} | {modern} | {compat} | {meaning} |"
        )

    lines += [
        "",
        "## 明确删减",
        "",
        "### 完全退出主线 (`remove`)",
        "",
        "| ID | 原因 |",
        "|---|---|",
    ]
    for group in groups:
        if group["disposition"] != "remove":
            continue
        lines.append(
            f"| {compact_ids(group['ids'])} | {group['reason']} |"
        )

    lines += [
        "",
        "### 仅保留到 M3 (`compat_only`)",
        "",
        "| ID | 原因 |",
        "|---|---|",
    ]
    for group in groups:
        if group["disposition"] != "compat_only":
            continue
        lines.append(
            f"| {compact_ids(group['ids'])} | {group['reason']} |"
        )

    lines += [
        "",
        "### 合并与去重 (`merge`)",
        "",
        "| ID | 数量 | 现代去向 | 原因 |",
        "|---|---:|---|---|",
    ]
    for group in groups:
        if group["disposition"] != "merge":
            continue
        lines.append(
            f"| {compact_ids(group['ids'])} | {len(group['ids'])} | "
            f"{unique_targets(group['ids'], items)} | {group['reason']} |"
        )

    lines += [
        "",
        "## 逐项去向",
        "",
        "| id | v0.1.0 入口 | 标题 | 处置 | 现代去向 | 现代目录 | compat | 原因 |",
        "|---:|---|---|---|---|---|---|---|",
    ]
    for tool_id in sorted(items):
        item = items[tool_id]
        entry = entries_by_id[tool_id]
        destination = item["destination"]
        rendered_destination = (
            f"`{destination}`" if isinstance(destination, str) else "-"
        )
        lines.append(
            f"| {tool_id} | `{entry['name']}` | {entry['title']} | "
            f"`{item['disposition']}` | {rendered_destination} | "
            f"{modern_visibility(str(item['disposition']))} | "
            f"{compat_visibility(str(item['disposition']))} | "
            f"{item['reason']} |"
        )

    lines.append("")
    return "\n".join(lines)


def render_zig(items: dict[int, dict[str, object]]) -> str:
    lines = [
        "//! Generated from spec/modern/dispositions.json - do not hand-edit.",
        "//! Regenerate: python3 scripts/gen_modern_disposition.py",
        "",
        'const std = @import("std");',
        'const contract = @import("contract.zig");',
        "",
        "/// 一条第一阶段工具到现代化处置的映射。",
        "pub const Entry = struct {",
        "    /// 第一阶段工具号。",
        "    id: u32,",
        "    /// M0 处置类别。",
        "    disposition: contract.Disposition,",
        "    /// 现代命令或合并目标；`compat_only`/`remove` 为空。",
        "    destination: ?[]const u8,",
        "    /// 现代目录可见性。",
        "    modern_visibility: contract.ModernVisibility,",
        "    /// compat profile 是否继续提供。",
        "    compat_available: bool,",
        "};",
        "",
        "/// 224 项按工具号排列的固定去向表。",
        "pub const entries = [_]Entry{",
    ]
    for tool_id in sorted(items):
        item = items[tool_id]
        disposition = str(item["disposition"])
        destination = item["destination"]
        rendered_destination = (
            json.dumps(destination, ensure_ascii=True)
            if isinstance(destination, str)
            else "null"
        )
        compat_available = "false" if disposition == "remove" else "true"
        lines.append(
            f"    .{{ .id = {tool_id}, .disposition = .{disposition}, "
            f".destination = {rendered_destination}, "
            f".modern_visibility = .{modern_visibility_code(disposition)}, "
            f".compat_available = {compat_available} }},"
        )
    lines.extend(
        [
            "};",
            "",
            "/// 按第一阶段工具号查询固定去向。",
            "pub fn forTool(tool_id: u32) ?Entry {",
            "    if (tool_id >= entries.len) return null;",
            "    const entry = entries[tool_id];",
            "    if (entry.id != tool_id) return null;",
            "    return entry;",
            "}",
            "",
            'test "m1_disposition_table_covers_registry" {',
            "    try std.testing.expectEqual(@as(usize, 224), entries.len);",
            "    for (entries, 0..) |entry, index| {",
            "        try std.testing.expectEqual(@as(u32, @intCast(index)), entry.id);",
            "        try std.testing.expect(entry.disposition.text().len > 0);",
            "        try std.testing.expect(entry.modern_visibility.text().len > 0);",
            "        if (entry.disposition == .remove) {",
            "            try std.testing.expect(!entry.compat_available);",
            "        }",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        print("usage: gen_modern_disposition.py [--check]", file=sys.stderr)
        return 2

    entries, groups, items, data = load_and_validate()
    rendered = render(entries, groups, items, data)
    rendered_zig = render_zig(items)
    if args == ["--check"]:
        if not OUTPUT.is_file():
            print(f"modern disposition missing: {OUTPUT.relative_to(ROOT)}", file=sys.stderr)
            return 1
        actual = OUTPUT.read_text(encoding="utf-8")
        if actual != rendered:
            print(
                "modern disposition is stale; run "
                "`python3 scripts/gen_modern_disposition.py`",
                file=sys.stderr,
            )
            return 1
        if not ZIG_OUTPUT.is_file():
            print(f"modern disposition table missing: {ZIG_OUTPUT.relative_to(ROOT)}", file=sys.stderr)
            return 1
        if ZIG_OUTPUT.read_text(encoding="utf-8") != rendered_zig:
            print(
                "modern disposition Zig table is stale; run "
                "`python3 scripts/gen_modern_disposition.py`",
                file=sys.stderr,
            )
            return 1
        print(f"modern disposition check passed: {len(items)} entries")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8")
    ZIG_OUTPUT.write_text(rendered_zig, encoding="utf-8")
    counts = Counter(str(item["disposition"]) for item in items.values())
    summary = " ".join(
        f"{disposition}={counts[disposition]}"
        for disposition in ALLOWED_DISPOSITIONS
    )
    print(
        f"wrote {OUTPUT.relative_to(ROOT)} and {ZIG_OUTPUT.relative_to(ROOT)} "
        f"({len(items)} entries; {summary})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
