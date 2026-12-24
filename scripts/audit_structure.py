#!/usr/bin/env python3
"""Verify package boundaries and CLI tool layout that Zig does not encode."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "src" / "cli" / "tools"
SPEC_FAMILIES = ROOT / "spec" / "netwox"

IMPORT_RE = re.compile(r'@import\("([^"]+)"\)')


def strip_line_comments(text: str) -> str:
    """Remove // comments while leaving string literals intact."""
    cleaned: list[str] = []
    for line in text.splitlines():
        in_string = False
        escaped = False
        cut = len(line)
        for index, char in enumerate(line):
            if escaped:
                escaped = False
                continue
            if char == "\\" and in_string:
                escaped = True
                continue
            if char == '"':
                in_string = not in_string
                continue
            if not in_string and char == "/" and line[index:index + 2] == "//":
                cut = index
                break
        cleaned.append(line[:cut])
    return "\n".join(cleaned)


def imports_of(path: Path) -> list[str]:
    text = strip_line_comments(path.read_text(encoding="utf-8"))
    return IMPORT_RE.findall(text)


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        print("usage: audit_structure.py [--check]", file=sys.stderr)
        return 2

    errors: list[str] = []

    forbidden = {
        ROOT / "lib" / "nz_arg" / "src": ("nz_net", "cli.zig", "tool_schemas"),
        ROOT / "lib" / "nz_net" / "src": ("nz_arg", "cli.zig", "tool_schemas"),
    }
    for source_root, banned in forbidden.items():
        for path in sorted(source_root.rglob("*.zig")):
            for target in imports_of(path):
                if any(token in target for token in banned):
                    errors.append(
                        f"package boundary: {path.relative_to(ROOT)} imports {target}"
                    )

    for path in sorted((ROOT / "src" / "cli").rglob("*.zig")):
        for target in imports_of(path):
            if target.endswith("cli.zig"):
                errors.append(
                    f"runtime boundary: {path.relative_to(ROOT)} imports {target}"
                )
            elif target.endswith(".zig"):
                resolved = (path.parent / target).resolve()
                if not resolved.is_file():
                    errors.append(
                        f"broken import: {path.relative_to(ROOT)} -> {target}"
                    )

    root_modules = sorted(path.name for path in TOOLS.glob("*.zig"))
    if root_modules != ["tools.zig"]:
        errors.append(
            "tool layout: src/cli/tools root may only contain tools.zig; "
            f"found {root_modules}"
        )

    for directory in sorted(path for path in TOOLS.iterdir() if path.is_dir()):
        modules = list(directory.glob("*.zig"))
        if not modules:
            errors.append(
                f"tool layout: {directory.relative_to(ROOT)} contains no Zig modules"
            )
        if directory.name != "common" and not (SPEC_FAMILIES / directory.name).is_dir():
            errors.append(
                f"tool layout: {directory.relative_to(ROOT)} has no matching "
                f"spec family spec/netwox/{directory.name}"
            )

    imported: set[Path] = set()
    for path in sorted(TOOLS.rglob("*.zig")):
        for target in imports_of(path):
            if target.endswith(".zig"):
                imported.add((path.parent / target).resolve())
    for path in sorted(TOOLS.rglob("*.zig")):
        if path.name == "tools.zig":
            continue
        if path.resolve() not in imported:
            errors.append(
                f"orphan module: {path.relative_to(ROOT)} is not imported anywhere"
            )

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1

    module_count = sum(1 for _ in TOOLS.rglob("*.zig"))
    family_count = sum(1 for path in TOOLS.iterdir() if path.is_dir())
    print(
        "structure audit passed: "
        f"tool_modules={module_count} families={family_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
