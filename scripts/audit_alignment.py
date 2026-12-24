#!/usr/bin/env python3
"""Build and check the upstream-to-nz alignment baseline.

The checked-in JSON baseline is extracted from the local netwox 5.39.0 source.
The report and matrix are derived from that baseline plus the current Zig tree,
so `--check` can run in CI/pre-commit without the reference source checkout.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from gen_capability_ledger import parse_entries, parse_id_list, parse_placements


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ROOT / "netw-ib-ox-ag-5.39.0"
UPSTREAM_TOOLS = (
    UPSTREAM
    / "src"
    / "netwox-src"
    / "src"
    / "tools"
)
UPSTREAM_MODULES = (
    UPSTREAM
    / "src"
    / "netwox-src"
    / "src"
    / "modules"
)
REGISTRY = ROOT / "src" / "cli" / "registry.zig"
REGISTRY_ENTRIES = ROOT / "src" / "cli" / "registry_entries.zig"
TOOL_SCHEMAS = ROOT / "src" / "cli" / "tool_schemas.zig"
TOOLS_AGGREGATOR = ROOT / "src" / "cli" / "tools" / "tools.zig"
TOOL_TREE = ROOT / "src" / "cli" / "tooltree_data.zig"
BASELINE = ROOT / "doc" / "alignment-baseline.json"
REPORT = ROOT / "doc" / "alignment-report.json"
MATRIX = ROOT / "doc" / "alignment-matrix.md"
VERIFIED = ROOT / "doc" / "alignment-verified.json"

TOOL_IDS = range(224)
OPTIONAL_CLASSES = {"optional", "required"}


def strip_comments(text: str) -> str:
    """Remove C/Zig comments without touching quoted literals."""
    out: list[str] = []
    i = 0
    state = "code"
    quote = ""
    while i < len(text):
        char = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "code":
            if char in ("'", '"'):
                state = "quote"
                quote = char
                out.append(char)
                i += 1
            elif char == "/" and nxt == "/":
                state = "line"
                out.extend("  ")
                i += 2
            elif char == "/" and nxt == "*":
                state = "block"
                out.extend("  ")
                i += 2
            else:
                out.append(char)
                i += 1
        elif state == "quote":
            out.append(char)
            if char == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if char == quote:
                state = "code"
            i += 1
        elif state == "line":
            if char == "\n":
                state = "code"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        else:
            if char == "*" and nxt == "/":
                out.extend("  ")
                state = "code"
                i += 2
            else:
                out.append("\n" if char == "\n" else " ")
                i += 1
    return "".join(out)


def split_top_level(text: str, separator: str = ",") -> list[str]:
    """Split at top-level separators while preserving literals and nesting."""
    parts: list[str] = []
    start = 0
    i = 0
    stack: list[str] = []
    quote = ""
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in ("'", '"'):
            quote = char
            i += 1
            continue
        if char in "([{":
            stack.append(char)
            i += 1
            continue
        if char in ")]}":
            if stack:
                stack.pop()
            i += 1
            continue
        if not stack and text.startswith(separator, i):
            parts.append(text[start:i].strip())
            i += len(separator)
            start = i
            continue
        i += 1
    parts.append(text[start:].strip())
    return [part for part in parts if part]


def matching_delimiter(text: str, open_index: int) -> int:
    """Return the matching close delimiter for an open brace/paren."""
    opens = {"{": "}", "(": ")", "[": "]"}
    close = opens[text[open_index]]
    depth = 0
    quote = ""
    i = open_index
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in ("'", '"'):
            quote = char
        elif char == text[open_index]:
            depth += 1
        elif char == close:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError(f"unbalanced delimiter in {text[open_index:open_index + 60]!r}")


def strip_outer_braces(text: str) -> str:
    value = text.strip()
    if value.startswith("{") and matching_delimiter(value, 0) == len(value) - 1:
        return value[1:-1].strip()
    return value


def decode_c_string_expr(expr: str) -> str | None:
    """Decode C string literals; return None for NULL and raw token otherwise."""
    value = expr.strip()
    if value == "NULL":
        return None
    pieces = re.findall(r'"(?:\\.|[^"\\])*"', value)
    residue = re.sub(r'"(?:\\.|[^"\\])*"', "", value).strip()
    if pieces and not residue:
        compact = "".join(piece[1:-1] for piece in pieces)
        return bytes(compact, "utf-8").decode("unicode_escape")
    return value


def decode_zig_string_expr(expr: str) -> str:
    value = expr.strip()
    operands = split_top_level(value, "++")
    decoded: list[str] = []
    for operand in operands:
        pieces = re.findall(r'"(?:\\.|[^"\\])*"', operand)
        residue = re.sub(r'"(?:\\.|[^"\\])*"', "", operand).strip()
        if not pieces or residue:
            raise ValueError(f"unsupported Zig string expression: {expr}")
        compact = "".join(piece[1:-1] for piece in pieces)
        decoded.append(bytes(compact, "utf-8").decode("unicode_escape"))
    return "".join(decoded)


def parse_char_literal(expr: str) -> str:
    value = expr.strip()
    match = re.fullmatch(r"'(?:\\.|[^'\\])'", value)
    if not match:
        raise ValueError(f"invalid char literal: {expr}")
    inner = value[1:-1]
    if inner.startswith("\\"):
        return bytes(inner, "utf-8").decode("unicode_escape")
    return inner


def read_c_macros() -> dict[str, tuple[list[str] | None, str]]:
    macros: dict[str, tuple[list[str] | None, str]] = {}
    paths = sorted((UPSTREAM / "src" / "netwox-src" / "src").rglob("*.h"))
    for path in paths:
        raw = path.read_text(encoding="utf-8")
        raw = re.sub(r"\\\r?\n", "", raw)
        cleaned = strip_comments(raw)
        for line in cleaned.splitlines():
            match = re.match(
                r"\s*#\s*define\s+([A-Za-z_]\w*)(?:\(([^)]*)\))?\s*(.*)$",
                line,
            )
            if not match:
                continue
            name, params_text, body = match.groups()
            params = None
            if params_text is not None:
                params = [item.strip() for item in params_text.split(",") if item.strip()]
            macros[name] = (params, body.strip())
    # netwox.h has platform-specific directory defaults; this baseline targets Unix.
    macros["NETWOX_DIREX"] = (None, '"mydir"')
    macros["NETWOX_DIREX_RD"] = (None, '"/tmp"')
    macros["NETWOX_DIREX_WR"] = (None, '"/tmp/mydir2"')
    return macros


def parse_macro_arguments(text: str, open_paren: int) -> tuple[list[str], int]:
    close = matching_delimiter(text, open_paren)
    return split_top_level(text[open_paren + 1 : close]), close + 1


def expand_macros(
    text: str,
    macros: dict[str, tuple[list[str] | None, str]],
    disabled: frozenset[str] = frozenset(),
    depth: int = 0,
) -> str:
    if depth > 80:
        raise ValueError("macro expansion depth exceeded")
    out: list[str] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char in ("'", '"'):
            quote = char
            start = i
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(text[start:i])
            continue
        if char.isalpha() or char == "_":
            start = i
            i += 1
            while i < len(text) and (text[i].isalnum() or text[i] == "_"):
                i += 1
            name = text[start:i]
            macro = macros.get(name)
            if macro is None or name in disabled:
                out.append(name)
                continue
            params, body = macro
            end = i
            args: list[str] = []
            if params is not None:
                cursor = i
                while cursor < len(text) and text[cursor].isspace():
                    cursor += 1
                if cursor >= len(text) or text[cursor] != "(":
                    out.append(name)
                    continue
                args, end = parse_macro_arguments(text, cursor)
                if len(args) != len(params):
                    raise ValueError(f"macro {name}: expected {len(params)} args, got {args}")
            expanded_args = [
                expand_macros(arg, macros, disabled | {name}, depth + 1)
                for arg in args
            ]
            replacement = body
            for param, arg in zip(params or [], expanded_args):
                replacement = re.sub(
                    rf"\b{re.escape(param)}\b",
                    lambda _match, value=arg: f" {value} ",
                    replacement,
                )
            replacement = expand_macros(
                replacement,
                macros,
                disabled | {name},
                depth + 1,
            )
            out.append(f" {replacement} ")
            i = end
            continue
        out.append(char)
        i += 1
    return "".join(out)


LONG_NAME_BY_TYPE = {
    "IP": "ip",
    "IP4": "ip",
    "IP6": "ip",
    "IP_SRC": "src-ip",
    "IP4_SRC": "src-ip",
    "IP6_SRC": "src-ip",
    "IP_DST": "dst-ip",
    "IP4_DST": "dst-ip",
    "IP6_DST": "dst-ip",
    "ETH": "eth",
    "ETH_SRC": "src-eth",
    "ETH_DST": "dst-eth",
    "PORT": "port",
    "PORT_SRC": "src-port",
    "PORT_DST": "dst-port",
    "IPS_SU": "ips",
    "IPS_U": "ips",
    "IPS_N": "ips",
    "ETHS_SU": "eths",
    "ETHS_U": "eths",
    "ETHS_N": "eths",
    "PORTS_SU": "ports",
    "PORTS_U": "ports",
    "PORTS_N": "ports",
    "UINT32": "uint",
    "UINT64": "uint",
    "INT32": "int",
    "INT64": "int",
    "BUF": "data",
    "BUF_LOGIN": "login",
    "BUF_PASSWORD": "password",
    "BUF_DEVICE": "device",
    "BUF_FILE": "file",
    "BUF_FILE_RD": "src-file",
    "BUF_FILE_WR": "dst-file",
    "BUF_DIR": "dir",
    "BUF_DIR_RD": "src-dir",
    "BUF_DIR_WR": "dst-dir",
    "BUF_FILTER": "filter",
    "BUF_OID": "oid",
    "BUF_OIDTYPE": "oidtype",
    "BUF_MIXED": "mixed",
    "BUF_IP4OPTS": "ip4opts",
    "BUF_IP6EXTS": "ip6exts",
    "BUF_TCPOPTS": "tcpopts",
    "BUF_EMAIL": "email",
    "BUF_URI": "uri",
    "BUF_NEWSGROUP": "newsgroup",
    "BUF_HOSTNAME": "hostname",
    "BUF_MD5": "md5",
    "BUF_USERAGENT": "useragent",
    "BUF_NETBIOSNAME": "netbiosname",
    "BUF_SMBSHARE": "share",
    "ENCODE": "encode",
    "RECORDENCODE": "recordencode",
    "DECODE": "decode",
    "DLT": "dlt",
    "SPOOFIP": "spoofip",
    "IPTYPE": "iptype",
}

DEFAULT_BY_TYPE = {
    "BOOL": "0",
    "BOOL_RADIO1": "0",
    "BOOL_RADIO2": "0",
    "BOOL_RADIO3": "0",
    "IP": "<system:ip>",
    "IP_SRC": "<system:ip>",
    "IP4": "<system:ip4>",
    "IP4_SRC": "<system:ip4>",
    "IP6": "<system:ip6>",
    "IP6_SRC": "<system:ip6>",
    "IP_DST": "5.6.7.8",
    "IP4_DST": "5.6.7.8",
    "IP6_DST": "fec0:0:0:1::2",
    "ETH": "<system:eth>",
    "ETH_SRC": "<system:eth>",
    "ETH_DST": "0:8:9:a:b:c",
    "PORT": "123",
    "PORT_SRC": "1234",
    "PORT_DST": "80",
    "IPS_SU": "all",
    "IPS_U": "all",
    "IPS_N": "all",
    "ETHS_SU": "all",
    "ETHS_U": "all",
    "ETHS_N": "all",
    "PORTS_SU": "all",
    "PORTS_U": "all",
    "PORTS_N": "all",
    "UINT32": "0",
    "UINT64": "0",
    "INT32": "0",
    "INT64": "0",
    "BUF": "",
    "BUF_LOGIN": "",
    "BUF_PASSWORD": "",
    "BUF_DEVICE": "<system:device>",
    "BUF_FILE": "file.txt",
    "BUF_FILE_RD": "srcfile.txt",
    "BUF_FILE_WR": "dstfile.txt",
    "BUF_DIR": "mydir",
    "BUF_DIR_RD": "/tmp",
    "BUF_DIR_WR": "/tmp/mydir2",
    "BUF_FILTER": "",
    "BUF_OID": ".1.3.6.1.2.1.1.4.0",
    "BUF_OIDTYPE": "s",
    "BUF_MIXED": "",
    "BUF_IP4OPTS": "",
    "BUF_IP6EXTS": "",
    "BUF_TCPOPTS": "",
    "BUF_EMAIL": "user@example.com",
    "BUF_URI": "http://www.example.com/",
    "BUF_NEWSGROUP": "comp.lang.c",
    "BUF_HOSTNAME": "www.example.com",
    "BUF_MD5": "12345678901234567890123456789012",
    "BUF_USERAGENT": "Mozilla/5.0",
    "BUF_NETBIOSNAME": "",
    "BUF_SMBSHARE": "C$",
    "ENCODE": "data",
    "RECORDENCODE": "bin",
    "DECODE": "data",
    "DLT": "ether",
    "SPOOFIP": "best",
    "IPTYPE": "ip4",
}


def enum_suffix(token: str, prefix: str) -> str:
    value = token.strip()
    if not value.startswith(prefix):
        raise ValueError(f"expected prefix {prefix}, got {token}")
    return value[len(prefix) :]


def parse_c_default(type_name: str, expr: str) -> tuple[str, str]:
    if expr.strip() == "NULL":
        default = DEFAULT_BY_TYPE.get(type_name.upper(), "<unknown-type-default>")
        return default, "system" if default.startswith("<system:") else "type"
    if expr.strip() == "NETWIB_TRUE":
        return "1", "explicit"
    if expr.strip() == "NETWIB_FALSE":
        return "0", "explicit"
    decoded = decode_c_string_expr(expr)
    if decoded is not None:
        return decoded, "explicit"
    if re.fullmatch(r"-?\d+[uUlL]*", expr.strip()):
        return re.sub(r"[uUlL]+$", "", expr.strip()), "explicit"
    return f"<unresolved:{expr.strip()}>", "unresolved"


def parse_c_initializer(
    entry: str,
    macros: dict[str, tuple[list[str] | None, str]],
    context: str,
) -> dict[str, Any] | None:
    expanded = strip_outer_braces(expand_macros(entry, macros))
    fields = split_top_level(expanded)
    if len(fields) != 7:
        raise ValueError(
            f"{context}: expected 7 C arg fields, got {len(fields)}: {expanded[:120]!r}"
        )
    class_token, type_token, advanced_token, key_token, name_expr, _description, default_expr = fields
    class_token_suffix = enum_suffix(class_token, "NETWOX_TOOLARGCLASS_").lower()
    class_name = {
        "opt": "optional",
        "req": "required",
        "more": "more",
        "end": "end",
    }.get(class_token_suffix, class_token_suffix)
    if class_name == "end":
        return None
    type_name = enum_suffix(type_token, "NETWOX_TOOLARGTYPE_").lower()
    if advanced_token not in ("NETWIB_TRUE", "NETWIB_FALSE"):
        raise ValueError(f"{context}: invalid advanced token {advanced_token}")
    advanced = advanced_token == "NETWIB_TRUE"
    key = parse_char_literal(key_token)
    if class_name == "more":
        long_name = decode_c_string_expr(name_expr)
        return {
            "key": "_",
            "long_name": long_name,
            "class": "more",
            "advanced": False,
            "type": type_name,
            "default": None,
            "default_origin": "none",
        }
    if class_name not in OPTIONAL_CLASSES:
        raise ValueError(f"{context}: unknown class {class_name}")
    if name_expr.strip() == "NULL":
        if type_name.startswith("BOOL"):
            long_name = key
        else:
            long_name = LONG_NAME_BY_TYPE.get(type_name.upper())
            if long_name is None:
                raise ValueError(f"{context}: no inferred long name for {type_name}")
    else:
        long_name = decode_c_string_expr(name_expr)
        if long_name is None:
            raise ValueError(f"{context}: NULL long name for {type_name}")
    default, origin = parse_c_default(type_name, default_expr)
    return {
        "key": key,
        "long_name": long_name,
        "class": class_name,
        "advanced": advanced,
        "type": type_name,
        "default": default,
        "default_origin": origin,
    }


def find_initializer_body(text: str, pattern: str) -> str:
    match = re.search(pattern, text, re.DOTALL)
    if not match:
        raise ValueError(f"cannot find initializer pattern {pattern}")
    brace = text.find("{", match.start())
    close = matching_delimiter(text, brace)
    return text[brace + 1 : close]


def parse_upstream_tool(
    tool_id: int,
    macros: dict[str, tuple[list[str] | None, str]],
) -> dict[str, Any]:
    path = UPSTREAM_TOOLS / f"{tool_id:06d}.c"
    if not path.exists():
        raise ValueError(f"missing upstream source for tool {tool_id}: {path}")
    text = strip_comments(path.read_text(encoding="utf-8"))
    info_body = find_initializer_body(
        text,
        rf"netwox_tool_info\s+t{tool_id:06d}_info\s*=",
    )
    info_fields = split_top_level(info_body)
    if len(info_fields) < 5:
        raise ValueError(f"tool {tool_id}: malformed tool info")
    title = decode_c_string_expr(info_fields[0])
    synonyms = decode_c_string_expr(info_fields[2])
    if title is None:
        raise ValueError(f"tool {tool_id}: NULL title")

    args_body = find_initializer_body(
        text,
        rf"netwox_toolarg\s+t{tool_id:06d}_args\s*\[\s*\]\s*=",
    )
    expanded_args = expand_macros(args_body, macros)
    args: list[dict[str, Any]] = []
    for index, entry in enumerate(split_top_level(expanded_args)):
        parsed = parse_c_initializer(entry, macros, f"tool {tool_id} arg {index}")
        if parsed is not None:
            args.append(parsed)

    nodes_body = find_initializer_body(
        text,
        rf"netwox_tooltreenodetype\s+t{tool_id:06d}_nodes\s*\[\s*\]\s*=",
    )
    tree_nodes = [
        node.lower().replace("_", "-")
        for node in re.findall(r"NETWOX_TOOLTREENODETYPE_([A-Z0-9_]+)", nodes_body)
        if node != "END"
    ]
    return {
        "id": tool_id,
        "source": f"src/netwox-src/src/tools/{tool_id:06d}.c",
        "title": title,
        "synonyms": synonyms,
        "args": args,
        "tree_nodes": tree_nodes,
    }


def build_baseline() -> dict[str, Any]:
    if not UPSTREAM_TOOLS.is_dir():
        raise ValueError(
            f"reference source not found: {UPSTREAM_TOOLS}; "
            "--refresh-baseline requires the local netwox 5.39.0 source tree"
        )
    macros = read_c_macros()
    tools = [parse_upstream_tool(tool_id, macros) for tool_id in TOOL_IDS]
    return {
        "schema_version": 1,
        "upstream": "netwox 5.39.0",
        "generated_by": "scripts/audit_alignment.py --refresh-baseline",
        "tool_count": len(tools),
        "tools": tools,
    }


def find_statement_end(text: str, start: int) -> int:
    depth = 0
    quote = ""
    i = start
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in ("'", '"'):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == ";" and depth == 0:
            return i
        i += 1
    return -1


def parse_zig_arrays(text: str) -> dict[str, str]:
    arrays: dict[str, str] = {}
    pattern = re.compile(r"(?m)^const\s+([A-Za-z_]\w*)\s*=\s*")
    for match in pattern.finditer(text):
        name = match.group(1)
        end = find_statement_end(text, match.end())
        if end < 0:
            continue
        rhs = text[match.end() : end].strip()
        if "ArgSpec" in rhs or name.endswith("_specs"):
            arrays[name] = rhs
    return arrays


def resolve_array_items(
    name: str,
    expressions: dict[str, str],
    cache: dict[str, list[str]],
    resolving: set[str] | None = None,
) -> list[str]:
    if name in cache:
        return cache[name]
    active = set() if resolving is None else resolving
    if name in active:
        raise ValueError(f"cyclic schema array alias: {name}")
    if name not in expressions:
        raise ValueError(f"unknown schema array: {name}")
    active.add(name)
    items: list[str] = []
    for operand in split_top_level(expressions[name], "++"):
        operand = operand.strip()
        array_match = re.search(r"ArgSpec\s*\{", operand)
        if array_match:
            brace = operand.find("{", array_match.start())
            close = matching_delimiter(operand, brace)
            items.extend(split_top_level(operand[brace + 1 : close]))
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", operand):
            items.extend(resolve_array_items(operand, expressions, cache, active))
            continue
        raise ValueError(f"unsupported Zig schema array operand in {name}: {operand!r}")
    active.remove(name)
    cache[name] = items
    return items


def parse_zig_char(expr: str) -> str:
    return parse_char_literal(expr)


def parse_optional_zig_default(expr: str) -> str | None:
    value = expr.strip()
    if value == "null":
        return None
    if value == "std.math.maxInt(u32)":
        return "4294967295"
    if re.fullmatch(r"\d(?:_?\d)*", value):
        return value.replace("_", "")
    return decode_zig_string_expr(value)


def call_parts(expr: str, names: set[str]) -> tuple[str, list[str]] | None:
    for name in names:
        prefix = name + "("
        if expr.startswith(prefix) and expr.endswith(")"):
            if matching_delimiter(expr, len(name)) == len(expr) - 1:
                return name, split_top_level(expr[len(prefix) : -1])
    return None


def parse_zig_schema_item(entry: str, tool_id: int) -> dict[str, Any]:
    value = entry.strip()
    advanced = False
    wrapper = call_parts(value, {"adv"})
    if wrapper:
        _name, args = wrapper
        if len(args) != 1:
            raise ValueError(f"tool {tool_id}: malformed adv wrapper")
        value = args[0].strip()
        advanced = True

    helper = call_parts(value, {"boolWithDefault"})
    if helper:
        _name, args = helper
        if len(args) != 4:
            raise ValueError(f"tool {tool_id}: malformed boolWithDefault")
        enabled_expr = args[3].strip()
        if enabled_expr not in ("true", "false"):
            raise ValueError(f"tool {tool_id}: invalid boolWithDefault {enabled_expr}")
        return {
            "key": parse_zig_char(args[0]),
            "long_name": decode_zig_string_expr(args[1]),
            "class": "optional",
            "advanced": advanced,
            "type": "bool",
            "default": "1" if enabled_expr == "true" else "0",
        }

    value_match = re.match(r"ArgSpec\.([A-Za-z0-9_]+)\(", value)
    if not value_match:
        raise ValueError(f"tool {tool_id}: unsupported schema item: {value!r}")
    constructor = value_match.group(1)
    open_index = value.find("(")
    close = matching_delimiter(value, open_index)
    args = split_top_level(value[open_index + 1 : close])
    if constructor == "more":
        if len(args) != 2:
            raise ValueError(f"tool {tool_id}: malformed more")
        return {
            "key": "_",
            "long_name": decode_zig_string_expr(args[0]),
            "class": "more",
            "advanced": False,
            "type": "string",
            "default": None,
        }
    if constructor not in (
        "optionalBool",
        "optionalString",
        "optionalU32",
        "requiredString",
        "requiredU32",
    ):
        raise ValueError(f"tool {tool_id}: unsupported constructor {constructor}")
    required = constructor.startswith("required")
    kind = constructor.removeprefix("optional").removeprefix("required")
    if len(args) < 3:
        raise ValueError(f"tool {tool_id}: malformed {constructor}")
    default: str | None = None
    if not required:
        if constructor == "optionalBool":
            default = "0"
        elif len(args) < 4:
            raise ValueError(f"tool {tool_id}: missing default for {constructor}")
        else:
            default = parse_optional_zig_default(args[3])
    return {
        "key": parse_zig_char(args[0]),
        "long_name": decode_zig_string_expr(args[1]),
        "class": "required" if required else "optional",
        "advanced": advanced,
        "type": kind.lower(),
        "default": default,
    }


def parse_zig_schemas(text: str) -> dict[int, list[dict[str, Any]]]:
    cleaned = strip_comments(text)
    arrays = parse_zig_arrays(cleaned)
    array_cache: dict[str, list[str]] = {}
    functions: dict[int, tuple[str, str]] = {}
    fn_pattern = re.compile(r"pub fn tool(\d+)Schema\(\) ArgSchema\s*\{")
    for match in fn_pattern.finditer(cleaned):
        tool_id = int(match.group(1))
        brace = cleaned.find("{", match.start())
        close = matching_delimiter(cleaned, brace)
        body = cleaned[brace + 1 : close]
        return_match = re.search(r"return\s+(.+?);", body, re.DOTALL)
        if not return_match:
            raise ValueError(f"tool {tool_id}: schema function has no return")
        expression = return_match.group(1).strip()
        alias = re.fullmatch(r"tool(\d+)Schema\(\)", expression)
        if alias:
            functions[tool_id] = ("alias", alias.group(1))
            continue
        array_match = re.search(r"tryFromSpecs\(&([A-Za-z_]\w*)", expression)
        if not array_match:
            raise ValueError(f"tool {tool_id}: unsupported schema return {expression!r}")
        functions[tool_id] = ("array", array_match.group(1))

    resolved_items: dict[int, list[str]] = {}

    def resolve_tool(tool_id: int, seen: set[int]) -> list[str]:
        if tool_id in resolved_items:
            return resolved_items[tool_id]
        if tool_id in seen:
            raise ValueError(f"tool {tool_id}: cyclic schema alias")
        if tool_id not in functions:
            return []
        seen.add(tool_id)
        kind, value = functions[tool_id]
        if kind == "alias":
            items = resolve_tool(int(value), seen)
        else:
            items = resolve_array_items(value, arrays, array_cache)
        seen.remove(tool_id)
        resolved_items[tool_id] = items
        return items

    result: dict[int, list[dict[str, Any]]] = {}
    for tool_id in sorted(functions):
        result[tool_id] = [
            parse_zig_schema_item(item, tool_id)
            for item in resolve_tool(tool_id, set())
        ]
    return result


def parse_tool_sources() -> dict[int, str]:
    text = strip_comments(TOOLS_AGGREGATOR.read_text(encoding="utf-8"))
    modules: dict[str, str] = {}
    for match in re.finditer(r'pub const (\w+) = @import\("([^"]+)"\);', text):
        modules[match.group(1)] = match.group(2)
    function_files: dict[str, str] = {}
    for match in re.finditer(r"pub const (run\w+) = (\w+)\.[A-Za-z0-9_]+;", text):
        filename = modules.get(match.group(2))
        if filename:
            function_files[match.group(1)] = filename
    for match in re.finditer(
        r'pub const (run\w+) = @import\("([^"]+)"\)\.[A-Za-z0-9_]+;',
        text,
    ):
        function_files[match.group(1)] = match.group(2)
    registry_text = strip_comments(REGISTRY.read_text(encoding="utf-8"))
    result: dict[int, str] = {}
    for match in re.finditer(
        r'(\d+)\s*=>\s*@import\("tools/tools\.zig"\)\.(run\w+)',
        registry_text,
    ):
        filename = function_files.get(match.group(2))
        if filename:
            result[int(match.group(1))] = f"tools/{filename}"
    for match in re.finditer(
        r'(\d+)\s*=>\s*@import\("(?!tools/tools\.zig")([^"]+)"\)\.(run\w+)',
        registry_text,
    ):
        result[int(match.group(1))] = match.group(2)
    fallback = re.search(
        r'else\s*=>\s*@import\("tools/tools\.zig"\)\.(run\w+)',
        registry_text,
    )
    if fallback:
        filename = function_files.get(fallback.group(1))
        if filename:
            for tool_id in parse_id_list(registry_text, "IMPLEMENTED_TOOL_IDS"):
                result.setdefault(tool_id, f"tools/{filename}")
    result[0] = "tool0.zig"
    return result


def count_production_not_implemented(path: Path) -> int:
    text = strip_comments(path.read_text(encoding="utf-8"))
    production = re.split(r'(?m)^test\s+"', text, maxsplit=1)[0]
    return len(
        re.findall(
            r"\breturn\s+(?:error\.)?(?:[A-Za-z_]\w*\.)?NotImplemented\b",
            production,
        )
    )


def collect_zig_test_names() -> set[str]:
    names: set[str] = set()
    for root in (ROOT / "src", ROOT / "lib"):
        for path in root.rglob("*.zig"):
            cleaned = strip_comments(path.read_text(encoding="utf-8"))
            names.update(re.findall(r'\btest\s+"([^"]+)"', cleaned))
    return names


def parse_tool_specs() -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for path in sorted((ROOT / "spec" / "netwox").rglob("*.md")):
        match = re.fullmatch(r"(\d{3})\.md", path.name)
        if not match:
            continue
        tool_id = int(match.group(1))
        if tool_id in result:
            continue
        text = path.read_text(encoding="utf-8")
        status_match = re.search(r"(?m)^- 状态：\s*`?([^`（( \n]+)", text)
        if status_match:
            status = status_match.group(1)
        elif "状态：implemented" in text:
            status = "implemented"
        elif "状态：draft" in text:
            status = "draft"
        else:
            status = "missing"
        checked_names = [
            name
            for name in re.findall(
                r"(?m)^\s*- \[[xX]\]\s+`([^`\n]+)`",
                text,
            )
            if not name.startswith("-")
        ]
        result[tool_id] = {
            "path": str(path.relative_to(ROOT)),
            "status": status,
            "checked": len(re.findall(r"(?m)^\s*- \[[xX]\]", text)),
            "unchecked": len(re.findall(r"(?m)^\s*- \[ \]", text)),
            "unchecked_items": re.findall(r"(?m)^\s*- \[ \]\s*(.+)$", text),
            "checked_names": checked_names,
        }
    return result


def parse_library_specs() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted((ROOT / "spec" / "netwib").glob("*.md")):
        text = path.read_text(encoding="utf-8")
        status_match = re.search(r"(?m)^- 状态：\s*`?([^`（( \n]+)", text)
        if not status_match:
            continue
        status = status_match.group(1)
        checked = len(re.findall(r"(?m)^\s*- \[[xX]\]", text))
        unchecked_items = re.findall(r"(?m)^\s*- \[ \]\s*(.+)$", text)
        if status != "partial" and not unchecked_items:
            continue
        rows.append(
            {
                "module": path.stem,
                "path": str(path.relative_to(ROOT)),
                "status": status,
                "checked": checked,
                "unchecked": len(unchecked_items),
                "unchecked_items": unchecked_items,
            }
        )
    return rows


def exact_placements(text: str) -> dict[int, list[str]]:
    result: dict[int, list[str]] = {}
    pattern = re.compile(
        r"\.tool_id\s*=\s*(\d+)\s*,\s*\.category_ids\s*=\s*&\.\{(.*?)\}",
        re.DOTALL,
    )
    for match in pattern.finditer(text):
        result[int(match.group(1))] = re.findall(r'"([a-z0-9_-]+)"', match.group(2))
    return result


def comparable_defaults(c_default: str, z_default: str | None, z_type: str) -> bool:
    if c_default.startswith("<system:"):
        return True
    if c_default.startswith("<unresolved:"):
        return True
    if z_default is None:
        return c_default == "" and z_type == "string"
    return c_default == z_default


def compare_args(
    upstream_args: list[dict[str, Any]],
    zig_args: list[dict[str, Any]],
) -> dict[str, Any]:
    upstream_options = {
        arg["key"]: arg for arg in upstream_args if arg["class"] in OPTIONAL_CLASSES
    }
    zig_options = {
        arg["key"]: arg for arg in zig_args if arg["class"] in OPTIONAL_CLASSES
    }
    missing = sorted(set(upstream_options) - set(zig_options))
    extra = sorted(set(zig_options) - set(upstream_options))
    metadata: list[dict[str, Any]] = []
    for key in sorted(set(upstream_options) & set(zig_options)):
        upstream = upstream_options[key]
        current = zig_options[key]
        changes: dict[str, Any] = {}
        if upstream["long_name"] != current["long_name"]:
            changes["long_name"] = {
                "upstream": upstream["long_name"],
                "current": current["long_name"],
            }
        if upstream["class"] != current["class"]:
            changes["required"] = {
                "upstream": upstream["class"] == "required",
                "current": current["class"] == "required",
            }
        if upstream["advanced"] != current["advanced"]:
            changes["advanced"] = {
                "upstream": upstream["advanced"],
                "current": current["advanced"],
            }
        if upstream["class"] == "optional" and not comparable_defaults(
            upstream["default"],
            current["default"],
            current["type"],
        ):
            changes["default"] = {
                "upstream": upstream["default"],
                "current": current["default"],
                "upstream_type": upstream["type"],
            }
        if changes:
            metadata.append({"key": key, "changes": changes})
    return {
        "missing_keys": missing,
        "extra_keys": extra,
        "metadata_changes": metadata,
        "matches": not missing and not extra and not metadata,
    }


def read_verified() -> set[int]:
    if not VERIFIED.exists():
        raise ValueError(f"missing verification registry: {VERIFIED}")
    data = json.loads(VERIFIED.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("unsupported alignment-verified.json schema_version")
    ids = data.get("verified_tool_ids")
    if not isinstance(ids, list) or not all(isinstance(value, int) for value in ids):
        raise ValueError("verified_tool_ids must be an integer list")
    return set(ids)


def build_report(baseline: dict[str, Any]) -> dict[str, Any]:
    if baseline.get("schema_version") != 1:
        raise ValueError("unsupported alignment-baseline.json schema_version")
    baseline_tools = {item["id"]: item for item in baseline["tools"]}
    if sorted(baseline_tools) != list(TOOL_IDS):
        raise ValueError("baseline must contain exactly tools 0-223")

    entries = parse_entries(REGISTRY_ENTRIES.read_text(encoding="utf-8"))
    entry_by_id = {item["id"]: item for item in entries}
    registry_text = REGISTRY.read_text(encoding="utf-8")
    implemented = set(parse_id_list(registry_text, "IMPLEMENTED_TOOL_IDS"))
    deferred = set(
        parse_id_list(
            REGISTRY_ENTRIES.read_text(encoding="utf-8"),
            "DEFERRED_TOOL_IDS",
        )
    )
    verified = read_verified()
    schemas = parse_zig_schemas(TOOL_SCHEMAS.read_text(encoding="utf-8"))
    zig_test_names = collect_zig_test_names()
    specs = parse_tool_specs()
    placements = exact_placements(TOOL_TREE.read_text(encoding="utf-8"))
    tool_sources = parse_tool_sources()

    unknown_verified = sorted(verified - implemented)
    if unknown_verified:
        raise ValueError(
            f"verified tools must also be CLI-dispatched: {unknown_verified}"
        )

    rows: list[dict[str, Any]] = []
    state_counts: Counter[str] = Counter()
    for tool_id in TOOL_IDS:
        upstream = baseline_tools[tool_id]
        registered = tool_id in entry_by_id
        dispatched = tool_id in implemented
        if not registered:
            entry_state = "unregistered"
            audit_state = "n/a"
        elif not dispatched:
            entry_state = "registered_only"
            audit_state = "n/a"
        else:
            entry_state = "cli"
            audit_state = "candidate"

        schema_report: dict[str, Any] | None = None
        code_report: dict[str, Any] | None = None
        spec = specs.get(tool_id)
        if spec is not None:
            missing_test_names = [
                name
                for name in spec["checked_names"]
                if name not in zig_test_names
            ]
            spec_report = {
                key: value
                for key, value in spec.items()
                if key != "checked_names"
            }
            spec_report["missing_test_names"] = missing_test_names
        else:
            missing_test_names = []
            spec_report = None
        tree_current = placements.get(tool_id, [])
        tree_missing = sorted(set(upstream["tree_nodes"]) - set(tree_current))
        tree_extra = sorted(set(tree_current) - set(upstream["tree_nodes"]))
        tree_matches = not tree_missing and not tree_extra

        if dispatched:
            zig_args = schemas.get(tool_id)
            if zig_args is None:
                schema_report = {
                    "present": False,
                    "matches": False,
                    "missing_keys": [],
                    "extra_keys": [],
                    "metadata_changes": [],
                }
            else:
                comparison = compare_args(upstream["args"], zig_args)
                schema_report = {"present": True, **comparison}
                schema_report["current_args"] = zig_args

            filename = tool_sources.get(tool_id)
            if filename is None:
                code_report = {
                    "file": None,
                    "not_implemented_returns": None,
                }
            else:
                source_path = ROOT / "src" / "cli" / filename
                code_report = {
                    "file": str(source_path.relative_to(ROOT)),
                    "not_implemented_returns": count_production_not_implemented(
                        source_path
                    ),
                }

            evidence: list[str] = []
            if schema_report is None or not schema_report["matches"]:
                evidence.append("schema")
            if spec is None or spec["status"] != "implemented":
                evidence.append("spec")
            if spec is not None and spec["unchecked"] != 0:
                evidence.append("unchecked_acceptance")
            if missing_test_names:
                evidence.append("missing_acceptance_test")
            if (code_report and
                    (code_report["not_implemented_returns"] or 0) != 0):
                evidence.append("not_implemented_returns")
            if not tree_matches:
                evidence.append("tree")
            if evidence:
                audit_state = "review"
            elif tool_id in verified:
                audit_state = "verified"
            else:
                audit_state = "candidate"

        state_counts[audit_state] += 1
        rows.append(
            {
                "id": tool_id,
                "title": upstream["title"],
                "entry_state": entry_state,
                "feature_gated": tool_id in deferred,
                "audit_state": audit_state,
                "upstream_arg_count": sum(
                    1
                    for arg in upstream["args"]
                    if arg["class"] in OPTIONAL_CLASSES
                ),
                "schema": schema_report,
                "spec": spec_report,
                "code": code_report,
                "tree": {
                    "upstream": upstream["tree_nodes"],
                    "current": tree_current,
                    "missing": tree_missing,
                    "extra": tree_extra,
                    "matches": tree_matches,
                },
            }
        )

    library_rows = parse_library_specs()
    cli_rows = [row for row in rows if row["entry_state"] == "cli"]
    cli_review = [row for row in cli_rows if row["audit_state"] == "review"]
    schema_mismatch = [
        row
        for row in cli_rows
        if row["schema"] is not None and not row["schema"]["matches"]
    ]
    code_counts_by_file: dict[str, int] = {}
    for row in cli_rows:
        code = row["code"]
        if code is None or code["file"] is None:
            continue
        code_counts_by_file[code["file"]] = code["not_implemented_returns"] or 0

    def metadata_count(label: str) -> int:
        return sum(
            1
            for row in schema_mismatch
            if any(
                label in item["changes"]
                for item in row["schema"]["metadata_changes"]
            )
        )

    report = {
        "schema_version": 1,
        "baseline": str(BASELINE.relative_to(ROOT)),
        "summary": {
            "upstream_tools": len(TOOL_IDS),
            "registered_entries": len(entries),
            "cli_dispatched": len(implemented),
            "registered_only": sum(
                1 for row in rows if row["entry_state"] == "registered_only"
            ),
            "scheduled": sum(
                1 for row in rows if row["entry_state"] == "scheduled"
            ),
            "feature_gated_tools": sum(
                1 for row in rows if row["feature_gated"]
            ),
            "cli_review": len(cli_review),
            "cli_candidate": sum(
                1 for row in cli_rows if row["audit_state"] == "candidate"
            ),
            "verified": state_counts["verified"],
            "schema_mismatch_tools": len(schema_mismatch),
            "schema_key_mismatch_tools": sum(
                1
                for row in schema_mismatch
                if row["schema"]["missing_keys"] or row["schema"]["extra_keys"]
            ),
            "schema_long_name_mismatch_tools": metadata_count("long_name"),
            "schema_required_mismatch_tools": metadata_count("required"),
            "schema_advanced_mismatch_tools": metadata_count("advanced"),
            "schema_default_mismatch_tools": metadata_count("default"),
            "tree_mismatch_tools": sum(
                1 for row in cli_rows if not row["tree"]["matches"]
            ),
            "spec_missing_tools": sum(1 for row in cli_rows if row["spec"] is None),
            "spec_unchecked_tools": sum(
                1
                for row in cli_rows
                if row["spec"] is not None and row["spec"]["unchecked"] != 0
            ),
            "spec_missing_test_names": sum(
                len(row["spec"]["missing_test_names"])
                for row in cli_rows
                if row["spec"] is not None
            ),
            "not_implemented_evidence_tools": sum(
                1
                for row in cli_rows
                if row["code"] is not None
                and (row["code"]["not_implemented_returns"] or 0) != 0
            ),
            "not_implemented_returns": sum(
                (row["code"]["not_implemented_returns"] or 0)
                for row in cli_rows
                if row["code"] is not None
            ),
            "not_implemented_unique_files": sum(
                1 for count in code_counts_by_file.values() if count != 0
            ),
            "not_implemented_unique_returns": sum(code_counts_by_file.values()),
            "library_partial": sum(
                1 for row in library_rows if row["status"] == "partial"
            ),
            "library_unchecked": sum(row["unchecked"] for row in library_rows),
        },
        "tools": rows,
        "libraries": library_rows,
    }
    return report


def format_changes(schema: dict[str, Any] | None) -> str:
    if schema is None:
        return "-"
    if not schema["present"]:
        return "缺 schema"
    if schema["matches"]:
        return "匹配"
    parts: list[str] = []
    if schema["missing_keys"]:
        parts.append("缺:" + ",".join(schema["missing_keys"]))
    if schema["extra_keys"]:
        parts.append("多:" + ",".join(schema["extra_keys"]))
    if schema["metadata_changes"]:
        labels = sorted(
            {
                label
                for item in schema["metadata_changes"]
                for label in item["changes"]
            }
        )
        parts.append("元数据:" + ",".join(labels))
    return "；".join(parts)


def build_matrix(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "<!-- Generated by scripts/audit_alignment.py — do not hand-edit. -->",
        "<!-- Regenerate: python3 scripts/audit_alignment.py -->",
        "<!-- Verify: python3 scripts/audit_alignment.py --check -->",
        "",
        "# 对齐审计矩阵",
        "",
        "本表区分 **CLI 入口覆盖** 与 **功能完整对齐**。"
        "`doc/capability-ledger.md` 只统计入口；本表记录当前自动可核验的对齐证据。",
        "",
        "状态模型：",
        "",
        "- `scheduled`：原版工具已排期，当前未登记入 CLI。",
        "- `registered_only`：已登记但尚无 CLI dispatch，或按当前契约仅保留登记。",
        "- `n/a`：尚无 CLI 入口，不进入行为审计判定。",
        "- `review`：已有 CLI，但自动审计发现 schema、spec、验收、树分类或"
        " `NotImplemented` 证据，需要补齐或核销。",
        "- `candidate`：自动证据无差异，仍需人工行为审计。",
        "- `verified`：仅当工具号写入 `doc/alignment-verified.json` 且"
        "自动审计仍无差异时成立。",
        "- 发布门 `enable-deferred-tools`：对应工具已接 CLI 与测试，但默认"
        "发布二进制不暴露；必须显式 `-Denable-deferred-tools=true` 构建。",
        "",
        "原始契约来源：`doc/alignment-baseline.json`"
        "（从本地 netwox 5.39.0 只读源码提取）；"
        "完整结构化结果见 `doc/alignment-report.json`。",
        "",
        "## 汇总",
        "",
        "| 指标 | 数量 |",
        "|---|---:|",
        f"| 原版工具 | {summary['upstream_tools']} |",
        f"| 已登记入口 | {summary['registered_entries']} |",
        f"| 已接 CLI dispatch | {summary['cli_dispatched']} |",
        f"| 仅登记/无 CLI | {summary['registered_only']} |",
        f"| 已排期（未登记） | {summary['scheduled']} |",
        f"| CLI 自动候选 `candidate` | {summary['cli_candidate']} |",
        f"| CLI 需复核 `review` | {summary['cli_review']} |",
        f"| 人工已验证 `verified` | {summary['verified']} |",
        f"| Schema 有差异的工具 | {summary['schema_mismatch_tools']} |",
        f"| 其中选项键缺失/多余 | {summary['schema_key_mismatch_tools']} |",
        f"| 其中长名差异 | {summary['schema_long_name_mismatch_tools']} |",
        f"| 其中必填性差异 | {summary['schema_required_mismatch_tools']} |",
        f"| 其中 advanced 标记差异 | {summary['schema_advanced_mismatch_tools']} |",
        f"| 其中默认值差异 | {summary['schema_default_mismatch_tools']} |",
        f"| 树分类不一致 | {summary['tree_mismatch_tools']} |",
        f"| 缺少工具 spec | {summary['spec_missing_tools']} |",
        f"| 工具 spec 有未勾选项 | {summary['spec_unchecked_tools']} |",
        f"| 验收测试名缺失 | {summary['spec_missing_test_names']} |",
        f"| 含 `NotImplemented` 返回证据的工具 | "
        f"{summary['not_implemented_evidence_tools']} |",
        f"| `NotImplemented` 去重源文件 | "
        f"{summary['not_implemented_unique_files']} |",
        f"| `NotImplemented` 去重生产返回 | "
        f"{summary['not_implemented_unique_returns']} |",
        f"| `partial` 库 spec | {summary['library_partial']} |",
        f"| 库 spec 未勾选验收 | {summary['library_unchecked']} |",
        "",
        "## 工具矩阵",
        "",
        "| ID | 入口 | 发布门 | 审计 | 原参/现参 | Schema 差异 | Spec | 未勾 | NotImplemented | 树分类 | 标题 |",
        "|---:|---|---|---|---:|---|---|---:|---:|---|---|",
    ]
    for row in report["tools"]:
        schema = row["schema"]
        current_count = (
            len(schema.get("current_args", []))
            if schema is not None and schema["present"]
            else None
        )
        arg_counts = (
            f"{row['upstream_arg_count']}/{current_count}"
            if current_count is not None
            else f"{row['upstream_arg_count']}/-"
        )
        spec = row["spec"]
        spec_text = spec["status"] if spec is not None else "无"
        unchecked = spec["unchecked"] if spec is not None else 0
        not_impl = (
            row["code"]["not_implemented_returns"]
            if row["code"] is not None
            else None
        )
        not_impl_text = str(not_impl) if not_impl is not None else "-"
        tree_text = "匹配" if row["tree"]["matches"] else "不一致"
        gate_text = "`enable-deferred-tools`" if row["feature_gated"] else "-"
        title = row["title"].replace("|", "\\|")
        lines.append(
            f"| {row['id']} | {row['entry_state']} | {gate_text} | {row['audit_state']} | "
            f"{arg_counts} | {format_changes(schema)} | {spec_text} | "
            f"{unchecked} | {not_impl_text} | {tree_text} | {title} |"
        )

    lines += [
        "",
        "## 库能力 spec 待续",
        "",
        "| 模块 | 状态 | 已勾选 | 未勾选 | 文件 |",
        "|---|---|---:|---:|---|",
    ]
    for row in report["libraries"]:
        lines.append(
            f"| `{row['module']}` | {row['status']} | {row['checked']} | "
            f"{row['unchecked']} | `{row['path']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--refresh-baseline",
        action="store_true",
        help="re-extract doc/alignment-baseline.json from local netwox source",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if generated report or matrix is stale",
    )
    args = parser.parse_args()
    if args.refresh_baseline and args.check:
        parser.error("--refresh-baseline and --check cannot be combined")

    try:
        if args.refresh_baseline or not BASELINE.exists():
            baseline = build_baseline()
        else:
            baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
        report = build_report(baseline)
        matrix = build_matrix(report)
        report_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"

        if args.check:
            stale: list[str] = []
            if not BASELINE.exists():
                stale.append(str(BASELINE.relative_to(ROOT)))
            if not REPORT.exists():
                stale.append(str(REPORT.relative_to(ROOT)))
            elif REPORT.read_text(encoding="utf-8") != report_text:
                stale.append(str(REPORT.relative_to(ROOT)))
            if not MATRIX.exists():
                stale.append(str(MATRIX.relative_to(ROOT)))
            elif MATRIX.read_text(encoding="utf-8") != matrix:
                stale.append(str(MATRIX.relative_to(ROOT)))
            if stale:
                print("alignment artifacts are stale:", ", ".join(stale), file=sys.stderr)
                return 1
            summary = report["summary"]
            print(
                "alignment check passed:",
                f"tools={summary['upstream_tools']}",
                f"cli={summary['cli_dispatched']}",
                f"review={summary['cli_review']}",
                f"candidate={summary['cli_candidate']}",
                f"verified={summary['verified']}",
            )
            return 0

        if args.refresh_baseline:
            write_json(BASELINE, baseline)
        write_json(REPORT, report)
        MATRIX.write_text(matrix, encoding="utf-8")
        summary = report["summary"]
        print(
            "wrote",
            f"{BASELINE.relative_to(ROOT)} ({summary['upstream_tools']} tools),",
            f"{REPORT.relative_to(ROOT)},",
            f"{MATRIX.relative_to(ROOT)}",
        )
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"audit_alignment: error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
