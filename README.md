# nz

[简体中文](README.zh.md)

Two-phase Zig revival of Laurent Constantin's **netwib + netwox + netwag 5.39.0**: first reproduce the full capability set, then evolve into a modern network toolkit.

Repository: <https://github.com/rcrwhyg/nz>
License: [GPL-3.0-only](LICENSE)

## Three layers

| Layer | Original | Package | Role |
|-------|----------|---------|------|
| Library | netwib | `nz-net` | Network capabilities, not a C API clone |
| Args | toolarg/arg | `nz-arg` | netwox-style CLI parsing (no third-party arg library) |
| CLI | netwox | `nz` | Numeric tool IDs plus named subcommands |
| GUI | netwag | `nz-gui` | Native GUI workbench after modernization M0-M5 (gate 6/M6), no webview |

Phase 1 is complete and preserved by the immutable `v0.1.0` tag. All 224 CLI entries are dispatched and manually verified, including the information-only entry for tool 218. The 19 deferred audit/bruteforce tools are feature-gated and require `-Denable-deferred-tools=true`; see `doc/alignment-matrix.md`.

Modernization M0/M1 are committed. M2 adds an in-process cooperative session runtime with bounded queues, explicit backpressure/drop policies, deterministic timeouts, cancellation, redacted history and `nz run` integration without command files or secondary kill; it is implemented and awaiting review. M3-M5 precede gate 6/M6; see `doc/modernization.md`, `spec/modern/`, and `doc/architecture-audit.md`.

Keep `README.md` (English, default) and `README.zh.md` in sync.

## Build

Requires Zig 0.17.x (`minimum_zig_version` in `build.zig.zon` is the floor). No third-party runtime dependencies.

```bash
zig build
zig build test
pre-commit install
pre-commit run --all-files
```

The local `netw-ib-ox-ag-5.39.0/` tree is read-only and gitignored.

## Modern CLI

The default profile is `modern`. The phase-1 compatibility surface is explicit and can be compiled out with `-Denable-compat-profile=false`:

```bash
nz catalog --json
nz schema file-md5 --json
nz doc file-md5
nz run --output json --timeout-ms 10000 --drop-policy block file-md5 -f README.md
nz run --output ndjson conv-num -n 10 --disp-decimal
nz compat 27 -f README.md
```

The root package exports the shared `nz` library module (`api`, `tool_model`, `contract`, `protocol`, `session`, `session_protocol`), while `nz_net.sdk` exposes deterministic fake backends, packet/filter types and golden byte assertions.

## Authorized use

Sniffing, spoofing, and scanning are only for this machine, a lab, or a written-authorized target.

## Docs

- [AGENTS.md](AGENTS.md) — scope, gates, constraints
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributing and quality gates
- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [doc/](doc/README.md) — extracted reference notes
- [spec/](spec/README.md) — task specs
- [skills/](skills/README.md) — agent skill index
