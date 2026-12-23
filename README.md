# nz

[简体中文](README.zh.md)

Zig revival of Laurent Constantin's **netwib + netwox + netwag 5.39.0**, covering the full capability set and later adding modern protocols.

Repository: <https://github.com/rcrwhyg/nz>
License: [GPL-3.0-only](LICENSE)

## Three layers

| Layer | Original | Package | Role |
|-------|----------|---------|------|
| Library | netwib | `nz-net` | Network capabilities, not a C API clone |
| Args | toolarg/arg | `nz-arg` | netwox-style CLI parsing (no third-party arg library) |
| CLI | netwox | `nz` | Numeric tool IDs plus named subcommands |
| GUI | netwag | `nz-gui` | Native GUI workbench, no webview (toolkit to be chosen before gate 6) |

Current gate: gate 5 alignment audit. All 204 executable CLI entries are dispatched; the 19 deferred upstream tools are scheduled, and tool 218 is registered-only pending its informational entry. Entry coverage is not functional parity; see `doc/alignment-matrix.md` for the current 224-tool audit state.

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

## Authorized use

Sniffing, spoofing, and scanning are only for this machine, a lab, or a written-authorized target.

## Docs

- [AGENTS.md](AGENTS.md) — scope, gates, constraints
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributing and quality gates
- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [doc/](doc/README.md) — extracted reference notes
- [spec/](spec/README.md) — task specs
- [skills/](skills/README.md) — agent skill index
