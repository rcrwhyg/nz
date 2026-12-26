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

Phase 1 is complete and preserved by the immutable `v0.1.0` tag, including all 224 numeric entries and the legacy tool 0 line protocol. The 19 deferred audit/bruteforce tools in that tag require `-Denable-deferred-tools=true`; see `doc/alignment-matrix.md`.

Modernization M0-M4 are committed and pushed, and M5's non-RTC protocol queue is implemented up to the `rivulet` shared-library integration boundary. M3 adds a unified security gateway with `local`/`lab`/`privileged` capability profiles, scoped target authorization, restricted opt-in, mandatory confirmation for dangerous operations, dry-run plans, versioned audit receipts, privacy/retention rules and anti-bypass API boundaries; the compat close-out removed `nz compat` and `-Denable-compat-profile` from the modern product. M4 adds `nz_net.sys.pcapng` and `nz_net.lab` for deterministic PCAPNG generation, fault injection, IP/TCP stream reassembly, HTTP field queries, filtered export, TTL/TCP-window rewriting and timeline replay through `nz lab scenario|analyze|filter|replay`; its macOS privileged-probe fix is in `d76b021`. M5 adds an RFC 9915 DHCPv6 wire codec in `cbfa12c`, role-aware semantic validation, a sans-I/O client state machine with deterministic retransmission scheduling, and DHCPv6 exchange analysis/replay fields. It also provides RFC 9776 IGMPv3 and RFC 9777 MLDv2 wire codecs with v1/v2 compatibility messages, RFC 9279 extension validation, SDK exports and `nz proto igmp|mld parse|build`. The multicast sans-I/O state machines now cover listener filtering, state-change retransmission, query-response scheduling, querier election, router INCLUDE/EXCLUDE membership tables, Table 8/9 transitions, group/source timers, Last Member Query scheduling, IGMPv1/v2/MLDv1 compatibility mode translation, IANA SSM-aware policy and configurable compatibility-mode disable controls, plus bounded rate-limited structured warnings. M4 multicast analysis now aggregates IGMP/MLD by group, validates checksums, tracks retransmissions, filters by protocol/group and adds per-frame replay. Deterministic IGMP/MLD scenarios with fault injection are generated through `nz lab scenario --profile multicast`, `--profile multicast-boundary` produces multi-interface evidence paths, and `--profile multicast-lmq` drives querier group/source-specific and Last Member Query retransmissions; `lab analyze` classifies routed, bridged and inconsistent transitions and links per-interface membership evidence, while replay exposes specific-query timing, max response delay and S flags. TShark 5.0.1 cross-validation confirmed the wire fields and path evidence and caught the MLDv2 `ff02::16` destination bug; the multicast M5 feature plan is closed, with real-environment interoperability remaining follow-up validation. M5 also establishes the Zig standard-library TLS/crypto provider (`ADR 0001`), parses plaintext TLS handshake metadata, implements DNSSEC record parsing and RSA/ECDSA/Ed25519 validation against RFC 4034/4035/5155/9904, and adds DoT framing plus RFC 8484 HTTP/1.1 DoH message codecs through `nz proto tls|dnssec|dot|doh`. QUIC, HTTP/2 and HTTP/3 are explicitly deferred in `ADR 0002` because Zig 0.17.1 lacks ALPN, HTTP/2-3 and QUIC TLS export hooks. The early RTP/RFC 8285 codec is frozen because RTC and streaming protocol implementations are owned by the `rivulet` shared-library family. The next stop line is integrating approved `rivulet` shared libraries; no `rivulet` dependency is currently added. Gate 6/M6 follows M5; see `doc/modernization.md`, `spec/modern/m5-roadmap.md`, `spec/modern/rivulet-requirements.md`, `doc/decisions/`, and `doc/architecture-audit.md`.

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

`modern` is the only runtime profile. Phase-1 numeric commands and tool 0 live only in the immutable `v0.1.0` tag:

```bash
nz catalog --json
nz schema file-md5 --json
nz doc file-md5
nz run --output json --timeout-ms 10000 --drop-policy block file-md5 -f README.md
nz run --output json --capability-profile privileged --authorize device:eth0 --dry-run sniff --device eth0
nz run --output ndjson file-md5 -f README.md
nz lab scenario --output lab.pcapng --seed 42 --json
nz lab analyze --input lab.pcapng --json
nz lab filter --input lab.pcapng --output filtered.pcapng --host 10.10.0.2 --port 8080 --json
nz lab replay --input lab.pcapng --ndjson
nz proto igmp parse --input igmp-query.raw --json
nz proto mld build --output mld-query.raw --type query-v2 --source fe80::1 --destination ff02::16 --json
```

The root package exports the shared `nz` library module (`api`, `tool_model`, `contract`, `protocol`, `privacy`, `security`, `session`, `session_protocol`), while `nz_net.sdk` exposes deterministic fake backends, packet/filter types, golden byte assertions and the `sdk.deterministic` lab entry points.

## Authorized use

Sniffing, spoofing, and scanning are only for this machine, a lab, or a written-authorized target.

## Docs

- [AGENTS.md](AGENTS.md) — scope, gates, constraints
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributing and quality gates
- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [doc/](doc/README.md) — extracted reference notes
- [spec/](spec/README.md) — task specs
- [skills/](skills/README.md) — agent skill index
