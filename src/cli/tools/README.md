# CLI tool implementations

`tools.zig` is the compile-time aggregator and dispatch boundary. The remaining
modules are grouped by the same domain families as `spec/netwox/`.

| directory | contents |
|-----------|----------|
| `common/` | cross-family runtime helpers such as file I/O, DLT adaptation and shared sniff/spoof helpers |
| `dhcp/` | DHCP client/inform tools |
| `diagnose/` | reachability, ping, traceroute and scan tools |
| `dns/` | DNS query, server, fixed-answer and test transport modules |
| `files/` | conversion, hashing, archive, line-ending, sleep and local utility tools |
| `ftp/` | FTP and TFTP client/server tools |
| `http/` | HTTP, web download, HTML and spider tools |
| `ident/` | IDENT query, probe and server tools |
| `info/` | host, Ethernet, local configuration, parameter and metadata tools |
| `irc/` | IRC client, list, listen and probe tools |
| `netaudit/` | feature-gated netaudit and brute-force tools |
| `nntp/` | NNTP post, list, get, range and over tools |
| `record/` | record display, conversion, checksum, reassembly, slicing and search tools |
| `remadm/` | remote administration client/server tools |
| `smb/` | SMB/CIFS client and server tools |
| `smtp/` | SMTP send, probe, forward and server tools |
| `sniff/` | packet capture and capture-analysis tools |
| `snmp/` | SNMP query, trap, inform and set tools |
| `sntp/` | SNTP client and server tools |
| `spoof/` | Ethernet, IP, transport and sample-payload spoof tools |
| `syslog/` | syslog client, flood and server tools |
| `telnet/` | TELNET client, exec and server tools |
| `transport/` | TCP/UDP client, server, relay, multiplexer, performance and bridge tools |
| `whois/` | WHOIS query and server-guess tools |

Tool modules import `src/cli/runtime.zig`; they must not import the package root
`src/cli.zig`. Run `python3 scripts/audit_structure.py --check` after moving or
adding modules.
