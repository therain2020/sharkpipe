# sharkpipe

[![CI](https://github.com/therain2020/sharkpipe/actions/workflows/ci.yml/badge.svg)](https://github.com/therain2020/sharkpipe/actions/workflows/ci.yml)
[![Release](https://github.com/therain2020/sharkpipe/actions/workflows/release.yml/badge.svg)](https://github.com/therain2020/sharkpipe/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**AI-native, headless packet analyzer — a pure-Rust subset rewrite of Wireshark built for agents.** One ~2.9 MB binary, 4 MCP tools, Wireshark-compatible display filters and field names, deterministic findings with byte-level evidence.

**The pain it removes:** an agent asking "what's in this capture?" shouldn't have to read a `tshark -V` dump. Measured on Windows 11 with tshark 5.0.1 and the v0.5.0 release build (token estimate = chars / 4, same heuristic for both):
- 101-frame `demo.pcapng` (12.9 KB): `tshark -r demo.pcapng -V` → **424,064 chars ≈ 106k tokens**, ~310 ms; `sharkpipe summary demo.pcapng` → **677 chars ≈ 169 tokens** (626× smaller), ~16 ms (~20× faster).
- 10,050-frame `bench/bench.pcapng` (1.27 MB): `tshark -V` → **42,194,073 chars ≈ 10.5M tokens**; `sharkpipe summary` → **454 chars ≈ 114 tokens** (92,938× smaller).

## Try it in 30 seconds

From a clone (Rust stable) — or unzip `sharkpipe-v0.5.0-windows-x86_64.zip` from the [latest release](https://github.com/therain2020/sharkpipe/releases/latest) into this folder and drop `target\release\` from the paths below:

```powershell
cargo build --release

# 1. What's in the capture? One screen — including the findings.
.\target\release\sharkpipe.exe summary demo.pcapng
```

Real output (verbatim):

```text
summary: 101 frames | 9.3 KB | 0.344s | 18 streams | 7 findings
protocols: frame 101, eth 101, ip 93, tcp 53, udp 28, data 20, dns 16, icmp 12
findings:
  [medium] tcp_zero_window: TCP zero window advertised (frames 9,35,60,85)
  [low] http_basic_auth: HTTP Basic authorization header in cleartext (frames 7,33,58,83)
  [low] tcp_retransmission: TCP retransmission detected (frames 8,34,59,84)
  [info] dns_nxdomain: DNS NXDOMAIN responses (frames 16,42,67,92)
  [info] http_cleartext: Unencrypted HTTP traffic (frames 7,10,33,36,58,61,83,86)
  [info] icmp_unreachable: ICMP destination unreachable (frames 23,49,74,99)
  [info] tcp_rst: TCP connection reset (RST) (frames 26)
```

```powershell
# 2. Ask a question: Wireshark-style display filter + field projection
@'
open("demo.pcapng") | filter("tls.handshake.type == 1") | select(frame, ip.src, tls.handshake.extensions_server_name, tls.handshake.ja3)
'@ | .\target\release\sharkpipe.exe eval --stdin
```

Real output (verbatim):

```text
opened demo.pcapng: 101 frames | 9.3 KB | 0.344s | 18 streams | 7 findings
protocols: frame 101, eth 101, ip 93, tcp 53, udp 28, data 20, dns 16, icmp 12
filter matched 4 of 101 frames
frame  ip.src  tls.handshake.extensions_server_name  tls.handshake.ja3
19  192.168.1.10  api.example.com  c18c9960fc83748baa0c05922ab2ebae
45  192.168.1.10  api.example.com  c18c9960fc83748baa0c05922ab2ebae
70  192.168.1.10  api.example.com  c18c9960fc83748baa0c05922ab2ebae
95  192.168.1.10  api.example.com  c18c9960fc83748baa0c05922ab2ebae
```

> **Shell note:** Windows PowerShell 5.1 mangles embedded double quotes passed through `-e`; pipe the script with `--stdin` as above. In bash or PowerShell 7 the single-quoted `sharkpipe eval -e '<script>'` form works directly.

Next steps: `sharkpipe inspect` lists the doc topics, `sharkpipe inspect recipes` has 10 ready-made analysis scripts, `sharkpipe mcp` starts the MCP server.

## Install

**Option A — prebuilt Windows x86_64 binary (no Rust needed).** Download `sharkpipe-v0.5.0-windows-x86_64.zip` from the [latest release](https://github.com/therain2020/sharkpipe/releases/latest). The zip contains `sharkpipe.exe`, `README.md`, `SKILL.md` and `LICENSE`. Verify it against the release's `SHA256SUMS.txt`:

```powershell
Get-Content .\SHA256SUMS.txt
(Get-FileHash .\sharkpipe-v0.5.0-windows-x86_64.zip -Algorithm SHA256).Hash.ToLower()
```

**Option B — `cargo install`** (builds from git; installs the `sharkpipe` binary into `~/.cargo/bin`):

```powershell
cargo install --git https://github.com/therain2020/sharkpipe sharkpipe-cli
```

**Option C — build from source:**

```powershell
git clone https://github.com/therain2020/sharkpipe
cd sharkpipe
cargo build --release
# binary: target\release\sharkpipe.exe (~2.85 MB)
```

| Platform | Status |
|---|---|
| Windows 10/11 (x86_64; MSVC or GNU toolchain) | tested; prebuilt release binary |
| Linux / macOS | compile-checked only; live-capture backend untested |
| Live capture (`sharkpipe live`) | Windows: needs Npcap (optional) |
| tshark fallback / compat subcommand | needs Wireshark's `tshark` on PATH (optional) |

No runtime dependencies: no Python, no Wireshark, no network access needed for capture analysis. The release workflow builds `sharkpipe-v<TAG>-windows-x86_64.zip` + `SHA256SUMS.txt` on every `v*` tag; CI runs `cargo test --workspace` and `cargo build --release` on `windows-latest`.

## Use with your agent

**MCP server (stdio).** Print a ready-to-paste config containing the absolute path of the executable:

```powershell
.\target\release\sharkpipe.exe mcp --print-config
```

```json
{
  "mcpServers": {
    "sharkpipe": {
      "args": [
        "mcp"
      ],
      "command": "D:\\GitHub\\sharkpipe\\target\\release\\sharkpipe.exe"
    }
  }
}
```

- **Claude Code:** `claude mcp add sharkpipe -- C:\Tools\sharkpipe\sharkpipe.exe mcp`
- **Cursor / VS Code** (`.cursor/mcp.json`, `.vscode/mcp.json` — use your own path):

```json
{
  "mcpServers": {
    "sharkpipe": { "command": "C:\\Tools\\sharkpipe\\sharkpipe.exe", "args": ["mcp"] }
  }
}
```

- **Claude Code skill:** copy `SKILL.md` (also inside the release zip) to `~/.claude/skills/sharkpipe/SKILL.md` — `%USERPROFILE%\.claude\skills\sharkpipe\SKILL.md` on Windows — to enable it for all projects; or to `.claude/skills/sharkpipe/SKILL.md` inside a repo to scope it to that project. The skill tells the agent to call `summary()` first, narrow with `filter`/`select`, drill down with `show`/`follow`/`findings`, and to use `inspect` instead of guessing field names.

On `initialize` the server returns workflow `instructions`; the `eval` tool returns compact text plus `structuredContent` (the Output JSON documented by `inspect("output-schema")`).

## Why not just tshark?

Measured on Windows 11, tshark 5.0.1, v0.5.0 release build, on the synthetic captures checked into this repo. Token estimate = chars / 4 (rough; JSON tokenizes worse in practice). Wall time includes process spawn (average of 3–7 runs per command).

| Concern | tshark / Wireshark | sharkpipe |
|---|---|---|
| Whole-capture overview (`demo.pcapng`, 101 frames) | `-V`: 424,064 chars ≈ 106k tokens | `summary`: 677 chars ≈ 169 tokens — **626× smaller** |
| Whole-capture overview (`bench.pcapng`, 10,050 frames) | `-V`: 42,194,073 chars ≈ 10.5M tokens | `summary`: 454 chars ≈ 114 tokens — **92,938× smaller** |
| Wall time for that overview | ~310 ms (demo), ~2–3 s (bench) | ~16 ms (demo), ~0.34 s (bench) — **~20× faster** on demo |
| Narrow `-T fields` projection ("list DNS queries" on demo) | 160 chars, ~270 ms | 180 chars, ~19 ms — **same size**, ~15× faster |
| Install / runtime | Wireshark install (~100+ MB) + optional Npcap | one 2.85 MB exe, no runtime deps, offline |
| Determinism & evidence | `-V` text varies by version; no byte-range proof | stable ordering, no timestamps; `show(ranges=true, raw=true)` and `findings(evidence=true)` give frame/layer byte ranges + hex |
| Agent self-description | man pages / docs | `inspect` topics (`recipes`, `fields:<proto>`, `limits`, `output-schema`); 4-tool schema 2,368 / 2,800 chars |
| Protocol breadth | 1,700+ dissectors, full edge-case parity | ~40 protocol layers — use `open(path, tshark=true)` or `sharkpipe tshark -r FILE` for the long tail |
| GUI / extensibility | GUI, Lua plugins, DHE suites, all wiretap formats | none of those (see "Not yet") |

**Honest bottom line:** on whole-capture or investigation-class questions sharkpipe is 2–5 orders of magnitude smaller and ~15–20× faster, and its output is structured enough for an agent to cite frame numbers. On a one-off narrow `-T fields` query the two produce the same-size output (sharkpipe still skips the full dissection). If you need a protocol sharkpipe doesn't dissect, use tshark for that question or let sharkpipe bridge to it with `open(path, tshark=true)`. sharkpipe is deliberately a subset of Wireshark, not a drop-in replacement.

## Capabilities (v0.5.0)

Full protocol list: `sharkpipe inspect protocols`; fields per protocol: `sharkpipe inspect fields:<proto>`.

| Area | What works |
|---|---|
| Capture formats | pcap + pcapng read (LE/BE, ns timestamps, multi-section) and pcapng write; export current selection as pcapng slice / stream / JSON / CSV / findings |
| L2–L4 + reassembly | Ethernet, VLAN (stacked), ARP, IPv4, IPv6 (+ extension header chain), TCP, UDP, ICMP, ICMPv6; IPv4/IPv6 fragment reassembly; TCP stream reassembly (retransmit / out-of-order / gaps) + `follow` |
| App protocols | DNS/mDNS (+ DNS over TCP), DHCP, DHCPv6, NTP, HTTP/1.x, HTTP/2 (HPACK + Huffman), WebSocket, MQTT 3.1.1, SMTP, SSH banner, FTP, SIP, RTP, LDAP, Kerberos, SMB2, PostgreSQL, MySQL, Redis RESP, RADIUS, SNMP v1/v2c/v3 (USM header), WireGuard, DTLS, TLS (records, SNI/ALPN/JA3, X.509 certs), QUIC v1/v2, HTTP/3 + QPACK, gRPC + protobuf, CoAP (built-in DDL schema) |
| TLS decryption | SSLKEYLOGFILE for TLS 1.2 AEAD / TLS 1.3 (`--keylog`, `open(keylog=...)`); TLS 1.0–1.2 CBC; RSA key exchange with a PEM private key (`--key`, `open(key=...)`); crypto primitives implemented from scratch (zero crypto dependencies) |
| QUIC / HTTP/3 | QUIC v1/v2 long/short headers, Initial decryption, CRYPTO→TLS ClientHello fields, keylog Handshake/1-RTT, STREAM reassembly (RFC 9001 vectors); HTTP/3 frames + QPACK (99-entry static table, Huffman, dynamic table) |
| SMB2 / databases / Redis | SMB2 (NetBIOS framing, commands, CREATE filename, NEGOTIATE dialect), PostgreSQL, MySQL, Redis RESP — stream-level |
| Display filters | Wireshark dfilter subset: word operators, bitmask (`&`, `\|`, `^`), slices `[i]`/`[a:b]`, `in {80 443 8000..8080}`, `len()/upper()/lower()`, regex `~`, `contains`; Wireshark-compatible field names; unknown field → `did you mean ip.src?`; L2–L4 filter pushdown |
| Custom protocols | JSON schemas / DDL v2 (`if`, `switch`, `length_from`/`count_from`, `enum_map`, `bits`, `block`, `tlv_delta`, `shift`; built-in `schemas/coap.json`); ASN.1 module subset + generic BER decoder (`inspect asn1`) |
| Findings & evidence | 16 deterministic findings (frame-referenced) with byte-level evidence; `show(frame, ranges=true, raw=true)`; `stats()`, `endpoints()`, `timeline()`, `conversations()`, `diff()`, `annotate()`; `tcp.analysis.*`; name/scope/vendor/service resolution |
| Agent surface | MCP server (4 tools, schema 2,368 / 2,800 chars), `eval` with `structuredContent`, progressive `inspect` topics + `recipes`, `tx` checkpoints, `--json` output |
| Live capture & tshark bridge | `sharkpipe live` via Npcap (BPF filter, rotation, ring), `open(tshark=true)` field merge for unknown protocols, `sharkpipe tshark -r FILE` compat subcommand, `tools/tshark_diff.ps1` differential harness |

**Not yet:** GUI, 200+ wiretap formats, full dissector parity (1,700+ protocols), Lua plugins, DHE cipher suites, gRPC gzip-compressed bodies, QUIC 0-RTT / key update.
**Roadmap:** `sharkpipe-wasm` (browser/node analysis), gRPC gzip bodies, QUIC key update, HTTP/2 header-compression encoder for synthetic fixtures, Linux/macOS live-capture runtime testing.

Uncovered protocols fall through to a `data` layer with an expert note; `open(path, tshark=true)` can annotate those frames using `tshark` when it is installed. Custom binary protocols can be taught at runtime with a JSON schema (`sharkpipe inspect schema`, `sharkpipe inspect ddl`).

## The AI-facing surface

### 4 MCP tools, hard token budget

`eval`, `inspect`, `tx`, `export` — total serialized tool schema is asserted to stay **2,368 / 2,800 chars** (≈ 600 tokens), enforced by a test. Protocol field knowledge (hundreds of fields) never enters the prompt: the `eval` description carries only the compact pipe grammar, and `inspect(topic)` discloses everything else on demand — the same *progressive disclosure* pattern used by [Sculta/Forma](https://github.com/wrong-nebula/forma) for its geometry domain topics.

| Tool | Arguments | Purpose |
|---|---|---|
| `eval` | `script`, `strict?` | Run a pipe script; returns compact text plus `structuredContent` (Output JSON: `{command, text, data}`; multi-statement → `{command: "multi", data: {outputs: [...]}}`) |
| `inspect` | `topic?` | `topics`, `recipes`, `dsl`, `filter-syntax`, `gbnf`, `protocols`, `fields:<proto>`, `protocol:<proto>`, `stats`, `names`, `schema`, `ddl`, `asn1`, `evidence`, `output-schema`, `limits` |
| `tx` | `action`, `name?` | Session snapshots: `checkpoint` / `rollback` / `undo` / `reset` |
| `export` | `format`, `path?`, `stream?`, `fields?`, `mode?`, `limit?` | `pcapng` slice of current selection · `stream` · `json` · `csv` · `findings` |

### Pipe DSL

```
script := stmt ( ("|" | newline | ";") stmt )*
stmt   := name( arg, ... )        # arg := value | key = value
```

Statements may be chained with `|`, `;` or newlines; CLI `eval` prints every statement's output in order (MCP `eval` returns the same texts sequentially in `content` and all Outputs in `structuredContent`).

| Command | Meaning |
|---|---|
| `open(path, max_frames?, keylog?, tshark?, key?, resolve?, schema?)` | Read + dissect capture; resets selection. `keylog` = SSLKEYLOGFILE path (env `SSLKEYLOGFILE` fallback), `key` = PEM RSA private key for RSA key exchange, `resolve=true` enables online reverse DNS, `schema` = JSON protocol schema path, `tshark=true` enables the tshark fallback for unknown protocols |
| `summary()` | One-screen conclusion: frames, bytes, duration, protocols, findings (text lists up to 8 findings inline) |
| `protocols()` | Protocol hierarchy table |
| `conversations(limit?)` | Flow list (stream, proto, client, server, packets, bytes, duration) |
| `stats(limit?)` | Per-flow metrics: bytes in/out, retransmissions, dup ACKs, zero windows, RTT |
| `endpoints(limit?)` | Endpoint stats (addr:port, packets, bytes, tx/rx) |
| `timeline(bucket = 1.0, limit?)` | Bytes/frames per time bucket |
| `define(schema = "<json or path>")` | Register a JSON protocol schema for unknown payloads (applies on `open` and re-annotates an open capture) |
| `filter("dfilter")` | Apply a Wireshark-style display filter; sets the selection |
| `select(f1, f2, ..., limit?)` | Project fields of the selection (`frame` → frame.number, `info` → Info column); unknown fields error with a did-you-mean suggestion |
| `limit(n)` | Truncate selection |
| `show(frame = 42, ranges?, raw?, limit?)` | Full field tree of one frame; `ranges=true` adds layer byte ranges, `raw=true` adds hex+ASCII dump |
| `follow(stream = 5, mode = "ascii", limit = 4096)` | Reassembled stream content (`ascii` / `hex` / `raw`) |
| `findings(severity?, limit?, evidence?)` | Deterministic findings with frame numbers; `evidence=true` adds layer byte ranges + hex evidence |
| `annotate(frame, note)` | Session annotation (participates in `tx` snapshots) |
| `export(format, path, stream?, fields?, mode?, limit?)` | Write files |
| `diff(path)` | Compare summary/findings against another capture |

Examples (all run against the checked-in `demo.pcapng`):

```
open("demo.pcapng") | summary()
open("demo.pcapng") | filter("dns.flags.response == 0") | select(frame, dns.qry.name)
open("demo.pcapng") | findings(severity = "medium", evidence = true)
open("demo.pcapng") | follow(stream = 0, mode = "ascii", limit = 4096)
open("demo.pcapng") | stats()
open("demo.pcapng") | endpoints(limit = 20)
open("demo.pcapng") | timeline(bucket = 0.1)
open("demo.pcapng") | filter("dns.flags.response == 0") | export(format = "csv", path = "out.csv", fields = [frame.number, dns.qry.name])
```

`sharkpipe inspect recipes` prints 10 complete analysis scripts (DNS inventory, TLS SNI/JA3, HTTP credentials, retransmission hotspots, conversation reassembly, TLS decryption, timeline, custom protocol, `diff()`, audit with evidence).

### Display filter (`dfilter`, Wireshark-compatible)

`&&`/`and`, `||`/`or`, `!`/`not`, parentheses, `==`, `!=`, `<`, `>`, `<=`, `>=`, word operators `eq`, `ne`, `lt`, `gt`, `le`, `ge`, `contains`, `matches`/`~` (regex, case-insensitive by default), `in {80 443 8000..8080}`, bitmask `tcp.flags & 0x02`, slices `field[0]` / `field[a:b]`, functions `len()`, `upper()`, `lower()`, string escapes/hex literals, bare protocol presence (`tls`, `tcp`), bare field existence (`http.host`), IP normalization (`fe80::1` == `fe80:0:0:0:0:0:0:1`), case-insensitive MACs, multi-valued fields (`==` any, `!=` none). Unknown fields produce suggestions (`did you mean ip.src?`). More: `sharkpipe inspect filter-syntax`.

Field names are Wireshark-compatible (`ip.src`, `tcp.flags.syn`, `dns.qry.name`, `tls.handshake.extensions_server_name`, `http.request.method`, `dhcp.option.dhcp`, `tcp.analysis.retransmission`, `quic.version`, `http3.frame_type`, `smb2.filename`, `grpc.message`, …). Full list: `sharkpipe inspect protocols` / `inspect fields:<proto>`; source of truth: `crates/sharkpipe-core/src/catalog.rs`.

### CLI quick reference

`sharkpipe` below = the installed binary (or `.\target\release\sharkpipe.exe` from a clone; the same subcommands work on `--keylog` / `--key`).

```powershell
sharkpipe summary demo.pcapng                 # one-screen summary + findings
sharkpipe summary --json demo.pcapng          # structured JSON (--json is a subcommand flag)
sharkpipe list demo.pcapng --filter "dns" --fields "frame,dns.qry.name" --limit 10
sharkpipe inspect recipes                     # all inspect topics: sharkpipe inspect
sharkpipe mcp --print-config                  # ready-to-paste MCP client config
sharkpipe tshark -r demo.pcapng -Y "dns || tls" -T fields -e frame.number -e ip.src -e dns.qry.name -c 10
```

`--keylog keys.log` and `--key server.pem` are global flags (also available on `eval`, `summary`, `list`, `tshark`, `live`) for TLS decryption; they need your own keylog file or RSA private key and are not exercised by the quickstart.

## Design invariants (the "gate")

Every dissection must satisfy `DissectionInvariants`:

1. `frame_numbers_contiguous` — frames numbered 1..N
2. `bytes_accounted` — every frame fully consumed
3. `caplen_le_origlen`
4. `layer_ranges_contiguous` — layer byte ranges tile `[0, frame_len)` with no gaps/overlaps
5. `reassembly_coverage` — informational report of stream gaps

`eval --strict` / `Session::eval(script, true)` refuses to proceed when the gate fails. Outputs are deterministic (stable ordering, no timestamps): same input → byte-identical output.

## Findings (deterministic, frame-referenced)

`tcp_retransmission`, `tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`, `tls_no_sni`, `http_cleartext`, `http_basic_auth`, `smtp_cleartext`, `mqtt_cleartext`, `icmp_unreachable`, `checksum_bad`, `truncated_capture`, `tcp_dup_ack`, `tcp_zero_window`, `tcp_out_of_order` — each carries severity, frames, and a one-line detail; `findings(evidence=true)` adds byte-level evidence (frame, layer, `[start..end)` range, hex + ASCII snippet).

## Testing & benchmarks

```powershell
cargo test --workspace
# differential parity against tshark (Wireshark installed; self-skips otherwise)
.\tools\tshark_diff.ps1
# deterministic fixture + timing
cargo run --release --example gen_fixture -- demo.pcapng 4        # 4 cycles = 101 frames = the checked-in demo.pcapng
cargo run --release --example gen_fixture -- bench\bench.pcapng --frames 100000
Measure-Command { .\target\release\sharkpipe.exe summary bench\bench.pcapng }
```

`gen_fixture` emits 25 frames per cycle (26 every 10th cycle with the TCP RST); `--frames N` targets ~N frames via `ceil(N / 25)` cycles. Rebuilding the checked-in demo: `cargo run --example gen_fixture -- demo.pcapng 4`.

**562 tests** pass (2 ignored: live capture without Npcap, real tshark runs). Test suites cover: dissector unit tests (synthetic frames, every path asserted against the invariants); QUIC (RFC 9001 Appendix A vectors) + HTTP/3/QPACK (RFC 9204 B.1–B.5 vectors); TLS 1.2/1.3 + TLS 1.0/1.1/1.2 CBC / RSA key exchange end-to-end decryption; X.509 certificates; HTTP/2 (HPACK/Huffman RFC 7541 vectors); WebSocket/MQTT/SMTP/DNS-over-TCP/FTP/SIP/RTP/DHCPv6/LDAP/Kerberos/SMB2/PostgreSQL/MySQL/Redis/gRPC stream tests; DDL v2 schema tests (`coap.json` end-to-end); ASN.1 subset parser + LDAP/SNMPv3; SNMP/RADIUS/DTLS (incl. handshake fragment reassembly)/WireGuard; crypto primitive vector tests (FIPS 180-4 / RFC 1321 / RFC 2202 / RFC 4231 / RFC 5869 / RFC 8439 / NIST GCM / NIST CBC / RFC 8448); name resolution; `tcp.analysis`; dfilter parity; perf/prefilter/parallel tests; DSL/session/UX tests; export roundtrips; CLI subprocess tests + `tshark` compat subcommand tests; MCP in-process tests + schema-budget test (≤ 2800 chars); `tshark` bridge (mock EK parsing) + live capture tests (self-skip when tshark/Npcap absent); deterministic mutation fuzz tests (fixed seed, no panics); tshark differential harness (`SHARKPIPE_DIFF=1`). CI runs `cargo test --workspace` and `cargo build --release` on `windows-latest`.

Reference numbers on the development machine (release build, Windows 11, tshark 5.0.1): binary 2,853,888 bytes (~2.85 MB); MCP tool schema 2,368 / 2,800 chars; `summary demo.pcapng` 677 chars in ~16 ms; `summary bench\bench.pcapng` (10,050 frames) 454 chars in ~0.34 s; `summary bench\bench100k.pcapng` (100,500 frames, 12.7 MB) ~3.8 s; `tshark -r bench\bench.pcapng -V` 42,194,073 chars vs 454 chars for sharkpipe summary.

## License

MIT. Independent from-scratch implementation — no Wireshark code or test corpus is included. Field names follow Wireshark's public documentation for compatibility. See [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md).
