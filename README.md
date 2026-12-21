# sharkpipe — AI-native headless packet analyzer for agents (pure-Rust Wireshark subset)

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/therain2020/sharkpipe/actions/workflows/ci.yml/badge.svg)](https://github.com/therain2020/sharkpipe/actions/workflows/ci.yml)
[![Release](https://github.com/therain2020/sharkpipe/actions/workflows/release.yml/badge.svg)](https://github.com/therain2020/sharkpipe/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/@sharkpipe/cli?logo=npm)](https://www.npmjs.com/package/@sharkpipe/cli)
[![▶ Try it in your browser](https://img.shields.io/badge/%E2%96%B6%20Try%20it%20in%20your%20browser-playground-0969da)](https://therain2020.github.io/sharkpipe/)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-therain2020-sharkpipe-8cfad619/badge.svg)](https://www.tensorblock.co/mcp/servers/github-therain2020-sharkpipe-8cfad619)

**AI-native, headless packet analyzer — a pure-Rust subset rewrite of Wireshark built for agents.** One self-contained binary, 4 MCP tools, Wireshark-compatible display filters and field names, deterministic findings with byte-level evidence, and a token budget you can actually enforce.

**v0.6.0:** try it in your browser (wasm, nothing uploaded), install with `npx @sharkpipe/cli mcp`, gate CI with SARIF + exit codes, cap agent output with `--max-tokens` / `budget(n)`, and decode more of the wire (gRPC gzip bodies, QUIC 0-RTT and key updates).

**The pain it removes:** an agent asking "what's in this capture?" shouldn't have to read a `tshark -V` dump. Measured on Windows 11 with tshark 5.0.1 and the v0.5.0 release build (token estimate = chars / 4, same heuristic for both; still representative — see [Testing & benchmarks](#testing--benchmarks)):
- 101-frame `demo.pcapng` (12.9 KB): `tshark -r demo.pcapng -V` → **424,064 chars ≈ 106k tokens**, ~310 ms; `sharkpipe summary demo.pcapng` → **677 chars ≈ 169 tokens** (626× smaller), ~16 ms (~20× faster).
- 10,050-frame `bench/bench.pcapng` (1.27 MB): `tshark -V` → **42,194,073 chars ≈ 10.5M tokens**; `sharkpipe summary` → **454 chars ≈ 114 tokens** (92,938× smaller).

## Try it in 30 seconds

**1 — Browser playground.** Open <https://therain2020.github.io/sharkpipe/> — drop any `.pcap` / `.pcapng` file (or click **Try demo.pcapng**). The analyzer is WebAssembly running in your tab; **nothing is uploaded**. Write a pipe script or pick a preset (Summary, DNS inventory, TLS SNI + JA3, HTTP credentials, Findings + evidence, Timeline, Endpoints, Conversations).

**2 — CLI.** No clone, no toolchain:

```bash
npx @sharkpipe/cli summary demo.pcapng      # demo.pcapng is in this repo (or pass your own capture)
```

Or install once (`npm i -g @sharkpipe/cli`), unzip a prebuilt release archive, or build from source:

```powershell
cargo build --release

# 1. What's in the capture? One screen — including the findings.
.\target\release\sharkpipe.exe summary demo.pcapng
```

Real output (verbatim, `demo.pcapng`):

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

Real output, verbatim:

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

**3 — MCP server.** One command, no install:

```bash
npx @sharkpipe/cli mcp
```

Or point any MCP client at the package:

```json
{
  "mcpServers": {
    "sharkpipe": {
      "command": "npx",
      "args": ["-y", "@sharkpipe/cli", "mcp"]
    }
  }
}
```

With a local binary, `sharkpipe mcp --print-config` prints the same block with the absolute executable path.

Next steps: `sharkpipe inspect` lists the doc topics, `sharkpipe inspect recipes` has 10 ready-made analysis scripts, `sharkpipe inspect limits` documents every cap including the token budget.

## Install

| Channel | Command / asset | Status |
|---|---|---|
| npm | `npx @sharkpipe/cli …` or `npm i -g @sharkpipe/cli` (platform binaries `@sharkpipe/{win32-x64,linux-x64,darwin-x64,darwin-arm64}` as optional dependencies) | automated by `npm-publish.yml` on release (skips without the `NPM_TOKEN` secret; one-time npm org/token setup in [docs/PUBLISHING.md](docs/PUBLISHING.md)); local shim smoke test in `npm/scripts/smoke.mjs` — details in [docs/npm.md](docs/npm.md) |
| Prebuilt release archives | `sharkpipe-v0.6.0-windows-x86_64.zip`, `sharkpipe-v0.6.0-linux-x86_64.tar.gz`, `sharkpipe-v0.6.0-linux-x86_64-musl.tar.gz` (experimental), `sharkpipe-v0.6.0-macos-x86_64.tar.gz`, `sharkpipe-v0.6.0-macos-arm64.tar.gz` + aggregated `SHA256SUMS.txt` on the [latest release](https://github.com/therain2020/sharkpipe/releases/latest) | built by `release.yml` on every `v*` tag |
| GitHub Action | `uses: therain2020/sharkpipe@v0.6.0` ([action.yml](action.yml)) | Linux runners; downloads + checksum-verifies the release tarball |
| `cargo install` | `cargo install --git https://github.com/therain2020/sharkpipe sharkpipe-cli` | builds from git into `~/.cargo/bin` |
| Scoop | manifest template `packaging/scoop/sharkpipe.json` | **template** — rendered by `tools/gen-packaging.mjs`; not yet in a bucket (manual submission, [docs/PUBLISHING.md](docs/PUBLISHING.md)) |
| winget | manifest templates `packaging/winget/*.yaml` | **template** — not yet in `microsoft/winget-pkgs` (manual submission) |
| Homebrew | formula template `packaging/brew/sharkpipe.rb` | **template** — not yet in a tap (manual submission) |
| Build from source | `git clone … && cargo build --release` → `target\release\sharkpipe.exe` | ~2.9 MB release binary (2,853,888 bytes on the v0.5.0 build) |

**Verify a release archive** against `SHA256SUMS.txt`:

```powershell
Get-Content .\SHA256SUMS.txt
(Get-FileHash .\sharkpipe-v0.6.0-windows-x86_64.zip -Algorithm SHA256).Hash.ToLower()
```

The Windows zip has a nested top-level folder (`sharkpipe-v0.6.0-windows-x86_64/`) containing `sharkpipe.exe`, `README.md`, `SKILL.md`, `LICENSE`; Linux/macOS tarballs are flat (`sharkpipe`, `LICENSE`, `README.md`, `SKILL.md`).

| Platform | Status |
|---|---|
| Windows 10/11 x86_64 | tested; prebuilt zip; live capture via Npcap (optional) |
| Linux x86_64 | CI-tested (`cargo test`, release build, loopback live-capture smoke that self-skips); glibc tarball; static musl tarball is **experimental** |
| macOS x86_64 / arm64 | CI-tested (`cargo test`, release build); prebuilt tarballs; live-capture runtime untested |
| Browser (wasm32) | playground; no filesystem, no live capture, no online reverse DNS |
| tshark fallback / compat subcommand | needs Wireshark's `tshark` on PATH (optional) |

No runtime dependencies: no Python, no Wireshark, no network access needed for capture analysis. `ci.yml` runs `cargo test --workspace` and a release build on `windows-latest`, `ubuntu-latest`, `macos-latest`, plus a wasm build + Node smoke job.

## Use with your agent

**MCP server (stdio).** Tools: `eval`, `inspect`, `tx`, `export` (schema 2,368 / 2,800 chars). On `initialize` the server returns workflow `instructions`; `eval` returns compact text plus `structuredContent` (the Output JSON documented by `inspect("output-schema")`).

- **Claude Code:** `claude mcp add sharkpipe -- npx -y @sharkpipe/cli mcp` (or with a local binary: `claude mcp add sharkpipe -- C:\Tools\sharkpipe\sharkpipe.exe mcp`)
- **Cursor / VS Code** (`.cursor/mcp.json`, `.vscode/mcp.json`): the `npx` block under [Try it in 30 seconds](#try-it-in-30-seconds), or a local path:

```json
{
  "mcpServers": {
    "sharkpipe": { "command": "C:\\Tools\\sharkpipe\\sharkpipe.exe", "args": ["mcp"] }
  }
}
```

- **Print config:** `sharkpipe mcp --print-config` prints a ready-to-paste `mcpServers` block for the current executable.
- **Claude Code skill:** copy `SKILL.md` (also inside every release archive) to `~/.claude/skills/sharkpipe/SKILL.md` — `%USERPROFILE%\.claude\skills\sharkpipe\SKILL.md` on Windows — to enable it for all projects; or to `.claude/skills/sharkpipe/SKILL.md` inside a repo to scope it to that project. The skill tells the agent to call `summary()` first, narrow with `filter`/`select`, drill down with `show`/`follow`/`findings`, use `inspect` instead of guessing field names, and set `budget(n)` when responses risk blowing context.

**Token budget over MCP.** The 4-tool schema does not change: a session budget is set with the DSL statement `budget(n)` (or cleared with `budget()`). When a statement's text is truncated, the MCP `eval` text carries the marker and `structuredContent` gains `"truncated": true` on the statement's `data` (single statement: `data.truncated`; multi-statement: `data.outputs[i].data.truncated`). The structured `data` itself is never truncated.

## CI gate: fail builds on findings

`sharkpipe summary FILE` doubles as a gate. Exit codes: **0** no gate hit (or no gate given), **2** at least one finding matched, **1** configuration/usage error (bad flag, unknown category, unreadable capture). The requested output is always printed before the exit code is applied.

```bash
# Fail if any medium-or-higher finding is present
sharkpipe summary capture.pcapng --fail-on-severity medium

# Fail on specific categories, JSON output
sharkpipe summary capture.pcapng --format json --fail-on tcp_zero_window,http_basic_auth

# Emit SARIF 2.1.0 for code scanning (no gate -> always exit 0)
sharkpipe summary capture.pcapng --format sarif > sharkpipe.sarif

# SARIF plus a gate
sharkpipe summary capture.pcapng --format sarif --fail-on-severity low > sharkpipe.sarif
```

- `--format text|json|sarif`; `--fail-on-severity info|low|medium|high` (`high` is reserved — no rule emits it today); `--fail-on cat[,cat]` over the 16 finding categories.
- SARIF 2.1.0: 16 rules (one per category), `results[].level` = `high`→`error`, `medium`→`warning`, `low`/`info`→`note`, `locations[0].physicalLocation.artifactLocation.uri` = the `FILE` argument, `properties` = `{severity, frames}`. Deterministic — no timestamps, stable order.

In GitHub Actions, the repo-root composite action downloads the Linux release tarball, verifies it against `SHA256SUMS.txt`, runs the gate, and writes the SARIF report:

```yaml
permissions:
  contents: read
  security-events: write   # required by upload-sarif

steps:
  - uses: actions/checkout@v4

  - name: sharkpipe CI gate
    id: sharkpipe
    uses: therain2020/sharkpipe@v0.6.0
    with:
      path: tests/captures/demo.pcapng
      fail-on-severity: medium          # or: fail-on: tcp_zero_window,http_basic_auth
      sarif-file: sharkpipe.sarif

  - name: Upload SARIF to code scanning
    if: always() && hashFiles('sharkpipe.sarif') != ''
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.sharkpipe.outputs.sarif-file }}
```

YAML for the whole workflow, option semantics and a SARIF sample: [docs/ci.md](docs/ci.md).

## Token budget: enforce the promise

The README numbers are measurements; `--max-tokens` turns them into a contract. Token estimate = `ceil(chars / 4)` (characters, not bytes).

```powershell
# Hard cap the text of summary / list / eval / inspect
sharkpipe --max-tokens 120 summary bench\bench.pcapng
```

```text
# Same cap from inside a script — session-level, so it also works over MCP (no schema change)
open("bench/bench.pcapng") | budget(120) | summary()
```

If the text does not fit, sharkpipe keeps the largest character prefix (cut on char boundaries — CJK/emoji safe) plus a fixed marker and still estimates ≤ N:

```text
...the kept prefix of the text...
[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]
```

(X = characters kept, Y = original character count.)

- `--max-tokens N` applies to the **text** output of `summary`, `list`, `eval`, `inspect`; `--json` structured data and `structuredContent.data` are **never** truncated.
- `budget(n)` sets the session budget for subsequent statement text (`budget()` clears it; `budget(n)`'s own confirmation uses the previous budget). Where a statement's data is a JSON object, `data.truncated = true` is added when its text was cut. `budget(0)` or negative is an argument error. `open`/`filter`/`limit`/`annotate`/`define`/`budget` are undoable via `tx`.
- If the budget is too small to fit even the marker, the CLI exits 1 with `token budget too small: …`.
- Full semantics: `sharkpipe inspect limits`.

## Runs in your browser (wasm)

The playground at <https://therain2020.github.io/sharkpipe/> is the same dissector engine compiled to WebAssembly — a single static page (plus `sharkpipe_wasm.wasm`, `sharkpipe.mjs`, `demo.pcapng`), no CDN, no web fonts, no analytics, no third-party requests (CI asserts this).

- Backing crate: `crates/sharkpipe-wasm` — bare C ABI (`sharkpipe_alloc`, `sharkpipe_free`, `sharkpipe_eval`, `sharkpipe_version`) returning a JSON envelope `{ok, text, data, error}`; the `eval` script runs the full Pipe DSL against capture bytes.
- JS glue: `crates/sharkpipe-wasm/js/sharkpipe.mjs` (ES module, zero deps, browsers and Node 18+):

```js
import { loadSharkpipe } from './sharkpipe.mjs';
const sharkpipe = await loadSharkpipe('./sharkpipe_wasm.wasm');   // URL, Response, or bytes
const { ok, text, data, error } = sharkpipe.eval(captureBytes, 'summary()');
```

- Build: `cargo build --release -p sharkpipe-wasm --target wasm32-unknown-unknown --config "profile.release.opt-level='z'"` → **~1.33 MiB** (1.45 MiB at the default release opt-level; CI asserts < 1.5 MiB). No wasm-bindgen / wasm-pack; only `rustup target add wasm32-unknown-unknown`.
- Smoke test: `node crates/sharkpipe-wasm/js/smoke.mjs target/wasm32-unknown-unknown/release/sharkpipe_wasm.wasm demo.pcapng` (CI runs it).
- Limits on wasm: there is no filesystem and no sockets — the capture is passed as bytes (no `open(path)`), file-path options (`keylog`/`key`/`schema` paths) are rejected, and `resolve=true` (online reverse DNS) reports an explicit error.

## Why not just tshark?

Measured on Windows 11, tshark 5.0.1, v0.5.0 release build, on the synthetic captures checked into this repo. Token estimate = chars / 4 (rough; JSON tokenizes worse in practice). Wall time includes process spawn (average of 3–7 runs per command).

| Concern | tshark / Wireshark | sharkpipe |
|---|---|---|
| Whole-capture overview (`demo.pcapng`, 101 frames) | `-V`: 424,064 chars ≈ 106k tokens | `summary`: 677 chars ≈ 169 tokens — **626× smaller** |
| Whole-capture overview (`bench.pcapng`, 10,050 frames) | `-V`: 42,194,073 chars ≈ 10.5M tokens | `summary`: 454 chars ≈ 114 tokens — **92,938× smaller** |
| Wall time for that overview | ~310 ms (demo), ~2–3 s (bench) | ~16 ms (demo), ~0.34 s (bench) — **~20× faster** on demo |
| Narrow `-T fields` projection ("list DNS queries" on demo) | 160 chars, ~270 ms | 180 chars, ~19 ms — **same size**, ~15× faster |
| Install / runtime | Wireshark install (~100+ MB) + optional Npcap | one ~2.9 MB binary, no runtime deps, offline; also `npx @sharkpipe/cli` or the wasm playground |
| Token budget | none built in — you filter `-T fields` by hand | `--max-tokens N` / DSL `budget(n)`: deterministic truncation with a marker, enforced in CLI and MCP |
| Determinism & evidence | `-V` text varies by version; no byte-range proof | stable ordering, no timestamps; `show(ranges=true, raw=true)` and `findings(evidence=true)` give frame/layer byte ranges + hex |
| Agent self-description | man pages / docs | `inspect` topics (`recipes`, `fields:<proto>`, `limits`, `output-schema`); 4-tool schema 2,368 / 2,800 chars |
| CI gate | pipe `-T fields` yourself | `summary --format sarif` + `--fail-on-severity` / `--fail-on`, exit codes 0/2/1, composite GitHub Action |
| Protocol breadth | 1,700+ dissectors, full edge-case parity | ~40 protocol layers — use `open(path, tshark=true)` or `sharkpipe tshark -r FILE` for the long tail |
| GUI / extensibility | GUI, Lua plugins, DHE suites, all wiretap formats | none of those (see "Not yet") |

**Honest bottom line:** on whole-capture or investigation-class questions sharkpipe is 2–5 orders of magnitude smaller and ~15–20× faster, and its output is structured enough for an agent to cite frame numbers. On a one-off narrow `-T fields` query the two produce the same-size output (sharkpipe still skips the full dissection). If you need a protocol sharkpipe doesn't dissect, use tshark for that question or let sharkpipe bridge to it with `open(path, tshark=true)`. sharkpipe is deliberately a subset of Wireshark, not a drop-in replacement.

## Compared with wrapper-style Wireshark MCP servers

Several popular MCP servers wrap the Wireshark toolchain — e.g. [bx33661/Wireshark-MCP](https://github.com/bx33661/Wireshark-MCP) (Python, wraps `tshark` and the Wireshark suite) and [tuliperis/SharkMCP](https://github.com/tuliperis/SharkMCP) (Node, wraps `tshark`). They are good options when Wireshark is already installed and you want its full dissector coverage. The differences that matter for an agent workflow (facts from each project's README and this repo's CI, 2026-12-19):

| Dimension | sharkpipe | Wireshark-MCP (bx33661) | SharkMCP (tuliperis) |
|---|---|---|---|
| Prerequisites | none — `npx @sharkpipe/cli mcp` or one binary | Python ≥ 3.10 + Wireshark/`tshark` installed | Node.js ≥ 18 + Wireshark/`tshark` installed |
| Install footprint | one ~2.9 MB binary, no Python, no Wireshark | Python package + a Wireshark install (~100+ MB) | repo + npm deps + a Wireshark install (~100+ MB) |
| Offline capture analysis | yes — pure Rust, no subprocess, no network | local, but every query spawns `tshark` | local, but every query spawns `tshark` |
| Token efficiency | `summary()` is 677 chars on the 101-frame demo; `--max-tokens` / `budget(n)` enforce a deterministic cap | tshark-derived results; per-tool result caps and projections (see its README for current limits) | tshark-derived results; its README advises scoping display filters to avoid overloading the context |
| Determinism & citation | stable, timestamp-free output; findings cite 1-based frame numbers with byte ranges + hex | tool-specific; findings carry evidence anchors and a native `tshark` command to re-check | `tshark` output, whose text varies by Wireshark version |
| Browser / wasm playground | <https://therain2020.github.io/sharkpipe/> (drop a pcap, nothing uploaded) | — (needs a local Python + Wireshark install) | — (needs a local Node + Wireshark install) |
| Protocol breadth | ~40 layers, plus `open(tshark=true)` bridge | full Wireshark/tshark coverage | full Wireshark/tshark coverage |

**Honest bottom line:** if you already run Wireshark and want its complete dissector set or its extra analysis tools behind MCP, a wrapper server is a reasonable choice. sharkpipe is for the cases those don't cover: a zero-install first look (browser), an agent that must stay inside a fixed token budget, deterministic output you can cite and diff, and a CI gate that fails a build with SARIF.

**Other tools in this space** (checked 2026-12-20): [weirdmachine64/SharkMCP](https://github.com/weirdmachine64/SharkMCP) (Python, wraps `sharkd`), [inovacc/sharkline](https://github.com/inovacc/sharkline) (Go, wraps the Wireshark CLI tools), [aws-samples/sample-pcap-analyzer-mcp](https://github.com/aws-samples/sample-pcap-analyzer-mcp) (AWS sample, wraps `tshark`); non-MCP alternatives: `tshark` itself (`-V`, `-T fields`, `-z`), [termshark](https://github.com/gcla/termshark) and [Babyshark](https://github.com/vignesh07/babyshark) (terminal UIs for pcaps), Arkime, Zeek, Scapy, dpkt, gopacket. One caution with wrapper servers: they are only as safe as the tools they call — Wireshark-MCP ≤ 1.1.5 had CVE-2026-43901 / GHSA-3r68-x3xc-rxpg, where a crafted pcap could steer the agent into writing a file outside the capture directory when `WIRESHARK_MCP_ALLOWED_DIRS` was unset (fixed in 1.1.6; 3.0 fails closed) — if you run it, upgrade and set that variable.

## Capabilities (v0.6.0)

Full protocol list: `sharkpipe inspect protocols`; fields per protocol: `sharkpipe inspect fields:<proto>`.

| Area | What works |
|---|---|
| Capture formats | pcap + pcapng read (LE/BE, ns timestamps, multi-section) and pcapng write; export current selection as pcapng slice / stream / JSON / CSV / findings |
| L2–L4 + reassembly | Ethernet, VLAN (stacked), ARP, IPv4, IPv6 (+ extension header chain), TCP, UDP, ICMP, ICMPv6; IPv4/IPv6 fragment reassembly; TCP stream reassembly (retransmit / out-of-order / gaps) + `follow` |
| App protocols | DNS/mDNS (+ DNS over TCP), DHCP, DHCPv6, NTP, HTTP/1.x, HTTP/2 (HPACK + Huffman), WebSocket, MQTT 3.1.1, SMTP, SSH banner, FTP, SIP, RTP, LDAP, Kerberos, SMB2, PostgreSQL, MySQL, Redis RESP, RADIUS, SNMP v1/v2c/v3 (USM header), WireGuard, DTLS, TLS (records, SNI/ALPN/JA3, X.509 certs), QUIC v1/v2, HTTP/3 + QPACK, gRPC + protobuf (incl. **gzip-compressed messages**), CoAP (built-in DDL schema) |
| TLS decryption | SSLKEYLOGFILE for TLS 1.2 AEAD / TLS 1.3 (`--keylog`, `open(keylog=...)`); TLS 1.0–1.2 CBC; RSA key exchange with a PEM private key (`--key`, `open(key=...)`); crypto primitives implemented from scratch (zero crypto dependencies) |
| QUIC / HTTP/3 | QUIC v1/v2 long/short headers, Initial decryption, CRYPTO→TLS ClientHello fields, keylog Handshake/1-RTT, **0-RTT** (`CLIENT_EARLY_TRAFFIC_SECRET`), **RFC 9001 §6 key update** (Key Phase bit, next-generation secrets, `quic ku`), STREAM reassembly (RFC 9001 vectors); HTTP/3 frames + QPACK (99-entry static table, Huffman, dynamic table) |
| gRPC | gRPC over HTTP/2 + schema-less protobuf; `grpc-encoding: gzip` bodies inflated by a zero-dependency DEFLATE/zlib/gzip decoder then decoded as protobuf; `grpc.encoding` field; gRPC message framing/status |
| SMB2 / databases / Redis | SMB2 (NetBIOS framing, commands, CREATE filename, NEGOTIATE dialect), PostgreSQL, MySQL, Redis RESP — stream-level |
| Display filters | Wireshark dfilter subset: word operators, bitmask (`&`, `\|`, `^`), slices `[i]`/`[a:b]`, `in {80 443 8000..8080}`, `len()/upper()/lower()`, regex `~`, `contains`; Wireshark-compatible field names; unknown field → `did you mean ip.src?`; L2–L4 filter pushdown |
| Custom protocols | JSON schemas / DDL v2 (`if`, `switch`, `length_from`/`count_from`, `enum_map`, `bits`, `block`, `tlv_delta`, `shift`; built-in `schemas/coap.json`); ASN.1 module subset + generic BER decoder (`inspect asn1`) |
| Findings & evidence | 16 deterministic findings (frame-referenced) with byte-level evidence; `show(frame, ranges=true, raw=true)`; `stats()`, `endpoints()`, `timeline()`, `conversations()`, `diff()`, `annotate()`; `tcp.analysis.*`; name/scope/vendor/service resolution |
| Agent surface | MCP server (4 tools, schema 2,368 / 2,800 chars), `eval` with `structuredContent`, progressive `inspect` topics + `recipes`, `tx` checkpoints, `--json` output, **token budget** (`--max-tokens N`, DSL `budget(n)`) |
| CI gate | `summary --format text\|json\|sarif`, `--fail-on-severity`, `--fail-on`, exit codes 0/2/1, SARIF 2.1.0 (16 rules), composite GitHub Action `action.yml` |
| Browser (wasm) | `sharkpipe-wasm` crate (C ABI + ES-module glue), playground <https://therain2020.github.io/sharkpipe/> — drag & drop any pcap/pcapng, processed in-tab; ~1.33 MiB wasm |
| Distribution | `@sharkpipe/cli` on npm (platform packages for win32-x64, linux-x64, darwin-x64, darwin-arm64), 5 release archives + `SHA256SUMS.txt`, `cargo install`, Scoop/winget/Homebrew manifest templates in `packaging/` |
| Live capture & tshark bridge | `sharkpipe live` via Npcap (BPF filter, rotation, ring), `open(tshark=true)` field merge for unknown protocols, `sharkpipe tshark -r FILE` compat subcommand, `tools/tshark_diff.ps1` differential harness |

**Not yet:** GUI, 200+ wiretap formats, full dissector parity (1,700+ protocols), Lua plugins, DHE cipher suites. (gRPC gzip-compressed bodies and QUIC 0-RTT / key update landed in 0.6.0.)
**Roadmap:** HTTP/2 header-compression encoder for synthetic fixtures, Linux/macOS live-capture runtime testing, publishing the Scoop / winget / Homebrew / MCP-registry manifests (templates and `server.json` are in the repo; submission is manual per [docs/PUBLISHING.md](docs/PUBLISHING.md)).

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
| `budget(n)` / `budget()` | Set (or clear) the session token budget for subsequent statement text (chars/4 heuristic; deterministic truncation marker) |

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
open("demo.pcapng") | budget(120) | summary()
```

`sharkpipe inspect recipes` prints 10 complete analysis scripts (DNS inventory, TLS SNI/JA3, HTTP credentials, retransmission hotspots, conversation reassembly, TLS decryption, timeline, custom protocol, `diff()`, audit with evidence).

### Display filter (`dfilter`, Wireshark-compatible)

`&&`/`and`, `||`/`or`, `!`/`not`, parentheses, `==`, `!=`, `<`, `>`, `<=`, `>=`, word operators `eq`, `ne`, `lt`, `gt`, `le`, `ge`, `contains`, `matches`/`~` (regex, case-insensitive by default), `in {80 443 8000..8080}`, bitmask `tcp.flags & 0x02`, slices `field[0]` / `field[a:b]`, functions `len()`, `upper()`, `lower()`, string escapes/hex literals, bare protocol presence (`tls`, `tcp`), bare field existence (`http.host`), IP normalization (`fe80::1` == `fe80:0:0:0:0:0:0:1`), case-insensitive MACs, multi-valued fields (`==` any, `!=` none). Unknown fields produce suggestions (`did you mean ip.src?`). More: `sharkpipe inspect filter-syntax`.

Field names are Wireshark-compatible (`ip.src`, `tcp.flags.syn`, `dns.qry.name`, `tls.handshake.extensions_server_name`, `http.request.method`, `dhcp.option.dhcp`, `tcp.analysis.retransmission`, `quic.version`, `quic.key_phase`, `http3.frame_type`, `smb2.filename`, `grpc.message`, `grpc.encoding`, …). Full list: `sharkpipe inspect protocols` / `inspect fields:<proto>`; source of truth: `crates/sharkpipe-core/src/catalog.rs`.

### CLI quick reference

`sharkpipe` below = the installed binary (from npm, a release archive, `cargo install`, or `.\target\release\sharkpipe.exe` from a clone).

```powershell
sharkpipe summary demo.pcapng                 # one-screen summary + findings
sharkpipe summary --json demo.pcapng          # structured JSON (--json is a subcommand flag)
sharkpipe summary capture.pcapng --format sarif --fail-on-severity medium   # CI gate (exit 0/2/1)
sharkpipe summary capture.pcapng --fail-on tcp_zero_window,http_basic_auth  # gate on categories
sharkpipe --max-tokens 120 summary demo.pcapng # cap text output (~tokens, chars/4)
sharkpipe list demo.pcapng --filter "dns" --fields "frame,dns.qry.name" --limit 10
sharkpipe inspect recipes                     # all inspect topics: sharkpipe inspect
sharkpipe mcp --print-config                  # ready-to-paste MCP client config
sharkpipe tshark -r demo.pcapng -Y "dns || tls" -T fields -e frame.number -e ip.src -e dns.qry.name -c 10
```

Global flags (usable before the subcommand): `--keylog keys.log` (SSLKEYLOGFILE), `--key server.pem` (RSA private key), `--max-tokens N` (cap text output of `summary`/`list`/`eval`/`inspect`). `--format`, `--fail-on-severity` and `--fail-on` are `summary` flags; when any of them is given, `summary` runs in CI-gate mode. The decryption flags need your own key files and are not exercised by the quickstart.

## Design invariants (the "gate")

Every dissection must satisfy `DissectionInvariants`:

1. `frame_numbers_contiguous` — frames numbered 1..N
2. `bytes_accounted` — every frame fully consumed
3. `caplen_le_origlen`
4. `layer_ranges_contiguous` — layer byte ranges tile `[0, frame_len)` with no gaps/overlaps
5. `reassembly_coverage` — informational report of stream gaps

`eval --strict` / `Session::eval(script, true)` refuses to proceed when the gate fails. Outputs are deterministic (stable ordering, no timestamps): same input → byte-identical output.

## Findings (deterministic, frame-referenced)

`tcp_retransmission`, `tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`, `tls_no_sni`, `http_cleartext`, `http_basic_auth`, `smtp_cleartext`, `mqtt_cleartext`, `icmp_unreachable`, `checksum_bad`, `truncated_capture`, `tcp_dup_ack`, `tcp_zero_window`, `tcp_out_of_order` — each carries severity, frames, and a one-line detail; `findings(evidence=true)` adds byte-level evidence (frame, layer, `[start..end)` range, hex + ASCII snippet). The same 16 categories are the `--fail-on` vocabulary and the SARIF rules.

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

**631 tests** pass (2 ignored: live capture without Npcap, real tshark runs). Test suites cover: dissector unit tests (synthetic frames, every path asserted against the invariants); QUIC (RFC 9001 Appendix A vectors, 0-RTT decryption, RFC 9001 §6 key-update rotation) + HTTP/3/QPACK (RFC 9204 B.1–B.5 vectors); TLS 1.2/1.3 + TLS 1.0/1.1/1.2 CBC / RSA key exchange end-to-end decryption; X.509 certificates; HTTP/2 (HPACK/Huffman RFC 7541 vectors); WebSocket/MQTT/SMTP/DNS-over-TCP/FTP/SIP/RTP/DHCPv6/LDAP/Kerberos/SMB2/PostgreSQL/MySQL/Redis/gRPC stream tests (incl. gRPC gzip bodies); zero-dependency DEFLATE/zlib/gzip inflate (RFC 1951 stored/fixed/dynamic vectors + known gzip samples); DDL v2 schema tests (`coap.json` end-to-end); ASN.1 subset parser + LDAP/SNMPv3; SNMP/RADIUS/DTLS (incl. handshake fragment reassembly)/WireGuard; crypto primitive vector tests (FIPS 180-4 / RFC 1321 / RFC 2202 / RFC 4231 / RFC 5869 / RFC 8439 / NIST GCM / NIST CBC / RFC 8448); name resolution; `tcp.analysis`; dfilter parity; perf/prefilter/parallel tests; DSL/session/UX tests; token-budget tests (estimation, maximal prefix, char-boundary safety, marker format, too-small errors, CLI/MCP truncation, `budget(n)` session semantics); export roundtrips; CLI subprocess tests + `tshark` compat subcommand tests + CI-gate exit-code matrix + SARIF 2.1.0 structure (16 rules, level mapping, `properties.frames`); MCP in-process tests + schema-budget test (≤ 2800 chars); `tshark` bridge (mock EK parsing) + live capture tests (self-skip when tshark/Npcap absent); deterministic mutation fuzz tests (fixed seed, no panics); tshark differential harness (`SHARKPIPE_DIFF=1`).

Non-Rust checks in CI and the repo:

| Check | Where | What it does |
|---|---|---|
| `cargo test --workspace` + release build | `ci.yml` on `windows-latest`, `ubuntu-latest`, `macos-latest` | 3-platform matrix |
| Linux loopback live-capture smoke | `ci.yml` (ubuntu) | `sharkpipe live --iface lo` for 2 s; prints `SKIP:` and passes if the environment can't capture |
| wasm job | `ci.yml` (ubuntu) | builds `sharkpipe-wasm` with `opt-level = "z"`, runs the Node smoke test, asserts the `.wasm` is < 1.5 MiB |
| Node smoke (wasm) | `crates/sharkpipe-wasm/js/smoke.mjs` | loads the wasm via the real JS glue, runs `summary()` on `demo.pcapng` (`101 frames`), checks an error path |
| npm shim smoke | `npm/scripts/smoke.mjs` | stages a fake release, `npm pack`s every package, installs offline, checks `summary`, `--print-config`, exit-code propagation (`2`), and the missing-platform error |
| packaging validation | `node tools/check-packaging.mjs` | validates the scoop/winget/brew templates (placeholder render + dry-run checks) and `server.json` |
| Pages build | `pages.yml` | builds wasm, asserts < 1.5 MiB and no external resource references, deploys `site/` |

Reference numbers on the development machine (Windows 11, tshark 5.0.1; binary size and timings measured on the v0.5.0 release build, still representative): binary 2,853,888 bytes (~2.85 MB); MCP tool schema 2,368 / 2,800 chars; `summary demo.pcapng` 677 chars in ~16 ms; `summary bench\bench.pcapng` (10,050 frames) 454 chars in ~0.34 s; `summary bench\bench100k.pcapng` (100,500 frames, 12.7 MB) ~3.8 s; `tshark -r bench\bench.pcapng -V` 42,194,073 chars vs 454 chars for sharkpipe summary; wasm module ~1.33 MiB with `opt-level = "z"`.

## Docs

- [SKILL.md](SKILL.md) — the agent-facing skill (workflow, filters, field names, rules of thumb)
- [docs/ci.md](docs/ci.md) — CI gate: exit codes, SARIF, action inputs
- [docs/npm.md](docs/npm.md) — npm package layout, shims, staging and publishing
- [docs/PUBLISHING.md](docs/PUBLISHING.md) — release checklist (npm, Pages, Scoop/winget/Homebrew, MCP registry)
- [action.yml](action.yml) — composite GitHub Action
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)

## License

MIT. Independent from-scratch implementation — no Wireshark code or test corpus is included. Field names follow Wireshark's public documentation for compatibility.
