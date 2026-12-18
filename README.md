# sharkpipe

**An AI-native, headless packet-analysis kernel — a pure-Rust subset rewrite of Wireshark, designed the way [Sculta/Forma](https://github.com/wrong-nebula/forma) is a subset rewrite of headless Blender.**

Wireshark is ~7M lines of C with 1,729 dissectors and a desktop GUI built for humans. An AI agent doesn't need the GUI, doesn't need 3,000 protocols on day one, and pays for every token of tool schema. `sharkpipe` keeps the 20% an agent actually uses — pcap/pcapng, L2–L4 + common app protocols, display-filter semantics, stream reassembly, deterministic findings — and wraps it in a tiny, deterministic, agent-native surface: **4 MCP tools, one binary, JSON-first, token-budgeted**.

```
 ┌────────────── CLI (sharkpipe) ──┬────────────── MCP (sharkpipe-mcp) ──┐
 │  eval / summary / inspect / mcp │  eval · inspect · tx · export       │
 └───────────────┬─────────────────┴──────────────────┬─────────────────┘
                 ▼                                    ▼
          sharkpipe-lang  (Pipe DSL · Session · GBNF · inspect topics)
                 ▼
          sharkpipe-core  (Packet model · pcapng I/O · dissectors ·
                           flows/reassembly · dfilter · invariants ·
                           findings · summary · export)
```

## Status

| Area | State |
|---|---|
| pcap + pcapng read (LE/BE, ns timestamps, multi-section) / pcapng write | ✅ |
| Ethernet, VLAN (stacked), ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 | ✅ |
| DNS/mDNS, DHCP, NTP, TLS records + ClientHello/ServerHello (SNI, ALPN, JA3), HTTP/1.x, SSH banner | ✅ |
| Flow table, TCP reassembly (retransmit/OOO/gaps), `follow` | ✅ |
| Wireshark display-filter subset (`dfilter`) | ✅ |
| Pipe DSL + GBNF grammar + Session + `tx` checkpoints | ✅ |
| `DissectionInvariants` gate, deterministic findings, summary | ✅ |
| Export: pcapng slice / stream text / JSON / CSV / findings | ✅ |
| CLI `sharkpipe`, MCP `sharkpipe-mcp` (4 tools, schema ≤ 2800 chars) | ✅ |
| **Not in v1 (by design):** GUI, 200+ wiretap formats, full dissector parity, Lua plugins, live capture, TLS decryption, IP fragmentation reassembly | ⏭ |

Uncovered protocols fall through to a `data` layer with an expert note. A `tshark` bridge is a planned opt-in companion (not required by core).

## Quickstart

```powershell
# build (Windows: GNU toolchain + rust-lld works without MSVC)
cargo build --release

# generate a deterministic synthetic capture (ARP, DHCP, HTTP, DNS, TLS, ICMP, NTP, RST)
cargo run --example gen_fixture -- demo.pcapng 30

# summarize
target\release\sharkpipe.exe summary demo.pcapng

# convenience list command
target\release\sharkpipe.exe list demo.pcapng --filter "dns" --fields "frame,dns.qry.name" --limit 10

# run a pipe script (Windows PowerShell 5.1 mangles embedded quotes in -e,
# so pipe the script via stdin; on bash / PowerShell 7 `-e '<script>'` works too)
@'
open("demo.pcapng") | filter("tls.handshake.type == 1") | select(frame, ip.src, tls.handshake.extensions_server_name, tls.handshake.ja3) | limit(10)
'@ | .\target\release\sharkpipe.exe eval --stdin

# inspect the DSL / filter syntax / field catalog (progressive disclosure)
target\release\sharkpipe.exe inspect dsl
target\release\sharkpipe.exe inspect fields:tls

# run the MCP server (stdio)
target\release\sharkpipe.exe mcp
```

MCP client config:

```json
{
  "mcpServers": {
    "sharkpipe": { "command": "D:\\GitHub\\sharkpipe\\target\\release\\sharkpipe.exe", "args": ["mcp"] }
  }
}
```

## The AI-facing surface

### 4 MCP tools, hard token budget

`eval`, `inspect`, `tx`, `export` — total serialized tool schema is asserted to stay **≤ 2800 chars (~≤ 800 o200k tokens)**. Protocol field knowledge (hundreds of fields) never enters the prompt: the `eval` description carries only the compact pipe grammar, and `inspect(topic)` discloses everything else on demand — the same *progressive disclosure* pattern Sculta uses for its geometry domain topics.

| Tool | Arguments | Purpose |
|---|---|---|
| `eval` | `script`, `strict?` | Run a pipe script; returns compact text (and structured `data`) |
| `inspect` | `topic?` | `topics`, `dsl`, `filter-syntax`, `gbnf`, `protocols`, `fields:<proto>`, `protocol:<proto>`, `output-schema`, `limits` |
| `tx` | `action`, `name?` | Session snapshots: `checkpoint` / `rollback` / `undo` / `reset` |
| `export` | `format`, `path?`, `stream?` | `pcapng` slice of current selection · `stream` · `json` · `csv` · `findings` |

### Pipe DSL

```
script := stmt ( ("|" | newline | ";") stmt )*
stmt   := name( arg, ... )        # arg := value | key = value
```

| Command | Meaning |
|---|---|
| `open(path, max_frames?)` | Read + dissect capture; resets selection |
| `summary()` | One-screen conclusion: frames, bytes, duration, top protocols, findings |
| `protocols()` | Protocol hierarchy table |
| `conversations(limit?)` | Flow list (stream, proto, client, server, packets, bytes, duration) |
| `filter("dfilter")` | Apply a Wireshark-style display filter; sets the selection |
| `select(f1, f2, ..., limit?)` | Project fields of the selection (`frame` → frame.number, `info` → Info column) |
| `limit(n)` | Truncate selection |
| `show(frame = 42)` | Full field tree of one frame |
| `follow(stream = 5, mode = "ascii", limit = 4096)` | Reassembled stream content (`ascii` / `hex` / `raw`) |
| `findings(severity?, limit?)` | Deterministic findings with frame numbers |
| `annotate(frame, note)` | Session annotation (participates in `tx` snapshots) |
| `export(format, path, stream?, fields?, mode?, limit?)` | Write files |
| `diff(path)` | Compare summary/findings against another capture |

Examples:

```
open("cap.pcapng") | summary()
open("cap.pcapng") | filter("tls.handshake.type == 1 && tls.handshake.extensions_server_name") | select(frame, ip.src, tls.handshake.extensions_server_name, tls.handshake.ja3) | limit(20)
open("cap.pcapng") | filter("dns.flags.rcode == 3") | select(frame, dns.qry.name)
open("cap.pcapng") | follow(stream = 0, mode = "ascii") | export(format = "stream", path = "out.txt", stream = 0)
```

### Display filter subset (`dfilter`)

`&&`/`and`, `||`/`or`, `!`/`not`, parentheses, `==`, `!=`, `<`, `>`, `<=`, `>=`, `contains`, `matches`/`~` (regex), `in {a b c}` / `== {..}`, bare protocol presence (`tls`, `tcp`), bare field existence (`http.host`), IP normalization (`fe80::1` == `fe80:0:0:0:0:0:0:1`), case-insensitive MACs, multi-valued fields (`==` any, `!=` none).

Field names are Wireshark-compatible (`ip.src`, `tcp.flags.syn`, `dns.qry.name`, `tls.handshake.extensions_server_name`, `http.request.method`, `dhcp.option.dhcp`, …). Full list: `sharkpipe inspect protocols` / `inspect fields:<proto>`, source of truth: `crates/sharkpipe-core/src/catalog.rs`.

## Design invariants (the "gate")

Every dissection must satisfy `DissectionInvariants`:

1. `frame_numbers_contiguous` — frames numbered 1..N
2. `bytes_accounted` — every frame fully consumed
3. `caplen_le_origlen`
4. `layer_ranges_contiguous` — layer byte ranges tile `[0, frame_len)` with no gaps/overlaps
5. `reassembly_coverage` — informational report of stream gaps

`eval(..., strict=true)` / `Session::eval(script, true)` refuses to proceed when the gate fails. Outputs are deterministic (stable ordering, no timestamps).

## Findings (deterministic, frame-referenced)

`tcp_retransmission`, `tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`, `tls_no_sni`, `http_cleartext`, `http_basic_auth`, `icmp_unreachable`, `checksum_bad`, `truncated_capture` — each carries severity, frames, and a one-line detail.

## Testing & benchmarks

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo test --workspace
# large fixture + timing
cargo run --release --example gen_fixture -- bench\bench.pcapng 500
Measure-Command { target\release\sharkpipe.exe summary bench\bench.pcapng }
```

Test suites: dissector unit tests (synthetic frames, every path asserted against the invariants), flow/reassembly tests, dfilter tests, DSL/session tests, export roundtrips, CLI subprocess tests, MCP in-process + schema-budget tests.

Reference numbers on the development machine (release build, Windows 11): binary 1.8 MB; MCP tool schema 1813 chars; 10,050-frame synthetic capture (1.27 MB) summarized in ~0.7 s.

## Deferred / roadmap

- `sharkpipe-live` (opt-in crate): libpcap/Npcap capture, start/stop, analyze
- `sharkpipe-bridge` (opt-in crate): tshark subprocess fallback for long-tail protocols
- `sharkpipe-tlsdecrypt` (opt-in): SSLKEYLOGFILE decryption
- `sharkpipe-wasm`: browser/node analysis
- HTTP/2, QUIC, SMB2, more ASN.1-shaped protocols; IP fragment reassembly

## License

MIT. Independent from-scratch implementation — no Wireshark code or test corpus is included. Field names follow Wireshark's public documentation for compatibility.
