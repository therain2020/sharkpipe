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

## Status (v0.2)

| Area | State |
|---|---|
| pcap + pcapng read (LE/BE, ns timestamps, multi-section) / pcapng write | ✅ |
| Ethernet, VLAN (stacked), ARP, IPv4, IPv6 (+ extension header chain), TCP, UDP, ICMP, ICMPv6 | ✅ |
| IPv4/IPv6 fragment reassembly (reassembled transport layer attached to completing frame) | ✅ |
| DNS/mDNS (+ DNS over TCP), DHCP, NTP, TLS records + ClientHello/ServerHello (SNI, ALPN, JA3), HTTP/1.x (stream-level), SSH banner | ✅ |
| HTTP/2 (frame layer + full HPACK incl. Huffman), WebSocket, MQTT 3.1.1, SMTP | ✅ |
| TLS 1.2 AEAD / TLS 1.3 decryption from SSLKEYLOGFILE (`--keylog`, `open(keylog=...)`; crypto primitives implemented from scratch) | ✅ |
| Flow table, TCP reassembly (retransmit/OOO/gaps), `follow` | ✅ |
| Wireshark display-filter subset (`dfilter`) | ✅ |
| Pipe DSL + GBNF grammar + Session + `tx` checkpoints | ✅ |
| `DissectionInvariants` gate, deterministic findings, summary | ✅ |
| Export: pcapng slice / stream text / JSON / CSV / findings | ✅ |
| `tshark` bridge fallback (`open(tshark=true)`, opt-in) | ✅ |
| Live capture via Npcap/wpcap.dll (`sharkpipe live`) | ✅ |
| CLI `sharkpipe`, MCP `sharkpipe-mcp` (4 tools, schema ≤ 2800 chars) | ✅ |
| **Not yet:** GUI, 200+ wiretap formats, full dissector parity, Lua plugins, TLS 1.2 CBC suites, QUIC, SMB2 | ⏭ |

Uncovered protocols fall through to a `data` layer with an expert note; `open(path, tshark = true)` can annotate those frames using `tshark` when it is installed.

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

# decrypt TLS 1.2 AEAD / 1.3 using an SSLKEYLOGFILE
target\release\sharkpipe.exe --keylog keys.log summary demo.pcapng

# live capture (requires Npcap; omit --iface to list devices)
target\release\sharkpipe.exe live
target\release\sharkpipe.exe live --iface 0 --count 100 --out live.pcapng --summary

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
| `open(path, max_frames?, keylog?, tshark?)` | Read + dissect capture; resets selection. `keylog` = SSLKEYLOGFILE path (env fallback), `tshark=true` enables the tshark fallback for unknown protocols |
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

`tcp_retransmission`, `tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`, `tls_no_sni`, `http_cleartext`, `http_basic_auth`, `smtp_cleartext`, `mqtt_cleartext`, `icmp_unreachable`, `checksum_bad`, `truncated_capture` — each carries severity, frames, and a one-line detail.

## Testing & benchmarks

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo test --workspace
# large fixture + timing
cargo run --release --example gen_fixture -- bench\bench.pcapng 500
Measure-Command { target\release\sharkpipe.exe summary bench\bench.pcapng }
```

Test suites: dissector unit tests (synthetic frames, every path asserted against the invariants), flow/reassembly tests, fragment reassembly tests, TLS 1.2/1.3 end-to-end decryption tests, HTTP/2 (HPACK/Huffman RFC 7541 vectors), WebSocket/MQTT/SMTP/DNS-over-TCP stream tests, crypto primitive vector tests (FIPS 180-4 / RFC 4231 / RFC 5869 / RFC 8439 / NIST GCM / RFC 8448), dfilter tests, DSL/session tests, export roundtrips, CLI subprocess tests, MCP in-process + schema-budget tests, tshark bridge + live capture tests (skipped when tshark/Npcap is absent).

Reference numbers on the development machine (release build, Windows 11): binary 2.1 MB; MCP tool schema 1813 chars; 10,050-frame synthetic capture (1.27 MB) summarized in ~0.9 s; 240 tests passing (2 ignored: live capture / real tshark runs).

## Deferred / roadmap

- `sharkpipe-wasm`: browser/node analysis
- QUIC, SMB2, more ASN.1-shaped protocols; TLS 1.2 CBC suites
- Live capture BPF capture filters (interface stub exists; currently unfiltered)
- HTTP/2 header compression encoder for synthetic fixtures; gRPC decoding

## License

MIT. Independent from-scratch implementation — no Wireshark code or test corpus is included. Field names follow Wireshark's public documentation for compatibility.
