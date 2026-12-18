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

## Status (v0.4)

| Area | State |
|---|---|
| pcap + pcapng read (LE/BE, ns timestamps, multi-section) / pcapng write | ✅ |
| Ethernet, VLAN (stacked), ARP, IPv4, IPv6 (+ extension header chain), TCP, UDP, ICMP, ICMPv6 | ✅ |
| IPv4/IPv6 fragment reassembly (reassembled transport layer attached to completing frame) | ✅ |
| DNS/mDNS (+ DNS over TCP), DHCP, DHCPv6, NTP, TLS records + ClientHello/ServerHello (SNI, ALPN, JA3), HTTP/1.x (stream-level), SSH banner | ✅ |
| HTTP/2 (frame layer + full HPACK incl. Huffman), WebSocket, MQTT 3.1.1, SMTP | ✅ |
| QUIC v1/v2 (long/short headers, Initial decryption, CRYPTO→TLS ClientHello SNI/ALPN/JA3, keylog Handshake/1-RTT, STREAM reassembly, RFC 9001 vectors) | ✅ |
| HTTP/3 (RFC 9114 frames) + QPACK (RFC 9204: 99-entry static table, Huffman, dynamic table + encoder-stream instructions) | ✅ |
| TLS certificate dissection (X.509 CN/SAN/issuer/validity) without decryption on TLS 1.2; after decryption on TLS 1.3 | ✅ |
| TLS 1.2 AEAD / TLS 1.3 decryption from SSLKEYLOGFILE (`--keylog`, `open(keylog=...)`; crypto primitives implemented from scratch) | ✅ |
| TLS 1.0/1.1 CBC decryption (legacy PRF = MD5+SHA1 combo, implicit/explicit IVs, HMAC-SHA1) | ✅ |
| TLS 1.2 CBC suites (HMAC-SHA1/256/384, explicit IV) + RSA key exchange via PEM private key (`open(key=...)`, `--key`) — zero-dep bigint/RSA/PEM | ✅ |
| SMB2 (NetBIOS framing, header, commands, CREATE filename, NEGOTIATE dialect), PostgreSQL, MySQL, Redis RESP (stream-level) | ✅ |
| FTP (control channel), SIP (UDP + TCP), RTP (heuristic), Kerberos (BER, UDP + TCP), LDAP (ASN.1/BER driven) | ✅ |
| WireGuard, DTLS (ClientHello SNI/ALPN/JA3 + handshake fragment reassembly), RADIUS, SNMP v1/v2c + SNMPv3 header/USM, generic ASN.1 BER decoder + ASN.1 module subset loader (`asn1.rs`) | ✅ |
| gRPC over HTTP/2 (5-byte framing) + schema-less protobuf wire decoder | ✅ |
| Name/context resolution: in-capture DNS map (ip.*.resolved), IP scope classification, OUI vendors, port service names, opt-in reverse DNS (`resolve=true`) | ✅ |
| Flow table, TCP reassembly (retransmit/OOO/gaps), `follow` | ✅ |
| TCP analysis fields (`tcp.analysis.*`: retransmission, fast retransmission, out-of-order, dup ACK, zero window, window full, lost segment, keep-alive, ACK RTT) + `frame.time_relative`/`frame.time_delta` | ✅ |
| Flow statistics commands: `stats()`, `endpoints()`, `timeline(bucket=...)` | ✅ |
| Wireshark display-filter parity: word operators, bitmask `& | ^`, slices `[i]`/`[a:b]`, `in {a..b}` ranges, escapes/hex literals, `len()/upper()/lower()`, case-insensitive `~`, `compile_with_extra_fields` | ✅ |
| Schema-driven protocol definitions for unknown payloads (`define(schema=...)`): DDL v2 — conditional `if`, value `switch`, `length_from`/`count_from`, `enum_map`, `bits`, `block`, `tlv_delta`, `shift` (built-in `schemas/coap.json`) | ✅ |
| Evidence provenance: `show(frame, ranges=true, raw=true)`, `findings(evidence=true)` | ✅ |
| Filter pushdown (L2–L4-only prefilter skips the stream post-pass; lazy full re-dissection via the DSL) + parallel stream post-pass | ✅ |
| Pipe DSL + GBNF grammar + Session + `tx` checkpoints | ✅ |
| `DissectionInvariants` gate, deterministic findings, summary | ✅ |
| Export: pcapng slice / stream text / JSON / CSV / findings | ✅ |
| `tshark` bridge fallback 2.0 (`open(tshark=true)`: protocol/info + field-level `tshark.f.*` merge from EK output) + `sharkpipe tshark -r FILE [-Y ...] [-T fields -e ...] [-c N]` compat subcommand + tshark differential test harness (`tools/tshark_diff.ps1`) + deterministic mutation fuzz tests | ✅ |
| Live capture via Npcap/wpcap.dll (`sharkpipe live`) + BPF capture filter + rotation/ring + Unix `cfg(unix)` libpcap implementation (compile-only, not runtime-tested) | ✅ |
| CLI `sharkpipe`, MCP `sharkpipe-mcp` (4 tools, schema ≤ 2800 chars) | ✅ |
| **Not yet:** GUI, 200+ wiretap formats, full dissector parity, Lua plugins, DHE suites, gRPC compressed (gzip) bodies, QUIC 0-RTT/key-update | ⏭ |

Uncovered protocols fall through to a `data` layer with an expert note; `open(path, tshark = true)` can annotate those frames using `tshark` when it is installed. Custom binary protocols can be taught to sharkpipe at runtime with a JSON schema (see `sharkpipe inspect schema`).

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

# decrypt TLS 1.2 AEAD / 1.3 using an SSLKEYLOGFILE (and RSA key exchange with --key)
target\release\sharkpipe.exe --keylog keys.log summary demo.pcapng
target\release\sharkpipe.exe --key server.pem summary demo.pcapng

# flow statistics commands
@'
open("demo.pcapng") | stats()
open("demo.pcapng") | endpoints(limit = 20)
open("demo.pcapng") | timeline(bucket = 1.0)
'@ | .\target\release\sharkpipe.exe eval --stdin

# teach sharkpipe an unknown protocol (DDL v2 schema; see schemas/coap.json)
@'
define(schema = "schemas/coap.json")
open("cap.pcapng") | filter("coap.code == 1") | select(frame, coap.code, coap.option.number, coap.payload)
'@ | .\target\release\sharkpipe.exe eval --stdin

# tshark-compatible subset (fields output)
target\release\sharkpipe.exe tshark -r demo.pcapng -Y "dns || tls" -T fields -e frame.number -e ip.src -e dns.qry.name -c 10

# inspect DDL v2 / ASN.1 topics
target\release\sharkpipe.exe inspect ddl
target\release\sharkpipe.exe inspect asn1

# live capture (requires Npcap; omit --iface to list devices)
target\release\sharkpipe.exe live
target\release\sharkpipe.exe live --iface 0 --count 100 --out live.pcapng --summary
target\release\sharkpipe.exe live --iface 0 --filter "tcp port 443" --seconds 30 --out cap.pcapng --rotate-size 10M --rotate-seconds 600 --ring 5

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
| `open(path, max_frames?, keylog?, tshark?, key?, resolve?, schema?)` | Read + dissect capture; resets selection. `keylog` = SSLKEYLOGFILE path (env fallback), `key` = PEM RSA private key (RSA key exchange), `resolve=true` enables online reverse DNS, `schema` = path to a JSON protocol schema, `tshark=true` enables the tshark fallback for unknown protocols |
| `summary()` | One-screen conclusion: frames, bytes, duration, top protocols, findings |
| `protocols()` | Protocol hierarchy table |
| `conversations(limit?)` | Flow list (stream, proto, client, server, packets, bytes, duration) |
| `stats(limit?)` | Per-flow metrics: bytes in/out, retransmissions, dup ACKs, zero windows, RTT |
| `endpoints(limit?)` | Endpoint stats (addr:port, packets, bytes, tx/rx) |
| `timeline(bucket = 1.0, limit?)` | Bytes/frames per time bucket |
| `define(schema = "<json or path>")` | Register a JSON protocol schema for unknown payloads (applies on `open` and re-annotates an open capture) |
| `filter("dfilter")` | Apply a Wireshark-style display filter; sets the selection |
| `select(f1, f2, ..., limit?)` | Project fields of the selection (`frame` → frame.number, `info` → Info column) |
| `limit(n)` | Truncate selection |
| `show(frame = 42, ranges?, raw?, limit?)` | Full field tree of one frame; `ranges=true` adds layer byte ranges, `raw=true` adds hex+ASCII dump |
| `follow(stream = 5, mode = "ascii", limit = 4096)` | Reassembled stream content (`ascii` / `hex` / `raw`) |
| `findings(severity?, limit?, evidence?)` | Deterministic findings with frame numbers; `evidence=true` adds layer byte ranges + hex evidence |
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

### Display filter (`dfilter`, Wireshark-compatible)

`&&`/`and`, `||`/`or`, `!`/`not`, parentheses, `==`, `!=`, `<`, `>`, `<=`, `>=`, word operators `eq`, `ne`, `lt`, `gt`, `le`, `ge`, `contains`, `matches`/`~` (regex, case-insensitive by default), `in {a b c}` with ranges `in {80 443 8000..8080}`, bitmask `tcp.flags & 0x02`, slices `field[0]` / `field[a:b]`, functions `len()`, `upper()`, `lower()`, string escapes/hex literals, bare protocol presence (`tls`, `tcp`), bare field existence (`http.host`), IP normalization (`fe80::1` == `fe80:0:0:0:0:0:0:1`), case-insensitive MACs, multi-valued fields (`==` any, `!=` none). Unknown fields produce suggestions (`did you mean ip.src?`).

Field names are Wireshark-compatible (`ip.src`, `tcp.flags.syn`, `dns.qry.name`, `tls.handshake.extensions_server_name`, `http.request.method`, `dhcp.option.dhcp`, `tcp.analysis.retransmission`, `quic.version`, `http3.frame_type`, `smb2.filename`, `grpc.message`, …). Full list: `sharkpipe inspect protocols` / `inspect fields:<proto>`, source of truth: `crates/sharkpipe-core/src/catalog.rs`.

## Design invariants (the "gate")

Every dissection must satisfy `DissectionInvariants`:

1. `frame_numbers_contiguous` — frames numbered 1..N
2. `bytes_accounted` — every frame fully consumed
3. `caplen_le_origlen`
4. `layer_ranges_contiguous` — layer byte ranges tile `[0, frame_len)` with no gaps/overlaps
5. `reassembly_coverage` — informational report of stream gaps

`eval(..., strict=true)` / `Session::eval(script, true)` refuses to proceed when the gate fails. Outputs are deterministic (stable ordering, no timestamps).

## Findings (deterministic, frame-referenced)

`tcp_retransmission`, `tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`, `tls_no_sni`, `http_cleartext`, `http_basic_auth`, `smtp_cleartext`, `mqtt_cleartext`, `icmp_unreachable`, `checksum_bad`, `truncated_capture`, `tcp_dup_ack`, `tcp_zero_window`, `tcp_out_of_order` — each carries severity, frames, and a one-line detail; `findings(evidence=true)` adds byte-level evidence.

## Testing & benchmarks

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo test --workspace
# differential parity against tshark (Wireshark installed)
.\tools\tshark_diff.ps1
# large fixture + timing
cargo run --release --example gen_fixture -- bench\bench.pcapng --frames 100000
Measure-Command { target\release\sharkpipe.exe summary bench\bench.pcapng }
```

Test suites: dissector unit tests (synthetic frames, every path asserted against the invariants), QUIC (RFC 9001 Appendix A vectors) + HTTP/3/QPACK (RFC 9204 B.1–B.5 vectors), TLS 1.2/1.3 + TLS 1.0/1.1/1.2 CBC / RSA key exchange end-to-end decryption tests, X.509 certificate parsing, HTTP/2 (HPACK/Huffman RFC 7541 vectors), WebSocket/MQTT/SMTP/DNS-over-TCP/FTP/SIP/RTP/DHCPv6/LDAP/Kerberos/SMB2/PostgreSQL/MySQL/Redis/gRPC stream tests, DDL v2 schema tests (coap.json end-to-end), ASN.1 subset parser + LDAP/SNMPv3 tests, SNMP v1/v2c/v3/RADIUS/DTLS (incl. handshake fragment reassembly)/WireGuard tests, crypto primitive vector tests (FIPS 180-4 / RFC 1321 / RFC 2202 / RFC 4231 / RFC 5869 / RFC 8439 / NIST GCM / NIST CBC / RFC 8448), name resolution, tcp.analysis, dfilter parity, schema definitions, perf/prefilter/parallel tests, DSL/session tests, export roundtrips, CLI subprocess tests + `tshark` compat subcommand tests, MCP in-process + schema-budget tests, tshark bridge (mock EK parsing) + live capture tests (skipped when tshark/Npcap is absent), deterministic mutation fuzz tests (500 iterations, fixed seed, no panics), tshark differential parity harness (`SHARKPIPE_DIFF=1`).

Reference numbers on the development machine (release build, Windows 11): binary ~2.7 MB; MCP tool schema 2054 chars; 542 tests passing (2 ignored: live capture / real tshark runs); tshark differential: 10 scenarios, 59 frames × 116 distinct fields = 1867 field checks, 1862 matched, 0 unexplained (5 documented semantic differences); 100,500-frame synthetic capture (12.7 MB) summarized in ~3.5 s (v0.2 linear extrapolation would be ~9 s); stream post-pass 1.7–2.6× faster across parallel flows (debug measurement); L2–L4 prefilter cuts ~18% off a large-capture open (debug measurement).

## Deferred / roadmap

- `sharkpipe-wasm`: browser/node analysis
- gRPC compressed (gzip) message bodies; QUIC 0-RTT / key update; DHE cipher suites
- Unix live capture backend is compile-checked only (untested on Linux/macOS)
- HTTP/2 header compression encoder for synthetic fixtures

## License

MIT. Independent from-scratch implementation — no Wireshark code or test corpus is included. Field names follow Wireshark's public documentation for compatibility.
