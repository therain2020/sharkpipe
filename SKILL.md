---
name: sharkpipe
description: Analyze pcap/pcapng captures with the sharkpipe CLI or MCP server — summarize traffic, filter with Wireshark-style display filters, project fields, follow TCP/UDP streams, list deterministic findings, gate CI with SARIF, and cap output with a token budget. Use when a task involves packet captures, network traffic analysis, or Wireshark/tshark-style investigation.
---

# sharkpipe — packet analysis for agents

`sharkpipe` is a headless packet analyzer built for agents. Prefer it over raw `tshark` when you need compact, deterministic, frame-referenced answers. It reads `.pcap` and `.pcapng` only, dissects Ethernet/VLAN/ARP/IPv4/IPv6 (+ extension headers, fragment reassembly)/TCP/UDP/ICMP/ICMPv6 + DNS (UDP + TCP), DHCP, DHCPv6, NTP, TLS (records, ClientHello/ServerHello, SNI/ALPN/JA3, X.509 cert fields, optional keylog/RSA-key decryption incl. TLS 1.0/1.1/1.2 CBC), HTTP/1.x, HTTP/2 (HPACK), HTTP/3 (QPACK), QUIC v1/v2 (Initial, Handshake, 1-RTT, 0-RTT and RFC 9001 §6 key updates from a keylog), WebSocket, MQTT, SMTP, SSH banner, FTP, SIP, RTP, Kerberos, LDAP (ASN.1/BER), SMB2, PostgreSQL, MySQL, Redis RESP, gRPC + protobuf (incl. gzip-compressed message bodies), WireGuard, DTLS (incl. handshake fragment reassembly), RADIUS, SNMP v1/v2c + SNMPv3 header/USM, annotates names/scopes/vendors/services + `tcp.analysis.*`, and reports unknown payloads as `data` (which can be taught with JSON schemas / DDL v2).

## Entry points

- No install: `npx @sharkpipe/cli <subcommand>` (e.g. `npx @sharkpipe/cli summary file.pcapng`, `npx @sharkpipe/cli mcp`) — or `npm i -g @sharkpipe/cli` for `sharkpipe` / `sharkpipe-mcp` on PATH. If `sharkpipe` is not installed and npx is unavailable, say so instead of guessing paths.
- Browser (human quick look, not for agent calls): <https://therain2020.github.io/sharkpipe/> — drop a pcap/pcapng, runs entirely in wasm, nothing uploaded.
- CLI: `sharkpipe eval -e '<pipe script>' [--json] [--strict]` (Windows PowerShell 5.1: pipe the script via `sharkpipe eval --stdin`; `-e` and `--stdin` are mutually exclusive)
- CLI: `sharkpipe summary <file> [--json]` (findings are listed inline, up to 8 lines)
- CLI (CI gate): `sharkpipe summary <file> [--format text|json|sarif] [--fail-on-severity info|low|medium|high] [--fail-on <cat[,cat]>]` — exit `0` no match (or no gate), `2` finding matched, `1` config/usage error; output is printed before the exit code; `--format sarif` emits SARIF 2.1.0 (16 rules)
- CLI: `sharkpipe list <file> [--filter <dfilter>] [--fields <f1,f2,...>] [--limit N] [--json]`
- CLI: `sharkpipe inspect [topic]` — no topic lists all topics (including `recipes`, `limits`)
- CLI: `sharkpipe mcp [--print-config]` — `--print-config` prints a ready-to-paste `mcpServers` JSON block for the current executable
- CLI: `sharkpipe live [--iface <name|index>] [--count N] [--seconds S] [--filter <bpf>] [--rotate-size <bytes|K|M>] [--rotate-seconds S] [--ring N] [--out live.pcapng] [--summary]`
- CLI: `sharkpipe tshark -r <file> [-Y <filter>] [-T fields -e <field>]... [-c N]` (tshark-compatible subset)
- Global flags (usable before the subcommand): `--keylog <SSLKEYLOGFILE>`, `--key <rsa-private-key.pem>` (RSA key exchange), `--max-tokens <N>` (cap text output of `summary`/`list`/`eval`/`inspect`)
- MCP (stdio): `sharkpipe mcp` — tools: `eval`, `inspect`, `tx`, `export`; `initialize` returns workflow `instructions`; `eval` returns text **and** `structuredContent` (the Output JSON)

## Workflow

1. `open(path) | summary()` — get frame count, protocols, streams, findings count, and the findings list before anything else. Options: `open(path, keylog="keys.log")` (or env `SSLKEYLOGFILE`) decrypts TLS 1.2/1.3, `open(path, key="server.pem")` decrypts RSA key exchange, `open(path, resolve=true)` enables online reverse DNS, `open(path, schema="p.json")` applies a custom protocol schema, `open(path, tshark=true)` falls back to tshark for unknown protocols when installed.
2. Narrow with `filter("...")` (Wireshark display filter). Quote the filter as a string.
3. Project only what you need: `select(frame, ip.src, ip.dst, tcp.dstport) | limit(20)`. Unknown field names error with a `did you mean ...?` suggestion.
4. Ask analysis questions: `stats()` (per-flow RTT/retrans/bytes), `endpoints()`, `timeline(bucket = 1.0)`, `conversations()`.
5. Drill into one frame: `show(frame = 42)`; add `ranges=true` for layer byte ranges and `raw=true` for a hex+ASCII dump.
6. Reassemble a conversation: `follow(stream = 0, mode = "ascii", limit = 4096)`.
7. Check the deterministic findings table: `findings()` (tcp_retransmission, tcp_rst, tcp_dup_ack, tcp_zero_window, tcp_out_of_order, dns_nxdomain, dns_servfail, tls_deprecated_version, tls_no_sni, http_cleartext, http_basic_auth, smtp_cleartext, mqtt_cleartext, icmp_unreachable, checksum_bad, truncated_capture); add `evidence=true` for byte-level proof (frame, layer, `[start..end)` range, hex + ASCII snippet).
8. Teach unknown protocols: `define(schema = "<json or path>")` then `open(...)`; decoded fields are filterable like any other. DDL v2 adds conditional fields (`if`), value dispatch (`switch`), `length_from`/`count_from`, `enum_map`, `bits`, `block`, `tlv_delta` — see `inspect("ddl")` and `schemas/coap.json`. Protocol definitions can also be driven from ASN.1 module text (`inspect("asn1")`: LDAP, SNMPv3, Kerberos).
9. Export evidence: `export(format = "pcapng", path = "suspicious.pcapng")` (uses current selection), `export(format = "csv", path = "rows.csv", fields = [frame.number, dns.qry.name])`.
10. Compare captures: `open("a.pcapng") | diff("b.pcapng")`; annotate frames with `annotate(frame, "note")`.
11. Enforce a token budget: `budget(n)` (statement) sets a session-level cap for the text of all subsequent outputs, `budget()` clears it — it works over MCP with no schema change. CLI: `--max-tokens N` on `summary`/`list`/`eval`/`inspect`. Estimate = `ceil(chars / 4)`. When text is cut, sharkpipe keeps the largest character prefix and appends `\n[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]`; the structured `data` is never truncated but gains `"truncated": true` when a JSON object's text was cut. A budget too small for the marker itself is an error (`--max-tokens` exits 1). Full semantics: `inspect("limits")`.
12. CI gate: `sharkpipe summary <file> --format sarif --fail-on-severity medium > sharkpipe.sarif` (or `--fail-on cat1,cat2`); exit `2` means a finding matched, `1` is a usage/config error. Categories are the 16 finding ids listed in step 7.

`inspect("recipes")` lists 10 complete analysis scripts (DNS inventory, TLS SNI/JA3, HTTP credentials, retransmission hotspots, conversation reassembly, TLS decryption, timeline, custom protocol, `diff()`, evidence audit). A capture may hold several statements separated by `|`, `;` or newline — CLI `eval` prints every statement's output in order, and MCP `eval` returns all of them (`structuredContent` becomes `{"command": "multi", "text": ..., "data": {"outputs": [...]}}`).

## Filter syntax cheat-sheet

- Logical: `&&` / `and`, `||` / `or`, `!` / `not`, parentheses.
- Compare: `==`, `!=`, `<`, `>`, `<=`, `>=` (or `eq`, `ne`, `lt`, `gt`, `le`, `ge`), `contains`, `matches` / `~` (regex, case-insensitive by default), `in {80 443 8000..8080}`.
- Bitmask: `tcp.flags & 0x02`, `tcp.flags & 0x12 == 0x02`; slices `frame.protocols[0:3] == "eth"`, `ip.src[0]`.
- Functions: `len(ip.src) > 7`, `lower(http.host) == "example.com"`, `upper(...)`.
- Presence: bare protocol (`tls`, `dns`, `tcp`, or a schema protocol) or bare field (`http.host`).
- Examples:
  - `tls.handshake.type == 1 && tls.handshake.extensions_server_name`
  - `dns.flags.response == 0 && dns.qry.type == 16` (TXT queries)
  - `ip.src == 10.0.0.5 && tcp.port == 443`
  - `http.request.method == "POST"`
  - `tcp.flags.syn == 1 && tcp.flags.ack == 0`
  - `tcp.analysis.retransmission || tcp.analysis.zero_window`
  - `icmp.type == 8 && tcp.port in {80 443 8080..8090}`
  - `frame.protocols contains "http"`
- Multi-valued fields: `==` matches if any value matches; `!=` matches only if no value matches. IPs are normalized (`fe80::1` == full form).

## Field names

Wireshark-compatible: `frame.number`, `frame.time_relative`, `frame.time_delta`, `frame.len`, `frame.protocols`, `ip.src`, `ip.dst`, `ip.src.resolved`, `ip.src.scope`, `eth.src.vendor`, `ip.proto`, `ip.ttl`, `ipv6.src`, `ipv6.exthdr.type`, `tcp.srcport`, `tcp.dstport`, `tcp.stream`, `tcp.flags.syn`, `tcp.len`, `tcp.analysis.retransmission`, `tcp.analysis.ack_rtt`, `tcp.dstport.service`, `udp.port`, `dns.qry.name`, `dns.qry.type`, `dns.a`, `dns.flags.rcode`, `tls.handshake.extensions_server_name`, `tls.handshake.ja3`, `tls.handshake.version`, `tls.handshake.random`, `tls.handshake.ciphersuite`, `tls.handshake.cert_subject`, `tls.handshake.cert_san`, `tls.decrypted`, `quic.version`, `quic.dcid`, `quic.long.packet_type`, `quic.key_phase`, `http.request.method`, `http.request.uri`, `http.host`, `http.authorization`, `http.response.code`, `http.upgrade`, `http3.frame_type`, `http2.headers.method`, `http2.headers.path`, `http2.headers.status`, `http2.header.name`, `http2.header.value`, `websocket.opcode`, `websocket.payload`, `mqtt.type`, `mqtt.topic`, `mqtt.payload`, `smtp.request.command`, `smtp.subject`, `dhcp.option.dhcp`, `dhcpv6.msgtype`, `dhcpv6.client_id`, `ntp.flags.mode`, `ssh.software`, `ftp.request.command`, `ftp.response.code`, `sip.method`, `sip.response_code`, `sip.call_id`, `rtp.p_type`, `rtp.ssrc`, `kerberos.msg_type`, `kerberos.realm`, `ldap.message_id`, `ldap.protocol_op`, `ldap.result_code`, `smb2.cmd`, `smb2.filename`, `pgsql.query`, `mysql.query`, `redis.command`, `grpc.message`, `grpc.proto_value`, `grpc.encoding` (`gzip` / `identity`), `dtls.handshake.extensions_server_name`, `radius.user_name`, `snmp.name`, `snmp.msg_id`, `snmp.msg_user_name`, `wireguard.type`, `coap.code`, `coap.option.number`, `data.len`, …

Stream-layer dissection attaches `tls`/`http`/`http2`/`websocket`/`mqtt`/`smtp`/`dns`/`ssh`/`ftp`/`sip`/`ldap`/`kerberos`/`smb2`/`pgsql`/`mysql`/`redis`/`grpc` layers to the frame where each message completes (reassembled from the stream); fragmented IPv4/IPv6 datagrams attach the transport/app layers to the completing frame; QUIC attaches `quic` per packet and `http3` on completing messages; DTLS handshake fragments are reassembled across records/packets.

Don't guess — call `sharkpipe inspect fields:<proto>` or `inspect protocol:<proto>` (via CLI or the MCP `inspect` tool) to get the exact list for the protocol you need. `inspect topics` lists all topics (dsl, filter-syntax, recipes, protocols, fields:<proto>, stats, names, schema, ddl, asn1, evidence, output-schema, limits, …). `inspect fields` without `:<proto>` lists the supported protocols; unknown topics get a suggestion.

## Rules of thumb

- Always `summary()` first; don't dump packets into context. `summary()` already lists up to 8 findings inline — only call `findings()` when you need details or evidence.
- Prefer `select` with few fields and `limit`; default row cap is 50.
- Use `tx(checkpoint)` before a long investigation if you want to roll back session state (`tx(rollback)` / `tx(undo)` / `tx(reset)`). `undo` is an MCP/Session operation, not a pipe-DSL command.
- Every finding and `show()` references 1-based **frame numbers** — cite them so a human can open the capture in Wireshark.
- If a filter errors with `unknown field`, the protocol isn't dissected (payload stays `data`) — check `inspect protocols`, open with `tshark=true` if tshark is installed, or describe the layout with `define(schema=...)`.
- For TLS decryption, pass `keylog="keys.log"` (or `--keylog keys.log`) for TLS 1.2 AEAD / 1.3, and `key="server.pem"` (or `--key server.pem`) for RSA key exchange; these require the user's own key files. The same keylog also unlocks QUIC 0-RTT (`CLIENT_EARLY_TRAFFIC_SECRET`) and key-update generations (`quic ku`).
- When a response risks blowing context (`follow`, `show`, wide `select`, long `findings(evidence=true)`): set `budget(N)` in the script (works over MCP) or `--max-tokens N` on the CLI, or narrow with `filter`/`select`/`limit`. Truncated text ends with `[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]` — treat that as "there is more to see", not as the full answer. `data` is never truncated.
- For pipeline use, `summary --format sarif --fail-on-severity <sev>` / `--fail-on <cat[,cat]>` returns exit `0` (clean), `2` (gate hit), `1` (bad args / unreadable file); see `docs/ci.md` in the repo.
