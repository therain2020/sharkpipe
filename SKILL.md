---
name: sharkpipe
description: Analyze pcap/pcapng captures with the sharkpipe CLI or MCP server — summarize traffic, filter with Wireshark-style display filters, project fields, follow TCP/UDP streams, and list deterministic findings. Use when a task involves packet captures, network traffic analysis, or Wireshark/tshark-style investigation.
---

# sharkpipe — packet analysis for agents

`sharkpipe` is a headless packet analyzer built for agents. Prefer it over raw `tshark` when you need compact, deterministic, frame-referenced answers. It reads `.pcap` and `.pcapng` only, dissects Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/ICMP/ICMPv6 + DNS, DHCP, NTP, TLS (record + ClientHello/ServerHello, SNI/ALPN/JA3), HTTP/1.x, SSH banner, and reports unknown payloads as `data`.

## Entry points

- CLI: `sharkpipe eval -e '<pipe script>' [--json] [--strict]`
- CLI: `sharkpipe summary <file> [--json]`
- CLI: `sharkpipe inspect [topic]`
- MCP (stdio): `sharkpipe mcp` — tools: `eval`, `inspect`, `tx`, `export`

## Workflow

1. `open(path) | summary()` — get frame count, protocols, streams, finding count before anything else.
2. Narrow with `filter("...")` (Wireshark display-filter subset). Quote the filter as a string.
3. Project only what you need: `select(frame, ip.src, ip.dst, tcp.dstport) | limit(20)`.
4. Drill into one frame: `show(frame = 42)`.
5. Reassemble a conversation: `follow(stream = 0, mode = "ascii", limit = 4096)`.
6. Check the deterministic findings table: `findings()` (tcp_retransmission, tcp_rst, dns_nxdomain, tls_deprecated_version, tls_no_sni, http_cleartext, http_basic_auth, icmp_unreachable, checksum_bad, truncated_capture).
7. Export evidence: `export(format = "pcapng", path = "suspicious.pcapng")` (uses current selection), `export(format = "csv", path = "rows.csv", fields = [frame.number, dns.qry.name])`.

## Filter syntax cheat-sheet

- Logical: `&&` / `and`, `||` / `or`, `!` / `not`, parentheses.
- Compare: `==`, `!=`, `<`, `>`, `<=`, `>=`, `contains`, `matches` / `~` (regex), `in {80 443}`.
- Presence: bare protocol (`tls`, `dns`, `tcp`) or bare field (`http.host`).
- Examples:
  - `tls.handshake.type == 1 && tls.handshake.extensions_server_name`
  - `dns.flags.response == 0 && dns.qry.type == 16` (TXT queries)
  - `ip.src == 10.0.0.5 && tcp.port == 443`
  - `http.request.method == "POST"`
  - `tcp.flags.syn == 1 && tcp.flags.ack == 0`
  - `frame.protocols contains "http"`
- Multi-valued fields: `==` matches if any value matches; `!=` matches only if no value matches. IPs are normalized (`fe80::1` == full form).

## Field names

Wireshark-compatible: `frame.number`, `frame.len`, `frame.protocols`, `ip.src`, `ip.dst`, `ip.proto`, `ip.ttl`, `ipv6.src`, `tcp.srcport`, `tcp.dstport`, `tcp.stream`, `tcp.flags.syn`, `tcp.len`, `udp.port`, `dns.qry.name`, `dns.qry.type`, `dns.a`, `dns.flags.rcode`, `tls.handshake.extensions_server_name`, `tls.handshake.ja3`, `tls.handshake.version`, `http.request.method`, `http.request.uri`, `http.host`, `http.response.code`, `dhcp.option.dhcp`, `ntp.flags.mode`, `ssh.software`, `data.len`, …

Don't guess — call `sharkpipe inspect fields:<proto>` or `inspect protocol:<proto>` (via CLI or the MCP `inspect` tool) to get the exact list for the protocol you need. `inspect topics` lists all topics.

## Rules of thumb

- Always `summary()` first; don't dump packets into context.
- Prefer `select` with few fields and `limit`; default row cap is 50.
- Use `tx(checkpoint)` before a long investigation if you want to roll back session state (`tx(rollback)` / `tx(undo)` / `tx(reset)`).
- Every finding and `show()` references 1-based **frame numbers** — cite them so a human can open the capture in Wireshark.
- If a filter errors with `unknown field`, the protocol isn't dissected in v1 (fall back to `data` / port heuristics) — check `inspect protocols`.
