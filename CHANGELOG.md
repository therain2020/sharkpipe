# Changelog

All notable changes to sharkpipe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-19

### Added
- Checked-in `demo.pcapng` (101 frames, 12,932 bytes): deterministic synthetic capture
  (ARP, DHCP, HTTP with Basic auth + retransmission + zero window, DNS + NXDOMAIN, TLS
  ClientHello with SNI/JA3, ICMP echo + unreachable, NTP, TCP RST) with 7 findings;
  reproduce with `cargo run --example gen_fixture -- demo.pcapng 4`.
- `gen_fixture` now emits 25 frames per cycle (was 20; 26 every 10th cycle) with richer
  per-cycle traffic: HTTP Basic auth header, retransmitted request, zero-window ACK,
  DNS NXDOMAIN pair, ICMP destination unreachable, and an RST|ACK reset.
- Global `--key <PEM>` CLI flag (RSA private key for RSA key-exchange TLS decryption) so
  `sharkpipe --key server.pem summary FILE` works; matches `open(key=...)`.
- `inspect recipes` topic with 10 common analysis recipes (pipe scripts + fields).
- `sharkpipe mcp --print-config` prints a ready-to-paste `mcpServers` JSON block for the
  current executable.
- MCP: `eval` returns `structuredContent` (the Output JSON) alongside text; `initialize`
  returns workflow `instructions`; the `export` tool accepts `fields`, `mode`, `limit`.
- CI workflow (`cargo test --workspace` + release build on `windows-latest`) and a
  tag-triggered Release workflow publishing `sharkpipe-v<TAG>-windows-x86_64.zip` and
  `SHA256SUMS.txt`.
- `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, issue templates and PR template.
- Crate metadata (`repository`, `homepage`, `keywords`, `categories`).

### Changed
- `eval` prints every statement's output in order (multi-statement scripts);
  `-e` and `--stdin` are mutually exclusive and error instead of waiting on stdin.
- `summary` lists findings inline (up to 8 lines: severity, category, frames) instead of
  only the count.
- `select()` on an unknown field errors with a did-you-mean suggestion instead of an
  empty column; `inspect fields` hints `fields:<proto>`; unknown `inspect` topics and
  mistyped CLI subcommands get suggestions.
- `inspect("schema")` no longer claims `undo()` is a DSL command (undo is a session/tx
  operation).
- `gen_fixture --frames N` maps to `ceil(N / 25)` cycles.
- README and SKILL.md rewritten for first-contact adoption with re-measured tshark vs
  sharkpipe output sizes and timings; version bumped to 0.5.0.

## [0.4.0] - 2026-12-19

### Added
- DDL v2 protocol description language: `if` conditions, `switch` dispatch,
  `length_from`/`count_from`, `enum_map`, `bits`, nested `block`, `tlv_delta`
  and `shift` primitives; built-in `schemas/coap.json`.
- ASN.1 module loader and BER-driven decoding for LDAP (RFC 4511 subset) and
  SNMPv3 USM header/security parameters.
- Protocol pack: FTP, SIP (UDP + TCP), RTP (heuristic), DHCPv6, Kerberos (BER).
- TLS 1.0/1.1 CBC decryption (zero-dependency MD5, legacy PRF, HMAC-SHA1) and
  DTLS handshake fragment reassembly.
- tshark bridge 2.0: batch EK field merge (`tshark.f.*`) and a tshark-compatible
  CLI subcommand `sharkpipe tshark -r FILE [-Y ...] [-T fields -e ...] [-c N]`.
- Deterministic mutation fuzz tests and an extended tshark differential corpus.

## [0.3.0] - 2026-12-18

### Added
- QUIC v1/v2 (Initial decryption, CRYPTO→TLS fields, STREAM reassembly) and
  HTTP/3 + QPACK.
- SMB2, PostgreSQL, MySQL, Redis, WireGuard, DTLS (SNI/ALPN/JA3), RADIUS,
  SNMP v1/v2c, gRPC over HTTP/2 + schema-less protobuf.
- TLS 1.2 CBC suites and RSA key exchange via PEM private key
  (`open(key=...)`, `--key`); X.509 certificate dissection.
- Name/context resolution (DNS map, IP scope, OUI vendors, port service names,
  opt-in reverse DNS), `tcp.analysis.*` fields, `stats()`, `endpoints()`,
  `timeline(bucket=...)`.
- Display-filter parity (word operators, bitmask, slices, ranges, functions) and
  schema-driven protocol definitions for unknown payloads.
- Filter pushdown with lazy full re-dissection, parallel stream post-pass,
  live capture BPF filter + rotation, tshark differential harness.

## [0.2.0] - 2026-12-18

### Added
- Stream-level application dissection with TCP reassembly and per-byte frame
  attribution, plus IPv4/IPv6 fragment reassembly.
- TLS decryption (TLS 1.2 AEAD / TLS 1.3) from `SSLKEYLOGFILE` via the
  zero-dependency `sharkpipe-tlsdecrypt` crate.
- HTTP/2 (HPACK), WebSocket, MQTT 3.1.1, SMTP; optional `tshark` bridge fallback.
- Live capture through Npcap (`sharkpipe live`).

## [0.1.0] - 2026-12-18

### Added
- Initial release: `sharkpipe` CLI and `sharkpipe-mcp` stdio server (4 tools,
  schema ≤ 2800 chars).
- pcap/pcapng read/write, Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/ICMP/ICMPv6,
  DNS/DHCP/NTP/TLS records/HTTP/1.x/SSH banner dissectors.
- Flow table, display-filter engine, Pipe DSL + `Session` + `tx`, dissection
  invariants gate, deterministic findings, summary and export.

[0.5.0]: https://github.com/therain2020/sharkpipe/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.4.0
[0.3.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.3.0
[0.2.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.2.0
[0.1.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.1.0
