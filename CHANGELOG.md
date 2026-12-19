# Changelog

All notable changes to sharkpipe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-19

### Fixed
- `npm-publish.yml` publishes the staged packages via `./staged/<key>` (a bare
  `staged/win32-x64` was parsed by npm as a GitHub shorthand spec) and restores
  the `.npmrc` `//registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN}` placeholder
  for the legacy token path after dropping `setup-node`'s `registry-url`.
- `sharkpipe-live` test `capture_requires_device` accepts `Permission` on
  unprivileged macOS runners (BPF device open fails before device validation).

### Changed
- `npm-publish.yml` supports npm **Trusted Publishing (OIDC)**: the publish job
  has `id-token: write`, uses Node 24 with npm CLI >= 11.5.1, and authenticates
  via OIDC (with provenance) when no `NPM_TOKEN` secret is set; a legacy token
  secret is still honored if present. `docs/npm.md` and `docs/PUBLISHING.md`
  document the bootstrap + migration steps.

## [0.6.0] - 2026-12-19

### Added
- Browser playground at <https://therain2020.github.io/sharkpipe/> (`site/`): single
  page, drag & drop any pcap/pcapng, built-in `demo.pcapng`, runs entirely in-browser
  via WebAssembly, nothing uploaded; `pages.yml` builds the wasm (opt-level `z`),
  asserts < 1.5 MiB and no external resource references, and deploys `site/`.
- `sharkpipe-wasm` crate: bare C ABI (`sharkpipe_alloc`, `sharkpipe_free`,
  `sharkpipe_eval`, `sharkpipe_version`) returning a `{ok, text, data, error}` JSON
  envelope, plus ES-module glue `crates/sharkpipe-wasm/js/sharkpipe.mjs`
  (`loadSharkpipe(...)`) for browsers and Node 18+; Node smoke test `js/smoke.mjs`.
  Module is ~1.33 MiB with `opt-level = "z"` (~1.45 MiB at the default release
  opt-level). On wasm there is no filesystem/socket: captures are passed as bytes,
  path-based `open`/options are rejected, `resolve=true` errors.
- npm distribution `@sharkpipe/cli` with platform packages
  `@sharkpipe/{win32-x64,linux-x64,darwin-x64,darwin-arm64}` as `optionalDependencies`
  (esbuild-style); JS bin shims `sharkpipe` and `sharkpipe-mcp` plus a `cli` alias bin
  (so `npx @sharkpipe/cli ...` resolves); `mcpName` field for MCP registry ownership;
  staging tool `npm/scripts/stage.mjs`; local end-to-end smoke `npm/scripts/smoke.mjs`;
  `npm-publish.yml` (release published / `v*` tag poll / `workflow_dispatch`; skips
  without `NPM_TOKEN`; idempotent per version).
- Cross-platform release matrix in `release.yml`: windows-latest x86_64 (zip, nested
  top-level folder), ubuntu-latest x86_64 glibc, ubuntu-latest x86_64 musl
  (EXPERIMENTAL, `continue-on-error`), macos-15-intel x86_64, macos-15 arm64;
  assets `sharkpipe-v<TAG>-{windows-x86_64.zip,linux-x86_64.tar.gz,
  linux-x86_64-musl.tar.gz,macos-x86_64.tar.gz,macos-arm64.tar.gz}` and an
  aggregated `SHA256SUMS.txt`.
- CI: `cargo test --workspace` + release build on `windows-latest`, `ubuntu-latest`,
  `macos-latest`; best-effort Linux loopback live-capture smoke (prints `SKIP` and
  passes when the environment can't capture); wasm job (build, Node smoke test,
  < 1.5 MiB assert).
- CI gate: `sharkpipe summary FILE [--format text|json|sarif]
  [--fail-on-severity info|low|medium|high] [--fail-on <cat[,cat]>]` with exit codes
  `0` no match, `2` finding matched, `1` config/usage error; SARIF 2.1.0 output
  (16 rules, level map high→error / medium→warning / low,info→note, `properties`
  `{severity, frames}`); repo-root composite GitHub Action `action.yml` (inputs
  `path`, `fail-on-severity`, `fail-on`, `sarif-file`, `version`; downloads and
  checksum-verifies the linux-x86_64 release tarball); `docs/ci.md`.
- Token budget: global `--max-tokens N` on CLI text output (`summary`, `list`,
  `eval`, `inspect`); DSL `budget(n)` / `budget()` (session-level, works over MCP
  without schema change); heuristic `ceil(chars / 4)`; deterministic truncation
  appends `\n[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]`;
  budget too small for the marker is an error (CLI exits 1); structured data
  (`--json`, `data`) is never truncated and gains `"truncated": true` when a JSON
  object's text was cut; documented in the `inspect limits` topic.
- Protocol depth: zero-dependency DEFLATE/zlib/gzip inflate
  (`crates/sharkpipe-core/src/inflate.rs`, 16 MiB output cap) enabling gRPC
  gzip-compressed message bodies (gunzip → protobuf decode; new field
  `grpc.encoding`); QUIC 0-RTT decryption from the keylog
  `CLIENT_EARLY_TRAFFIC_SECRET` and RFC 9001 §6 key updates (Key Phase bit,
  next-generation secrets via `quic ku`; new field `quic.key_phase`).
- Packaging: Scoop / winget / Homebrew manifest templates in `packaging/`, generator
  `tools/gen-packaging.mjs`, validator `tools/check-packaging.mjs`; MCP registry
  `server.json` (`io.github.therain2020/sharkpipe`, npm `@sharkpipe/cli`, stdio,
  `npx @sharkpipe/cli mcp`); publishing checklist `docs/PUBLISHING.md` and
  `docs/npm.md`.

### Changed
- MCP `eval` text follows the session budget set by DSL `budget(n)`; when truncated,
  `structuredContent.data` gains `"truncated": true` (the data itself is intact).
  The 4-tool MCP schema is unchanged (≤ 2800 chars).
- QUIC short-header header-protection mask corrected to the RFC-correct `0x1f`.
- Release workflow rewritten as a matrix with explicit runner labels
  (`macos-15-intel` for x86_64, `macos-15` for arm64); `SHA256SUMS.txt` is
  aggregated in the publish job.
- wasm builds in CI and Pages use `profile.release.opt-level = "z"`.
- README and SKILL.md rewritten for v0.6.0 (playground, npx install, CI gate,
  token budget, comparison with wrapper-style Wireshark MCP servers); version
  bumped to 0.6.0.

### Fixed
- Test temp-file name collision that made parallel test runs flaky.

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

[0.6.1]: https://github.com/therain2020/sharkpipe/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.6.0
[0.5.0]: https://github.com/therain2020/sharkpipe/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.4.0
[0.3.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.3.0
[0.2.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.2.0
[0.1.0]: https://github.com/therain2020/sharkpipe/releases/tag/v0.1.0
