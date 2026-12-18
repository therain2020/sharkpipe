# AGENTS.md — working on sharkpipe

Read `README.md` and the design doc at `D:\GitHub\plans\sharkpipe\design.md` first.

## Layout & ownership

| Crate | Path | Responsibility |
|---|---|---|
| `sharkpipe-core` | `crates/sharkpipe-core` | Packet model, pcap/pcapng I/O, dissectors, flows/reassembly, stream post-pass, dfilter, invariants, findings, summary, export |
| `sharkpipe-tlsdecrypt` | `crates/sharkpipe-tlsdecrypt` | Zero-dependency crypto primitives + SSLKEYLOGFILE parsing for TLS 1.2/1.3 decryption |
| `sharkpipe-bridge` | `crates/sharkpipe-bridge` | Optional `tshark` subprocess fallback for long-tail protocols |
| `sharkpipe-live` | `crates/sharkpipe-live` | Live capture through wpcap.dll (Npcap) FFI |
| `sharkpipe-lang` | `crates/sharkpipe-lang` | Pipe DSL parser/evaluator, Session, inspect topics, GBNF |
| `sharkpipe-cli` | `crates/sharkpipe-cli` | binary `sharkpipe` |
| `sharkpipe-mcp` | `crates/sharkpipe-mcp` | stdio MCP server binary + lib |

Rules:
- Keep each module's public API stable; other crates compile against it.
- Dissectors live in `crates/sharkpipe-core/src/dissect/<proto>.rs`. Datagram dissectors receive `(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder)` and must obey the **tiling invariant**: every layer's `[start, end)` must tile `[0, frame_len)` with no gaps/overlaps. A layer covers only its own header; delegate the rest to the next dissector or `data::dissect`.
- TCP application dissection is stream-level: `sharkpipe-core/src/stream.rs` reassembles both directions of every TCP flow (`ByteStream`, with per-byte frame attribution) after the per-frame pass and calls `http/http2/websocket/mqtt/smtp/ssh/dns/tls::dissect_stream`. Stream dissectors emit `StreamEvent`s, which are attached to the frame where the message completes as `Layer { reassembled: true, start: 0, end: 0 }` — reassembled layers are excluded from byte-range tiling and from `consumed`.
- Fragment reassembly (IPv4/IPv6) lives in `dissect/frag.rs`; fragments carry `data` layers, the completing frame gets reassembled transport/app layers, earlier fragment frames get `PendingNote`s applied after the per-frame loop.
- Unknown/truncated input must never panic: fall back to `data::dissect` + an expert note.
- Field names must match the contract in `plans/sharkpipe/design.md` §3 and `crates/sharkpipe-core/src/catalog.rs`. Adding a field = add to catalog first.
- MCP tool schema budget is a test: `tool_schema_chars() <= 2800` (~≤ 800 o200k tokens). Do not add fields to tool schemas without trimming elsewhere; put knowledge in `inspect` topics instead.
- Outputs must be deterministic: no hash-map iteration order in output, no timestamps.

## Build / test

Windows (PowerShell):

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo check --workspace
cargo test --workspace
```

Parallel agents should use their own target dir to avoid cargo lock contention:

```powershell
$env:CARGO_TARGET_DIR = "D:\GitHub\sharkpipe\target\agent-<name>"
```

Fixture generator (deterministic synthetic capture):

```powershell
cargo run --example gen_fixture -- demo.pcapng 30
```

## Definition of done for a change

1. `cargo test --workspace` green.
2. New behavior covered by a test (dissector fields, invariants, filter semantics, DSL output, CLI/MCP).
3. Invariants pass on new fixtures (`check_invariants`).
4. Docs updated if the DSL / MCP surface / field catalog changed (`README.md`, `SKILL.md`, `inspect` topics, `catalog.rs`).
