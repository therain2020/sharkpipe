# Contributing to sharkpipe

Thanks for wanting to make sharkpipe better. This is a small, deterministic,
pure-Rust packet-analysis kernel — contributions that keep it fast, predictable,
and agent-friendly are very welcome.

## Build and test

Requirements: Rust stable (1.75+; developed on 1.100). No C toolchain or external
libraries are needed for the default build.

```powershell
cargo check --workspace
cargo test --workspace
cargo build --release
```

Notes:

- Windows: either the MSVC toolchain or the GNU toolchain (`x86_64-pc-windows-gnu`)
  works. On GNU, make sure `~/.cargo/bin` is on `PATH`.
- Live-capture tests and `tshark` bridge/differential tests **self-skip** when
  Npcap or `tshark` is not installed; the rest of the suite runs offline.
- `SHARKPIPE_DIFF=1 cargo test --workspace` enables the tshark differential
  corpus (requires `tshark` on `PATH`).
- Generate a deterministic synthetic capture: `cargo run --example gen_fixture -- demo.pcapng 4`
  (4 cycles = 101 frames, reproduces the checked-in `demo.pcapng`; 25 frames per cycle).
- Parallel work is easier with a private target dir:
  `$env:CARGO_TARGET_DIR = "<repo>\target\agent-<name>"`.

## Code layout

| Crate | Path | Responsibility |
|---|---|---|
| `sharkpipe-core` | `crates/sharkpipe-core` | Packet model, pcap/pcapng I/O, dissectors, flows/reassembly, stream post-pass, dfilter, invariants, findings, summary, export |
| `sharkpipe-tlsdecrypt` | `crates/sharkpipe-tlsdecrypt` | Zero-dependency crypto primitives + SSLKEYLOGFILE / PEM key parsing |
| `sharkpipe-bridge` | `crates/sharkpipe-bridge` | Optional `tshark` subprocess fallback (field merge) |
| `sharkpipe-live` | `crates/sharkpipe-live` | Live capture through wpcap.dll (Npcap) / libpcap FFI |
| `sharkpipe-lang` | `crates/sharkpipe-lang` | Pipe DSL parser/evaluator, Session, inspect topics, GBNF |
| `sharkpipe-cli` | `crates/sharkpipe-cli` | `sharkpipe` binary |
| `sharkpipe-mcp` | `crates/sharkpipe-mcp` | stdio MCP server binary + lib |

`examples/gen_fixture.rs` generates deterministic test captures; `schemas/` holds
DDL protocol definitions; `tools/` holds test harnesses (e.g. tshark diff).

## Ground rules

- **Tiling invariant.** Every layer's `[start, end)` must tile `[0, frame_len)`
  with no gaps or overlaps. A dissector covers only its own header and delegates
  the rest to the next dissector or `data::dissect`. Reassembled stream layers
  are marked `reassembled: true` and are excluded from byte-range tiling.
- **Never panic on untrusted input.** Unknown or truncated input falls back to
  `data::dissect` plus an expert note. The parser is fed arbitrary capture files;
  malformed bytes must produce notes, not crashes.
- **Field catalog is a contract.** Field names must match
  `crates/sharkpipe-core/src/catalog.rs` (Wireshark-compatible names where
  possible). Adding a field means adding it to the catalog first.
- **MCP tool schema budget.** `tool_schema_chars() <= 2800` is enforced by a test.
  Do not grow the 4 tool schemas; put knowledge in `inspect` topics instead.
- **Deterministic output.** No hash-map iteration order in output, no timestamps.
  Same input → byte-identical output.
- **Keep public APIs stable.** Other crates compile against each other; changes
  to shared modules should be coordinated.
- **No new dependencies** without strong justification — the project is
  deliberately dependency-light (workspace deps: `serde`, `serde_json`, `regex`,
  `clap`, `thiserror`, `md-5`).

## Pull requests

1. Open an issue (bug report or feature request) for non-trivial changes and
   describe the behavior you want.
2. Fork, create a topic branch, and implement the change with tests.
3. Ensure `cargo test --workspace` and `cargo build --release` pass locally; CI
   runs the same on `windows-latest`.
4. Cover new behavior with a test (dissector fields, invariants, filter
   semantics, DSL output, CLI/MCP).
5. Update docs when the DSL / MCP surface / field catalog changes (`README.md`,
   `SKILL.md`, `inspect` topics, `catalog.rs`) and add an entry to
   `CHANGELOG.md` under `[Unreleased]`.
6. Open the PR using the template; CI must be green before merge.

## Reporting security issues

Please do **not** open public issues for parser crashes or memory-safety problems
in untrusted input handling — see [SECURITY.md](SECURITY.md).
