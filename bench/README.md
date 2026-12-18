# Benchmarks

`run.ps1` builds the release binary, generates a deterministic synthetic capture
(`gen_fixture`, 25 frames per cycle — 26 every 10th cycle with an extra TCP RST)
and reports:

- release binary size
- average wall time of `sharkpipe summary <fixture>`
- wall time of a TLS ClientHello filter + field projection

```powershell
pwsh bench/run.ps1 -Cycles 500        # or: powershell -File bench\run.ps1 -Cycles 500
```

## Checked-in fixtures

`bench/bench.pcapng` (10,050 frames, 1.27 MB) and `bench/bench100k.pcapng`
(100,500 frames, 12.7 MB) were generated **before** `gen_fixture` changed from
21 to 25 frames per cycle, so they predate the newer findings (`http_basic_auth`,
`tcp_retransmission`, `tcp_zero_window`, `dns_nxdomain`, `icmp_unreachable`)
and the RST|ACK fix. They are kept for before/after timing comparisons.
Regenerate deterministically with the current generator:

```powershell
cargo run --release --example gen_fixture -- bench\bench.pcapng --frames 10000
cargo run --release --example gen_fixture -- bench\bench100k.pcapng --frames 100000
```

With the current generator `--frames N` uses `ceil(N / 25)` cycles of 25 frames
(plus one RST every 10th cycle): `--frames 100000` → 4,000 cycles → 100,400
frames; `gen_fixture demo.pcapng 4` → 101 frames (the checked-in `demo.pcapng`).
