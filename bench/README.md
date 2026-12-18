# Benchmarks

`run.ps1` builds the release binary, generates a deterministic synthetic capture
(`gen_fixture`, 21 frames per cycle by default) and reports:

- release binary size
- average wall time of `sharkpipe summary <fixture>`
- wall time of a TLS ClientHello filter + field projection

```powershell
pwsh bench/run.ps1 -Cycles 500
```
