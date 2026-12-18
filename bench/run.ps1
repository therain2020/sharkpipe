# sharkpipe benchmark: build release, generate a large synthetic capture, time summary.
# Usage: pwsh bench/run.ps1 [-Cycles 500]
param([int]$Cycles = 500)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
}

cargo build --release --quiet
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$fixture = Join-Path $PSScriptRoot "bench.pcapng"
cargo run --release --quiet --example gen_fixture -- $fixture $Cycles | Out-Host

$exe = Join-Path $root "target\release\sharkpipe.exe"
$size = (Get-Item $exe).Length
"binary: {0:N1} MB" -f ($size / 1MB)

$runs = 5
$times = @()
for ($i = 0; $i -lt $runs; $i++) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $exe summary $fixture | Out-Null
    $sw.Stop()
    $times += $sw.Elapsed.TotalMilliseconds
}
$avg = ($times | Measure-Object -Average).Average
$min = ($times | Measure-Object -Minimum).Minimum
"sharkpipe summary: avg {0:N1} ms, min {1:N1} ms over {2} runs ({3} cycles)" -f $avg, $min, $runs, $Cycles

$script = "open(`"$($fixture.Replace('\','\\'))`") | filter(`"tls.handshake.type == 1`") | select(frame, ip.src, tls.handshake.extensions_server_name) | limit(5)"
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$null = $script | & $exe eval --stdin
$sw.Stop()
"sharkpipe eval (filter tls + select): {0:N1} ms" -f $sw.Elapsed.TotalMilliseconds
