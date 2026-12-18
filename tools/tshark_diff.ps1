# tshark differential test runner (M24).
#
# Locates tshark (PATH, or the default Windows install location), exports
# SHARKPIPE_DIFF=1 (and TSHARK=<path> for the Rust harness), then runs:
#   cargo test -p sharkpipe-core --test tshark_diff -- --nocapture
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File tools\tshark_diff.ps1
#
# If tshark is missing the Rust test skips gracefully (exit 0) with a notice.

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
if ($env:Path -notlike "*\.cargo\bin*") {
    $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
}
$env:SHARKPIPE_DIFF = "1"

$tshark = $null
$cmd = Get-Command tshark -ErrorAction SilentlyContinue
if ($cmd) { $tshark = $cmd.Source }
if (-not $tshark) {
    $candidates = @(
        "C:\Program Files\Wireshark\tshark.exe",
        "C:\Program Files (x86)\Wireshark\tshark.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { $tshark = $c; break }
    }
}

if (-not $tshark) {
    Write-Host "tshark not found (PATH or C:\Program Files\Wireshark). The Rust test will skip gracefully." -ForegroundColor Yellow
} else {
    Write-Host "Using tshark: $tshark"
    & $tshark -v | Select-Object -First 1
    if (-not $env:TSHARK) { $env:TSHARK = $tshark }
}

Push-Location $repo
try {
    & cargo test -p sharkpipe-core --test tshark_diff -- --nocapture
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}

if ($code -ne 0) {
    Write-Host "tshark differential test FAILED (exit $code)" -ForegroundColor Red
    exit $code
}
Write-Host "tshark differential test passed" -ForegroundColor Green
exit 0
