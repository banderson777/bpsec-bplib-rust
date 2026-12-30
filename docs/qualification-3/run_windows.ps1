# SPDX-License-Identifier: Apache-2.0
# Test the extracted helpers in separate builds. Keep the original event log.
param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $Directory
if (Test-Path -LiteralPath events) { throw 'Use a fresh helper directory' }
Copy-Item (Join-Path $PSScriptRoot 'windows.lock') Cargo.lock
$env:DECISION_FILE = Join-Path (Get-Location) 'events'
$env:RUSTFLAGS = '-A unused-parens'
rustc -Vv
foreach ($variant in 'original','measured') {
    Copy-Item "$variant.rs" "src/lib.rs" -Force
    Get-FileHash src/lib.rs | Select-Object -ExpandProperty Hash
    cargo test --offline --locked --target-dir "build-$variant" --lib -- --test-threads=1
    if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
}
Get-Content events
