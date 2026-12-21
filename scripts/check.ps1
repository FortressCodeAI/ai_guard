$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

Write-Host "[ai_guard] Checking formatting..."
cargo fmt --check

Write-Host "[ai_guard] Running clippy..."
cargo clippy --all-targets -- -D warnings

Write-Host "[ai_guard] Running tests..."
cargo test

Write-Host "[ai_guard] Scanning for accidental secrets..."
$pattern = "(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,})"
$matchesFound = Get-ChildItem -Path src,tests -Recurse -File -ErrorAction SilentlyContinue |
    Select-String -Pattern $pattern

if ($matchesFound) {
    $matchesFound | ForEach-Object { Write-Error $_.Line }
    exit 1
}

Write-Host "[ai_guard] All local checks passed."