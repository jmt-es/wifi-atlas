$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

cargo fmt --package atlas-core --package atlas-radio --package atlas-cli -- --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo clippy --workspace --all-targets --all-features -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo test --workspace --all-features
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo build --workspace --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$out = "target/loop-demo"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
cargo run -q -p atlas-cli -- demo --authorized --scope "WiFi Atlas loop demo" --output $out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "== LOOP OK =="
