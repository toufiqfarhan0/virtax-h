# SPDX-License-Identifier: Apache-2.0
$ErrorActionPreference = "Stop"

function Invoke-Checked {
  param([string]$Label, [scriptblock]$Cmd)
  Write-Host "=== $Label ==="
  & $Cmd
  if ($LASTEXITCODE -ne 0) {
    throw "FAILED ($LASTEXITCODE): $Label"
  }
}

Invoke-Checked "1. Rust workspace tests" { cargo test --workspace }
Invoke-Checked "2a. vx-ipv6 CLI plan" { cargo run --quiet --bin vx-ipv6 -- plan virtax-prod-eu 1 3 }
Invoke-Checked "2b. vx-ipv6 CLI ndp" { cargo run --quiet --bin vx-ipv6 -- ndp virtax-prod-eu 1 1 }
Invoke-Checked "2c. vx-ipv6 CLI trace" { cargo run --quiet --bin vx-ipv6 -- trace deny 2606:4700:4700::1111 443 }
Invoke-Checked "2d. vx-ipv6 CLI selftest" { cargo run --quiet --bin vx-ipv6 -- selftest }

Invoke-Checked "3a. Patch check ndp.rs" { rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ndp.rs -o "$env:TEMP\vx_ndp.rlib" }
Invoke-Checked "3b. Patch check ipv6_egress.rs" { rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ipv6_egress.rs -o "$env:TEMP\vx_egress.rlib" }
Invoke-Checked "3c. Patch check srv6_fabric.rs" { rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/srv6_fabric.rs -o "$env:TEMP\vx_srv6_fabric.rlib" }
Invoke-Checked "3d. Patch check network_v6.rs" { rustc --crate-type lib --edition 2021 patches/control/network_v6.rs -o "$env:TEMP\vx_net6.rlib" }
Invoke-Checked "3e. Python wire verifier & operator CLI syntax" { python -m py_compile scripts/vx-ipv6-ctl.py tests/interop/verify_ndp_frames.py; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; python tests/interop/verify_ndp_frames.py virtax-prod-eu }

Push-Location web
try {
  Invoke-Checked "4a. Web TS unit tests" { npm run test }
  Invoke-Checked "4b. Web typecheck" { npm run typecheck }
  Invoke-Checked "4c. Web production build" { npm run build }
} finally {
  Pop-Location
}

Write-Host "=== VERIFY ALL PASSED ==="
