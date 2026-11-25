# SPDX-License-Identifier: MIT OR Apache-2.0
# nova-tls package gate (0.33 «сервис» production-rework, 2026-11-24).
#
# Two mandatory steps, in order:
#   1. `nova check src --strict-effects` — the WHOLE package must type-check
#      under strict effects. The ONLY files allowed to FAIL are the deliberate
#      `src/neg/*` EXPECT_COMPILE_ERROR fixtures — any FAIL outside `src\neg\`
#      fails the gate (same lesson as nova-http: the non-strict gate does not
#      catch effect bombs that detonate only in a strict consumer CU).
#   2. `nova test src --full` — the full package test suite, INCLUDING the
#      neg lane (without --full the neg/* lane always SKIPs and the gate
#      silently under-covers; production-rework приёмка замечание 6 precedent).
#
# Prerequisites (see README "Building standalone"): `nova` on PATH or $env:NOVA,
# NOVA_STD_PATH, NOVA_CG_INCLUDE, NOVA_RT_DIR pointing at a Nova checkout.
# Optional: -TestTimeout <sec> is passed through to `nova test` (`--timeout`).

param(
    [int]$TestTimeout = 600
)

$ErrorActionPreference = "Stop"
$nova = if ($env:NOVA) { $env:NOVA } else { "nova" }

foreach ($v in @("NOVA_STD_PATH", "NOVA_CG_INCLUDE", "NOVA_RT_DIR")) {
    if (-not (Get-Item "env:$v" -ErrorAction SilentlyContinue)) {
        Write-Host "gate: env var $v is not set (see README 'Building standalone')" -ForegroundColor Red
        exit 1
    }
}

Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    # ── step 1: strict-effects check ────────────────────────────────────────
    Write-Host "gate step 1/2: nova check src --strict-effects" -ForegroundColor Cyan
    # NB: stderr merged via `cmd /c` — a bare `2>&1` on a native exe in
    # Windows PowerShell 5.1 wraps every stderr line in a NativeCommandError
    # record and (under $ErrorActionPreference = "Stop") aborts on the first
    # compiler *warning*.
    $checkOut = cmd /c "`"$nova`" check src --strict-effects 2>&1" | Out-String
    # Strip ANSI color codes before parsing.
    $plain = $checkOut -replace "`e\[[0-9;]*m", ""
    $failLines = $plain -split "`r?`n" | Where-Object { $_ -match "^FAIL:\s+(.+)$" } |
        ForEach-Object { ($_ -replace "^FAIL:\s+", "").Trim() }
    $unexpected = @($failLines | Where-Object { $_ -notmatch "^src[\\/]neg[\\/]" })
    if ($unexpected.Count -gt 0) {
        Write-Host "gate: strict-effects FAIL outside src/neg:" -ForegroundColor Red
        $unexpected | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        ($plain -split "`r?`n" | Where-Object { $_ -match "error:" }) | Select-Object -First 20 |
            ForEach-Object { Write-Host "  $_" }
        exit 1
    }
    if ($failLines.Count -eq 0 -and $plain -notmatch "PASS:") {
        Write-Host "gate: could not parse nova check output" -ForegroundColor Red
        Write-Host $plain
        exit 1
    }
    Write-Host ("gate: strict check clean (expected neg/* FAILs: {0})" -f $failLines.Count) -ForegroundColor Green

    # ── step 2: full test suite ─────────────────────────────────────────────
    Write-Host "gate step 2/2: nova test src --full" -ForegroundColor Cyan
    # `-v` is MANDATORY (NOVA-TEST.md nuance, reproduced 2026-11-25): without it
    # the runner drives lanes differently and the module CU hits the runner
    # timeout even though every test passes (clean Selectel reproduction:
    # no -v → TIMEOUT after 600 s; with -v → 54/54 PASS).
    if ($TestTimeout -gt 0) {
        & $nova test src --full -v --timeout $TestTimeout
    } else {
        & $nova test src --full -v
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "gate: nova test src --full failed" -ForegroundColor Red
        exit 1
    }
    Write-Host "gate: GREEN (strict check + full tests)" -ForegroundColor Green
} finally {
    Pop-Location
}
