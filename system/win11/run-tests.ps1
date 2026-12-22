<#
.SYNOPSIS
    Runs the automated Part 2 and Signet verification test suites on Windows 11.
.DESCRIPTION
    Executes core pipeline, Streamlit UI, evaluation, experiment runner, local
    bridge, and Signet desktop workbench tests using system\.venv\Scripts\python.exe
    from the repository root and summarises pass/fail counts.
#>
[CmdletBinding()]
param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$SystemDir = Join-Path $RepoRoot "system"
$VenvPython = Join-Path $SystemDir ".venv\Scripts\python.exe"

Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "  Signet - Automated Verification Test Suite" -ForegroundColor DarkYellow
Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "Repository root : $RepoRoot" -ForegroundColor DarkGray
Write-Host ""

if (-not (Test-Path $VenvPython)) {
    Write-Host "[Error] Local Python virtual environment was not found at $VenvPython." -ForegroundColor Red
    Write-Host "Run 1-Setup-Windows11.cmd first to create system\.venv."
    exit 1
}

$suites = @(
    "system\tests\test_pipeline.py",
    "system\tests\test_app_ui.py",
    "system\tests\test_data_and_eval.py",
    "system\tests\test_experiment_runner.py",
    "system\extension\test_bridge.py",
    "system\desktop\test_workbench.py"
)

# Isolate classifier env vars so untrained-head assertions in test_pipeline.py are deterministic
$savedEnv = @{
    HF_HUB_OFFLINE           = $env:HF_HUB_OFFLINE
    TRANSFORMERS_OFFLINE     = $env:TRANSFORMERS_OFFLINE
    HF_HUB_DISABLE_TELEMETRY = $env:HF_HUB_DISABLE_TELEMETRY
    PYTHONDONTWRITEBYTECODE  = $env:PYTHONDONTWRITEBYTECODE
    PYTHONUNBUFFERED         = $env:PYTHONUNBUFFERED
    PHISHING_FREEZE_MANIFEST = $env:PHISHING_FREEZE_MANIFEST
    PHISHING_MODEL_DIR       = $env:PHISHING_MODEL_DIR
}

$results = @()
$passedCount = 0
$failedCount = 0
$pipelineFailed = $false

Push-Location $RepoRoot
try {
    $env:HF_HUB_OFFLINE = "1"
    $env:TRANSFORMERS_OFFLINE = "1"
    $env:HF_HUB_DISABLE_TELEMETRY = "1"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    $env:PYTHONUNBUFFERED = "1"
    Remove-Item Env:PHISHING_FREEZE_MANIFEST -ErrorAction SilentlyContinue
    Remove-Item Env:PHISHING_MODEL_DIR -ErrorAction SilentlyContinue

    $index = 0
    foreach ($relPath in $suites) {
        $index++
        $fullPath = Join-Path $RepoRoot $relPath
        Write-Host ("[{0}/{1}] Running {2} ..." -f $index, $suites.Count, $relPath) -ForegroundColor Cyan

        if (-not (Test-Path $fullPath)) {
            Write-Host ("[FAIL] Test file not found: {0}" -f $relPath) -ForegroundColor Red
            $failedCount++
            $results += @{ Suite = $relPath; Status = "MISSING"; ExitCode = 1 }
            continue
        }

        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $global:LASTEXITCODE = 0
            & $VenvPython $fullPath
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }

        if ($code -eq 0) {
            Write-Host ("[PASS] {0}" -f $relPath) -ForegroundColor Green
            $passedCount++
            $results += @{ Suite = $relPath; Status = "PASS"; ExitCode = 0 }
        } else {
            Write-Host ("[FAIL] {0} (exit code {1})" -f $relPath, $code) -ForegroundColor Red
            $failedCount++
            if ($relPath -eq "system\tests\test_pipeline.py") {
                $pipelineFailed = $true
            }
            $results += @{ Suite = $relPath; Status = "FAIL"; ExitCode = $code }
        }
        Write-Host ""
    }
} finally {
    Pop-Location
    foreach ($key in $savedEnv.Keys) {
        if ($null -eq $savedEnv[$key]) {
            Remove-Item ("Env:" + $key) -ErrorAction SilentlyContinue
        } else {
            Set-Item ("Env:" + $key) -Value $savedEnv[$key]
        }
    }
}

Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "  Test Summary" -ForegroundColor DarkYellow
Write-Host "============================================================" -ForegroundColor DarkYellow
foreach ($row in $results) {
    $colour = if ($row.Status -eq "PASS") { "Green" } else { "Red" }
    Write-Host ("  [{0,-7}] {1}" -f $row.Status, $row.Suite) -ForegroundColor $colour
}
Write-Host ""
Write-Host ("  Total suites : {0}   Passed : {1}   Failed : {2}" -f $suites.Count, $passedCount, $failedCount) -ForegroundColor $(if ($failedCount -eq 0) { "Green" } else { "Red" })
Write-Host ""

if ($pipelineFailed) {
    Write-Host "[Note] If test_pipeline.py failed on a brand-new offline PC because the base" -ForegroundColor Yellow
    Write-Host "       'distilbert-base-uncased' cache is absent, note that runtime inference uses" -ForegroundColor Yellow
    Write-Host "       the bundled frozen classifier directly. To also run untrained-head tests," -ForegroundColor Yellow
    Write-Host "       cache the base tokenizer/weights once while online." -ForegroundColor Yellow
    Write-Host ""
}

if ($failedCount -gt 0) {
    exit 1
}

if (-not $NoPause) {
    Read-Host "Press Enter to exit" | Out-Null
}
exit 0
