<#
.SYNOPSIS
    Launches the Part 2 Core Streamlit phishing-email analysis interface on Windows 11.
.DESCRIPTION
    Configures offline Hugging Face flags and the verified frozen DistilBERT manifest,
    auto-detects an installed local Ollama llama3.1:8b commentary model on 127.0.0.1:11434,
    and runs Streamlit bound strictly to 127.0.0.1.
#>
[CmdletBinding()]
param(
    [int]$Port = 8501,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

if ($Port -lt 1024 -or $Port -gt 65535) {
    Write-Host "[Error] Port must be an integer between 1024 and 65535 (got $Port)." -ForegroundColor Red
    exit 1
}

function Resolve-FreezeManifestPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SystemDir
    )

    if (-not [string]::IsNullOrWhiteSpace($env:PHISHING_FREEZE_MANIFEST)) {
        if (Test-Path $env:PHISHING_FREEZE_MANIFEST) {
            return $env:PHISHING_FREEZE_MANIFEST
        }
        Write-Host "[Warn] PHISHING_FREEZE_MANIFEST points to a missing file; checking bundled locations." -ForegroundColor Yellow
    }

    $deploymentManifest = Join-Path $SystemDir "data\deployment\classifier\freeze_manifest.json"
    if (Test-Path $deploymentManifest) {
        return $deploymentManifest
    }
    $trainingManifest = Join-Path $SystemDir "data\training\t7-pooled-2026-11-23\freeze_manifest.json"
    if (Test-Path $trainingManifest) {
        return $trainingManifest
    }
    return $null
}

function Get-LocalOllamaStatus {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get -TimeoutSec 2 -ErrorAction Stop
        $models = @()
        if ($resp -and $resp.models) {
            foreach ($item in $resp.models) {
                if ($item -and $item.name) {
                    $models += [string]$item.name
                }
            }
        }
        return @{
            Reachable = $true
            Models    = $models
        }
    } catch {
        return @{
            Reachable = $false
            Models    = @()
        }
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$SystemDir = Join-Path $RepoRoot "system"
$VenvPython = Join-Path $SystemDir ".venv\Scripts\python.exe"
$AppPy = Join-Path $SystemDir "src\app.py"

Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "  Signet - Core Streamlit Local Analysis Interface" -ForegroundColor DarkYellow
Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "Repository root : $RepoRoot" -ForegroundColor DarkGray

if (-not (Test-Path $VenvPython)) {
    Write-Host "[Error] Local Python virtual environment was not found at $VenvPython." -ForegroundColor Red
    Write-Host "Run 1-Setup-Windows11.cmd first to create system\.venv and verify the classifier."
    exit 1
}

if (-not (Test-Path $AppPy)) {
    Write-Host "[Error] Streamlit entry script was not found at $AppPy." -ForegroundColor Red
    exit 1
}

$manifestPath = Resolve-FreezeManifestPath -SystemDir $SystemDir
if (-not $manifestPath) {
    Write-Host "[Error] Frozen DistilBERT manifest was not found under system\data\deployment\classifier or system\data\training." -ForegroundColor Red
    exit 1
}

if ([string]::IsNullOrWhiteSpace($env:PHISHING_MODEL_DIR)) {
    $env:PHISHING_FREEZE_MANIFEST = $manifestPath
}
$env:HF_HUB_OFFLINE = "1"
$env:TRANSFORMERS_OFFLINE = "1"
$env:HF_HUB_DISABLE_TELEMETRY = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:PYTHONUNBUFFERED = "1"

Write-Host "[OK] Frozen manifest : $manifestPath" -ForegroundColor Green

# Probe local Ollama on loopback (2s timeout)
$olState = Get-LocalOllamaStatus
if ($olState.Reachable) {
    $selectedModel = $null
    if (-not [string]::IsNullOrWhiteSpace($env:PHISHING_OLLAMA_MODEL)) {
        $selectedModel = $env:PHISHING_OLLAMA_MODEL.Trim()
    } else {
        $lowerMap = @{}
        foreach ($m in $olState.Models) {
            $k = $m.ToLowerInvariant()
            if (-not $lowerMap.ContainsKey($k)) {
                $lowerMap[$k] = $m
            }
        }
        if ($lowerMap.ContainsKey("llama3.1:8b-instruct-q2_k")) {
            $selectedModel = $lowerMap["llama3.1:8b-instruct-q2_k"]
        } elseif ($lowerMap.ContainsKey("llama3.1:8b")) {
            $selectedModel = $lowerMap["llama3.1:8b"]
        } else {
            $fallback = $olState.Models | Where-Object { $_.ToLowerInvariant().StartsWith("llama3.1:8b") } | Select-Object -First 1
            if ($fallback) {
                $selectedModel = $fallback
            }
        }
    }

    if ($selectedModel) {
        $env:PHISHING_OLLAMA_MODEL = $selectedModel
        $env:PHISHING_OLLAMA_USE_MMAP = "1"
        Write-Host "[OK] Local Ollama    : reachable (commentary model: $selectedModel, mmap=1)" -ForegroundColor Green
    } else {
        Write-Host "[Info] Local Ollama is reachable, but no llama3.1:8b* model is installed." -ForegroundColor Yellow
        Write-Host "       Stage 1 DistilBERT classification still runs offline. Pull a model with:" -ForegroundColor DarkGray
        Write-Host "         ollama pull llama3.1:8b-instruct-q2_K" -ForegroundColor DarkGray
    }
} else {
    Write-Host "[Info] Local Ollama service is not running on 127.0.0.1:11434." -ForegroundColor Yellow
    Write-Host "       Stage 1 DistilBERT classification runs fully offline without Ollama." -ForegroundColor DarkGray
    Write-Host "       Optional Stage 2 commentary becomes available once Ollama is running." -ForegroundColor DarkGray
}

$targetUrl = "http://127.0.0.1:$Port"
$headlessValue = if ($NoBrowser) { "true" } else { "false" }

Write-Host ""
Write-Host "Starting local Streamlit server on $targetUrl ..." -ForegroundColor Cyan
Write-Host "Press Ctrl+C in this window to stop the server." -ForegroundColor Yellow
Write-Host ""

# Load .streamlit/config.toml from repo root if present, otherwise from system\
$rootConfig = Join-Path $RepoRoot ".streamlit\config.toml"
if (Test-Path $rootConfig) {
    $workDir = $RepoRoot
    $appTarget = "system\src\app.py"
} else {
    $workDir = $SystemDir
    $appTarget = "src\app.py"
}

Push-Location $workDir
try {
    & $VenvPython -m streamlit run $appTarget `
        --server.address 127.0.0.1 `
        --server.port $Port `
        --server.headless $headlessValue `
        --browser.gatherUsageStats false
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
}

if ($exitCode -ne 0) {
    Write-Host "[Error] Streamlit exited with code $exitCode." -ForegroundColor Red
    exit $exitCode
}
exit 0
