<#
.SYNOPSIS
    Prepares a clean Windows 11 machine to run Signet and the Part 2 phishing-email analyser locally.
.DESCRIPTION
    Checks repository path health, discovers Python 3.10+, creates system\.venv,
    installs CPU-only PyTorch and verified dependencies, runs an offline SHA-256
    integrity check on the frozen DistilBERT bundle (13 linked artefacts), and
    checks optional Node.js (Signet Desktop) and Ollama (Stage 2 commentary) setup.
#>
[CmdletBinding()]
param(
    [switch]$ForceRecreate,
    [switch]$NonInteractive,
    [switch]$NoPause,
    [switch]$SkipNode,
    [switch]$SkipOllama,
    [switch]$PullOllamaModel
)

$ErrorActionPreference = "Stop"

function Invoke-NativeCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [string[]]$Arguments = @()
    )

    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        $output = & $Command @Arguments 2>&1
        $code = $LASTEXITCODE
        return @{
            ExitCode = $code
            Output   = ($output | Out-String).Trim()
        }
    } catch {
        return @{
            ExitCode = -1
            Output   = $_.Exception.Message
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Test-PythonCandidate {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,
        [string[]]$PrefixArgs = @()
    )

    if ([string]::IsNullOrWhiteSpace($Executable)) {
        return $null
    }
    if ($Executable -like "*\Microsoft\WindowsApps\*") {
        return $null
    }

    $probeArgs = @()
    $probeArgs += $PrefixArgs
    $probeArgs += @(
        "-c",
        "import sys; print('{}.{}.{}|{}'.format(sys.version_info[0], sys.version_info[1], sys.version_info[2], sys.executable)); sys.exit(0 if sys.version_info >= (3, 10) else 1)"
    )

    $res = Invoke-NativeCapture -Command $Executable -Arguments $probeArgs
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.Output)) {
        return $null
    }

    $lastLine = ($res.Output -split "\r?\n" | Where-Object { $_ -match "\|" } | Select-Object -Last 1)
    if (-not $lastLine) {
        return $null
    }
    $parts = $lastLine -split "\|", 2
    $resolvedExe = $parts[1].Trim()
    if ($resolvedExe -like "*\Microsoft\WindowsApps\*") {
        return $null
    }

    return @{
        Launcher   = $Executable
        PrefixArgs = $PrefixArgs
        Version    = $parts[0].Trim()
        Executable = $resolvedExe
    }
}

function Find-SuitablePython {
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher -and $pyLauncher.Source) {
        foreach ($verFlag in @("-3.10", "-3.11", "-3.12", "-3")) {
            $found = Test-PythonCandidate -Executable $pyLauncher.Source -PrefixArgs @($verFlag)
            if ($found) {
                return $found
            }
        }
    }

    foreach ($name in @("python", "python3")) {
        $candidates = @(Get-Command $name -All -CommandType Application -ErrorAction SilentlyContinue)
        foreach ($candidate in $candidates) {
            if (-not $candidate -or -not $candidate.Source) {
                continue
            }
            $found = Test-PythonCandidate -Executable $candidate.Source
            if ($found) {
                return $found
            }
        }
    }

    if ($env:LOCALAPPDATA) {
        $stdRoot = Join-Path $env:LOCALAPPDATA "Programs\Python"
        if (Test-Path $stdRoot) {
            $dirs = Get-ChildItem -Path $stdRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match "^Python3(\d+)$" } |
                Sort-Object Name -Descending
            foreach ($dir in $dirs) {
                $candidateExe = Join-Path $dir.FullName "python.exe"
                if (Test-Path $candidateExe) {
                    $found = Test-PythonCandidate -Executable $candidateExe
                    if ($found) {
                        return $found
                    }
                }
            }
        }
    }

    return $null
}

function Find-NpmExecutable {
    param([string]$NodeExe)

    $cmd = Get-Command npm.cmd -CommandType Application -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }
    if ($NodeExe) {
        $sibling = Join-Path (Split-Path $NodeExe -Parent) "npm.cmd"
        if (Test-Path $sibling) {
            return $sibling
        }
    }
    $app = Get-Command npm -CommandType Application -ErrorAction SilentlyContinue
    if ($app -and $app.Source) {
        return $app.Source
    }
    return $null
}

function Find-OllamaExecutable {
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }
    if ($env:LOCALAPPDATA) {
        $stdPath = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
        if (Test-Path $stdPath) {
            return $stdPath
        }
    }
    return $null
}

function Find-OllamaGuiApp {
    param([string]$OllamaExe)
    $candidates = @()
    if ($OllamaExe) {
        $candidates += (Join-Path (Split-Path $OllamaExe -Parent) "ollama app.exe")
    }
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe")
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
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

function Resolve-FreezeManifestPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SystemDir
    )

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

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$SystemDir = Join-Path $RepoRoot "system"
$DesktopDir = Join-Path $SystemDir "desktop"
$VenvDir = Join-Path $SystemDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$RuntimeReq = Join-Path $SystemDir "docker\requirements-runtime.txt"
$CoreReq = Join-Path $SystemDir "requirements.txt"
$PyTorchCpuIndex = "https://download.pytorch.org/whl/cpu"
$RecommendedOllamaModel = "llama3.1:8b-instruct-q2_K"

Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "  Signet - Windows 11 First-Time Environment Setup" -ForegroundColor DarkYellow
Write-Host "============================================================" -ForegroundColor DarkYellow
Write-Host "Repository root : $RepoRoot" -ForegroundColor DarkGray
Write-Host ""

# 1. Path health check
$pathWarnings = @()
if ($RepoRoot.StartsWith("\\")) {
    $pathWarnings += "UNC network path detected (\\server\share)."
}
if ($RepoRoot -match "OneDrive") {
    $pathWarnings += "Path is inside OneDrive; cloud sync locks can interfere with .venv and Docker."
}
if ($RepoRoot.Length -gt 100) {
    $pathWarnings += "Path length is $($RepoRoot.Length) characters (> 100); long paths can break Windows pip or Electron."
}
if ($RepoRoot -match "^([A-Za-z]):\\") {
    try {
        $driveInfo = New-Object System.IO.DriveInfo($Matches[1])
        if ($driveInfo.DriveType -ne [System.IO.DriveType]::Fixed) {
            $pathWarnings += "Drive $($Matches[1]):\ is $($driveInfo.DriveType), not a local fixed drive."
        }
    } catch {
        # Ignore DriveInfo lookup errors on virtual mounts.
    }
}
if ($pathWarnings.Count -gt 0) {
    Write-Host "[Warn] Repository path health advisory:" -ForegroundColor Yellow
    foreach ($w in $pathWarnings) {
        Write-Host "       - $w" -ForegroundColor Yellow
    }
    Write-Host "       Recommended: extract this package to a short local NTFS path such as C:\Signet-FYP" -ForegroundColor Yellow
    Write-Host ""
} else {
    Write-Host "[OK] Local repository path looks healthy." -ForegroundColor Green
}

# 2. Python 3.10+ discovery
Write-Host "[Step 1/5] Checking Python 3.10+ runtime..." -ForegroundColor Cyan
$pyInfo = Find-SuitablePython
if (-not $pyInfo) {
    Write-Host "[Error] Python 3.10 or newer was not found (Microsoft Store placeholders are skipped)." -ForegroundColor Red
    Write-Host ""
    Write-Host "Install Python 3.11 using either option below, then run 1-Setup-Windows11.cmd again:"
    Write-Host "  Option A (winget): winget install Python.Python.3.11"
    Write-Host "  Option B (web)   : https://www.python.org/downloads/  (tick 'Add python.exe to PATH')"
    exit 1
}
Write-Host "[OK] Found Python $($pyInfo.Version) at $($pyInfo.Executable)" -ForegroundColor Green
Write-Host ""

# 3. Create or refresh system\.venv and install CPU-only dependencies
Write-Host "[Step 2/5] Preparing local virtual environment (system\.venv)..." -ForegroundColor Cyan
if ($ForceRecreate -and (Test-Path $VenvDir)) {
    Write-Host "Removing existing virtual environment (-ForceRecreate)..." -ForegroundColor Yellow
    Remove-Item -Path $VenvDir -Recurse -Force
}

if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating Python virtual environment at $VenvDir..." -ForegroundColor Yellow
    $venvArgs = @()
    $venvArgs += $pyInfo.PrefixArgs
    $venvArgs += @("-m", "venv", $VenvDir)
    & $pyInfo.Launcher @venvArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $VenvPython)) {
        Write-Host "[Error] Failed to create Python virtual environment at $VenvDir." -ForegroundColor Red
        exit 1
    }
    Write-Host "[OK] Created system\.venv." -ForegroundColor Green
} else {
    Write-Host "[OK] Reusing existing virtual environment at $VenvDir." -ForegroundColor Green
}

Write-Host "Upgrading pip inside system\.venv..." -ForegroundColor DarkGray
$pipUp = Invoke-NativeCapture -Command $VenvPython -Arguments @("-m", "pip", "install", "--upgrade", "pip")
if ($pipUp.ExitCode -ne 0) {
    Write-Host "[Warn] pip self-upgrade returned exit code $($pipUp.ExitCode); continuing with current pip." -ForegroundColor Yellow
}

$depsInstalled = $false
$depStrategy = ""
if (Test-Path $RuntimeReq) {
    Write-Host "Installing verified CPU Python runtime (prebuilt binary wheels only: requirements-runtime.txt + psutil)..." -ForegroundColor Yellow
    & $VenvPython -m pip install --only-binary=:all: --extra-index-url $PyTorchCpuIndex -r $RuntimeReq psutil
    if ($LASTEXITCODE -eq 0) {
        $depsInstalled = $true
        $depStrategy = "pinned CPU runtime + psutil (binary wheels)"
    } else {
        Write-Host "[Warn] Pinned runtime binary wheels are not all available for Python $($pyInfo.Version) (e.g. numpy==2.2.6 on Python 3.14)." -ForegroundColor Yellow
        Write-Host "       Skipping source builds (avoids unstable MinGW-W64 NumPy) and falling back to prebuilt wheels via system\requirements.txt..." -ForegroundColor Yellow
    }
}

if (-not $depsInstalled) {
    if (-not (Test-Path $CoreReq)) {
        Write-Host "[Error] Dependency file system\requirements.txt was not found." -ForegroundColor Red
        exit 1
    }
    & $VenvPython -m pip install --only-binary=:all: --upgrade --extra-index-url $PyTorchCpuIndex "torch==2.13.0+cpu" -r $CoreReq
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[Warn] Retrying without exact torch==2.13.0+cpu pin (still binary wheels only)..." -ForegroundColor Yellow
        & $VenvPython -m pip install --only-binary=:all: --upgrade --extra-index-url $PyTorchCpuIndex -r $CoreReq
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[Error] pip install failed with exit code $LASTEXITCODE." -ForegroundColor Red
        Write-Host "Check internet connectivity or install Python 3.11/3.12 (winget install Python.Python.3.12), then re-run 1-Setup-Windows11.cmd."
        exit 1
    }
    $depsInstalled = $true
    $depStrategy = "system\requirements.txt (prebuilt CPU binary wheels)"
}
Write-Host "[OK] Python dependencies ready ($depStrategy)." -ForegroundColor Green
Write-Host ""

# 4. Offline SHA-256 integrity self-check and frozen DistilBERT load test
Write-Host "[Step 3/5] Running offline SHA-256 verification and classifier self-check..." -ForegroundColor Cyan
$manifestPath = Resolve-FreezeManifestPath -SystemDir $SystemDir
if (-not $manifestPath) {
    Write-Host "[Error] Frozen classifier manifest was not found under system\data\deployment\classifier or system\data\training." -ForegroundColor Red
    exit 1
}
Write-Host "Manifest        : $manifestPath" -ForegroundColor DarkGray

$savedEnv = @{
    HF_HUB_OFFLINE           = $env:HF_HUB_OFFLINE
    TRANSFORMERS_OFFLINE     = $env:TRANSFORMERS_OFFLINE
    HF_HUB_DISABLE_TELEMETRY = $env:HF_HUB_DISABLE_TELEMETRY
    PYTHONDONTWRITEBYTECODE  = $env:PYTHONDONTWRITEBYTECODE
    PHISHING_FREEZE_MANIFEST = $env:PHISHING_FREEZE_MANIFEST
    PHISHING_MODEL_DIR       = $env:PHISHING_MODEL_DIR
}

$verifyCode = @'
import os
import sys
from pathlib import Path

repo_root = Path(os.environ["SIGNET_SETUP_REPO_ROOT"])
sys.path.insert(0, str(repo_root / "system" / "src"))

from experiment_runner import validate_freeze_manifest
from email_input import from_pasted_text
from classifier import DistilBertClassifier, LABELS

manifest_path = os.environ["PHISHING_FREEZE_MANIFEST"]
manifest, manifest_sha = validate_freeze_manifest(manifest_path)
links = manifest["artifact_links"]
clf = DistilBertClassifier()
if not clf.trained:
    raise RuntimeError("Frozen classifier did not report trained=True")

evidence = from_pasted_text("Subject: Meeting reminder\nPlease confirm our 2pm schedule tomorrow.")
sample = clf.classify(evidence.classifier_text())
if set(sample.probabilities.keys()) != set(LABELS):
    raise RuntimeError("Classifier output did not contain all three research labels")
prob_sum = sum(sample.probabilities.values())
if abs(prob_sum - 1.0) > 0.02:
    raise RuntimeError(f"Classifier probabilities summed to {prob_sum:.4f}")

print(
    f"[OK] Verified {len(links)} SHA-256 artifact links "
    f"(config={manifest.get('configuration')}, state={manifest.get('state')}, "
    f"T={clf.temperature:.2f}, manifest_sha256={manifest_sha[:12]}...)"
)
print(
    f"[OK] Offline DistilBERT smoke inference succeeded in {sample.latency_ms:.1f} ms "
    f"(verdict={sample.display_verdict()}, trained={clf.trained})"
)
'@

$offlineCheckOk = $false
try {
    $env:SIGNET_SETUP_REPO_ROOT = $RepoRoot
    $env:HF_HUB_OFFLINE = "1"
    $env:TRANSFORMERS_OFFLINE = "1"
    $env:HF_HUB_DISABLE_TELEMETRY = "1"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    $env:TQDM_DISABLE = "1"
    $env:PHISHING_FREEZE_MANIFEST = $manifestPath
    $env:PHISHING_MODEL_DIR = $null

    $verifyCode | & $VenvPython -
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[Error] Offline classifier verification failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit 1
    }
    $offlineCheckOk = $true
} finally {
    Remove-Item Env:SIGNET_SETUP_REPO_ROOT -ErrorAction SilentlyContinue
    Remove-Item Env:TQDM_DISABLE -ErrorAction SilentlyContinue
    foreach ($key in $savedEnv.Keys) {
        if ($null -eq $savedEnv[$key]) {
            Remove-Item ("Env:" + $key) -ErrorAction SilentlyContinue
        } else {
            Set-Item ("Env:" + $key) -Value $savedEnv[$key]
        }
    }
}
Write-Host ""

# 5. Optional Node.js LTS & Signet Desktop check
Write-Host "[Step 4/5] Checking optional Node.js LTS (Signet Desktop workbench)..." -ForegroundColor Cyan
$desktopStatus = "Not checked (-SkipNode)"
if (-not $SkipNode) {
    $nodeCmd = Get-Command node -CommandType Application -ErrorAction SilentlyContinue
    $nodeExe = if ($nodeCmd -and $nodeCmd.Source) { $nodeCmd.Source } else { $null }
    $npmExe = Find-NpmExecutable -NodeExe $nodeExe
    $electronPkgDir = Join-Path $DesktopDir "node_modules\electron"

    if ($nodeExe -and $npmExe) {
        $nodeVer = (& $nodeExe --version 2>$null | Out-String).Trim()
        Write-Host "[OK] Found Node.js $nodeVer" -ForegroundColor Green
        if (Test-Path $electronPkgDir) {
            Write-Host "[OK] Signet Desktop dependencies are already installed." -ForegroundColor Green
            $desktopStatus = "Ready (Node.js $nodeVer + Electron installed)"
        } else {
            $shouldInstallDesktop = $false
            if ($NonInteractive) {
                $shouldInstallDesktop = $true
            } else {
                $reply = Read-Host "Install Signet Desktop (Electron) dependencies via npm now? [Y/n]"
                if ([string]::IsNullOrWhiteSpace($reply) -or $reply.Trim().ToLowerInvariant() -eq "y") {
                    $shouldInstallDesktop = $true
                }
            }
            if ($shouldInstallDesktop) {
                Write-Host "Installing Signet Desktop dependencies in system\desktop..." -ForegroundColor Yellow
                Push-Location $DesktopDir
                $prevPref = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $global:LASTEXITCODE = 0
                    & $npmExe install
                    $npmExitCode = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevPref
                    Pop-Location
                }
                if ($npmExitCode -eq 0) {
                    Write-Host "[OK] Signet Desktop runtime installed." -ForegroundColor Green
                    $desktopStatus = "Ready (Node.js $nodeVer + Electron installed)"
                } else {
                    Write-Host "[Warn] npm install returned exit code $npmExitCode. Core Streamlit and Docker are unaffected." -ForegroundColor Yellow
                    $desktopStatus = "npm install failed (retry via 3-Launch-Signet-Desktop.cmd)"
                }
            } else {
                Write-Host "[Info] Skipped Electron install. You can install later by running 3-Launch-Signet-Desktop.cmd." -ForegroundColor DarkGray
                $desktopStatus = "Optional (Node.js $nodeVer present; npm install pending)"
            }
        }
    } else {
        Write-Host "[Info] Node.js (LTS) was not found. This is OPTIONAL:" -ForegroundColor DarkGray
        Write-Host "       - Core Streamlit (2-Launch-Streamlit-Core.cmd) and Docker (4-Docker-Offline.cmd) work without Node.js." -ForegroundColor DarkGray
        Write-Host "       - To use Signet Desktop, install Node.js LTS: winget install OpenJS.NodeJS.LTS  or  https://nodejs.org" -ForegroundColor DarkGray
        $desktopStatus = "Optional (Node.js not installed)"
    }
}
Write-Host ""

# 6. Optional Ollama & Llama 3.1 commentary check
Write-Host "[Step 5/5] Checking optional local Ollama (Stage 2 commentary)..." -ForegroundColor Cyan
$ollamaStatusText = "Not checked (-SkipOllama)"
if (-not $SkipOllama) {
    $ollamaExe = Find-OllamaExecutable
    $olState = Get-LocalOllamaStatus

    if ($ollamaExe -and -not $olState.Reachable) {
        Write-Host "Ollama binary found at $ollamaExe; checking if local service can start..." -ForegroundColor DarkGray
        try {
            $ollamaGui = Find-OllamaGuiApp -OllamaExe $ollamaExe
            if ($ollamaGui) {
                Start-Process -FilePath $ollamaGui | Out-Null
            } else {
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $ollamaExe
                $psi.Arguments = "serve"
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                [System.Diagnostics.Process]::Start($psi) | Out-Null
            }
            for ($i = 0; $i -lt 5; $i++) {
                Start-Sleep -Seconds 1
                $olState = Get-LocalOllamaStatus
                if ($olState.Reachable) {
                    break
                }
            }
        } catch {
            # Ignore background startup errors; user can launch Ollama manually.
        }
    }

    $matchedModels = @($olState.Models | Where-Object { $_.ToLowerInvariant().StartsWith("llama3.1:8b") })

    if ($olState.Reachable -and $matchedModels.Count -gt 0) {
        $modelList = $matchedModels -join ", "
        Write-Host "[OK] Local Ollama is running with commentary model(s): $modelList" -ForegroundColor Green
        $ollamaStatusText = "Ready ($modelList)"
    } elseif ($ollamaExe) {
        Write-Host "[Info] Ollama is installed, but no llama3.1:8b commentary model is pulled yet." -ForegroundColor Yellow
        $shouldPull = $false
        if ($PullOllamaModel) {
            $shouldPull = $true
        } elseif (-not $NonInteractive) {
            $reply = Read-Host "Pull recommended lightweight model '$RecommendedOllamaModel' (~3.0 GB, suitable for 16 GB RAM laptops)? [Y/n]"
            if ([string]::IsNullOrWhiteSpace($reply) -or $reply.Trim().ToLowerInvariant() -eq "y") {
                $shouldPull = $true
            }
        }

        if ($shouldPull) {
            Write-Host "Pulling $RecommendedOllamaModel via local Ollama..." -ForegroundColor Yellow
            & $ollamaExe pull $RecommendedOllamaModel
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[OK] Pulled $RecommendedOllamaModel." -ForegroundColor Green
                $ollamaStatusText = "Ready ($RecommendedOllamaModel)"
            } else {
                Write-Host "[Warn] 'ollama pull $RecommendedOllamaModel' returned exit code $LASTEXITCODE." -ForegroundColor Yellow
                Write-Host "       Ensure Ollama is running, then run: ollama pull $RecommendedOllamaModel" -ForegroundColor Yellow
                $ollamaStatusText = "Installed (model pull incomplete)"
            }
        } else {
            Write-Host "[Info] Skipped model download. Stage 1 classification still works fully offline." -ForegroundColor DarkGray
            Write-Host "       Pull anytime with: ollama pull $RecommendedOllamaModel" -ForegroundColor DarkGray
            $ollamaStatusText = "Installed (model not pulled yet)"
        }
    } else {
        Write-Host "[Info] Ollama is not installed. Stage 1 DistilBERT classification runs fully offline without Ollama." -ForegroundColor DarkGray
        Write-Host "       For optional Stage 2 commentary, install Ollama via:" -ForegroundColor DarkGray
        Write-Host "         winget install Ollama.Ollama   or   https://ollama.com" -ForegroundColor DarkGray
        Write-Host "       Then run: ollama pull $RecommendedOllamaModel" -ForegroundColor DarkGray
        $ollamaStatusText = "Optional (Ollama not installed)"
    }
}
Write-Host ""

# 7. Summary and next steps
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Setup Summary" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ("  Python venv        : Ready (Python {0}, {1})" -f $pyInfo.Version, $depStrategy)
Write-Host ("  Frozen classifier  : {0}" -f $(if ($offlineCheckOk) { "Verified offline (13 SHA-256 links passed)" } else { "Failed" }))
Write-Host ("  Signet Desktop     : {0}" -f $desktopStatus)
Write-Host ("  Ollama commentary  : {0}" -f $ollamaStatusText)
Write-Host ""
Write-Host "Next steps (double-click from the extracted root folder):" -ForegroundColor Cyan
Write-Host "  2-Launch-Streamlit-Core.cmd   - Start Core Streamlit UI (http://127.0.0.1:8501)"
Write-Host "  3-Launch-Signet-Desktop.cmd   - Start Signet Desktop Workbench + Chrome MV3 helper"
Write-Host "  4-Docker-Offline.cmd          - Prepare and run the 3-container offline Docker stack"
Write-Host "  5-Run-Tests.cmd               - Run the automated verification test suites"
Write-Host ""

if (-not $NoPause -and -not $NonInteractive) {
    Read-Host "Press Enter to exit" | Out-Null
}
exit 0
