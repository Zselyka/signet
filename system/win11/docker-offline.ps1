<#
.SYNOPSIS
    Manages the 3-container offline Docker Compose deployment on Windows 11.
.DESCRIPTION
    Supports preparing images and the local Ollama model store while online once,
    starting the fully offline stack (--no-build --pull never) on 127.0.0.1:8501,
    checking container status, and stopping containers cleanly.
#>
[CmdletBinding()]
param(
    [ValidateSet("menu", "prepare", "start", "stop", "status")]
    [string]$Mode = "menu",
    [int]$Port = 8501,
    [string]$OllamaModel = "llama3.1:8b-instruct-q2_K",
    [switch]$NoBrowser,
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

if ($Port -lt 1024 -or $Port -gt 65535) {
    Write-Host "[Error] Port must be an integer between 1024 and 65535 (got $Port)." -ForegroundColor Red
    exit 1
}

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

function Test-StreamlitHealth {
    param(
        [int]$CheckPort = 8501
    )

    try {
        $resp = Invoke-WebRequest -Uri ("http://127.0.0.1:{0}/_stcore/health" -f $CheckPort) `
            -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        return ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400)
    } catch {
        return $false
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$SystemDir = Join-Path $RepoRoot "system"
$ComposeFile = Join-Path $SystemDir "docker\compose.yaml"
$ClassifierDir = Join-Path $SystemDir "data\deployment\classifier"
$OllamaDir = Join-Path $SystemDir "data\deployment\ollama"
$PrepareContainerName = "fyp-ollama-prepare"
$OllamaImage = "ollama/ollama:0.32.5"

if (-not (Test-Path $ComposeFile)) {
    Write-Host "[Error] Docker Compose file was not found at $ComposeFile." -ForegroundColor Red
    exit 1
}

# Local NTFS fixed-drive advisory (Docker Desktop bind-mount requirement)
$driveWarnings = @()
if ($RepoRoot.StartsWith("\\")) {
    $driveWarnings += "UNC network path detected (\\server\share)."
}
if ($RepoRoot -match "OneDrive") {
    $driveWarnings += "Path is inside OneDrive; cloud-synced folders can break Docker bind mounts."
}
if ($RepoRoot -match "^([A-Za-z]):\\") {
    $driveLetter = $Matches[1]
    try {
        $driveInfo = New-Object System.IO.DriveInfo($driveLetter)
        if ($driveInfo.DriveType -ne [System.IO.DriveType]::Fixed) {
            $driveWarnings += ("Drive {0}:\ has type '{1}' (network or virtual drive mounts fail Docker Desktop bind mounts)." -f $driveLetter, $driveInfo.DriveType)
        } elseif ($driveInfo.DriveFormat -ne "NTFS") {
            $driveWarnings += ("Drive {0}:\ uses '{1}' instead of NTFS." -f $driveLetter, $driveInfo.DriveFormat)
        }
    } catch {
        $driveWarnings += ("Drive {0}:\ could not be verified as a local fixed NTFS volume." -f $driveLetter)
    }
}
if ($driveWarnings.Count -gt 0) {
    Write-Host "[Warn] Docker Desktop bind-mount path advisory:" -ForegroundColor Yellow
    foreach ($w in $driveWarnings) {
        Write-Host "       - $w" -ForegroundColor Yellow
    }
    Write-Host "       Recommended: stage this folder on a local fixed NTFS path such as C:\Signet-FYP" -ForegroundColor Yellow
    Write-Host ""
}

# Verify Docker CLI, running daemon, Linux/WSL 2 mode, and Compose v2
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if (-not $dockerCmd) {
    Write-Host "[Error] Docker CLI was not found on PATH." -ForegroundColor Red
    Write-Host "Install Docker Desktop for Windows (with WSL 2 Linux containers enabled), then try again."
    exit 1
}

$dockerInfo = Invoke-NativeCapture -Command "docker" -Arguments @("info", "--format", "{{.OSType}}")
if ($dockerInfo.ExitCode -ne 0) {
    Write-Host "[Error] Docker Desktop engine is not reachable." -ForegroundColor Red
    Write-Host "Start Docker Desktop (Linux containers / WSL 2 backend), wait until it is Running, then retry."
    exit 1
}
$osType = ($dockerInfo.Output -split "\r?\n" | Select-Object -Last 1).Trim().ToLowerInvariant()
if ($osType -ne "linux") {
    Write-Host "[Error] Docker Desktop is currently in '$osType' container mode; Linux containers (WSL 2) are required." -ForegroundColor Red
    Write-Host "Right-click Docker Desktop in the system tray and select 'Switch to Linux containers...'."
    exit 1
}

$composeVer = Invoke-NativeCapture -Command "docker" -Arguments @("compose", "version")
if ($composeVer.ExitCode -ne 0) {
    Write-Host "[Error] 'docker compose' v2 plugin is not available." -ForegroundColor Red
    exit 1
}

# Prepare bind-mount paths and Compose environment variables
New-Item -ItemType Directory -Path $OllamaDir -Force | Out-Null
$env:FYP_CLASSIFIER_DIR = $ClassifierDir
$env:FYP_OLLAMA_MODELS = $OllamaDir
$env:FYP_PORT = "$Port"
$env:PHISHING_OLLAMA_MODEL = $OllamaModel

function Invoke-DockerPrepare {
    Write-Host ""
    Write-Host "[Prepare] Validating bundled frozen classifier..." -ForegroundColor Cyan
    $manifestFile = Join-Path $ClassifierDir "freeze_manifest.json"
    if (-not (Test-Path $manifestFile)) {
        throw "Frozen classifier manifest not found at $manifestFile."
    }

    Push-Location $RepoRoot
    try {
        Write-Host "[Prepare] Building local Streamlit app image (fyp-phishing-app:local)..." -ForegroundColor Cyan
        & docker compose -f $ComposeFile build app
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose build app failed with exit code $LASTEXITCODE."
        }

        Write-Host "[Prepare] Pulling pinned Ollama and Nginx images..." -ForegroundColor Cyan
        & docker compose -f $ComposeFile pull ollama web
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose pull ollama web failed with exit code $LASTEXITCODE."
        }

        Write-Host "[Prepare] Pulling local commentary model '$OllamaModel' into $OllamaDir ..." -ForegroundColor Cyan
        $null = Invoke-NativeCapture -Command "docker" -Arguments @("rm", "-f", $PrepareContainerName)

        $mountArg = "type=bind,source=$OllamaDir,target=/models"
        & docker run --rm -d --name $PrepareContainerName `
            --mount $mountArg `
            -e OLLAMA_MODELS=/models `
            $OllamaImage | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to launch temporary Ollama preparation container."
        }

        try {
            $ready = $false
            for ($i = 0; $i -lt 30; $i++) {
                $probe = Invoke-NativeCapture -Command "docker" -Arguments @("exec", $PrepareContainerName, "ollama", "list")
                if ($probe.ExitCode -eq 0) {
                    $ready = $true
                    break
                }
                Start-Sleep -Seconds 1
            }
            if (-not $ready) {
                throw "Temporary Ollama preparation container did not respond to 'ollama list' within 30 seconds."
            }

            & docker exec $PrepareContainerName ollama pull $OllamaModel
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to pull Ollama model '$OllamaModel' (exit code $LASTEXITCODE)."
            }

            Write-Host "[Prepare] Stored models in local Ollama volume:" -ForegroundColor DarkGray
            & docker exec $PrepareContainerName ollama list
        } finally {
            Write-Host "[Prepare] Cleaning up temporary container $PrepareContainerName..." -ForegroundColor DarkGray
            $null = Invoke-NativeCapture -Command "docker" -Arguments @("stop", $PrepareContainerName)
        }
    } finally {
        Pop-Location
    }

    Write-Host ""
    Write-Host "[OK] Offline Docker assets are prepared." -ForegroundColor Green
    Write-Host "     You can now disconnect from the internet and start Option [2]." -ForegroundColor Green
}

function Invoke-DockerStart {
    Write-Host ""
    Write-Host "[Start] Verifying local classifier and Ollama stores before offline launch..." -ForegroundColor Cyan
    $manifestFile = Join-Path $ClassifierDir "freeze_manifest.json"
    $weightsFile = Join-Path $ClassifierDir "candidate_model\model.safetensors"
    if (-not (Test-Path $manifestFile) -or -not (Test-Path $weightsFile)) {
        throw "Frozen classifier bundle is incomplete under $ClassifierDir."
    }

    $ollamaFiles = Get-ChildItem -Path $OllamaDir -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $ollamaFiles) {
        throw "Local Ollama model directory ($OllamaDir) is empty. Run Option [1] Prepare while online first."
    }

    Push-Location $RepoRoot
    try {
        Write-Host "[Start] Starting 3-container stack strictly offline (--no-build --pull never)..." -ForegroundColor Cyan
        & docker compose -f $ComposeFile up -d --no-build --pull never
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose up failed with exit code $LASTEXITCODE. If images are missing, run Option [1] Prepare first."
        }

        $targetUrl = "http://127.0.0.1:$Port"
        Write-Host "[Start] Waiting for local health check at $targetUrl/_stcore/health ..." -ForegroundColor DarkGray
        $healthy = $false
        for ($i = 0; $i -lt 30; $i++) {
            if (Test-StreamlitHealth -CheckPort $Port) {
                $healthy = $true
                break
            }
            Start-Sleep -Seconds 2
        }

        & docker compose -f $ComposeFile ps
        Write-Host ""
        if ($healthy) {
            Write-Host "[OK] Offline Docker stack is healthy on $targetUrl" -ForegroundColor Green
            if (-not $NoBrowser) {
                Start-Process $targetUrl
            }
        } else {
            Write-Host "[Warn] Containers started, but health check did not answer within 60 seconds." -ForegroundColor Yellow
            Write-Host "       Check status with Option [3] or open $targetUrl manually." -ForegroundColor Yellow
        }
    } finally {
        Pop-Location
    }
}

function Invoke-DockerStatus {
    Write-Host ""
    Push-Location $RepoRoot
    try {
        & docker compose -f $ComposeFile ps
    } finally {
        Pop-Location
    }
    $targetUrl = "http://127.0.0.1:$Port"
    if (Test-StreamlitHealth -CheckPort $Port) {
        Write-Host "[OK] Local web interface is reachable at $targetUrl" -ForegroundColor Green
    } else {
        Write-Host "[Info] Local web interface is not currently reachable at $targetUrl" -ForegroundColor Yellow
    }
}

function Invoke-DockerStop {
    Write-Host ""
    Push-Location $RepoRoot
    try {
        & docker compose -f $ComposeFile down
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose down returned exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
    Write-Host "[OK] Containers stopped. Prepared images and model files remain preserved." -ForegroundColor Green
}

if ($Mode -ne "menu") {
    try {
        switch ($Mode) {
            "prepare" { Invoke-DockerPrepare }
            "start"   { Invoke-DockerStart }
            "status"  { Invoke-DockerStatus }
            "stop"    { Invoke-DockerStop }
        }
    } catch {
        Write-Host ("[Error] {0}" -f $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
    exit 0
}

while ($true) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor DarkYellow
    Write-Host "  Signet - Offline 3-Container Docker Deployment" -ForegroundColor DarkYellow
    Write-Host "============================================================" -ForegroundColor DarkYellow
    Write-Host "  Classifier dir : $ClassifierDir" -ForegroundColor DarkGray
    Write-Host "  Ollama dir     : $OllamaDir" -ForegroundColor DarkGray
    Write-Host "  Ollama model   : $OllamaModel" -ForegroundColor DarkGray
    Write-Host "  Target URL     : http://127.0.0.1:$Port" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  [1] Prepare images & Ollama model (online once)"
    Write-Host "  [2] Start fully OFFLINE stack (:$Port)"
    Write-Host "  [3] Check status"
    Write-Host "  [4] Stop containers"
    Write-Host "  [5] Exit"
    Write-Host ""

    $choice = Read-Host "Select an option [1-5]"
    try {
        switch ($choice.Trim()) {
            "1" { Invoke-DockerPrepare }
            "2" { Invoke-DockerStart }
            "3" { Invoke-DockerStatus }
            "4" { Invoke-DockerStop }
            "5" {
                Write-Host "Exiting Docker deployment menu." -ForegroundColor DarkGray
                exit 0
            }
            default {
                Write-Host "[Warn] Invalid selection. Enter a number from 1 to 5." -ForegroundColor Yellow
            }
        }
    } catch {
        Write-Host ("[Error] {0}" -f $_.Exception.Message) -ForegroundColor Red
    }
}
