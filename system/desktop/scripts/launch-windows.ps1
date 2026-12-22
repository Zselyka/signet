<#
.SYNOPSIS
    Launches Signet (Local Phishing-Email Triage Workbench) on Windows 11.
.DESCRIPTION
    Checks Node.js, installs Electron dependencies on first launch, verifies or
    offers to create the local Python virtual environment, and starts Electron
    detached without leaving a terminal window open.
#>
[CmdletBinding()]
param(
    [switch]$AutoCreateVenv,
    [switch]$SkipVenvPrompt
)

$ErrorActionPreference = "Stop"
$hadWarnings = $false

function Test-NativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [string[]]$Arguments = @()
    )

    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        & $Command @Arguments *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = "Stop"
    }
}

function Find-SystemPython {
    foreach ($name in @("python", "python3")) {
        $candidates = @(Get-Command $name -All -CommandType Application -ErrorAction SilentlyContinue)
        foreach ($candidate in $candidates) {
            if (-not $candidate -or -not $candidate.Source) {
                continue
            }
            if ($candidate.Source -like "*\Microsoft\WindowsApps\*") {
                continue
            }
            if (Test-NativeCommand -Command $candidate.Source -Arguments @("--version")) {
                return $candidate.Source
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

$DesktopDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SystemDir = (Resolve-Path (Join-Path $DesktopDir "..")).Path
$RepoRoot = (Resolve-Path (Join-Path $SystemDir "..")).Path
$VenvDir = Join-Path $SystemDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$RequirementsTxt = Join-Path $SystemDir "requirements.txt"
$RuntimeRequirementsTxt = Join-Path $SystemDir "docker\requirements-runtime.txt"
$PyTorchCpuIndex = "https://download.pytorch.org/whl/cpu"
$ElectronPkgDir = Join-Path $DesktopDir "node_modules\electron"
$ElectronExe = Join-Path $ElectronPkgDir "dist\electron.exe"
$ElectronCmd = Join-Path $DesktopDir "node_modules\.bin\electron.cmd"

Write-Host "Signet - Local Phishing-Email Triage Workbench" -ForegroundColor DarkYellow
Write-Host "Repository root: $RepoRoot" -ForegroundColor DarkGray
Write-Host ""

# 1. Verify Node.js and npm (prefer npm.cmd Application over npm.ps1 shim)
$nodeCmd = Get-Command node -CommandType Application -ErrorAction SilentlyContinue
$nodeExe = if ($nodeCmd -and $nodeCmd.Source) { $nodeCmd.Source } else { $null }
$npmExe = Find-NpmExecutable -NodeExe $nodeExe
if (-not $nodeExe -or -not $npmExe) {
    Write-Host "[Error] Node.js (LTS) and npm are required to run Signet." -ForegroundColor Red
    Write-Host "Install Node.js using either option below, then double-click Launch-Signet.cmd again:"
    Write-Host "  1. Download installer: https://nodejs.org"
    Write-Host "  2. Windows Package Manager: winget install OpenJS.NodeJS.LTS"
    exit 1
}

$nodeVersion = (& $nodeExe --version 2>$null | Out-String).Trim()
Write-Host "[OK] Node.js $nodeVersion" -ForegroundColor Green

# 2. First-launch npm install for Electron shell
if (-not (Test-Path $ElectronPkgDir)) {
    Write-Host "First launch detected. Installing Signet desktop runtime via npm..." -ForegroundColor Yellow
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
    if ($npmExitCode -ne 0) {
        throw "npm install failed with exit code $npmExitCode."
    }
    Write-Host "[OK] Desktop runtime installed." -ForegroundColor Green
}

# 3. Check Python virtual environment and offer automatic creation
if (-not (Test-Path $VenvPython)) {
    $hadWarnings = $true
    Write-Host "[Warn] Local Python virtual environment was not found at $VenvDir." -ForegroundColor Yellow
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue

    $createArgs = $null
    $createExe = $null
    if ($pyLauncher) {
        foreach ($verFlag in @("-3.12", "-3.11", "-3.10", "-3")) {
            if (Test-NativeCommand -Command $pyLauncher.Source -Arguments @($verFlag, "--version")) {
                $createExe = $pyLauncher.Source
                $createArgs = @($verFlag, "-m", "venv", $VenvDir)
                break
            }
        }
    }
    if ($null -eq $createExe) {
        $pyBinaryPath = Find-SystemPython
        if ($pyBinaryPath) {
            $createExe = $pyBinaryPath
            $createArgs = @("-m", "venv", $VenvDir)
        }
    }

    if ($null -eq $createExe) {
        $hadWarnings = $true
        Write-Host "[Warn] Python 3.10+ was not found on PATH." -ForegroundColor Yellow
        Write-Host "Install Python 3.10+ from https://www.python.org/downloads/ or run:"
        Write-Host "  winget install Python.Python.3.10"
        Write-Host "Signet will still open so you can review diagnostics in the Environment tab."
    } elseif (-not $SkipVenvPrompt) {
        $shouldCreate = $AutoCreateVenv.IsPresent
        if (-not $shouldCreate) {
            $reply = Read-Host "Create system\.venv automatically now? [Y/n]"
            if ([string]::IsNullOrWhiteSpace($reply) -or $reply.Trim().ToLowerInvariant() -eq "y") {
                $shouldCreate = $true
            }
        }
        if ($shouldCreate) {
            Write-Host "Creating Python virtual environment at $VenvDir..." -ForegroundColor Yellow
            & $createExe @createArgs
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to create Python virtual environment."
            }
            if ((Test-Path $VenvPython) -and ((Test-Path $RuntimeRequirementsTxt) -or (Test-Path $RequirementsTxt))) {
                $installedOk = $false
                if (Test-Path $RuntimeRequirementsTxt) {
                    Write-Host "Installing verified CPU Python runtime (prebuilt wheels only: requirements-runtime.txt)..." -ForegroundColor Yellow
                    & $VenvPython -m pip install --only-binary=:all: --extra-index-url $PyTorchCpuIndex -r $RuntimeRequirementsTxt
                    if ($LASTEXITCODE -eq 0) {
                        $installedOk = $true
                    } else {
                        Write-Host "[Warn] Pinned runtime binary wheels not all available for this Python version. Falling back to system\requirements.txt (prebuilt CPU wheels)..." -ForegroundColor Yellow
                    }
                }
                if (-not $installedOk -and (Test-Path $RequirementsTxt)) {
                    Write-Host "Installing Python dependencies from system\requirements.txt (prebuilt CPU wheels only)..." -ForegroundColor Yellow
                    & $VenvPython -m pip install --only-binary=:all: --upgrade --extra-index-url $PyTorchCpuIndex -r $RequirementsTxt
                    if ($LASTEXITCODE -eq 0) {
                        $installedOk = $true
                    }
                }
                if (-not $installedOk) {
                    $hadWarnings = $true
                    Write-Host "[Warn] pip install returned exit code $LASTEXITCODE. You can retry inside Signet's Environment tab." -ForegroundColor Yellow
                }
            }
        }
    }
}

# 4. Launch Electron detached without a lingering console window
if ((Test-Path $ElectronExe) -or (Test-Path $ElectronCmd)) {
    if ($hadWarnings) {
        Write-Host ""
        Write-Host "Launching Signet in 4 seconds so the warning(s) above remain readable..." -ForegroundColor DarkYellow
        Start-Sleep -Seconds 4
    }
}

if (Test-Path $ElectronExe) {
    Start-Process -FilePath $ElectronExe -ArgumentList @(".") -WorkingDirectory $DesktopDir
    exit 0
}

if (Test-Path $ElectronCmd) {
    Start-Process -FilePath $ElectronCmd -ArgumentList @(".") -WorkingDirectory $DesktopDir -WindowStyle Hidden
    exit 0
}

Write-Host "[Error] Electron executable was not found after npm install." -ForegroundColor Red
Write-Host "Try running 'npm install' manually inside $DesktopDir."
exit 1
