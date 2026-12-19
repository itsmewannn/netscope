# NetScope 1-Line Installer for Windows
# Usage: irm https://raw.githubusercontent.com/itsmewannn/netscope/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$RepoOwner = "itsmewannn"
$RepoName = "netscope"
$Branch = "main"
$InstallDir = Join-Path $env:LOCALAPPDATA "NetScope"
$ZipUrl = "https://github.com/$RepoOwner/$RepoName/archive/refs/heads/$Branch.zip"

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  NETSCOPE // LOCAL NETWORK RADAR SETUP " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 1. Locate Python (prefer standard Python 3.11/3.12 or uv, avoid WindowsApps stub)
$UvCmd = Get-Command uv -ErrorAction SilentlyContinue
$PythonExe = $null

$StandardPaths = @(
    "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
    "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
    "C:\Program Files\Python312\python.exe",
    "C:\Program Files\Python311\python.exe"
)
foreach ($p in $StandardPaths) {
    if (Test-Path $p) {
        $PythonExe = $p
        break
    }
}

if (-not $PythonExe -and -not $UvCmd) {
    $PyInPath = Get-Command python -ErrorAction SilentlyContinue
    if ($PyInPath -and $PyInPath.Source -notlike "*WindowsApps*") {
        $PythonExe = $PyInPath.Source
    } elseif ($PyInPath) {
        $PythonExe = $PyInPath.Source
    } else {
        Write-Host "[ERROR] Python 3.11/3.12 (or uv) is required. Install Python from https://www.python.org/downloads/" -ForegroundColor Red
        exit 1
    }
}

# 2. Download & Extract latest source from GitHub
Write-Host "[1/4] Downloading NetScope from GitHub..." -ForegroundColor Yellow
$TempZip = Join-Path $env:TEMP "netscope-$Branch.zip"
$TempExtract = Join-Path $env:TEMP "netscope-extract"

if (Test-Path $TempExtract) { Remove-Item -Recurse -Force $TempExtract }
Invoke-WebRequest -Uri $ZipUrl -OutFile $TempZip -UseBasicParsing
Expand-Archive -Path $TempZip -DestinationPath $TempExtract -Force

$ExtractedRoot = Join-Path $TempExtract "$RepoName-$Branch"
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
}

# Preserve existing devices.json if upgrading
Get-ChildItem -Path $ExtractedRoot -Force | Where-Object { $_.Name -ne "devices.json" } | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination $InstallDir -Recurse -Force
}

Remove-Item -Force $TempZip -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $TempExtract -ErrorAction SilentlyContinue

# 3. Create .venv & Install Dependencies
Write-Host "[2/4] Setting up Python virtual environment and dependencies..." -ForegroundColor Yellow
Push-Location $InstallDir
try {
    if ($UvCmd) {
        & uv venv --python 3.12 --python-preference only-managed --seed --clear .venv
        & uv pip install --python ".venv\Scripts\python.exe" -r requirements.txt
    } else {
        & $PythonExe -m venv .venv
        & ".venv\Scripts\python.exe" -m pip install --upgrade pip
        & ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    }
} finally {
    Pop-Location
}

# 4. Check Npcap status
Write-Host "[3/4] Checking Npcap packet capture driver..." -ForegroundColor Yellow
$NpcapDll = Join-Path $env:SystemRoot "System32\Npcap\wpcap.dll"
if (Test-Path $NpcapDll) {
    Write-Host "  [OK] Npcap detected — Pro Mode ready." -ForegroundColor Green
} else {
    Write-Host "  [INFO] Npcap not found. NetScope will run in Light Mode until Npcap is installed:" -ForegroundColor DarkYellow
    Write-Host "         https://npcap.com/#download (enable WinPcap API-compatible Mode)" -ForegroundColor DarkYellow
}

# 5. Create Desktop Shortcut pointing to start_admin.bat
Write-Host "[4/4] Creating Desktop shortcut..." -ForegroundColor Yellow
$Desktop = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $Desktop "NetScope.lnk"
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = Join-Path $InstallDir "start_admin.bat"
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Description = "NetScope — Local Network Radar"
$Shortcut.Save()

Write-Host ""
Write-Host "NetScope installed successfully to: $InstallDir" -ForegroundColor Green
Write-Host "Launch from your Desktop shortcut (NetScope) or run: $InstallDir\start_admin.bat" -ForegroundColor Green
Write-Host ""
