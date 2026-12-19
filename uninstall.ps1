# NetScope Uninstaller for Windows
# Usage: irm https://raw.githubusercontent.com/itsmewannn/netscope/main/uninstall.ps1 | iex

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "NetScope"
$Desktop = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $Desktop "NetScope.lnk"

Write-Host ""
Write-Host "Uninstalling NetScope..." -ForegroundColor Yellow

if (Test-Path $ShortcutPath) {
    Remove-Item -Force $ShortcutPath
    Write-Host "  Removed Desktop shortcut: $ShortcutPath" -ForegroundColor Green
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "  Removed installation directory: $InstallDir" -ForegroundColor Green
} else {
    Write-Host "  Installation directory not found ($InstallDir)." -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "NetScope has been uninstalled." -ForegroundColor Green
Write-Host ""
