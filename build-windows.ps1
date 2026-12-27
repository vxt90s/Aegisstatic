<#
.SYNOPSIS
    Builds Aegisstatic v1.0.0 standalone Windows executables, portable zip, and SHA256SUMS.txt.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\build-windows.ps1
    powershell -ExecutionPolicy Bypass -File .\build-windows.ps1 -OneDir
#>
param(
    [switch]$OneDir,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "=== [1/4] Installing runtime + PyInstaller dependencies ===" -ForegroundColor Cyan
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller

if (-not $SkipTests) {
    Write-Host "=== [2/4] Running unit tests ===" -ForegroundColor Cyan
    python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "Unit tests failed!" }
}

Write-Host "=== [3/4] Packaging standalone Windows executables ===" -ForegroundColor Cyan
if ($OneDir) {
    python build_exe.py --onedir
} else {
    python build_exe.py
}
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed!" }

Write-Host "=== [4/4] Verifying dist\SHA256SUMS.txt ===" -ForegroundColor Cyan
Get-Content "dist\SHA256SUMS.txt"

Write-Host "`nDone! Release artifacts are in dist\" -ForegroundColor Green
