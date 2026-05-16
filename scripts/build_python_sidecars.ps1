Param(
    [string]$Python = "py"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $Root "desktop\src-tauri\binaries"
$BuildDir = Join-Path $Root "build\sidecars"
$DistDir = Join-Path $Root "dist\sidecars"
$ExpectedBackendSidecar = Join-Path $OutDir "backend-server-x86_64-pc-windows-msvc.exe"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

& $Python -m pip install -r (Join-Path $Root "desktop\requirements-build.txt")
& $Python -m pip install -r (Join-Path $Root "backend\requirements.txt")

& $Python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --noconsole `
    --name backend-server-x86_64-pc-windows-msvc `
    --distpath $DistDir `
    --workpath $BuildDir `
    (Join-Path $Root "desktop\sidecars\backend_server.py")

$BuiltBackendSidecar = Join-Path $DistDir "backend-server-x86_64-pc-windows-msvc.exe"
if (!(Test-Path $BuiltBackendSidecar)) {
    throw "Backend sidecar build ciktisi bulunamadi: $BuiltBackendSidecar"
}

Copy-Item -Force $BuiltBackendSidecar $OutDir

if (!(Test-Path $ExpectedBackendSidecar)) {
    throw "Backend sidecar dogru hedefe kopyalanamadi: $ExpectedBackendSidecar"
}

$SidecarInfo = Get-Item $ExpectedBackendSidecar
if ($SidecarInfo.Length -lt 1MB) {
    throw "Backend sidecar beklenenden kucuk gorunuyor: $($SidecarInfo.FullName)"
}

Write-Host "Backend sidecar hazir: $ExpectedBackendSidecar"
Write-Host "Boyut: $([Math]::Round($SidecarInfo.Length / 1MB, 2)) MB"
