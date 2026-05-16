$ErrorActionPreference = "Stop"
$Root = Resolve-Path "$PSScriptRoot\.."
$BackendSidecar = Join-Path $Root "desktop\src-tauri\binaries\backend-server-x86_64-pc-windows-msvc.exe"
$ReleaseDir = Join-Path $Root "desktop\src-tauri\target\release"

function Invoke-CheckedNative {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(ValueFromRemainingArguments = $true)]
        [string[]]$Arguments
    )

    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Komut basarisiz oldu ($LASTEXITCODE): $FilePath $($Arguments -join ' ')"
    }
}

function Remove-StalePathIfPossible {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathToClean
    )

    if (!(Test-Path $PathToClean)) {
        return
    }
    try {
        Remove-Item -LiteralPath $PathToClean -Recurse -Force -ErrorAction Stop
        Write-Host "Eski build kalintisi temizlendi: $PathToClean"
    } catch {
        Write-Warning "Eski build kalintisi silinemedi; build devam edecek. Manuel temizlik gerekebilir: $PathToClean ($($_.Exception.Message))"
    }
}

if (!(Test-Path $BackendSidecar)) {
    throw "Backend sidecar bulunamadi. Once build_python_sidecars.ps1 calistirin."
}

$SidecarInfo = Get-Item $BackendSidecar
if ($SidecarInfo.Length -lt 1MB) {
    throw "Backend sidecar gecersiz gorunuyor: $BackendSidecar"
}

Set-Location "$Root\desktop"
Invoke-CheckedNative npm.cmd install
foreach ($PathToClean in @(
    (Join-Path $ReleaseDir "_up_"),
    (Join-Path $ReleaseDir "resources"),
    (Join-Path $ReleaseDir "bundle\msi")
)) {
    Remove-StalePathIfPossible -PathToClean $PathToClean
}
Invoke-CheckedNative npm.cmd run tauri:build

$ReleaseSidecarCandidates = @(
    (Join-Path $Root "desktop\src-tauri\target\release\backend-server.exe"),
    (Join-Path $Root "desktop\src-tauri\target\release\backend-server-x86_64-pc-windows-msvc.exe")
)
$BundledSidecar = $ReleaseSidecarCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (!$BundledSidecar) {
    throw "Tauri release bundle icinde backend sidecar bulunamadi. externalBin ayarini ve build loglarini kontrol edin."
}
$BundledSidecarInfo = Get-Item $BundledSidecar
if ($BundledSidecarInfo.Length -lt 1MB) {
    throw "Tauri release bundle icindeki backend sidecar gecersiz gorunuyor: $BundledSidecar"
}
Write-Host "Bundle backend sidecar dogrulandi: $BundledSidecar"

$BundleDir = Join-Path $Root "desktop\src-tauri\target\release\bundle"
if (Test-Path $BundleDir) {
    Write-Host "Bundle ciktilari:"
    Get-ChildItem $BundleDir -Recurse -File | Select-Object FullName, Length | Format-Table -AutoSize
} else {
    Write-Host "Bundle klasoru bulunamadi; Tauri build loglarini kontrol edin: $BundleDir"
}
