$ErrorActionPreference = "Stop"
$Root = Resolve-Path "$PSScriptRoot\.."
Set-Location $Root

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command
    )
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE"
    }
}

if (Get-Command pytest -ErrorAction SilentlyContinue) {
    Invoke-Checked { pytest tests scripts/test_main_flow.py scripts/test_database_layer.py }
} else {
    Write-Host "pytest bulunamadı; mevcut backend smoke test çalıştırılıyor."
    Invoke-Checked { python scripts\test_main_flow.py }
    Invoke-Checked { python scripts\test_database_layer.py }
    Write-Host "Tam pytest seti için: python -m pip install pytest"
}
