$ErrorActionPreference = "SilentlyContinue"

Set-Location "C:\Users\furka\Documents\New project\password_security_lab"

Write-Host "Eski backend ve uygulama processleri kapatiliyor..."

taskkill /IM "backend-server-x86_64-pc-windows-msvc.exe" /F
taskkill /IM "backend-server.exe" /F
taskkill /IM "Password Security Lab.exe" /F

Write-Host "8765 portu temizleniyor..."

$lines = netstat -ano | findstr :8765

if ($lines) {
    $pids = $lines | ForEach-Object {
        ($_ -split "\s+")[-1]
    } | Select-Object -Unique

    foreach ($pid in $pids) {
        if ($pid -match "^\d+$") {
            Write-Host "PID kapatiliyor: $pid"
            taskkill /PID $pid /F
        }
    }
}

Write-Host "Desktop uygulama baslatiliyor..."

Set-Location "C:\Users\furka\Documents\New project\password_security_lab\desktop"
npm run tauri:dev