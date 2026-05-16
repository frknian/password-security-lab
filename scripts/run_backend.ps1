$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\.."
$env:PSL_LOCAL_API_TOKEN = if ($env:PSL_LOCAL_API_TOKEN) { $env:PSL_LOCAL_API_TOKEN } else { "dev-local-token" }
$env:PSL_DESKTOP_MODE = "1"
Write-Host "Developer local API token: $env:PSL_LOCAL_API_TOKEN"
Write-Host "Use VITE_LOCAL_API_TOKEN with the same value if running the React frontend outside Tauri."
py -m uvicorn backend.main:app --host 127.0.0.1 --port 8765 --reload
