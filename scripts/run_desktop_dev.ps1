$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\..\desktop"
npm.cmd install
npm.cmd run tauri:dev
