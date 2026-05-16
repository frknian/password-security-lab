$ErrorActionPreference = "Stop"
$Root = Resolve-Path "$PSScriptRoot\.."
& "$Root\scripts\test_backend.ps1"
& "$Root\scripts\test_frontend.ps1"
