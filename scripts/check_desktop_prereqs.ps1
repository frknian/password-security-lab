$ErrorActionPreference = "Continue"
Write-Host "Checking desktop build prerequisites..."
Write-Host "Python:" (py --version)
Write-Host "Node:" (node --version)
Write-Host "npm:" (npm.cmd --version)
try {
  Write-Host "Rust:" (rustc --version)
  Write-Host "Cargo:" (cargo --version)
} catch {
  Write-Warning "Rust/Cargo bulunamadı. Tauri build için Rust kurulu olmalı: https://www.rust-lang.org/tools/install"
}
