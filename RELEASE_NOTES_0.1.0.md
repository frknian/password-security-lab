# Password Security Lab 0.1.0 Release Notes

Password Security Lab 0.1.0, masaustu kullanim icin hazirlanan ilk production release adayidir.

## Highlights

- Dashboard responsive iyilestirmeleri: 2160x1440, 1920x1080, 1366x768 ve dar pencere modlari icin daha dengeli yerlesim.
- Tema ve font stabilizasyonu: daha tutarli okunabilirlik, kart hiyerarsisi ve renk kontrasti.
- Argon2 secure simulation cap: pahali hash algoritmalari icin egitim/simulasyon odakli guvenli deneme limiti.
- Production sidecar packaging: FastAPI backend, Tauri uygulamasina sidecar olarak paketlenir.
- NSIS installer: Windows icin kurulum paketi, Desktop shortcut ve Start Menu shortcut destegi.
- Port conflict fallback: 8765 doluysa uygun fallback port secimi ve eski PSL backend reuse davranisi.
- Local API token protection: protected endpoint'ler build icine gomulu olmayan runtime token ile korunur.
- Diagnostics improvements: startup, health ve backend secim sureci icin kullanici dostu diagnostics raporu.

## Known Distribution Notes

- Installer henuz imzasizsa Windows SmartScreen uyarisi gorulebilir.
- Production dagitim icin code signing sertifikasi, checksum ve Defender/VirusTotal kontrolleri onerilir.
- Kullanici tarafindan uretilen reports/exports/logs/diagnostics verileri uninstall sirasinda otomatik silinmez.
