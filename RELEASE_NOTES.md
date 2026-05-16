# Password Security Lab 0.1.0 Release Notes

Password Security Lab 0.1.0, Windows masaüstü için hazırlanmış ilk teslim edilebilir release sürümüdür. Bu sürümün odağı yeni özellik değil; stabil dashboard, güvenli local runtime, sidecar paketleme ve kurulabilir installer akışıdır.

## Öne Çıkanlar

- Responsive dashboard iyileştirmeleri: 2160x1440, 1920x1080, 1366x768 ve dar pencere modlarında daha dengeli kullanım.
- Theme/font stabilizasyonu: daha tutarlı tipografi, kontrast ve kart hiyerarşisi.
- Argon2 güvenli live simulation cap: pahalı hash algoritmaları için kontrolsüz deneme artışı engellendi.
- Backend sidecar packaging: FastAPI backend PyInstaller ile sidecar binary olarak paketleniyor.
- NSIS installer: Windows için current-user kurulum paketi üretiliyor.
- Desktop/Start Menu shortcuts: installer masaüstü ve Başlat Menüsü kısayolları oluşturuyor.
- Port fallback: 8765 doluysa eski PSL backend reuse veya alternatif local port davranışı destekleniyor.
- Local API token protection: protected endpoint'ler runtime local token olmadan erişime kapalı.
- Diagnostics improvements: startup, health, selected port ve backend executable bilgileri redakte edilmiş şekilde incelenebilir.
- AI Güvenlik Mentoru popup düzeltmeleri: panel viewport dışına taşmıyor, local session hataları kullanıcı dostu gösteriliyor.

## Known Limitations

- Installer imzasızsa Windows SmartScreen uyarısı gösterebilir.
- PyInstaller ile paketlenen backend sidecar bazı antivirüslerde false-positive üretebilir; production dağıtımda signing ve Defender/VirusTotal kontrolü önerilir.
- Benchmark ve kırılma süresi tahminleri eğitim amaçlıdır, gerçek saldırı süresi garantisi vermez.
- Eski MSI bundle çıktıları önceki buildlerden kalabilir; güncel release hedefi NSIS installer'dır.
- Auto-update bu sürümde etkin değildir.
