# Password Security Lab

Password Security Lab, local-first çalışan bir Tauri + React/Vite + FastAPI masaüstü parola güvenliği eğitim ve analiz laboratuvarıdır. 0.1.0 release hedefi; kurulabilir, testleri geçen, backend sidecar ile çalışan ve normal kullanıcıyı terminal/localhost detaylarına maruz bırakmayan Windows masaüstü sürümüdür.

## Özellikler

- Yerel parola analizi ve kontrollü güvenlik simülasyonu.
- Responsive dashboard, rapor, analiz, eğitim ve ayarlar bölümleri.
- AI Güvenlik Mentoru: rapor context'i üzerinden savunma/eğitim odaklı açıklama.
- Strict Safety Mode: gerçek sistemlere saldırı, credential stuffing, phishing veya malware yönlendirmesi vermez.
- Local API token koruması: protected endpoint'ler runtime token ister.
- Port fallback: 8765 doluysa uygun local porta geçebilir veya eski PSL backend'i reuse edebilir.
- Diagnostics: startup, health ve backend seçim süreci için redakte edilmiş tanılama bilgisi.
- NSIS installer, Desktop shortcut ve Start Menu shortcut desteği.

## Kullanılan Teknolojiler

- Desktop shell: Tauri v2, Rust.
- Frontend: React, Vite, Tailwind CSS.
- Backend: FastAPI, Python.
- Packaging: PyInstaller sidecar, Tauri bundle, NSIS.
- Test/build scriptleri: PowerShell, Node/npm, Cargo.

## Normal Kullanıcı Kurulumu

1. Release klasöründeki NSIS installer dosyasını çalıştırın.
2. Kurulumdan sonra Desktop veya Start Menu kısayolundan `Password Security Lab` uygulamasını açın.
3. Uygulama yerel analiz motorunu arka planda başlatır; kullanıcı terminal, `localhost` veya `/api/health` görmek zorunda değildir.
4. Health başarılıysa dashboard açılır. Başlatma başarısızsa kullanıcı dostu hata ekranı ve diagnostics seçeneği görünür.

## Developer Kurulumu

Gerekenler:

- Node.js ve npm
- Python ve backend requirements
- Rust/Cargo
- Windows production build için NSIS/Tauri gereksinimleri

Temel akış:

```powershell
cd desktop
npm install
npm run build
cd ..
powershell.exe -ExecutionPolicy Bypass -File scripts/test_all.ps1
```

## Test Komutları

```powershell
powershell.exe -ExecutionPolicy Bypass -File scripts/test_backend.ps1
powershell.exe -ExecutionPolicy Bypass -File scripts/test_frontend.ps1
powershell.exe -ExecutionPolicy Bypass -File scripts/test_all.ps1
python -m pytest tests\test_backend_quality.py -q
```

`pytest` kurulu değilse PowerShell test scriptleri mevcut backend smoke testlerine düşer.

## Build Komutları

```powershell
cd desktop
npm run build
cd src-tauri
cargo check
```

## Release / Installer Üretimi

```powershell
powershell.exe -ExecutionPolicy Bypass -File scripts/build_python_sidecars.ps1
powershell.exe -ExecutionPolicy Bypass -File scripts/build_desktop_windows.ps1
```

Güncel installer beklenen yol:

```text
desktop/src-tauri/target/release/bundle/nsis/Password Security Lab_0.1.0_x64-setup.exe
```

Backend sidecar beklenen yol:

```text
desktop/src-tauri/binaries/backend-server-x86_64-pc-windows-msvc.exe
```

## Güvenlik Prensipleri

- Local-first çalışma: analiz ve simülasyonlar kullanıcının cihazında çalışır.
- Parolalar uzak sunucuya gönderilmez.
- Plaintext parola loglanmaz ve rapor/export/diagnostics içinde raw parola saklanmaz.
- AI Mentor raw parola yerine redakte edilmiş rapor context'iyle çalışır.
- Protected endpoint'ler `X-PSL-Local-Token` ister.
- Local API token runtime'da üretilir; build artifact içine gömülmemelidir.
- Backend `127.0.0.1` üzerinde çalışır; `0.0.0.0` kullanılmamalıdır.
- `.env`, `node_modules`, `reports`, `data`, `__pycache__`, `.pyc` ve build cache dosyaları release artifact içine girmemelidir.

## Diagnostics

Diagnostics raporu startup ve health sorunlarını incelemek için kullanılır. Rapor; zaman, uygulama sürümü, frontend/backend version, seçilen backend portu, sidecar yolu, health attempts, son hata ve OS bilgisi gibi alanlar içerebilir. Token, secret, plaintext parola, full hash ve hassas alanlar redakte edilmelidir.

## Bilinen Sınırlamalar

- Installer imzasızsa Windows SmartScreen uyarısı görülebilir.
- PyInstaller sidecar bazı Defender/antivirüs ürünlerinde false-positive riski taşıyabilir.
- Benchmark ve kırılma süresi tahminleri eğitim amaçlıdır; gerçek saldırı süresi garantisi vermez.
- Python/Rust/Node olmayan normal kullanıcı senaryosu installer üzerinden doğrulanmalıdır.
- Eski MSI bundle çıktıları, Tauri config artık yalnızca NSIS üretse bile `target/release/bundle/msi` altında kalabilir; build script güvenli temizlik dener, erişim engellenirse manuel temizlik gerekir.

## 0.1.0 Release Notes

- Responsive dashboard iyileştirmeleri.
- Theme/font stabilizasyonu.
- Argon2 için güvenli live simulation cap.
- FastAPI backend sidecar packaging.
- NSIS Windows installer.
- Desktop ve Start Menu shortcut oluşturma.
- Port conflict fallback ve eski PSL backend reuse.
- Local API token protection.
- Diagnostics improvements.
- AI Güvenlik Mentoru popup layout ve local session hata davranışı düzeltmeleri.

Detaylı release checklist için [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md), release notları için [RELEASE_NOTES.md](RELEASE_NOTES.md) dosyasına bakın.

## v1 Sonrası Kalite Geliştirmeleri

### Local Benchmark Sistemi

Uygulama, teorik kırılma süresi tahminlerini iyileştirmek için kısa ve güvenli bir yerel CPU benchmark'ı çalıştırabilir.

- Endpointler:
  - `POST /api/benchmark/start`
  - `GET /api/benchmark/status/{job_id}`
  - `POST /api/benchmark/cancel/{job_id}`
  - `GET /api/benchmark/latest`
- Benchmark yalnızca üretilmiş test stringleri kullanır.
- Kullanıcı parolası, hash, local token veya aday listesi benchmark profilinde saklanmaz.
- Son başarılı profil `reports/benchmark-profile.json` içine yazılır.
- Benchmark yoksa sistem varsayılan eğitim amaçlı hız profillerini kullanır.

### PDF Report Types

Export sistemi şu rapor türlerini destekler:

- `basic`: executive summary, risk, entropy, öneriler ve temel sonuçlar.
- `technical`: tam teknik rapor, attack chain, hash karşılaştırması, policy ve storage detayları.
- `instructor`: sınıf içi kullanım için eğitim notları, reflection questions ve kavram odaklı özet.

PDF export güvenlik notu içerir ve raw parolayı varsayılan olarak rapora koymaz.

### Interactive Education Guide

Eğitim rehberi artık mini interaktif örnekler içerir:

- Entropi Mini Demo
- Mask Attack Mini Demo
- Hash Algorithm Mini Demo
- Online vs Offline Attack Demo
- “Bulunamadı Ne Demek?” coverage demo

Bu örnekler local-only çalışır ve kavramları küçük, güvenli simülasyonlarla açıklar.

### Testing

Backend smoke ve kalite testleri:

```powershell
.\scripts\test_backend.ps1
```

Frontend smoke ve build testi:

```powershell
.\scripts\test_frontend.ps1
```

Tüm test akışı:

```powershell
.\scripts\test_all.ps1
```

`pytest` kuruluysa `tests/` altındaki pytest testleri çalışır. Kurulu değilse script mevcut backend smoke testini çalıştırır.

### Windows Installer Verification

Build öncesi backend sidecar doğrulanır:

```powershell
.\scripts\build_python_sidecars.ps1
.\scripts\build_desktop_windows.ps1
```

Kontrol listesi:

- [ ] `desktop/src-tauri/binaries/backend-server-x86_64-pc-windows-msvc.exe` var mı?
- [ ] Sidecar boyutu makul mü?
- [ ] Installer bundle içinde sidecar paketlenmiş mi?
- [ ] Masaüstü kısayolundan açılışta backend otomatik başlıyor mu?
- [ ] Kullanıcı terminal, localhost veya `/api/health` görmeden dashboard'a geçiyor mu?
- [ ] Uygulama kapanınca backend kapanıyor mu?

Windows test matrix:

- Windows 10
- Windows 11
- Temiz kullanıcı profili
- Python kurulu olmayan makine
- Node/Rust olmayan normal kullanıcı makinesi
- WebView2 yüklü/yüklü değil senaryosu
- 8765 portu dolu senaryosu
- Uygulama kaldır/yeni sürüm kur senaryosu

### Security & Privacy Notes

- Tüm analizler cihazda local çalışır.
- Benchmark kullanıcı parolasını kullanmaz.
- Export varsayılan olarak hassas alanları redakte eder.
- AI Security Assistant raw parola yerine güvenli rapor context'iyle çalışır.
- Gerçek sistemlere saldırı, login brute force veya network brute force desteklenmez.

### Known Limitations

- Benchmark sonuçları kısa yerel ölçüme dayanır; kesin saldırı süresi değildir.
- PDF export tasarımı cihazdaki font/render desteğine göre değişebilir.
- Installer farklı Windows makinelerinde ayrıca doğrulanmalıdır.
- AI Assistant local/rule-based modda sınırlı olabilir.

## Faz 2: Dataset-based Pattern Learning ve Classroom Mode

### Dataset-based Pattern Learning

Uygulama analizlerden sonra yalnızca anonimleştirilmiş local metadata kaydeder:

- pattern
- password length
- charset summary
- entropy bucket
- risk level
- selected algorithm
- attack profile
- found / not found
- attempts bucket
- stop reason

Kaydedilmeyenler:

- raw password
- full hash
- local token
- full candidate list
- wordlist content
- AI chat içinde hassas veri

Endpointler:

- `GET /api/learning/stats`
- `GET /api/learning/patterns`
- `POST /api/learning/reset`

Veri merkezi SQLAlchemy database icinde local ve anonim metadata olarak tutulur.

### Classroom Dashboard

Classroom Dashboard, birden fazla örnek parolayı eğitim amaçlı karşılaştırır.

Endpointler:

- `POST /api/batch/analyze/start`
- `GET /api/batch/analyze/status/{job_id}`
- `POST /api/batch/analyze/cancel/{job_id}`
- `GET /api/batch/report/{batch_report_id}`
- `POST /api/batch/export`

Batch rapor raw parola içermez; sadece masked password ve analiz metadata içerir.

### Student / Instructor Mode

Arayüzde mode seçimi local ayarlarda saklanır:

- Student Mode: tek parola analizi ve sade öğrenme kutuları.
- Instructor Mode: classroom dashboard, batch summary, pattern distribution ve instructor report.

### AI Assistant Safety Model

AI Assistant artık provider abstraction üzerinden çalışır:

- `rule_based_local` varsayılan provider
- `local_llm_future` için genişletme noktası
- `secure_api_future` için genişletme noktası

AI context sanitizer raw password, full hash, token ve candidate list gibi alanları ayıklar. Safety guard gerçek sistemlere saldırı, login brute force, credential theft ve phishing taleplerini güvenli şekilde reddeder.

### Portfolio Notes

Bu proje local-first desktop security education lab olarak konumlandırılmıştır. Ana vurgu:

- privacy-preserving local analysis
- explainable password behavior analysis
- defensive simulation
- classroom/instructor workflows
- AI-assisted education without exposing raw secrets

Password Security Lab, parolaların insan davranışıyla nasıl üretildiğini analiz eden ve kontrollü saldırı simülasyonlarıyla bu yapının neden zayıf veya güçlü olduğunu açıklayan eğitim amaçlı bir güvenlik laboratuvarıdır.

Password Security Lab is an educational security lab that analyzes how passwords are created from human habits and explains why a structure is weak or strong through controlled attack simulations.

> Bu proje gerçek sistemlere izinsiz saldırmak için değil; kendi parolalarını, test verilerini veya açık izinli eğitim senaryolarını analiz etmek için tasarlanmıştır.
>
> This project is not designed for unauthorized attacks against real systems. It is intended for your own passwords, test data, and explicitly authorized educational scenarios.

## Desktop App / Windows Tauri

Bu projeye Windows masaüstü uygulaması için Tauri tabanlı bir kabuk eklendi.

### Normal Kullanıcı Modu

Normal kullanımda kullanıcı terminal, PowerShell, localhost, uvicorn, npm veya `/api/health` görmez.

1. Installer ile uygulamayı kur.
2. Masaüstü veya Start Menu kısayolundan **Password Security Lab** uygulamasını aç.
3. Splash ekranı local analiz motorunu arka planda başlatır.
4. Backend hazır olunca dashboard otomatik açılır.

Normal kullanımda kullanıcı API health endpoint'ini manuel kontrol etmek zorunda değildir. Uygulama bu kontrolleri arka planda otomatik yapar.

Gizlilik prensibi:

```text
Tüm analizler cihazınızda çalışır. Parolanız uzak sunucuya gönderilmez.
```

### Developer Modu

Geliştirme sırasında backend ve frontend ayrı ayrı test edilebilir:

```powershell
.\scripts\run_backend.ps1
cd desktop
npm.cmd run tauri:dev
```

Developer mode'da `/api/health` kontrolü, backend logları ve dependency audit komutları kullanılabilir. Bunlar normal kullanıcı akışının parçası değildir.

### Desktop Startup & Security

Desktop açılışında Tauri tarafı:

- FastAPI backend sidecar'ı otomatik başlatır.
- Backend'i yalnızca `127.0.0.1` üzerinde çalıştırır.
- 8765 doluysa 8766+ gibi uygun local port seçer.
- Her oturum için 256-bit geçici local API token üretir.
- Protected API endpointlerine `X-PSL-Local-Token` header'ı ile bağlanır.
- Backend geç başlarsa retry yapar ve gerekirse bir kez yeniden başlatmayı dener.
- Health check'i sadece readiness için arka planda kullanır.
- Hata durumunda kullanıcı dostu hata ekranı ve tanılama raporu üretir.

Protected endpointler:

```text
POST /api/analyze
POST /api/simulation/start
GET  /api/simulation/status/{job_id}
POST /api/simulation/cancel/{job_id}
GET  /api/report/{report_id}
POST /api/ai-assistant/chat
POST /api/export
```

`/api/health` public kalır ama hassas veri döndürmez.

### Privacy & Safe Logging

- Düz parola loglara yazılmaz.
- Tam hash, local token, full candidate list ve wordlist içeriği loglanmaz.
- Export varsayılan olarak redakte edilmiş rapor üretir.
- AI Security Assistant düz parola yerine `password_length`, `risk`, `score`, `entropy_bits`, `pattern`, `policy_result` ve öneriler gibi güvenli context alanlarıyla çalışır.
- Tanılama raporlarında parola, hash veya local token yer almaz.

### Dependency Security Checks

Bu kontroller developer/security maintenance içindir:

```powershell
cd desktop
npm audit
```

```powershell
pip install pip-audit
pip-audit -r backend\requirements.txt
```

```powershell
cargo install cargo-audit
cd desktop\src-tauri
cargo audit
```

Desktop uygulama artık Streamlit dashboard'u WebView/iframe olarak göstermez. Tauri doğrudan React/Vite arayüzünü açar; React frontend tüm analiz, simülasyon, rapor, eğitim rehberi, export ve AI Assistant işlemlerini local FastAPI backend API'ları üzerinden yürütür.

Desktop mimarisi:

```text
Tauri Desktop App
  -> React/Vite frontend
  -> FastAPI backend: http://127.0.0.1:8765
  -> Heavy simulation jobs: FastAPI background job manager
```

Gizlilik notu:

```text
Tüm analizler cihazınızda çalışır. Parolanız uzak sunucuya gönderilmez.
```

Desktop modunda yalnızca FastAPI backend başlatılır:

```powershell
$env:PSL_BACKEND_HOST="127.0.0.1"
$env:PSL_BACKEND_PORT="8765"
```

React arayüz raporları yalnızca kullanıcı export isterse indirir; hassas parola düz metni kalıcı rapor geçmişi olarak tutulmaz.

### Gereksinimler

Windows desktop build için:

- Python 3
- Node.js
- npm
- Rust + Cargo
- Microsoft Edge WebView2 Runtime

Kontrol:

```powershell
.\scripts\check_desktop_prereqs.ps1
```

Bu makinede Rust/Cargo yoksa Tauri build alınamaz. Rust kurulumu:

```text
https://www.rust-lang.org/tools/install
```

Rust kurulumu sonrası şu komutlar çalışmalıdır:

```powershell
rustc --version
cargo --version
```

Windows `.exe` / installer build'i Rust ve Cargo kurulu bir makinede doğrulanmalıdır. Rust/Cargo olmayan bir ortamda frontend build alınabilir, ancak Tauri installer doğrulaması tamamlanmış sayılmaz.

### Backend Development Mode

FastAPI backend'i ayrı başlatmak için:

```powershell
.\scripts\run_backend.ps1
```

Backend health:

```text
http://127.0.0.1:8765/api/health
```

API docs:

```text
http://127.0.0.1:8765/docs
```

### Legacy Streamlit Mode

Streamlit dosyaları geliştirme/karşılaştırma amacıyla kalabilir, ancak desktop ana ürün akışı Streamlit kullanmaz ve 8501 portuna ihtiyaç duymaz.

### Tauri Dev

Tauri geliştirme modunu başlatmak için:

```powershell
.\scripts\run_desktop_dev.ps1
```

Bu komut `desktop/` içinde bağımlılıkları kurar ve `npm.cmd run tauri:dev` çalıştırır.

### Windows Build

Windows `.exe` / installer build almadan önce backend sidecar dosyasını oluşturun:

```powershell
.\scripts\build_python_sidecars.ps1
```

Bu komut şu dosyayı `desktop/src-tauri/binaries/` altına kopyalar:

```text
backend-server-x86_64-pc-windows-msvc.exe
```

Ardından Windows `.exe` / installer build alın:

```powershell
.\scripts\build_desktop_windows.ps1
```

Build çıktıları Tauri tarafından şurada üretilir:

```text
desktop/src-tauri/target/release/bundle/
```

Installer hedefleri Tauri bundle ayarlarıyla üretilir. Kurulum paketi için Rust toolchain, Tauri CLI ve Windows build araçları eksiksiz olmalıdır. `build_desktop_windows.ps1`, backend sidecar dosyası yoksa build'i durdurur ve önce `build_python_sidecars.ps1` çalıştırmanızı ister.

Tauri launcher backend sidecar dosyası varsa onu kullanır; geliştirme modunda sidecar yoksa `py -m uvicorn` ile çalışmaya devam eder.

Production installer yalnızca Tauri uygulama binary'sini, `backend-server.exe` sidecar'ını ve installer metadata/ikonlarını paketler. Repo kaynak klasörleri, `.env`, `node_modules`, `reports`, `data`, `__pycache__` ve build cache klasörleri installer kaynağı olarak eklenmez. Kullanıcı verileri runtime sırasında local app data altında oluşturulur.

### Release, Uninstall ve Windows Güvenlik Notları

Mevcut production hedefi NSIS installer'dır. `desktop/src-tauri/target/release/bundle/msi` altında görülen eski MSI dosyaları önceki build denemelerinden kalmış olabilir; Tauri config artık yalnızca `nsis` hedefini üretir ve eski hedef klasörlerini otomatik temizlemez. `build_desktop_windows.ps1` kullanılmayan `_up_`, `resources` ve eski `bundle/msi` kalıntılarını güvenli şekilde temizlemeyi dener; Windows erişim etiketi, kilit veya yönetici yetkisi nedeniyle silinemeyen dosyalar build'i durdurmaz. Böyle bir durumda klasörü kapalı installer/viewer süreçleri yokken manuel temizleyin:

```powershell
Remove-Item -LiteralPath "desktop\src-tauri\target\release\bundle\msi" -Recurse -Force
```

Uninstall politikası güvenli varsayılanı izler:

- Uygulama binary'leri, `backend-server.exe`, NSIS uninstall dosyası ve kısayollar uninstall sırasında kaldırılır.
- Kullanıcının ürettiği `reports`, `exports`, `logs`, `diagnostics` ve SQLite data dosyaları otomatik silinmez.
- Veri temizliği bilinçli kullanıcı aksiyonu olmalıdır. Manuel temizlik için:

```powershell
Remove-Item -LiteralPath "$env:LOCALAPPDATA\Password Security Lab\data" -Recurse -Force
Remove-Item -LiteralPath "$env:LOCALAPPDATA\Password Security Lab\reports" -Recurse -Force
Remove-Item -LiteralPath "$env:LOCALAPPDATA\Password Security Lab\diagnostics" -Recurse -Force
```

Windows SmartScreen ve Defender notları:

- İmzalanmamış installer, özellikle ilk dağıtımlarda Windows SmartScreen uyarısı gösterebilir. Production dağıtım için güvenilir bir code signing sertifikasıyla installer ve ana executable imzalanmalıdır.
- PyInstaller ile üretilen tek dosyalık backend sidecar, sıkıştırılmış Python runtime ve gömülü bağımlılıklar içerdiği için bazı güvenlik ürünlerinde false positive riskini artırabilir.
- Release build temiz bir makinede veya CI runner'da alınmalı, dependency seti sabitlenmeli, artifact checksum'ı üretilmeli ve installer imzalanmalıdır.
- Dağıtım öncesi Microsoft Defender tam taraması, VirusTotal kontrolü ve mümkünse enterprise allowlist doğrulaması yapılmalıdır.
- Kullanıcıya indirilen dosyanın SHA-256 checksum'ı ve imza bilgisi release notlarıyla birlikte verilmelidir.

AI Güvenlik Mentoru paneli production UI'da orta boyutlu tutulur ve CSS değişkenleriyle ayarlanabilir:

```css
:root {
  --assistant-panel-width: 390px;
  --assistant-panel-max-height: 68vh;
  --assistant-panel-radius: 14px;
}
```

Detaylı release checklist için [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md), 0.1.0 taslak notları için [RELEASE_NOTES_0.1.0.md](RELEASE_NOTES_0.1.0.md) dosyasına bakın.

### Build Doğrulama Notu

Windows installer build için Rust toolchain zorunludur. Build makinesinde önce şu kontrolleri yapın:

```powershell
rustc --version
cargo --version
```

Bu komutlar başarılı değilse `npm.cmd run tauri:build` veya `.\scripts\build_desktop_windows.ps1` komutları installer üretemez. Tauri Windows installer çıktısı, Rust/Cargo kurulu gerçek bir Windows build makinesinde kurulup açılarak doğrulanmalıdır.

### Build Sonrası Manuel Test Checklist

- [ ] Masaüstü kısayolu oluşuyor mu?
- [ ] Start Menu kısayolu oluşuyor mu?
- [ ] Backend otomatik başlıyor mu?
- [ ] Kullanıcı terminal, localhost veya API health ekranı görmeden uygulama açılıyor mu?
- [ ] Rapor export çalışıyor mu?
- [ ] Program kapanınca backend process'i kapanıyor mu?

### Desktop API Base URL

React/Vite frontend içinde API adresi merkezi dosyadan yönetilir:

```text
desktop/frontend/src/api.js
```

Varsayılan geliştirme değeri:

```text
API_BASE_URL = http://127.0.0.1:8765
```

Desktop runtime'da Tauri uygun portu seçer ve React API client'a gerçek `backend_url` değerini otomatik aktarır.

### Güvenlik Sınırı

Desktop uygulama da web sürümüyle aynı güvenlik sınırına sahiptir:

- Gerçek sistemlere istek göndermez.
- Login brute force yapmaz.
- Network brute force yapmaz.
- Yalnızca kullanıcının kendi girdiği parola/hash üzerinde local eğitim ve simülasyon yapar.
- Backend local process olarak çalışır; React/Vite arayüz Tauri içinde doğrudan render edilir.

## İçindekiler / Contents

- [Türkçe Dokümantasyon](#türkçe-dokümantasyon)
- [English Documentation](#english-documentation)

---

# Türkçe Dokümantasyon

## Projenin Amacı

Bu proje klasik bir “parola kırıcı” değildir. Asıl amacı şunu göstermektir:

- Parola hangi yapıyla oluşturulmuş?
- İnsan alışkanlığı içeriyor mu?
- Hangi saldırı simülasyonu bu yapıya daha uygun?
- Parola neden bulundu veya neden bulunamadı?
- Hash algoritması saldırı maliyetini nasıl değiştiriyor?
- Kullanıcı daha güçlü bir alternatifi nasıl üretebilir?

Kısaca proje, “kaç saniyede kırılır?” sorusundan çok “nasıl ve neden kırılır?” sorusuna cevap verir.

## Ana Akış

```text
Input (parola)
  -> Analyzer
  -> Strategy Engine
  -> Candidate Generator
  -> Attack Engine
  -> Logger
  -> Report + UI
```

Kullanıcı bir parola girer. Sistem parolayı seçilen algoritmayla hash’e çevirir, yapısını analiz eder, uygun saldırı simülasyonunu seçer, adaylar üretir, hash doğrulaması yapar ve sonucu raporlar.

## Kurulum

```powershell
cd "C:\Users\furka\Documents\New project\password_security_lab"
py -m pip install -r requirements.txt
```

Streamlit arayüzünü başlatmak için:

```powershell
py -m streamlit run app.py
```

Tarayıcı adresi:

```text
http://localhost:8501/
```

## Komut Satırı Kullanımı

Hash üretmek:

```powershell
py main.py hash Furkan123 -a sha256
```

Parola analizi yapmak:

```powershell
py main.py analyze Furkan123 --json
```

Kontrollü saldırı simülasyonu çalıştırmak:

```powershell
py main.py attack Furkan123 --input-type password -m auto -a sha256 --json
```

Var olan hash için simülasyon:

```powershell
$hash = py main.py hash Furkan123 -a sha256
py main.py attack $hash --input-type hash -m hybrid -a sha256 --json
```

## Arayüz Bölümleri

### 1. Yeni Analiz

Parola girişi yapılan ana bölümdür. Parola girildiğinde sistem canlı olarak skor, yapı, entropi ve öneri üretir. Bu alan artık “Canlı parola analizi” olarak geçer.

### 2. Simülasyon Ayarları

Sidebar içinde saldırı ve hash ayarları bulunur:

- Hash algoritması
- Deneme limiti
- Thread sayısı
- Online/offline saldırı modu
- HIBP benzeri sızıntı kontrolü
- Rate limit
- Hesap kilidi simülasyonu
- Captcha gecikmesi
- Hibrit kurallar
- Manuel mask girişi
- Politika kontrolü
- Profil tabanlı akıllı wordlist

### 3. Rapor

Analiz sonrası rapor sekmeli şekilde gösterilir:

- Özet
- Analiz
- Saldırı
- Grafikler
- Loglar
- Dışa aktar
- Terim sözlüğü

Bu yapı raporu daha okunabilir yapmak için teknik detayları ayrı sekmelere böler.

## Core Modüller

### Hashcat Tarzı Lab Katmanı

Bu katman gerçek Hashcat'in saldırı düşünme biçiminden ilham alır, fakat sadece yerel lab hash karşılaştırması yapar. Login sistemlerine istek göndermez.

Yeni modüller:

- `core/attack_mode_selector.py`: Common passwords, dictionary, rule-based, hybrid, mask ve brute force sıralamasını seçer.
- `core/candidate_generators.py`: Tüm saldırı modları için ortak candidate generator arayüzü sağlar.
- `core/mask_engine.py`: `?l`, `?u`, `?d`, `?s`, `?a` mask sembollerini parse eder ve aday üretir.
- `core/benchmark.py`: Gerçek kırma yapmadan CPU/GPU hız, keyspace, coverage ve süre tahmini üretir.
- `core/report_builder.py`: Seçilen saldırı modu, neden seçildiği, aday örnekleri, coverage ve “bu ne demek?” açıklamasını rapora ekler.

Desteklenen attack modları:

- `dictionary`
- `rule_based`
- `mask`
- `hybrid`
- `brute_force`
- `benchmark`

Hibrit mask örneği:

```powershell
py main.py attack furkan123 -m hybrid -a sha256 --input-type password --word furkan --hybrid-mask ?d?d?d --max-attempts 2000 --json
```

Bu akış şu adayları üretir:

```text
furkan000
furkan001
furkan002
...
furkan999
```

Benchmark örneği:

```powershell
py main.py attack dummy -m benchmark -a sha256 --input-type password --benchmark-mode mask --mask ?u?l?l?l?d?d --max-attempts 100 --json
```

### `core/hash_engine.py`

Hash üretme, hash doğrulama ve hash türü algılama işlemlerini yapar.

Desteklenen algoritmalar:

- MD5
- SHA-1
- SHA-256
- bcrypt
- scrypt
- argon2

MD5, SHA-1 ve SHA-256 hızlı hash türleridir. Parola saklama için modern sistemlerde bcrypt, scrypt veya argon2 tercih edilmelidir.

### `core/analyzer.py`

Parolanın insan davranışına benzeyen yapısını analiz eder.

Algıladığı sinyaller:

- Uzunluk
- Karakter çeşitliliği
- Entropi
- Skor
- Risk seviyesi
- Sözlük/isim eşleşmesi
- Yıl tespiti
- Kelime + sayı
- İsim + yıl
- Kelime + sembol
- Leetspeak
- Tekrarlı karakterler
- Klavye dizilimleri
- Pattern chaining
- Büyük/küçük harf alışkanlığı

Örnek:

```json
{
  "pattern": "name+number",
  "risk": "HIGH",
  "human_like": true,
  "structure_mask": "?u?l?l?l?d?d?d",
  "predictability_score": 92
}
```

### `core/strategy_engine.py`

Analyzer çıktısına göre en mantıklı saldırı planını seçer.

Örnek kararlar:

- Sözlük eşleşmesi varsa dictionary veya hybrid
- İsim + sayı varsa hybrid veya mask
- Net kelime yok ama yapı belliyse mask
- Belirgin yapı yoksa sınırlı brute force

SQLite loglarından gelen geçmiş başarı istatistiklerini de kullanabilir. Bu nedenle proje zamanla daha veri odaklı karar verecek şekilde tasarlanmıştır.

### `core/candidate_generator.py`

Aday parolaları belleği şişirmeden `yield` ile üretir.

Desteklediği kaynaklar:

- Wordlist adayları
- Hibrit kural varyasyonları
- Mask tabanlı adaylar
- Brute force fallback adayları

### `core/attack_engine.py`

Saldırı simülasyonunun ana döngüsüdür.

Temel mantık:

```python
for candidate in candidates:
    if verify(candidate, target_hash):
        stop
```

Özellikler:

- Early stop
- Deneme sayacı
- Süre ölçümü
- Hız ölçümü
- Progress callback
- Rate limit
- Hesap kilidi simülasyonu
- Captcha gecikmesi
- SQLite log kaydı

### `core/rule_engine.py`

Hibrit saldırı için insan benzeri varyasyonlar üretir.

Kurallar:

- Büyük harfe çevirme
- Sona sayı ekleme
- Sona yıl ekleme
- Sembol ekleme
- Leetspeak dönüşümü

Örnek:

```text
furkan -> Furkan123
admin  -> Admin2026!
password -> p@ssw0rd
```

### `core/report_engine.py`

Teknik sonucu okunabilir rapora dönüştürür.

Ürettiği bilgiler:

- Executive summary
- Insight box
- Crack time tahmini
- CPU/GPU karşılaştırması
- Coverage analizi
- Success probability
- Hash güvenlik yorumu
- Attacker viewpoint
- Defender recommendation
- Password twin örnekleri
- Export dosyaları

### `core/data_logger.py`

Her saldırı simülasyonunu veri setine kaydeder.

Varsayılan log dosyası:

```text
data/password_security_lab.db
```

Kaydedilen örnek veri:

```json
{
  "pattern": "name+number",
  "attack": "hybrid",
  "attempts": 5321,
  "duration": 0.32,
  "success": true
}
```

## Attack Modları

### Dictionary Attack

Wordlist içindeki adayları sırayla dener. Parola doğrudan yaygın kelime, isim veya bilinen token içeriyorsa hızlı sonuç verir.

### Hybrid Attack

Wordlist adaylarını kural motoruyla değiştirir. Gerçek dünyada çok sık görülen “isim + yıl”, “kelime + 123”, “kelime + sembol” yapılarını simüle eder.

### Mask Attack

Parola yapısına göre pattern üretir.

Örnek mask:

```text
?u?l?l?l?d?d
```

Anlamı:

- `?u`: Büyük harf
- `?l`: Küçük harf
- `?d`: Rakam
- `?s`: Sembol

Bu mod wordlist zorunlu olmadan çalışır.

### Brute Force

Sınırlı fallback modudur. Projenin ana odağı saf brute force değildir.

## UI Özellikleri

### Canlı Parola Analizi

Kullanıcı parola yazarken:

- Skor
- Pattern
- Entropi
- İyileştirme önerileri
- Güçlü alternatif parola

gösterilir.

### Password Fix Generator

Zayıf parolaya alternatif olarak daha güçlü parola cümlesi üretir.

Örnek:

```text
Furkan123 -> nehir-gezegen-kahve-92
```

### Password Breach Check

HIBP benzeri k-anonymity yöntemiyle sızıntı kontrolü yapar.

Gizlilik mantığı:

- Parolanın kendisi gönderilmez.
- Parolanın SHA-1 hash’i alınır.
- Sadece ilk 5 karakterlik prefix API’ye gönderilir.
- Dönen suffix listesinde eşleşme aranır.

İnternet yoksa veya API erişilemezse uygulama kırılmaz; “kontrol yapılamadı” sonucu gösterilir.

### Policy Checker

Şirket politikası benzeri kontrol yapar:

- Minimum uzunluk
- Büyük harf zorunluluğu
- Rakam zorunluluğu
- Sembol zorunluluğu

### Password Storage Simulator

Aynı parola yapısının MD5, SHA-256, bcrypt, scrypt ve argon2 ile tahmini kırılma süresini karşılaştırır.

Amaç, hızlı hash ve yavaş parola hash’i arasındaki farkı öğretmektir.

### Online vs Offline Attack Mode

Offline mod, hash elde edildiği senaryoyu simüle eder. Deneme hızı yüksektir.

Online mod, giriş formu gibi sınırlı bir ortamı simüle eder:

- Rate limit
- Hesap kilidi
- Captcha gecikmesi

### Dashboard Mode

Birden fazla parolayı hızlıca analiz etmek için kullanılır. Enterprise tarzı toplu değerlendirme akışı sağlar.

## Grafikler

Grafikler sekmesinde:

- Skor dağılımı
- Entropi
- Tahmin edilebilirlik
- Coverage
- Deneme ilerleyişi
- Attack benchmark
- Storage simulator
- Risk timeline
- Global pattern istatistikleri

gösterilir.

## Log ve Export

Uygulama üç tür kayıt üretir:

```text
reports/lab.log
data/password_security_lab.db
reports/ui-session-*.jsonl
```

Export formatları:

- JSON
- TXT
- HTML
- PDF

HTML rapor yolu “paylaşılabilir rapor” alanında gösterilir.

## Terim Sözlüğü

Arayüzde terim sözlüğü bulunur. Açıklanan ana kavramlar:

- Entropi
- Mask attack
- Hibrit saldırı
- Coverage
- K-anonymity
- Salt
- Hızlı hash
- Yavaş hash

## Güvenlik Sınırları

Bu proje bilinçli olarak şu alanlara girmez:

- Gerçek GPU cracking
- Dağıtık cracking
- Rainbow table üretimi
- Gerçek hedef sistemlere saldırı
- Yetkisiz parola denemesi

Amaç güvenlik farkındalığı, parola davranışı analizi ve savunma bakış açısı kazandırmaktır.

---

# English Documentation

## Project Goal

This project is not a classic “password cracker.” Its main goal is to explain:

- What structure was used to create the password?
- Does it follow human habits?
- Which attack simulation fits the structure?
- Why was it found or not found?
- How does the hash algorithm change attack cost?
- How can the user create a stronger alternative?

In short, the project answers “how and why would this break?” rather than only “how many seconds would it take?”

## Main Flow

```text
Input (password)
  -> Analyzer
  -> Strategy Engine
  -> Candidate Generator
  -> Attack Engine
  -> Logger
  -> Report + UI
```

The user enters a password. The system hashes it with the selected algorithm, analyzes its structure, selects a suitable controlled attack simulation, generates candidates, verifies hashes, and produces a report.

## Installation

```powershell
cd "C:\Users\furka\Documents\New project\password_security_lab"
py -m pip install -r requirements.txt
```

Start the Streamlit UI:

```powershell
py -m streamlit run app.py
```

Browser URL:

```text
http://localhost:8501/
```

## Command Line Usage

Create a hash:

```powershell
py main.py hash Furkan123 -a sha256
```

Analyze a password:

```powershell
py main.py analyze Furkan123 --json
```

Run a controlled attack simulation:

```powershell
py main.py attack Furkan123 --input-type password -m auto -a sha256 --json
```

Run against an existing hash:

```powershell
$hash = py main.py hash Furkan123 -a sha256
py main.py attack $hash --input-type hash -m hybrid -a sha256 --json
```

## UI Sections

### 1. New Analysis

This is the main password input screen. While typing, the app shows live score, structure, entropy, and improvement hints. This section is now named “Live password analysis.”

### 2. Simulation Settings

The sidebar contains attack and hash settings:

- Hash algorithm
- Attempt limit
- Thread count
- Online/offline attack mode
- HIBP-like breach check
- Rate limit
- Account lock simulation
- Captcha delay
- Hybrid rules
- Manual mask input
- Policy checker
- Profile-based smart wordlist

### 3. Report

After analysis, the report is shown in tabs:

- Overview
- Analysis
- Attack
- Charts
- Logs
- Export
- Glossary

This keeps the report readable while still preserving technical detail.

## Core Modules

### Hashcat-Style Lab Layer

This layer is inspired by Hashcat-style attack thinking, but it only performs local lab hash comparison. It does not send requests to login systems.

New modules:

- `core/attack_mode_selector.py`: Selects common passwords, dictionary, rule-based, hybrid, mask, and brute-force ordering.
- `core/candidate_generators.py`: Provides one shared candidate generator interface for all attack modes.
- `core/mask_engine.py`: Parses `?l`, `?u`, `?d`, `?s`, and `?a` mask tokens and generates candidates.
- `core/benchmark.py`: Estimates CPU/GPU speed, keyspace, coverage, and crack time without attempting recovery.
- `core/report_builder.py`: Adds selected attack mode, why it was chosen, candidate examples, coverage, and “what this means” explanations to the report.

Supported attack modes:

- `dictionary`
- `rule_based`
- `mask`
- `hybrid`
- `brute_force`
- `benchmark`

Hybrid mask example:

```powershell
py main.py attack furkan123 -m hybrid -a sha256 --input-type password --word furkan --hybrid-mask ?d?d?d --max-attempts 2000 --json
```

This produces candidates like:

```text
furkan000
furkan001
furkan002
...
furkan999
```

Benchmark example:

```powershell
py main.py attack dummy -m benchmark -a sha256 --input-type password --benchmark-mode mask --mask ?u?l?l?l?d?d --max-attempts 100 --json
```

### `core/hash_engine.py`

Handles hash generation, verification, and hash type detection.

Supported algorithms:

- MD5
- SHA-1
- SHA-256
- bcrypt
- scrypt
- argon2

MD5, SHA-1, and SHA-256 are fast hashes. For password storage, modern systems should prefer bcrypt, scrypt, or argon2.

### `core/analyzer.py`

Analyzes the human-like structure of a password.

Detected signals:

- Length
- Character variety
- Entropy
- Score
- Risk level
- Dictionary/name matches
- Year detection
- Word + number
- Name + year
- Word + symbol
- Leetspeak
- Repeated characters
- Keyboard patterns
- Pattern chaining
- Capitalization habits

Example:

```json
{
  "pattern": "name+number",
  "risk": "HIGH",
  "human_like": true,
  "structure_mask": "?u?l?l?l?d?d?d",
  "predictability_score": 92
}
```

### `core/strategy_engine.py`

Selects the most suitable attack plan based on analyzer output.

Example decisions:

- Dictionary match: dictionary or hybrid
- Name + number: hybrid or mask
- No clear word but visible structure: mask
- No obvious structure: bounded brute force

It can also use historical success stats from SQLite logs. This makes the project ready for data-driven strategy selection.

### `core/candidate_generator.py`

Generates candidate passwords with `yield`, so the system does not store huge candidate lists in memory.

Candidate sources:

- Wordlists
- Hybrid rule mutations
- Mask-based candidates
- Brute-force fallback candidates

### `core/attack_engine.py`

The core simulation loop.

Basic logic:

```python
for candidate in candidates:
    if verify(candidate, target_hash):
        stop
```

Features:

- Early stop
- Attempt counter
- Duration tracking
- Speed measurement
- Progress callback
- Rate limit
- Account lock simulation
- Captcha delay
- SQLite logging

### `core/rule_engine.py`

Generates human-like mutations for hybrid attacks.

Rules:

- Capitalization
- Append digits
- Append years
- Append symbols
- Leetspeak substitution

Example:

```text
furkan -> Furkan123
admin  -> Admin2026!
password -> p@ssw0rd
```

### `core/report_engine.py`

Turns technical results into a readable report.

Report includes:

- Executive summary
- Insight box
- Crack-time estimate
- CPU/GPU comparison
- Coverage analysis
- Success probability
- Hash security explanation
- Attacker viewpoint
- Defender recommendation
- Password twin examples
- Export files

### `core/data_logger.py`

Stores every simulation as dataset rows.

Default log file:

```text
data/password_security_lab.db
```

Example row:

```json
{
  "pattern": "name+number",
  "attack": "hybrid",
  "attempts": 5321,
  "duration": 0.32,
  "success": true
}
```

## Attack Modes

### Dictionary Attack

Tries candidates from selected wordlists. It works well when the password directly contains a common word, name, or known token.

### Hybrid Attack

Mutates wordlist candidates with rules. It simulates real-world structures like “name + year,” “word + 123,” and “word + symbol.”

### Mask Attack

Builds candidates from the password structure.

Example mask:

```text
?u?l?l?l?d?d
```

Meaning:

- `?u`: uppercase letter
- `?l`: lowercase letter
- `?d`: digit
- `?s`: symbol

This mode does not require a wordlist.

### Brute Force

A bounded fallback mode. Pure brute force is not the main focus of the project.

## UI Features

### Live Password Analysis

While the user types, the UI shows:

- Score
- Pattern
- Entropy
- Improvement hints
- Strong alternative password

### Password Fix Generator

Generates a stronger passphrase-style alternative for a weak password.

Example:

```text
Furkan123 -> river-planet-coffee-92
```

### Password Breach Check

Runs an HIBP-like k-anonymity breach check.

Privacy model:

- The password itself is not sent.
- The password is hashed with SHA-1.
- Only the first 5 characters of the hash are sent.
- The returned suffix list is checked locally.

If there is no internet connection or the API cannot be reached, the app does not break; it shows that the check could not be completed.

### Policy Checker

Simulates enterprise-style password policy rules:

- Minimum length
- Uppercase requirement
- Digit requirement
- Symbol requirement

### Password Storage Simulator

Compares estimated crack time for the same password structure across MD5, SHA-256, bcrypt, scrypt, and argon2.

Its purpose is to teach the difference between fast hashes and slow password hashes.

### Online vs Offline Attack Mode

Offline mode simulates a hash-based scenario. Guessing speed is high.

Online mode simulates a login form:

- Rate limit
- Account lock
- Captcha delay

### Dashboard Mode

Allows quick analysis of multiple passwords. This gives the project a more enterprise-style workflow.

## Charts

The Charts tab shows:

- Score breakdown
- Entropy
- Predictability
- Coverage
- Attempt progression
- Attack benchmark
- Storage simulator
- Risk timeline
- Global pattern stats

## Logs and Export

The app writes three kinds of logs:

```text
reports/lab.log
data/password_security_lab.db
reports/ui-session-*.jsonl
```

Export formats:

- JSON
- TXT
- HTML
- PDF

The HTML report path is shown as the shareable report location.

## Glossary

The UI includes a glossary for:

- Entropy
- Mask attack
- Hybrid attack
- Coverage
- K-anonymity
- Salt
- Fast hash
- Slow hash

## Large Password Blocklist & Pattern Intelligence

This system is not an attack wordlist manager. It is a defensive blocklist and pattern intelligence layer for local education.

Layers:

- Built-in lightweight weak password blocklist
- Optional offline HIBP shard lookup
- Optional online HIBP k-anonymity lookup
- Custom/SecLists-style blocklist import as hashed fingerprints
- Pattern intelligence statistics without raw passwords

Privacy model:

- Raw passwords are processed in memory only.
- Raw breach dumps are not bundled with the installer.
- Imported lists are indexed as SHA-1 prefix/suffix fingerprints by default.
- Email:password combo lists are rejected or skipped.
- Online HIBP sends only the first 5 characters of the local SHA-1 hash.
- Full SHA-1 hashes, raw passwords, local tokens and candidate lists are not exported by default.

Offline HIBP:

Place official Pwned Passwords shard files in a local folder such as:

```text
data/pwned_passwords/
  ABCDE.txt
  FFFFF.txt
```

Each shard should contain `SUFFIX:COUNT` lines. The app does not download or bundle this large dataset.

Database Manager:

- Manage built-in, online, offline and custom sources
- Enable/disable sources
- Configure offline HIBP shard folder
- Import safe custom blocklists
- View pattern intelligence stats

Backend API:

- `GET /api/database/sources`
- `POST /api/database/sources/{source_id}/toggle`
- `POST /api/blocklist/check`
- `POST /api/blocklist/import`
- `GET /api/blocklist/import/status/{job_id}`
- `POST /api/blocklist/import/cancel/{job_id}`
- `POST /api/hibp/offline/configure`
- `GET /api/hibp/offline/status`
- `GET /api/pattern-intelligence/stats`
- `POST /api/pattern-intelligence/reset`

Known limitations:

- Bloom filter acceleration is a future optimization.
- Online HIBP requires internet access and can fail gracefully.
- Large imports may take time and should be treated as defensive indexing, not attack preparation.

## Official Security Lab Features

The product exposes seven official modules across dashboard cards, report sections, export payloads and AI Mentor context:

1. Attack Flow Visualizer
2. Pattern Intelligence Engine
3. Human Behavior Analyzer
4. Hash Strength Simulator
5. GPU Benchmark Simulator
6. Dataset Intelligence
7. AI Security Mentor

API:

- `GET /api/features`
- `GET /api/report/{report_id}/features`
- `POST /api/ai-mentor/chat`

All feature outputs are educational and defensive. They do not send login requests, perform network brute force, provide credential stuffing workflows, or expose raw passwords/candidate lists.

## Professional Result Explanation

Password Security Lab does not guarantee that every password will be found in live simulation. The report uses explicit result types:

- `found`
- `not_found_within_budget`
- `theoretical_only`
- `cancelled`
- `unsupported_or_limited`

The simulator does not add the user's raw password directly to candidate lists to produce fake "found" results. If a password has clear human patterns, the lab uses controlled local candidate generation. If the password looks random or has a very large keyspace, the app emphasizes theoretical resistance, coverage, and budget explanation.

## Productization Modules

The app includes these official product modules for v1+ operation:

- Scenario Mode: adjusts defaults for personal review, company policy, offline hash leak, online login, student and instructor scenarios.
- Password Policy Designer: evaluates custom policy profiles beyond simple complexity rules.
- Attack Budget Calculator: estimates effective live attempts, coverage, duration, keyspace and recommended profile before simulation.
- Offline-First Data Pack System: lists safe local data packs without bundling raw breach dumps.
- Plugin Architecture: exposes safe built-in plugin/provider metadata for future modules.
- Audit Log Viewer: stores and displays safe metadata only.
- Self Check Lab: checks backend, token, analyzer, safety and local folders.
- Strict Safety Mode: keeps the app limited to local education and defense workflows.
- In-App User Guide: searchable help sections with links to relevant screens.

Backend API additions:

- `GET /api/safety/status`
- `GET /api/self-check/run`
- `GET /api/audit/logs`
- `POST /api/audit/log`
- `GET /api/scenarios`
- `GET /api/scenarios/{scenario_id}/defaults`
- `GET /api/policy/profiles`
- `POST /api/policy/evaluate`
- `POST /api/attack-budget/calculate`
- `GET /api/data-packs`
- `POST /api/data-packs/install`
- `POST /api/data-packs/{id}/enable`
- `POST /api/data-packs/{id}/disable`
- `DELETE /api/data-packs/{id}`
- `POST /api/data-packs/{id}/rebuild-index`
- `GET /api/plugins`
- `POST /api/plugins/{id}/enable`
- `POST /api/plugins/{id}/disable`

Safety notes:

- Strict Safety Mode is on by default.
- Login URLs, credential combo imports, raw breach dump packs, unlimited brute force and raw candidate exports are blocked.
- Audit logs redact password/hash/token/key/candidate fields.
- Export output includes result explanation and product module summaries but excludes raw password, local token and full candidate lists.

## Testing

Useful local checks:

```powershell
python -m compileall backend core tests scripts
python scripts\test_main_flow.py
cd desktop
npm run test
npm run build
```

Full pytest coverage can be run on a development machine with pytest installed:

```powershell
python -m pip install pytest
python -m pytest tests
```

## Safety Boundaries

The project intentionally avoids:

- Real GPU cracking
- Distributed cracking
- Rainbow table generation
- Attacking real target systems
- Unauthorized password guessing

The purpose is security awareness, password behavior analysis, and defensive education.

## Database Architecture

Password Security Lab ilk surumde SQLite kullanir. Normal kullanici PostgreSQL, terminal veya harici database servisi kurmak zorunda degildir. Backend startup sirasinda local data klasorunu ve `password_security_lab.db` dosyasini otomatik olusturur.

- Varsayilan desktop davranisi local app data klasorunu kullanir.
- Development/test modunda proje altindaki `data/` klasoru kullanilir.
- Database hedefi `DATABASE_URL` ile degistirilebilir.
- SQLAlchemy model/repository/service katmani kullanilir.
- Alembic migration yapisi hazirdir.
- Plaintext parola, local token, full hash ve full candidate list DB'ye yazilmaz.
- Kalici tutulan veriler yalnizca guvenli metadata'dir: parola uzunlugu, risk seviyesi, entropy, pattern ozeti, simulasyon deneme sayisi, sonuc tipi, rapor metadata'si, app settings, learning progress ve safe audit log.

Migration komutlari:

```powershell
python -m alembic upgrade head
python -m alembic revision --autogenerate -m "change description"
```

Database smoke testi:

```powershell
python scripts\test_database_layer.py
```

PostgreSQL ileride opsiyonel olarak hedeflenir:

```powershell
$env:DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/password_security_lab"
```

PostgreSQL kullanimi icin ileride `psycopg[binary]` gibi driver dependency'si eklenmelidir; ilk release icin zorunlu degildir.
