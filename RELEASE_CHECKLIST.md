# Password Security Lab 0.1.0 Release Checklist

Bu checklist her final build ve installer üretiminden önce/sonra tamamlanmalıdır.

## A) Build öncesi

- [ ] Version doğru mu?
- [ ] `.env` gerçek token içeriyor mu?
- [ ] `.env` git dışında mı?
- [ ] Generated klasörler temiz mi?
- [ ] Backend/frontend API version uyumlu mu?

## B) Test

- [ ] `powershell.exe -ExecutionPolicy Bypass -File scripts/test_all.ps1`
- [ ] Frontend build
- [ ] Backend smoke test
- [ ] Database smoke test
- [ ] `cargo check`

## C) Installer

- [ ] Backend sidecar paketlendi mi?
- [ ] NSIS installer oluştu mu?
- [ ] Desktop shortcut oluştu mu?
- [ ] Start Menu shortcut oluştu mu?
- [ ] Terminal penceresi açılmıyor mu?

## D) Runtime

- [ ] 8765 boşken açılış
- [ ] 8765 eski PSL backend reuse
- [ ] 8765 başka servis fallback port
- [ ] `/api/health`
- [ ] Token'sız protected endpoint 401
- [ ] Dashboard açılışı
- [ ] Diagnostics raporu

## E) Güvenlik

- [ ] `.env` artifact içine girmedi
- [ ] Token build'e gömülmedi
- [ ] Plaintext password loglanmıyor
- [ ] Diagnostics redaction çalışıyor
- [ ] Backend `127.0.0.1`'e bind ediyor
- [ ] `0.0.0.0` kullanılmıyor

## F) Dağıtım

- [ ] Installer dosya yolu kaydedildi
- [ ] Installer checksum üretildi
- [ ] SmartScreen notu release dokümanında var
- [ ] Code signing notu release dokümanında var
- [ ] Release notes hazır mı?
