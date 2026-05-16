# Database Architecture

Password Security Lab local-first desktop bir uygulamadir. Ilk release SQLite kullanir; kullanicidan PostgreSQL kurulumu veya harici database ayari beklenmez.

## Runtime Model

- FastAPI backend startup sirasinda data klasorlerini olusturur.
- SQLAlchemy engine `DATABASE_URL` uzerinden kurulur.
- Varsayilan desktop verisi local app data altina yazilir.
- Development/test akisinda proje altindaki `data/` klasoru kullanilir.
- Tablolar production desktop icin guvenli `create_all` ile olusturulur.
- Alembic migration klasoru development ve gelecek surumler icin hazirdir.

## Tables

- `users`: Local profil bilgisidir. Authentication icin kullanilmaz; parola veya password hash alani yoktur.
- `password_analyses`: Analizlerin guvenli metadata kaydidir. Raw parola tutulmaz.
- `simulations`: Simulasyon deneme sayisi, sure, sonuc ve attack chain metadata'si.
- `reports`: Rapor/export metadata'si. Raporun tam icerigi DB'ye gomulmek zorunda degildir.
- `learning_progress`: Egitim modul ilerlemesi.
- `app_settings`: Dil, tema, scenario, default algoritma gibi local ayarlar.
- `audit_logs`: Sadece guvenli teknik islem gunlugu metadata'si.

## Privacy Rules

DB ve audit log icin yasak alanlar:

- plaintext password
- raw password
- local API token
- full hash
- full candidate list
- raw breach dump row
- wordlist content
- authorization header

Izinli alanlar:

- password length
- risk level
- entropy bits
- pattern/semantic structure
- character mask
- hash algorithm name
- attempts count
- duration
- result type
- report metadata
- safe audit metadata

`backend/core/privacy.py` icindeki sanitizer hassas keyleri redakte eder. Repository ve service katmani bu sanitizer'i kullanir.

## Purpose-Specific Indexes

`backend/services/blocklist_service.py` halen `blocklist_intelligence.sqlite3` adli ayri bir SQLite index kullanir. Bu ana uygulama state database'i degildir; built-in/custom blocklist prefix-suffix lookup icin lokal, opsiyonel ve privacy-preserving bir index olarak tutulur. Raw parola, combo list veya local token saklamaz.

## Migration Commands

```powershell
python -m alembic upgrade head
python -m alembic revision --autogenerate -m "description"
```

## PostgreSQL Future Notes

Mimari PostgreSQL'e gecise hazirdir, ancak ilk release PostgreSQL dependency zorunlu tutmaz. Gelecekte:

1. `psycopg[binary]` veya uygun driver eklenir.
2. `DATABASE_URL` PostgreSQL connection string olarak verilir.
3. Alembic migration'lari test edilir.
4. JSON alanlari PostgreSQL JSONB icin optimize edilebilir.

## Test

```powershell
python scripts\test_database_layer.py
.\scripts\test_backend.ps1
```
