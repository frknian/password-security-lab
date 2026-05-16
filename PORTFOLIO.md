# Password Security Lab - Portfolio Summary

## Amaç

Password Security Lab, parola davranışını analiz eden, local simülasyonlarla kırılabilirlik riskini açıklayan ve eğitim odaklı raporlar üreten desktop security education platformudur.

## Teknolojiler

- Frontend: React / Vite
- Desktop: Tauri
- Backend: FastAPI / Python
- Storage: local SQLite learning dataset, in-memory job manager
- Export: JSON, HTML, Markdown, PDF

## Mimari

Tauri uygulaması React arayüzünü gösterir ve local FastAPI sidecar backend ile konuşur. Ağ üzerinden gerçek hedeflere istek gönderilmez. Simülasyonlar local hash doğrulama ve teorik analiz mantığıyla sınırlıdır.

## Güvenlik Sınırları

- Gerçek sistemlere saldırı yok
- Login brute force yok
- Network brute force yok
- Raw password loglanmaz
- Export varsayılan olarak redakte edilir
- AI Assistant güvenli context ile çalışır

## AI Assistant Yaklaşımı

Varsayılan provider `rule_based_local` olarak çalışır. Provider abstraction ileride local LLM veya güvenli API entegrasyonuna hazırdır. Context sanitizer raw password, hash ve token gibi hassas verileri ayıklar.

## Classroom / Instructor Özellikleri

- Çoklu parola karşılaştırma
- Risk dağılımı
- Pattern frequency
- Batch export
- Instructor report
- Reflection questions

## Teknik Kazanımlar

- Local-first desktop architecture
- Background job orchestration
- Adaptive simulation budget
- Privacy-preserving analytics
- Explainable security reporting
- Tauri sidecar deployment

## Ekran Görüntüsü Listesi

- Parola Analizi
- Simülasyon Ayarları
- Report Screen
- Hash Algoritması Karşılaştırması
- Eğitim Rehberi / Mini Demos
- Classroom Dashboard
- AI Security Assistant
- Gizlilik ve Güvenlik
