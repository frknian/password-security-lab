"""Structured education glossary for Password Security Lab.

The content is defensive and lab-focused. It explains report terminology without
giving instructions for attacking real systems.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict


CATEGORIES = [
    "Temel Parola Güvenliği",
    "Hash ve Parola Saklama",
    "Saldırı Simülasyonu Kavramları",
    "Rapor Metrikleri",
    "İnsan Davranışı ve Pattern Analizi",
    "Savunma ve Güvenli Kullanım",
    "Online vs Offline Saldırı Mantığı",
    "Policy Checker Kavramları",
    "Hash Storage Simulator Kavramları",
    "İleri Seviye Kavramlar",
]

DIFFICULTIES = ["Başlangıç", "Orta", "İleri"]

SAFETY_NOTE = (
    "Bu platform, gerçek sistemlere saldırı yapmak için değil; parola güvenliğini anlamak, "
    "savunma farkındalığı kazanmak ve güvenli parola saklama yöntemlerini öğrenmek için tasarlanmıştır."
)


@dataclass(frozen=True)
class GlossaryTerm:
    id: str
    title: str
    english: str
    category: str
    difficulty: str
    short_definition: str
    detailed_explanation: str
    why_it_matters: str
    report_meaning: str
    example: str
    weak_example: str
    better_example: str
    common_misconception: str
    how_to_improve: str
    related_terms: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


SPECIAL_TERMS: dict[str, dict] = {
    "semantic_password_intelligence": {
        "title": "Anlamsal Parola Analizi",
        "english": "Semantic Password Intelligence",
        "category": "İnsan Davranışı ve Pattern Analizi",
        "difficulty": "Orta",
        "short_definition": "Anlamsal parola analizi, rastgele görünen bir parolanın içinde kullanıcı için anlam taşıyabilecek gizli patternleri olasılıksal olarak arar.",
        "detailed_explanation": (
            "Bazı parolalar dışarıdan karmaşık görünür; fakat kullanıcı için anlamlı olan kısaltma, takım/platform işareti, yıl veya "
            "telefon tuş takımıyla sayıya dönüştürülmüş isim gibi yapılar içerebilir. Bu analiz kesin kişisel çıkarım yapmaz; sadece "
            "savunma amaçlı olarak 'bu yapı insan davranışına benzeyebilir' sinyali üretir."
        ),
        "why_it_matters": "Çünkü karmaşık görünen ama kişisel anlam taşıyan parolalar hedefli tahminlerde beklenenden daha zayıf olabilir.",
        "report_meaning": "Raporda semantic risk, T9/kısaltma/yıl çağrışımı gibi sinyallerin olup olmadığını ve bunların güvenlik etkisini gösterir.",
        "example": "Fb387526 gibi bir yapı kısaltma + T9 benzeri sayı dizisi sinyali taşıyabilir.",
        "weak_example": "Fb387526",
        "better_example": "mavi-kalem-orman-72 gibi kişisel çağrışımı düşük, uzun ve benzersiz parola cümlesi",
        "common_misconception": "Rakam ve harf karışımı kullanırsam parola mutlaka rastgeledir.",
        "how_to_improve": "Kişisel baş harf, takım, tarih, platform kısaltması veya sayıya çevrilmiş isim gibi anlamlı parçaları kullanma.",
        "related_terms": ["t9_keypad_mapping", "password_abbreviation_risk", "human_pattern", "predictability"],
    },
    "t9_keypad_mapping": {
        "title": "Telefon Tuş Takımı / T9 Mapping",
        "english": "T9 Keypad Mapping",
        "category": "İnsan Davranışı ve Pattern Analizi",
        "difficulty": "Orta",
        "short_definition": "T9 mapping, harflerin klasik telefon tuşlarındaki rakam karşılıklarına çevrilmesidir.",
        "detailed_explanation": (
            "Telefon tuş takımında 2=abc, 3=def, 4=ghi, 5=jkl, 6=mno, 7=pqrs, 8=tuv, 9=wxyz şeklinde eşleşmeler vardır. "
            "Bir kullanıcı hatırlaması kolay olsun diye anlamlı bir kelimeyi bu rakamlara dönüştürebilir. Bu dışarıdan sayı dizisi gibi görünür, "
            "ama aslında insan anlamı taşıyabilir."
        ),
        "why_it_matters": "Sadece rakamdan oluşan bir bölüm, sözlük kelimesinin gizlenmiş hali olabilir; bu da tahmin edilebilirliği artırır.",
        "report_meaning": "Raporda T9 sinyali, numeric tokenın güvenli sözlükteki bir kelime/isimle olası eşleşmesini maskeli gösterir.",
        "example": "387526 dizisi telefon tuş takımında anlamlı bir kelimeye karşılık gelebilir.",
        "weak_example": "387526",
        "better_example": "Rastgele üretilmiş, kişisel anlam taşımayan daha uzun parola",
        "common_misconception": "Kelimeyi rakama çevirirsem artık tahmin edilemez olur.",
        "how_to_improve": "Anlamlı kelimeleri rakama dönüştürmek yerine parola yöneticisiyle rastgele ve benzersiz parola kullan.",
        "related_terms": ["semantic_password_intelligence", "predictability", "human_pattern"],
    },
    "password_abbreviation_risk": {
        "title": "Parolalarda Kısaltma Riski",
        "english": "Password Abbreviation Risk",
        "category": "İnsan Davranışı ve Pattern Analizi",
        "difficulty": "Başlangıç",
        "short_definition": "Kısaltmalar, takım/platform/baş harf gibi kişisel çağrışımlar taşıyabildiği için parolanın tahmin edilebilirliğini artırabilir.",
        "detailed_explanation": (
            "FB, GS, BJK, ig, wp gibi kısa parçalar farklı anlamlara gelebilir. Sistem kesin anlam çıkarmaz; yalnızca bu parçaların "
            "insanların hatırlaması kolay olacak şekilde kullandığı kısaltma ailelerine benzediğini söyler."
        ),
        "why_it_matters": "Kısa ve anlamlı kısaltmalar, sayı/yıl/suffix ile birleştiğinde insan yapımı parola patternlerine dönüşebilir.",
        "report_meaning": "Raporda abbreviation sinyali varsa, kısa harf tokenının kısaltma veya baş harf olabileceği olasılıksal olarak açıklanır.",
        "example": "FB1907 veya Fb387526 gibi yapılar kısaltma sinyali taşıyabilir.",
        "weak_example": "FB1907",
        "better_example": "Kişisel çağrışımı olmayan, daha uzun ve benzersiz parola cümlesi",
        "common_misconception": "Kısaltma sadece iki harf olduğu için saldırgan bunu bilemez.",
        "how_to_improve": "Takım, okul, şehir, platform veya baş harf çağrışımlarını parola içinde kullanma.",
        "related_terms": ["semantic_password_intelligence", "personal_information_risk", "human_pattern"],
    },
    "entropy": {
        "title": "Entropy / Entropi",
        "english": "Entropy",
        "category": "Rapor Metrikleri",
        "difficulty": "Orta",
        "short_definition": "Entropy, bir parolanın ne kadar tahmin edilemez olduğunu bit cinsinden anlatan değerdir.",
        "detailed_explanation": (
            "Entropy değeri yükseldikçe parolanın tüm olası ihtimaller arasında tahmin edilmesi zorlaşır. "
            "Ancak entropy tek başına yeterli değildir. Uzun ve karmaşık görünen bir parola isim, yıl, takım, "
            "şehir veya 123 gibi insan kalıpları içeriyorsa simülasyon bu kalıpları önce dener."
        ),
        "why_it_matters": "Çünkü savunma açısından önemli olan sadece uzunluk değil, parolanın ne kadar öngörülemez olduğudur.",
        "report_meaning": "Raporda entropy, parolanın rastgelelik seviyesini gösterir; düşük değer daha dar arama alanına işaret eder.",
        "example": "Furkan123 düşük/orta entropi ve insan kalıbı içerir; mavi-kalem-orman-72 daha geniş ve daha az doğrudan tahmin edilir.",
        "weak_example": "Furkan123",
        "better_example": "mavi-kalem-orman-72",
        "common_misconception": "İçinde büyük harf, rakam ve sembol varsa parola kesin güçlüdür.",
        "how_to_improve": "Kişisel bilgi, yıl ve basit sayı ekleri yerine uzun, benzersiz ve tahmin edilmesi zor parola cümleleri kullan.",
        "related_terms": ["password_score", "search_space", "crack_time", "human_pattern"],
    },
    "hash": {
        "title": "Hash",
        "english": "Hash",
        "category": "Hash ve Parola Saklama",
        "difficulty": "Başlangıç",
        "short_definition": "Hash, parolanın tek yönlü matematiksel özetidir.",
        "detailed_explanation": (
            "Hash fonksiyonu parolayı sabit biçimli bir özet değere dönüştürür. İyi tasarlanmış sistemlerde parola düz metin "
            "saklanmaz; bunun yerine salt ile birlikte yavaş parola hash algoritmaları kullanılır. Lab içinde aday parolalar "
            "yerel olarak hashlenir ve hedef hash ile karşılaştırılır."
        ),
        "why_it_matters": "Veri sızıntısı olduğunda düz metin parola yerine hash bulunması savunma için kritik fark yaratır.",
        "report_meaning": "Raporda seçilen hash algoritması, aynı aday alanının ne kadar hızlı denenebileceğini etkiler.",
        "example": "sha256('parola') gibi bir işlem düz metni özet değere dönüştürür.",
        "weak_example": "Parolayı veritabanında düz metin saklamak",
        "better_example": "Argon2id + benzersiz salt ile saklamak",
        "common_misconception": "Hash şifrelemedir ve geri çözülebilir.",
        "how_to_improve": "Parola saklama için MD5/SHA yerine argon2, scrypt veya bcrypt gibi yavaş ve salt'lı yöntemleri tercih et.",
        "related_terms": ["salt", "slow_password_hash", "password_storage", "offline_hash_cracking"],
    },
    "salt": {
        "title": "Salt",
        "english": "Salt",
        "category": "Hash ve Parola Saklama",
        "difficulty": "Başlangıç",
        "short_definition": "Salt, aynı parolanın farklı hash üretmesini sağlayan benzersiz ek değerdir.",
        "detailed_explanation": (
            "Salt her kullanıcı veya kayıt için farklı üretilir ve hash işlemine dahil edilir. Böylece iki kişi aynı parolayı "
            "kullansa bile hashleri farklı görünür. Salt gizli olmak zorunda değildir; asıl görevi tekrar kullanılabilir hazır "
            "hash tablolarını ve toplu karşılaştırmayı zorlaştırmaktır."
        ),
        "why_it_matters": "Salt olmayan hızlı hashler, veri sızıntılarında aynı parolaların kolayca gruplanmasına ve önceden hesaplanmış tablolara açık kalır.",
        "report_meaning": "Hash güvenliği bölümünde salt görünmüyorsa saklama riski daha yüksek yorumlanır.",
        "example": "password + benzersiz_salt -> farklı hash",
        "weak_example": "Aynı parolanın her kullanıcıda aynı SHA256 hashini üretmesi",
        "better_example": "Bcrypt/argon2 formatında benzersiz salt kullanımı",
        "common_misconception": "Salt gizli bir parola gibi saklanmalıdır.",
        "how_to_improve": "Her parola kaydı için benzersiz salt kullanan modern parola hash algoritması seç.",
        "related_terms": ["rainbow_table", "bcrypt", "argon2", "password_storage"],
    },
    "fast_hash_vs_slow_password_hash": {
        "title": "Fast Hash vs Slow Password Hash",
        "english": "Fast Hash vs Slow Password Hash",
        "category": "Hash ve Parola Saklama",
        "difficulty": "Orta",
        "short_definition": "Fast hash hızlı hesaplanır; slow password hash parola denemelerini bilinçli yavaşlatır.",
        "detailed_explanation": (
            "MD5, SHA1 ve SHA256 veri bütünlüğü gibi işler için hızlıdır. Parola saklamada bu hız dezavantajdır; offline sızıntıda "
            "çok sayıda aday kısa sürede denenebilir. Bcrypt, scrypt ve argon2 gibi algoritmalar deneme maliyetini artırmak için tasarlanmıştır."
        ),
        "why_it_matters": "Aynı parola, hızlı hash ile saklanırsa sızıntı senaryosunda daha riskli hale gelir.",
        "report_meaning": "CPU/GPU süreleri hızlı hashlerde düşük, yavaş hashlerde daha yüksek görünür.",
        "example": "SHA256 hızlıdır; argon2 parola saklama için daha uygundur.",
        "weak_example": "Kullanıcı parolalarını düz SHA256 ile saklamak",
        "better_example": "Argon2id veya bcrypt ile cost parametresi ayarlamak",
        "common_misconception": "SHA256 kriptografik olduğu için parola saklamada her zaman yeterlidir.",
        "how_to_improve": "Parola saklama simülatöründe yavaş hash ailelerini karşılaştır ve modern öneriyi uygula.",
        "related_terms": ["sha256", "bcrypt", "scrypt", "argon2", "gpu_crack_time"],
    },
    "brute_force": {
        "title": "Brute Force",
        "english": "Brute Force",
        "category": "Saldırı Simülasyonu Kavramları",
        "difficulty": "Başlangıç",
        "short_definition": "Brute force, belirli karakter kümesindeki olasılıkları sıralı şekilde deneme simülasyonudur.",
        "detailed_explanation": (
            "Bu projede brute force yalnızca yerel hash karşılaştırması için sınırlı ve eğitim amaçlı kullanılır. Amaç gerçek bir sisteme "
            "deneme göndermek değil, arama alanının uzunluk ve karakter seçimiyle nasıl büyüdüğünü göstermektir."
        ),
        "why_it_matters": "Kısa parolalarda olasılık alanı küçük olduğu için brute force maliyeti düşebilir.",
        "report_meaning": "Raporda brute force seçildiyse sistem belirli charset/uzunluk sınırları içinde aday üretmiştir.",
        "example": "0000, 0001, 0002 gibi kontrollü local aday üretimi",
        "weak_example": "1234",
        "better_example": "uzun ve benzersiz parola cümlesi",
        "common_misconception": "Bulunamadı sonucu parolanın kesin güvenli olduğunu kanıtlar.",
        "how_to_improve": "Uzunluğu artır, kişisel kalıplardan kaçın ve mümkünse parola yöneticisi kullan.",
        "related_terms": ["keyspace", "search_space", "mask_attack", "simulation_depth"],
    },
    "hybrid_attack": {
        "title": "Hybrid Attack / Hibrit Simülasyon",
        "english": "Hybrid Attack",
        "category": "Saldırı Simülasyonu Kavramları",
        "difficulty": "Orta",
        "short_definition": "Hybrid attack, kelime adaylarına sayı, yıl, sembol, büyük harf ve leetspeak varyasyonları ekler.",
        "detailed_explanation": (
            "İnsanlar sıkça bir isim veya kelime seçip sonuna 123, yıl veya sembol ekler. Hibrit simülasyon bu davranışı modelleyerek "
            "wordlist kelimelerini rule engine ile dönüştürür. Bu işlem gerçek hedeflere istek göndermez; sadece lab hash’iyle karşılaştırılır."
        ),
        "why_it_matters": "Furkan123, Admin2024! gibi parolalar rastgele görünse de hibrit kurallarla erken denenebilir.",
        "report_meaning": "Raporda hybrid seçildiyse parola bir temel kelime/isim + ek kalıbına benziyor olabilir.",
        "example": "furkan -> Furkan123, furkan2026!, fUrkan",
        "weak_example": "Furkan123!",
        "better_example": "nehir-pusula-kitap-72",
        "common_misconception": "Sona sembol eklemek parolayı otomatik güçlü yapar.",
        "how_to_improve": "Tek kelime + sayı/yıl/sembol yapısından uzaklaş; daha uzun ve alakasız kelimeler kullan.",
        "related_terms": ["rule_based_attack", "mutation", "leetspeak", "name_number_pattern"],
    },
    "mask_attack": {
        "title": "Mask Attack / Maske Simülasyonu",
        "english": "Mask Attack",
        "category": "Saldırı Simülasyonu Kavramları",
        "difficulty": "Orta",
        "short_definition": "Mask attack, ?u?l?d gibi karakter yapısına göre aday üretir.",
        "detailed_explanation": (
            "Maske yaklaşımı tüm olasılıkları denemek yerine parolanın görünen düzenini hedefler. Örneğin büyük harf + küçük harfler + "
            "rakamlar + sembol yapısı ayrı ayrı modellenebilir. Bu, arama alanını daraltan eğitim amaçlı bir simülasyondur."
        ),
        "why_it_matters": "Karakter çeşitliliği olsa bile düzen çok tahmin edilebilirse maske alanı beklenenden küçük olabilir.",
        "report_meaning": "Rapordaki structure mask, parolanın hangi karakter sınıflarından oluştuğunu gösterir.",
        "example": "?u?l?l?l?d?d -> Aaaa00 biçimi",
        "weak_example": "Abcd12!",
        "better_example": "rastgele üretilmiş uzun parola veya parola cümlesi",
        "common_misconception": "Karakterler karışık görünüyorsa yapı da rastgeledir.",
        "how_to_improve": "Tahmin edilebilir büyük harf başta, sayı sonda düzeninden kaçın.",
        "related_terms": ["structure_based_bruteforce", "search_space", "keyspace", "capitalization_pattern"],
    },
    "search_coverage": {
        "title": "Search Coverage / Arama Kapsaması",
        "english": "Search Coverage",
        "category": "Rapor Metrikleri",
        "difficulty": "Orta",
        "short_definition": "Search coverage, denenen adayların tahmini toplam arama alanına oranıdır.",
        "detailed_explanation": (
            "Simülasyon belirli bir deneme limitiyle çalışır. Coverage, bu limit içinde toplam alanın ne kadarının tarandığını açıklar. "
            "Çok düşük coverage varsa bulunamadı sonucu sadece bu küçük alan içinde eşleşme olmadığını gösterir."
        ),
        "why_it_matters": "Kullanıcı 'bulunamadı' sonucunu yanlışlıkla kesin güvenlik kanıtı sanmamalıdır.",
        "report_meaning": "Raporda coverage düşükse simülasyon kapsamı sınırlıdır; yüksekse seçilen pattern alanı daha fazla taranmıştır.",
        "example": "1.000.000 / 10^12 aday = çok düşük coverage",
        "weak_example": "Düşük coverage ile kesin güvenli yorumu yapmak",
        "better_example": "Coverage, entropy ve pattern sonucunu birlikte yorumlamak",
        "common_misconception": "Bir simülasyonda bulunmayan parola kesin güçlüdür.",
        "how_to_improve": "Daha güçlü parola için coverage sonucuna değil, uzunluk, rastgelelik ve saklama güvenliğine odaklan.",
        "related_terms": ["found_not_found", "success_probability", "attempt_count", "simulation_depth"],
    },
    "pass_but_predictable": {
        "title": "Pass But Predictable",
        "english": "Pass But Predictable",
        "category": "Policy Checker Kavramları",
        "difficulty": "Orta",
        "short_definition": "Parola teknik policy kurallarını geçse bile insan kalıbı nedeniyle tahmin edilebilir olabilir.",
        "detailed_explanation": (
            "Bir parola minimum uzunluk, büyük harf, rakam ve sembol şartlarını karşılayabilir. Fakat isim + yıl + sembol gibi yaygın "
            "bir davranış kalıbı içeriyorsa saldırı simülasyonunda öncelikli denenebilir."
        ),
        "why_it_matters": "Kuralları geçmek güvenlik için başlangıçtır; davranışsal tahmin edilebilirlik ayrıca değerlendirilmelidir.",
        "report_meaning": "Policy geçiyor ama risk yüksekse parola muhtemelen teknik kuralları sağlarken insan pattern’i taşıyordur.",
        "example": "Furkan2026! policy geçebilir ama tahmin edilebilir.",
        "weak_example": "Mehmet2024!",
        "better_example": "liman-bulut-atlas-58",
        "common_misconception": "Policy geçiyorsa parola güçlüdür.",
        "how_to_improve": "Policy’ye ek olarak kişisel bilgi, yıl ve sıradan ek kullanımını azalt.",
        "related_terms": ["password_policy", "policy_checker", "human_pattern", "predictability"],
    },
    "found_not_found": {
        "title": "Found / Not Found",
        "english": "Found / Not Found",
        "category": "Rapor Metrikleri",
        "difficulty": "Başlangıç",
        "short_definition": "Found parolanın simülasyon adayları içinde üretildiğini; Not Found ise seçilen sınırlar içinde bulunmadığını gösterir.",
        "detailed_explanation": (
            "Bulundu sonucu parolanın zayıf veya öncelikli bir kalıba uyduğunu gösterebilir. Bulunamadı sonucu ise kesin güvenli anlamına gelmez; "
            "deneme limiti, wordlist, mask ve attack chain kapsamıyla sınırlı bir sonuçtur."
        ),
        "why_it_matters": "Sonucu doğru yorumlamak, yanlış güven hissini önler.",
        "report_meaning": "Raporda found/not found, yalnızca bu lab koşullarındaki simülasyon sonucudur.",
        "example": "301 adayda bulundu veya 1.000.000 adayda bulunamadı.",
        "weak_example": "Bulunamadı diye aynı parolayı her yerde kullanmak",
        "better_example": "Bulunmasa bile benzersiz ve uzun parola kullanmak",
        "common_misconception": "Not Found = tamamen güvenli.",
        "how_to_improve": "Sonucu entropy, coverage, hash algoritması ve pattern analiziyle birlikte değerlendir.",
        "related_terms": ["search_coverage", "attempt_count", "attack_chain", "false_sense_of_security"],
    },
}


TERM_SPECS: list[tuple[str, str, str, str, str, list[str]]] = [
    ("password_security", "Parola Güvenliği", "Password Security", "Temel Parola Güvenliği", "Başlangıç", ["strong_password", "password_manager"]),
    ("strong_password", "Güçlü Parola", "Strong Password", "Temel Parola Güvenliği", "Başlangıç", ["entropy", "passphrase"]),
    ("weak_password", "Zayıf Parola", "Weak Password", "Temel Parola Güvenliği", "Başlangıç", ["predictability", "common_password_patterns"]),
    ("passphrase", "Parola Cümlesi / Passphrase", "Passphrase", "Temel Parola Güvenliği", "Başlangıç", ["length", "strong_password"]),
    ("randomness", "Rastgelelik", "Randomness", "Temel Parola Güvenliği", "Orta", ["entropy", "predictability"]),
    ("predictability", "Tahmin Edilebilirlik", "Predictability", "Temel Parola Güvenliği", "Başlangıç", ["human_pattern", "risk_score"]),
    ("character_variety", "Karakter Çeşitliliği", "Character Variety", "Temel Parola Güvenliği", "Başlangıç", ["mask_attack", "password_score"]),
    ("length", "Uzunluk", "Length", "Temel Parola Güvenliği", "Başlangıç", ["entropy", "passphrase"]),
    ("common_password_patterns", "Ortak Parola Kalıpları", "Common Password Patterns", "Temel Parola Güvenliği", "Başlangıç", ["human_pattern", "hybrid_attack"]),
    ("password_manager", "Parola Yöneticisi", "Password Manager", "Temel Parola Güvenliği", "Başlangıç", ["secure_password_creation", "password_reuse"]),
    ("hash", "Hash", "Hash", "Hash ve Parola Saklama", "Başlangıç", ["salt", "password_storage"]),
    ("cryptographic_hash", "Cryptographic Hash", "Cryptographic Hash", "Hash ve Parola Saklama", "Orta", ["hash", "hash_collision"]),
    ("salt", "Salt", "Salt", "Hash ve Parola Saklama", "Başlangıç", ["rainbow_table", "password_storage"]),
    ("pepper", "Pepper", "Pepper", "Hash ve Parola Saklama", "İleri", ["salt", "password_storage"]),
    ("fast_hash", "Fast Hash", "Fast Hash", "Hash ve Parola Saklama", "Orta", ["md5", "sha1", "sha256"]),
    ("slow_password_hash", "Slow Password Hash", "Slow Password Hash", "Hash ve Parola Saklama", "Orta", ["bcrypt", "scrypt", "argon2"]),
    ("md5", "MD5", "MD5", "Hash ve Parola Saklama", "Başlangıç", ["fast_hash", "rainbow_table"]),
    ("sha1", "SHA1", "SHA1", "Hash ve Parola Saklama", "Başlangıç", ["fast_hash", "password_storage"]),
    ("sha256", "SHA256", "SHA256", "Hash ve Parola Saklama", "Başlangıç", ["fast_hash_vs_slow_password_hash", "password_storage"]),
    ("bcrypt", "bcrypt", "bcrypt", "Hash ve Parola Saklama", "Orta", ["slow_password_hash", "salt"]),
    ("scrypt", "scrypt", "scrypt", "Hash ve Parola Saklama", "Orta", ["slow_password_hash", "hash_storage_simulator"]),
    ("argon2", "argon2", "argon2", "Hash ve Parola Saklama", "Orta", ["slow_password_hash", "password_storage"]),
    ("rainbow_table", "Rainbow Table", "Rainbow Table", "Hash ve Parola Saklama", "Orta", ["salt", "fast_hash"]),
    ("hash_collision", "Hash Collision", "Hash Collision", "Hash ve Parola Saklama", "İleri", ["cryptographic_hash", "hash"]),
    ("offline_hash_cracking", "Offline Hash Cracking", "Offline Hash Cracking", "Hash ve Parola Saklama", "Orta", ["offline_attack", "hash_leak_scenario"]),
    ("password_storage", "Password Storage", "Password Storage", "Hash ve Parola Saklama", "Başlangıç", ["salt", "slow_password_hash"]),
    ("brute_force", "Brute Force", "Brute Force", "Saldırı Simülasyonu Kavramları", "Başlangıç", ["keyspace", "search_space"]),
    ("dictionary_attack", "Dictionary Attack", "Dictionary Attack", "Saldırı Simülasyonu Kavramları", "Başlangıç", ["wordlist", "common_password_patterns"]),
    ("hybrid_attack", "Hybrid Attack", "Hybrid Attack", "Saldırı Simülasyonu Kavramları", "Orta", ["rule_based_attack", "mutation"]),
    ("mask_attack", "Mask Attack", "Mask Attack", "Saldırı Simülasyonu Kavramları", "Orta", ["structure_based_bruteforce", "keyspace"]),
    ("rule_based_attack", "Rule-Based Attack", "Rule-Based Attack", "Saldırı Simülasyonu Kavramları", "Orta", ["mutation", "hybrid_attack"]),
    ("structure_based_bruteforce", "Structure-Based Brute Force", "Structure-Based Brute Force", "Saldırı Simülasyonu Kavramları", "Orta", ["mask_attack", "search_space"]),
    ("candidate_generation", "Candidate Generation", "Candidate Generation", "Saldırı Simülasyonu Kavramları", "Orta", ["attack_chain", "mutation"]),
    ("wordlist", "Wordlist", "Wordlist", "Saldırı Simülasyonu Kavramları", "Başlangıç", ["dictionary_attack", "adaptive_wordlist"]),
    ("mutation", "Mutation", "Mutation", "Saldırı Simülasyonu Kavramları", "Orta", ["leetspeak", "hybrid_attack"]),
    ("leetspeak", "Leetspeak", "Leetspeak", "Saldırı Simülasyonu Kavramları", "Başlangıç", ["mutation", "predictable_transformation"]),
    ("keyspace", "Keyspace", "Keyspace", "Saldırı Simülasyonu Kavramları", "Orta", ["search_space", "brute_force"]),
    ("search_space", "Search Space", "Search Space", "Saldırı Simülasyonu Kavramları", "Orta", ["keyspace", "search_coverage"]),
    ("attack_chain", "Attack Chain", "Attack Chain", "Saldırı Simülasyonu Kavramları", "Orta", ["fallback_attack", "attack_ordering"]),
    ("fallback_attack", "Fallback Attack", "Fallback Attack", "Saldırı Simülasyonu Kavramları", "Orta", ["attack_chain", "benchmark_mode"]),
    ("benchmark_mode", "Benchmark Mode", "Benchmark Mode", "Saldırı Simülasyonu Kavramları", "Başlangıç", ["crack_time", "gpu_crack_time"]),
    ("hashcat_logic", "Hashcat Mantığı", "Hashcat Logic", "Saldırı Simülasyonu Kavramları", "İleri", ["attack_ordering", "candidate_generation"]),
    ("entropy", "Entropy / Entropi", "Entropy", "Rapor Metrikleri", "Orta", ["password_score", "search_space"]),
    ("password_score", "Password Score", "Password Score", "Rapor Metrikleri", "Başlangıç", ["risk_score", "entropy"]),
    ("risk_score", "Risk Score", "Risk Score", "Rapor Metrikleri", "Başlangıç", ["password_score", "predictability"]),
    ("crack_time", "Crack Time", "Crack Time", "Rapor Metrikleri", "Orta", ["cpu_crack_time", "gpu_crack_time"]),
    ("cpu_crack_time", "CPU Crack Time", "CPU Crack Time", "Rapor Metrikleri", "Orta", ["crack_time", "fast_hash"]),
    ("gpu_crack_time", "GPU Crack Time", "GPU Crack Time", "Rapor Metrikleri", "Orta", ["gpu_acceleration", "cloud_cracking_cost"]),
    ("attack_efficiency", "Attack Efficiency", "Attack Efficiency", "Rapor Metrikleri", "Orta", ["attempt_count", "candidates_per_second"]),
    ("search_coverage", "Search Coverage", "Search Coverage", "Rapor Metrikleri", "Orta", ["success_probability", "found_not_found"]),
    ("success_probability", "Success Probability", "Success Probability", "Rapor Metrikleri", "Orta", ["search_coverage", "keyspace"]),
    ("attempt_count", "Attempt Count", "Attempt Count", "Rapor Metrikleri", "Başlangıç", ["attack_efficiency", "found_not_found"]),
    ("candidates_per_second", "Candidates Per Second", "Candidates Per Second", "Rapor Metrikleri", "Orta", ["attack_efficiency", "benchmark_mode"]),
    ("found_not_found", "Found / Not Found", "Found / Not Found", "Rapor Metrikleri", "Başlangıç", ["search_coverage", "false_sense_of_security"]),
    ("simulation_depth", "Simulation Depth", "Simulation Depth", "Rapor Metrikleri", "Orta", ["deep_auto", "attack_chain"]),
    ("confidence_score", "Confidence Score", "Confidence Score", "Rapor Metrikleri", "Orta", ["smart_simulation_settings", "attack_ordering"]),
    ("human_pattern", "Human Pattern", "Human Pattern", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["predictability", "common_password_patterns"]),
    ("name_number_pattern", "Name + Number Pattern", "Name + Number Pattern", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["year_suffix", "hybrid_attack"]),
    ("year_suffix", "Year Suffix", "Year Suffix", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["common_suffix", "predictability"]),
    ("common_suffix", "Common Suffix", "Common Suffix", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["symbol_suffix", "year_suffix"]),
    ("keyboard_pattern", "Keyboard Pattern", "Keyboard Pattern", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["common_password_patterns", "weak_password"]),
    ("repeated_character_pattern", "Repeated Character Pattern", "Repeated Character Pattern", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["weak_password", "predictability"]),
    ("capitalization_pattern", "Capitalization Pattern", "Capitalization Pattern", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["mask_attack", "predictable_transformation"]),
    ("symbol_suffix", "Symbol Suffix", "Symbol Suffix", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["common_suffix", "pass_but_predictable"]),
    ("personal_information_risk", "Personal Information Risk", "Personal Information Risk", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["name_number_pattern", "security_awareness"]),
    ("predictable_transformation", "Predictable Transformation", "Predictable Transformation", "İnsan Davranışı ve Pattern Analizi", "Orta", ["mutation", "leetspeak"]),
    ("password_twin", "Password Twin", "Password Twin", "İnsan Davranışı ve Pattern Analizi", "Orta", ["predictable_transformation", "reverse_password_analysis"]),
    ("reverse_password_analysis", "Reverse Password Analysis", "Reverse Password Analysis", "İnsan Davranışı ve Pattern Analizi", "Orta", ["human_pattern", "password_twin"]),
    ("rate_limit", "Rate Limit", "Rate Limit", "Savunma ve Güvenli Kullanım", "Başlangıç", ["online_attack", "realistic_simulation"]),
    ("account_lockout", "Account Lockout", "Account Lockout", "Savunma ve Güvenli Kullanım", "Başlangıç", ["rate_limit", "online_attack"]),
    ("captcha", "Captcha", "Captcha", "Savunma ve Güvenli Kullanım", "Başlangıç", ["online_attack", "realistic_simulation"]),
    ("multi_factor_authentication", "Multi-Factor Authentication", "Multi-Factor Authentication", "Savunma ve Güvenli Kullanım", "Başlangıç", ["defense_oriented_simulation", "credential_stuffing"]),
    ("password_policy", "Password Policy", "Password Policy", "Policy Checker Kavramları", "Başlangıç", ["policy_checker", "pass_but_predictable"]),
    ("policy_checker", "Policy Checker", "Policy Checker", "Policy Checker Kavramları", "Başlangıç", ["password_policy", "pass_but_predictable"]),
    ("pass_but_predictable", "Pass But Predictable", "Pass But Predictable", "Policy Checker Kavramları", "Orta", ["password_policy", "human_pattern"]),
    ("breach_check", "Breach Check", "Breach Check", "Savunma ve Güvenli Kullanım", "Başlangıç", ["password_reuse", "credential_stuffing"]),
    ("secure_password_creation", "Secure Password Creation", "Secure Password Creation", "Savunma ve Güvenli Kullanım", "Başlangıç", ["password_manager", "passphrase"]),
    ("defense_oriented_simulation", "Defense-Oriented Simulation", "Defense-Oriented Simulation", "Savunma ve Güvenli Kullanım", "Başlangıç", ["lab_environment", "ethical_security_testing"]),
    ("security_awareness", "Security Awareness", "Security Awareness", "Savunma ve Güvenli Kullanım", "Başlangıç", ["personal_information_risk", "security_usability"]),
    ("online_attack", "Online Attack", "Online Attack", "Online vs Offline Saldırı Mantığı", "Orta", ["rate_limit", "account_lockout"]),
    ("offline_attack", "Offline Attack", "Offline Attack", "Online vs Offline Saldırı Mantığı", "Orta", ["hash_leak_scenario", "offline_hash_cracking"]),
    ("login_bruteforce", "Login Brute Force", "Login Brute Force", "Online vs Offline Saldırı Mantığı", "Orta", ["online_attack", "rate_limit"]),
    ("local_simulation", "Local Simulation", "Local Simulation", "Online vs Offline Saldırı Mantığı", "Başlangıç", ["lab_environment", "defense_oriented_simulation"]),
    ("hash_leak_scenario", "Hash Leak Scenario", "Hash Leak Scenario", "Online vs Offline Saldırı Mantığı", "Orta", ["offline_attack", "password_storage"]),
    ("gpu_acceleration", "GPU Acceleration", "GPU Acceleration", "Online vs Offline Saldırı Mantığı", "Orta", ["gpu_crack_time", "cloud_cracking_cost"]),
    ("cloud_cracking_cost", "Cloud Cracking Cost", "Cloud Cracking Cost", "Online vs Offline Saldırı Mantığı", "Orta", ["gpu_acceleration", "crack_time"]),
    ("realistic_simulation", "Realistic Simulation", "Realistic Simulation", "Online vs Offline Saldırı Mantığı", "Başlangıç", ["rate_limit", "local_simulation"]),
    ("hash_storage_simulator", "Hash Storage Simulator", "Hash Storage Simulator", "Hash Storage Simulator Kavramları", "Başlangıç", ["fast_hash_vs_slow_password_hash", "password_storage"]),
    ("probabilistic_password_guessing", "Probabilistic Password Guessing", "Probabilistic Password Guessing", "İleri Seviye Kavramlar", "İleri", ["markov_model", "pattern_based_guessing"]),
    ("markov_model", "Markov Model", "Markov Model", "İleri Seviye Kavramlar", "İleri", ["probabilistic_password_guessing", "pattern_based_guessing"]),
    ("pattern_based_guessing", "Pattern-Based Guessing", "Pattern-Based Guessing", "İleri Seviye Kavramlar", "İleri", ["human_pattern", "attack_ordering"]),
    ("adaptive_wordlist", "Adaptive Wordlist", "Adaptive Wordlist", "İleri Seviye Kavramlar", "İleri", ["wordlist", "user_profile_learning"]),
    ("attack_ordering", "Attack Ordering", "Attack Ordering", "İleri Seviye Kavramlar", "Orta", ["attack_chain", "smart_simulation_settings"]),
    ("threat_model", "Threat Model", "Threat Model", "İleri Seviye Kavramlar", "Orta", ["online_attack", "offline_attack"]),
    ("false_sense_of_security", "False Sense of Security", "False Sense of Security", "İleri Seviye Kavramlar", "Orta", ["found_not_found", "search_coverage"]),
    ("security_usability", "Security Usability", "Security Usability", "İleri Seviye Kavramlar", "Orta", ["password_manager", "security_awareness"]),
    ("password_reuse", "Password Reuse", "Password Reuse", "İleri Seviye Kavramlar", "Başlangıç", ["breach_check", "credential_stuffing"]),
    ("credential_stuffing", "Credential Stuffing", "Credential Stuffing", "İleri Seviye Kavramlar", "İleri", ["password_reuse", "multi_factor_authentication"]),
    ("credential_spraying", "Credential Spraying", "Credential Spraying", "İleri Seviye Kavramlar", "İleri", ["online_attack", "rate_limit"]),
    ("ethical_security_testing", "Ethical Security Testing", "Ethical Security Testing", "İleri Seviye Kavramlar", "Başlangıç", ["lab_environment", "defense_oriented_simulation"]),
    ("lab_environment", "Lab Environment", "Lab Environment", "İleri Seviye Kavramlar", "Başlangıç", ["local_simulation", "ethical_security_testing"]),
]


def _default_term(term_id: str, title: str, english: str, category: str, difficulty: str, related: list[str]) -> GlossaryTerm:
    lower_title = title.lower()
    return GlossaryTerm(
        id=term_id,
        title=title,
        english=english,
        category=category,
        difficulty=difficulty,
        short_definition=f"{title}, parola güvenliği raporunda riski ve savunma kararlarını anlamaya yardım eden bir kavramdır.",
        detailed_explanation=(
            f"{title} kavramı, bu lab ortamında parolanın yapısını, saklama güvenliğini veya simülasyon sonucunu yorumlamak için kullanılır. "
            "Amaç gerçek sistemlere işlem yapmak değil; kullanıcının kendi verisi üzerinde güvenlik farkındalığı kazandırmaktır."
        ),
        why_it_matters=(
            f"{title}, tek başına bir sayı veya etiket gibi görünse de parolanın neden güçlü, zayıf, tahmin edilebilir ya da savunma açısından riskli "
            "olduğunu açıklamaya yardımcı olur."
        ),
        report_meaning=f"Raporda {lower_title} görüyorsan, bu değer seçilen analiz ve simülasyon sınırları içinde yorumlanmalıdır.",
        example=f"Örnek kullanım: raporda {title} alanı, parola davranışını daha anlaşılır hale getirir.",
        weak_example="isim + yıl + 123 gibi kolay tahmin edilen yapı",
        better_example="benzersiz, uzun ve kişisel bilgi içermeyen parola cümlesi",
        common_misconception=f"{title} tek başına kesin güvenlik kararı verir.",
        how_to_improve="Sonucu entropy, pattern, policy, coverage ve hash saklama bilgisiyle birlikte değerlendir.",
        related_terms=related,
    )


TERM_SPECS.extend(
    [
        ("attack_flow_visualizer", "Attack Flow Visualizer nedir?", "Attack Flow Visualizer", "İleri Seviye Kavramlar", "Başlangıç", ["attack_chain", "simulation_depth", "found_not_found"]),
        ("pattern_intelligence_engine", "Pattern Intelligence Engine nedir?", "Pattern Intelligence Engine", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["human_pattern", "structure_based_bruteforce", "predictability"]),
        ("semantic_password_intelligence", "Anlamsal parola analizi nedir?", "Semantic Password Intelligence", "İnsan Davranışı ve Pattern Analizi", "Orta", ["human_pattern", "predictability", "token_structure_attack"]),
        ("t9_keypad_mapping", "Telefon tuş takımı / T9 mapping nedir?", "T9 Keypad Mapping", "İnsan Davranışı ve Pattern Analizi", "Orta", ["semantic_password_intelligence", "human_pattern", "predictability"]),
        ("password_abbreviation_risk", "Kısaltmalar neden risk oluşturabilir?", "Password Abbreviation Risk", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["semantic_password_intelligence", "personal_information_risk", "human_pattern"]),
        ("human_behavior_analyzer", "Human Behavior Analyzer nedir?", "Human Behavior Analyzer", "İnsan Davranışı ve Pattern Analizi", "Başlangıç", ["human_pattern", "predictability", "security_usability"]),
        ("hash_strength_simulator", "Hash Strength Simulator nedir?", "Hash Strength Simulator", "Hash Storage Simulator Kavramları", "Başlangıç", ["fast_hash_vs_slow_password_hash", "password_storage", "gpu_crack_time"]),
        ("gpu_benchmark_simulator", "GPU Benchmark Simulator nedir?", "GPU Benchmark Simulator", "Rapor Metrikleri", "Orta", ["gpu_crack_time", "benchmark_mode", "crack_time"]),
        ("dataset_intelligence", "Dataset Intelligence nedir?", "Dataset Intelligence", "İleri Seviye Kavramlar", "Orta", ["breach_check", "k_anonymity", "password_reuse"]),
        ("ai_security_mentor", "AI Security Mentor nasıl çalışır?", "AI Security Mentor", "Savunma ve Güvenli Kullanım", "Başlangıç", ["security_awareness", "defense_oriented_simulation", "lab_environment"]),
    ]
)


def _build_terms() -> list[GlossaryTerm]:
    terms = []
    seen: set[str] = set()
    for term_id, title, english, category, difficulty, related in TERM_SPECS:
        if term_id in seen:
            continue
        seen.add(term_id)
        if term_id in SPECIAL_TERMS:
            data = SPECIAL_TERMS[term_id]
            terms.append(GlossaryTerm(id=term_id, **data))
        else:
            terms.append(_default_term(term_id, title, english, category, difficulty, related))
    return terms


GLOSSARY_TERMS = _build_terms()
TERM_BY_ID = {term.id: term for term in GLOSSARY_TERMS}

ALIASES = {
    "entropi": "entropy",
    "entropy": "entropy",
    "hash": "hash",
    "salt": "salt",
    "sha256": "sha256",
    "hybrid": "hybrid_attack",
    "hibrit": "hybrid_attack",
    "mask": "mask_attack",
    "maske": "mask_attack",
    "brute": "brute_force",
    "coverage": "search_coverage",
    "kapsama": "search_coverage",
    "policy": "policy_checker",
    "politika": "policy_checker",
    "bulunamadı": "found_not_found",
    "bulunamadi": "found_not_found",
    "bulundu": "found_not_found",
    "fast hash": "fast_hash_vs_slow_password_hash",
    "slow hash": "fast_hash_vs_slow_password_hash",
    "semantic": "semantic_password_intelligence",
    "anlamsal": "semantic_password_intelligence",
    "t9": "t9_keypad_mapping",
    "telefon": "t9_keypad_mapping",
    "kısaltma": "password_abbreviation_risk",
    "kisaltma": "password_abbreviation_risk",
    "bcrypt": "bcrypt",
    "argon2": "argon2",
}


def list_terms() -> list[dict]:
    return [term.to_dict() for term in GLOSSARY_TERMS]


def get_term_by_id(term_id: str) -> dict | None:
    term = TERM_BY_ID.get((term_id or "").strip().lower())
    return term.to_dict() if term else None


def search_terms(query: str = "", category: str | None = None, difficulty: str | None = None) -> list[dict]:
    q = (query or "").strip().lower()
    results = []
    for term in GLOSSARY_TERMS:
        haystack = " ".join(
            [
                term.id,
                term.title,
                term.english,
                term.category,
                term.short_definition,
                term.detailed_explanation,
                " ".join(term.related_terms),
            ]
        ).lower()
        if q and q not in haystack:
            continue
        if category and category != "Tümü" and term.category != category:
            continue
        if difficulty and difficulty != "Tümü" and term.difficulty != difficulty:
            continue
        score = 0
        if q:
            if q == term.id or q == term.title.lower() or q == term.english.lower():
                score += 100
            elif q in term.id or q in term.title.lower() or q in term.english.lower():
                score += 50
            elif q in term.short_definition.lower():
                score += 20
        results.append((score, term.to_dict()))
    results.sort(key=lambda item: (-item[0], item[1]["title"]))
    return [item[1] for item in results]


def infer_term_id(question: str) -> str | None:
    q = (question or "").lower()
    for term in GLOSSARY_TERMS:
        if term.title.lower() in q or term.english.lower() in q or term.id.replace("_", " ") in q:
            return term.id
    for alias, term_id in ALIASES.items():
        if alias in q:
            return term_id
    return None


def get_related_terms(term_id: str) -> list[dict]:
    term = TERM_BY_ID.get(term_id)
    if not term:
        return []
    return [TERM_BY_ID[item].to_dict() for item in term.related_terms if item in TERM_BY_ID]


def get_contextual_explanation(term_id: str, report_context: dict | None = None) -> str:
    context = report_context or {}
    analysis = context.get("analysis", context)
    result = context.get("result", context)
    report = context.get("report", context)
    entropy = float(analysis.get("entropy_bits") or context.get("entropy_bits") or 0)
    pattern = analysis.get("pattern") or context.get("pattern")
    found = result.get("found", context.get("found"))
    attempts = int(result.get("attempts") or context.get("attempts") or 0)
    coverage = report.get("coverage", {}) if isinstance(report.get("coverage", {}), dict) else {}
    coverage_percent = float(coverage.get("coverage_percent") or 0)
    policy_result = context.get("policy_result") or ("geçiyor" if report.get("policy", {}).get("passed") else "geçmiyor")
    algorithm = result.get("algorithm") or context.get("hash_algorithm") or context.get("algorithm")
    attack_type = result.get("attack_type") or context.get("attack_type")

    if term_id == "entropy":
        if entropy and entropy < 30:
            return f"Bu analizde entropy {entropy:g} bit. Bu değer düşük kabul edilir; parolada tahmin edilebilir kalıplar olabilir."
        if entropy:
            return f"Bu analizde entropy {entropy:g} bit. Değeri pattern ve coverage ile birlikte yorumlamak gerekir."
    if term_id in {"name_number_pattern", "human_pattern", "predictability"} and pattern:
        return f"Bu analizde pattern '{pattern}' görünüyor. Bu, simülasyonun insan davranışına benzeyen adayları önceliklendirmesine neden olur."
    if term_id == "pass_but_predictable":
        return f"Policy sonucu {policy_result}. Policy geçse bile isim/yıl/sayı gibi kalıplar varsa parola tahmin edilebilir kalabilir."
    if term_id == "found_not_found":
        state = "bulundu" if found else "bulunamadı"
        return f"Bu analizde parola {state}. {attempts:,} aday denendi; sonuç yalnızca seçilen lab sınırları içinde yorumlanmalıdır.".replace(",", ".")
    if term_id == "search_coverage":
        return f"Bu analizde coverage yaklaşık {coverage_percent:.8f}%. Düşük coverage, bulunamadı sonucunun kesin güvenlik kanıtı olmadığı anlamına gelir."
    if term_id in {"crack_time", "cpu_crack_time", "gpu_crack_time"}:
        return "Bu analizde kırılma süresi, tahmini arama alanının CPU/GPU benzetimli hızlarla ne kadar sürebileceğini anlatır."
    if term_id in {"hash", "fast_hash_vs_slow_password_hash", "sha256", "bcrypt", "scrypt", "argon2"} and algorithm:
        return f"Bu analizde seçilen algoritma {algorithm}. Hızlı hashler offline sızıntıda daha riskli, yavaş parola hashleri savunma açısından daha uygundur."
    if term_id in {"hybrid_attack", "mask_attack", "brute_force", "dictionary_attack"} and attack_type:
        return f"Bu raporda simülasyon modu {attack_type}. Bu mod yalnızca local hash karşılaştırması için kullanılır."
    if term_id == "policy_checker":
        return f"Bu analizde policy sonucu {policy_result}. Policy sonucu minimum kuralları anlatır; davranışsal risk ayrıca değerlendirilir."
    return "Bu kavram, mevcut rapordaki metriği doğru yorumlamana yardım eder; sonucu tek başına değil diğer rapor alanlarıyla birlikte değerlendir."


def build_answer_from_glossary(term_id: str, report_context: dict | None = None, user_question: str | None = None) -> str:
    term = TERM_BY_ID.get(term_id)
    if not term:
        return ""
    contextual = get_contextual_explanation(term_id, report_context)
    return (
        f"{term.title}: {term.short_definition}\n\n"
        f"Bu raporda: {contextual}\n\n"
        f"Öneri: {term.how_to_improve}"
    )


def education_references_for_report(analysis: dict, result: dict, report: dict) -> list[dict]:
    ids = ["entropy", "password_score", "risk_score", "crack_time", "search_coverage", "found_not_found"]
    if analysis.get("human_like"):
        ids.append("human_pattern")
    if result.get("attack_type"):
        ids.append(f"{result.get('attack_type')}_attack" if result.get("attack_type") in {"hybrid", "mask", "dictionary"} else "attack_chain")
    if report.get("policy"):
        ids.append("policy_checker")
    ids.append("fast_hash_vs_slow_password_hash")
    references = []
    seen: set[str] = set()
    context = {"analysis": analysis, "result": result, "report": report}
    for term_id in ids:
        if term_id in seen or term_id not in TERM_BY_ID:
            continue
        seen.add(term_id)
        term = TERM_BY_ID[term_id]
        references.append(
            {
                "term": term.id,
                "title": term.title,
                "contextual_summary": get_contextual_explanation(term.id, context),
            }
        )
    return references
