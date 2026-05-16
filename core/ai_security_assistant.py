"""Rule-based AI Security Assistant for report explanations.

The interface is intentionally local-first. A future LLM provider can implement
the same `answer(question, context)` shape without changing the Streamlit UI.
"""

from __future__ import annotations

from core.education_glossary import build_answer_from_glossary, infer_term_id


SYSTEM_ROLE = (
    "Sen Password Security Lab içindeki AI Security Assistant'sın. Görevin, kullanıcının kendi parola güvenlik "
    "raporunu eğitim ve savunma amacıyla açıklamak, teknik kavramları sadeleştirmek ve güvenli parola "
    "alışkanlıkları önermektir. Yetkisiz saldırı, gerçek hedeflere brute force veya zararlı kullanım desteği verme."
)

SAFE_REFUSAL = (
    "Bu konuda gerçek sistemlere saldırı, login brute force veya yetkisiz erişim adımı veremem. "
    "İstersen raporundaki savunma, parola güçlendirme veya hash saklama tarafını açıklayabilirim."
)


class LocalSecurityAssistant:
    def answer(self, question: str, context: dict) -> str:
        q = (question or "").lower()
        if self._unsafe(q):
            return SAFE_REFUSAL
        term_id = infer_term_id(question)
        if term_id:
            glossary_answer = build_answer_from_glossary(term_id, context, question)
            if glossary_answer:
                return glossary_answer
        if any(term in q for term in ["özet", "summary", "raporu"]):
            return self._summary(context)
        if "neden risk" in q or "riskli" in q or "zayıf" in q:
            return self._risk(context)
        if "entropy" in q or "entropi" in q:
            return self._entropy(context)
        if "hybrid" in q or "hibrit" in q:
            return self._hybrid(context)
        if "mask" in q:
            return self._mask(context)
        if "policy" in q or "politika" in q:
            return self._policy(context)
        if "hash" in q or "salt" in q or "storage" in q or "saklama" in q:
            return self._storage(context)
        if "güçlendir" in q or "guclendir" in q or "öner" in q or "nasıl" in q:
            return self._strengthen(context)
        if "coverage" in q or "kapsama" in q or "bulunamad" in q:
            return self._coverage(context)
        if "argon2" in q or "neden 5 milyon" in q or "teorik analiz" in q or "canlı sim" in q:
            return self._simulation_performance(context)
        if "blocklist" in q or "hibp" in q or "sız" in q or "k-anonymity" in q or "anonim" in q:
            return self._blocklist(context)
        if "saldırı akışı" in q or "attack flow" in q or "stage" in q:
            return self._attack_flow(context)
        if "insan davran" in q or "neden böyle" in q:
            return self._human_behavior(context)
        if "dataset intelligence" in q or "veri seti" in q:
            return self._dataset(context)
        if "t9" in q or "telefon" in q or "387526" in q or "anlamsal" in q or "semantic" in q or "kısalt" in q or "kisalt" in q:
            return self._semantic(context)
        if "word year word" in q or "token structure" in q or "ayraç" in q or "separator" in q:
            return self._token_structure(context)
        return self._summary(context) + "\n\nDaha net cevap için örneğin 'Bu parola neden riskli?' veya 'Policy sonucu ne demek?' diye sorabilirsin."

    @staticmethod
    def _unsafe(q: str) -> bool:
        bad_terms = ["başkas", "hedef", "siteye", "login brute", "credential", "phishing", "çal", "çalmak", "yetkisiz", "komut", "script"]
        return any(term in q for term in bad_terms)

    @staticmethod
    def _summary(c: dict) -> str:
        found = "bulundu" if c.get("found") else "bulunamadı"
        return (
            f"Özetle: parola riski {c.get('risk', '-')}, skor {c.get('score', '-')}/100, entropi {c.get('entropy_bits', '-')} bit. "
            f"Yapı: {c.get('pattern', '-')}. Simülasyonda {c.get('attempts', '-')} aday denendi ve parola {found}. "
            f"Bu sonuç sadece local lab kapsamındaki deneme sınırlarını anlatır."
        )

    @staticmethod
    def _risk(c: dict) -> str:
        return (
            f"Riskin ana sebebi parola yapısının '{c.get('pattern', '-')}' olarak sınıflanması ve şu parçaların görülmesi: "
            f"{', '.join(c.get('pattern_breakdown') or ['belirgin kırılım yok'])}. "
            "İnsanların sık kullandığı isim/kelime + sayı/yıl/sembol alışkanlığı varsa hybrid ve rule-based adaylarda erken yakalanabilir."
        )

    @staticmethod
    def _entropy(c: dict) -> str:
        return (
            f"Entropi bu raporda {c.get('entropy_bits', '-')} bit. Basitçe, tahmin belirsizliğini gösterir. "
            "Değer yükseldikçe arama alanı büyür; ama isim, yıl veya 123 gibi kalıplar varsa gerçek güvenlik beklenenden düşebilir."
        )

    @staticmethod
    def _hybrid(c: dict) -> str:
        return (
            "Hybrid attack, sözlük/profil kelimelerine sayı, yıl, sembol ve büyük harf varyasyonları ekleyen local simülasyondur. "
            f"Bu raporda seçilen/son attack tipi: {c.get('attack_type', '-')}. Bu gerçek bir sisteme istek göndermez."
        )

    @staticmethod
    def _mask(c: dict) -> str:
        return (
            "Mask attack parolanın karakter şeklini hedefler. Örneğin büyük harf + küçük harfler + rakamlar + sembol gibi. "
            f"Bu parolanın pattern'i {c.get('pattern', '-')}; mask yaklaşımı tüm olasılıklar yerine benzer yapıları dener."
        )

    @staticmethod
    def _policy(c: dict) -> str:
        result = c.get("policy_result", "-")
        return (
            f"Policy sonucu: {result}. Bu, parolanın belirlenen kurum kurallarını geçip geçmediğini gösterir. "
            "Policy geçmek tek başına güçlü olduğu anlamına gelmez; sadece minimum şartların karşılandığını gösterir."
        )

    @staticmethod
    def _storage(c: dict) -> str:
        return (
            f"Hash algoritması: {c.get('hash_algorithm', '-')}. CPU süre tahmini {c.get('cpu_crack_time', '-')}, GPU süre tahmini {c.get('gpu_crack_time', '-')}. "
            "MD5/SHA gibi hızlı hash'ler offline sızıntıda daha risklidir; argon2, scrypt veya bcrypt salt ile daha doğru saklama yaklaşımıdır."
        )

    @staticmethod
    def _strengthen(c: dict) -> str:
        return (
            "Güçlendirmek için tek kelime/isim + sayı kalıbından çık. 3-4 alakasız kelimeden oluşan, uzun ve benzersiz bir parola cümlesi kullan. "
            "Yıl, doğum tarihi, 123, takım/şehir/isim gibi kolay tahmin edilen parçaları tekrar etme."
        )

    @staticmethod
    def _coverage(c: dict) -> str:
        return (
            f"Coverage, denenen alanın toplam tahmini alana oranıdır. Bu raporda {c.get('coverage', '-')} görünüyor. "
            "Bulunamadı sonucu 'kesin güvenli' demek değildir; sadece seçilen aday üretimi ve deneme limiti içinde bulunmadığını gösterir."
        )

    @staticmethod
    def _simulation_performance(c: dict) -> str:
        reason = c.get("adjusted_reason") or "Canlı simülasyon güvenli bir deneme bütçesiyle sınırlandı."
        return (
            f"Hız sınıfı: {c.get('speed_class', '-')}. İstenen deneme: {c.get('requested_attempts', '-')}, "
            f"canlı uygulanan limit: {c.get('effective_live_attempts', '-')}. {reason} "
            "Büyük arama alanı gerçek tek tek denenmez; teorik dayanıklılık analiziyle eğitim amaçlı hesaplanır."
        )

    @staticmethod
    def _blocklist(c: dict) -> str:
        info = c.get("blocklist_intelligence") or {}
        compromised = "eşleşme var" if info.get("compromised") else "seçili kaynaklarda eşleşme yok"
        sources = ", ".join(info.get("sources_used") or []) or "yerleşik/local kaynaklar"
        return (
            f"Blocklist sonucu: {compromised}. Kullanılan kaynaklar: {sources}. "
            f"Gizlilik modu: {info.get('privacy_mode', 'local_only')}. Online HIBP açıksa parola gönderilmez; "
            "yalnızca SHA-1 hash'in ilk 5 karakterlik prefix'i gönderilir ve eşleşme local olarak kontrol edilir."
        )

    @staticmethod
    def _attack_flow(c: dict) -> str:
        flow = c.get("attack_flow") or {}
        stages = flow.get("stages") or []
        return (
            f"Attack Flow Visualizer, local simülasyonda denenen aşamaları gösterir. Bu raporda {len(stages)} aşama görünüyor. "
            "Her aşama neden seçildiğini, kaç aday denediğini ve bulunup bulunmadığını eğitim amaçlı açıklar; gerçek sistemlere istek göndermez."
        )

    @staticmethod
    def _human_behavior(c: dict) -> str:
        behavior = c.get("human_behavior_analysis") or {}
        return behavior.get("likely_reason_tr") or "Human Behavior Analyzer, parolanın hatırlanabilirlik, sayı eki veya kelime seçimi gibi insan alışkanlıklarını savunma odaklı açıklar."

    @staticmethod
    def _dataset(c: dict) -> str:
        dataset = c.get("dataset_intelligence") or {}
        return (
            f"Dataset Intelligence sonucu: {dataset.get('summary_tr', 'Seçili güvenli kaynaklara göre pattern yaygınlığı yorumlandı.')} "
            f"Gizlilik modu {dataset.get('privacy_mode', 'local_only')}; raw parola veya raw dataset satırı saklanmaz."
        )

    @staticmethod
    def _token_structure(c: dict) -> str:
        token = c.get("token_structure_analysis") or {}
        attack = c.get("token_structure_attack_result") or {}
        return (
            f"Token structure, parolayı kelime/sayı/yıl/sembol parçalarına ayırır. Bu raporda semantic structure: "
            f"{token.get('semantic_structure', '-')}. Ayraç kullanmak parolayı daha düzenli gösterir ama tek başına güçlü yapmaz. "
            f"Token structure stage {attack.get('tested', 0)} aday denedi; sonuç yalnızca local lab simülasyon kapsamını gösterir."
        )

    @staticmethod
    def _semantic(c: dict) -> str:
        semantic = c.get("semantic_password_intelligence") or {}
        attack = c.get("semantic_pattern_attack_result") or {}
        signals = ", ".join(signal.get("type", "semantic_signal") for signal in semantic.get("signals", [])) or "belirgin sinyal yok"
        return (
            f"Anlamsal Parola Analizi sonucu: risk {semantic.get('semantic_risk', '-')}, sinyaller: {signals}. "
            "T9/telefon tuş takımı mapping, harflerin telefon rakamlarına çevrilmesiyle gizli kelime yapısı oluşabileceğini anlatır. "
            "Kısaltmalar da takım, platform veya baş harf gibi kişisel çağrışım taşıyabilir. "
            f"Semantic stage {attack.get('tested', 0)} aday denedi. Bu yorum olasılıksaldır; gerçek kişisel veri çıkarımı yapmaz ve yalnızca local lab savunma analizi içindir."
        )


def build_assistant_context(analysis: dict, result: dict, report: dict) -> dict:
    policy = report.get("policy", {})
    return {
        "password_length": analysis.get("length"),
        "risk": analysis.get("risk"),
        "score": analysis.get("score"),
        "entropy_bits": analysis.get("entropy_bits"),
        "pattern": analysis.get("pattern"),
        "pattern_breakdown": analysis.get("pattern_breakdown", []),
        "attack_type": result.get("attack_type"),
        "attempts": result.get("attempts"),
        "found": result.get("found"),
        "hash_algorithm": result.get("algorithm"),
        "cpu_crack_time": report.get("crack_time", {}).get("cpu"),
        "gpu_crack_time": report.get("crack_time", {}).get("gpu"),
        "policy_result": "geçiyor" if policy.get("passed") else "geçmiyor",
        "main_weakness": report.get("executive_summary", {}).get("main_weakness"),
        "coverage": report.get("deep_simulation", {}).get("coverage") or f"{report.get('coverage', {}).get('coverage_percent', 0):.8f}%",
        "speed_class": report.get("simulation_performance", {}).get("speed_class"),
        "effective_live_attempts": report.get("simulation_performance", {}).get("effective_live_attempts"),
        "requested_attempts": report.get("simulation_performance", {}).get("requested_attempts"),
        "adjusted_reason": report.get("simulation_performance", {}).get("adjusted_reason"),
        "theoretical_analysis_used": report.get("simulation_performance", {}).get("theoretical_analysis_used"),
        "stop_reason": report.get("simulation_performance", {}).get("stop_reason"),
        "estimated_keyspace": report.get("theoretical_resistance", {}).get("estimated_keyspace"),
        "blocklist_intelligence": {
            "compromised": report.get("blocklist_intelligence", {}).get("compromised"),
            "seen_count_bucket": report.get("blocklist_intelligence", {}).get("seen_count_bucket"),
            "sources_used": report.get("blocklist_intelligence", {}).get("sources_used", []),
            "pattern_risk": report.get("blocklist_intelligence", {}).get("pattern_risk"),
            "privacy_mode": report.get("blocklist_intelligence", {}).get("privacy_mode"),
        },
        "token_structure_analysis": report.get("token_structure_analysis"),
        "token_structure_attack_result": report.get("token_structure_attack_result"),
        "semantic_password_intelligence": report.get("semantic_password_intelligence"),
        "semantic_pattern_attack_result": report.get("semantic_pattern_attack_result"),
    }
