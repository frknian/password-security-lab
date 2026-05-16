import React, { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import {
  configureApi,
  cancelBenchmark,
  getApiBaseUrl,
  hasLocalSession,
  analyzePassword,
  askAssistant,
  cancelSimulation,
  exportReport,
  getBenchmarkStatus,
  getGlossary,
  getLatestBenchmark,
  getLearningStats,
  getBatchStatus,
  getBatchReport,
  getBlocklistImportStatus,
  getDatabaseSources,
  getReport,
  getSimulationStatus,
  healthCheck,
  importBlocklist,
  startBenchmark,
  startBatchAnalysis,
  startSimulation,
  exportBatchReport,
  configureOfflineHibp,
  getOfflineHibpStatus,
  getPatternIntelligenceStats,
  resetPatternIntelligence,
  toggleDatabaseSource,
  getSafetyStatus,
  runSelfCheck,
  getAuditLogs,
  getScenarios,
  getScenarioDefaults,
  getPolicyProfiles,
  evaluatePolicy,
  calculateAttackBudget,
  getDataPacks,
  getPlugins,
} from "./api";
import { SECURITY_LAB_FEATURES } from "./featureRegistry";
import "./styles.css";

const PROFILES = [
  "Deep Auto", "Auto Recommended", "Balanced", "Deep Analysis+",
  "Safe Sample + Estimate", "Online Login Simulation",
  "Offline Hash Leak Simulation", "Fast Preview", "Educational Demo",
];
const PROFILE_LIMITS = {
  "Fast Preview": 100000, "Educational Demo": 100000, Balanced: 1000000,
  "Auto Recommended": 1000000, "Deep Auto": 5000000, "Deep Analysis+": 20000000,
  "Safe Sample + Estimate": 2000, "Online Login Simulation": 100000,
  "Offline Hash Leak Simulation": 5000000,
};
const REQUIRED_BACKEND_API_VERSION = "v1";
const SETTINGS_STORAGE_KEY = "psl-ui-settings-v4";
const THEME_STORAGE_KEY = "psl-theme-v1";
const RECENT_REPORTS_KEY = "psl-recent-reports-v1";
const MAX_RECENT_REPORTS = 6;

const THEME_MODES = ["dark", "light", "system"];
const ACCENT_OPTIONS = [
  { id: "amber", color: "#f0c040" },
  { id: "blue", color: "#3b82f6" },
  { id: "purple", color: "#a78bfa" },
  { id: "emerald", color: "#10b981" },
  { id: "orange", color: "#f97316" },
  { id: "rose", color: "#f43f5e" },
];
const DENSITY_OPTIONS = ["comfortable", "compact"];
const MOTION_OPTIONS = ["normal", "reduced"];

const DEFAULT_THEME = {
  mode: "dark",          // "dark" | "light" | "system"
  accent: "amber",       // ACCENT_OPTIONS[].id
  density: "comfortable",// "comfortable" | "compact"
  motion: "normal",      // "normal" | "reduced"
};

const DEFAULT_ANALYZER_SETTINGS = {
  algorithm: "sha256", profile: "Deep Auto",
  maxAttempts: PROFILE_LIMITS["Deep Auto"], autoSimulation: true,
  autoMask: true, manualMask: "",
  profileWords: "furkan,mavi,kalem,orman", language: "tr",
  maxRuntimeSeconds: 30, threads: 4, batchSize: 500,
  attackModes: { dictionary: true, ruleBased: true, hybrid: true, mask: true, structureBruteforce: true, benchmark: true },
  hybridRules: { capitalize: true, leetspeak: true, appendYears: true, appendNumbers: true, appendSymbols: true, commonSuffixes: true, maxVariantsPerWord: 1000 },
  tokenStructure: { enabled: true, maxCandidates: 50000, separatorVariants: true, caseVariants: true, suffixVariants: true, orderVariants: true, yearVariants: true },
  semanticIntelligence: { enabled: true, t9Detection: true, abbreviationDetection: true, semanticPatternAttack: true, maxCandidates: 10000, confidenceThreshold: 0.55 },
  onlineSimulation: { rateLimit: 5, accountLockAfter: 5, lockoutDelay: 60, captchaEvery: 5, captchaDelay: 10 },
  exportTechnicalDetails: true, appMode: "student", strictSafetyMode: true,
  selectedScenario: "personal_review", policyProfile: "modern_balanced", showTutorial: true,
};

const T = {
  tr: {
    tabDashboard: "Ana Sayfa", tabAnalyze: "Analiz", tabReport: "Rapor", tabEducation: "Eğitim", tabSettings: "Ayarlar",
    title: "Password Security Lab",
    subtitle: "Yerel parola güvenlik laboratuvarı",
    passwordPlaceholder: "Parolanızı girin…",
    showPassword: "Göster", hidePassword: "Gizle",
    hashAlgorithm: "Hash algoritması", simulationProfile: "Simülasyon profili",
    startAnalysis: "Analizi Başlat", stop: "Durdur", running: "Çalışıyor…",
    maxAttempts: "Maks. deneme", profileWords: "Profil kelimeleri",
    exportReport: "Raporu Dışa Aktar", preparing: "Hazırlanıyor…", exportAction: "Dışa Aktar",
    educationGuide: "Eğitim Rehberi", searchTerm: "Kavram ara…",
    all: "Tümü",
    aiMentor: "AI Güvenlik Mentoru",
    assistantGreeting: "Merhaba! Ben siber güvenlik asistanıyım. Parola güvenliği, hash algoritmaları, brute force saldırıları ve daha fazlası hakkındaki sorularınızı yanıtlayabilirim.",
    assistantReady: "Yeni analiz hazır. Rapor hakkındaki sorularınızı bekliyorum.",
    askQuestion: "Bir soru sorun…", send: "Gönder",
    assistantStatusReady: "Hazır",
    assistantStatusConnecting: "Bağlanıyor",
    assistantStatusError: "Hata",
    assistantMinimize: "Sohbeti küçült",
    assistantExpand: "Sohbeti büyüt",
    assistantCollapse: "Sohbeti daralt",
    assistantReset: "Sohbeti sıfırla",
    assistantClose: "Sohbeti kapat",
    assistantNoContext: "Henüz analiz sonucu yok. Önce bir parola analizi başlatın.",
    assistantLocalSessionMissing: "Local oturum hazırlanamadı. Uygulamayı yeniden başlatmayı deneyin.",
    assistantLocalSessionInvalid: "Local oturum doğrulanamadı. Uygulamayı yeniden başlatmayı deneyin.",
    assistantContextNotFound: "Bu sohbet için analiz sonucu bulunamadı. Yeni bir analiz başlatın.",
    assistantServerError: "AI Mentor yanıt oluştururken hata oluştu. Lütfen tekrar deneyin.",
    assistantNetworkError: "Local analiz motoruna bağlanılamadı. Sistem Sağlık Testi’ni çalıştırabilirsiniz.",
    assistantRetry: "Tekrar dene",
    assistantHealth: "Sistem Sağlık Testi",
    assistantDetails: "Detayları göster",
    localPrivacy: "Tüm analizler cihazınızda çalışır. Parolanız uzak sunucuya gönderilmez.",
    resetSettings: "Sıfırla",
    advancedSettings: "Gelişmiş Ayarlar",
    noReport: "Henüz rapor yok",
    noReportDesc: "Parola analizi başlatınca rapor burada açılır.",
    goAnalysis: "Analize Git",
    newAnalysis: "Yeni Analiz",
    bootTitle: "Password Security Lab başlatılıyor…",
    bootDesc: "Yerel analiz motoru hazırlanıyor.",
    bootError: "Yerel analiz motoru başlatılamadı",
    retry: "Tekrar Dene",
    logs: "Loglar",
    exportFolder: "Dışa Aktar",
    howToUse: "Nasıl Kullanılır?",
    howToUseSteps: [
      "Analiz sekmesine gidin ve parolanızı girin",
      "Hash algoritması ve simülasyon profilini seçin",
      "\"Analizi Başlat\" butonuna tıklayın",
      "Simülasyon tamamlanınca rapor otomatik açılır",
      "Raporda risk skoru, saldırı zinciri ve önerileri inceleyin",
      "Eğitim sekmesinden hash yapılarını ve kavramları öğrenin",
    ],
    maskExplanation: "Otomatik mask, girilen parolayı gizleyerek ekran görüntüsü veya gözetleme saldırılarına karşı korur. Analiz sırasında parola hiçbir zaman düz metin olarak loglanmaz.",
    emptyPassword: "Lütfen bir parola girin.",
    connectionError: "Bağlantı hatası. Lütfen tekrar deneyin.",
    // Dashboard
    dashHeroTitle: "Parola güvenliğini analiz edin",
    dashHeroSub: "Yerel çalışan parola güvenlik laboratuvarınız. Parolalarınız cihazınızdan dışarı çıkmaz.",
    dashStartCta: "Yeni Analiz Başlat",
    dashGuideCta: "Kullanma Kılavuzunu Aç",
    dashQuickActions: "Hızlı Eylemler",
    dashModules: "Security Lab Modülleri",
    dashRecentReports: "Son Raporlar",
    dashSystemStatus: "Sistem Durumu",
    dashLearning: "Eğitim ve Öğrenme",
    dashLearningSub: "Hash yapılarını, kırma simülasyonlarını ve güvenlik kavramlarını etkileşimli olarak öğrenin.",
    dashLearningCta: "Eğitim Sekmesini Aç",
    dashNoReports: "Henüz analiz yapılmadı",
    dashNoReportsDesc: "İlk raporunu oluşturmak için yeni bir parola analizi başlat.",
    dashLastReport: "Son rapor",
    dashOpenReport: "Aç",
    dashRiskBadge: "risk",
    statusReady: "Hazır",
    statusOffline: "Çevrimdışı",
    qaNewAnalysis: "Yeni Analiz",
    qaNewAnalysisDesc: "Parola gücünü test et",
    qaSimSettings: "Simülasyon Ayarları",
    qaSimSettingsDesc: "Saldırı profilini yapılandır",
    qaReports: "Raporlar",
    qaReportsDesc: "Son raporu görüntüle",
    qaAIMentor: "AI Mentor",
    qaAIMentorDesc: "Rapor hakkında sorular sor",
    qaEducation: "Eğitim",
    qaEducationDesc: "Hash ve simülasyon rehberi",
    // Appearance
    appearance: "Görünüm", themeMode: "Tema modu",
    themeDark: "Koyu", themeLight: "Açık", themeSystem: "Sistem",
    accentColor: "Vurgu rengi",
    density: "Yoğunluk", comfortable: "Rahat", compact: "Kompakt",
    motion: "Hareket", motionNormal: "Normal", motionReduced: "Azaltılmış",
    appearanceDesc: "Tema, vurgu rengi ve yoğunluk tercihlerinizi özelleştirin. Tercihler cihazınızda saklanır.",
  },
  en: {
    tabDashboard: "Dashboard", tabAnalyze: "Analysis", tabReport: "Report", tabEducation: "Education", tabSettings: "Settings",
    title: "Password Security Lab",
    subtitle: "Local password security lab",
    passwordPlaceholder: "Enter your password...",
    showPassword: "Show", hidePassword: "Hide",
    hashAlgorithm: "Hash algorithm", simulationProfile: "Simulation profile",
    startAnalysis: "Start Analysis", stop: "Stop", running: "Running...",
    maxAttempts: "Max attempts", profileWords: "Profile words",
    exportReport: "Export Report", preparing: "Preparing...", exportAction: "Export",
    educationGuide: "Education Guide", searchTerm: "Search term...",
    all: "All",
    aiMentor: "AI Security Mentor",
    assistantGreeting: "Hello! I'm your cybersecurity assistant. I can answer questions about password security, hash algorithms, brute force attacks and more.",
    assistantReady: "New analysis ready. Feel free to ask about the report.",
    askQuestion: "Ask a question...", send: "Send",
    assistantStatusReady: "Ready",
    assistantStatusConnecting: "Connecting",
    assistantStatusError: "Error",
    assistantMinimize: "Minimize chat",
    assistantExpand: "Expand chat",
    assistantCollapse: "Collapse chat",
    assistantReset: "Reset chat",
    assistantClose: "Close chat",
    assistantNoContext: "No analysis result is available yet. Start a password analysis first.",
    assistantLocalSessionMissing: "Local session could not be prepared. Please restart the app.",
    assistantLocalSessionInvalid: "Local session could not be verified. Please restart the app.",
    assistantContextNotFound: "No analysis result was found for this chat. Start a new analysis.",
    assistantServerError: "AI Mentor could not create a response. Please try again.",
    assistantNetworkError: "Could not connect to the local analysis engine. You can run the System Health Test.",
    assistantRetry: "Try again",
    assistantHealth: "System Health Test",
    assistantDetails: "Show details",
    localPrivacy: "All analyses run on your device. Your password is never sent to a remote server.",
    resetSettings: "Reset",
    advancedSettings: "Advanced Settings",
    noReport: "No report yet",
    noReportDesc: "Start a password analysis to generate a report.",
    goAnalysis: "Go to Analysis",
    newAnalysis: "New Analysis",
    bootTitle: "Starting Password Security Lab...",
    bootDesc: "Preparing local analysis engine.",
    bootError: "Could not start local analysis engine",
    retry: "Retry",
    logs: "Logs",
    exportFolder: "Export",
    howToUse: "How to Use?",
    howToUseSteps: [
      "Go to the Analysis tab and enter your password",
      "Select hash algorithm and simulation profile",
      "Click the \"Start Analysis\" button",
      "Report opens automatically when simulation completes",
      "Review risk score, attack chain and recommendations in the report",
      "Learn about hash structures and concepts in the Education tab",
    ],
    maskExplanation: "Auto mask hides the entered password to protect against screen capture or shoulder surfing attacks. The password is never logged in plain text during analysis.",
    emptyPassword: "Please enter a password.",
    connectionError: "Connection error. Please try again.",
    // Dashboard
    dashHeroTitle: "Analyze password security",
    dashHeroSub: "Your locally-running password security lab. Passwords never leave your device.",
    dashStartCta: "Start New Analysis",
    dashGuideCta: "Open User Guide",
    dashQuickActions: "Quick Actions",
    dashModules: "Security Lab Modules",
    dashRecentReports: "Recent Reports",
    dashSystemStatus: "System Status",
    dashLearning: "Learning Center",
    dashLearningSub: "Learn hash structures, crack simulations and security concepts interactively.",
    dashLearningCta: "Open Education Tab",
    dashNoReports: "No analyses yet",
    dashNoReportsDesc: "Start a password analysis to generate your first report.",
    dashLastReport: "Last report",
    dashOpenReport: "Open",
    dashRiskBadge: "risk",
    statusReady: "Ready",
    statusOffline: "Offline",
    qaNewAnalysis: "New Analysis",
    qaNewAnalysisDesc: "Test password strength",
    qaSimSettings: "Simulation Settings",
    qaSimSettingsDesc: "Configure attack profile",
    qaReports: "Reports",
    qaReportsDesc: "View latest report",
    qaAIMentor: "AI Mentor",
    qaAIMentorDesc: "Ask about your report",
    qaEducation: "Education",
    qaEducationDesc: "Hash and simulation guide",
    // Appearance
    appearance: "Appearance", themeMode: "Theme",
    themeDark: "Dark", themeLight: "Light", themeSystem: "System",
    accentColor: "Accent",
    density: "Density", comfortable: "Comfortable", compact: "Compact",
    motion: "Motion", motionNormal: "Normal", motionReduced: "Reduced",
    appearanceDesc: "Customize theme, accent color and density preferences. Stored locally on your device.",
  },
};

const SUGGESTED_QUESTIONS_TR = [
  "Bu parola neden riskli?", "Parolamı nasıl güçlendirebilirim?",
  "Hash nedir ve nasıl çalışır?", "Brute force neden çalışır?",
  "Entropy ne anlama geliyor?", "Bu raporu özetle",
];
const SUGGESTED_QUESTIONS_EN = [
  "Why is this password risky?", "How can I strengthen my password?",
  "What is a hash and how does it work?", "Why does brute force work?",
  "What does entropy mean?", "Summarize this report",
];

const HASH_GUIDE = [
  { name: "MD5", bits: 128, status: "Kırılabilir", statusEn: "Breakable", color: "text-red-400", use: "Eski sistemler, dosya doğrulama", useEn: "Legacy systems, file verification", desc: "1991'de oluşturuldu. Çakışma (collision) saldırıları başarıyla uygulanmıştır. Modern güvenlik için kullanılmamalıdır.", descEn: "Created in 1991. Collision attacks have been successfully demonstrated. Not safe for modern security." },
  { name: "SHA-1", bits: 160, status: "Zayıf", statusEn: "Weak", color: "text-amber-400", use: "Kullanımdan kalkıyor", useEn: "Being phased out", desc: "2017'de Google collision gösteren SHAttered saldırısını yayınladı. Yeni sistemlerde tercih edilmez.", descEn: "In 2017, Google published the SHAttered collision attack. Not preferred for new systems." },
  { name: "SHA-256", bits: 256, status: "Güvenli", statusEn: "Secure", color: "text-emerald-400", use: "Dijital imza, blockchain, TLS", useEn: "Digital signatures, blockchain, TLS", desc: "Güncel standart. Ancak parola saklama için tek başına yeterli değil — tuz (salt) ve yavaş hash (KDF) ile birlikte kullanılmalıdır.", descEn: "Current standard. Not sufficient alone for password storage — must be combined with salt and slow hash (KDF)." },
  { name: "bcrypt", bits: 184, status: "Güçlü", statusEn: "Strong", color: "text-emerald-400", use: "Parola saklama", useEn: "Password storage", desc: "Adaptif maliyet faktörü ile her denemeyi pahalı yapar. Otomatik tuz (salt) içerir. GPU saldırılarına karşı dirençli.", descEn: "Adaptive cost factor makes each attempt expensive. Includes automatic salt. Resistant to GPU attacks." },
  { name: "Argon2", bits: 256, status: "En güçlü", statusEn: "Strongest", color: "text-emerald-400", use: "Modern parola saklama", useEn: "Modern password storage", desc: "2015 PHC yarışması kazananı. Bellek-yoğun tasarımıyla GPU/ASIC saldırılarına karşı direnci üst düzeydir. Güncel önerilen standarttır (Argon2id).", descEn: "2015 PHC competition winner. Memory-hard design provides top-tier resistance to GPU/ASIC attacks. Currently recommended standard (Argon2id)." },
];

// ─── COMPREHENSIVE EDUCATION CURRICULUM ───
const FUNDAMENTALS = [
  {
    id: "what_is_password",
    icon: "🔑",
    title: { tr: "Parola nedir, neden önemlidir?", en: "What is a password, why does it matter?" },
    intro: {
      tr: "Parola, bir kimliğin sahibi olduğunu kanıtlamak için kullanılan, kullanıcıyla sistem arasında paylaşılan gizli bilgidir. Hesap sahipliğinin teknik teminatı parolanın güçlü ve gizli kalmasıdır.",
      en: "A password is shared secret information used between user and system to prove account ownership. The technical guarantee of ownership relies on the password being strong and confidential."
    },
    sections: [
      { h: { tr: "Bilgi faktörü (Something you know)", en: "Knowledge factor" },
        p: { tr: "Kimlik doğrulamanın üç faktöründen biridir: bildiğiniz şey (parola), sahip olduğunuz şey (telefon, anahtar), olduğunuz şey (parmak izi). Tek başına parola modern güvenlik için yetersizdir; ikinci faktörle birlikte kullanılmalıdır.", en: "One of three authentication factors: something you know (password), something you have (phone, key), something you are (fingerprint). Passwords alone are inadequate for modern security and should be paired with a second factor." } },
      { h: { tr: "Saklanma şekli", en: "How it is stored" },
        p: { tr: "Profesyonel sistemler parolayı asla düz metin (plain text) tutmaz. Bunun yerine tek yönlü bir hash + tuz (salt) saklar. Saldırgan veritabanını çalsa bile hashlerden parolayı geri üretmek kolay değildir.", en: "Professional systems never store passwords in plain text. Instead a one-way hash + salt is stored. Even if attackers steal the database, recovering passwords from hashes is hard." } },
      { h: { tr: "Risk modeli", en: "Threat model" },
        p: { tr: "Parolaya yönelik üç ana tehdit: (1) çevrimiçi tahmin (login formuna saldırı), (2) çevrimdışı kırma (sızdırılan hash dump'a saldırı), (3) kimlik bilgisi yeniden kullanım (başka sitenin sızıntısından gelen parolanın denenmesi).", en: "Three main threats: (1) online guessing (attacks on login forms), (2) offline cracking (attacks on leaked hash dumps), (3) credential stuffing (using passwords leaked from one site on another)." } },
    ],
    takeaways: [
      { tr: "Parola TEK başına yeterli değildir; mutlaka 2FA/MFA ile birlikte düşünün.", en: "A password alone is NOT enough; always think about 2FA/MFA." },
      { tr: "Sistem tarafında parola hash + tuz olarak saklanmalıdır.", en: "Server-side passwords must be stored as hash + salt." },
      { tr: "Sızıntılardan dolayı her hesap için FARKLI parola kullanın.", en: "Use a DIFFERENT password for each account to limit leak fallout." },
    ],
  },
  {
    id: "entropy",
    icon: "📊",
    title: { tr: "Entropy: Parola gücünün matematiksel ölçüsü", en: "Entropy: The mathematical measure of password strength" },
    intro: {
      tr: "Entropy, bir parolanın kaç farklı olası kombinasyon ürettiğinin log2 değeridir. Birim 'bit'tir. 60 bit altı zayıf, 80 bit üzeri makul, 100 bit üzeri güçlü kabul edilir.",
      en: "Entropy is the log2 of how many possible combinations a password can take. Unit is 'bit'. Below 60 is weak, above 80 is reasonable, above 100 is strong."
    },
    sections: [
      { h: { tr: "Formül", en: "Formula" },
        p: { tr: "Entropy ≈ uzunluk × log2(charset_size). Örnek: 10 karakter küçük+büyük+rakam+sembol (94 karakter alfabe) → 10 × log2(94) ≈ 65.5 bit.", en: "Entropy ≈ length × log2(charset_size). Example: 10 chars of lower+upper+digit+symbol (94-char alphabet) → 10 × log2(94) ≈ 65.5 bits." } },
      { h: { tr: "Charset etkisi", en: "Charset impact" },
        p: { tr: "Yalnızca rakam (10) → 3.32 bit/char. Küçük harf (26) → 4.7 bit/char. Alfa+rakam (62) → 5.95 bit/char. Tam yazdırılabilir ASCII (95) → 6.57 bit/char. Charset'i genişletmek uzunluğu artırmaktan daha az etkilidir.", en: "Digits only (10) → 3.32 bits/char. Lowercase (26) → 4.7 bits/char. Alphanumeric (62) → 5.95 bits/char. Full printable ASCII (95) → 6.57 bits/char. Expanding charset matters less than length." } },
      { h: { tr: "Pratik referans (offline GPU saldırısı)", en: "Practical reference (offline GPU attack)" },
        p: { tr: "Modern GPU MD5 için ~100 milyar/sn, SHA-256 için ~10 milyar/sn dener. 60 bit entropy ≈ 11 gün. 80 bit ≈ 30 yıl. 100 bit ≈ pratik olarak imkânsız (1B+ yıl).", en: "Modern GPUs hash ~100B/sec for MD5, ~10B/sec for SHA-256. 60 bits ≈ 11 days. 80 bits ≈ 30 years. 100 bits ≈ practically impossible (1B+ years)." } },
      { h: { tr: "Önemli uyarı: 'matematiksel' vs 'gerçek' entropy", en: "Important: 'math' vs 'real' entropy" },
        p: { tr: "Sözlük kelimeleri, isim+yıl pattern'leri, leet-speak (P@ssw0rd) gibi pattern'ler matematiksel entropy hesabı yüksek olsa bile gerçek dayanıklılığı çökertir. Saldırgan bu pattern'leri biliyor ve önce onları dener.", en: "Dictionary words, name+year patterns, leet-speak (P@ssw0rd) collapse real strength even when math entropy looks high. Attackers know and try these patterns first." } },
    ],
    takeaways: [
      { tr: "Hedef: en az 80 bit gerçek entropy (random ~14 karakter).", en: "Target: at least 80 bits of real entropy (~14 random chars)." },
      { tr: "Pattern içeren parolalar matematik gösterdiğinden çok daha zayıftır.", en: "Patterned passwords are far weaker than the math suggests." },
      { tr: "Uzunluk, karmaşıklıktan daha güçlü bir kaldıraçtır.", en: "Length is a stronger lever than complexity." },
    ],
  },
  {
    id: "charset_length",
    icon: "📏",
    title: { tr: "Uzunluk mu, karmaşıklık mı?", en: "Length vs. complexity" },
    intro: {
      tr: "Bu konu büyük bir yanılgı kaynağıdır. Cevap: doğru rastgele bir uzunluk, küçük ama karmaşık bir parolayı her zaman yener.",
      en: "This topic causes major confusion. The answer: a properly random length beats a short complex password every time."
    },
    sections: [
      { h: { tr: "Örnek karşılaştırma", en: "Comparative example" },
        p: { tr: "8 char tam ASCII rastgele: ~52 bit. 16 char küçük harf rastgele: ~75 bit. 16 karakterli rastgele küçük harf parola, 8 karakterli tam karmaşık parolayı 8000+ kat dayanıklı yapar.", en: "8 char full ASCII random: ~52 bits. 16 char lowercase random: ~75 bits. The 16-char lowercase password is 8000x stronger than the 8-char complex one." } },
      { h: { tr: "Passphrase yaklaşımı", en: "Passphrase approach" },
        p: { tr: "4-6 rastgele kelime (örn. EFF wordlist) hatırlanması kolay ve yüksek entropy üretir: 'çatal-deniz-sürü-perde-72' gibi. Kelimeleri kendi seçerseniz (random olmazsa) entropy hızla düşer.", en: "4-6 random words (e.g. EFF wordlist) yield easy-to-remember high-entropy phrases: 'tide-violet-pencil-orca-72'. If you choose them yourself (non-random) entropy plummets." } },
      { h: { tr: "Politika tasarımı", en: "Policy design" },
        p: { tr: "NIST 2017 rehberi: zorunlu karmaşıklığı değil, minimum 12 (tercihen 14+) karakter uzunluğunu önerir. Periyodik zorla değişim çoğu zaman daha zayıf parolaya yol açar.", en: "NIST 2017 guideline: do NOT enforce complexity, do enforce 12+ (preferably 14+) characters. Forced periodic rotation typically leads to weaker passwords." } },
    ],
    takeaways: [
      { tr: "≥14 karakter rastgele veya 5+ rastgele kelime hedefleyin.", en: "Aim for ≥14 random chars or 5+ random words." },
      { tr: "Karmaşıklık kuralı kullanıcıyı 'P@ssw0rd' tarzı zayıf pattern'lere iter.", en: "Complexity rules push users toward weak patterns like 'P@ssw0rd'." },
    ],
  },
  {
    id: "salt_pepper",
    icon: "🧂",
    title: { tr: "Tuz (Salt) ve Biber (Pepper)", en: "Salt and Pepper" },
    intro: {
      tr: "Tuz, hash öncesi parolaya eklenen rastgele veridir ve aynı parolanın iki kullanıcıda aynı hash üretmesini engeller. Biber, sunucu tarafında saklanan ek gizlidir.",
      en: "Salt is random data prepended/appended to the password before hashing, ensuring two users with the same password get different hashes. Pepper is an additional secret kept server-side."
    },
    sections: [
      { h: { tr: "Tuz olmadan ne olur?", en: "Without salt?" },
        p: { tr: "Saldırgan rainbow table denilen önceden hesaplanmış hash tabloları kullanarak yüz milyonlarca parolayı saniyede eşleştirebilir. Tuz, her kullanıcının hash uzayını farklı bir noktaya iter ve önceden hesaplanmış tabloları kullanılmaz hale getirir.", en: "Attackers can use precomputed rainbow tables to match hundreds of millions of passwords per second. Salt moves each user's hash space to a different point and makes precomputed tables useless." } },
      { h: { tr: "Tuz nasıl uygulanır?", en: "How to apply salt" },
        p: { tr: "Her kullanıcı için en az 128 bit CSPRNG ile üretilmiş tuz, parolayla birlikte hash fonksiyonuna girer. Tuz GIZLI değildir; veritabanında hash ile birlikte saklanır. Önemli olan kullanıcı başına eşsizliktir.", en: "Per-user salt of ≥128 bits from a CSPRNG is fed to the hash function with the password. Salt is NOT secret; it is stored alongside the hash. What matters is uniqueness per user." } },
      { h: { tr: "Biber nedir?", en: "What is pepper?" },
        p: { tr: "Biber tüm kullanıcılar için ortak ama sunucuda gizli tutulan bir anahtardır. HSM veya environment variable gibi DB dışında saklanır. Veritabanı sızsa bile biber kalır ve hashlerin kırılması zorlaşır.", en: "Pepper is a shared secret kept outside the DB (e.g. HSM or env var). If the database leaks, pepper remains and brute-forcing hashes becomes much harder." } },
    ],
    takeaways: [
      { tr: "Modern hash fonksiyonları (bcrypt, scrypt, argon2) tuzu otomatik içerir.", en: "Modern KDFs (bcrypt, scrypt, argon2) handle salt automatically." },
      { tr: "Aynı parolayı iki kullanıcı seçse bile hash farklı olmalıdır.", en: "Two users with the same password must end up with different hashes." },
    ],
  },
];

const ATTACK_TECHNIQUES = [
  {
    id: "brute_force",
    icon: "🔨",
    title: { tr: "Brute Force (Kaba Kuvvet)", en: "Brute Force" },
    summary: { tr: "Tüm olası karakter kombinasyonlarını sırayla dener. En genel ama en yavaş yöntem.", en: "Tries every possible character combination in sequence. Most general but slowest method." },
    speedClass: "high",
    sections: [
      { h: { tr: "Nasıl çalışır?", en: "How it works" },
        p: { tr: "Saldırgan bir karakter alfabesi (örn. a-z0-9) ve uzunluk aralığı (örn. 1-10) seçer. Algoritma 'aaa', 'aab', ..., 'zzz', 'aaaa', ... şeklinde devam eder ve her adımda hash hesaplayıp hedef hash ile karşılaştırır.", en: "Attacker picks a charset (e.g. a-z0-9) and length range (e.g. 1-10). The algorithm iterates 'aaa', 'aab', ..., 'zzz', 'aaaa', ... hashing each and comparing to the target hash." } },
      { h: { tr: "Maliyet", en: "Cost" },
        p: { tr: "Üstel karmaşıklık: 6 karakter küçük harf = 26^6 ≈ 308M. 8 karakter = 208B. 10 karakter = 141T. GPU hızıyla 10 karakter zayıf alfabe yine günler içinde düşer.", en: "Exponential complexity: 6 chars lowercase = 26^6 ≈ 308M. 8 chars = 208B. 10 chars = 141T. With GPU speed, 10-char weak alphabet still falls in days." } },
      { h: { tr: "Ne zaman çalışır?", en: "When it works" },
        p: { tr: "Çoğunlukla SADECE çok kısa parolalarda (≤8 karakter) veya çok zayıf charset'lerde (yalnız rakam, yalnız küçük harf). 14+ karakter rastgele bir parola için pratik değildir.", en: "Mostly only for very short passwords (≤8 chars) or weak charsets (digits-only, lowercase-only). Impractical for 14+ char random passwords." } },
    ],
    defense: { tr: "Yeterli uzunluk + tam karakter seti + yavaş hash (bcrypt/argon2)", en: "Sufficient length + full charset + slow hash (bcrypt/argon2)" },
  },
  {
    id: "dictionary",
    icon: "📖",
    title: { tr: "Sözlük Saldırısı (Dictionary Attack)", en: "Dictionary Attack" },
    summary: { tr: "Önceden hazırlanmış parola listesini (wordlist) sırayla dener. Sızıntılardan toplanan gerçek parolalar kullanılır.", en: "Tries a pre-built password list. Uses real passwords harvested from breaches." },
    speedClass: "very_high",
    sections: [
      { h: { tr: "Wordlist nereden gelir?", en: "Where does the wordlist come from?" },
        p: { tr: "rockyou.txt (14M+ parola, 2009 RockYou sızıntısı), HaveIBeenPwned (12+ milyar girdi), SecLists projesi. Saldırganın elinde gerçek insanların seçtiği parolalar var; sizin de sıradan bir parolanız varsa bu listede olma ihtimaliniz yüksek.", en: "rockyou.txt (14M+ passwords from the 2009 RockYou breach), HaveIBeenPwned (12B+ entries), SecLists project. Attackers have real human-chosen passwords; if yours is mundane, you're likely in such a list." } },
      { h: { tr: "Hızı", en: "Speed" },
        p: { tr: "14 milyon parolalı liste, MD5 ile GPU üzerinde 0.001 saniyede biter. SHA-256 ile saniyenin onda biri. bcrypt cost=12 ile saatler. Hız, hash fonksiyonu seçimine kritik biçimde bağlıdır.", en: "A 14M-entry list finishes in 0.001s on GPU with MD5; ~0.1s with SHA-256; hours with bcrypt cost=12. Speed depends critically on hash function choice." } },
      { h: { tr: "Genişletme", en: "Augmentation" },
        p: { tr: "Saldırgan listeyi olduğu gibi denemez, üstüne kural (rule) uygular: 'password' → 'Password', 'password1', 'P@ssword!', 'password2024' gibi onlarca türev üretir.", en: "Attackers don't use the list raw; they apply rules: 'password' → 'Password', 'password1', 'P@ssword!', 'password2024' generating dozens of variants." } },
    ],
    defense: { tr: "Yaygın parola listelerinden uzak durun, sızıntı kontrolü için HIBP kullanın, passphrase tercih edin", en: "Avoid common passwords, use HIBP for leak checks, prefer passphrases" },
  },
  {
    id: "rule_based",
    icon: "🔧",
    title: { tr: "Kural Tabanlı Saldırı (Rule-Based)", en: "Rule-Based Attack" },
    summary: { tr: "Sözlük kelimelerine pattern dönüşümleri uygular. İnsan davranışlarını modeller.", en: "Applies pattern transformations to dictionary words. Models human behavior." },
    speedClass: "high",
    sections: [
      { h: { tr: "Tipik kurallar", en: "Typical rules" },
        p: { tr: "capitalize (Password), append digit (password1, password123), append year (password2024), prepend (1password), leet (p@ssw0rd), reverse (drowssap), case toggle (PaSsWoRd). Hashcat'te bu kurallar tek satırlık makrolarla yazılır.", en: "capitalize (Password), append digit (password1, password123), append year (password2024), prepend (1password), leet (p@ssw0rd), reverse (drowssap), case toggle (PaSsWoRd). Hashcat expresses these in single-line macros." } },
      { h: { tr: "best64 ve OneRuleToRuleThemAll", en: "best64 and OneRuleToRuleThemAll" },
        p: { tr: "Topluluk tarafından geliştirilmiş kural setleri. best64 (64 kural) hızlı kapsama; OneRuleToRuleThemAll (50000+ kural) maksimum kapsama. Bir 100K wordlist + best64 = 6.4M aday, hâlâ saniyeler içinde test edilebilir.", en: "Community rule sets. best64 (64 rules) for quick coverage; OneRuleToRuleThemAll (50000+ rules) for max coverage. A 100K wordlist + best64 = 6.4M candidates, still tested within seconds." } },
    ],
    defense: { tr: "Sözlük kelimesi temelli parola seçmeyin; passphrase'de bile yıl/sembol ekleme pattern'ine güvenmeyin", en: "Avoid dictionary-based passwords; don't trust year/symbol patterns even on passphrases" },
  },
  {
    id: "mask",
    icon: "🎭",
    title: { tr: "Mask Attack (Maske Saldırısı)", en: "Mask Attack" },
    summary: { tr: "Parolanın yapısına dair tahminle (örn. 1 büyük + 5 küçük + 2 rakam) arama uzayını daraltır.", en: "Narrows search space using structural guesses (e.g. 1 upper + 5 lower + 2 digit)." },
    speedClass: "high",
    sections: [
      { h: { tr: "Maske notasyonu", en: "Mask notation" },
        p: { tr: "?u = büyük harf, ?l = küçük harf, ?d = rakam, ?s = sembol, ?a = tüm yazdırılabilir. 'Hello123' için ?u?l?l?l?l?d?d?d maskesi 26 × 26^4 × 10^3 ≈ 1.18B aday üretir; tam brute force 95^8 = 6.6 katrilyon olurdu.", en: "?u = upper, ?l = lower, ?d = digit, ?s = symbol, ?a = any printable. For 'Hello123' the mask ?u?l?l?l?l?d?d?d yields 26 × 26^4 × 10^3 ≈ 1.18B candidates; full brute force would be 95^8 = 6.6 quadrillion." } },
      { h: { tr: "Neden bu kadar etkili?", en: "Why so effective?" },
        p: { tr: "İnsanlar parola seçerken yapısal pattern kullanır: 'BüyükHarf + birkaç küçükharf + 2024' gibi. Bu sistem dünyada hash kırma yarışmalarında en yüksek skorlu yöntemdir.", en: "Humans use structural patterns: 'UpperCase + a few lowercase + 2024'. This is the top-scoring method in password cracking competitions worldwide." } },
    ],
    defense: { tr: "Yapısal kalıp kullanmayın; random karakter ya da random kelime üretici kullanın", en: "Avoid structural patterns; use random char or word generators" },
  },
  {
    id: "hybrid",
    icon: "⚡",
    title: { tr: "Hibrit Saldırı (Hybrid)", en: "Hybrid Attack" },
    summary: { tr: "Sözlük + maske kombinasyonu. Word + ?d?d?d?d gibi.", en: "Dictionary + mask combination. Like word + ?d?d?d?d." },
    speedClass: "high",
    sections: [
      { h: { tr: "Tipik kullanım", en: "Typical use" },
        p: { tr: "Wordlist'in her kelimesine soluk-bir mask eklenir: 'hello' + ?d?d?d?d → hello0000, hello0001, ..., hello9999. Veya 'hello' + ?u?d → helloA1, helloA2, ..., helloZ9. İnsan davranışını çok iyi yakalar.", en: "Each wordlist entry is augmented with a small mask: 'hello' + ?d?d?d?d → hello0000, ..., hello9999. Or 'hello' + ?u?d → helloA1, ..., helloZ9. Captures human behavior very well." } },
    ],
    defense: { tr: "Tahmin edilebilir baz kelimeden kaçının, türev üretmeyin (kelime+sayı, kelime+yıl)", en: "Avoid predictable base words and derivatives (word+digit, word+year)" },
  },
  {
    id: "rainbow_tables",
    icon: "🌈",
    title: { tr: "Rainbow Tables", en: "Rainbow Tables" },
    summary: { tr: "Önceden hesaplanmış hash → parola tablolarıyla anında ters çevirme. Tuzlama bunu öldürür.", en: "Precomputed hash→password tables for instant reversal. Salting kills this attack." },
    speedClass: "instant",
    sections: [
      { h: { tr: "Konsept", en: "Concept" },
        p: { tr: "Disk ile bellek arasında akıllı bir trade-off: belirli bir charset için reduction function ile hash zinciri kurar. 'LM hash' gibi tuzsuz şemalar için yüz milyonlarca parola anında çözülebilirdi.", en: "A clever disk-memory trade-off: builds hash chains via reduction functions for a given charset. For unsalted schemes like LM hash, hundreds of millions of passwords could be instantly recovered." } },
      { h: { tr: "Neden artık etkisiz?", en: "Why ineffective now?" },
        p: { tr: "Modern hash + tuz kombinasyonu her kullanıcının hash uzayını rastgele bir noktaya iter. Rainbow table önceden hesaplanmış olduğu için tuz farklılığını tolere edemez.", en: "Modern hash + salt moves each user's space to a random location. Rainbow tables, being precomputed, cannot tolerate per-user salt." } },
    ],
    defense: { tr: "Sistem zorunlu olarak tuz kullanmalı. Kullanıcı tarafında ek aksiyon gerekmez.", en: "System must use salt. No user-side action needed." },
  },
  {
    id: "credential_stuffing",
    icon: "🎯",
    title: { tr: "Credential Stuffing", en: "Credential Stuffing" },
    summary: { tr: "Bir sızıntıdan elde edilen e-posta+parola çiftleri başka servislerde otomatik denenir. En etkili modern saldırıdır.", en: "Email+password pairs from one breach are automatically tried on other services. The most effective modern attack." },
    speedClass: "high",
    sections: [
      { h: { tr: "Neden yüksek başarılı?", en: "Why so successful?" },
        p: { tr: "Kullanıcıların ~%65'i parolayı tekrar kullanır. Saldırgan, sızdırılmış 1B+ kimlik bilgisini ücretsiz bulabilir; botnet ile saniyede milyonlarca denemenin maliyeti sıfıra yakındır.", en: "~65% of users reuse passwords. Attackers can find 1B+ leaked credentials for free; botnets bring per-attempt cost near zero." } },
      { h: { tr: "Hedefler", en: "Targets" },
        p: { tr: "E-posta, bankacılık, e-ticaret, kurumsal SSO. Hesap ele geçirildikten sonra kimlik avı, finansal dolandırıcılık, kurumsal sızma için bir araç olur.", en: "Email, banking, e-commerce, corporate SSO. After takeover, accounts become tools for phishing, financial fraud, corporate intrusion." } },
    ],
    defense: { tr: "HER hesap için FARKLI parola, parola yöneticisi, 2FA, ve HIBP entegrasyonu", en: "DIFFERENT password per account, password manager, 2FA, HIBP integration" },
  },
  {
    id: "phishing",
    icon: "🎣",
    title: { tr: "Phishing (Oltalama)", en: "Phishing" },
    summary: { tr: "Sahte arayüzle kullanıcının parolayı kendi rızasıyla teslim etmesi. Hiçbir hash gücü bunu yenemez.", en: "Fake interface tricking user to hand over the password willingly. No hash strength saves you here." },
    speedClass: "n_a",
    sections: [
      { h: { tr: "Klasik phishing", en: "Classic phishing" },
        p: { tr: "Sahte e-posta + sahte login sayfası. Kullanıcı parolayı girer, saldırgan loglar. Modern varyant: AiTM (adversary-in-the-middle) proxy ile gerçek site arasında MFA token'ını da çalar.", en: "Fake email + fake login page. User enters credentials, attacker logs them. Modern variant: AiTM (adversary-in-the-middle) proxy steals MFA tokens too." } },
      { h: { tr: "Spear phishing", en: "Spear phishing" },
        p: { tr: "Hedeflenen kişi/kurum için özelleştirilmiş. CFO'ya CEO'dan geliyormuş gibi e-posta. Başarı oranı %20-50'ye çıkabilir.", en: "Tailored to individual/organization. Email appearing to come from CEO to CFO. Success rate can reach 20-50%." } },
    ],
    defense: { tr: "URL'i kontrol edin, parola yöneticisi otomatik doldurma (yanlış domain'de dolduramaz), donanım anahtarı (FIDO2 phishing'e karşı immün)", en: "Verify URL, password manager autofill (won't fill wrong domain), hardware key (FIDO2 is phishing-immune)" },
  },
  {
    id: "social_engineering",
    icon: "🧠",
    title: { tr: "Sosyal Mühendislik", en: "Social Engineering" },
    summary: { tr: "Teknik olmayan saldırı: ikna, güven kazanma, otorite taklidi. Parola seçimini ya da paylaşımını manipüle eder.", en: "Non-technical attack: persuasion, trust-building, authority impersonation. Manipulates password choice or sharing." },
    speedClass: "n_a",
    sections: [
      { h: { tr: "Vishing", en: "Vishing" },
        p: { tr: "Telefonla 'BT departmanı' veya 'banka çalışanı' kılığında parola/kod alma. 2023'te birçok büyük şirket bu yolla hacklendi (MGM, Caesars).", en: "Phone-based impersonation of 'IT' or 'bank'. Multiple 2023 mega-breaches (MGM, Caesars) used this." } },
      { h: { tr: "Shoulder surfing", en: "Shoulder surfing" },
        p: { tr: "Kullanıcının parolayı girerken gözlenmesi. Kafe, ofis, ATM... PSL'deki 'auto-mask' özelliği bu yüzden parolayı asla plaintext loglar değildir.", en: "Observing user enter password. Café, office, ATM... PSL's 'auto-mask' feature exists for this reason." } },
    ],
    defense: { tr: "Parolayı KİMSEYE telefonla/maille söylemeyin, ekran gizliliği koruyun, 'urgent' baskısına karşı yavaşlayın", en: "NEVER share password via phone/email, protect screen privacy, slow down against 'urgent' pressure" },
  },
];

const DEFENSES = [
  {
    id: "password_manager",
    icon: "🔐",
    title: { tr: "Parola Yöneticisi", en: "Password Manager" },
    body: { tr: "Her hesap için benzersiz 16+ karakterli rastgele parola üretir ve saklar. Master parola tek bilinmesi gereken sırdır. Otomatik doldurma phishing'e karşı dolaylı koruma sağlar (yanlış domain'de doldurmaz). 1Password, Bitwarden, KeePass açık kaynak alternatifi olarak öne çıkar.", en: "Generates and stores unique 16+ char random passwords per account. Master password is the only secret to remember. Autofill provides indirect phishing protection (won't fill on wrong domain). 1Password, Bitwarden, KeePass are good alternatives." },
    points: [
      { tr: "Çoklu cihaz senkronizasyonu (uçtan uca şifreli).", en: "Multi-device sync (E2E encrypted)." },
      { tr: "Sızıntı tarama (HIBP entegrasyonu).", en: "Leak scanning (HIBP integration)." },
      { tr: "Aile/ekip paylaşımı şifreli vault'larla.", en: "Family/team sharing via encrypted vaults." },
    ],
  },
  {
    id: "two_factor",
    icon: "📱",
    title: { tr: "İki Faktörlü Kimlik Doğrulama (2FA)", en: "Two-Factor Authentication (2FA)" },
    body: { tr: "Parola ele geçse bile, ikinci faktörsüz giriş başarılamaz. En zayıftan en güçlüye: SMS < e-posta < TOTP (Authy/Google Authenticator) < push (Duo) < FIDO2 donanım anahtarı (YubiKey). SMS SIM-swap saldırısına açıktır; mümkünse TOTP veya donanım anahtarı tercih edin.", en: "Even if password is stolen, login fails without the second factor. Weakest to strongest: SMS < email < TOTP (Authy/Google Authenticator) < push (Duo) < FIDO2 hardware key (YubiKey). SMS is vulnerable to SIM-swap; prefer TOTP or hardware keys when possible." },
    points: [
      { tr: "Microsoft 2023 verisi: 2FA aktif hesaplarda otomatik saldırı başarısı %99 azalır.", en: "Microsoft 2023 data: automated attack success drops 99% with 2FA enabled." },
      { tr: "FIDO2 phishing'e immündür; gerçek domain'le kriptografik bağ kurar.", en: "FIDO2 is phishing-immune; cryptographically bound to real domain." },
    ],
  },
  {
    id: "slow_hash",
    icon: "🐢",
    title: { tr: "Yavaş Hash (KDF: bcrypt / scrypt / argon2)", en: "Slow Hash (KDF: bcrypt / scrypt / argon2)" },
    body: { tr: "Sunucu tarafı parola saklama için MD5/SHA hızlı hashleri yeterli değildir. KDF'ler kasıtlı olarak yavaş ve parametrik (cost factor) tasarlanmıştır; saldırganın brute force maliyetini katlar. argon2id güncel önerilen standarttır (PHC 2015 kazananı).", en: "MD5/SHA fast hashes are not enough for server-side password storage. KDFs are deliberately slow and parameterized (cost factor); they multiply attacker brute-force cost. argon2id is the currently recommended standard (PHC 2015 winner)." },
    points: [
      { tr: "bcrypt cost=12: ~250ms/hash, ~4/sn — GPU saldırısı için ölümcül.", en: "bcrypt cost=12: ~250ms/hash, ~4/sec — devastating for GPU attacks." },
      { tr: "argon2id memory=64MB: GPU paralelliğini bellek-yoğunlukla kırar.", en: "argon2id memory=64MB: defeats GPU parallelism via memory-hardness." },
    ],
  },
  {
    id: "lockout",
    icon: "🚫",
    title: { tr: "Hesap Kilitleme + Rate Limiting", en: "Account Lockout + Rate Limiting" },
    body: { tr: "Çevrimiçi tahmin saldırılarına karşı tek mantıklı savunma. 5 başarısız denemeden sonra 30 saniye kilit, sonra exponential backoff. CAPTCHA ek katman. NIST: kullanıcı bilgilendirmeli ama hesap silinmemeli (DoS riski).", en: "The only sensible defense against online guessing. 5 failed attempts → 30s lock, then exponential backoff. CAPTCHA as additional layer. NIST: notify user but don't permanently lock (DoS risk)." },
    points: [
      { tr: "IP başına + hesap başına ayrı limit.", en: "Separate per-IP and per-account limits." },
      { tr: "Distributed credential stuffing'i IP limit yenebilir; davranışsal analiz şart.", en: "Distributed credential stuffing can bypass IP limits; behavioral analysis required." },
    ],
  },
  {
    id: "passphrase",
    icon: "📝",
    title: { tr: "Passphrase Yöntemi", en: "Passphrase Method" },
    body: { tr: "EFF wordlist veya benzeri 7000+ kelimelik bir listeden 5-6 rastgele kelime seçmek, kolay hatırlanan 70+ bit entropy üretir. 'doğru-at-batarya-zımba' (XKCD klasiği) ~44 bit; 6 rastgele kelime daha güvenli.", en: "Picking 5-6 random words from EFF wordlist (~7000 entries) yields memorable 70+ bit entropy. 'correct horse battery staple' (XKCD classic) is ~44 bits; 6 random words is safer." },
    points: [
      { tr: "Zar atarak gerçek random seçin (diceware).", en: "Use dice for true randomness (diceware)." },
      { tr: "Site adını veya kişisel bilgiyi karıştırmayın.", en: "Don't mix in site name or personal info." },
    ],
  },
  {
    id: "monitoring",
    icon: "🔍",
    title: { tr: "Sızıntı İzleme (HIBP)", en: "Leak Monitoring (HIBP)" },
    body: { tr: "Have I Been Pwned (HIBP) e-postanızla 12+ milyar sızıntı kaydını karşılaştırır. Yeni bir sızıntıya dahil olduğunuzda haberdar olursunuz. Parola hash'leriniz k-anonymity ile sorgulanır; tam hash gönderilmez.", en: "Have I Been Pwned (HIBP) checks your email against 12B+ leak records. You're notified when included in a new breach. Password hashes queried via k-anonymity; full hash never sent." },
    points: [
      { tr: "1Password, Bitwarden gibi yöneticiler HIBP'yi otomatik kontrol eder.", en: "1Password, Bitwarden auto-check HIBP." },
      { tr: "Sızıntıda yer alan her parolayı DERHAL değiştirin.", en: "Change EVERY leaked password immediately." },
    ],
  },
];

const REAL_BREACHES = [
  {
    year: 2009,
    title: "RockYou",
    scale: { tr: "32 milyon parola", en: "32 million passwords" },
    body: { tr: "Web oyun şirketi RockYou'nun veritabanı SQL injection ile sızdırıldı. Parolalar PLAIN TEXT saklanıyordu. Bu sızıntı, modern wordlist'lerin (rockyou.txt) temelini oluşturdu. En yaygın parolalar: '123456', '12345', '123456789', 'password', 'iloveyou'.", en: "Web gaming firm RockYou's DB leaked via SQL injection. Passwords stored in PLAIN TEXT. This leak became the basis of modern wordlists (rockyou.txt). Most common: '123456', '12345', '123456789', 'password', 'iloveyou'." },
    lesson: { tr: "Parolayı plain text saklamak suçtur. Hash + tuz minimum gereksinimdir.", en: "Storing passwords in plain text is criminal. Hash + salt is the minimum requirement." },
  },
  {
    year: 2012,
    title: "LinkedIn",
    scale: { tr: "117 milyon hash", en: "117 million hashes" },
    body: { tr: "LinkedIn parolaları SHA-1 ile (tuzsuz) hash'liyordu. 6.5 milyon hash hızla, ardından kalan 117M hash kademeli olarak kırıldı. Saldırı 2016'da yeniden gündeme geldi. Tuz olmaması rainbow table kullanımına izin verdi.", en: "LinkedIn hashed passwords with SHA-1 (unsalted). 6.5M hashes were cracked quickly, then the rest of 117M progressively. Resurfaced in 2016. Lack of salt enabled rainbow tables." },
    lesson: { tr: "Tek başına hash yetmez. Mutlaka tuz ve yavaş hash (KDF) kullanın.", en: "Hash alone is not enough. Always use salt and a slow hash (KDF)." },
  },
  {
    year: 2013,
    title: "Adobe",
    scale: { tr: "153 milyon kullanıcı", en: "153 million users" },
    body: { tr: "Adobe parola hint'leri (password hints) PLAIN TEXT olarak sızdı. Şifre kendisi 3DES-ECB ile şifrelenmişti — ECB modunda aynı parola aynı çıktıyı verir; en yaygın parolalar hint'ten ters çözüldü.", en: "Adobe password hints leaked in PLAIN TEXT. The password itself was encrypted with 3DES-ECB — ECB mode produces identical outputs for identical inputs, so common passwords were reverse-engineered from hints." },
    lesson: { tr: "Parola hint'leri saklamayın. Şifreleme yerine HASH kullanın. ECB modu güvenli değildir.", en: "Don't store password hints. Use HASH not encryption. ECB mode is unsafe." },
  },
  {
    year: 2013,
    title: "Yahoo",
    scale: { tr: "3 milyar hesap", en: "3 billion accounts" },
    body: { tr: "Tarihteki en büyük sızıntı. 2016'da kademeli olarak ortaya çıktı. MD5 hash kullanılıyordu; bcrypt'e geçiş yapılmamıştı. Çalınan tokenlerle kullanıcı sessizce 2FA'sız hesaplara erişildi.", en: "The largest breach in history. Revealed progressively in 2016. MD5 was used; bcrypt migration hadn't happened. Stolen tokens silently accessed accounts without 2FA." },
    lesson: { tr: "Eski sistemleri modern KDF'lere geçirin. Token rotasyonu uygulayın.", en: "Migrate legacy systems to modern KDFs. Implement token rotation." },
  },
  {
    year: 2019,
    title: "Collection #1",
    scale: { tr: "773 milyon e-posta + 21M parola", en: "773M email + 21M password" },
    body: { tr: "Tek bir sızıntı değil; onlarca breach'in birleşik dump'ı. Credential stuffing botnetlerini doğrudan besledi. HIBP'a eklendi ve milyonlarca kullanıcı tek tek bilgilendirildi.", en: "Not a single breach; a combined dump of dozens. Directly fed credential stuffing botnets. Added to HIBP and millions of users individually notified." },
    lesson: { tr: "Her hesap için FARKLI parola kullanın. Tekrar kullanım = bir sızıntı = tüm hesaplar.", en: "Use DIFFERENT password per account. Reuse = one leak = all accounts." },
  },
  {
    year: 2024,
    title: "RockYou2024",
    scale: { tr: "10 milyar düz metin parola", en: "10 billion plaintext passwords" },
    body: { tr: "Tarihteki en büyük parola listesi. Çoklu sızıntıların birleşimi. Her brute force/dictionary saldırının yeni 'ground truth' wordlist'i haline geldi. Kullanıcı için sızıntı kontrolü artık zorunluluk.", en: "The largest password list in history. Combination of many leaks. Became the new 'ground truth' wordlist for every brute force/dictionary attack. Leak monitoring is now mandatory for users." },
    lesson: { tr: "Parolanız bu listede ise SAATLER içinde kırılabilir; HIBP ile kontrol şart.", en: "If your password is in this list it can be cracked in HOURS; HIBP check is mandatory." },
  },
];

// ─── BUILT-IN GLOSSARY (fallback when backend has none) ───
const BUILTIN_GLOSSARY = [
  { id: "entropy", category: "Matematik", difficulty: "Orta", title: "Entropy",
    short_definition: "Parolanın olası kombinasyon sayısının log2 değeri; gücün matematiksel ölçüsü.",
    detailed_explanation: "Entropy bir parolanın bilinmezlik derecesini bit cinsinden ifade eder. Formül: uzunluk × log2(charset). 80 bit altında pratik dünya tehditlerine karşı zayıf, 100 bit üstünde tüm bilinen brute force saldırılarına karşı dirençli kabul edilir.",
    why_it_matters: "Entropy, parola gücünün karşılaştırılabilir tek sayısal göstergesidir.",
    how_to_improve: "Karakter çeşidi yerine uzunluğu artırın; passphrase tercih edin." },
  { id: "hash", category: "Kriptografi", difficulty: "Temel", title: "Hash Fonksiyonu",
    short_definition: "Veriyi sabit uzunlukta, tek yönlü bir özete dönüştüren matematiksel fonksiyon.",
    detailed_explanation: "Hash fonksiyonu girdiyi alır ve sabit bit uzunluğunda çıktı verir. Aynı girdi her zaman aynı çıktıyı verir, ama çıktıdan girdiye geri dönmek pratikte imkânsızdır. Modern hash: SHA-256, SHA-3, bcrypt, argon2.",
    why_it_matters: "Parolalar düz metin olarak değil, hash olarak saklanır. Sızıntı olsa bile parolayı geri çıkarmak zorlaşır.",
    how_to_improve: "Sunucu olarak yavaş hash (argon2id) + tuz kullanın." },
  { id: "salt", category: "Kriptografi", difficulty: "Temel", title: "Tuz (Salt)",
    short_definition: "Hash öncesi parolaya eklenen, kullanıcıya özel rastgele veri.",
    detailed_explanation: "Tuz, aynı parolaya sahip iki kullanıcının farklı hash üretmesini sağlar. En az 128 bit CSPRNG ile üretilmelidir. Tuz gizli değildir; hash ile birlikte saklanır. Önemli olan benzersizliktir.",
    why_it_matters: "Tuz olmadan saldırgan tek bir rainbow table ile milyonlarca hash'i anında çözebilir.",
    how_to_improve: "Modern KDF'ler (bcrypt, argon2) tuzu otomatik yönetir." },
  { id: "pepper", category: "Kriptografi", difficulty: "İleri", title: "Biber (Pepper)",
    short_definition: "Tüm kullanıcılar için ortak, sunucu tarafında gizli tutulan ek anahtar.",
    detailed_explanation: "Biber veritabanı dışında (HSM, env var) saklanır. Veritabanı sızsa bile biber kalır ve saldırganın brute force yapma yeteneğini etkisizleştirebilir.",
    why_it_matters: "Defense-in-depth: sızıntı durumunda ekstra savunma katmanı.",
    how_to_improve: "HMAC-SHA256 + pepper kombinasyonu en güvenli yaklaşımdır." },
  { id: "kdf", category: "Kriptografi", difficulty: "İleri", title: "KDF (Key Derivation Function)",
    short_definition: "Parolayı yavaşça türetilmiş anahtara dönüştüren, kasıtlı maliyetli fonksiyon.",
    detailed_explanation: "KDF brute force saldırılarını maliyetli hale getirmek için tasarlanır. Yaygın: bcrypt (1999), scrypt (2009, bellek-yoğun), argon2 (2015, hem bellek hem zaman). Cost parametresiyle saldırgan maliyeti üs olarak büyütülür.",
    why_it_matters: "MD5/SHA-256 saniyede milyarlarca hash; bcrypt cost=12 saniyede 4 hash. 12 milyar kat fark.",
    how_to_improve: "Argon2id memory=64MB time=3 modern standarttır." },
  { id: "brute_force", category: "Saldırı", difficulty: "Temel", title: "Brute Force",
    short_definition: "Tüm olası karakter kombinasyonlarını sırayla deneme yöntemi.",
    detailed_explanation: "En genel saldırı türü. Charset ve uzunluk aralığı seçilir, algoritma her kombinasyonu hashleyip hedefle karşılaştırır. Üstel karmaşıklık: 8 karakter küçük harf = 208 milyar, 10 karakter = 141 trilyon.",
    why_it_matters: "Kısa veya zayıf charset'li parolalar GPU'da saatlerle kırılır.",
    how_to_improve: "≥14 karakter rastgele parola + yavaş hash." },
  { id: "dictionary", category: "Saldırı", difficulty: "Temel", title: "Sözlük Saldırısı",
    short_definition: "Önceden hazırlanmış parola listesini (wordlist) sırayla deneme.",
    detailed_explanation: "rockyou.txt gibi sızıntılardan toplanan gerçek parolalar kullanılır. 14M parola GPU + MD5 ile saniyenin binde birinde biter. En etkili saldırı türlerinden biridir.",
    why_it_matters: "Sıradan parolalar (yaygın isimler, yıl + isim) anında bulunur.",
    how_to_improve: "Wordlist'te bulunmayan, kişisel olmayan random parola/passphrase." },
  { id: "mask_attack", category: "Saldırı", difficulty: "Orta", title: "Mask Attack",
    short_definition: "Parolanın yapısal kalıbına göre arama uzayını daraltan saldırı.",
    detailed_explanation: "?u=büyük, ?l=küçük, ?d=rakam, ?s=sembol. Örnek maske: ?u?l?l?l?l?d?d?d → 'Hello123'. Maske 1.18 milyar aday üretir; tam brute force aynı uzunluk için 6.6 katrilyon olurdu.",
    why_it_matters: "İnsanlar yapısal kalıp kullanır; mask bunu sömürür.",
    how_to_improve: "Yapısal kalıp kullanmayın, random üretici kullanın." },
  { id: "rule_based", category: "Saldırı", difficulty: "Orta", title: "Kural Tabanlı Saldırı",
    short_definition: "Sözlük kelimelerine dönüşüm kuralları uygulayarak türev üretme.",
    detailed_explanation: "capitalize, append-digit, leet-speak, reverse gibi kurallar. 'password' → Password, P@ssw0rd, password1, password2024 vb. best64 (64 kural) ve OneRuleToRuleThemAll (50000+) topluluk standartlarıdır.",
    why_it_matters: "Sözlük + kural kombinasyonu en yüksek kapsama oranını verir.",
    how_to_improve: "Sözlük kelimesi temelli parola seçmeyin; türev üretmeyin." },
  { id: "rainbow_table", category: "Saldırı", difficulty: "İleri", title: "Rainbow Table",
    short_definition: "Önceden hesaplanmış hash → parola tablosu; tuzlama ile etkisiz kalır.",
    detailed_explanation: "Reduction function ile hash zincirleri kurulur. Tuzsuz şemalarda (eski LM hash) yüz milyonlarca parolayı anında çözebilirdi. Tuz, her kullanıcının hash uzayını farklı bir noktaya iter ve rainbow table'ları işe yaramaz hale getirir.",
    why_it_matters: "Tuzlamanın gerekliliğini somutlaştıran klasik saldırı.",
    how_to_improve: "Sistem tarafında tuz zorunlu; kullanıcı tarafında ek aksiyon yok." },
  { id: "credential_stuffing", category: "Saldırı", difficulty: "Temel", title: "Credential Stuffing",
    short_definition: "Bir sızıntıdan elde edilen e-posta+parola çiftlerini başka servislerde deneme.",
    detailed_explanation: "%65 kullanıcı parolayı yeniden kullanır. Saldırgan bir sızıntıdan aldığı 100M kimlik bilgisini botnet ile başka sitelerde dener. Modern saldırıların en yüksek başarı oranlısı.",
    why_it_matters: "Tek bir sızıntı = tüm hesaplarınız risk altında.",
    how_to_improve: "Her hesap için farklı parola; parola yöneticisi; 2FA." },
  { id: "phishing", category: "Saldırı", difficulty: "Temel", title: "Phishing (Oltalama)",
    short_definition: "Sahte arayüz ile kullanıcıyı parolasını teslim etmeye ikna etme.",
    detailed_explanation: "Sahte e-posta + sahte login sayfası. Modern varyant AiTM (adversary-in-the-middle) gerçek site ile arasında proxy kurarak MFA token'ı da çalar. Spear phishing %20-50 başarı oranına ulaşabilir.",
    why_it_matters: "Hiçbir hash gücü kullanıcıyı kandırılmaktan korumaz.",
    how_to_improve: "URL kontrol, parola yöneticisi autofill, FIDO2 donanım anahtarı." },
  { id: "two_factor", category: "Savunma", difficulty: "Temel", title: "İki Faktörlü Kimlik Doğrulama (2FA)",
    short_definition: "Parolaya ek olarak ikinci bir doğrulama faktörü kullanma.",
    detailed_explanation: "En zayıftan en güçlüye: SMS < e-posta < TOTP (Authy/Google Authenticator) < push (Duo) < FIDO2 (YubiKey). Microsoft verisi: 2FA aktif hesaplarda otomatik saldırı başarısı %99 azalır. SMS SIM-swap riskli; mümkünse TOTP veya donanım anahtarı tercih edilir.",
    why_it_matters: "Parolanız sızsa bile hesap güvende kalır.",
    how_to_improve: "Önemli hesaplar için FIDO2 donanım anahtarı kullanın." },
  { id: "password_manager", category: "Savunma", difficulty: "Temel", title: "Parola Yöneticisi",
    short_definition: "Her hesap için benzersiz parola üreten ve şifreli vault'ta saklayan uygulama.",
    detailed_explanation: "Master parola tek hatırlanan sırdır. 1Password, Bitwarden (açık kaynak), KeePass popüler seçeneklerdir. Autofill phishing'e karşı dolaylı koruma sağlar — yanlış domain'de doldurmaz.",
    why_it_matters: "Her hesap için farklı parola = credential stuffing'in panzehiri.",
    how_to_improve: "Master parolayı 5+ rastgele kelimeden oluşan passphrase yapın." },
  { id: "passphrase", category: "Savunma", difficulty: "Temel", title: "Passphrase",
    short_definition: "Birkaç rastgele kelimeden oluşan, hatırlanması kolay yüksek-entropy parola.",
    detailed_explanation: "EFF wordlist (~7000 kelime) gibi listelerden 5-6 rastgele kelime seçmek 70+ bit entropy üretir. 'çatal-deniz-sürü-perde-72' gibi. Kelimeleri kendiniz seçerseniz (random olmazsa) entropy hızla düşer.",
    why_it_matters: "Yüksek güç + insan hafızasına uygun denge.",
    how_to_improve: "Diceware: zar atarak kelime seçin." },
  { id: "hibp", category: "Savunma", difficulty: "Temel", title: "Have I Been Pwned (HIBP)",
    short_definition: "12+ milyar sızıntı kaydını e-posta veya parolayla sorgulama servisi.",
    detailed_explanation: "Troy Hunt tarafından sürdürülen ücretsiz servis. Parola hashleri k-anonymity ile sorgulanır; tam hash gönderilmez. Yeni sızıntılarda kullanıcıya otomatik bildirim. Modern parola yöneticileri HIBP entegrasyonu sağlar.",
    why_it_matters: "Sızıntıda yer alan her parola kırılma riski altındadır.",
    how_to_improve: "E-postanızı HIBP'a kaydedin, sızıntıda yer alan parolaları derhal değiştirin." },
  { id: "mfa", category: "Savunma", difficulty: "Temel", title: "MFA (Çok Faktörlü Kimlik Doğrulama)",
    short_definition: "İki veya daha fazla farklı tipte doğrulama faktörü gerektiren kimlik doğrulama.",
    detailed_explanation: "Üç faktör: (1) bildiğiniz şey - parola, (2) sahip olduğunuz şey - telefon/anahtar, (3) olduğunuz şey - parmak izi/yüz. MFA bunların ≥2'sini birleştirir. 2FA, MFA'nın özel hâlidir.",
    why_it_matters: "Tek faktör ihlal edilse bile diğeri saldırıyı bloklar.",
    how_to_improve: "Mümkünse 'sahip olduğunuz şey' faktörünü FIDO2 ile zorlaştırın." },
  { id: "totp", category: "Savunma", difficulty: "Orta", title: "TOTP",
    short_definition: "Zamana dayalı tek seferlik şifre (Time-based One-Time Password).",
    detailed_explanation: "RFC 6238 ile standartlaştırıldı. 30 saniyede bir değişen 6 haneli kod. Authy, Google Authenticator, 1Password gibi uygulamalar üretir. Paylaşılan gizli anahtar (QR kod) ilk kurulumda alınır.",
    why_it_matters: "SMS'e göre çok daha güvenli (SIM-swap'e karşı dirençli).",
    how_to_improve: "Backup kodları güvenli yerde saklayın." },
  { id: "fido2", category: "Savunma", difficulty: "İleri", title: "FIDO2 / WebAuthn",
    short_definition: "Donanım anahtarı veya biyometri ile public-key kriptografisi tabanlı kimlik doğrulama.",
    detailed_explanation: "Phishing'e immündür çünkü kriptografik olarak gerçek domain'e bağlıdır. YubiKey, Touch ID, Windows Hello gibi cihazlar kullanır. Parola olmadan tam giriş (passwordless) mümkündür.",
    why_it_matters: "Modern saldırılara karşı en güçlü savunma.",
    how_to_improve: "Yüksek değer hesaplarda mutlaka kullanın." },
  { id: "rate_limit", category: "Savunma", difficulty: "Temel", title: "Rate Limiting",
    short_definition: "Belirli sürede izin verilen istek sayısının sınırlandırılması.",
    detailed_explanation: "Login formuna yönelik brute force'a karşı temel savunma. 5 başarısız denemeden sonra 30 saniye kilit, sonra exponential backoff. IP başına ve hesap başına ayrı limit gerekir.",
    why_it_matters: "Çevrimiçi tahmin saldırısını ekonomik olarak imkânsızlaştırır.",
    how_to_improve: "CAPTCHA ile birleştirin, davranışsal analiz ekleyin." },
  { id: "captcha", category: "Savunma", difficulty: "Temel", title: "CAPTCHA",
    short_definition: "İnsan ile bot ayrımı yapmaya çalışan testler.",
    detailed_explanation: "reCAPTCHA, hCaptcha en yaygın olanları. Tek başına otomatize saldırıyı yavaşlatır ama tam çözmez (CAPTCHA çözme servisleri var, AI saldırıları artıyor). Defense-in-depth katmanı olarak kullanılır.",
    why_it_matters: "Bot trafiğini önemli ölçüde azaltır.",
    how_to_improve: "Rate limit + behavioral analysis ile birleştirin." },
  { id: "leet", category: "İnsan Davranışı", difficulty: "Temel", title: "Leet-Speak (1337)",
    short_definition: "Harfleri benzeyen rakam/sembolle değiştirme: a→@, e→3, o→0, i→1.",
    detailed_explanation: "p@ssw0rd, h3ll0 gibi. İnsanlar parolayı 'güçlendirmek' için kullanır ama saldırgan da bilir. Rule-based saldırının ilk uyguladığı dönüşümdür. Matematiksel entropy yüksek görünür, gerçek dayanıklılık zayıftır.",
    why_it_matters: "Yanlış güvenlik hissi yaratır.",
    how_to_improve: "Random kelime/karakter kullanın." },
  { id: "common_pattern", category: "İnsan Davranışı", difficulty: "Temel", title: "Yaygın Pattern",
    short_definition: "isim+yıl, kelime+123, klavye sıralı (qwerty) gibi kalıplar.",
    detailed_explanation: "İnsan parola seçiminin %80'i tahmin edilebilir kalıplara düşer: 'Mehmet1985', 'qwerty', '123456', 'parola2024'. PSL analizi bunları structure_mask ve semantic detection ile yakalar.",
    why_it_matters: "Pattern içeren parolalar matematik gösterdiğinden çok daha zayıftır.",
    how_to_improve: "Tahmin edilebilir tüm kalıplardan kaçının." },
  { id: "t9", category: "İnsan Davranışı", difficulty: "İleri", title: "T9 Mapping",
    short_definition: "Telefon tuş takımındaki harf→rakam karşılığı (2=ABC, 3=DEF...).",
    detailed_explanation: "İnsanlar bazen parolayı T9 ile rakamlaştırır: 'mehmet' → '634638'. PSL semantic intelligence bu pattern'i tespit eder ve T9 mapping ile elde edilen rakam dizilerini saldırı adayı olarak ekler.",
    why_it_matters: "Görünüşte 'rastgele rakam' aslında kelime olabilir.",
    how_to_improve: "Anlamlı kelimeden türetilmiş rakam dizisi kullanmayın." },
  { id: "abbreviation", category: "İnsan Davranışı", difficulty: "Orta", title: "Kısaltma",
    short_definition: "Söz öbeklerinin baş harflerinden oluşturulan parola: 'İBBYİG' → 'iyi bir başlangıç...'.",
    detailed_explanation: "Hatırlanabilir ama insanlar yaygın kısaltmalar veya popüler söz öbeklerinden yararlanır (marka, slogan, dini, milli). Saldırgan akademik makaleler, edebi eserler ve yaygın söz öbeklerini kısaltma sözlüklerine ekleyerek bunu sömürür.",
    why_it_matters: "Yapay yüksek-entropy hissi verir ama kısa olduğu için sömürülebilir.",
    how_to_improve: "Kısaltmayı uzun, random elementlerle birleştirin." },
  { id: "risk_score", category: "Analiz", difficulty: "Temel", title: "Risk Skoru",
    short_definition: "Parolanın çoklu sinyal birleştirilerek 0-100 arası değerlendirilmesi.",
    detailed_explanation: "PSL'nin risk skoru: entropy + pattern + blocklist + semantic + structural sinyalleri birleştirir. 70+ kritik, 40-70 orta, <40 yönetilebilir.",
    why_it_matters: "Tek bir sayı ile karar verme imkânı sağlar.",
    how_to_improve: "Hangi alt sinyallerin yüksek olduğunu raporda inceleyin." },
  { id: "coverage", category: "Analiz", difficulty: "İleri", title: "Search Coverage",
    short_definition: "Simülasyonun teorik anahtar uzayının kaçta kaçını test ettiği oranı.",
    detailed_explanation: "tested / theoretical_keyspace × 100. Coverage %0.0001 olsa bile parola bulunabilir (saldırı stratejik adayları öncelikler). Bu yüzden 'düşük coverage = güvenli' yanılgıdır.",
    why_it_matters: "Coverage ile bulunma olasılığı doğrusal değildir.",
    how_to_improve: "Coverage'a değil 'bulundu mu?' sorusuna bakın." },
  { id: "found_meaning", category: "Analiz", difficulty: "Temel", title: "\"Bulunamadı\" ne demek?",
    short_definition: "Simülasyon bütçesinde eşleşme olmaması; parolanın güvenli olduğu anlamına gelmez.",
    detailed_explanation: "PSL belirli bir bütçe (örn. 5M deneme) içinde bulamadıysa 'not_found' döner. Saldırgan ELİNDE 5T bütçe varsa hâlâ bulabilir. Bu bir 'güvenli sertifikası' değildir; sadece bütçe içinde adayların bulunamadığını gösterir.",
    why_it_matters: "Yanlış güvenlik hissinin önüne geçmek için.",
    how_to_improve: "Deep Auto veya Deep Analysis+ profilleriyle tekrar deneyin." },
  { id: "keyspace", category: "Matematik", difficulty: "İleri", title: "Keyspace",
    short_definition: "Verili charset ve uzunluk için olası tüm parola sayısı.",
    detailed_explanation: "charset^uzunluk. 8 char ASCII (95^8) ≈ 6.6 katrilyon. Keyspace büyür ama her aday eşit olası değildir; saldırgan en olası olanları önce dener.",
    why_it_matters: "Brute force maliyetinin matematiksel temeli.",
    how_to_improve: "Keyspace'i sadece uzunluk + charset'le değil, pattern direnciyle birlikte değerlendirin." },
  { id: "policy_check", category: "Analiz", difficulty: "Temel", title: "Policy Check",
    short_definition: "Parolanın belirli bir politika kümesine (min uzunluk, karmaşıklık, blocklist) uygunluğu.",
    detailed_explanation: "Geleneksel: 8+ karakter, 1 büyük, 1 rakam, 1 sembol. Modern (NIST 2017): 12+ karakter, blocklist kontrolü, karmaşıklık zorunluluğu yok. PSL birden fazla policy profili (modern_balanced, strict_corporate, education_relaxed) destekler.",
    why_it_matters: "Politika seçimi kullanıcı davranışını belirler.",
    how_to_improve: "Modern NIST yaklaşımını tercih edin." },
  { id: "attack_chain", category: "Analiz", difficulty: "İleri", title: "Attack Chain (Saldırı Zinciri)",
    short_definition: "Saldırının ardışık aşamaları: dictionary → rules → mask → brute → ...",
    detailed_explanation: "PSL Deep Simulation 10 aşamalı zincir uygular: pattern_replay, token_structure, semantic, dictionary, rules, hybrid, mask, brute, expanded_mutation, benchmark. Her aşama önceki başarısızsa devreye girer.",
    why_it_matters: "Gerçek saldırganın yaklaşımına yakındır.",
    how_to_improve: "Hangi aşamada bulunduğunuza dikkat edin; erken aşama = ciddi zafiyet." },
];

const CRACK_DEMOS = [
  { password: "123456", time: 0.001, attempts: 6, level: "Anında kırılır", levelEn: "Cracked instantly", color: "text-red-400" },
  { password: "Merhaba1", time: 2.5, attempts: 48200, level: "Dakikalar içinde", levelEn: "Within minutes", color: "text-amber-400" },
  { password: "M3rh4b4!2024", time: 86400, attempts: 2800000000, level: "Günler / Haftalar", levelEn: "Days / Weeks", color: "text-amber-300" },
  { password: "kJ#9xL!mP2$vQ7nR", time: 31536000000, attempts: 9.2e18, level: "Yıllar (teorik)", levelEn: "Years (theoretical)", color: "text-emerald-400" },
];

// ─── App ───
function App() {
  const [boot, setBoot] = useState({ ready: false, error: "", status: "", diagnostics: null, apiBaseUrl: getApiBaseUrl() });
  const [tab, setTab] = useState("dashboard");
  const [logs, setLogs] = useState("");
  const [logOpen, setLogOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [analysisPayload, setAnalysisPayload] = useState(null);
  const [simulationStatus, setSimulationStatus] = useState(null);
  const [currentReport, setCurrentReport] = useState(null);
  const [currentResult, setCurrentResult] = useState(null);
  const [analyzerState, setAnalyzerState] = useState(() => ({ password: "", ...loadSavedSettings(), lastAnalysisResult: null, currentReportId: "" }));
  const [theme, setTheme] = useState(loadTheme);
  const [recentReports, setRecentReports] = useState(loadRecentReports);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const isTauri = useMemo(() => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window, []);
  const lang = analyzerState.language || "tr";
  const t = useCallback((k) => T[lang]?.[k] || T.tr[k] || k, [lang]);

  useEffect(() => { saveSettings(analyzerState); }, [analyzerState]);
  useEffect(() => { applyTheme(theme); saveTheme(theme); }, [theme]);
  // Re-apply theme when OS preference changes (only matters when mode === "system")
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => { if (theme.mode === "system") applyTheme(theme); };
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, [theme.mode]);
  const update = (patch) => setAnalyzerState((s) => ({ ...s, ...patch }));
  const updateTheme = (patch) => setTheme((s) => ({ ...s, ...patch }));
  const resetSettings = () => setAnalyzerState((s) => ({ ...s, ...DEFAULT_ANALYZER_SETTINGS, password: s.password, lastAnalysisResult: s.lastAnalysisResult, currentReportId: s.currentReportId }));

  // Track recent reports
  useEffect(() => {
    if (currentReport?.report_id) {
      setRecentReports((prev) => {
        const filtered = prev.filter((r) => r.id !== currentReport.report_id);
        const entry = {
          id: currentReport.report_id,
          ts: Date.now(),
          risk: currentReport.risk_score?.risk || "unknown",
          score: currentReport.risk_score?.score || 0,
          algorithm: currentReport.algorithm || analyzerState.algorithm,
          length: currentReport.basic_info?.length || 0,
        };
        const next = [entry, ...filtered].slice(0, MAX_RECENT_REPORTS);
        saveRecentReports(next);
        return next;
      });
    }
  }, [currentReport?.report_id]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        if (isTauri) {
          setBoot((s) => ({ ...s, status: t("bootDesc") }));
          const startup = await invoke("start_local_lab");
          configureApi({ apiBaseUrl: startup.backend_url, localToken: startup.local_token });
          setBoot((s) => ({ ...s, apiBaseUrl: startup.backend_url, diagnostics: startup.diagnostics || startup }));
        }
        let lastErr = null;
        for (let i = 0; i < 20; i++) {
          try {
            const health = await healthCheck();
            if (health.api_version !== REQUIRED_BACKEND_API_VERSION) { const e = new Error("Version mismatch"); e.classification = "version_mismatch"; throw e; }
            if (!cancelled) setBoot((s) => ({ ...s, ready: true, error: "" }));
            return;
          } catch (e) { if (e?.classification === "version_mismatch") throw e; lastErr = e; await wait(750); }
        }
        throw lastErr || new Error(t("bootError"));
      } catch (e) {
        if (!cancelled) {
          let diag = e?.diagnostics || null;
          if (isTauri) { try { const s = await invoke("desktop_status"); diag = s?.diagnostics || diag; } catch {} }
          setBoot({ ready: false, error: e?.message || t("bootError"), status: t("bootError"), diagnostics: diag, apiBaseUrl: getApiBaseUrl() });
        }
      }
    })();
    return () => { cancelled = true; };
  }, [isTauri]);

  async function showLogs() { if (!isTauri) return; try { setLogs(await invoke("desktop_logs")); } catch (e) { setLogs(e?.message || ""); } setLogOpen(true); }
  async function openReportsDir() { if (isTauri) await invoke("open_reports_dir"); }

  if (!boot.ready) return <BootScreen boot={boot} t={t} retry={() => window.location.reload()} isTauri={isTauri} />;

  return (
    <div className="app-shell h-full flex flex-col">
      <Header t={t} lang={lang} update={update} showLogs={showLogs} openReportsDir={openReportsDir} reportId={currentReport?.report_id} onGuide={() => setGuideOpen(true)} theme={theme} updateTheme={updateTheme} />
      <TabBar tab={tab} setTab={setTab} t={t} />
      <main className="flex-1 overflow-y-auto" style={{ scrollBehavior: "smooth" }}>
        <div className="app-content">
          {tab === "dashboard" && (
            <DashboardTab
              t={t} lang={lang} setTab={setTab}
              currentReport={currentReport} recentReports={recentReports}
              boot={boot} onGuide={() => setGuideOpen(true)}
            />
          )}
          {tab === "analyze" && (
            <AnalyzeTab
              analyzerState={analyzerState} update={update} t={t} lang={lang}
              analysisPayload={analysisPayload} setAnalysisPayload={setAnalysisPayload}
              simulationStatus={simulationStatus} setSimulationStatus={setSimulationStatus}
              setCurrentReport={setCurrentReport} setCurrentResult={setCurrentResult}
              busy={busy} setBusy={setBusy} error={error} setError={setError}
              setTab={setTab}
            />
          )}
          {tab === "report" && (
            <ReportTab report={currentReport} result={currentResult} status={simulationStatus} error={error} t={t} setTab={setTab} analyzerState={analyzerState} lang={lang} />
          )}
          {tab === "education" && <EducationTab report={currentReport} t={t} lang={lang} />}
          {tab === "settings" && (
            <SettingsTab analysisPayload={analysisPayload} analyzerState={analyzerState} update={update} resetSettings={resetSettings} t={t} theme={theme} updateTheme={updateTheme} />
          )}
        </div>
      </main>
      <AIAssistant report={currentReport} t={t} lang={lang} />
      {logOpen && <LogOverlay logs={logs} onClose={() => setLogOpen(false)} />}
      {guideOpen && <GuideModal t={t} lang={lang} onClose={() => setGuideOpen(false)} />}
    </div>
  );
}

// ─── Boot Screen ───
function BootScreen({ boot, t, retry, isTauri }) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [diagnosticMessage, setDiagnosticMessage] = useState("");
  async function createDiagnosticReport() {
    if (!isTauri) return;
    try {
      const result = await invoke("create_startup_diagnostic");
      setDiagnosticMessage(result?.message || result?.path || "Tanılama raporu oluşturuldu.");
    } catch (error) {
      setDiagnosticMessage(error?.message || "Tanılama raporu oluşturulamadı.");
    }
  }
  return (
    <div className="h-full flex items-center justify-center hero-gradient">
      <div className="glass p-10 text-center max-w-md w-full" style={{ borderRadius: 24, animation: "slideUp 0.5s ease-out" }}>
        <div className="text-4xl font-black mb-4 brand-text">PSL</div>
        <h1 className="text-xl font-bold mb-2">{t("bootTitle")}</h1>
        <p className="text-sm text-[var(--color-text-dim)] mb-6">{t("bootDesc")}</p>
        <p className="text-xs text-[var(--color-muted)] mb-4">{t("localPrivacy")}</p>
        {!boot.error && <div className="flex items-center justify-center gap-3"><span className="w-5 h-5 border-2 border-[var(--color-accent)] border-t-transparent rounded-full animate-spin" /><span className="text-sm text-[var(--color-text-dim)]">{boot.status}</span></div>}
        {boot.error && (
          <div className="text-left mt-4">
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm mb-4">{boot.error}</div>
            <div className="flex gap-2 flex-wrap">
              <button className="btn-primary text-sm" onClick={retry}>{t("retry")}</button>
              <button className="btn-ghost text-sm" onClick={() => setDetailsOpen(!detailsOpen)}>Detaylar</button>
              {isTauri && <button className="btn-ghost text-sm" onClick={createDiagnosticReport}>Tanılama Raporu</button>}
            </div>
            {diagnosticMessage && <p className="mt-3 text-xs text-[var(--color-muted)]">{diagnosticMessage}</p>}
            {detailsOpen && <pre className="mt-4 text-xs text-[var(--color-muted)] bg-black/30 p-3 rounded-lg overflow-auto max-h-40">{JSON.stringify(boot.diagnostics || {}, null, 2)}</pre>}
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Header ───
function Header({ t, lang, update, showLogs, openReportsDir, reportId, onGuide, theme, updateTheme }) {
  const toggleTheme = () => {
    const next = theme.mode === "dark" ? "light" : theme.mode === "light" ? "system" : "dark";
    updateTheme({ mode: next });
  };
  return (
    <header
      className="app-header flex items-center justify-between border-b border-[var(--color-glass-border)]"
    >
      <div className="flex items-center gap-3 min-w-0">
        <span className="text-[1.18rem] font-black brand-text shrink-0">PSL</span>
        <div className="min-w-0">
          <h1 className="text-[0.98rem] font-semibold truncate">{t("title")}</h1>
          <p className="text-[0.72rem] text-[var(--color-muted)] truncate">{t("subtitle")}</p>
        </div>
      </div>
      <div className="flex items-center gap-2 flex-wrap justify-end">
        {reportId && (
          <span className="text-[10px] px-2 py-1 rounded-full bg-[var(--color-accent-soft)] text-[var(--color-accent)] font-mono">
            #{reportId.slice(0, 8)}
          </span>
        )}
        <button
          className="btn-ghost !py-1 !px-2 text-[11px]"
          onClick={toggleTheme}
          title={t("themeMode")}
          aria-label={t("themeMode")}
        >
          {theme.mode === "dark" ? <MoonIcon /> : theme.mode === "light" ? <SunIcon /> : <SystemIcon />}
        </button>
        <select
          data-testid="language-select"
          className="input-field !w-auto !py-1 !px-2 text-xs"
          value={lang}
          onChange={(e) => update({ language: e.target.value })}
          aria-label="Language"
        >
          <option value="tr">TR</option>
          <option value="en">EN</option>
        </select>
        <button className="btn-ghost !py-1 !px-2 text-[11px]" onClick={onGuide} title={t("howToUse")} aria-label={t("howToUse")}>?</button>
        <button className="btn-ghost !py-1 !px-2 text-[11px]" onClick={openReportsDir}>{t("exportFolder")}</button>
      </div>
    </header>
  );
}

// ─── Tab Bar ───
function TabBar({ tab, setTab, t }) {
  const tabs = [
    ["dashboard", t("tabDashboard"), HomeIcon],
    ["analyze", t("tabAnalyze"), AnalyzeIcon],
    ["report", t("tabReport"), ReportIcon],
    ["education", t("tabEducation"), BookIcon],
    ["settings", t("tabSettings"), GearIcon],
  ];
  return (
    <nav
      className="app-tabs flex justify-center gap-1 border-b border-[var(--color-glass-border)] overflow-x-auto"
      role="tablist"
    >
      {tabs.map(([id, label, Icon]) => (
        <button
          key={id}
          onClick={() => setTab(id)}
          role="tab"
          aria-selected={tab === id}
          className={`flex items-center gap-2 px-3 md:px-5 py-2 rounded-lg text-[0.92rem] font-semibold transition-all whitespace-nowrap ${
            tab === id
              ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]"
              : "text-[var(--color-text-dim)] hover:text-[var(--color-text-primary)] hover:bg-[var(--color-glass)]"
          }`}
        >
          <Icon active={tab === id} />{label}
        </button>
      ))}
    </nav>
  );
}

// ─── Guide Modal ───
function GuideModal({ t, lang, onClose }) {
  const steps = t("howToUseSteps");
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="glass modal-content" onClick={(e) => e.stopPropagation()} style={{ animation: "slideUp 0.3s ease-out" }}>
        <button className="absolute top-4 right-4 btn-ghost !p-1" onClick={onClose}><XIcon /></button>
        <h2 className="text-lg font-bold mb-1 text-[var(--color-accent)]">{t("howToUse")}</h2>
        <p className="text-xs text-[var(--color-muted)] mb-5">{lang === "tr" ? "Adim adim kullanim rehberi" : "Step-by-step usage guide"}</p>
        <div className="flex flex-col gap-3">
          {steps.map((step, i) => (
            <div key={i} className="flex items-start gap-3 p-3 rounded-xl bg-[var(--color-glass)]">
              <span className="w-6 h-6 rounded-full bg-[var(--color-accent-soft)] text-[var(--color-accent)] flex items-center justify-center text-xs font-bold flex-shrink-0">{i + 1}</span>
              <span className="text-sm text-[var(--color-text-dim)]">{step}</span>
            </div>
          ))}
        </div>
        <div className="mt-5 p-3 rounded-xl bg-[var(--color-accent-soft)] border border-[var(--color-accent)]/10">
          <p className="text-xs font-bold text-[var(--color-accent)] mb-1">{lang === "tr" ? "Parola Maskeleme" : "Password Masking"}</p>
          <p className="text-xs text-[var(--color-text-dim)]">{t("maskExplanation")}</p>
        </div>
      </div>
    </div>
  );
}

// ─── Tooltip ───
function Tip({ text }) {
  return <span className="tooltip-icon" data-tip={text}>?</span>;
}

// ─── Dashboard Tab ───
function DashboardTab({ t, lang, setTab, currentReport, recentReports, boot, onGuide }) {
  const quickActions = [
    {
      id: "analysis",
      icon: AnalyzeIcon,
      label: lang === "tr" ? "Parola Analizi" : "Password Analysis",
      desc: lang === "tr" ? "Yerel analiz motoruyla risk, entropi ve saldırı yüzeyini ölçün." : "Measure risk, entropy and attack surface with the local engine.",
      onClick: () => setTab("analyze"),
    },
    {
      id: "deep",
      icon: GearIcon,
      label: "Deep Simulation",
      desc: lang === "tr" ? "Derin simülasyon profillerini, bütçeyi ve saldırı modlarını ayarlayın." : "Tune deep simulation profiles, budgets and attack modes.",
      onClick: () => setTab("settings"),
    },
    {
      id: "reports",
      icon: ReportIcon,
      label: "Reports",
      desc: lang === "tr" ? "Son analizin bulgularını, önerilerini ve dışa aktarım seçeneklerini inceleyin." : "Review findings, recommendations and export options.",
      onClick: () => setTab(currentReport ? "report" : "analyze"),
    },
    {
      id: "assistant",
      icon: BotIcon,
      label: "AI Security Assistant",
      desc: lang === "tr" ? "Raporu savunma odaklı ve sade bir dille yorumlayın." : "Interpret reports in plain defensive language.",
      onClick: () => setTab(currentReport ? "report" : "analyze"),
    },
    {
      id: "policy",
      icon: GearIcon,
      label: "Policy Checker",
      desc: lang === "tr" ? "Modern parola politikası profilleriyle sonucu karşılaştırın." : "Compare results against modern password policy profiles.",
      onClick: () => setTab("settings"),
    },
    {
      id: "storage",
      icon: ReportIcon,
      label: "Hash Storage Simulator",
      desc: lang === "tr" ? "Hash algoritması ve saklama tercihinin dayanıklılığa etkisini görün." : "See how hash storage choices affect resistance.",
      onClick: () => setTab(currentReport ? "report" : "analyze"),
    },
    {
      id: "education",
      icon: BookIcon,
      label: "Education Guide",
      desc: lang === "tr" ? "Hash, mask, entropi ve saldırı modellerini etkileşimli örneklerle öğrenin." : "Learn hash, mask, entropy and attack models with interactive examples.",
      onClick: () => setTab("education"),
    },
  ];

  return (
    <div className="dashboard-shell">
      {/* Hero */}
      <section className="glass hero-gradient dashboard-hero overflow-hidden" style={{ animation: "slideUp 0.3s ease-out" }}>
        <div className="dashboard-hero-grid">
          <div className="flex flex-col justify-center gap-4">
            <span className="badge bg-[var(--color-accent-soft)] text-[var(--color-accent)] w-fit">{t("statusReady")}</span>
            <h1 className="dashboard-title font-black" style={{ textWrap: "balance" }}>
              {t("dashHeroTitle")}
            </h1>
            <p className="dashboard-subtitle text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>
              {t("dashHeroSub")}
            </p>
            <div className="flex flex-wrap gap-3 mt-2">
              <button className="btn-primary" style={{ minHeight: 38, paddingInline: "1rem", lineHeight: 1.15 }} onClick={() => setTab("analyze")}>{t("dashStartCta")}</button>
              <button className="btn-ghost" style={{ minHeight: 38, paddingInline: "1rem", lineHeight: 1.15 }} onClick={onGuide}>{t("dashGuideCta")}</button>
            </div>
          </div>
          <div className="glass-sm dashboard-status-panel flex flex-col justify-between gap-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
                  <span className="text-[0.86rem] font-bold">{t("dashSystemStatus")}</span>
                </div>
                <p className="text-[0.78rem] text-[var(--color-muted)] mt-2">
                  {lang === "tr" ? "Yerel oturum hazır. Teknik ayrıntılar arka planda tutulur." : "Local session is ready. Technical details stay in the background."}
                </p>
              </div>
              <span className="badge bg-emerald-500/15 text-emerald-400">Local</span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Metric label="Engine" value={boot?.ready ? t("statusReady") : t("statusOffline")} />
              <Metric label={lang === "tr" ? "Mod" : "Mode"} value="Local" />
              <Metric label={lang === "tr" ? "Dil" : "Lang"} value={lang.toUpperCase()} />
              <Metric label={lang === "tr" ? "Oturum" : "Session"} value={lang === "tr" ? "Güvenli" : "Secure"} />
            </div>
          </div>
        </div>
      </section>

      {/* Quick Actions */}
      <section>
        <h2 className="dashboard-section-title">{t("dashQuickActions")}</h2>
        <div className="dashboard-action-grid">
          {quickActions.map((qa) => (
            <button
              key={qa.id}
              onClick={qa.onClick}
              className="glass-sm card-lift dashboard-card dashboard-action-card text-left flex flex-col gap-3"
              aria-label={qa.label}
            >
              <span className="dashboard-icon bg-[var(--color-accent-soft)] flex items-center justify-center text-[var(--color-accent)]">
                <qa.icon active />
              </span>
              <span className="text-[1rem] font-bold leading-tight">{qa.label}</span>
              <span className="text-[0.82rem] text-[var(--color-text-dim)] leading-relaxed">{qa.desc}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Security Lab Modules */}
      <section>
        <h2 className="dashboard-section-title">{t("dashModules")}</h2>
        <div className="dashboard-module-grid">
          {SECURITY_LAB_FEATURES.map((f) => {
            const targetTab = (f.targetPage === "report" || f.targetPage === "database") ? "report"
              : f.targetPage === "settings" ? "settings"
              : "analyze";
            return (
              <button
                key={f.id}
                onClick={() => setTab(targetTab)}
                className="glass-sm card-lift dashboard-card text-left flex flex-col gap-3 h-full"
              >
                <div className="flex items-start justify-between gap-3">
                  <span className="text-[1rem] font-bold leading-tight" style={{ textWrap: "balance" }}>{f.title}</span>
                  <span className="badge bg-emerald-500/15 text-emerald-400 shrink-0">{f.status}</span>
                </div>
                <p className="text-[0.84rem] text-[var(--color-text-dim)] leading-relaxed flex-1" style={{ textWrap: "pretty" }}>
                  {lang === "en" ? f.descriptionEn : f.description}
                </p>
                <div className="flex flex-wrap gap-1 mt-1">
                  {(f.tags || []).slice(0, 3).map((tag) => (
                    <span key={tag} className="text-[0.7rem] px-2 py-0.5 rounded bg-[var(--color-glass)] border border-[var(--color-glass-border)] text-[var(--color-muted)]">
                      {tag}
                    </span>
                  ))}
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Learning / Education */}
      <section className="glass dashboard-learning flex flex-col md:flex-row gap-4 md:items-center md:justify-between">
        <div className="flex items-start gap-4 min-w-0">
          <span className="dashboard-icon bg-[var(--color-accent-soft)] flex items-center justify-center text-[var(--color-accent)] shrink-0">
            <BookIcon active />
          </span>
          <div className="min-w-0">
            <h3 className="text-[1.05rem] font-bold">{t("dashLearning")}</h3>
            <p className="text-[0.84rem] text-[var(--color-text-dim)] mt-1 leading-relaxed" style={{ textWrap: "pretty" }}>
              {t("dashLearningSub")}
            </p>
          </div>
        </div>
        <button className="btn-primary shrink-0" onClick={() => setTab("education")}>{t("dashLearningCta")}</button>
      </section>

      {/* Recent Reports */}
      <section>
        <h2 className="dashboard-section-title">{t("dashRecentReports")}</h2>
        {recentReports.length === 0 ? (
          <div className="glass dashboard-learning text-center flex flex-col items-center gap-3">
            <span className="dashboard-icon bg-[var(--color-accent-soft)] flex items-center justify-center text-[var(--color-accent)]">
              <ReportIcon active />
            </span>
            <h3 className="text-[1.05rem] font-bold">{t("dashNoReports")}</h3>
            <p className="text-[0.9rem] text-[var(--color-text-dim)] max-w-sm" style={{ textWrap: "pretty" }}>
              {t("dashNoReportsDesc")}
            </p>
            <button className="btn-primary mt-2" onClick={() => setTab("analyze")}>{t("dashStartCta")}</button>
          </div>
        ) : (
          <div className="dashboard-module-grid">
            {recentReports.map((r) => {
              const riskTone = (r.risk || "").toLowerCase();
              const toneCls = ["critical", "high"].includes(riskTone) ? "bg-red-500/15 text-red-400"
                : riskTone === "medium" ? "bg-amber-500/15 text-amber-400"
                : "bg-emerald-500/15 text-emerald-400";
              return (
                <button
                  key={r.id}
                  onClick={() => currentReport?.report_id === r.id ? setTab("report") : setTab("analyze")}
                  className="glass-sm card-lift dashboard-card text-left flex flex-col gap-3"
                  disabled={currentReport?.report_id !== r.id}
                  title={currentReport?.report_id === r.id ? t("dashOpenReport") : ""}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-[var(--color-muted)] font-mono">#{r.id.slice(0, 8)}</span>
                    <span className={`badge ${toneCls}`}>{r.risk}</span>
                  </div>
                  <div className="flex items-baseline gap-2">
                    <span className="text-xl font-black">{r.score}</span>
                    <span className="text-xs text-[var(--color-text-dim)]">/ 100</span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--color-muted)]">
                    <span className="font-mono">{(r.algorithm || "-").toUpperCase()}</span>
                    <span>{relTime(r.ts, lang)}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}

// ─── Analyze Tab ───
function AnalyzeTab({ analyzerState, update, t, lang, analysisPayload, setAnalysisPayload, simulationStatus, setSimulationStatus, setCurrentReport, setCurrentResult, busy, setBusy, error, setError, setTab }) {
  const { password, algorithm, profile, maxAttempts, autoSimulation, autoMask, manualMask, profileWords, hybridRules, onlineSimulation } = analyzerState;
  const [localError, setLocalError] = useState("");
  const [jobId, setJobId] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const pollRef = useRef(null);
  useEffect(() => () => clearInterval(pollRef.current), []);

  async function startFlow() {
    if (!password.trim()) { setLocalError(t("emptyPassword")); return; }
    clearInterval(pollRef.current);
    setLocalError(""); setError(""); setBusy(true);
    setCurrentReport(null); setCurrentResult(null); setSimulationStatus(null);
    try {
      const words = splitWords(profileWords);
      const analysis = await analyzePassword({ input_value: password, input_type: "password", algorithm, simulation_profile: profile, profile_words: words, profile_names: words });
      setAnalysisPayload(analysis);
      update({ lastAnalysisResult: analysis });
      const selectedMode = autoSimulation ? "auto" : firstEnabledAttackMode(analyzerState.attackModes);
      const started = await startSimulation({
        input_value: password, input_type: "password", algorithm,
        analysis: analysis.analysis, simulation_recommendation: analysis.simulation_recommendation,
        simulation_profile: profile, scenario: analyzerState.selectedScenario,
        deep_simulation_enabled: Boolean(autoSimulation && profile.includes("Deep")),
        selected_attack_mode: selectedMode,
        max_attempts: Number(maxAttempts), max_seconds: Number(analyzerState.maxRuntimeSeconds || 30),
        threads: Number(analyzerState.threads || 4), words,
        auto_mask_enabled: autoMask, manual_mask: manualMask,
        progress_every: Number(analyzerState.batchSize || 500),
        rule_config: { capitalize: hybridRules?.capitalize, leetspeak: hybridRules?.leetspeak, append_years: hybridRules?.appendYears, append_numbers: hybridRules?.appendNumbers, append_symbols: hybridRules?.appendSymbols, common_suffixes: hybridRules?.commonSuffixes, max_variants_per_word: Number(hybridRules?.maxVariantsPerWord || 1000) },
        realistic: { rate_limit_per_second: Number(onlineSimulation?.rateLimit || 0), account_lock_after: Number(onlineSimulation?.accountLockAfter || 0), lockout_delay_seconds: Number(onlineSimulation?.lockoutDelay || 0), captcha_every_n_attempts: Number(onlineSimulation?.captchaEvery || 0), captcha_delay_seconds: Number(onlineSimulation?.captchaDelay || 0), attack_surface: profile === "Online Login Simulation" ? "online" : "offline" },
        token_structure_settings: { enabled: Boolean(analyzerState.tokenStructure?.enabled ?? true), max_token_structure_candidates: Number(analyzerState.tokenStructure?.maxCandidates || 50000), max_separator_variants: analyzerState.tokenStructure?.separatorVariants ? 6 : 1, max_case_variants: analyzerState.tokenStructure?.caseVariants ? 4 : 1, max_suffix_variants: analyzerState.tokenStructure?.suffixVariants ? 6 : 1, max_order_variants: analyzerState.tokenStructure?.orderVariants ? 6 : 1, max_year_variants: analyzerState.tokenStructure?.yearVariants ? 8 : 1 },
        semantic_settings: { enabled: Boolean(analyzerState.semanticIntelligence?.enabled ?? true), t9_detection: Boolean(analyzerState.semanticIntelligence?.t9Detection ?? true), abbreviation_detection: Boolean(analyzerState.semanticIntelligence?.abbreviationDetection ?? true), semantic_pattern_attack_enabled: Boolean(analyzerState.semanticIntelligence?.semanticPatternAttack ?? true), max_semantic_candidates: Number(analyzerState.semanticIntelligence?.maxCandidates || 10000), confidence_threshold: Number(analyzerState.semanticIntelligence?.confidenceThreshold || 0.55) },
      });
      if (started.adjustment_notice) setSimulationStatus({ status: "running", stage: "hash_limit_adjusted", tested: 0, max_attempts: Number(started.adjusted_max_attempts || maxAttempts), progress_percent: 0, candidates_per_second: 0, current_candidate_sample: started.adjustment_notice, algorithm_speed_class: started.algorithm_speed_class });
      setJobId(started.job_id);
      pollRef.current = setInterval(async () => {
        try {
          const st = await getSimulationStatus(started.job_id);
          setSimulationStatus(st);
          if (["completed", "failed", "cancelled"].includes(st.status)) {
            clearInterval(pollRef.current); setBusy(false);
            if (st.status === "failed") { setError(st.error || "Simulasyon basarisiz."); return; }
            if (st.report_id) {
              const p = await getReport(st.report_id);
              setCurrentReport(p.report); setCurrentResult(p.result);
              update({ currentReportId: st.report_id }); setTab("report");
            }
          }
        } catch (e) { clearInterval(pollRef.current); setBusy(false); setError(e?.message || "Durum alinamadi."); }
      }, 450);
    } catch (e) { setBusy(false); setLocalError(e?.message || "Analiz baslatilamadi."); }
  }
  async function stopJob() { if (jobId) await cancelSimulation(jobId); }

  const pct = Math.min(Number(simulationStatus?.progress_percent || 0), 100);

  return (
    <div className="flex flex-col items-center gap-[var(--space-dashboard-gap)] w-full">
      {/* MAIN CARD — large, centered, breathing room */}
      <section
        className="glass w-full max-w-[1040px] mx-auto"
        style={{ animation: "slideUp 0.3s ease-out", padding: "clamp(24px, 2.4vw, 56px)" }}
      >
        {/* Title */}
        <div className="text-center mb-10">
          <h2 className="text-[clamp(2rem,2.4vw,3.8rem)] font-black mb-3 brand-text inline-block leading-none">{t("tabAnalyze")}</h2>
          <p className="text-[0.94rem] text-[var(--color-text-dim)] max-w-md mx-auto" style={{ textWrap: "pretty" }}>
            {t("localPrivacy")}
          </p>
        </div>

        {/* Password Input — standard look, generous height */}
        <div className="mb-8">
          <label className="text-xs text-[var(--color-text-dim)] mb-2 flex items-center gap-1 font-semibold uppercase tracking-wider">
            {lang === "tr" ? "Parola" : "Password"}
            <Tip text={lang === "tr" ? "Test edilecek parola. Cihazınızdan dışarı gönderilmez." : "Password to test. Never sent off device."} />
          </label>
          <div className="relative">
            <input
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(e) => update({ password: e.target.value })}
              onKeyDown={(e) => { if (e.key === "Enter" && !busy) startFlow(); }}
              placeholder={t("passwordPlaceholder")}
              autoComplete="off"
              aria-label={t("passwordPlaceholder")}
              className="input-field !pr-14"
              style={{ fontSize: "1rem", padding: "clamp(14px, 1vw, 18px) 20px", borderRadius: 8, minHeight: 56 }}
            />
            <button
              type="button"
              className="absolute right-3 top-1/2 -translate-y-1/2 btn-ghost !py-2 !px-3"
              onClick={() => setShowPassword(!showPassword)}
              aria-label={showPassword ? t("hidePassword") : t("showPassword")}
              title={showPassword ? t("hidePassword") : t("showPassword")}
            >
              {showPassword ? <EyeOffIcon /> : <EyeIcon />}
            </button>
          </div>
        </div>

        {/* Algorithm + Profile */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 mb-6">
          <div>
            <label className="text-xs text-[var(--color-text-dim)] mb-2 flex items-center gap-1 font-semibold uppercase tracking-wider">
              {t("hashAlgorithm")} <Tip text={lang === "tr" ? "Parolanın saklanma biçimine etki eder" : "Affects how the password is stored"} />
            </label>
            <select className="input-field !py-3" value={algorithm} onChange={(e) => update({ algorithm: e.target.value })}>
              {["sha256", "sha1", "md5", "bcrypt", "scrypt", "argon2"].map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
          <div>
            <label className="text-xs text-[var(--color-text-dim)] mb-2 flex items-center gap-1 font-semibold uppercase tracking-wider">
              {t("simulationProfile")} <Tip text={lang === "tr" ? "Simülasyon derinliği ve bütçesini belirler" : "Sets simulation depth and budget"} />
            </label>
            <select className="input-field !py-3" value={profile} onChange={(e) => update({ profile: e.target.value, maxAttempts: PROFILE_LIMITS[e.target.value] || 1000000 })}>
              {PROFILES.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </div>
        </div>

        {/* Slow hash warning */}
        {["bcrypt", "scrypt", "argon2"].includes(algorithm) && profile !== "Safe Sample + Estimate" && (
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-xs flex items-center justify-between gap-3 mb-6">
            <span>{lang === "tr" ? "Bu algoritma kasıtlı yavaş tasarlanmıştır. Önerilen mod: Safe Sample + Estimate" : "This algorithm is intentionally slow. Recommended: Safe Sample + Estimate"}</span>
            <button className="btn-ghost !py-1 !px-3 text-xs whitespace-nowrap" onClick={() => update({ profile: "Safe Sample + Estimate", maxAttempts: PROFILE_LIMITS["Safe Sample + Estimate"] })}>{lang === "tr" ? "Değiştir" : "Switch"}</button>
          </div>
        )}

        {/* Profile Words */}
        <div className="mb-8">
          <label className="text-xs text-[var(--color-text-dim)] mb-2 flex items-center gap-1 font-semibold uppercase tracking-wider">
            {t("profileWords")} <Tip text={lang === "tr" ? "Sözlük saldırısında kullanılacak anahtar kelimeler (virgülle ayırın)" : "Keywords for dictionary attack (comma-separated)"} />
          </label>
          <input className="input-field !py-3" value={profileWords} onChange={(e) => update({ profileWords: e.target.value })} placeholder={lang === "tr" ? "isim, kelime, yıl" : "name, word, year"} />
        </div>

        {/* Error */}
        {localError && <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm mb-6">{localError}</div>}

        {/* Action — large CTA */}
        <div className="flex gap-3">
          <button
            className="btn-primary flex-1"
            disabled={busy}
            onClick={startFlow}
            style={{ fontSize: "0.95rem", padding: "0.95rem 1.4rem", borderRadius: 8 }}
          >
            {busy ? <><span className="w-4 h-4 border-2 border-[var(--color-accent-fg)] border-t-transparent rounded-full animate-spin inline-block mr-2" />{t("running")}</> : t("startAnalysis")}
          </button>
          <button
            className="btn-ghost"
            disabled={!busy}
            onClick={stopJob}
            style={{ padding: "0.95rem 1.4rem", borderRadius: 8 }}
          >
            {t("stop")}
          </button>
        </div>
      </section>

      {/* ADVANCED SETTINGS — separate card, with breathing room above */}
      <section className="glass w-full max-w-[1040px] mx-auto" style={{ padding: "clamp(18px, 1.6vw, 36px)" }}>
        <details className="group">
          <summary className="text-sm font-bold cursor-pointer text-[var(--color-text-dim)] hover:text-[var(--color-text-primary)] flex items-center justify-between list-none">
            <span className="flex items-center gap-2">
              <GearIcon />
              {t("advancedSettings")}
            </span>
            <span className="text-xs text-[var(--color-muted)] group-open:rotate-180 transition-transform">▼</span>
          </summary>
          <div className="mt-5 flex flex-col gap-5">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={autoMask} onChange={(e) => update({ autoMask: e.target.checked })} className="accent-[var(--color-accent)]" />
              <span>Auto Mask</span>
              <Tip text={lang === "tr" ? "Parola yapısından otomatik mask çıkarır" : "Auto-generates mask from password structure"} />
            </label>
            <div>
              <label className="text-xs text-[var(--color-text-dim)] mb-2 block font-semibold uppercase tracking-wider">{lang === "tr" ? "Manuel mask" : "Manual mask"}</label>
              <input className="input-field !py-3" disabled={autoMask} value={manualMask} onChange={(e) => update({ manualMask: e.target.value })} placeholder="?u?l?l?l?d?d" />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="text-xs text-[var(--color-text-dim)] mb-2 block font-semibold uppercase tracking-wider">{t("maxAttempts")}</label>
                <input className="input-field !py-3" type="number" min="1" value={maxAttempts} onChange={(e) => update({ maxAttempts: e.target.value })} />
              </div>
              <div>
                <label className="text-xs text-[var(--color-text-dim)] mb-2 block font-semibold uppercase tracking-wider">{lang === "tr" ? "Maks. süre (sn)" : "Max seconds"}</label>
                <input className="input-field !py-3" type="number" min="1" value={analyzerState.maxRuntimeSeconds} onChange={(e) => update({ maxRuntimeSeconds: e.target.value })} />
              </div>
            </div>
          </div>
        </details>
      </section>

      {/* Live Simulation + Quick Analysis side by side */}
      {(simulationStatus || analysisPayload) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 w-full max-w-[1200px]">
          {/* Live Progress */}
          <div className="glass p-5" style={{ animation: "slideUp 0.4s ease-out" }}>
            <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Canli Simulasyon" : "Live Simulation"}</h3>
            {!simulationStatus && <p className="text-xs text-[var(--color-muted)]">{lang === "tr" ? "Analiz baslatildiginda simulasyon ilerleme durumu burada gorunur." : "Simulation progress will appear here when analysis starts."}</p>}
            {simulationStatus && (
              <div className="flex flex-col gap-3">
                <div className="flex justify-between text-xs"><span className="font-medium">{simulationStatus.stage}</span><span className="text-[var(--color-accent)]">{pct.toFixed(1)}%</span></div>
                <div className="progress-track"><div className="progress-fill" style={{ width: `${pct}%` }} /></div>
                <div className="grid grid-cols-2 gap-3">
                  <Metric label={lang === "tr" ? "Denenen" : "Tested"} value={fmtNum(simulationStatus.tested)} />
                  <Metric label="Limit" value={fmtNum(simulationStatus.max_attempts)} />
                  <Metric label={lang === "tr" ? "Hiz" : "Speed"} value={`${fmtNum(Math.round(simulationStatus.candidates_per_second || 0))}/sn`} />
                  <Metric label={lang === "tr" ? "Durum" : "Status"} value={simulationStatus.status} />
                </div>
              </div>
            )}
          </div>

          {/* Quick Analysis Preview */}
          {analysisPayload?.analysis && (
            <div className="glass p-5" style={{ animation: "slideUp 0.5s ease-out" }}>
              <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Hizli Analiz" : "Quick Analysis"}</h3>
              <div className="grid grid-cols-2 gap-3">
                <Metric label="Skor" value={`${analysisPayload.analysis.score || 0}/100`} />
                <Metric label="Pattern" value={analysisPayload.analysis.pattern || "-"} />
                <Metric label="Entropy" value={`${analysisPayload.analysis.entropy_bits || 0} bit`} />
                <Metric label="Risk" value={analysisPayload.analysis.risk || "-"} />
                <Metric label="Keyspace" value={fmtCompact(analysisPayload.analysis.estimated_keyspace || 0)} />
                <Metric label="Auto Mask" value={analysisPayload.analysis.auto_mask || "-"} />
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Report Tab ───
function ReportTab({ report, result, status, error, t, setTab, analyzerState, lang }) {
  const [exportFormat, setExportFormat] = useState("json");
  const [reportType, setReportType] = useState(analyzerState?.exportTechnicalDetails ? "technical" : "basic");
  const [exporting, setExporting] = useState(false);
  const [exportMsg, setExportMsg] = useState("");
  const [exportErr, setExportErr] = useState("");

  if (error) return <GlassCard><h2 className="text-lg font-bold text-red-400 mb-2">{lang === "tr" ? "Hata" : "Error"}</h2><p className="text-sm text-red-300">{error}</p></GlassCard>;
  if (!report) return (
    <div className="flex flex-col items-center justify-center py-24 text-center" style={{ animation: "fadeIn 0.3s ease-out" }}>
      <div className="w-16 h-16 rounded-2xl bg-[var(--color-accent-soft)] flex items-center justify-center mb-4"><ReportIcon active /></div>
      <h2 className="text-xl font-bold mb-2">{t("noReport")}</h2>
      <p className="text-sm text-[var(--color-muted)] mb-6">{t("noReportDesc")}</p>
      <button className="btn-primary" onClick={() => setTab("analyze")}>{t("goAnalysis")}</button>
    </div>
  );

  const verdict = report.security_verdict || {};
  const riskColor = (report.risk_score?.risk || "").toLowerCase() === "high" ? "text-red-400 border-red-500/30 bg-red-500/5" : (report.risk_score?.risk || "").toLowerCase() === "medium" ? "text-amber-400 border-amber-500/30 bg-amber-500/5" : "text-emerald-400 border-emerald-500/30 bg-emerald-500/5";

  async function handleExport() {
    setExportErr(""); setExportMsg(""); setExporting(true);
    try { const p = await downloadReport(report.report_id, exportFormat, reportType); setExportMsg(p?.message || "Hazir."); } catch (e) { setExportErr(e?.message || "Hata."); } finally { setExporting(false); }
  }

  return (
    <div className="flex flex-col gap-6" style={{ animation: "fadeIn 0.3s ease-out" }}>
      {/* Verdict */}
      <div className={`glass border ${riskColor}`} style={{ padding: "var(--space-card)" }}>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <p className="text-xs uppercase tracking-wider mb-1 opacity-60">{lang === "tr" ? "Guvenlik Degerlendirmesi" : "Security Assessment"}</p>
            <h2 className="text-[clamp(1.1rem,0.7vw+0.95rem,1.65rem)] font-bold">{verdict.label} — {verdict.risk}</h2>
            <p className="text-[0.92rem] mt-1 opacity-80">{verdict.summary}</p>
          </div>
          <button className="btn-ghost" onClick={() => setTab("analyze")}>{t("newAnalysis")}</button>
        </div>
      </div>

      {/* Key Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <MetricCard title="CPU Crack" value={report.crack_time?.cpu || "-"} sub={lang === "tr" ? "teorik" : "theoretical"} />
        <MetricCard title="GPU Crack" value={report.crack_time?.gpu || "-"} sub="offline" />
        <MetricCard title="Risk" value={`${report.risk_score?.score || 0}/100`} sub={report.risk_score?.risk || ""} tone={riskTone(report.risk_score?.risk)} />
        <MetricCard title="Entropy" value={`${report.entropy?.bits || 0} bit`} sub={report.entropy?.level || ""} />
        <MetricCard title="Coverage" value={`${Number(report.coverage?.coverage_percent || 0).toFixed(6)}%`} sub={lang === "tr" ? "arama kapsami" : "search coverage"} />
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <MetricCard title="Auto Mask" value={report.auto_mask?.mask || report.pattern_analysis?.auto_mask || "-"} sub={`${fmtCompact(report.auto_mask?.keyspace || 0)}`} />
        <MetricCard title="Live Attempts" value={fmtNum(report.live_attempts_tested || 0)} />
        <MetricCard title="Keyspace" value={fmtCompact(report.theoretical_keyspace || 0)} sub={report.algorithm_speed_class || ""} />
        <MetricCard title="Attack Mode" value={report.selected_attack_strategy?.mode || result?.attack_type || "-"} sub={report.selected_attack_strategy?.profile || ""} />
      </div>

      <FeatureResultsSection report={report} />
      <SemanticSection report={report} />
      <TokenStructureSection report={report} />

      <GlassCard>
        <h3 className="text-sm font-bold mb-4">Risk / Entropy</h3>
        <RiskBars score={report.risk_score?.score || 0} entropy={report.entropy?.bits || 0} />
      </GlassCard>

      <LiveSampleSection sample={report.live_sample_simulation || {}} performance={report.simulation_performance || {}} lang={lang} />

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Teorik Dayaniklilik" : "Theoretical Resistance"}</h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-3">
          <Metric label="Keyspace" value={fmtCompact(report.theoretical_resistance?.estimated_keyspace || report.theoretical_keyspace || 0)} />
          <Metric label={lang === "tr" ? "Algoritma" : "Algorithm"} value={(report.theoretical_resistance?.selected_algorithm?.algorithm || result?.algorithm || "-").toUpperCase()} />
          <Metric label="CPU" value={report.theoretical_resistance?.selected_algorithm?.human_readable_cpu_time || report.estimated_cpu_time || "-"} />
          <Metric label="GPU" value={report.theoretical_resistance?.selected_algorithm?.human_readable_gpu_time || report.estimated_gpu_time || "-"} />
        </div>
      </GlassCard>

      <HashComparisonSection comparison={report.hash_algorithm_comparison || []} />
      <BlocklistSection intelligence={report.blocklist_intelligence || {}} lang={lang} />

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Arama Kapsami" : "Search Coverage"}</h3>
        <CoverageBar coverage={report.coverage || {}} />
      </GlassCard>

      <AttackTimeline stages={report.attack_chain_timeline || []} lang={lang} />

      <GlassCard>
        <h3 className="text-sm font-bold mb-2">{lang === "tr" ? "Neden kirildi / kirilamadi?" : "Why found / not found?"}</h3>
        <p className="text-sm text-[var(--color-text-dim)]">{report.why_found_or_not_found}</p>
      </GlassCard>

      <ResultExplanation explanation={report.result_explanation || {}} />

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Aday Ornekleri" : "Candidate Examples"}</h3>
        <div className="flex flex-wrap gap-2">
          {(report.candidate_examples || []).slice(0, 12).map((c, i) => <span key={`${c}-${i}`} className="text-xs px-2 py-1 rounded-lg bg-[var(--color-glass)] border border-[var(--color-glass-border)] font-mono">{c}</span>)}
          {!(report.candidate_examples || []).length && <span className="text-xs text-[var(--color-muted)]">{lang === "tr" ? "Ornek yok" : "No examples"}</span>}
        </div>
      </GlassCard>

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">Policy Checker</h3>
        <PolicyGrid policy={report.policy_check || report.policy || {}} />
      </GlassCard>

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Oneriler" : "Recommendations"}</h3>
        <ul className="space-y-1">{(report.recommendations || []).map((r) => <li key={r} className="text-sm text-[var(--color-text-dim)] pl-3 border-l-2 border-[var(--color-accent)]">{r}</li>)}</ul>
      </GlassCard>

      <GlassCard>
        <h3 className="text-sm font-bold mb-3">{t("exportReport")}</h3>
        <div className="flex items-center gap-3 flex-wrap">
          <select className="input-field !w-24" value={exportFormat} onChange={(e) => setExportFormat(e.target.value)}>{["json", "html", "txt", "pdf"].map((f) => <option key={f}>{f}</option>)}</select>
          <select className="input-field !w-40" value={reportType} onChange={(e) => setReportType(e.target.value)}>
            <option value="basic">Basic</option><option value="technical">Technical</option><option value="instructor">Instructor</option>
          </select>
          <button className="btn-primary text-sm" disabled={exporting} onClick={handleExport}>{exporting ? t("preparing") : t("exportAction")}</button>
        </div>
        {exportErr && <p className="text-xs text-red-400 mt-2">{exportErr}</p>}
        {exportMsg && <p className="text-xs text-emerald-400 mt-2">{exportMsg}</p>}
      </GlassCard>

      <details className="glass p-4">
        <summary className="text-sm font-medium cursor-pointer text-[var(--color-text-dim)]">Teknik JSON</summary>
        <pre className="mt-3 text-xs text-[var(--color-muted)] bg-black/30 p-3 rounded-lg overflow-auto max-h-80">{JSON.stringify({ report, result, status }, null, 2)}</pre>
      </details>
    </div>
  );
}

// ─── Feature Results Section ───
function FeatureResultsSection({ report }) {
  const f = report?.feature_results || {};
  const items = [
    ["Pattern Intelligence", f.pattern_intelligence?.summary_tr, f.pattern_intelligence?.structure_mask, (f.pattern_intelligence?.signals || []).map((s) => s.label)],
    ["Anlamsal Analiz", (f.semantic_password_intelligence || report?.semantic_password_intelligence || {}).summary_tr, (f.semantic_password_intelligence || report?.semantic_password_intelligence || {}).semantic_risk, ((f.semantic_password_intelligence || report?.semantic_password_intelligence || {}).signals || []).map((s) => s.type)],
    ["Human Behavior", (f.human_behavior_analysis || {}).likely_reason_tr, (f.human_behavior_analysis || {}).behavior_tags?.join(", "), (f.human_behavior_analysis || {}).behavior_tags || []],
    ["Hash Strength", (f.hash_strength_simulator || {}).summary_tr, (f.hash_strength_simulator || {}).selected_algorithm, ((f.hash_strength_simulator || {}).comparison || []).slice(0, 3).map((r) => r.algorithm)],
    ["GPU Benchmark", (f.gpu_benchmark_simulator || {}).note_tr, (f.gpu_benchmark_simulator || {}).hardware_profile, [(f.gpu_benchmark_simulator || {}).mode || "estimate"]],
    ["Dataset Intelligence", (f.dataset_intelligence || {}).summary_tr, (f.dataset_intelligence || {}).privacy_mode, (f.dataset_intelligence || {}).sources_used || []],
  ];
  return (
    <GlassCard>
      <p className="text-xs uppercase tracking-wider text-[var(--color-accent)] mb-1">Security Lab Features</p>
      <h3 className="text-sm font-bold mb-4">{report ? "Modul Sonuclari" : "Module Results"}</h3>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {items.map(([title, summary, meta, chips]) => (
          <div key={title} className="glass-sm p-4 flex flex-col gap-2">
            <h4 className="text-xs font-bold">{title}</h4>
            <p className="text-xs text-[var(--color-text-dim)] flex-1">{summary || "—"}</p>
            {meta && <span className="text-xs text-[var(--color-muted)] font-mono">{meta}</span>}
            <div className="flex flex-wrap gap-1">{(chips || []).slice(0, 4).map((c) => <span key={`${title}-${c}`} className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--color-glass)] border border-[var(--color-glass-border)]">{c}</span>)}</div>
          </div>
        ))}
      </div>
    </GlassCard>
  );
}

function SemanticSection({ report }) {
  const s = report?.semantic_password_intelligence || {};
  const a = report?.semantic_pattern_attack_result || {};
  return (
    <GlassCard>
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-bold">Anlamsal Parola Analizi</h3>
        <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${s.semantic_risk === "high" ? "bg-red-500/15 text-red-400" : s.semantic_risk === "medium" ? "bg-amber-500/15 text-amber-400" : "bg-emerald-500/15 text-emerald-400"}`}>{s.semantic_risk || "low"}</span>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-3">
        <Metric label="T9 mapping" value={s.t9_mapping_detected ? "detected" : "none"} />
        <Metric label="Abbreviation" value={s.abbreviation_detected ? "detected" : "none"} />
        <Metric label="Semantic tested" value={fmtNum(a.tested || 0)} />
        <Metric label="Human meaning" value={s.human_meaning_detected ? "possible" : "low"} />
      </div>
      <p className="text-xs text-[var(--color-text-dim)]">{s.summary_tr || "—"}</p>
    </GlassCard>
  );
}

function TokenStructureSection({ report }) {
  const tok = report?.token_structure_analysis || {};
  const a = report?.token_structure_attack_result || {};
  return (
    <GlassCard>
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-bold">Token Structure</h3>
        <span className="text-xs px-2 py-0.5 rounded-full bg-[var(--color-glass)] border border-[var(--color-glass-border)] font-mono">{tok.semantic_structure || "-"}</span>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-3">
        <Metric label="Structure" value={tok.semantic_structure || "-"} />
        <Metric label="Char mask" value={tok.character_mask || "-"} />
        <Metric label="Token count" value={tok.tokens_detected || 0} />
        <Metric label="Stage tested" value={fmtNum(a.tested || 0)} />
      </div>
      <div className="flex flex-wrap gap-2">{(tok.tokens || []).map((tk) => <span key={`${tk.position}-${tk.value_masked}`} className="text-xs px-2 py-0.5 rounded bg-[var(--color-glass)] border border-[var(--color-glass-border)] font-mono">{tk.value_masked} / {tk.type}</span>)}</div>
    </GlassCard>
  );
}

function LiveSampleSection({ sample = {}, performance = {}, lang = "tr" }) {
  const tested = sample.tested_attempts ?? performance.live_attempts_tested ?? 0;
  const limit = sample.effective_attempt_limit ?? performance.effective_live_attempts ?? 0;
  const found = sample.found ? (lang === "tr" ? "Bulundu" : "Found") : sample.status === "not_started" ? (lang === "tr" ? "Baslatilmadi" : "Not started") : (lang === "tr" ? "Bulunamadi" : "Not found");
  return (
    <GlassCard>
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-bold">{lang === "tr" ? "Canli Ornek Simulasyon" : "Live Sample Simulation"}</h3>
        <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${sample.found ? "bg-emerald-500/15 text-emerald-400" : "bg-[var(--color-glass)] text-[var(--color-text-dim)]"}`}>{found}</span>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        <Metric label={lang === "tr" ? "Denenen" : "Tested"} value={fmtNum(tested)} />
        <Metric label="Limit" value={fmtNum(limit)} />
        <Metric label={lang === "tr" ? "Hiz" : "Speed"} value={`${fmtNum(Math.round(sample.speed_per_second || 0))}/sn`} />
        <Metric label={lang === "tr" ? "Sure" : "Duration"} value={`${Number(sample.duration_seconds || 0).toFixed(2)} sn`} />
        <Metric label={lang === "tr" ? "Asama" : "Stage"} value={sample.found_stage || performance.stop_reason || "-"} />
        <Metric label={lang === "tr" ? "Durum" : "Status"} value={sample.status || "not_started"} />
      </div>
    </GlassCard>
  );
}

function HashComparisonSection({ comparison }) {
  if (!comparison.length) return null;
  return (
    <GlassCard>
      <h3 className="text-sm font-bold mb-3">Hash Algoritmasi Karsilastirmasi</h3>
      <div className="flex flex-col gap-2">
        {comparison.map((item) => (
          <div key={item.algorithm} className="flex items-center gap-4 p-3 rounded-xl bg-[var(--color-glass)] border border-[var(--color-glass-border)]">
            <div className="w-20"><span className="text-xs font-bold font-mono">{item.algorithm}</span><br /><span className="text-[10px] text-[var(--color-muted)]">{item.type === "slow_password_hash" ? "yavas" : "hizli"}</span></div>
            <div className="flex-1 grid grid-cols-2 gap-2 text-xs">
              <span>CPU: {item.estimated_cpu_crack_time || item.cpu_time || "-"}</span>
              <span>GPU: {item.estimated_gpu_crack_time || item.gpu_time || "-"}</span>
            </div>
            <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${item.risk === "critical" || item.risk === "high" ? "bg-red-500/15 text-red-400" : item.risk === "medium" ? "bg-amber-500/15 text-amber-400" : "bg-emerald-500/15 text-emerald-400"}`}>{item.risk_badge || item.risk}</span>
          </div>
        ))}
      </div>
    </GlassCard>
  );
}

function BlocklistSection({ intelligence, lang = "tr" }) {
  const compromised = Boolean(intelligence?.compromised);
  return (
    <GlassCard className={compromised ? "!border-red-500/30" : ""}>
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-bold">{lang === "tr" ? "Blocklist Kontrolu" : "Blocklist Check"}</h3>
        <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${compromised ? "bg-red-500/15 text-red-400" : "bg-emerald-500/15 text-emerald-400"}`}>{compromised ? (lang === "tr" ? "BULUNDU" : "FOUND") : (lang === "tr" ? "BULUNAMADI" : "NOT FOUND")}</span>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <Metric label={lang === "tr" ? "Kaynaklar" : "Sources"} value={(intelligence.sources_used || []).join(", ") || "-"} />
        <Metric label={lang === "tr" ? "Gizlilik" : "Privacy"} value={intelligence.privacy_mode || "local_only"} />
      </div>
      {(intelligence.messages || []).map((m, i) => <p key={i} className="text-xs text-[var(--color-text-dim)] mt-2">{m}</p>)}
    </GlassCard>
  );
}

function CoverageBar({ coverage }) {
  const pct = Math.min(Number(coverage.coverage_percent || 0), 100);
  return (
    <div>
      <div className="flex justify-between text-xs mb-2">
        <span className="text-[var(--color-text-dim)]">{coverage.tested_vs_total || `${fmtNum(coverage.tested || 0)} / ${fmtCompact(coverage.theoretical_keyspace || 0)}`}</span>
        <span className="font-semibold text-[var(--color-accent)]">{pct.toFixed(6)}%</span>
      </div>
      <div className="progress-track"><div className="progress-fill" style={{ width: `${Math.max(pct, 0.5)}%` }} /></div>
    </div>
  );
}

function AttackTimeline({ stages, lang = "tr" }) {
  if (!stages.length) return null;
  return (
    <GlassCard>
      <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Saldiri Zinciri" : "Attack Chain"}</h3>
      <div className="flex flex-col gap-2">
        {stages.map((s, i) => (
          <div key={`${s.name}-${i}`} className="flex items-center gap-3 text-xs p-2 rounded-lg bg-[var(--color-glass)]">
            <span className={`w-2 h-2 rounded-full flex-shrink-0 ${s.found ? "bg-emerald-400" : "bg-[var(--color-muted)]"}`} />
            <span className="font-medium flex-1 font-mono">{s.name}</span>
            <span className="text-[var(--color-muted)]">{fmtNum(s.tested || 0)}</span>
            <span className="text-[var(--color-muted)]">{Number(s.elapsed_time || 0).toFixed(2)}s</span>
          </div>
        ))}
      </div>
    </GlassCard>
  );
}

function ResultExplanation({ explanation }) {
  if (!explanation || (!explanation.summary && !explanation.why)) return null;
  return (
    <GlassCard>
      <h3 className="text-sm font-bold mb-2">Sonuc Yorumu</h3>
      <p className="text-sm text-[var(--color-text-dim)]">{explanation.summary || explanation.why || ""}</p>
      {explanation.details && <p className="text-xs text-[var(--color-muted)] mt-2">{explanation.details}</p>}
    </GlassCard>
  );
}

function PolicyGrid({ policy }) {
  const checks = policy.checks || {};
  return (
    <div>
      <div className="flex items-center gap-2 mb-3">
        <span className={`text-xs font-bold px-2 py-0.5 rounded-full ${policy.overall === "PASS" ? "bg-emerald-500/15 text-emerald-400" : "bg-red-500/15 text-red-400"}`}>{policy.overall || "—"}</span>
        {policy.explanation && <span className="text-xs text-[var(--color-muted)]">{policy.explanation}</span>}
      </div>
      <div className="grid grid-cols-3 sm:grid-cols-5 gap-2">
        {Object.entries(checks).map(([k, v]) => (
          <div key={k} className="flex items-center gap-1 text-xs">
            <span className={`w-2 h-2 rounded-full ${v ? "bg-emerald-400" : "bg-red-400"}`} />
            <span className="text-[var(--color-text-dim)]">{k}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Education Tab ───
function EducationTab({ report, t, lang }) {
  const [terms, setTerms] = useState([]);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [selected, setSelected] = useState(null);
  const [eduTab, setEduTab] = useState("guide");

  useEffect(() => {
    let c = false;
    getGlossary({ q: query, category })
      .then((d) => {
        if (c) return;
        // Fall back to built-in glossary if backend returns empty
        if (!Array.isArray(d) || d.length === 0) {
          setTerms(filterBuiltinGlossary(query, category));
        } else {
          setTerms(d);
        }
      })
      .catch(() => { if (!c) setTerms(filterBuiltinGlossary(query, category)); });
    return () => { c = true; };
  }, [query, category]);

  const cats = [...new Set(terms.map((t) => t.category).filter(Boolean))].slice(0, 12);

  const subTabs = [
    ["guide",       lang === "tr" ? "Rehber" : "Guide"],
    ["fundamentals",lang === "tr" ? "Temeller" : "Fundamentals"],
    ["hashes",      lang === "tr" ? "Hash Yapıları" : "Hash Structures"],
    ["attacks",     lang === "tr" ? "Saldırı Türleri" : "Attack Types"],
    ["defenses",    lang === "tr" ? "Savunma" : "Defenses"],
    ["demo",        lang === "tr" ? "Kırma Simülasyonu" : "Crack Demo"],
    ["breaches",    lang === "tr" ? "Gerçek Vakalar" : "Real Breaches"],
    ["glossary",    lang === "tr" ? "Kavramlar" : "Glossary"],
  ];

  return (
    <div className="flex flex-col gap-6" style={{ animation: "fadeIn 0.3s ease-out" }}>
      {/* Hero */}
      <section className="glass hero-gradient" style={{ padding: "var(--space-section)" }}>
        <span className="badge bg-[var(--color-accent-soft)] text-[var(--color-accent)] mb-2 inline-flex">
          {lang === "tr" ? "8 BÖLÜM" : "8 SECTIONS"}
        </span>
        <h1 className="text-2xl md:text-3xl font-black mb-2" style={{ textWrap: "balance" }}>
          {lang === "tr" ? "Parola Güvenliği Eğitim Merkezi" : "Password Security Learning Center"}
        </h1>
        <p className="text-sm text-[var(--color-text-dim)] max-w-2xl" style={{ textWrap: "pretty" }}>
          {lang === "tr"
            ? "Temellerden gerçek dünya vakalarına, hash yapılarından savunma tekniklerine kadar parola güvenliğinin tüm boyutlarını öğrenin. Her bölüm kendi başına okunabilir; sırayla takip etmek tutarlı bir bağlam oluşturur."
            : "Learn every dimension of password security — from fundamentals to real breaches, hash structures to defense techniques. Each section is standalone but reading in order builds coherent context."}
        </p>
      </section>

      {/* Sub tabs */}
      <div className="flex gap-2 flex-wrap">
        {subTabs.map(([id, label]) => (
          <button key={id} onClick={() => setEduTab(id)} className={`text-xs px-4 py-2 rounded-xl font-medium transition whitespace-nowrap ${eduTab === id ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]" : "bg-[var(--color-glass)] text-[var(--color-text-dim)] hover:text-[var(--color-text-primary)]"}`}>{label}</button>
        ))}
      </div>

      {/* Guide */}
      {eduTab === "guide" && (
        <>
          <GlassCard>
            <h2 className="text-lg font-bold mb-4 text-[var(--color-accent)]">{t("howToUse")}</h2>
            <div className="flex flex-col gap-3">
              {t("howToUseSteps").map((step, i) => (
                <div key={i} className="flex items-start gap-3">
                  <span className="w-7 h-7 rounded-full bg-[var(--color-accent-soft)] text-[var(--color-accent)] flex items-center justify-center text-xs font-bold flex-shrink-0">{i + 1}</span>
                  <span className="text-sm text-[var(--color-text-dim)] pt-1">{step}</span>
                </div>
              ))}
            </div>
          </GlassCard>
          <GlassCard>
            <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Dersler" : "Lessons"}</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {[
                [lang === "tr" ? "Parola neden kolay tahmin edilir?" : "Why are passwords easy to guess?", lang === "tr" ? "İnsanlar isim, yıl, 123 ve sembol ekleme gibi kalıplar kullanır." : "Humans use patterns like names, years, 123 and symbol appending."],
                [lang === "tr" ? "Hash ve şifreleme farkı" : "Hash vs encryption", lang === "tr" ? "Hash tek yönlü özet üretir; şifreleme geri çözülebilir." : "Hash produces one-way digest; encryption is reversible."],
                [lang === "tr" ? "Hızlı vs yavaş hash" : "Fast vs slow hash", lang === "tr" ? "MD5/SHA hızlıdır; bcrypt/scrypt/argon2 her denemeyi pahalı yapar." : "MD5/SHA are fast; bcrypt/scrypt/argon2 make each attempt expensive."],
                [lang === "tr" ? "Mask attack nedir?" : "What is a mask attack?", lang === "tr" ? "Mask karakter yapısını temsil eder: ?u büyük, ?l küçük, ?d rakam, ?s sembol." : "Mask represents character structure: ?u upper, ?l lower, ?d digit, ?s symbol."],
                [lang === "tr" ? "\"Bulunamadı\" ne demek?" : "What does 'not found' mean?", lang === "tr" ? "Sadece deneme bütçesinde eşleşme olmadığını gösterir; parola kesin güvenli demek değildir." : "Only means no match within the attempt budget. Does not mean the password is definitely safe."],
              ].map(([title, body]) => (
                <div key={title} className="glass-sm p-4"><h4 className="text-xs font-bold mb-1">{title}</h4><p className="text-xs text-[var(--color-text-dim)]">{body}</p></div>
              ))}
            </div>
          </GlassCard>
          <MiniDemo lang={lang} />
        </>
      )}

      {/* Fundamentals */}
      {eduTab === "fundamentals" && <FundamentalsSection lang={lang} />}

      {/* Hash Structures Guide */}
      {eduTab === "hashes" && <HashGuide lang={lang} />}

      {/* Attack Techniques */}
      {eduTab === "attacks" && <AttackTechniquesSection lang={lang} />}

      {/* Defense Techniques */}
      {eduTab === "defenses" && <DefensesSection lang={lang} />}

      {/* Crack Demo */}
      {eduTab === "demo" && <CrackDemo lang={lang} />}

      {/* Real Breaches */}
      {eduTab === "breaches" && <BreachesSection lang={lang} />}

      {/* Glossary */}
      {eduTab === "glossary" && (
        <>
          <GlassCard>
            <div className="flex items-center justify-between flex-wrap gap-4">
              <h2 className="text-lg font-bold">{lang === "tr" ? "Kavram Sozlugu" : "Glossary"}</h2>
              <input className="input-field !w-60" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("searchTerm")} />
            </div>
            <div className="flex flex-wrap gap-2 mt-3">
              <button className={`text-xs px-3 py-1 rounded-full transition ${!category ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]" : "bg-[var(--color-glass)] text-[var(--color-text-dim)]"}`} onClick={() => setCategory("")}>{t("all")}</button>
              {cats.map((c) => <button key={c} className={`text-xs px-3 py-1 rounded-full transition ${category === c ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]" : "bg-[var(--color-glass)] text-[var(--color-text-dim)]"}`} onClick={() => setCategory(c)}>{c}</button>)}
            </div>
          </GlassCard>
          {terms.length === 0 && <div className="text-center py-12 text-[var(--color-muted)] text-sm">{lang === "tr" ? "Kavram bulunamadi." : "No terms found."}</div>}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {terms.slice(0, 60).map((term) => (
              <button key={term.id} className="glass-sm glass-hover p-4 text-left transition cursor-pointer" onClick={() => setSelected(term)}>
                <span className="text-[10px] text-[var(--color-accent)]">{term.category}</span>
                <h3 className="text-sm font-bold mt-1">{term.title}</h3>
                <p className="text-xs text-[var(--color-text-dim)] mt-1 line-clamp-2">{term.short_definition}</p>
              </button>
            ))}
          </div>
        </>
      )}

      {selected && (
        <div className="modal-backdrop" onClick={() => setSelected(null)}>
          <div className="glass modal-content" onClick={(e) => e.stopPropagation()} style={{ animation: "slideUp 0.3s ease-out" }}>
            <button className="absolute top-4 right-4 btn-ghost !p-1" onClick={() => setSelected(null)}><XIcon /></button>
            <span className="text-xs text-[var(--color-accent)]">{selected.category} — {selected.difficulty}</span>
            <h2 className="text-lg font-bold mt-2 mb-3">{selected.title}</h2>
            <p className="text-sm text-[var(--color-text-dim)] mb-4">{selected.detailed_explanation || selected.short_definition}</p>
            {report && <InfoBox>{contextualText(selected.id, report)}</InfoBox>}
            {selected.why_it_matters && <><h4 className="text-xs font-bold mt-4 mb-1">{lang === "tr" ? "Neden onemli?" : "Why does it matter?"}</h4><p className="text-xs text-[var(--color-text-dim)]">{selected.why_it_matters}</p></>}
            {selected.how_to_improve && <><h4 className="text-xs font-bold mt-4 mb-1">{lang === "tr" ? "Nasil iyilestirilir?" : "How to improve?"}</h4><p className="text-xs text-[var(--color-text-dim)]">{selected.how_to_improve}</p></>}
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Fundamentals Section ───
function FundamentalsSection({ lang }) {
  const [expanded, setExpanded] = useState(FUNDAMENTALS[0]?.id);
  return (
    <div className="flex flex-col gap-4">
      <GlassCard>
        <h2 className="text-lg font-bold text-[var(--color-accent)] mb-1">
          {lang === "tr" ? "Temeller" : "Fundamentals"}
        </h2>
        <p className="text-xs text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>
          {lang === "tr"
            ? "Parola güvenliğinin matematiksel ve sistemik temellerini bu bölümde bulursunuz: parola nedir, entropy nasıl hesaplanır, uzunluk vs karmaşıklık tartışması ve tuz/biber kavramları."
            : "The mathematical and systemic foundations of password security: what is a password, how entropy works, length vs complexity, and the salt/pepper concepts."}
        </p>
      </GlassCard>

      {FUNDAMENTALS.map((lesson) => {
        const isOpen = expanded === lesson.id;
        return (
          <article key={lesson.id} className={`glass ${isOpen ? "" : "card-lift cursor-pointer"}`} onClick={() => !isOpen && setExpanded(lesson.id)} style={{ padding: "var(--space-card)" }}>
            <header className="flex items-center justify-between gap-3 cursor-pointer" onClick={() => setExpanded(isOpen ? null : lesson.id)}>
              <div className="flex items-center gap-3 min-w-0">
                <span className="text-2xl shrink-0">{lesson.icon}</span>
                <h3 className="text-base font-bold" style={{ textWrap: "balance" }}>{lesson.title[lang] || lesson.title.tr}</h3>
              </div>
              <span className={`text-xs text-[var(--color-text-dim)] transition-transform ${isOpen ? "rotate-180" : ""}`}>▼</span>
            </header>
            {isOpen && (
              <div className="mt-4 flex flex-col gap-4">
                <p className="text-sm text-[var(--color-text-dim)] leading-relaxed" style={{ textWrap: "pretty" }}>
                  {lesson.intro[lang] || lesson.intro.tr}
                </p>
                {lesson.sections.map((sec, i) => (
                  <div key={i} className="glass-sm" style={{ padding: "var(--space-card)" }}>
                    <h4 className="text-sm font-bold mb-2 text-[var(--color-accent)]">{sec.h[lang] || sec.h.tr}</h4>
                    <p className="text-sm text-[var(--color-text-dim)] leading-relaxed" style={{ textWrap: "pretty" }}>
                      {sec.p[lang] || sec.p.tr}
                    </p>
                  </div>
                ))}
                <div className="glass-sm p-4 border-l-4 border-[var(--color-accent)]">
                  <h4 className="text-xs font-bold mb-2 uppercase tracking-wider text-[var(--color-accent)]">
                    {lang === "tr" ? "Anahtar Çıkarımlar" : "Key Takeaways"}
                  </h4>
                  <ul className="space-y-1.5">
                    {lesson.takeaways.map((tk, i) => (
                      <li key={i} className="text-sm text-[var(--color-text-dim)] flex items-start gap-2">
                        <span className="text-[var(--color-accent)] mt-0.5">●</span>
                        <span>{tk[lang] || tk.tr}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </article>
        );
      })}
    </div>
  );
}

// ─── Attack Techniques Section ───
function AttackTechniquesSection({ lang }) {
  const [active, setActive] = useState(ATTACK_TECHNIQUES[0]?.id);
  const current = ATTACK_TECHNIQUES.find((a) => a.id === active) || ATTACK_TECHNIQUES[0];
  return (
    <div className="flex flex-col gap-4">
      <GlassCard>
        <h2 className="text-lg font-bold text-[var(--color-accent)] mb-1">
          {lang === "tr" ? "Saldırı Türleri" : "Attack Techniques"}
        </h2>
        <p className="text-xs text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>
          {lang === "tr"
            ? "Parola sistemlerine yönelik 9 ana saldırı türünü, nasıl çalıştıklarını, kullanım senaryolarını ve hangi savunmanın etkili olduğunu detaylı inceleyin."
            : "Explore the 9 major attack techniques against password systems — how they work, when they apply, and which defenses are effective."}
        </p>
      </GlassCard>

      <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-4">
        {/* Attack list */}
        <div className="flex flex-col gap-2">
          {ATTACK_TECHNIQUES.map((a) => (
            <button
              key={a.id}
              onClick={() => setActive(a.id)}
              className={`glass-sm card-lift p-3 text-left flex items-center gap-3 transition ${active === a.id ? "!border-[var(--color-accent)]/40 bg-[var(--color-accent-soft)]" : ""}`}
            >
              <span className="text-xl shrink-0">{a.icon}</span>
              <span className="text-sm font-semibold min-w-0">{a.title[lang] || a.title.tr}</span>
            </button>
          ))}
        </div>

        {/* Attack detail */}
        {current && (
          <article className="glass" style={{ padding: "var(--space-section)" }}>
            <div className="flex items-start gap-3 mb-3">
              <span className="text-4xl shrink-0">{current.icon}</span>
              <div className="min-w-0">
                <h3 className="text-xl font-bold mb-1" style={{ textWrap: "balance" }}>{current.title[lang] || current.title.tr}</h3>
                <p className="text-sm text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>{current.summary[lang] || current.summary.tr}</p>
              </div>
            </div>

            <div className="flex flex-col gap-3 mt-5">
              {current.sections.map((sec, i) => (
                <div key={i} className="glass-sm" style={{ padding: "var(--space-card)" }}>
                  <h4 className="text-sm font-bold mb-2 text-[var(--color-accent)]">{sec.h[lang] || sec.h.tr}</h4>
                  <p className="text-sm text-[var(--color-text-dim)] leading-relaxed" style={{ textWrap: "pretty" }}>
                    {sec.p[lang] || sec.p.tr}
                  </p>
                </div>
              ))}
            </div>

            <div className="mt-5 p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20">
              <h4 className="text-xs font-bold mb-1 uppercase tracking-wider text-emerald-400">
                {lang === "tr" ? "Savunma" : "Defense"}
              </h4>
              <p className="text-sm text-emerald-300" style={{ textWrap: "pretty" }}>
                {current.defense[lang] || current.defense.tr}
              </p>
            </div>
          </article>
        )}
      </div>
    </div>
  );
}

// ─── Defenses Section ───
function DefensesSection({ lang }) {
  return (
    <div className="flex flex-col gap-4">
      <GlassCard>
        <h2 className="text-lg font-bold text-[var(--color-accent)] mb-1">
          {lang === "tr" ? "Savunma Teknikleri" : "Defense Techniques"}
        </h2>
        <p className="text-xs text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>
          {lang === "tr"
            ? "Hem son kullanıcı hem sistem yöneticisi için pratik savunma katmanlarının tüm manzarası. Defense-in-depth: tek bir katmana güvenmeyin."
            : "The complete landscape of practical defense layers for end-users and admins. Defense-in-depth: never rely on a single layer."}
        </p>
      </GlassCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {DEFENSES.map((d) => (
          <article key={d.id} className="glass card-lift" style={{ padding: "var(--space-card)" }}>
            <div className="flex items-start gap-3 mb-3">
              <span className="text-3xl shrink-0">{d.icon}</span>
              <h3 className="text-base font-bold flex-1" style={{ textWrap: "balance" }}>{d.title[lang] || d.title.tr}</h3>
            </div>
            <p className="text-sm text-[var(--color-text-dim)] leading-relaxed mb-3" style={{ textWrap: "pretty" }}>
              {d.body[lang] || d.body.tr}
            </p>
            <ul className="space-y-1.5">
              {d.points.map((pt, i) => (
                <li key={i} className="text-xs text-[var(--color-text-dim)] flex items-start gap-2 pl-2 border-l-2 border-[var(--color-accent)]">
                  <span>{pt[lang] || pt.tr}</span>
                </li>
              ))}
            </ul>
          </article>
        ))}
      </div>
    </div>
  );
}

// ─── Real Breaches Section ───
function BreachesSection({ lang }) {
  return (
    <div className="flex flex-col gap-4">
      <GlassCard>
        <h2 className="text-lg font-bold text-[var(--color-accent)] mb-1">
          {lang === "tr" ? "Gerçek Dünya Vakaları" : "Real-World Breaches"}
        </h2>
        <p className="text-xs text-[var(--color-text-dim)]" style={{ textWrap: "pretty" }}>
          {lang === "tr"
            ? "Parola güvenliği tarihindeki kilometre taşı sızıntılar ve her birinden çıkan ders. Bunlar teoride değil, gerçek hayatta milyarlarca kullanıcıyı etkiledi."
            : "Milestone breaches in password security history and the lesson each one teaches. These affected billions of real users, not theory."}
        </p>
      </GlassCard>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {REAL_BREACHES.map((b) => (
          <article key={b.title} className="glass card-lift" style={{ padding: "var(--space-card)" }}>
            <div className="flex items-baseline justify-between gap-3 mb-2">
              <h3 className="text-lg font-black brand-text inline-block">{b.title}</h3>
              <span className="badge bg-[var(--color-accent-soft)] text-[var(--color-accent)] font-mono">{b.year}</span>
            </div>
            <p className="text-xs text-[var(--color-text-dim)] font-semibold mb-3 uppercase tracking-wider">
              {b.scale[lang] || b.scale.tr}
            </p>
            <p className="text-sm text-[var(--color-text-dim)] leading-relaxed mb-3" style={{ textWrap: "pretty" }}>
              {b.body[lang] || b.body.tr}
            </p>
            <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/20">
              <h4 className="text-[10px] font-bold uppercase tracking-wider text-amber-400 mb-1">
                {lang === "tr" ? "Çıkarılan Ders" : "Lesson Learned"}
              </h4>
              <p className="text-sm text-amber-200" style={{ textWrap: "pretty" }}>
                {b.lesson[lang] || b.lesson.tr}
              </p>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}

// ─── Hash Structures Guide ───
function HashGuide({ lang }) {
  return (
    <GlassCard>
      <h2 className="text-lg font-bold mb-1 text-[var(--color-accent)]">{lang === "tr" ? "Hash Yapıları Nedir?" : "What are Hash Structures?"}</h2>
      <p className="text-xs text-[var(--color-muted)] mb-5">{lang === "tr" ? "Hash fonksiyonları veriyi sabit uzunlukta tek yönlü özete dönüştürür." : "Hash functions convert data into a fixed-length one-way digest."}</p>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-[var(--color-glass-border)]">
              <th className="text-left py-2 px-3 text-[var(--color-accent)]">{lang === "tr" ? "Algoritma" : "Algorithm"}</th>
              <th className="text-left py-2 px-3">Bit</th>
              <th className="text-left py-2 px-3">{lang === "tr" ? "Durum" : "Status"}</th>
              <th className="text-left py-2 px-3">{lang === "tr" ? "Kullanım Alanı" : "Use Case"}</th>
            </tr>
          </thead>
          <tbody>
            {HASH_GUIDE.map((h) => (
              <tr key={h.name} className="border-b border-[var(--color-glass-border)] hover:bg-[var(--color-glass)]">
                <td className="py-3 px-3 font-bold font-mono">{h.name}</td>
                <td className="py-3 px-3 text-[var(--color-text-dim)]">{h.bits}</td>
                <td className={`py-3 px-3 font-semibold ${h.color}`}>{lang === "tr" ? h.status : h.statusEn}</td>
                <td className="py-3 px-3 text-[var(--color-text-dim)]">{lang === "tr" ? h.use : h.useEn}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mt-5">
        {HASH_GUIDE.map((h) => (
          <div key={h.name} className="glass-sm p-4">
            <h4 className="text-sm font-bold mb-1">{h.name} <span className={`text-xs ${h.color}`}>({h.bits} bit)</span></h4>
            <p className="text-xs text-[var(--color-text-dim)]">{lang === "tr" ? h.desc : h.descEn}</p>
          </div>
        ))}
      </div>
    </GlassCard>
  );
}

// ─── Crack Simulation Demo ───
function CrackDemo({ lang }) {
  const [running, setRunning] = useState(false);
  const [activeDemo, setActiveDemo] = useState(null);
  const [progress, setProgress] = useState(0);
  const [crackResult, setCrackResult] = useState(null);
  const intervalRef = useRef(null);

  function startDemo(demo) {
    if (running) return;
    setActiveDemo(demo);
    setRunning(true);
    setProgress(0);
    setCrackResult(null);

    const duration = Math.min(demo.time * 1000, 4000);
    const steps = 40;
    const stepTime = Math.max(duration / steps, 50);
    let step = 0;

    intervalRef.current = setInterval(() => {
      step++;
      const pct = Math.min((step / steps) * 100, 100);
      setProgress(pct);
      if (step >= steps) {
        clearInterval(intervalRef.current);
        setRunning(false);
        setCrackResult(demo);
      }
    }, stepTime);
  }

  useEffect(() => () => clearInterval(intervalRef.current), []);

  return (
    <GlassCard>
      <h2 className="text-lg font-bold mb-1 text-[var(--color-accent)]">{lang === "tr" ? "Parola Kırma Simülasyonu" : "Password Crack Simulation"}</h2>
      <p className="text-xs text-[var(--color-muted)] mb-5">{lang === "tr" ? "Farklı güçteki parolaların ne kadar sürede kırılabildiklerini görün." : "See how quickly passwords of different strengths can be cracked."}</p>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
        {CRACK_DEMOS.map((demo) => (
          <button key={demo.password} onClick={() => startDemo(demo)} disabled={running}
            className={`glass-sm p-4 text-left transition cursor-pointer ${activeDemo?.password === demo.password ? "!border-[var(--color-accent)]/30" : ""} ${running ? "opacity-50 cursor-not-allowed" : "glass-hover"}`}>
            <span className="text-sm font-bold font-mono block mb-1">{demo.password}</span>
            <span className={`text-[10px] font-semibold ${demo.color}`}>{lang === "tr" ? demo.level : demo.levelEn}</span>
          </button>
        ))}
      </div>

      {/* Progress */}
      {(running || crackResult) && activeDemo && (
        <div className="glass-sm p-5">
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-bold font-mono">{activeDemo.password}</span>
            <span className="text-xs text-[var(--color-accent)]">{running ? `${progress.toFixed(0)}%` : (lang === "tr" ? "Tamamlandı" : "Completed")}</span>
          </div>
          <div className="progress-track mb-4"><div className="progress-fill" style={{ width: `${progress}%`, transition: "width 0.1s" }} /></div>

          {crackResult && (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <Metric label={lang === "tr" ? "Süre" : "Time"} value={crackResult.time < 1 ? `${(crackResult.time * 1000).toFixed(0)} ms` : crackResult.time < 60 ? `${crackResult.time.toFixed(1)} sn` : crackResult.time < 3600 ? `${(crackResult.time / 60).toFixed(0)} dk` : crackResult.time < 86400 ? `${(crackResult.time / 3600).toFixed(0)} saat` : crackResult.time < 31536000 ? `${(crackResult.time / 86400).toFixed(0)} gün` : `${(crackResult.time / 31536000).toFixed(0)} yıl`} />
              <Metric label={lang === "tr" ? "Deneme" : "Attempts"} value={fmtCompact(crackResult.attempts)} />
              <Metric label={lang === "tr" ? "Seviye" : "Level"} value={lang === "tr" ? crackResult.level : crackResult.levelEn} />
              <Metric label={lang === "tr" ? "Güç" : "Strength"} value={crackResult.time < 1 ? "0/100" : crackResult.time < 60 ? "15/100" : crackResult.time < 86400 ? "45/100" : "85/100"} />
            </div>
          )}
        </div>
      )}
    </GlassCard>
  );
}

function MiniDemo({ lang = "tr" }) {
  const [sample, setSample] = useState("mavi-kalem-orman-72");
  const len = sample.length;
  const hasLower = /[a-z]/.test(sample), hasUpper = /[A-Z]/.test(sample), hasDigit = /\d/.test(sample), hasSymbol = /[^A-Za-z0-9]/.test(sample);
  const csz = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSymbol ? 33 : 0) || 1;
  const entropy = Math.round(len * Math.log2(csz));
  const mask = sample.split("").map((c) => { if (/[a-z]/.test(c)) return "?l"; if (/[A-Z]/.test(c)) return "?u"; if (/\d/.test(c)) return "?d"; return "?s"; }).join("");
  return (
    <GlassCard>
      <div className="flex items-center justify-between flex-wrap gap-3 mb-3">
        <h3 className="text-sm font-bold">{lang === "tr" ? "Etkileşimli Mini Örnek" : "Interactive Mini Demo"}</h3>
        <input className="input-field !w-52" value={sample} onChange={(e) => setSample(e.target.value)} placeholder={lang === "tr" ? "Örnek parola" : "Sample password"} />
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Metric label="Entropy" value={`${entropy} bit`} />
        <Metric label="Mask" value={mask.slice(0, 24) || "-"} />
        <Metric label="Charset" value={csz} />
        <Metric label={lang === "tr" ? "Uzunluk" : "Length"} value={len} />
      </div>
    </GlassCard>
  );
}

// ─── Settings Tab ───
function SettingsTab({ analysisPayload, analyzerState, update, resetSettings, t, theme, updateTheme }) {
  const [settingsTab, setSettingsTab] = useState("general");
  const lang = analyzerState.language || "tr";
  const { attackModes = {}, hybridRules = {}, tokenStructure = {}, semanticIntelligence = {}, onlineSimulation = {} } = analyzerState;
  const toggleAttack = (k) => update({ attackModes: { ...attackModes, [k]: !attackModes[k] } });
  const updateHybrid = (k, v) => update({ hybridRules: { ...hybridRules, [k]: v } });
  const updateToken = (k, v) => update({ tokenStructure: { ...tokenStructure, [k]: v } });
  const updateSemantic = (k, v) => update({ semanticIntelligence: { ...semanticIntelligence, [k]: v } });
  const updateOnline = (k, v) => update({ onlineSimulation: { ...onlineSimulation, [k]: v } });

  const [benchStatus, setBenchStatus] = useState(null);
  const [benchRunning, setBenchRunning] = useState(false);
  async function runBench() {
    setBenchRunning(true);
    try { await startBenchmark({}); const poll = setInterval(async () => { try { const s = await getBenchmarkStatus(); setBenchStatus(s); if (s.status === "completed" || s.status === "failed") { clearInterval(poll); setBenchRunning(false); } } catch { clearInterval(poll); setBenchRunning(false); } }, 1000); } catch { setBenchRunning(false); }
  }

  return (
    <div className="flex flex-col gap-6" style={{ animation: "fadeIn 0.3s ease-out" }}>
      <div>
        <h2 className="text-lg font-bold mb-1">{t("tabSettings")}</h2>
        <p className="text-xs text-[var(--color-muted)]">{lang === "tr" ? "Simulasyon motorunu, analiz ayarlarini ve uygulama tercihlerini yapilandirin." : "Configure simulation engine, analysis settings and app preferences."}</p>
      </div>
      <div className="flex gap-2 flex-wrap">
        {[["general", lang === "tr" ? "Genel" : "General"], ["appearance", t("appearance")], ["privacy", lang === "tr" ? "Gizlilik" : "Privacy"], ["about", lang === "tr" ? "Hakkinda" : "About"]].map(([id, label]) => (
          <button key={id} onClick={() => setSettingsTab(id)} className={`text-xs px-3 py-1.5 rounded-xl transition ${settingsTab === id ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]" : "bg-[var(--color-glass)] text-[var(--color-text-dim)] hover:text-[var(--color-text-primary)]"}`}>{label}</button>
        ))}
      </div>

      {settingsTab === "general" && (
        <GlassCard>
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-bold">{lang === "tr" ? "Yerel Benchmark" : "Local Benchmark"}</h3>
            <button className="btn-primary text-xs" disabled={benchRunning} onClick={runBench}>{benchRunning ? "..." : (lang === "tr" ? "Calistir" : "Run")}</button>
          </div>
          {benchStatus && <pre className="text-xs text-[var(--color-muted)] bg-black/20 p-2 rounded-lg mb-4">{JSON.stringify(benchStatus, null, 2)}</pre>}
          <div className="grid grid-cols-2 gap-4 mb-4">
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">Thread</label><input className="input-field" type="number" min="1" max="16" value={analyzerState.threads} onChange={(e) => update({ threads: e.target.value })} /></div>
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">{lang === "tr" ? "Derinlik siniri" : "Depth limit"}</label><select className="input-field" value={analyzerState.profile} onChange={(e) => update({ profile: e.target.value })}>{PROFILES.map((p) => <option key={p}>{p}</option>)}</select></div>
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">Timeout</label><input className="input-field" type="number" min="5" value={analyzerState.maxRuntimeSeconds} onChange={(e) => update({ maxRuntimeSeconds: e.target.value })} /></div>
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">Batch size</label><input className="input-field" type="number" min="100" value={analyzerState.batchSize} onChange={(e) => update({ batchSize: e.target.value })} /></div>
          </div>
          <div className="flex gap-3"><label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={analyzerState.autoSimulation !== false} onChange={(e) => update({ autoSimulation: e.target.checked })} className="accent-[var(--color-accent)]" />Auto simulation</label><label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={analyzerState.autoMask} onChange={(e) => update({ autoMask: e.target.checked })} className="accent-[var(--color-accent)]" />Auto mask</label></div>

          <h4 className="text-xs font-bold mt-6 mb-3">Attack Modes</h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {Object.entries({ dictionary: "dictionary", ruleBased: "rule-based", hybrid: "hybrid", mask: "mask", structureBruteforce: "structure brute", benchmark: "benchmark" }).map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={attackModes[k] !== false} onChange={() => toggleAttack(k)} className="accent-[var(--color-accent)]" />{label}</label>
            ))}
          </div>

          <h4 className="text-xs font-bold mt-6 mb-3">Hybrid Rules</h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {[["capitalize", "capitalize"], ["leetspeak", "leetspeak"], ["appendYears", "years"], ["appendNumbers", "numbers"], ["appendSymbols", "symbols"], ["commonSuffixes", "suffixes"]].map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={hybridRules[k] !== false} onChange={(e) => updateHybrid(k, e.target.checked)} className="accent-[var(--color-accent)]" />{label}</label>
            ))}
          </div>

          <h4 className="text-xs font-bold mt-6 mb-3">Token Structure</h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {[["enabled", "enabled"], ["separatorVariants", "separator"], ["caseVariants", "case"], ["suffixVariants", "suffix"], ["orderVariants", "order"], ["yearVariants", "year"]].map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={tokenStructure[k] !== false} onChange={(e) => updateToken(k, e.target.checked)} className="accent-[var(--color-accent)]" />{label}</label>
            ))}
          </div>

          <h4 className="text-xs font-bold mt-6 mb-3">Semantic Intelligence</h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {[["enabled", "enabled"], ["t9Detection", "t9"], ["abbreviationDetection", "abbreviation"], ["semanticPatternAttack", "semantic attack"]].map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={semanticIntelligence[k] !== false} onChange={(e) => updateSemantic(k, e.target.checked)} className="accent-[var(--color-accent)]" />{label}</label>
            ))}
          </div>

          <h4 className="text-xs font-bold mt-6 mb-3">Online Simulation</h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">rate_limit</label><input className="input-field" type="number" value={onlineSimulation.rateLimit} onChange={(e) => updateOnline("rateLimit", e.target.value)} /></div>
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">lock_after</label><input className="input-field" type="number" value={onlineSimulation.accountLockAfter} onChange={(e) => updateOnline("accountLockAfter", e.target.value)} /></div>
            <div><label className="text-xs text-[var(--color-text-dim)] mb-1 block">lockout_delay</label><input className="input-field" type="number" value={onlineSimulation.lockoutDelay} onChange={(e) => updateOnline("lockoutDelay", e.target.value)} /></div>
          </div>

          <div className="flex gap-3 mt-6">
            <button className="btn-ghost text-xs" onClick={resetSettings}>{t("resetSettings")}</button>
            <button className="btn-primary text-xs" onClick={() => saveSettings(analyzerState)}>{lang === "tr" ? "Kaydet" : "Save"}</button>
          </div>
        </GlassCard>
      )}

      {settingsTab === "privacy" && (
        <GlassCard>
          <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Gizlilik ve Guvenlik" : "Privacy & Security"}</h3>
          <ul className="space-y-2 text-xs text-[var(--color-text-dim)]">
            <li className="flex items-start gap-2"><span className="text-emerald-400">*</span>{lang === "tr" ? "Tum analizler cihazinizda yerel olarak calisir" : "All analyses run locally on your device"}</li>
            <li className="flex items-start gap-2"><span className="text-emerald-400">*</span>{lang === "tr" ? "Parolalar asla uzak sunucuya gonderilmez" : "Passwords are never sent to remote servers"}</li>
            <li className="flex items-start gap-2"><span className="text-emerald-400">*</span>{lang === "tr" ? "Raporlar sadece cihazinizda saklanir" : "Reports are only stored on your device"}</li>
            <li className="flex items-start gap-2"><span className="text-emerald-400">*</span>{lang === "tr" ? "AI asistan rapor baglamini kullanir, parolanizi gormez" : "AI assistant uses report context, never sees your password"}</li>
          </ul>
        </GlassCard>
      )}

      {settingsTab === "appearance" && (
        <GlassCard>
          <h3 className="text-sm font-bold mb-1">{t("appearance")}</h3>
          <p className="text-xs text-[var(--color-muted)] mb-5">{t("appearanceDesc")}</p>

          {/* Theme mode */}
          <div className="mb-6">
            <label className="text-xs text-[var(--color-text-dim)] mb-2 block uppercase tracking-wider font-semibold">{t("themeMode")}</label>
            <div className="grid grid-cols-3 gap-2 max-w-md">
              {[["dark", t("themeDark"), MoonIcon], ["light", t("themeLight"), SunIcon], ["system", t("themeSystem"), SystemIcon]].map(([id, label, Icon]) => (
                <button
                  key={id}
                  onClick={() => updateTheme({ mode: id })}
                  className={`glass-sm p-3 flex flex-col items-center gap-2 transition ${theme.mode === id ? "!border-[var(--color-accent)]" : "glass-hover"}`}
                >
                  <Icon /><span className="text-xs font-semibold">{label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Accent color */}
          <div className="mb-6">
            <label className="text-xs text-[var(--color-text-dim)] mb-2 block uppercase tracking-wider font-semibold">{t("accentColor")}</label>
            <div className="flex gap-3 flex-wrap">
              {ACCENT_OPTIONS.map((a) => (
                <button
                  key={a.id}
                  onClick={() => updateTheme({ accent: a.id })}
                  className="swatch"
                  style={{
                    background: a.color,
                    borderColor: theme.accent === a.id ? "var(--color-text-primary)" : "transparent",
                    boxShadow: theme.accent === a.id ? "0 0 0 2px var(--color-bg)" : "none",
                  }}
                  aria-label={a.id}
                  title={a.id}
                />
              ))}
            </div>
          </div>

          {/* Density */}
          <div className="mb-6">
            <label className="text-xs text-[var(--color-text-dim)] mb-2 block uppercase tracking-wider font-semibold">{t("density")}</label>
            <div className="grid grid-cols-2 gap-2 max-w-xs">
              {[["comfortable", t("comfortable")], ["compact", t("compact")]].map(([id, label]) => (
                <button
                  key={id}
                  onClick={() => updateTheme({ density: id })}
                  className={`glass-sm p-3 transition text-xs font-semibold ${theme.density === id ? "!border-[var(--color-accent)] text-[var(--color-accent)]" : "glass-hover text-[var(--color-text-dim)]"}`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Motion */}
          <div>
            <label className="text-xs text-[var(--color-text-dim)] mb-2 block uppercase tracking-wider font-semibold">{t("motion")}</label>
            <div className="grid grid-cols-2 gap-2 max-w-xs">
              {[["normal", t("motionNormal")], ["reduced", t("motionReduced")]].map(([id, label]) => (
                <button
                  key={id}
                  onClick={() => updateTheme({ motion: id })}
                  className={`glass-sm p-3 transition text-xs font-semibold ${theme.motion === id ? "!border-[var(--color-accent)] text-[var(--color-accent)]" : "glass-hover text-[var(--color-text-dim)]"}`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </GlassCard>
      )}

      {settingsTab === "about" && (
        <GlassCard>
          <h3 className="text-sm font-bold mb-3">{lang === "tr" ? "Hakkinda" : "About"}</h3>
          <div className="text-xs text-[var(--color-text-dim)] space-y-1">
            <p>Password Security Lab v0.1.0</p>
            <p>{lang === "tr" ? "Yerel parola guvenlik egitim ve analiz araci" : "Local password security education and analysis tool"}</p>
            <p className="text-[var(--color-muted)] mt-3">{lang === "tr" ? "Bu uygulama yalnizca egitim amaclidir." : "This application is for educational purposes only."}</p>
          </div>
        </GlassCard>
      )}
    </div>
  );
}

// ─── AI Chatbot Assistant ───
function AIAssistant({ report, t, lang }) {
  const [mode, setMode] = useState("minimized");
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [typing, setTyping] = useState(false);
  const [lastQuestion, setLastQuestion] = useState("");
  const ref = useRef(null);
  const rid = report?.report_id || "";
  const hasContext = Boolean(rid);

  useEffect(() => {
    setMessages([{ role: "assistant", text: t("assistantGreeting") }]);
  }, [lang]);

  useEffect(() => {
    if (rid) {
      setMessages([{ role: "assistant", text: t("assistantReady") }]);
      setInput("");
      setLastQuestion("");
    } else {
      setMessages([{ role: "assistant", text: t("assistantGreeting") }]);
    }
  }, [rid, lang]);

  useEffect(() => { ref.current?.scrollTo({ top: ref.current.scrollHeight, behavior: "smooth" }); }, [messages, typing]);

  const status = typing ? "connecting" : messages.some((m) => m.role === "error") ? "error" : "ready";
  const questions = lang === "en" ? SUGGESTED_QUESTIONS_EN : SUGGESTED_QUESTIONS_TR;
  const panelClass = `assistant-panel ${mode === "expanded" ? "assistant-panel-expanded" : ""}`;

  function friendlyError(error) {
    if (!hasLocalSession()) {
      return { text: t("assistantLocalSessionMissing"), detail: "local_session_missing" };
    }
    if (error?.status === 401 || error?.classification === "local_session_invalid") {
      return { text: t("assistantLocalSessionInvalid"), detail: `${error?.status || ""} ${error?.classification || ""}`.trim() };
    }
    if (error?.status === 404) {
      return { text: t("assistantContextNotFound"), detail: `${error?.status} ${error?.message || ""}`.trim() };
    }
    if (error?.status >= 500) {
      return { text: t("assistantServerError"), detail: `${error.status} ${error?.message || ""}`.trim() };
    }
    if (error?.status === 0 || error?.classification === "network_error" || error?.classification === "timeout") {
      return { text: t("assistantNetworkError"), detail: error?.classification || "network_error" };
    }
    return { text: t("connectionError"), detail: error?.message || "unknown_error" };
  }

  async function send(text) {
    const q = text.trim(); if (!q || typing) return;
    if (!hasContext) {
      setMessages((m) => [...m, { role: "error", text: t("assistantNoContext"), detail: "missing_analysis_context" }]);
      return;
    }
    if (!hasLocalSession()) {
      setMessages((m) => [...m, { role: "error", ...friendlyError({ status: 401 }) }]);
      return;
    }
    setLastQuestion(q);
    setMessages((m) => [...m, { role: "user", text: q }]);
    setInput(""); setTyping(true);
    try {
      const a = await askAssistant({ analysis_id: rid, report_context: report?.ai_assistant_context || report || {}, user_message: q });
      setMessages((m) => [...m, { role: "assistant", text: a.answer }]);
    } catch (e) {
      setMessages((m) => [...m, { role: "error", ...friendlyError(e) }]);
    } finally { setTyping(false); }
  }

  function clearChat() {
    setMessages([{ role: "assistant", text: hasContext ? t("assistantReady") : t("assistantGreeting") }]);
    setInput("");
    setLastQuestion("");
  }

  async function runHealth() {
    setTyping(true);
    try {
      await healthCheck();
      setMessages((m) => [...m, { role: "assistant", text: lang === "tr" ? "Sistem sağlık testi başarılı." : "System health check passed." }]);
    } catch (e) {
      setMessages((m) => [...m, { role: "error", ...friendlyError(e) }]);
    } finally {
      setTyping(false);
    }
  }

  if (mode === "minimized") return (
    <button className="assistant-fab" onClick={() => setMode("compact")} aria-label={t("aiMentor")} title={t("aiMentor")}>
      <BotIcon /><span className="text-sm font-bold">{t("aiMentor")}</span>
      {rid && <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />}
    </button>
  );

  return (
    <section className={panelClass} aria-label={t("aiMentor")}>
      <header className="assistant-header">
        <div className="assistant-title">
          <BotIcon />
          <div className="min-w-0">
            <strong>{t("aiMentor")}</strong>
            <span className={`assistant-status assistant-status-${status}`}>
              {status === "connecting" ? t("assistantStatusConnecting") : status === "error" ? t("assistantStatusError") : t("assistantStatusReady")}
            </span>
          </div>
        </div>
        <div className="assistant-actions">
          <button type="button" className="assistant-icon-btn" onClick={() => setMode("minimized")} title={t("assistantMinimize")} aria-label={t("assistantMinimize")}><MinimizeIcon /></button>
          <button type="button" className="assistant-icon-btn" onClick={() => setMode(mode === "expanded" ? "compact" : "expanded")} title={mode === "expanded" ? t("assistantCollapse") : t("assistantExpand")} aria-label={mode === "expanded" ? t("assistantCollapse") : t("assistantExpand")}>{mode === "expanded" ? <CollapseIcon /> : <ExpandIcon />}</button>
          <button type="button" className="assistant-icon-btn" onClick={clearChat} title={t("assistantReset")} aria-label={t("assistantReset")}><ResetIcon /></button>
          <button type="button" className="assistant-icon-btn" onClick={() => setMode("minimized")} title={t("assistantClose")} aria-label={t("assistantClose")}><XIcon /></button>
        </div>
      </header>
      <div className="assistant-messages" ref={ref}>
        {messages.map((m, i) => (
          m.role === "error"
            ? <AssistantError key={i} message={m} t={t} retry={lastQuestion ? () => send(lastQuestion) : null} health={runHealth} />
            : <div key={i} className={`assistant-message ${m.role === "user" ? "assistant-message-user" : "assistant-message-mentor"}`}>
                <AssistantText text={m.text} />
              </div>
        ))}
        {typing && (
          <div className="assistant-typing">
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--color-accent)]" style={{ animation: "typing 1s infinite 0s" }} />
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--color-accent)]" style={{ animation: "typing 1s infinite 0.2s" }} />
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--color-accent)]" style={{ animation: "typing 1s infinite 0.4s" }} />
          </div>
        )}
      </div>
      <div className="assistant-suggestions">
        {questions.slice(0, 5).map((q) => (
          <button key={q} type="button" onClick={() => send(q)} disabled={typing}>{q}</button>
        ))}
      </div>
      <form className="assistant-inputbar" onSubmit={(e) => { e.preventDefault(); send(input); }}>
        <textarea className="assistant-input" rows={1} value={input} onChange={(e) => setInput(e.target.value)} placeholder={t("askQuestion")} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(input); } }} />
        <button className="assistant-send btn-primary" disabled={!input.trim() || typing} aria-label={t("send")}><SendIcon /><span>{t("send")}</span></button>
      </form>
    </section>
  );
}

function AssistantText({ text }) {
  const lines = String(text || "").split("\n");
  return lines.map((line, index) => (
    <React.Fragment key={`${index}-${line.slice(0, 12)}`}>
      <AssistantInlineMarkdown text={line} />
      {index < lines.length - 1 && <br />}
    </React.Fragment>
  ));
}

function AssistantInlineMarkdown({ text }) {
  const parts = String(text || "").split(/(\*\*[^*]+\*\*)/g);
  return parts.map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return <strong key={`${index}-${part.slice(0, 8)}`}>{part.slice(2, -2)}</strong>;
    }
    return <React.Fragment key={`${index}-${part.slice(0, 8)}`}>{part}</React.Fragment>;
  });
}

function AssistantError({ message, t, retry, health }) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  return (
    <div className="assistant-error">
      <p>{message.text}</p>
      <div className="assistant-error-actions">
        <button type="button" onClick={retry} disabled={!retry}>{t("assistantRetry")}</button>
        <button type="button" onClick={health}>{t("assistantHealth")}</button>
        <button type="button" onClick={() => setDetailsOpen((value) => !value)}>{t("assistantDetails")}</button>
      </div>
      {detailsOpen && <pre>{message.detail || "no_details"}</pre>}
    </div>
  );
}

// ─── Shared Components ───
function GlassCard({ children, className = "" }) {
  return <div className={`glass ${className}`} style={{ padding: "var(--space-card)" }}>{children}</div>;
}

function Metric({ label, value }) {
  return (
    <div className="flex flex-col">
      <span className="text-[0.68rem] text-[var(--color-muted)] uppercase tracking-wider">{label}</span>
      <span className="text-[0.92rem] font-semibold mt-0.5 truncate">{value}</span>
    </div>
  );
}

function MetricCard({ title, value, sub, tone }) {
  const border = tone === "danger" ? "border-red-500/20" : tone === "warning" ? "border-amber-500/20" : tone === "success" ? "border-emerald-500/20" : "border-[var(--color-glass-border)]";
  return (
    <div className={`glass-sm border ${border}`} style={{ padding: "clamp(13px, 0.8vw, 18px)" }}>
      <span className="text-[0.68rem] text-[var(--color-muted)] uppercase tracking-wider">{title}</span>
      <div className="text-[1rem] font-bold mt-1 truncate">{value}</div>
      {sub && <span className="text-[0.68rem] text-[var(--color-muted)]">{sub}</span>}
    </div>
  );
}

function RiskBars({ score, entropy }) {
  const risk = Math.max(0, Math.min(100, score));
  const ent = Math.max(0, Math.min(100, entropy));
  const def = Math.max(0, 100 - risk / 2);
  return (
    <div className="flex flex-col gap-3">
      <BarRow label="Risk" value={risk} invert />
      <BarRow label="Entropy" value={ent} />
      <BarRow label={score > 50 ? "Defense" : "Savunma"} value={def} />
    </div>
  );
}

function BarRow({ label, value, invert = false }) {
  const color = invert ? (value < 45 ? "bg-red-500" : value < 75 ? "bg-amber-500" : "bg-emerald-500") : (value > 70 ? "bg-emerald-500" : value > 40 ? "bg-amber-500" : "bg-red-500");
  return (
    <div className="flex items-center gap-3">
      <span className="text-xs w-16 text-right text-[var(--color-text-dim)]">{label}</span>
      <div className="flex-1 h-2 rounded-full bg-white/5"><div className={`h-full rounded-full ${color} transition-all`} style={{ width: `${value}%` }} /></div>
      <span className="text-xs w-8 font-semibold">{Math.round(value)}</span>
    </div>
  );
}

function InfoBox({ children }) {
  return <div className="p-3 rounded-xl bg-[var(--color-accent-soft)] border border-[var(--color-accent)]/10 text-xs text-[var(--color-text-dim)] mt-2">{children}</div>;
}

function LogOverlay({ logs, onClose }) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="glass modal-content" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4"><strong>Backend Loglari</strong><button className="btn-ghost !p-1" onClick={onClose}><XIcon /></button></div>
        <pre className="text-xs text-[var(--color-muted)] bg-black/30 p-3 rounded-lg overflow-auto max-h-[60vh] font-mono">{logs || "Henuz log yok."}</pre>
      </div>
    </div>
  );
}

// ─── Icons ───
function HomeIcon({ active }) { return <svg className={`w-4 h-4 ${active ? "text-[var(--color-accent)]" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /><polyline points="9 22 9 12 15 12 15 22" /></svg>; }
function MoonIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" /></svg>; }
function SunIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="4" /><path d="M12 2v2" /><path d="M12 20v2" /><path d="m4.93 4.93 1.41 1.41" /><path d="m17.66 17.66 1.41 1.41" /><path d="M2 12h2" /><path d="M20 12h2" /><path d="m4.93 19.07 1.41-1.41" /><path d="m17.66 6.34 1.41-1.41" /></svg>; }
function SystemIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2" /><line x1="8" y1="21" x2="16" y2="21" /><line x1="12" y1="17" x2="12" y2="21" /></svg>; }
function AnalyzeIcon({ active }) { return <svg className={`w-4 h-4 ${active ? "text-[var(--color-accent)]" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="11" cy="11" r="8" /><path d="m21 21-4.3-4.3" /></svg>; }
function ReportIcon({ active }) { return <svg className={`w-4 h-4 ${active ? "text-[var(--color-accent)]" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" /><path d="M14 2v6h6" /><path d="M16 13H8" /><path d="M16 17H8" /><path d="M10 9H8" /></svg>; }
function BookIcon({ active }) { return <svg className={`w-4 h-4 ${active ? "text-[var(--color-accent)]" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20" /></svg>; }
function GearIcon({ active }) { return <svg className={`w-4 h-4 ${active ? "text-[var(--color-accent)]" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" /><circle cx="12" cy="12" r="3" /></svg>; }
function BotIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 8V4H8" /><rect width="16" height="12" x="4" y="8" rx="2" /><path d="M2 14h2" /><path d="M20 14h2" /><path d="M15 13v2" /><path d="M9 13v2" /></svg>; }
function XIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M18 6 6 18" /><path d="M6 6l12 12" /></svg>; }
function MinimizeIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12h14" /></svg>; }
function ExpandIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M15 3h6v6" /><path d="m21 3-7 7" /><path d="M9 21H3v-6" /><path d="m3 21 7-7" /></svg>; }
function CollapseIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 3v6H3" /><path d="m3 9 7-7" /><path d="M15 21v-6h6" /><path d="m21 15-7 7" /></svg>; }
function ResetIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 12a9 9 0 1 0 3-6.7" /><path d="M3 3v6h6" /></svg>; }
function SendIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m22 2-7 20-4-9-9-4Z" /><path d="M22 2 11 13" /></svg>; }
function EyeIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" /><circle cx="12" cy="12" r="3" /></svg>; }
function EyeOffIcon() { return <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24" /><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" /><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" /><line x1="2" x2="22" y1="2" y2="22" /></svg>; }

// ─── Utilities ───
function splitWords(text) { return (text || "").split(/[,\n;]/).map((s) => s.trim()).filter(Boolean); }
function fmtNum(v) { return Number(v || 0).toLocaleString("tr-TR"); }
function fmtCompact(v) { const n = Number(v || 0); return n >= 1e12 ? n.toExponential(2) : n.toLocaleString("tr-TR"); }
function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }
function riskTone(r = "") { return ["critical", "high"].includes(r?.toLowerCase()) ? "danger" : r?.toLowerCase() === "medium" ? "warning" : "success"; }

function firstEnabledAttackMode(modes = {}) {
  if (modes.dictionary) return "dictionary";
  if (modes.ruleBased) return "rule_based";
  if (modes.hybrid) return "hybrid";
  if (modes.mask || modes.structureBruteforce || modes.benchmark) return "mask";
  return "auto";
}

function loadSavedSettings() {
  if (typeof window === "undefined") return { ...DEFAULT_ANALYZER_SETTINGS };
  try {
    const stored = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) || "{}");
    const { password, lastAnalysisResult, currentReportId, ...safe } = stored || {};
    return { ...DEFAULT_ANALYZER_SETTINGS, ...safe, attackModes: { ...DEFAULT_ANALYZER_SETTINGS.attackModes, ...(safe.attackModes || {}) }, hybridRules: { ...DEFAULT_ANALYZER_SETTINGS.hybridRules, ...(safe.hybridRules || {}) }, onlineSimulation: { ...DEFAULT_ANALYZER_SETTINGS.onlineSimulation, ...(safe.onlineSimulation || {}) } };
  } catch { return { ...DEFAULT_ANALYZER_SETTINGS }; }
}

function saveSettings(state) {
  if (typeof window === "undefined") return;
  const { password, lastAnalysisResult, currentReportId, ...safe } = state || {};
  window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(safe));
}

// ─── Theme persistence ───
function loadTheme() {
  if (typeof window === "undefined") return { ...DEFAULT_THEME };
  try {
    const stored = JSON.parse(window.localStorage.getItem(THEME_STORAGE_KEY) || "{}");
    return normalizeTheme({ ...DEFAULT_THEME, ...stored });
  } catch { return { ...DEFAULT_THEME }; }
}
function saveTheme(theme) {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify(normalizeTheme(theme)));
}
function applyTheme(theme) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const safeTheme = normalizeTheme(theme);
  // Theme mode (resolve "system" to actual)
  let mode = safeTheme.mode || "dark";
  if (mode === "system") {
    mode = window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  root.dataset.theme = mode;
  root.dataset.accent = safeTheme.accent;
  root.dataset.density = safeTheme.density;
  root.dataset.motion = safeTheme.motion;
}

function normalizeTheme(theme = {}) {
  const accentIds = new Set(ACCENT_OPTIONS.map((a) => a.id));
  return {
    mode: THEME_MODES.includes(theme.mode) ? theme.mode : DEFAULT_THEME.mode,
    accent: accentIds.has(theme.accent) ? theme.accent : DEFAULT_THEME.accent,
    density: DENSITY_OPTIONS.includes(theme.density) ? theme.density : DEFAULT_THEME.density,
    motion: MOTION_OPTIONS.includes(theme.motion) ? theme.motion : DEFAULT_THEME.motion,
  };
}

// ─── Recent reports ───
function loadRecentReports() {
  if (typeof window === "undefined") return [];
  try {
    const arr = JSON.parse(window.localStorage.getItem(RECENT_REPORTS_KEY) || "[]");
    return Array.isArray(arr) ? arr.slice(0, MAX_RECENT_REPORTS) : [];
  } catch { return []; }
}
function saveRecentReports(arr) {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(RECENT_REPORTS_KEY, JSON.stringify(arr.slice(0, MAX_RECENT_REPORTS)));
}

// ─── Built-in glossary filter ───
function filterBuiltinGlossary(query, category) {
  const q = (query || "").trim().toLowerCase();
  return BUILTIN_GLOSSARY.filter((t) => {
    if (category && t.category !== category) return false;
    if (!q) return true;
    return [t.title, t.short_definition, t.detailed_explanation, t.category]
      .filter(Boolean)
      .some((s) => s.toLowerCase().includes(q));
  });
}

// ─── Relative time formatter ───
function relTime(ts, lang = "tr") {
  const diff = Math.max(0, Date.now() - (ts || 0));
  const sec = Math.floor(diff / 1000);
  if (sec < 60) return lang === "tr" ? "az once" : "just now";
  const min = Math.floor(sec / 60);
  if (min < 60) return lang === "tr" ? `${min} dk once` : `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return lang === "tr" ? `${hr} sa once` : `${hr}h ago`;
  const day = Math.floor(hr / 24);
  return lang === "tr" ? `${day} gun once` : `${day}d ago`;
}

function normalizeHashComparison(storage) {
  const notes = { md5: ["fast_hash", false, "critical", "Uygun degil."], sha1: ["fast_hash", false, "critical", "Eski ve zayif."], sha256: ["fast_hash", false, "high", "Tek basina onerilmez."], bcrypt: ["slow_password_hash", true, "medium", "Daha uygun."], scrypt: ["slow_password_hash", true, "low", "Guclu."], argon2: ["slow_password_hash", true, "low", "Modern."] };
  return (storage.comparison || []).map((item) => {
    const k = String(item.algorithm || "").toLowerCase();
    const [type, salted, risk, recommendation] = notes[k] || ["unknown", false, "unknown", ""];
    return { algorithm: k.toUpperCase(), type, salted, salted_assumption: salted ? "Salt varsayilir" : "Salt yok", estimated_cpu_crack_time: item.cpu_time, estimated_gpu_crack_time: item.gpu_time, cpu_seconds: item.cpu_seconds, gpu_seconds: item.gpu_seconds, risk, risk_badge: risk.toUpperCase(), recommendation };
  });
}

function contextualText(termId, report) {
  if (termId?.includes("entropy")) return `Bu analizde entropy ${report.entropy?.bits || 0} bit.`;
  if (termId?.includes("found")) return report.why_found_or_not_found || "Secilen simulasyon sinirini anlatir.";
  if (termId?.includes("policy")) return `Policy: ${report.policy_check?.overall || "bilinmiyor"}.`;
  return report.security_verdict?.summary || "Bu kavram guvenlik kararini anlamaya yardimci olur.";
}

async function downloadReport(reportId, format, reportType = "technical") {
  if (!reportId) return;
  const payload = await exportReport({ report_id: reportId, format, report_type: reportType });
  const content = payload.encoding === "base64" ? base64ToBytes(payload.content) : payload.content;
  const blob = new Blob([content], { type: payload.mime_type || "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = payload.filename || `report.${format}`; a.click();
  URL.revokeObjectURL(url);
  return payload;
}

function base64ToBytes(v) { const b = atob(v); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }

// ─── Mount (HMR-safe) ───
const rootEl = document.getElementById("root");
if (rootEl) {
  if (!rootEl._psl_root) {
    rootEl._psl_root = createRoot(rootEl);
  }
  rootEl._psl_root.render(<App />);
}
