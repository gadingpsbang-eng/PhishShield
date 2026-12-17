// Konfigurasi API (akan diisi dari /api/config -> .env, dengan fallback default)
const API_CONFIG = {
  groq: {
    key: "",
    model: "llama-3.3-70b-versatile",
    url: "https://api.groq.com/openai/v1/chat/completions",
  },
  gemini: {
    key: "",
    model: "gemini-1.5-flash",
    url: "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent",
  },
  cohere: {
    key: "",
    model: "command-r-08-2024",
    url: "https://api.cohere.com/v2/chat",
  },
};

async function loadConfig() {
  try {
    const res = await fetch("/api/config", { headers: { "Accept": "application/json" } });
    if (res.ok) {
      const cfg = await res.json();
      API_CONFIG.groq.key = cfg.groqKey || "";
      API_CONFIG.gemini.key = cfg.geminiKey || "";
      API_CONFIG.cohere.key = cfg.cohereKey || "";
      return;
    }
  } catch (_) { /* fallback */ }
}

// Urutan provider yang dicoba
const PROVIDER_ORDER = ["groq", "gemini", "cohere"];

const emailInput = document.getElementById("emailInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const clearBtn = document.getElementById("clearBtn");
const loadingIndicator = document.getElementById("loadingIndicator");
const resultSection = document.getElementById("resultSection");
const statusBadge = document.getElementById("statusBadge");
const suspiciousWordsEl = document.getElementById("suspiciousWords");
const suspiciousLinksEl = document.getElementById("suspiciousLinks");
const analysisExplanationEl = document.getElementById("analysisExplanation");
const recommendationsEl = document.getElementById("recommendations");
const historyList = document.getElementById("historyList");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
const logoutBtn = document.getElementById("logoutBtn");
const charCount = document.getElementById("charCount");
const providerBadge = document.getElementById("providerBadge");

const HISTORY_KEY = "phishshield_history";

function buildPrompt(emailText) {
  return `Anda adalah ahli keamanan siber yang menganalisis email phishing berbahasa Indonesia/Inggris.
Analisis isi email berikut dan kembalikan HASIL HANYA dalam format JSON valid (tanpa markdown, tanpa teks tambahan).

Struktur JSON yang wajib:
{
  "status": "Aman" | "Mencurigakan" | "Berisiko",
  "suspicious_words": ["kata1", "kata2"],
  "suspicious_links": [
    {"url": "http://...", "reason": "alasan singkat"}
  ],
  "explanation": "penjelasan singkat dan jelas dalam bahasa Indonesia",
  "recommendations": ["rekomendasi 1", "rekomendasi 2"]
}

Aturan penilaian:
- "Aman": tidak ada indikasi phishing yang berarti.
- "Mencurigakan": ada beberapa tanda peringatan, perlu kehati-hatian.
- "Berisiko": kuat indikasi phishing/penipuan.
- Jika tidak ada kata/link mencurigakan, kembalikan array kosong.
- suspicious_links.url harus berisi URL yang ditemukan (atau teks link mencurigakan). Jika tidak ada, array kosong.

ISI EMAIL:
"""
${emailText}
"""`;
}

function extractJSON(text) {
  if (!text) throw new Error("Respons AI kosong.");
  // coba ambil blok JSON langsung
  const trimmed = text.trim();
  try {
    return JSON.parse(trimmed);
  } catch (_) {}
  // ambil dari code fence atau teks sekitar
  const match = trimmed.match(/\{[\s\S]*\}/);
  if (match) {
    return JSON.parse(match[0]);
  }
  throw new Error("Format respons AI tidak valid.");
}

function normalizeResult(data) {
  const allowed = ["Aman", "Mencurigakan", "Berisiko"];
  let status = String(data.status || "").trim();
  const lower = status.toLowerCase();
  if (lower === "aman" || lower === "safe") status = "Aman";
  else if (lower === "mencurigakan" || lower === "suspicious") status = "Mencurigakan";
  else if (lower === "berisiko" || lower === "phishing" || lower === "dangerous" || lower === "malicious") status = "Berisiko";
  if (!allowed.includes(status)) status = "Mencurigakan";

  const suspicious_words = Array.isArray(data.suspicious_words)
    ? data.suspicious_words.map((w) => String(w)).filter(Boolean).slice(0, 20)
    : [];
  const suspicious_links = Array.isArray(data.suspicious_links)
    ? data.suspicious_links.map((l) => {
        if (typeof l === "string") return { url: l, reason: "Tautan terdeteksi mencurigakan." };
        return {
          url: String(l.url || l.link || "-"),
          reason: String(l.reason || l.alasan || "Perlu diverifikasi."),
        };
      }).filter((l) => l.url && l.url !== "-").slice(0, 20)
    : [];
  const explanation = String(data.explanation || "Tidak ada penjelasan.").trim();
  const recommendations = Array.isArray(data.recommendations)
    ? data.recommendations.map((r) => String(r)).filter(Boolean).slice(0, 10)
    : ["Selalu verifikasi pengirim sebelum mengklik tautan."];

  // Heuristic adjustment: jika ada link mencurigakan tapi status aman, naikkan
  if (status === "Aman" && (suspicious_links.length > 0 || suspicious_words.length >= 3)) {
    status = "Mencurigakan";
  }
  return { status, suspicious_words, suspicious_links, explanation, recommendations };
}

async function callGroq(prompt) {
  const { key, model, url } = API_CONFIG.groq;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${key}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      messages: [
        { role: "system", content: "Kamu adalah analis phishing. Jawab hanya JSON valid." },
        { role: "user", content: prompt },
      ],
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error?.message || "Groq API error");
  return data.choices?.[0]?.message?.content || "";
}

async function callGemini(prompt) {
  const { key, model } = API_CONFIG.gemini;
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(key)}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.2, responseMimeType: "application/json" },
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error?.message || "Gemini API error");
  const parts = data.candidates?.[0]?.content?.parts || [];
  return parts.map((p) => p.text || "").join("");
}

async function callCohere(prompt) {
  const { key, model, url } = API_CONFIG.cohere;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${key}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      messages: [{ role: "user", content: prompt }],
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.message || data.error || "Cohere API error");
  // v2 chat response shape
  const content = data.message?.content;
  if (Array.isArray(content)) return content.map((c) => c.text || "").join("");
  if (typeof content === "string") return content;
  return data.text || "";
}

async function analyzeWithAI(emailText) {
  const prompt = buildPrompt(emailText);
  let lastError = null;
  for (const provider of PROVIDER_ORDER) {
    try {
      let raw = "";
      if (provider === "groq") raw = await callGroq(prompt);
      else if (provider === "gemini") raw = await callGemini(prompt);
      else if (provider === "cohere") raw = await callCohere(prompt);
      const parsed = extractJSON(raw);
      const normalized = normalizeResult(parsed);
      return { result: normalized, provider };
    } catch (err) {
      lastError = err;
      console.warn(`Provider ${provider} gagal:`, err);
    }
  }
  throw lastError || new Error("Semua provider AI gagal.");
}

function setLoading(isLoading) {
  loadingIndicator.classList.toggle("hidden", !isLoading);
  analyzeBtn.disabled = isLoading;
  analyzeBtn.textContent = isLoading ? "Menganalisis..." : "Analisis dengan AI";
}

function renderResult(result, provider) {
  resultSection.classList.remove("hidden");
  statusBadge.textContent = result.status;
  statusBadge.className = "badge " + result.status.toLowerCase();

  suspiciousWordsEl.innerHTML = "";
  if (result.suspicious_words.length === 0) {
    suspiciousWordsEl.innerHTML = '<span class="tag none">Tidak ada</span>';
  } else {
    result.suspicious_words.forEach((w) => {
      const span = document.createElement("span");
      span.className = "tag";
      span.textContent = w;
      suspiciousWordsEl.appendChild(span);
    });
  }

  suspiciousLinksEl.innerHTML = "";
  if (result.suspicious_links.length === 0) {
    const li = document.createElement("li");
    li.textContent = "Tidak ada tautan mencurigakan terdeteksi.";
    suspiciousLinksEl.appendChild(li);
  } else {
    result.suspicious_links.forEach((l) => {
      const li = document.createElement("li");
      const url = document.createElement("span");
      url.className = "link-url";
      url.textContent = l.url;
      const reason = document.createElement("div");
      reason.className = "link-reason";
      reason.textContent = l.reason;
      li.appendChild(url);
      li.appendChild(reason);
      suspiciousLinksEl.appendChild(li);
    });
  }

  analysisExplanationEl.textContent = result.explanation;

  recommendationsEl.innerHTML = "";
  result.recommendations.forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    recommendationsEl.appendChild(li);
  });

  if (providerBadge) {
    providerBadge.textContent = `Dianalisis oleh: ${provider.toUpperCase()}`;
    providerBadge.classList.remove("hidden");
  }
}

function loadHistory() {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
  } catch {
    return [];
  }
}

function saveHistory(item) {
  const history = loadHistory();
  history.unshift(item);
  localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, 10)));
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function renderHistory() {
  const history = loadHistory();
  if (history.length === 0) {
    historyList.innerHTML = '<p class="empty-state">Belum ada riwayat analisis.</p>';
    return;
  }
  historyList.innerHTML = history
    .map((item) => {
      const statusClass = (item.status || "").toLowerCase();
      const snippet = escapeHtml(item.snippet || "");
      const time = escapeHtml(item.time || "");
      const status = escapeHtml(item.status || "");
      return `
        <div class="history-item">
          <div class="history-info">
            <div class="history-snippet">${snippet}</div>
            <div class="history-time">${time}</div>
          </div>
          <span class="badge ${statusClass}">${status}</span>
        </div>`;
    })
    .join("");
}

function showToast(message, type = "info") {
  let toast = document.querySelector(".toast");
  if (!toast) {
    toast = document.createElement("div");
    toast.className = "toast";
    document.body.appendChild(toast);
  }
  toast.textContent = message;
  toast.className = `toast show ${type}`;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => toast.classList.remove("show"), 2800);
}

function updateCharCount() {
  if (!charCount) return;
  const len = emailInput.value.length;
  charCount.textContent = `${len} karakter`;
}

async function handleAnalyze() {
  const text = emailInput.value.trim();
  if (!text) {
    showToast("Masukkan isi email terlebih dahulu.", "warn");
    emailInput.focus();
    return;
  }
  if (text.length < 15) {
    showToast("Teks email terlalu pendek untuk dianalisis.", "warn");
    return;
  }

  setLoading(true);
  resultSection.classList.add("hidden");
  try {
    const { result, provider } = await analyzeWithAI(text);
    renderResult(result, provider);
    saveHistory({
      snippet: text.slice(0, 90) + (text.length > 90 ? "..." : ""),
      status: result.status,
      time: new Date().toLocaleString("id-ID"),
      provider,
    });
    renderHistory();
    showToast("Analisis selesai.", "success");
  } catch (err) {
    console.error(err);
    showToast("Gagal menganalisis: " + (err.message || "Periksa koneksi/API key."), "error");
  } finally {
    setLoading(false);
  }
}

function handleClear() {
  emailInput.value = "";
  updateCharCount();
  resultSection.classList.add("hidden");
  if (providerBadge) providerBadge.classList.add("hidden");
  emailInput.focus();
}

function handleClearHistory() {
  if (!loadHistory().length) return;
  if (confirm("Hapus semua riwayat analisis?")) {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
    showToast("Riwayat dihapus.", "success");
  }
}

function handleLogout() {
  if (confirm("Keluar dari PhishShield AI? Riwayat lokal akan dihapus dari perangkat ini.")) {
    localStorage.removeItem(HISTORY_KEY);
    emailInput.value = "";
    renderHistory();
    resultSection.classList.add("hidden");
    showToast("Anda telah logout.", "success");
  }
}

analyzeBtn.addEventListener("click", handleAnalyze);
clearBtn.addEventListener("click", handleClear);
clearHistoryBtn.addEventListener("click", handleClearHistory);
logoutBtn.addEventListener("click", handleLogout);
emailInput.addEventListener("input", updateCharCount);

// Ctrl+Enter untuk analisis
emailInput.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    handleAnalyze();
  }
});

// Contoh email untuk demo
const exampleBtn = document.getElementById("exampleBtn");
if (exampleBtn) {
  exampleBtn.addEventListener("click", () => {
    emailInput.value = `Subject: Peringatan Keamanan - Akun Anda Akan Dinonaktifkan!

Yth. Pelanggan,

Kami mendeteksi aktivitas tidak biasa pada akun Anda. Untuk alasan keamanan, akun Anda akan diblokir dalam 24 jam jika Anda tidak memverifikasi identitas Anda.

Segera klik tautan berikut untuk konfirmasi:
http://secure-bank-login-verifikasi.xyz/login

Masukkan username, password, dan kode OTP Anda untuk menghindari penutupan akun permanen.

Terima kasih,
Tim Keamanan Bank`;
    updateCharCount();
    showToast("Contoh email phishing dimuat.", "info");
  });
}

// Init
updateCharCount();
renderHistory();
loadConfig();

// =====================
// Email Reputation Check (AbstractAPI-style)
// =====================
const EMAIL_API_CONFIG = {
  // Isi dengan API key AbstractAPI Email Reputation kamu
  key: "YOUR_ABSTRACTAPI_KEY",
  baseUrl: "https://emailreputation.abstractapi.com/v1/",
};

// Demo fallback (berdasarkan contoh respons yang diberikan)
const DEMO_EMAIL_RESPONSES = {
  "benjamin.richard@abstractapi.com": {
    email_address: "benjamin.richard@abstractapi.com",
    email_deliverability: { status: "deliverable", status_detail: "valid_email", is_format_valid: true, is_smtp_valid: true, is_mx_valid: true },
    email_quality: { score: 0.8, is_free_email: false, is_username_suspicious: false, is_disposable: false, is_catchall: true, is_subaddress: false, is_role: false, is_dmarc_enforced: true, is_spf_strict: true, minimum_age: 1418 },
    email_sender: { email_provider_name: "Google", organization_name: "Abstract API", organization_type: "company" },
    email_domain: { domain: "abstractapi.com", domain_age: 1418, is_live_site: true },
    email_risk: { address_risk_status: "low", domain_risk_status: "low" },
    email_breaches: { total_breaches: 2, date_first_breached: "2018-07-23T14:30:00Z", date_last_breached: "2019-05-24T14:30:00Z", breached_domains: [{ domain: "apollo.io", date_breached: "2018-07-23T14:30:00Z" }, { domain: "canva.com", date_breached: "2019-05-24T14:30:00Z" }] }
  }
};

const emailAddressInput = document.getElementById("emailAddressInput");
const checkEmailBtn = document.getElementById("checkEmailBtn");
const emailCheckLoading = document.getElementById("emailCheckLoading");
const emailCheckResult = document.getElementById("emailCheckResult");

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function yn(val) {
  if (val === true) return "Ya";
  if (val === false) return "Tidak";
  return "-";
}

function setPill(el, text, type) {
  if (!el) return;
  el.textContent = text;
  el.className = "status-pill " + (type || "");
}

function formatDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleDateString("id-ID", { day: "2-digit", month: "short", year: "numeric" });
}

async function fetchEmailReputation(email) {
  // 1) Coba endpoint server lokal (server.js) dulu
  try {
    const localUrl = `/api/check-email?email=${encodeURIComponent(email)}`;
    const localRes = await fetch(localUrl, { headers: { "Accept": "application/json" } });
    if (localRes.ok) {
      const data = await localRes.json();
      return { data, source: data._note ? "demo" : "api" };
    }
  } catch (_) {
    // server lokal tidak tersedia, lanjut ke opsi lain
  }

  // 2) Coba AbstractAPI langsung jika key diisi
  const key = EMAIL_API_CONFIG.key;
  const hasRealKey = key && key !== "YOUR_ABSTRACTAPI_KEY";
  if (hasRealKey) {
    const url = `${EMAIL_API_CONFIG.baseUrl}?api_key=${encodeURIComponent(key)}&email=${encodeURIComponent(email)}`;
    const res = await fetch(url);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error?.message || data.message || "Gagal memeriksa email.");
    return { data, source: "api" };
  }

  // 3) Fallback demo/mock
  const demo = DEMO_EMAIL_RESPONSES[email.toLowerCase()];
  if (demo) return { data: demo, source: "demo" };
  const domain = email.split("@")[1] || "";
  const freeDomains = ["gmail.com","yahoo.com","outlook.com","hotmail.com","icloud.com"];
  const isFree = freeDomains.includes(domain.toLowerCase());
  return {
    data: {
      email_address: email,
      email_deliverability: { status: "unknown", status_detail: "no_api_key", is_format_valid: isValidEmail(email), is_smtp_valid: null, is_mx_valid: null },
      email_quality: { score: 0.5, is_free_email: isFree, is_disposable: false, is_catchall: false, is_role: false, is_dmarc_enforced: null, is_spf_strict: null },
      email_sender: { email_provider_name: isFree ? domain : "-", organization_name: "-" },
      email_domain: { domain: domain, domain_age: null },
      email_risk: { address_risk_status: "unknown", domain_risk_status: "unknown" },
      email_breaches: { total_breaches: 0, breached_domains: [] }
    },
    source: "mock"
  };
}

function renderEmailResult(payload) {
  const { data, source } = payload;
  emailCheckResult.classList.remove("hidden");

  document.getElementById("emailResultAddress").textContent = data.email_address || "-";
  const suggestionEl = document.getElementById("emailResultSuggestion");
  if (data.autocorrect || data.suggested_correction) {
    suggestionEl.textContent = "Maksud Anda: " + (data.autocorrect || data.suggested_correction) + " ?";
    suggestionEl.classList.remove("hidden");
  } else {
    suggestionEl.classList.add("hidden");
  }

  const score = Number(data.email_quality?.score ?? 0);
  const scorePct = Math.round(score * 100);
  const scoreEl = document.getElementById("emailScoreValue");
  scoreEl.textContent = (score).toFixed(2).replace(/\.00$/, ".0");
  const circle = document.getElementById("emailScoreCircle");
  const scoreColor = score >= 0.7 ? "var(--safe-text)" : score >= 0.4 ? "var(--warn-text)" : "var(--danger-text)";
  const scoreBg = score >= 0.7 ? "#dcfce7" : score >= 0.4 ? "#fef9c3" : "#fee2e2";
  circle.style.background = `conic-gradient(${scoreColor} ${scorePct}%, #e2e8f0 ${scorePct}%)`;
  circle.style.setProperty("--score-inner", scoreBg);
  circle.style.color = scoreColor;

  const deliv = data.email_deliverability?.status || "unknown";
  const delivType = deliv === "deliverable" ? "ok" : deliv === "undeliverable" ? "bad" : "warn";
  setPill(document.getElementById("deliverabilityBadge"), "Deliverability: " + deliv, delivType);

  const risk = data.email_risk?.address_risk_status || "unknown";
  const riskType = risk === "low" ? "ok" : risk === "medium" ? "warn" : risk === "high" ? "bad" : "warn";
  setPill(document.getElementById("riskBadge"), "Risiko: " + risk, riskType);

  const disposable = data.email_quality?.is_disposable;
  const dispType = disposable ? "bad" : "muted-pill";
  setPill(document.getElementById("disposableBadge"), disposable ? "Disposable: Ya" : "Disposable: Tidak", dispType);

  const d = data.email_deliverability || {};
  document.getElementById("dStatus").textContent = d.status || "-";
  document.getElementById("dDetail").textContent = d.status_detail || "-";
  document.getElementById("dFormat").textContent = yn(d.is_format_valid);
  document.getElementById("dSmtp").textContent = yn(d.is_smtp_valid);
  document.getElementById("dMx").textContent = yn(d.is_mx_valid);

  const q = data.email_quality || {};
  const r = data.email_risk || {};
  document.getElementById("qFree").textContent = yn(q.is_free_email);
  document.getElementById("qDisposable").textContent = yn(q.is_disposable);
  document.getElementById("qCatchall").textContent = yn(q.is_catchall);
  document.getElementById("qRole").textContent = yn(q.is_role);
  document.getElementById("rAddress").textContent = r.address_risk_status || "-";
  document.getElementById("rDomain").textContent = r.domain_risk_status || "-";

  const dom = data.email_domain || {};
  const s = data.email_sender || {};
  document.getElementById("domName").textContent = dom.domain || "-";
  document.getElementById("domAge").textContent = dom.domain_age ? dom.domain_age + " hari" : "-";
  document.getElementById("sProvider").textContent = s.email_provider_name || "-";
  document.getElementById("sOrg").textContent = s.organization_name || "-";
  document.getElementById("qDmarc").textContent = yn(q.is_dmarc_enforced);
  document.getElementById("qSpf").textContent = yn(q.is_spf_strict);

  const breaches = data.email_breaches || {};
  const total = breaches.total_breaches || 0;
  document.getElementById("breachCount").textContent = total;
  const breachList = document.getElementById("breachList");
  breachList.innerHTML = "";
  const domains = breaches.breached_domains || [];
  if (domains.length === 0) {
    breachList.innerHTML = '<p class="breach-empty">Tidak ada data kebocoran ditemukan.</p>';
  } else {
    domains.forEach((b) => {
      const item = document.createElement("div");
      item.className = "breach-item";
      item.innerHTML = `<span class="breach-domain">${escapeHtml(b.domain)}</span><span class="breach-date">${formatDate(b.date_breached || b.breach_date)}</span>`;
      breachList.appendChild(item);
    });
  }

  const note = document.getElementById("emailApiNote");
  if (source === "demo") note.textContent = "Menampilkan data contoh (demo). Isi EMAIL_API_CONFIG.key di script.js dengan API key AbstractAPI untuk data real-time.";
  else if (source === "mock") note.textContent = "API key belum diisi. Menampilkan estimasi dasar. Isi EMAIL_API_CONFIG.key di script.js untuk hasil real-time dari AbstractAPI.";
  else note.textContent = "Data diambil secara real-time dari AbstractAPI Email Reputation.";
}

async function handleCheckEmail() {
  const email = emailAddressInput.value.trim();
  if (!email) { showToast("Masukkan alamat email terlebih dahulu.", "warn"); emailAddressInput.focus(); return; }
  if (!isValidEmail(email)) { showToast("Format alamat email tidak valid.", "warn"); emailAddressInput.focus(); return; }
  emailCheckLoading.classList.remove("hidden");
  emailCheckResult.classList.add("hidden");
  checkEmailBtn.disabled = true;
  try {
    const payload = await fetchEmailReputation(email);
    renderEmailResult(payload);
    showToast("Pemeriksaan email selesai.", "success");
  } catch (err) {
    console.error(err);
    showToast("Gagal memeriksa email: " + (err.message || "Periksa koneksi/API key."), "error");
  } finally {
    emailCheckLoading.classList.add("hidden");
    checkEmailBtn.disabled = false;
  }
}

if (checkEmailBtn) checkEmailBtn.addEventListener("click", handleCheckEmail);
if (emailAddressInput) emailAddressInput.addEventListener("keydown", (e) => { if (e.key === "Enter") handleCheckEmail(); });
