const http = require("http");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");

// Load .env (simple loader, no dependency)
function loadEnv(filePath) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}
loadEnv(path.join(__dirname, ".env"));

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Access-Control-Allow-Origin": "*", ...headers });
  res.end(body);
}

function sendJson(res, status, data) {
  send(res, status, JSON.stringify(data), { "Content-Type": "application/json; charset=utf-8" });
}

function serveStatic(reqPath, res) {
  let filePath = reqPath === "/" ? "/index.html" : reqPath;
  // prevent path traversal
  const safePath = path.normalize(filePath).replace(/^(\.\.[\/\\])+/, "");
  const fullPath = path.join(ROOT, safePath);

  if (!fullPath.startsWith(ROOT)) {
    return send(res, 403, "Forbidden");
  }

  fs.readFile(fullPath, (err, data) => {
    if (err) {
      if (err.code === "ENOENT") return send(res, 404, "Not Found");
      return send(res, 500, "Internal Server Error");
    }
    const ext = path.extname(fullPath).toLowerCase();
    const type = MIME[ext] || "application/octet-stream";
    send(res, 200, data, { "Content-Type": type });
  });
}

// Demo response untuk cek email (sesuai format AbstractAPI Email Reputation)
const DEMO_EMAIL = {
  "benjamin.richard@abstractapi.com": {
    email_address: "benjamin.richard@abstractapi.com",
    email_deliverability: {
      status: "deliverable",
      status_detail: "valid_email",
      is_format_valid: true,
      is_smtp_valid: true,
      is_mx_valid: true,
      mx_records: [
        "gmail-smtp-in.l.google.com",
        "alt3.gmail-smtp-in.l.google.com",
        "alt4.gmail-smtp-in.l.google.com",
        "alt1.gmail-smtp-in.l.google.com",
        "alt2.gmail-smtp-in.l.google.com"
      ]
    },
    email_quality: {
      score: 0.8,
      is_free_email: false,
      is_username_suspicious: false,
      is_disposable: false,
      is_catchall: true,
      is_subaddress: false,
      is_role: false,
      is_dmarc_enforced: true,
      is_spf_strict: true,
      minimum_age: 1418
    },
    email_sender: {
      first_name: "Benjamin",
      last_name: "Richard",
      email_provider_name: "Google",
      organization_name: "Abstract API",
      organization_type: "company"
    },
    email_domain: {
      domain: "abstractapi.com",
      domain_age: 1418,
      is_live_site: true,
      registrar: "NAMECHEAP INC",
      registrar_url: "http://www.namecheap.com",
      date_registered: "2020-05-13",
      date_last_renewed: "2024-04-13",
      date_expires: "2025-05-13",
      is_risky_tld: false
    },
    email_risk: { address_risk_status: "low", domain_risk_status: "low" },
    email_breaches: {
      total_breaches: 2,
      date_first_breached: "2018-07-23T14:30:00Z",
      date_last_breached: "2019-05-24T14:30:00Z",
      breached_domains: [
        { domain: "apollo.io", date_breached: "2018-07-23T14:30:00Z" },
        { domain: "canva.com", date_breached: "2019-05-24T14:30:00Z" }
      ]
    }
  }
};

function handleCheckEmailApi(reqUrl, res) {
  const email = (reqUrl.searchParams.get("email") || "").trim().toLowerCase();
  if (!email) return sendJson(res, 400, { error: "Parameter 'email' wajib diisi." });
  const isValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  if (!isValid) return sendJson(res, 400, { error: "Format email tidak valid." });

  // Jika ada API key AbstractAPI di env, proxy ke API asli
  const apiKey = process.env.ABSTRACTAPI_KEY;
  const hasKey = apiKey && apiKey !== "YOUR_ABSTRACTAPI_KEY";
  if (hasKey) {
    const target = `https://emailreputation.abstractapi.com/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
    fetch(target)
      .then(async (r) => {
        const data = await r.json();
        sendJson(res, r.status, data);
      })
      .catch((err) => sendJson(res, 502, { error: "Gagal menghubungi AbstractAPI.", detail: err.message }));
    return;
  }

  // Fallback demo/mock
  if (DEMO_EMAIL[email]) return sendJson(res, 200, DEMO_EMAIL[email]);

  const domain = email.split("@")[1] || "";
  const freeDomains = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com"];
  const isFree = freeDomains.includes(domain);
  return sendJson(res, 200, {
    email_address: email,
    email_deliverability: { status: "unknown", status_detail: "no_api_key_configured", is_format_valid: true, is_smtp_valid: null, is_mx_valid: null, mx_records: [] },
    email_quality: { score: 0.5, is_free_email: isFree, is_username_suspicious: false, is_disposable: false, is_catchall: null, is_subaddress: email.includes("+"), is_role: false, is_dmarc_enforced: null, is_spf_strict: null, minimum_age: null },
    email_sender: { first_name: null, last_name: null, email_provider_name: isFree ? domain : null, organization_name: null, organization_type: null },
    email_domain: { domain, domain_age: null, is_live_site: null, registrar: null, registrar_url: null, date_registered: null, date_last_renewed: null, date_expires: null, is_risky_tld: null },
    email_risk: { address_risk_status: "unknown", domain_risk_status: "unknown" },
    email_breaches: { total_breaches: 0, date_first_breached: null, date_last_breached: null, breached_domains: [] },
    _note: "Mode demo. Set env ABSTRACTAPI_KEY untuk data real-time."
  });
}

const server = http.createServer((req, res) => {
  const reqUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "OPTIONS") {
    return send(res, 204, "", {
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type,Authorization",
    });
  }

  if (req.method === "GET" && reqUrl.pathname === "/api/check-email") {
    return handleCheckEmailApi(reqUrl, res);
  }

  if (req.method === "GET" && reqUrl.pathname === "/api/health") {
    return sendJson(res, 200, { ok: true, service: "PhishShield AI", time: new Date().toISOString() });
  }

  // Config for local frontend (reads from .env)
  if (req.method === "GET" && reqUrl.pathname === "/api/config") {
    return sendJson(res, 200, {
      groqKey: process.env.GROQ_API_KEY || "",
      geminiKey: process.env.GEMINI_API_KEY || "",
      cohereKey: process.env.COHERE_API_KEY || "",
      hasAbstractApiKey: !!(process.env.ABSTRACTAPI_KEY && process.env.ABSTRACTAPI_KEY !== "YOUR_ABSTRACTAPI_KEY"),
    });
  }

  if (req.method === "GET" || req.method === "HEAD") {
    return serveStatic(reqUrl.pathname, res);
  }

  return sendJson(res, 405, { error: "Method not allowed" });
});

server.listen(PORT, () => {
  console.log(`PhishShield AI server running at http://localhost:${PORT}`);
  console.log(`- UI: http://localhost:${PORT}/`);
  console.log(`- API: http://localhost:${PORT}/api/check-email?email=benjamin.richard@abstractapi.com`);
});
