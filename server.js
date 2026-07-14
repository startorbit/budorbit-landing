import express from "express";
import nodemailer from "nodemailer";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// --- Fail-fast env check (never print values) ---
const REQUIRED_ENV = ["SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "MAIL_TO", "MAIL_FROM"];
const missing = REQUIRED_ENV.filter((key) => !process.env[key]);
if (missing.length > 0) {
  console.error(`Brak wymaganych zmiennych środowiskowych: ${missing.join(", ")}`);
  process.exit(1);
}

const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, MAIL_TO, MAIL_FROM } = process.env;
const PORT = process.env.PORT || 3000;

const smtpPort = Number(SMTP_PORT);
const transporter = nodemailer.createTransport({
  host: SMTP_HOST,
  port: smtpPort,
  secure: smtpPort === 465,
  requireTLS: smtpPort === 587,
  auth: {
    user: SMTP_USER,
    pass: SMTP_PASS,
  },
});

const app = express();
app.set("trust proxy", 1);

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

app.use(express.urlencoded({ extended: false }));
app.use(express.json());

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

// --- In-memory rate limit per IP ---
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX = 5;
const rateLimitStore = new Map();

function isRateLimited(ip) {
  const now = Date.now();
  const entry = rateLimitStore.get(ip);
  if (!entry || now - entry.windowStart > RATE_LIMIT_WINDOW_MS) {
    rateLimitStore.set(ip, { windowStart: now, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > RATE_LIMIT_MAX;
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of rateLimitStore) {
    if (now - entry.windowStart > RATE_LIMIT_WINDOW_MS) {
      rateLimitStore.delete(ip);
    }
  }
}, RATE_LIMIT_WINDOW_MS).unref();

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function wantsJson(req) {
  const accept = req.headers.accept || "";
  const contentType = req.headers["content-type"] || "";
  return accept.includes("application/json") || contentType.includes("application/json");
}

// Usuwa CR/LF — name i company trafiają do nagłówka Subject (ochrona przed iniekcją nagłówka).
function singleLine(value) {
  return typeof value === "string" ? value.replace(/[\r\n]+/g, " ").trim() : "";
}

function validate(body) {
  const errors = [];
  const name = singleLine(body.name);
  const company = singleLine(body.company);
  const email = typeof body.email === "string" ? body.email.trim() : "";
  const phone = typeof body.phone === "string" ? body.phone.trim() : "";
  const message = typeof body.message === "string" ? body.message.trim() : "";
  const consentRaw = body.consent;
  const consent = consentRaw === true || consentRaw === "true" || consentRaw === "on" || consentRaw === "1";

  if (name.length < 2 || name.length > 100) {
    errors.push("Podaj imię i nazwisko (2–100 znaków).");
  }
  if (company.length < 2 || company.length > 120) {
    errors.push("Podaj nazwę salonu / firmy (2–120 znaków).");
  }
  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRe.test(email) || email.length > 160) {
    errors.push("Podaj poprawny adres e-mail.");
  }
  if (phone.length > 30) {
    errors.push("Numer telefonu jest za długi.");
  }
  if (message.length > 2000) {
    errors.push("Wiadomość jest za długa (maks. 2000 znaków).");
  }
  if (!consent) {
    errors.push("Zgoda na kontakt jest wymagana.");
  }

  return { errors, values: { name, company, email, phone, message, consent } };
}

const PAGE_STYLE = `
  body{margin:0;font-family:"Manrope",system-ui,-apple-system,"Segoe UI",sans-serif;background:#f8fafc;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px;}
  .card{max-width:480px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:40px 32px;text-align:center;box-shadow:0 20px 40px -24px rgba(15,23,42,.25);}
  h1{font-size:1.5rem;font-weight:800;margin:0 0 16px;}
  p{color:#64748b;margin:0 0 24px;}
  ul{text-align:left;color:#dc2626;margin:0 0 24px;padding-left:20px;}
  li{margin-bottom:6px;}
  a.btn{display:inline-block;padding:14px 28px;border-radius:999px;font-weight:800;text-decoration:none;background:#c75c0a;color:#ffffff;}
  a.btn:hover{background:#a54a08;}
`;

function renderErrorPage(errors) {
  const items = errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("");
  return `<!doctype html>
<html lang="pl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nie udało się wysłać zgłoszenia — Budorbit</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>${PAGE_STYLE}</style>
</head>
<body>
  <div class="card">
    <h1>Nie udało się wysłać zgłoszenia</h1>
    <ul>${items}</ul>
    <a class="btn" href="/#demo">← Wróć na stronę</a>
  </div>
</body>
</html>`;
}

function renderSuccessPage() {
  return `<!doctype html>
<html lang="pl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dziękujemy — Budorbit</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>${PAGE_STYLE}</style>
</head>
<body>
  <div class="card">
    <h1>Dziękujemy</h1>
    <p>Odezwiemy się w ciągu 24 h.</p>
    <a class="btn" href="/">← Wróć na stronę</a>
  </div>
</body>
</html>`;
}

function respondSuccess(res, isJsonReq) {
  if (isJsonReq) {
    return res.json({ ok: true });
  }
  return res.send(renderSuccessPage());
}

app.post("/api/demo", async (req, res) => {
  const body = req.body || {};
  const isJsonReq = wantsJson(req);

  // Honeypot — jeśli wypełnione, udawaj sukces i nic nie wysyłaj.
  const honeypot = typeof body.website === "string" ? body.website.trim() : "";
  if (honeypot) {
    console.log("demo lead OK (honeypot)");
    return respondSuccess(res, isJsonReq);
  }

  // Zbyt szybkie wysłanie (<3s od renderu formularza) — traktuj jak bota.
  // Brak ts (np. formularz bez JS) NIE jest traktowany jako bot.
  const ts = body.ts;
  if (ts) {
    const tsNum = Number(ts);
    if (Number.isFinite(tsNum) && Date.now() - tsNum < 3000) {
      console.log("demo lead OK (too fast)");
      return respondSuccess(res, isJsonReq);
    }
  }

  const { errors, values } = validate(body);
  if (errors.length > 0) {
    if (isJsonReq) {
      return res.status(400).json({ ok: false, error: errors.join(" ") });
    }
    return res.status(400).send(renderErrorPage(errors));
  }

  // Rate limit PO walidacji — literówki w formularzu nie zużywają limitu uczciwemu użytkownikowi.
  const ip = req.ip;
  if (isRateLimited(ip)) {
    const msg = "Zbyt wiele zgłoszeń z tego adresu. Spróbuj ponownie za kilkanaście minut.";
    if (isJsonReq) {
      return res.status(429).json({ ok: false, error: msg });
    }
    return res.status(429).send(renderErrorPage([msg]));
  }

  const now = new Date();
  const warsawTime = now.toLocaleString("pl-PL", { timeZone: "Europe/Warsaw" });
  const userAgent = req.headers["user-agent"] || "-";

  const subject = `Demo Budorbit — ${values.company} (${values.name})`;

  const textBody = [
    `Imię i nazwisko: ${values.name}`,
    `Salon / firma: ${values.company}`,
    `E-mail: ${values.email}`,
    `Telefon: ${values.phone || "-"}`,
    `Wiadomość: ${values.message || "-"}`,
    `IP: ${ip}`,
    `User-Agent: ${userAgent}`,
    `Czas: ${warsawTime}`,
  ].join("\n");

  const htmlBody = `
    <h2>Nowe zgłoszenie demo — Budorbit</h2>
    <p><strong>Imię i nazwisko:</strong> ${escapeHtml(values.name)}</p>
    <p><strong>Salon / firma:</strong> ${escapeHtml(values.company)}</p>
    <p><strong>E-mail:</strong> ${escapeHtml(values.email)}</p>
    <p><strong>Telefon:</strong> ${escapeHtml(values.phone || "-")}</p>
    <p><strong>Wiadomość:</strong><br>${escapeHtml(values.message || "-").replace(/\n/g, "<br>")}</p>
    <p><strong>IP:</strong> ${escapeHtml(ip)}</p>
    <p><strong>User-Agent:</strong> ${escapeHtml(userAgent)}</p>
    <p><strong>Czas:</strong> ${escapeHtml(warsawTime)}</p>
  `;

  try {
    await transporter.sendMail({
      from: MAIL_FROM,
      to: MAIL_TO,
      replyTo: values.email,
      subject,
      text: textBody,
      html: htmlBody,
    });
    console.log("demo lead OK");
    return respondSuccess(res, isJsonReq);
  } catch (err) {
    console.log("demo lead FAIL", err && err.code ? err.code : "");
    const msg = "Nie udało się wysłać zgłoszenia. Spróbuj ponownie później lub napisz na kontakt@budorbit.pl.";
    if (isJsonReq) {
      return res.status(500).json({ ok: false, error: msg });
    }
    return res.status(500).send(renderErrorPage([msg]));
  }
});

// Serwuj WYŁĄCZNIE public/ — nigdy roota repo (tam są .env, .git, server.js).
app.use(
  express.static(path.join(__dirname, "public"), {
    dotfiles: "deny",
    index: "index.html",
  })
);

app.listen(PORT, () => {
  console.log(`Budorbit landing running on port ${PORT}`);
});
