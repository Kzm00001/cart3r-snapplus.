const express = require("express");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error("Set ADMIN_PASSWORD and SESSION_SECRET in your environment.");
  process.exit(1);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10kb" }));
app.use(session({
  name: "cart3r_admin",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 2 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const records = new Map(); // Demo storage only; use a database before production.
const adminLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const publicLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

const normalizePhone = (value) => String(value || "").replace(/[\s().-]/g, "");
const validPhone = (phone) => /^\+[1-9]\d{7,14}$/.test(phone);
const hashCode = (code, salt) => crypto.createHash("sha256").update(`${salt}:${code}`).digest("hex");
const safeEqual = (a, b) => {
  const aa = Buffer.from(a);
  const bb = Buffer.from(b);
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
const requireAdmin = (req, res, next) => req.session.isAdmin ? next() : res.status(401).json({ error: "Connexion administrateur requise." });

app.post("/api/request", publicLimiter, (req, res) => {
  const username = String(req.body.username || "").trim().replace(/^@/, "").slice(0, 40);
  const phone = normalizePhone(req.body.phone);
  if (!username || !validPhone(phone)) return res.status(400).json({ error: "Entre un pseudo et un numéro au format international, par exemple +324..." });
  const existing = records.get(phone);
  records.set(phone, {
    username, phone,
    status: existing?.status === "verified" ? "verified" : "pending",
    codeHash: existing?.codeHash || null,
    salt: existing?.salt || null,
    expiresAt: existing?.expiresAt || null,
    attempts: existing?.attempts || 0,
    createdAt: existing?.createdAt || new Date().toISOString(),
    verifiedAt: existing?.verifiedAt || null
  });
  res.json({ ok: true, message: "Demande enregistrée. Attends que l'administrateur t'envoie un code par SMS." });
});

app.post("/api/verify", publicLimiter, (req, res) => {
  const phone = normalizePhone(req.body.phone);
  const code = String(req.body.code || "").trim();
  const record = records.get(phone);
  if (!record || !record.codeHash || !record.expiresAt) return res.status(400).json({ error: "Aucun code actif pour ce numéro." });
  if (Date.now() > record.expiresAt) return res.status(400).json({ error: "Code expiré. Demande un nouveau code." });
  if (record.attempts >= 5) return res.status(429).json({ error: "Trop de tentatives. Demande un nouveau code à l'administrateur." });
  record.attempts += 1;
  if (!/^\d{6}$/.test(code) || !safeEqual(hashCode(code, record.salt), record.codeHash)) {
    return res.status(400).json({ error: "Code incorrect." });
  }
  record.status = "verified";
  record.verifiedAt = new Date().toISOString();
  record.codeHash = null;
  record.salt = null;
  record.expiresAt = null;
  record.attempts = 0;
  res.json({ ok: true, message: "Numéro vérifié avec succès." });
});

app.post("/api/admin/login", adminLimiter, (req, res) => {
  const password = String(req.body.password || "");
  if (!safeEqual(password, ADMIN_PASSWORD)) return res.status(401).json({ error: "Mot de passe incorrect." });
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: "Erreur de connexion." });
    req.session.isAdmin = true;
    res.json({ ok: true });
  });
});
app.post("/api/admin/logout", requireAdmin, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/admin/records", requireAdmin, (req, res) => {
  const items = [...records.values()].map(({ username, phone, status, createdAt, verifiedAt }) => ({
    username, phone: phone.replace(/(\+\d{2})\d+(\d{2})$/, "$1••••••$2"), status, createdAt, verifiedAt
  })).sort((a,b) => b.createdAt.localeCompare(a.createdAt));
  res.json({ items });
});
app.post("/api/admin/generate-code", requireAdmin, (req, res) => {
  const phone = normalizePhone(req.body.phone);
  const record = records.get(phone);
  if (!record) return res.status(404).json({ error: "Numéro introuvable. Le visiteur doit d'abord envoyer sa demande." });
  if (record.status === "verified") return res.status(400).json({ error: "Ce numéro est déjà vérifié." });
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  record.salt = salt;
  record.codeHash = hashCode(code, salt);
  record.expiresAt = Date.now() + 10 * 60 * 1000;
  record.attempts = 0;
  res.json({ ok: true, phone: record.phone, code, expiresInMinutes: 10, notice: "Envoie ce code toi-même par SMS. Il expire dans 10 minutes." });
});

app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
