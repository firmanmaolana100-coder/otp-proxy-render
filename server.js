import express from "express";
import nodemailer from "nodemailer";
import jwt from "jsonwebtoken";

const app = express();
app.use(express.json({ limit: "1mb" }));

// ====== ENV ======
const {
  SMTP_HOST,
  SMTP_PORT,
  SMTP_SECURE,
  SMTP_USER,
  SMTP_PASS,
  OTP_FROM,
  JWT_SECRET,
  ALLOWED_BASE,          // contoh: https://api.webkamu.com
  OTP_ALLOW_EMAIL,       // contoh: fgd68824@gmail.com (opsional biar hanya email kamu)
  PORT
} = process.env;

function must(name) {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env: ${name}`);
  return v;
}

const OTP_TTL_MS = 5 * 60 * 1000;      // 5 menit
const TOKEN_TTL = "15m";
const RESEND_COOLDOWN_MS = 60 * 1000;  // 1 menit
const MAX_ATTEMPTS = 5;

// ====== OTP STORE (memory) ======
// Karena Render free bisa restart sewaktu-waktu, OTP bisa hilang. Tapi untuk sederhana, ini cukup.
const otpStore = new Map(); // email -> { otp, expiresAt, attemptsLeft, resendAfter }

// ====== MAILER ======
const transporter = nodemailer.createTransport({
  host: must("SMTP_HOST"),
  port: Number(must("SMTP_PORT")),
  secure: String(SMTP_SECURE || "true") === "true",
  auth: {
    user: must("SMTP_USER"),
    pass: must("SMTP_PASS"),
  },
});

function isValidEmail(email) {
  return typeof email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function genOtp6() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

function allowlistCheck(url) {
  const base = (ALLOWED_BASE || "").trim();
  if (!base) return true; // tidak disarankan, tapi dibiarkan kalau kamu belum isi
  return typeof url === "string" && url.startsWith(base);
}

function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing Bearer token" });
  try {
    req.user = jwt.verify(token, must("JWT_SECRET"));
    next();
  } catch {
    return res.status(403).json({ error: "Invalid/expired token" });
  }
}

// ====== CORS (biar Firebase Hosting bisa akses Render) ======
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*"); // kalau mau lebih aman, ganti ke domain web.app kamu
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// ====== Health check ======
app.get("/", (req, res) => res.send("OK - OTP Proxy Backend"));

// ====== REQUEST OTP ======
app.post("/request-otp", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    if (!isValidEmail(email)) return res.status(400).json({ error: "Email tidak valid" });

    // Opsional: kunci hanya untuk email kamu
    if (OTP_ALLOW_EMAIL && email !== OTP_ALLOW_EMAIL.toLowerCase()) {
      return res.status(403).json({ error: "Email tidak diizinkan" });
    }

    const now = Date.now();
    const existing = otpStore.get(email);
    if (existing && now < existing.resendAfter) {
      const wait = Math.ceil((existing.resendAfter - now) / 1000);
      return res.status(429).json({ error: `Terlalu cepat. Coba lagi dalam ${wait} detik.` });
    }

    const otp = genOtp6();
    otpStore.set(email, {
      otp,
      expiresAt: now + OTP_TTL_MS,
      attemptsLeft: MAX_ATTEMPTS,
      resendAfter: now + RESEND_COOLDOWN_MS,
    });

    await transporter.sendMail({
      from: OTP_FROM || SMTP_USER,
      to: email,
      subject: "Kode OTP",
      text: `Kode OTP kamu: ${otp}\nBerlaku 5 menit. Jangan bagikan ke siapapun.`,
    });

    return res.json({ message: "OTP dikirim ke email. Berlaku 5 menit." });
  } catch (err) {
    return res.status(500).json({ error: `Gagal kirim OTP: ${err?.message || String(err)}` });
  }
});

// ====== VERIFY OTP ======
app.post("/verify-otp", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();

  if (!isValidEmail(email)) return res.status(400).json({ error: "Email tidak valid" });
  if (!otp) return res.status(400).json({ error: "OTP wajib diisi" });

  const rec = otpStore.get(email);
  if (!rec) return res.status(400).json({ error: "OTP tidak ditemukan. Minta OTP dulu." });

  const now = Date.now();
  if (now > rec.expiresAt) {
    otpStore.delete(email);
    return res.status(400).json({ error: "OTP kedaluwarsa. Minta OTP lagi." });
  }

  rec.attemptsLeft -= 1;

  if (otp !== rec.otp) {
    if (rec.attemptsLeft <= 0) {
      otpStore.delete(email);
      return res.status(429).json({ error: "Terlalu banyak percobaan. Minta OTP baru." });
    }
    otpStore.set(email, rec);
    return res.status(401).json({ error: `OTP salah. Sisa percobaan: ${rec.attemptsLeft}` });
  }

  otpStore.delete(email);
  const token = jwt.sign({ email }, must("JWT_SECRET"), { expiresIn: TOKEN_TTL });
  return res.json({ token });
});

// ====== PROXY (protected) ======
app.post("/api/proxy", auth, async (req, res) => {
  try {
    const { url, method = "GET", headers = {}, body } = req.body || {};
    if (!url || typeof url !== "string") return res.status(400).json({ error: "url wajib diisi" });

    if (!allowlistCheck(url)) {
      return res.status(403).json({ error: "URL tidak diizinkan (cek ALLOWED_BASE)" });
    }

    const resp = await fetch(url, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });

    const contentType = resp.headers.get("content-type") || "text/plain; charset=utf-8";
    const raw = await resp.text();
    res.status(resp.status);
    res.setHeader("Content-Type", contentType);
    return res.send(raw);
  } catch (err) {
    return res.status(500).json({ error: String(err?.message || err) });
  }
});

app.listen(Number(PORT || 10000), () => {
  console.log("Server running on port", PORT || 10000);
});
