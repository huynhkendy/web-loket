require("dotenv").config();
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const QRCode = require("qrcode");
const sqlite3 = require("sqlite3").verbose();
const PayOS = require("@payos/node");
const nodemailer = require("nodemailer");

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use((req, res, next) => {
  if (/^\/(?:\.env(?:\..*)?|data\.db(?:\..*)?|server\.js|package(?:-lock)?\.json)$/i.test(req.path)) {
    return res.status(404).end();
  }
  next();
});
app.use(express.static(__dirname));

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_URL = process.env.PUBLIC_URL || `http://localhost:${PORT}`;
const SESSION_COOKIE = "locket_session";
const SESSION_DAYS = 30;
const dbPath = process.env.DATA_DB_PATH
  ? path.resolve(process.env.DATA_DB_PATH)
  : path.join(__dirname, "data.db");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    ref TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS reset_tokens (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS topups (
    order_code INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    coins INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    paid_at TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS coin_balance (
    user_id TEXT PRIMARY KEY,
    coins INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS user_packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    duration_days INTEGER,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    purchased_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS orders (
    code TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    amount INTEGER NOT NULL,
    coins INTEGER NOT NULL,
    locket TEXT NOT NULL,
    zalo TEXT NOT NULL,
    note TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

const payosConfigured = Boolean(process.env.PAYOS_CLIENT_ID && process.env.PAYOS_API_KEY && process.env.PAYOS_CHECKSUM_KEY);
const payOS = payosConfigured ? new PayOS(process.env.PAYOS_CLIENT_ID, process.env.PAYOS_API_KEY, process.env.PAYOS_CHECKSUM_KEY) : null;
const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_PORT && process.env.SMTP_USER && process.env.SMTP_PASS);
const mailer = smtpConfigured ? nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT),
  secure: Number(process.env.SMTP_PORT) === 465,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
}) : null;

function run(sql, params = []) {
  return new Promise((resolve, reject) => db.run(sql, params, function (error) {
    if (error) reject(error); else resolve({ changes: this.changes, lastID: this.lastID });
  }));
}
function get(sql, params = []) {
  return new Promise((resolve, reject) => db.get(sql, params, (error, row) => {
    if (error) reject(error); else resolve(row);
  }));
}
function all(sql, params = []) {
  return new Promise((resolve, reject) => db.all(sql, params, (error, rows) => {
    if (error) reject(error); else resolve(rows || []);
  }));
}
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, (error, key) => {
    if (error) reject(error); else resolve({ hash: key.toString("hex"), salt });
  }));
}
async function verifyPassword(password, hash, salt) {
  const result = await hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(result.hash, "hex"), Buffer.from(hash, "hex"));
}
function parseCookie(header = "") {
  return Object.fromEntries(header.split(";").map((x) => x.trim().split("=")).filter((x) => x.length === 2).map(([k, v]) => [k, decodeURIComponent(v)]));
}
function setSessionCookie(res, token) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
}
function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}
async function currentUser(req) {
  const token = parseCookie(req.headers.cookie)[SESSION_COOKIE];
  if (!token) return null;
  const session = await get("SELECT user_id,expires_at FROM sessions WHERE token=?", [token]);
  if (!session || session.expires_at < Date.now()) return null;
  return get("SELECT id,name,phone,email,ref,created_at FROM users WHERE id=?", [session.user_id]);
}
function requireAuth(req, res, next) {
  currentUser(req).then((user) => {
    if (!user) return res.status(401).json({ error: "Vui lòng đăng nhập." });
    req.user = user;
    next();
  }).catch((error) => {
    console.error("Auth middleware error:", error);
    res.status(500).json({ error: "Không xác thực được tài khoản." });
  });
}
function createOrderCode() {
  return Math.floor(1000000000 + Math.random() * 9000000000);
}

app.post("/api/auth/register", async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const ref = String(req.body?.ref || "").trim();
  if (!name || !phone || !email || password.length < 6) return res.status(400).json({ error: "Vui lòng nhập đầy đủ thông tin và mật khẩu tối thiểu 6 ký tự." });
  try {
    const existing = await get("SELECT id FROM users WHERE phone=? OR email=?", [phone, email]);
    if (existing) return res.status(409).json({ error: "Số điện thoại hoặc email đã được đăng ký." });
    const id = crypto.randomUUID();
    const passwordData = await hashPassword(password);
    await run("INSERT INTO users(id,name,phone,email,password_hash,password_salt,ref) VALUES(?,?,?,?,?,?,?)", [id, name, phone, email, passwordData.hash, passwordData.salt, ref]);
    await run("INSERT INTO coin_balance(user_id,coins) VALUES(?,0)", [id]);
    const token = crypto.randomBytes(32).toString("hex");
    await run("INSERT INTO sessions(token,user_id,expires_at,created_at) VALUES(?,?,?,?)", [token, id, Date.now() + SESSION_DAYS * 86400000, Date.now()]);
    setSessionCookie(res, token);
    res.status(201).json({ user: { id, name, phone, email, ref } });
  } catch (error) {
    console.error("Register error:", error);
    res.status(500).json({ error: "Không tạo được tài khoản." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const login = String(req.body?.login || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!login || !password) return res.status(400).json({ error: "Vui lòng nhập tài khoản và mật khẩu." });
  try {
    const user = await get("SELECT * FROM users WHERE lower(phone)=? OR lower(email)=? OR lower(name)=?", [login, login, login]);
    if (!user || !(await verifyPassword(password, user.password_hash, user.password_salt))) return res.status(401).json({ error: "Sai tài khoản hoặc mật khẩu." });
    const token = crypto.randomBytes(32).toString("hex");
    await run("INSERT INTO sessions(token,user_id,expires_at,created_at) VALUES(?,?,?,?)", [token, user.id, Date.now() + SESSION_DAYS * 86400000, Date.now()]);
    setSessionCookie(res, token);
    res.json({ user: { id: user.id, name: user.name, phone: user.phone, email: user.email, ref: user.ref } });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Không đăng nhập được." });
  }
});

app.post("/api/auth/logout", async (req, res) => {
  const token = parseCookie(req.headers.cookie)[SESSION_COOKIE];
  if (token) await run("DELETE FROM sessions WHERE token=?", [token]).catch(() => {});
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ user: req.user }));

app.post("/api/auth/forgot", async (req, res) => {
  const contact = String(req.body?.contact || "").trim().toLowerCase();
  if (!contact) return res.status(400).json({ error: "Vui lòng nhập email hoặc số điện thoại." });
  const user = await get("SELECT id,email FROM users WHERE lower(email)=? OR phone=?", [contact, contact]);
  if (user) {
    if (!mailer) return res.status(503).json({ error: "SMTP chưa cấu hình. Hãy đặt SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS trong .env." });
    try {
      const token = crypto.randomBytes(32).toString("hex");
      await run("INSERT INTO reset_tokens(token,user_id,expires_at) VALUES(?,?,?)", [token, user.id, Date.now() + 3600000]);
      await mailer.sendMail({
        from: process.env.SMTP_FROM || process.env.SMTP_USER,
        to: user.email,
        subject: "Khôi phục mật khẩu Locket Gold",
        html: `<p>Bấm liên kết sau để đặt lại mật khẩu (hết hạn sau 1 giờ):</p><p><a href="${PUBLIC_URL}/account.html?reset=${token}">${PUBLIC_URL}/account.html?reset=${token}</a></p>`
      });
    } catch (error) {
      console.error("Forgot password email error:", error);
      return res.status(500).json({ error: "Không gửi được email khôi phục." });
    }
  }
  res.json({ ok: true });
});

app.post("/api/auth/reset", async (req, res) => {
  const token = String(req.body?.token || "");
  const password = String(req.body?.password || "");
  if (!token || password.length < 6) return res.status(400).json({ error: "Liên kết hoặc mật khẩu không hợp lệ." });
  const reset = await get("SELECT user_id,expires_at,used FROM reset_tokens WHERE token=?", [token]);
  if (!reset || reset.used || reset.expires_at < Date.now()) return res.status(400).json({ error: "Liên kết khôi phục đã hết hạn hoặc không hợp lệ." });
  const passwordData = await hashPassword(password);
  await run("UPDATE users SET password_hash=?,password_salt=? WHERE id=?", [passwordData.hash, passwordData.salt, reset.user_id]);
  await run("UPDATE reset_tokens SET used=1 WHERE token=?", [token]);
  await run("DELETE FROM sessions WHERE user_id=?", [reset.user_id]);
  res.json({ ok: true });
});

app.get("/api/account/me", requireAuth, async (req, res) => {
  const balance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
  const packages = await all("SELECT id,package_name,duration_days,status,purchased_at,expires_at FROM user_packages WHERE user_id=? ORDER BY purchased_at DESC", [req.user.id]);
  res.json({ user: req.user, coins: balance?.coins || 0, packages });
});

app.put("/api/account/profile", requireAuth, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!name || !phone || !email) return res.status(400).json({ error: "Vui lòng nhập đầy đủ hồ sơ." });
  try {
    await run("UPDATE users SET name=?,phone=?,email=? WHERE id=?", [name, phone, email, req.user.id]);
    res.json({ user: { ...req.user, name, phone, email } });
  } catch (error) {
    console.error("Profile update error:", error);
    res.status(409).json({ error: "Số điện thoại hoặc email đã được sử dụng." });
  }
});

app.post("/api/topup/create", requireAuth, async (req, res) => {
  const amount = Number(req.body?.amount);
  if (!Number.isInteger(amount) || amount < 1000) return res.status(400).json({ error: "Số tiền nạp tối thiểu là 1.000đ." });
  if (!payOS) return res.status(503).json({ error: "Chưa cấu hình PayOS." });
  const orderCode = createOrderCode();
  const coins = amount / 1000;
  try {
    const payment = await payOS.createPaymentLink({ orderCode, amount, description: "TNH300720", cancelUrl: `${PUBLIC_URL}/account.html?topup=cancel`, returnUrl: `${PUBLIC_URL}/account.html?topup=success` });
    await run("INSERT INTO topups(order_code,user_id,amount,coins,status) VALUES(?,?,?,?, 'PENDING')", [orderCode, req.user.id, amount, coins]);
    const qrDataUrl = await QRCode.toDataURL(payment.qrCode || payment.checkoutUrl);
    res.json({ orderCode, amount, coins, description: "TNH300720", qrDataUrl, checkoutUrl: payment.checkoutUrl });
  } catch (error) {
    console.error("PayOS create payment error:", error);
    res.status(500).json({ error: "Không tạo được hóa đơn PayOS." });
  }
});

app.post("/api/payos/webhook", async (req, res) => {
  if (!payOS) return res.status(503).json({ error: "PayOS chưa cấu hình." });
  let webhookData;
  try { webhookData = payOS.verifyPaymentWebhookData(req.body); } catch (error) { return res.status(400).json({ error: "Webhook PayOS không hợp lệ." }); }
  const orderCode = Number(webhookData?.orderCode);
  if (!Number.isInteger(orderCode)) return res.status(400).json({ error: "Webhook thiếu orderCode." });
  try {
    await run("BEGIN IMMEDIATE");
    const updated = await run("UPDATE topups SET status='PAID',paid_at=datetime('now') WHERE order_code=? AND status!='PAID'", [orderCode]);
    if (updated.changes === 1) {
      const topup = await get("SELECT user_id,coins FROM topups WHERE order_code=?", [orderCode]);
      await run("INSERT INTO coin_balance(user_id,coins) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET coins=coins+excluded.coins", [topup.user_id, topup.coins]);
    }
    await run("COMMIT");
    res.json({ received: true });
  } catch (error) {
    await run("ROLLBACK").catch(() => {});
    console.error("Webhook database error:", error);
    res.status(500).json({ error: "Không cập nhật được giao dịch." });
  }
});

app.get("/api/topup/status/:orderCode", requireAuth, async (req, res) => {
  const orderCode = Number(req.params.orderCode);
  if (!Number.isInteger(orderCode)) return res.status(400).json({ error: "Mã nạp không hợp lệ." });
  const topup = await get("SELECT order_code,amount,coins,status FROM topups WHERE order_code=? AND user_id=?", [orderCode, req.user.id]);
  if (!topup) return res.status(404).json({ error: "Không tìm thấy mã nạp." });
  const balance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
  res.json({ ...topup, balance: balance?.coins || 0 });
});

app.get("/api/coin/balance", requireAuth, async (req, res) => {
  const balance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
  res.json({ coins: balance?.coins || 0 });
});

app.post("/api/packages/purchase", requireAuth, async (req, res) => {
  const name = String(req.body?.packageName || "");
  const packages = { "Gói 1 Năm": { coins: 69, days: 365 }, "Gói Vĩnh Viễn": { coins: 99, days: null } };
  const selected = packages[name];
  if (!selected) return res.status(400).json({ error: "Gói không hợp lệ." });
  try {
    await run("BEGIN IMMEDIATE");
    const balance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
    if ((balance?.coins || 0) < selected.coins) {
      await run("ROLLBACK");
      return res.status(400).json({ error: `Chưa đủ coin. Cần ${selected.coins} coin.` });
    }
    await run("UPDATE coin_balance SET coins=coins-? WHERE user_id=?", [selected.coins, req.user.id]);
    const expires = selected.days ? `datetime('now','+${selected.days} days')` : "NULL";
    await run(`INSERT INTO user_packages(user_id,package_name,duration_days,status,expires_at) VALUES(?, ?, ?, 'ACTIVE', ${expires})`, [req.user.id, name, selected.days]);
    await run("COMMIT");
    const nextBalance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
    res.json({ ok: true, coins: nextBalance?.coins || 0, packageName: name });
  } catch (error) {
    await run("ROLLBACK").catch(() => {});
    console.error("Package purchase error:", error);
    res.status(500).json({ error: "Không mua được gói." });
  }
});

app.post("/api/orders/create", requireAuth, async (req, res) => {
  const packageName = String(req.body?.packageName || "");
  const locket = String(req.body?.locket || "").trim();
  const zalo = String(req.body?.zalo || "").trim();
  const note = String(req.body?.note || "").trim();
  const packages = {
    "Gói 1 Năm": { amount: 69000, coins: 69, days: 365 },
    "Gói Vĩnh Viễn": { amount: 99000, coins: 99, days: null }
  };
  const selected = packages[packageName];
  if (!selected || !locket || !zalo) return res.status(400).json({ error: "Vui lòng nhập đầy đủ gói, Locket và Zalo." });
  const code = `LG${Math.floor(100000 + Math.random() * 900000)}`;
  try {
    await run("BEGIN IMMEDIATE");
    const balance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
    if ((balance?.coins || 0) < selected.coins) {
      await run("ROLLBACK");
      return res.status(400).json({ error: `Chưa đủ coin. Cần ${selected.coins} coin.` });
    }
    await run("UPDATE coin_balance SET coins=coins-? WHERE user_id=?", [selected.coins, req.user.id]);
    await run("INSERT INTO orders(code,user_id,package_name,amount,coins,locket,zalo,note,status) VALUES(?,?,?,?,?,?,?,?, 'PENDING')", [code, req.user.id, packageName, selected.amount, selected.coins, locket, zalo, note]);
    const expires = selected.days ? `datetime('now','+${selected.days} days')` : "NULL";
    await run(`INSERT INTO user_packages(user_id,package_name,duration_days,status,expires_at) VALUES(?, ?, ?, 'ACTIVE', ${expires})`, [req.user.id, packageName, selected.days]);
    await run("COMMIT");
    const nextBalance = await get("SELECT coins FROM coin_balance WHERE user_id=?", [req.user.id]);
    res.json({ ok: true, code, coins: nextBalance?.coins || 0, packageName });
  } catch (error) {
    await run("ROLLBACK").catch(() => {});
    console.error("Order create error:", error);
    res.status(500).json({ error: "Không tạo được đơn." });
  }
});

app.listen(PORT, () => {
  console.log(`Locket Gold production server: ${PUBLIC_URL}`);
  console.log(payosConfigured ? "PayOS configured." : "PayOS not configured.");
  console.log(smtpConfigured ? "SMTP configured." : "SMTP not configured.");
});
