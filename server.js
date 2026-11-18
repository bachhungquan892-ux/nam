// Key server v2: key + mã Admin đều nằm trên server; code chức năng chỉ gửi sau khi đăng nhập đúng.
// Chạy: ADMIN_CODE_HASH="salt:hash" node server.js   (xem README.txt)
const express = require("express");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;
const SINGLE_DEVICE = process.env.SINGLE_DEVICE === "1"; // 1 key chỉ 1 máy
const ADMIN_TTL = 12 * 3600; // phiên admin 12 giờ

// ---- mã Admin: chỉ lưu dạng băm scrypt ----
let ADMIN_SALT = null, ADMIN_HASH = null;
if (process.env.ADMIN_CODE_HASH) {
  const [s, h] = process.env.ADMIN_CODE_HASH.split(":");
  ADMIN_SALT = Buffer.from(s, "hex"); ADMIN_HASH = Buffer.from(h, "hex");
} else if (process.env.ADMIN_CODE) { // chỉ để thử nhanh
  ADMIN_SALT = crypto.randomBytes(16);
  ADMIN_HASH = crypto.scryptSync(process.env.ADMIN_CODE.trim().toUpperCase(), ADMIN_SALT, 64);
} else console.warn("CHƯA đặt ADMIN_CODE_HASH: đăng nhập admin đang TẮT");
function checkAdmin(code) {
  if (!ADMIN_HASH) return false;
  const h = crypto.scryptSync(String(code || "").trim().toUpperCase(), ADMIN_SALT, 64);
  return h.length === ADMIN_HASH.length && crypto.timingSafeEqual(h, ADMIN_HASH);
}

// ---- DB ----
const db = new Database(process.env.DB_PATH || "keys.db");
db.exec(`
CREATE TABLE IF NOT EXISTS keys (key TEXT PRIMARY KEY, owner TEXT, status TEXT NOT NULL DEFAULT 'active', expires_at INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, key TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
`);
for (const sql of [
  "ALTER TABLE keys ADD COLUMN hours INTEGER NOT NULL DEFAULT 0",          // 0 = không giới hạn; tính giờ từ lần đăng nhập đầu
  "ALTER TABLE sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'user'",
]) { try { db.exec(sql); } catch {} }

const now = () => Math.floor(Date.now() / 1000);
const app = express();
if (process.env.TRUST_PROXY) app.set("trust proxy", 1);
app.use(express.json());
app.use((req, res, next) => { // file chạy từ data: URL nên cần CORS mở
  res.set({ "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Allow-Methods": "GET,POST,OPTIONS" });
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// ---- chống dò mã: 5 lần sai/IP -> khoá 5 phút ----
const fails = new Map();
const limited = ip => (fails.get(ip)?.until || 0) > Date.now();
function failed(ip) { const f = fails.get(ip) || { n: 0, until: 0 }; if (++f.n >= 5) { f.until = Date.now() + 300000; f.n = 0; } fails.set(ip, f); }

function keyProblem(row) {
  if (!row) return "Key không tồn tại";
  if (row.status !== "active") return "Key đã bị thu hồi";
  if (row.expires_at && row.expires_at < now()) return "Key đã hết hạn";
  return null;
}
function newSession(key, role) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions (token, key, role, created_at, last_seen) VALUES (?,?,?,?,?)").run(token, key, role, now(), now());
  return token;
}

// ---- xác thực mỗi request (tra DB) ----
function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  const s = db.prepare("SELECT * FROM sessions WHERE token = ?").get(token);
  const deny = m => { if (s) db.prepare("DELETE FROM sessions WHERE token = ?").run(token); return res.status(401).json({ ok: false, error: m }); };
  if (!s) return deny("Phiên không hợp lệ");
  if (s.role === "admin") {
    if (now() - s.created_at > ADMIN_TTL) return deny("Phiên admin đã hết hạn");
    req.role = "admin"; req.keyRow = { owner: "Admin", expires_at: null };
  } else {
    const row = db.prepare("SELECT * FROM keys WHERE key = ?").get(s.key);
    const p = keyProblem(row);
    if (p) return deny(p);
    req.role = "user"; req.keyRow = row;
  }
  db.prepare("UPDATE sessions SET last_seen = ? WHERE token = ?").run(now(), token);
  req.session = s;
  next();
}
const adminOnly = [auth, (req, res, next) => req.role === "admin" ? next() : res.status(403).json({ ok: false, error: "Cần quyền admin" })];

// ---- API client ----
app.post("/login", (req, res) => {
  const ip = req.ip;
  if (limited(ip)) return res.status(429).json({ ok: false, error: "Nhập sai quá nhiều lần. Thử lại sau 5 phút." });
  const code = String(req.body.key || "").trim().toUpperCase();

  if (req.body.mode === "admin") {
    if (!checkAdmin(code)) { failed(ip); return res.status(401).json({ ok: false, error: "Mã admin không đúng" }); }
    fails.delete(ip);
    return res.json({ ok: true, role: "admin", token: newSession("__admin__", "admin"), expires_at: null });
  }

  let row = db.prepare("SELECT * FROM keys WHERE key = ?").get(code);
  if (row && row.status === "active" && row.hours > 0 && !row.expires_at) { // lần đầu dùng: bắt đầu tính giờ
    db.prepare("UPDATE keys SET expires_at = ? WHERE key = ?").run(now() + row.hours * 3600, code);
    row = db.prepare("SELECT * FROM keys WHERE key = ?").get(code);
  }
  const p = keyProblem(row);
  if (p) { failed(ip); return res.status(401).json({ ok: false, error: p }); }
  fails.delete(ip);
  if (SINGLE_DEVICE) db.prepare("DELETE FROM sessions WHERE key = ?").run(code);
  res.json({ ok: true, role: "user", token: newSession(code, "user"), owner: row.owner, expires_at: row.expires_at });
});

app.get("/check", auth, (req, res) => res.json({ ok: true, role: req.role, owner: req.keyRow.owner, expires_at: req.keyRow.expires_at }));
app.post("/logout", auth, (req, res) => { db.prepare("DELETE FROM sessions WHERE token = ?").run(req.session.token); res.json({ ok: true }); });

// code chức năng chỉ trả về cho phiên hợp lệ (admin nhận thêm bảng quản lý key)
app.get("/payload", auth, (req, res) => {
  let p; try { p = JSON.parse(fs.readFileSync(path.join(__dirname, "payload.json"), "utf8")); } catch { return res.status(500).json({ ok: false, error: "Thiếu payload.json" }); }
  res.json({ ok: true, html: p.html, scripts: p.scripts, admin: req.role === "admin" ? p.admin : undefined });
});

// ---- API admin (cần phiên admin) ----
app.post("/admin/keys", adminOnly, (req, res) => {
  const hours = Math.max(0, parseInt(req.body.hours) || 0);
  const count = Math.min(50, Math.max(1, parseInt(req.body.count) || 1));
  const ins = db.prepare("INSERT INTO keys (key, owner, hours, created_at) VALUES (?,?,?,?)");
  const made = [];
  for (let i = 0; i < count; i++) { const k = "TOOL-VIP-" + crypto.randomBytes(4).toString("hex").toUpperCase(); ins.run(k, String(req.body.owner || "").slice(0, 40), hours, now()); made.push(k); }
  res.json({ ok: true, keys: made, hours });
});
app.get("/admin/keys", adminOnly, (req, res) => res.json({ ok: true, keys: db.prepare(
  "SELECT k.*, (SELECT COUNT(*) FROM sessions s WHERE s.key = k.key) AS online FROM keys k ORDER BY created_at DESC").all() }));
app.post("/admin/revoke", adminOnly, (req, res) => {
  const key = String(req.body.key || "");
  if (!db.prepare("UPDATE keys SET status = 'revoked' WHERE key = ?").run(key).changes) return res.status(404).json({ ok: false, error: "Không thấy key" });
  res.json({ ok: true, kicked_sessions: db.prepare("DELETE FROM sessions WHERE key = ?").run(key).changes });
});
app.post("/admin/restore", adminOnly, (req, res) => res.json({ ok: !!db.prepare("UPDATE keys SET status = 'active' WHERE key = ?").run(String(req.body.key || "")).changes }));
app.post("/admin/wipe", adminOnly, (req, res) => {
  if (req.body.confirm !== "XOA-HET") return res.status(400).json({ ok: false, error: 'Gửi {"confirm":"XOA-HET"}' });
  const n = db.prepare("DELETE FROM keys").run().changes; db.prepare("DELETE FROM sessions WHERE role = 'user'").run();
  res.json({ ok: true, deleted_keys: n });
});

app.listen(PORT, () => console.log("Key server chạy ở cổng " + PORT));
