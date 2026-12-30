require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("better-sqlite3"); // SQLite local
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const http = require("http");
const { Server } = require("socket.io");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const API_KEY = process.env.SCRIPT_API_KEY;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.includes("coloque-uma-senha")) throw new Error("Configure ADMIN_PASSWORD no .env");
if (!API_KEY || API_KEY.includes("troque-")) throw new Error("Configure SCRIPT_API_KEY no .env");
if (!SESSION_SECRET || SESSION_SECRET.includes("troque-")) throw new Error("Configure SESSION_SECRET no .env");

fs.mkdirSync(path.join(__dirname, "data"), { recursive: true });
const db = new Database(path.join(__dirname, "data", "control.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, label TEXT NOT NULL, ip_hash TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  blocked INTEGER NOT NULL DEFAULT 0, block_reason TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL,
  event TEXT NOT NULL, at TEXT NOT NULL
);
`);
const upsert = db.prepare(`INSERT INTO users(id,label,ip_hash,first_seen,last_seen)
 VALUES(@id,@label,@ip_hash,@now,@now)
 ON CONFLICT(id) DO UPDATE SET label=excluded.label, ip_hash=excluded.ip_hash, last_seen=excluded.last_seen`);
const getUser = db.prepare("SELECT * FROM users WHERE id=?");
const addEvent = db.prepare("INSERT INTO events(user_id,event,at) VALUES(?,?,?)");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "scriptcontrol.sid", secret: SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.COOKIE_SECURE === "true", maxAge: 8*60*60*1000 }
}));
app.use(express.static(path.join(__dirname, "public")));
const loginLimit = rateLimit({ windowMs: 15*60*1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const apiLimit = rateLimit({ windowMs: 60*1000, limit: 120, standardHeaders: true, legacyHeaders: false });

function admin(req,res,next) {
  if (req.session && req.session.admin) return next();
  return res.status(401).json({ error: "Faça login novamente." });
}
function safeIpHash(req) {
  // Não armazena o IP bruto. Usa HMAC para contar IPs recorrentes sem expô-los no painel.
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").toString().split(",")[0].trim();
  return crypto.createHmac("sha256", SESSION_SECRET).update(ip).digest("hex").slice(0,24);
}
function snapshot() {
  const users = db.prepare("SELECT id,label,first_seen,last_seen,blocked,block_reason FROM users ORDER BY last_seen DESC").all();
  const total = db.prepare("SELECT COUNT(*) n FROM users").get().n;
  const ips = db.prepare("SELECT COUNT(DISTINCT ip_hash) n FROM users").get().n;
  const blocked = db.prepare("SELECT COUNT(*) n FROM users WHERE blocked=1").get().n;
  const cutoff = new Date(Date.now()-90*1000).toISOString();
  const active = db.prepare("SELECT COUNT(*) n FROM users WHERE last_seen>=? AND blocked=0").get(cutoff).n;
  const accesses = db.prepare("SELECT COUNT(*) n FROM events WHERE event='heartbeat'").get().n;
  return { users, stats: { total, ips, blocked, active, accesses } };
}
function publish() { io.emit("snapshot", snapshot()); }

app.post("/api/login", loginLimit, (req,res) => {
  const password = String(req.body?.password || "");
  const a = Buffer.from(password), b = Buffer.from(ADMIN_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).json({error:"Senha incorreta."});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"Não foi possível iniciar sessão."});
    req.session.admin = true;
    res.json({ok:true});
  });
});
app.post("/api/logout", admin, (req,res) => req.session.destroy(() => res.json({ok:true})));
app.get("/api/dashboard", admin, (req,res) => res.json(snapshot()));
app.post("/api/users/:id/block", admin, (req,res) => {
  const id = String(req.params.id).slice(0,100);
  const reason = String(req.body?.reason || "Bloqueado pelo administrador").slice(0,200);
  const info = db.prepare("UPDATE users SET blocked=1, block_reason=? WHERE id=?").run(reason,id);
  if (!info.changes) return res.status(404).json({error:"Usuário não encontrado."});
  addEvent.run(id,"blocked",new Date().toISOString()); publish(); res.json({ok:true});
});
app.post("/api/users/:id/unblock", admin, (req,res) => {
  const id = String(req.params.id).slice(0,100);
  const info = db.prepare("UPDATE users SET blocked=0, block_reason='' WHERE id=?").run(id);
  if (!info.changes) return res.status(404).json({error:"Usuário não encontrado."});
  addEvent.run(id,"unblocked",new Date().toISOString()); publish(); res.json({ok:true});
});

// Endpoint usado pelo cliente do script. Exige chave privada, nunca a exponha no HTML.
app.post("/api/script/heartbeat", apiLimit, (req,res) => {
  if (req.get("x-script-key") !== API_KEY) return res.status(403).json({allowed:false,error:"Chave inválida."});
  const id = String(req.body?.userId || "").trim().slice(0,100);
  const label = String(req.body?.label || "Usuário").trim().slice(0,80) || "Usuário";
  if (!/^[a-zA-Z0-9_.:-]{3,100}$/.test(id)) return res.status(400).json({allowed:false,error:"Identificador inválido."});
  const now = new Date().toISOString();
  upsert.run({id,label,ip_hash:safeIpHash(req),now});
  const user = getUser.get(id);
  addEvent.run(id,"heartbeat",now);
  publish();
  if (user.blocked) return res.status(403).json({allowed:false,blocked:true,reason:user.block_reason || "Acesso bloqueado."});
  return res.json({allowed:true});
});
app.get("/health", (_,res)=>res.json({ok:true}));
io.use((socket,next)=> {
  const cookie = socket.request.headers.cookie || "";
  // O navegador também precisa da sessão administrativa; Socket.IO compartilha o middleware Express abaixo.
  next();
});
io.on("connection", socket => {
  const req = socket.request;
  if (req.session?.admin) socket.emit("snapshot", snapshot());
});
const sessionMiddleware = app._router.stack.find(x=>x.name==="session")?.handle;
if (sessionMiddleware) io.engine.use(sessionMiddleware);

server.listen(PORT, () => console.log(`Script Control rodando em http://localhost:${PORT}`));
