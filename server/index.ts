/**
 * ChinaSource API — Express backend
 * Port: 3001 (Vite dev server proxies /api → this)
 *
 * All responses follow { ok: boolean, data?: any, error?: string } envelope.
 */
import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import { read, write, db, getAdmin, updateAdmin } from './db.js';

const PORT = parseInt(process.env.PORT || '3001', 10);
const JWT_SECRET = process.env.JWT_SECRET || 'chinasource-dev-secret-change-in-production';
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.resolve('public', 'uploads');

const app = express();

// CORS — open for development; restrict in production via ALLOWED_ORIGINS env
const ALLOWED_ORIGINS_STR = process.env.ALLOWED_ORIGINS || '*';
let corsOptions;
if (ALLOWED_ORIGINS_STR === '*') {
  corsOptions = { origin: true, credentials: true };
} else {
  const whitelist = ALLOWED_ORIGINS_STR.split(',').map((s) => s.trim()).filter(Boolean);
  corsOptions = {
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      const ok = whitelist.includes(origin) || whitelist.some((p) => origin.match(p));
      cb(ok ? null : new Error(`CORS blocked: ${origin}`), ok);
    },
    credentials: true,
  };
}
app.use(cors(corsOptions));
app.use(express.json({ limit: '10mb' }));

// -------- Static uploads --------
import path from 'node:path';
import fs from 'node:fs';
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
app.use('/uploads', express.static(UPLOAD_DIR));

// In production (Railway etc.), also mount data/ so admin can read content
if (process.env.NODE_ENV !== 'development') {
  app.use('/data', express.static(path.resolve('data')));
}

// -------- Image upload (base64 → file) --------
// Lightweight per-IP rate limit (30 uploads / hour) to prevent disk fill
const uploadCounts = new Map<string, { count: number; resetAt: number }>();
function rateLimitUpload(ip: string): { ok: boolean; retryAfter?: number } {
  const now = Date.now();
  const WINDOW = 60 * 60 * 1000; // 1 hour
  const MAX = 30;
  let entry = uploadCounts.get(ip);
  if (!entry || entry.resetAt < now) {
    entry = { count: 0, resetAt: now + WINDOW };
    uploadCounts.set(ip, entry);
  }
  entry.count++;
  if (entry.count > MAX) {
    return { ok: false, retryAfter: Math.ceil((entry.resetAt - now) / 1000) };
  }
  return { ok: true };
}

app.post('/api/upload', (req, res) => {
  const ip = (req.ip || req.socket.remoteAddress || 'unknown').toString().replace('::ffff:', '');
  const limit = rateLimitUpload(ip);
  if (!limit.ok) {
    res.status(429).json({ ok: false, error: 'Upload rate limit exceeded (30/hour). Please try later.', retryAfter: limit.retryAfter });
    return;
  }
  const { file } = req.body as { file?: string };
  if (!file || typeof file !== 'string') {
    res.status(400).json({ ok: false, error: 'Missing file' }); return;
  }
  const m = file.match(/^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i);
  if (!m) { res.status(400).json({ ok: false, error: 'Invalid data URI' }); return; }
  const mime = m[1];
  const base64 = m[2];
  const ext = mime.split('/')[1].replace('jpeg', 'jpg');
  if (!['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext)) {
    res.status(400).json({ ok: false, error: 'Unsupported image type' }); return;
  }
  try {
    const buf = Buffer.from(base64, 'base64');
    if (buf.length > 5 * 1024 * 1024) {
      res.status(413).json({ ok: false, error: 'File too large (max 5MB)' }); return;
    }
    const filename = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}.${ext}`;
    const filepath = path.join(UPLOAD_DIR, filename);
    fs.writeFileSync(filepath, buf);
    res.json({ ok: true, url: `/uploads/${filename}` });
  } catch (e: any) {
    res.status(500).json({ ok: false, error: e?.message || 'Upload failed' });
  }
});

// -------- Auth middleware --------
export function authRequired(req: express.Request, res: express.Response, next: express.NextFunction) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) { res.status(401).json({ ok: false, error: 'Missing token' }); return; }
  try {
    const payload = jwt.verify(token, JWT_SECRET) as { sub: string };
    (req as any).user = payload.sub;
    next();
  } catch {
    res.status(401).json({ ok: false, error: 'Invalid token' });
  }
}

// -------- Boot --------
read();
console.log(`[api] ChinaSource backend on http://localhost:${PORT} (data: ${process.cwd()}/data/db.json)`);

// -------- Auth --------
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const admin = db().admin;
  if (username === admin.username && password === admin.passwordHash) {
    const token = jwt.sign({ sub: username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, data: { token, username } });
  } else {
    res.status(401).json({ ok: false, error: '用户名或密码不正确' });
  }
});

app.get('/api/auth/me', authRequired, (req, res) => {
  res.json({ ok: true, data: { username: (req as any).user } });
});

// -------- Password change --------
app.patch('/api/auth/password', authRequired, (req, res) => {
  const username = (req as any).user as string;
  const { oldPassword, newPassword } = req.body || {};
  if (!oldPassword || !newPassword) {
    res.status(400).json({ ok: false, error: '旧密码和新密码都不能为空' });
    return;
  }
  if (newPassword.length < 6) {
    res.status(400).json({ ok: false, error: '新密码至少 6 位' });
    return;
  }
  if (oldPassword === newPassword) {
    res.status(400).json({ ok: false, error: '新密码不能与旧密码相同' });
    return;
  }
  const admin = getAdmin(username);
  if (!admin || admin.password !== oldPassword) {
    res.status(401).json({ ok: false, error: '旧密码不正确' });
    return;
  }
  updateAdmin(username, { passwordHash: newPassword });
  res.json({ ok: true });
});

// -------- Site Content --------
app.get('/api/site-content', (_req, res) => {
  res.json({ ok: true, data: db().siteContent });
});

app.put('/api/site-content', authRequired, (req, res) => {
  db().siteContent = { ...db().siteContent, ...req.body };
  write();
  res.json({ ok: true, data: db().siteContent });
});

// -------- Requests --------
app.get('/api/requests', authRequired, (_req, res) => {
  res.json({ ok: true, data: db().requests });
});

app.post('/api/requests', (req, res) => {
  const item = { id: `r${Date.now()}`, createdAt: new Date().toISOString(), status: 'new', ...req.body };
  db().requests.unshift(item);
  write();
  res.status(201).json({ ok: true, data: item });
});

app.patch('/api/requests/:id', authRequired, (req, res) => {
  const idx = db().requests.findIndex((r) => r.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().requests[idx] = { ...db().requests[idx], ...req.body };
  write();
  res.json({ ok: true, data: db().requests[idx] });
});

app.delete('/api/requests/:id', authRequired, (req, res) => {
  const idx = db().requests.findIndex((r) => r.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().requests.splice(idx, 1);
  write();
  res.json({ ok: true });
});

// -------- Contacts --------
app.get('/api/contacts', authRequired, (_req, res) => {
  res.json({ ok: true, data: db().contacts });
});

app.post('/api/contacts', (req, res) => {
  const item = { id: `c${Date.now()}`, createdAt: new Date().toISOString(), read: false, ...req.body };
  db().contacts.unshift(item);
  write();
  res.status(201).json({ ok: true, data: item });
});

app.patch('/api/contacts/:id/read', authRequired, (req, res) => {
  const item = db().contacts.find((c) => c.id === req.params.id);
  if (!item) return res.status(404).json({ ok: false, error: 'Not found' });
  item.read = req.body.read !== false;
  write();
  res.json({ ok: true, data: item });
});

// -------- Customers --------
app.get('/api/customers', authRequired, (_req, res) => {
  res.json({ ok: true, data: db().customers });
});

app.post('/api/customers', authRequired, (req, res) => {
  const item = { id: `cu${Date.now()}`, createdAt: new Date().toISOString(), ...req.body };
  db().customers.unshift(item);
  write();
  res.status(201).json({ ok: true, data: item });
});

app.patch('/api/customers/:id', authRequired, (req, res) => {
  const idx = db().customers.findIndex((c) => c.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().customers[idx] = { ...db().customers[idx], ...req.body };
  write();
  res.json({ ok: true, data: db().customers[idx] });
});

app.delete('/api/customers/:id', authRequired, (req, res) => {
  const idx = db().customers.findIndex((c) => c.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().customers.splice(idx, 1);
  write();
  res.json({ ok: true });
});

// -------- Quotations --------
app.get('/api/quotations', authRequired, (_req, res) => {
  res.json({ ok: true, data: db().quotations });
});

app.post('/api/quotations', authRequired, (req, res) => {
  const item = { id: `q${Date.now()}`, createdAt: new Date().toISOString(), ...req.body };
  db().quotations.unshift(item);
  write();
  res.status(201).json({ ok: true, data: item });
});

app.patch('/api/quotations/:id', authRequired, (req, res) => {
  const idx = db().quotations.findIndex((q) => q.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().quotations[idx] = { ...db().quotations[idx], ...req.body };
  write();
  res.json({ ok: true, data: db().quotations[idx] });
});

app.delete('/api/quotations/:id', authRequired, (req, res) => {
  const idx = db().quotations.findIndex((q) => q.id === req.params.id);
  if (idx < 0) return res.status(404).json({ ok: false, error: 'Not found' });
  db().quotations.splice(idx, 1);
  write();
  res.json({ ok: true });
});

// -------- Dashboard stats --------
app.get('/api/stats', authRequired, (_req, res) => {
  const d = db();
  res.json({
    ok: true,
    data: {
      totalRequests: d.requests.length,
      newRequests: d.requests.filter((r) => r.status === 'new').length,
      totalContacts: d.contacts.length,
      unreadContacts: d.contacts.filter((c) => c.read === false).length,
      totalCustomers: d.customers.length,
      totalQuotations: d.quotations.length,
    },
  });
});

// -------- Health --------
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, uptime: process.uptime() });
});

app.listen(PORT, () => {
  console.log(`[api] Listening on http://localhost:${PORT}`);
});
