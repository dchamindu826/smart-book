/* LUMI Easy Book server — accounts, saved projects (SQLite) and the Gemini proxy. No npm packages needed (Node 22+). */
'use strict';
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

/* ---------- settings (.env next to this file) ---------- */
const ENV = {};
try { for (const l of fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split('\n')) { const m = /^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/.exec(l); if (m) ENV[m[1]] = m[2].replace(/^['"]|['"]$/g, ''); } } catch {}
const cfg = k => process.env[k] ?? ENV[k] ?? '';
const PORT = +cfg('PORT') || 3000, HOST = cfg('HOST') || '127.0.0.1';
const KEY = cfg('GEMINI_API_KEY');
const MODELS = (cfg('GEMINI_MODELS') || 'gemini-2.5-flash-lite,gemini-3.5-flash-lite').split(',').map(s => s.trim()).filter(Boolean);
const MODELS_BEST = (cfg('GEMINI_MODELS_BEST') || 'gemini-2.5-flash,gemini-3.5-flash-lite').split(',').map(s => s.trim()).filter(Boolean);
const MAX_OUT = +cfg('MAX_OUTPUT_TOKENS') || 16384, RATE = +cfg('RATE_PER_MIN') || 40;
const DATA = cfg('DATA_DIR') || path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });

/* ---------- database ---------- */
const db = new DatabaseSync(path.join(DATA, 'lumi.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, salt TEXT NOT NULL, hash TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kv (user_id INTEGER NOT NULL, store TEXT NOT NULL, key TEXT NOT NULL, value TEXT, rev INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, store, key));
CREATE INDEX IF NOT EXISTS kv_rev ON kv (user_id, rev);`);
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
let REV = db.prepare('SELECT COALESCE(MAX(rev),0) r FROM kv').get().r;
const q = {
  user: db.prepare('SELECT * FROM users WHERE name = ?'),
  addUser: db.prepare('INSERT INTO users (name, salt, hash, created) VALUES (?, ?, ?, ?)'),
  setPw: db.prepare('UPDATE users SET salt = ?, hash = ? WHERE name = ?'),
  sess: db.prepare('SELECT u.id, u.name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.created > ?'),
  addSess: db.prepare('INSERT INTO sessions (token, user_id, created) VALUES (?, ?, ?)'),
  delSess: db.prepare('DELETE FROM sessions WHERE token = ?'),
  changes: db.prepare('SELECT store, key, value, rev, deleted FROM kv WHERE user_id = ? AND rev > ? ORDER BY rev LIMIT 200'),
  ls: db.prepare("SELECT key, value FROM kv WHERE user_id = ? AND store = 'ls' AND deleted = 0"),
  put: db.prepare('INSERT INTO kv (user_id, store, key, value, rev, deleted) VALUES (?, ?, ?, ?, ?, 0) ON CONFLICT (user_id, store, key) DO UPDATE SET value = excluded.value, rev = excluded.rev, deleted = 0'),
  del: db.prepare('UPDATE kv SET value = NULL, rev = ?, deleted = 1 WHERE user_id = ? AND store = ? AND key = ?'),
};

/* ---------- command line: node server.js adduser NAME PASSWORD | passwd NAME PASSWORD | users ---------- */
const [cmd, a1, a2] = process.argv.slice(2);
if (cmd) {
  if (cmd === 'adduser' && a1 && a2) { const s = crypto.randomBytes(16).toString('hex'); q.addUser.run(a1, s, hashPw(a2, s), Date.now()); console.log('User added:', a1); }
  else if (cmd === 'passwd' && a1 && a2) { const s = crypto.randomBytes(16).toString('hex'); console.log(q.setPw.run(s, hashPw(a2, s), a1).changes ? 'Password changed' : 'No such user'); }
  else if (cmd === 'users') console.log(db.prepare('SELECT id, name, datetime(created/1000, "unixepoch") created FROM users').all());
  else console.log('Usage: node server.js adduser NAME PASSWORD | passwd NAME PASSWORD | users');
  process.exit(0);
}

/* ---------- helpers ---------- */
const SESSION_DAYS = 60;
const send = (res, code, obj, headers = {}) => { const b = typeof obj === 'string' ? obj : JSON.stringify(obj); res.writeHead(code, { 'Content-Type': typeof obj === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }); res.end(b); };
const readBody = (req, max) => new Promise((ok, no) => { const ch = []; let n = 0; req.on('data', c => { n += c.length; if (n > max) { no(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else ch.push(c); }); req.on('end', () => ok(Buffer.concat(ch).toString('utf8'))); req.on('error', no); });
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(s => s.trim().split('=')).filter(p => p[0]).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));
const who = req => { const t = cookies(req).lumi; return t ? q.sess.get(t, Date.now() - SESSION_DAYS * 864e5) : null; };
const secure = req => req.headers['x-forwarded-proto'] === 'https';
const hits = new Map();
const limited = (k, max) => { const m = Math.floor(Date.now() / 6e4), e = hits.get(k); if (!e || e.m !== m) { hits.set(k, { m, n: 1 }); return false; } return ++e.n > max; };
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

/* ---------- Gemini ---------- */
async function gemini(body) {
  const contents = [];
  for (const c of Array.isArray(body.contents) ? body.contents : []) {
    const parts = [];
    for (const p of c.parts || []) {
      if (typeof p.text === 'string') parts.push({ text: p.text });
      else if (p.inline_data && /^image\/(jpeg|png|webp)$/.test(p.inline_data.mime_type) && typeof p.inline_data.data === 'string') parts.push({ inline_data: { mime_type: p.inline_data.mime_type, data: p.inline_data.data } });
    }
    if (parts.length) contents.push({ role: c.role === 'model' ? 'model' : 'user', parts });
  }
  if (!contents.length) return [400, { error: 'Empty request' }];
  if (!KEY) return [500, { error: '.env eke GEMINI_API_KEY danna' }];
  const generationConfig = { temperature: 0, maxOutputTokens: MAX_OUT, ...(body.json ? { responseMimeType: 'application/json' } : {}) };
  let last = 'No model answered';
  for (const model of body.tier === 'complex' ? MODELS_BEST : MODELS) {
    let r, d;
    try {
      r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': KEY }, body: JSON.stringify({ contents, generationConfig }), signal: AbortSignal.timeout(180000) });
      d = await r.json().catch(() => ({}));
    } catch (e) { last = 'Network: ' + e.message; continue; }
    if (r.status === 404 || (r.status === 403 && /not available|not found/i.test(d.error?.message || ''))) { last = `${model}: ${d.error?.message || 'not found'}`; continue; }
    if (!r.ok) return [r.status === 429 ? 429 : 502, { error: d.error?.message || `Gemini HTTP ${r.status}` }];
    const cand = d.candidates?.[0];
    const text = (cand?.content?.parts || []).filter(p => !p.thought && typeof p.text === 'string').map(p => p.text).join('');
    if (!cand) return [422, { error: 'Blocked: ' + (d.promptFeedback?.blockReason || 'no answer') }];
    return [200, { text, truncated: cand.finishReason === 'MAX_TOKENS', model }];
  }
  return [502, { error: last }];
}

/* ---------- routes ---------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'), p = url.pathname, ip = req.headers['x-real-ip'] || req.socket.remoteAddress;
  try {
    if (p === '/api/login' && req.method === 'POST') {
      if (limited('login:' + ip, 10)) return send(res, 429, { error: 'Too many tries — wait a minute' });
      const { name, pass } = JSON.parse(await readBody(req, 10000) || '{}');
      const u = name && q.user.get(String(name));
      if (!u || !pass || !crypto.timingSafeEqual(Buffer.from(hashPw(String(pass), u.salt), 'hex'), Buffer.from(u.hash, 'hex'))) return send(res, 401, { error: 'bad_login' });
      const t = crypto.randomBytes(32).toString('hex'); q.addSess.run(t, u.id, Date.now());
      return send(res, 200, { ok: true, user: { id: u.id, name: u.name } }, { 'Set-Cookie': `lumi=${t}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure(req) ? '; Secure' : ''}` });
    }
    if (p === '/api/logout' && req.method === 'POST') { const t = cookies(req).lumi; if (t) q.delSess.run(t); return send(res, 200, { ok: true }, { 'Set-Cookie': 'lumi=; Path=/; Max-Age=0' }); }

    if (p.startsWith('/api/')) {
      const u = who(req); if (!u) return send(res, 401, { error: 'login' });
      if (p === '/api/boot') return send(res, 200, { user: u, rev: REV, ls: Object.fromEntries(q.ls.all(u.id).map(r => [r.key, r.value])) });
      if (p === '/api/changes') { const items = q.changes.all(u.id, +url.searchParams.get('since') || 0); return send(res, 200, { items, more: items.length === 200 }); }
      if (p === '/api/save' && req.method === 'POST') {          // [{store, key, value} | {store, key, del: true}]
        const ops = JSON.parse(await readBody(req, 200 * 1024 * 1024));
        db.exec('BEGIN');
        try { for (const o of ops) { const r = ++REV; if (o.del) q.del.run(r, u.id, String(o.store), String(o.key)); else q.put.run(u.id, String(o.store), String(o.key), String(o.value), r); } db.exec('COMMIT'); }
        catch (e) { db.exec('ROLLBACK'); throw e; }
        return send(res, 200, { ok: true, rev: REV });
      }
      if (p === '/api/gemini' && req.method === 'POST') {
        if (limited('ai:' + u.id, RATE)) return send(res, 429, { error: 'Too many requests' });
        const [code, out] = await gemini(JSON.parse(await readBody(req, 30 * 1024 * 1024)));
        return send(res, code, out);
      }
      return send(res, 404, { error: 'not found' });
    }

    /* static files */
    let f = p === '/' ? '/index.html' : p;
    if (f === '/index.html' && !who(req)) f = '/login.html';
    const fp = path.join(__dirname, 'public', path.normalize(f).replace(/^(\.\.[/\\])+/, ''));
    if (!fp.startsWith(path.join(__dirname, 'public'))) return send(res, 403, 'forbidden');
    fs.readFile(fp, (err, buf) => err ? send(res, 404, 'not found') : (res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream', 'Cache-Control': 'no-cache' }), res.end(buf)));
  } catch (e) { console.error(e); send(res, e.code === 413 ? 413 : 500, { error: e.code === 413 ? 'Too large' : 'Server error' }); }
});
server.listen(PORT, HOST, () => console.log(`LUMI Easy Book on http://${HOST}:${PORT}`));
