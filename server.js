'use strict';
// Noah Delivery Services: zero-dependency Node server (Node >= 22.5) with SQLite.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PROD = process.env.NODE_ENV === 'production';
const ADMIN_USER = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASSWORD || '';
const STATUSES = ['Order Received','Processing','Package Dispatched','In Transit','Arrived at Sorting Facility','Out for Delivery','Delivered','Delivery Attempted','On Hold'];

if (!ADMIN_PASS || ADMIN_PASS.length < 10) {
  console.error('Set ADMIN_PASSWORD (min 10 characters) in the environment. See .env.example.');
  process.exit(1);
}
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'noah.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS shipments(
 tracking_number TEXT PRIMARY KEY, sender TEXT NOT NULL, receiver TEXT NOT NULL,
 origin TEXT NOT NULL, destination TEXT NOT NULL, description TEXT NOT NULL,
 ship_date TEXT, eta TEXT, status TEXT NOT NULL, location TEXT,
 created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS history(
 id INTEGER PRIMARY KEY AUTOINCREMENT, tracking_number TEXT NOT NULL REFERENCES shipments(tracking_number),
 status TEXT NOT NULL, location TEXT, note TEXT, time INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);`);

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const safeEq = (a, b) => { const x = sha(a), y = sha(b); return crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y)); };
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const genTN = () => 'NDS-' + Array.from(crypto.randomBytes(10), b => ALPHA[b % ALPHA.length]).join('');
const exists = tn => !!db.prepare('SELECT 1 FROM shipments WHERE tracking_number=?').get(tn);
const newTN = () => { let t; do t = genTN(); while (exists(t)); return t; };

// Simple in-memory rate limiter
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now(); const a = (hits.get(key) || []).filter(t => now - t < windowMs);
  a.push(now); hits.set(key, a); return a.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some(t => now - t < 900000)) hits.delete(k); db.prepare('DELETE FROM sessions WHERE expires<?').run(now); }, 600000).unref();

const shipment = tn => {
  const s = db.prepare('SELECT * FROM shipments WHERE tracking_number=?').get(tn);
  if (!s) return null;
  const history = db.prepare('SELECT status,location,note,time FROM history WHERE tracking_number=? ORDER BY id').all(tn);
  return { tn: s.tracking_number, sender: s.sender, receiver: s.receiver, origin: s.origin, destination: s.destination,
    description: s.description, shipDate: s.ship_date, eta: s.eta, status: s.status, location: s.location, created: s.created, updated: s.updated, history };
};

function cookies(req) { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; }
function sessionOk(req) { const t = cookies(req).nds_session; if (!t) return false; const r = db.prepare('SELECT expires FROM sessions WHERE token_hash=?').get(sha(t)); return !!r && r.expires > Date.now(); }
function csrfOk(req) { const o = req.headers.origin; return !o || new URL(o).host === req.headers.host; }

const send = (res, code, body, headers = {}) => {
  const isObj = typeof body === 'object';
  res.writeHead(code, { 'Content-Type': isObj ? 'application/json' : 'text/plain', 'Cache-Control': 'no-store', ...headers });
  res.end(isObj ? JSON.stringify(body) : body);
};
const readBody = req => new Promise((ok, no) => { let d = ''; req.on('data', c => { d += c; if (d.length > 20000) { no(new Error('too large')); req.destroy(); } }); req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch { no(new Error('bad json')); } }); });
const str = (v, max = 200) => String(v == null ? '' : v).trim().slice(0, max);
const dateOk = v => v === '' || /^\d{4}-\d{2}-\d{2}$/.test(v);

function clean(b) {
  const d = { sender: str(b.sender), receiver: str(b.receiver), origin: str(b.origin), destination: str(b.destination), description: str(b.description, 500),
    shipDate: str(b.shipDate, 10), eta: str(b.eta, 10), status: str(b.status), location: str(b.location), note: str(b.note, 300) };
  if (!d.sender || !d.receiver || !d.origin || !d.destination || !d.description) return { error: 'Sender, receiver, origin, destination and description are required.' };
  if (!STATUSES.includes(d.status)) return { error: 'Invalid status.' };
  if (!dateOk(d.shipDate) || !dateOk(d.eta)) return { error: 'Dates must be YYYY-MM-DD.' };
  return { d };
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'" };

async function api(req, res, url) {
  const ip = req.socket.remoteAddress; const m = req.method; const p = url.pathname;
  let mt;
  if (m === 'GET' && (mt = p.match(/^\/api\/track\/([A-Za-z0-9-]{6,30})$/))) {
    if (limited('t' + ip, 60, 60000)) return send(res, 429, { error: 'Too many requests. Please wait a minute.' });
    const s = shipment(mt[1].toUpperCase());
    return s ? send(res, 200, s) : send(res, 404, { error: 'No package found for that tracking number.' });
  }
  if (p === '/api/admin/login' && m === 'POST') {
    if (limited('l' + ip, 8, 900000)) return send(res, 429, { error: 'Too many login attempts. Try again in 15 minutes.' });
    const b = await readBody(req);
    if (safeEq(str(b.username), ADMIN_USER) & safeEq(str(b.password, 200), ADMIN_PASS)) {
      const token = crypto.randomBytes(32).toString('hex');
      db.prepare('INSERT INTO sessions VALUES(?,?)').run(sha(token), Date.now() + 8 * 3600000);
      return send(res, 200, { ok: true }, { 'Set-Cookie': `nds_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${PROD ? '; Secure' : ''}` });
    }
    return send(res, 401, { error: 'Incorrect username or password.' });
  }
  if (!p.startsWith('/api/admin/')) return send(res, 404, { error: 'Not found' });
  if (p === '/api/admin/me') return send(res, 200, { admin: sessionOk(req) });
  if (!sessionOk(req)) return send(res, 401, { error: 'Please log in.' });
  if (m !== 'GET' && !csrfOk(req)) return send(res, 403, { error: 'Bad origin.' });
  if (p === '/api/admin/logout' && m === 'POST') { const t = cookies(req).nds_session; if (t) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha(t)); return send(res, 200, { ok: true }, { 'Set-Cookie': 'nds_session=; Max-Age=0; Path=/' }); }
  if (p === '/api/admin/new-tn' && m === 'GET') return send(res, 200, { tn: newTN() });
  if (p === '/api/admin/shipments' && m === 'GET') {
    const q = (url.searchParams.get('q') || '').toUpperCase().replace(/[^A-Z0-9-]/g, '');
    const rows = db.prepare('SELECT tracking_number FROM shipments WHERE tracking_number LIKE ? ORDER BY created DESC LIMIT 500').all('%' + q + '%');
    return send(res, 200, rows.map(r => shipment(r.tracking_number)));
  }
  if (p === '/api/admin/shipments' && m === 'POST') {
    const { d, error } = clean(await readBody(req)); if (error) return send(res, 400, { error });
    let tn = newTN(); const now = Date.now();
    db.exec('BEGIN');
    try {
      db.prepare('INSERT INTO shipments VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(tn, d.sender, d.receiver, d.origin, d.destination, d.description, d.shipDate, d.eta, d.status, d.location, now, now);
      db.prepare('INSERT INTO history(tracking_number,status,location,note,time) VALUES(?,?,?,?,?)').run(tn, d.status, d.location, d.note || 'Shipment created', now);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); return send(res, 500, { error: 'Could not create shipment.' }); }
    return send(res, 201, shipment(tn));
  }
  if ((mt = p.match(/^\/api\/admin\/shipments\/([A-Z0-9-]{6,30})$/)) && m === 'PUT') {
    const old = shipment(mt[1]); if (!old) return send(res, 404, { error: 'Shipment not found.' });
    const { d, error } = clean(await readBody(req)); if (error) return send(res, 400, { error });
    const now = Date.now();
    db.prepare('UPDATE shipments SET sender=?,receiver=?,origin=?,destination=?,description=?,ship_date=?,eta=?,status=?,location=?,updated=? WHERE tracking_number=?')
      .run(d.sender, d.receiver, d.origin, d.destination, d.description, d.shipDate, d.eta, d.status, d.location, now, old.tn);
    if (d.status !== old.status || d.location !== (old.location || '') || d.note)
      db.prepare('INSERT INTO history(tracking_number,status,location,note,time) VALUES(?,?,?,?,?)').run(old.tn, d.status, d.location, d.note, now);
    return send(res, 200, shipment(old.tn));
  }
  return send(res, 404, { error: 'Not found' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
    if (PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    let f = url.pathname === '/' ? '/index.html' : url.pathname;
    const full = path.join(__dirname, 'public', path.normalize(f).replace(/^(\.\.[/\\])+/, ''));
    if (!full.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, 'Not found');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream' });
    fs.createReadStream(full).pipe(res);
  } catch (e) { if (!res.headersSent) send(res, 400, { error: 'Bad request.' }); }
});
server.listen(PORT, () => console.log(`Noah Delivery Services running on port ${PORT}`));
