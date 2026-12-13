'use strict';
/* Hanuman Dhaba – secure real-time ordering server (Live Sync v2.1)
   Express + WebSocket, scrypt-hashed owner PIN (default 123456), HttpOnly sessions,
   per-table QR keys, instant live sync on every order/status/menu/table change. */
const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 3000;
const PROD = process.env.NODE_ENV === 'production';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'state.json');
const PUBLIC_URL = (process.env.PUBLIC_URL || '').replace(/\/$/, '');
const CGST = 0.025, SGST = 0.025;
const SESSION_TTL = 12 * 3600 * 1000;
const TABLE_COUNT = 6;

/* ---------- owner credential (never in client code) ---------- */
function hashPin(pin, salt = crypto.randomBytes(16)) {
  return { salt: salt.toString('hex'), hash: crypto.scryptSync(pin, salt, 64).toString('hex') };
}
function verifyPin(pin, rec) {
  const h = crypto.scryptSync(String(pin), Buffer.from(rec.salt, 'hex'), 64);
  const want = Buffer.from(rec.hash, 'hex');
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}
let ownerPin = process.env.OWNER_PIN || '123456';
if (ownerPin.length < 6) { console.error('OWNER_PIN must be at least 6 characters.'); process.exit(1); }
const OWNER = hashPin(ownerPin);
ownerPin = null;

/* ---------- state + persistence ---------- */
const rid = (n = 16) => crypto.randomBytes(n).toString('hex');
const seed = () => ({
  orderCounter: 1001,
  tables: Array.from({ length: TABLE_COUNT }, (_, i) => ({ id: i + 1, enabled: true, key: rid(12) })),
  menu: [
    ['dish_1','Bajrang Maharaja Desi Thali','Thalis',320,'veg','👑','thali','Dal Makhani, Shahi Paneer, Mix Veg, Jeera Rice, 2 Butter Tandoori Roti, Boondi Raita, Papad & Desi Ghee Gulab Jamun.'],
    ['dish_2','Dal Makhani Handi Tadka','Main Course',210,'veg','🔥','curry','Whole black urad lentils simmered overnight on slow charcoal embers, finished with white makkhan and roasted jeera.'],
    ['dish_3','Paneer Tikka Tandoor Platter','Tandoor & Breads',260,'jain','⭐','tandoor','Chargrilled malai cottage cheese marinated in hung curd, Kashmiri chilli & ajwain, served with mint chutney.'],
    ['dish_4','Stuffed Aloo Paratha & Makkhan','Tandoor & Breads',120,'veg','🧈','tandoor','Tandoor-baked whole wheat paratha stuffed with spiced mashed potatoes, topped with white butter.'],
    ['dish_5','Pindi Chole Bhature Feast','Starters & Chaat',165,'veg','🌶️','chaat','Fluffy golden bhature served with dark spiced Amritsari Pindi Chole, pickled green chillies & tamarind chutney.'],
    ['dish_6','Masala Kulhad Chai','Beverages & Sweets',55,'jain','🍃','lassi','Strong Assam tea brewed with cardamom, fresh ginger, cloves & tulsi served in a clay kulhad.'],
    ['dish_7','Kesar Badam Kulhad Lassi','Beverages & Sweets',95,'jain','🥛','lassi','Thick churned yogurt lassi infused with Kashmiri saffron, roasted almonds, pistachios & malai.'],
    ['dish_8','Desi Ghee Jalebi & Rabri','Beverages & Sweets',135,'jain','🍥','sweet','Hot, crisp saffron-soaked jalebis fried in pure desi ghee, paired with chilled cardamom-almond rabri.']
  ].map(([id,name,category,price,diet,badge,art,desc]) => ({ id,name,category,price,diet,badge,art,available:true,desc })),
  orders: [],
  reviews: []
});
let S;
try { S = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch { S = seed(); }
let saveTimer = null;
function persist() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(S));
      fs.renameSync(tmp, DATA_FILE);
    } catch (e) { console.error('persist failed', e.message); }
  }, 150);
}
persist();

/* ---------- validation helpers ---------- */
const CATS = ['Thalis','Main Course','Tandoor & Breads','Starters & Chaat','Beverages & Sweets'];
const ARTS = ['thali','curry','tandoor','chaat','lassi','sweet'];
const STATUS_FLOW = ['new','cooking','ready','served','completed'];
const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, max);
const int = (v, lo, hi) => { const n = Number(v); return Number.isInteger(n) && n >= lo && n <= hi ? n : null; };
const money = n => Number(n.toFixed(2));
const tableById = id => S.tables.find(t => t.id === id);
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

/* ---------- sessions ---------- */
const sessions = new Map();
function newSession() { const sid = rid(32); sessions.set(sid, Date.now() + SESSION_TTL); return sid; }
function parseCookies(h = '') { const o = {}; h.split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; }
function isOwner(req) {
  const sid = parseCookies(req.headers.cookie).dhaba_sid;
  const exp = sid && sessions.get(sid);
  if (!exp) return false;
  if (exp < Date.now()) { sessions.delete(sid); return false; }
  return true;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of sessions) if (v < n) sessions.delete(k); }, 600000).unref();

/* ---------- snapshots ---------- */
const pubMenu = () => S.menu;
const pubTables = () => S.tables.map(t => ({ id: t.id, enabled: t.enabled }));
const pubReviews = () => S.reviews.slice(0, 50);
function snapshot(role, tableId, event = null) {
  const base = { menu: pubMenu(), tables: pubTables(), reviews: pubReviews(), serverTime: Date.now(), event };
  if (role === 'owner') return { ...base, role, tables: S.tables, orders: S.orders.slice(0, 300) };
  return { ...base, role: 'guest', orders: tableId ? S.orders.filter(o => o.tableId === tableId).slice(0, 30) : [] };
}

/* ---------- app ---------- */
const app = express();
app.disable('x-powered-by');
if (PROD) app.set('trust proxy', 1);
app.use((req, res, next) => { res.locals.nonce = crypto.randomBytes(16).toString('base64'); next(); });
app.use(helmet({
  contentSecurityPolicy: { directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.nonce}'`],
    styleSrc: ["'self'", (req, res) => `'nonce-${res.locals.nonce}'`],
    styleSrcAttr: ["'unsafe-inline'"],
    imgSrc: ["'self'", 'data:'],
    connectSrc: ["'self'", 'ws:', 'wss:'],
    objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"], formAction: ["'self'"]
  } },
  hsts: PROD ? { maxAge: 31536000, includeSubDomains: true } : false,
  referrerPolicy: { policy: 'same-origin' }
}));
app.use(express.json({ limit: '20kb' }));

app.use('/api', (req, res, next) => {
  if (req.method !== 'GET') {
    const origin = req.headers.origin;
    if (origin && new URL(origin).host !== req.headers.host) return res.status(403).json({ error: 'Bad origin' });
    if (req.headers['x-requested-with'] !== 'dhaba') return res.status(403).json({ error: 'Missing header' });
  }
  next();
});
const limiter = (windowMs, max) => rateLimit({ windowMs, max, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many requests. Please slow down.' } });
app.use('/api', limiter(60000, 240));

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
app.get(['/', '/index.html'], (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.type('html').send(html.replace(/<(script|style)(?=[\s>])/g, `<$1 nonce="${res.locals.nonce}"`));
});

/* ----- auth ----- */
let fails = 0, lockUntil = 0;
app.post('/api/login', limiter(15 * 60000, 10), (req, res) => {
  if (Date.now() < lockUntil) return res.status(429).json({ error: 'Too many wrong PINs. Try again in a few minutes.' });
  const pin = clean(req.body.pin, 64);
  if (pin && verifyPin(pin, OWNER)) {
    fails = 0;
    res.cookie('dhaba_sid', newSession(), { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: SESSION_TTL, path: '/' });
    return res.json({ ok: true });
  }
  if (++fails >= 5) { lockUntil = Date.now() + 5 * 60000; fails = 0; }
  res.status(401).json({ error: 'Invalid PIN' });
});
app.post('/api/logout', (req, res) => {
  sessions.delete(parseCookies(req.headers.cookie).dhaba_sid);
  res.clearCookie('dhaba_sid', { path: '/' }); res.json({ ok: true });
});
app.get('/api/state', (req, res) => {
  const owner = isOwner(req);
  const tid = int(req.query.table, 1, TABLE_COUNT), t = tid && tableById(tid);
  const ok = t && req.query.key && safeEq(req.query.key, t.key);
  res.set('Cache-Control', 'no-store');
  res.json(snapshot(owner ? 'owner' : 'guest', ok ? tid : null));
});

/* ----- customer actions ----- */
function guestTable(req, res) {
  const tid = int(req.body.table, 1, TABLE_COUNT), t = tid && tableById(tid);
  if (!t || !req.body.key || !safeEq(req.body.key, t.key)) { res.status(403).json({ error: 'Please scan the QR code on your table to order.' }); return null; }
  if (!t.enabled) { res.status(423).json({ error: 'Ordering is not enabled for this table yet. Please ask staff.' }); return null; }
  return t;
}
app.post('/api/orders', limiter(60000, 12), (req, res) => {
  const t = guestTable(req, res); if (!t) return;
  const lines = Array.isArray(req.body.items) ? req.body.items.slice(0, 30) : [];
  const items = []; const seen = new Set();
  for (const l of lines) {
    const dish = S.menu.find(d => d.id === l.dishId), qty = int(l.qty, 1, 20);
    if (!dish || !qty || seen.has(dish.id)) return res.status(400).json({ error: 'Invalid item in cart.' });
    if (!dish.available) return res.status(409).json({ error: `${dish.name} is sold out.` });
    seen.add(dish.id); items.push({ dishId: dish.id, name: dish.name, price: dish.price, qty });
  }
  if (!items.length) return res.status(400).json({ error: 'Cart is empty.' });
  if (S.orders.filter(o => o.tableId === t.id && o.status === 'new').length >= 5) return res.status(429).json({ error: 'Too many pending orders for this table.' });
  const subtotal = money(items.reduce((s, i) => s + i.price * i.qty, 0));
  const cgst = money(subtotal * CGST), sgst = money(subtotal * SGST);
  const order = { id: `ORD-${S.orderCounter++}`, tableId: t.id, items, notes: clean(req.body.notes, 200), subtotal, cgst, sgst, total: money(subtotal + cgst + sgst),
    status: 'new', createdAt: new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Kolkata' }), ts: Date.now() };
  S.orders.unshift(order);
  persist();
  broadcast({ type: 'NEW_ORDER', orderId: order.id, tableId: t.id, total: order.total });
  res.json({ ok: true, order });
});
app.post('/api/reviews', limiter(10 * 60000, 5), (req, res) => {
  const t = guestTable(req, res); if (!t) return;
  const comment = clean(req.body.comment, 300); if (!comment) return res.status(400).json({ error: 'Please write a comment.' });
  const star = v => int(v, 1, 5) || 5;
  S.reviews.unshift({ id: `rev_${rid(6)}`, tableId: t.id, guestName: clean(req.body.guestName, 40) || 'Happy Guest', taste: star(req.body.taste), service: star(req.body.service), ambiance: star(req.body.ambiance), comment,
    timestamp: new Date().toLocaleString('en-IN', { hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Kolkata' }) });
  S.reviews = S.reviews.slice(0, 200);
  persist();
  broadcast({ type: 'NEW_REVIEW', tableId: t.id });
  res.json({ ok: true });
});

/* ----- owner actions ----- */
const owner = express.Router();
owner.use((req, res, next) => isOwner(req) ? next() : res.status(401).json({ error: 'Owner login required' }));
owner.post('/orders/:id/status', (req, res) => {
  const o = S.orders.find(x => x.id === req.params.id), st = req.body.status;
  if (!o || !STATUS_FLOW.includes(st)) return res.status(400).json({ error: 'Bad request' });
  o.status = st;
  persist();
  broadcast({ type: 'ORDER_STATUS', orderId: o.id, tableId: o.tableId, status: st });
  res.json({ ok: true });
});
owner.post('/menu', (req, res) => {
  const name = clean(req.body.name, 60), desc = clean(req.body.desc, 240), price = int(req.body.price, 1, 10000);
  if (!name || !desc || !price || !CATS.includes(req.body.category)) return res.status(400).json({ error: 'Invalid dish data' });
  S.menu.unshift({ id: `dish_${rid(5)}`, name, desc, price, category: req.body.category, diet: req.body.diet === 'veg' ? 'veg' : 'jain',
    badge: clean(req.body.badge, 4), art: ARTS.includes(req.body.art) ? req.body.art : 'thali', available: true });
  persist();
  broadcast({ type: 'MENU_UPDATED' });
  res.json({ ok: true });
});
owner.post('/menu/:id/toggle', (req, res) => {
  const d = S.menu.find(x => x.id === req.params.id); if (!d) return res.status(404).json({ error: 'Not found' });
  d.available = !d.available;
  persist();
  broadcast({ type: 'MENU_UPDATED' });
  res.json({ ok: true });
});
owner.delete('/menu/:id', (req, res) => {
  S.menu = S.menu.filter(x => x.id !== req.params.id);
  persist();
  broadcast({ type: 'MENU_UPDATED' });
  res.json({ ok: true });
});
owner.post('/tables/:id/enabled', (req, res) => {
  const t = tableById(int(req.params.id, 1, TABLE_COUNT)); if (!t) return res.status(404).json({ error: 'No table' });
  t.enabled = !!req.body.enabled;
  persist();
  broadcast({ type: 'TABLE_UPDATED', tableId: t.id });
  res.json({ ok: true });
});
owner.post('/tables/:id/rotate-key', (req, res) => {
  const t = tableById(int(req.params.id, 1, TABLE_COUNT)); if (!t) return res.status(404).json({ error: 'No table' });
  t.key = rid(12);
  persist();
  broadcast({ type: 'TABLE_ROTATED', tableId: t.id });
  res.json({ ok: true });
});
app.use('/api/owner', owner);
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => { console.error(err.message); res.status(err.status || 500).json({ error: 'Server error' }); });

/* ---------- WebSocket real-time ---------- */
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 1024 });
server.on('upgrade', (req, socket, head) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname !== '/ws' || (req.headers.origin && new URL(req.headers.origin).host !== req.headers.host)) return socket.destroy();
  wss.handleUpgrade(req, socket, head, ws => {
    ws.owner = isOwner(req);
    const tid = int(u.searchParams.get('table'), 1, TABLE_COUNT), t = tid && tableById(tid);
    ws.tableId = t && u.searchParams.get('key') && safeEq(u.searchParams.get('key'), t.key) ? tid : null;
    ws.alive = true;
    ws.on('pong', () => ws.alive = true);
    ws.on('error', () => {});
    ws.send(JSON.stringify(snapshot(ws.owner ? 'owner' : 'guest', ws.tableId, { type: 'CONNECTED' })));
  });
});
function broadcast(event = null) {
  const cache = {};
  for (const ws of wss.clients) {
    if (ws.readyState !== 1) continue;
    const k = ws.owner ? 'o' : ws.tableId || 'g';
    cache[k] ??= JSON.stringify(snapshot(ws.owner ? 'owner' : 'guest', ws.tableId, event));
    ws.send(cache[k]);
  }
}
setInterval(() => wss.clients.forEach(ws => { if (!ws.alive) return ws.terminate(); ws.alive = false; ws.ping(); }), 30000).unref();

server.listen(PORT, () => console.log(`Hanuman Dhaba OMS running on ${PUBLIC_URL || 'http://localhost:' + PORT}`));
