'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const ROOT = __dirname;
const INDEX_FILE = path.join(ROOT, 'index.html');
const KARIM_FILE = path.join(ROOT, 'karim.html');

// Secrets MUST come from environment variables (Railway Variables) — never hardcoded in Git.
const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SUPABASE_SECRET_KEY = (process.env.SUPABASE_SECRET_KEY || '').trim();
const KARIM_PASSWORD = (process.env.KARIM_PASSWORD || '').trim();
const SESSION_SECRET = (process.env.SESSION_SECRET || '').trim() ||
  crypto.createHash('sha256')
    .update(`karim-jihane-v1:${KARIM_PASSWORD || crypto.randomBytes(32).toString('hex')}:${SUPABASE_SECRET_KEY}`)
    .digest();

const SUPABASE_CONFIGURED = Boolean(SUPABASE_URL && SUPABASE_SECRET_KEY);
const KARIM_AUTH_CONFIGURED = Boolean(KARIM_PASSWORD);
const COOKIE_NAME = 'karim_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.mp3': 'audio/mpeg',
  '.m4a': 'audio/mp4',
  '.ogg': 'audio/ogg',
  '.opus': 'audio/opus',
  '.wav': 'audio/wav'
};

// Preload and pre-compress HTML files once at boot
let indexRaw = Buffer.alloc(0);
let indexGzip = Buffer.alloc(0);
let karimRaw = Buffer.alloc(0);
let karimGzip = Buffer.alloc(0);
try {
  indexRaw = fs.readFileSync(INDEX_FILE);
  indexGzip = zlib.gzipSync(indexRaw, { level: 6 });
} catch (err) {
  console.error('Failed to read index.html:', err.message);
  process.exit(1);
}
try {
  karimRaw = fs.readFileSync(KARIM_FILE);
  karimGzip = zlib.gzipSync(karimRaw, { level: 6 });
} catch (err) {
  console.warn('karim.html not found:', err.message);
}

// Simple in-memory rate limiters (reset on process restart)
const syncHits = new Map();
const loginHits = new Map();

function checkRateLimit(store, key, maxHits, windowMs) {
  const now = Date.now();
  const entry = store.get(key);
  if (!entry || now - entry.start > windowMs) {
    store.set(key, { count: 1, start: now });
    return true;
  }
  entry.count += 1;
  return entry.count <= maxHits;
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of syncHits) if (now - v.start > 120000) syncHits.delete(k);
  for (const [k, v] of loginHits) if (now - v.start > 20 * 60000) loginHits.delete(k);
}, 5 * 60000).unref();

function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function sendSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res, status, payload, extraHeaders = {}) {
  sendSecurityHeaders(res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.writeHead(status);
  res.end(JSON.stringify(payload));
}

function serveHtml(req, res, raw, gz, cacheControl, noIndex = false) {
  sendSecurityHeaders(res);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', cacheControl);
  if (noIndex) res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  const accept = req.headers['accept-encoding'] || '';
  if (accept.includes('gzip')) {
    res.setHeader('Content-Encoding', 'gzip');
    res.setHeader('Vary', 'Accept-Encoding');
    res.writeHead(200);
    return res.end(req.method === 'HEAD' ? undefined : gz);
  }
  res.setHeader('Content-Length', raw.length);
  res.writeHead(200);
  res.end(req.method === 'HEAD' ? undefined : raw);
}

function serveStaticWithRange(req, res, filePath, stat, ext) {
  sendSecurityHeaders(res);
  res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', 'public, max-age=86400');

  const range = req.headers.range;
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!match) {
      res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
      return res.end();
    }
    const start = match[1] ? Number(match[1]) : 0;
    const end = match[2] ? Math.min(Number(match[2]), stat.size - 1) : stat.size - 1;
    if (start > end || start >= stat.size) {
      res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
      return res.end();
    }
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${stat.size}`,
      'Content-Length': end - start + 1
    });
    if (req.method === 'HEAD') return res.end();
    return fs.createReadStream(filePath, { start, end }).pipe(res);
  }

  res.writeHead(200, { 'Content-Length': stat.size });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(filePath).pipe(res);
}

function readJsonBody(req, maxBytes = 1200000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const pair of header.split(';')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function isHttps(req) {
  return req.headers['x-forwarded-proto'] === 'https' || Boolean(req.socket.encrypted);
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [data, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    return parsed && parsed.role === 'karim' && Number(parsed.exp) > Date.now();
  } catch {
    return false;
  }
}

function isKarimAuthed(req) {
  if (!KARIM_AUTH_CONFIGURED) return false;
  const cookies = parseCookies(req);
  return verifyToken(cookies[COOKIE_NAME]);
}

function constantTimePasswordMatch(input, expected) {
  const h1 = crypto.createHash('sha256').update(String(input || '')).digest();
  const h2 = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(h1, h2);
}

function str(val, max = 500) {
  if (typeof val !== 'string') return '';
  return val.slice(0, max);
}

function parseDeviceInfo(ua) {
  const s = String(ua || '');
  if (/iPhone/i.test(s)) return 'iPhone';
  if (/iPad/i.test(s)) return 'iPad';
  if (/Android/i.test(s)) return 'Android';
  if (/Windows/i.test(s)) return 'Windows';
  if (/Macintosh|Mac OS X/i.test(s)) return 'Mac';
  if (/Linux/i.test(s)) return 'Linux';
  return '';
}

async function supabaseFetch(endpoint, opts = {}) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${endpoint}`, {
    method: opts.method || 'GET',
    headers: {
      apikey: SUPABASE_SECRET_KEY,
      Authorization: `Bearer ${SUPABASE_SECRET_KEY}`,
      'Content-Type': 'application/json',
      ...(opts.headers || {})
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    signal: AbortSignal.timeout(8000)
  });
  return res;
}

function sanitizeSessionPayload(body, req) {
  const sid = str(body.session_id, 80);
  if (!/^[a-zA-Z0-9_-]{8,80}$/.test(sid)) return null;

  const sig = str(body.signature_data, 260000);
  const safeSig = sig.startsWith('data:image/png;base64,') ? sig : '';

  const treatyRaw = Array.isArray(body.treaty) ? body.treaty : [];
  const treaty = [0, 1, 2, 3].map((i) => Boolean(treatyRaw[i]));

  const punishments = Array.isArray(body.selected_punishments)
    ? body.selected_punishments.slice(0, 12).map((x) => str(x, 40)).filter(Boolean)
    : [];

  const redeemed = {};
  if (body.redeemed_coupons && typeof body.redeemed_coupons === 'object' && !Array.isArray(body.redeemed_coupons)) {
    for (const [k, v] of Object.entries(body.redeemed_coupons).slice(0, 12)) {
      redeemed[str(k, 40)] = str(String(v || ''), 80);
    }
  }

  const openedEnv = {};
  if (body.opened_envelopes && typeof body.opened_envelopes === 'object' && !Array.isArray(body.opened_envelopes)) {
    for (const [k, v] of Object.entries(body.opened_envelopes).slice(0, 12)) {
      openedEnv[str(k, 40)] = Boolean(v);
    }
  }

  const roses = {};
  if (body.collected_roses && typeof body.collected_roses === 'object' && !Array.isArray(body.collected_roses)) {
    for (const [k, v] of Object.entries(body.collected_roses).slice(0, 12)) {
      roses[str(k, 40)] = Boolean(v);
    }
  }

  const drawnJar = Array.isArray(body.drawn_jar_notes)
    ? body.drawn_jar_notes.slice(0, 50).map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n < 100)
    : [];
  const favJar = Array.isArray(body.fav_jar_notes)
    ? body.fav_jar_notes.slice(0, 50).map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n < 100)
    : [];

  const cfgIn = body.config && typeof body.config === 'object' ? body.config : {};
  const config = {
    herName: str(cfgIn.herName, 60) || 'جيهان',
    senderName: str(cfgIn.senderName, 80),
    specialDate: str(cfgIn.specialDate, 60),
    signature: str(cfgIn.signature, 120),
    favCoffee: str(cfgIn.favCoffee, 100),
    favFlower: str(cfgIn.favFlower, 100),
    favPlace: str(cfgIn.favPlace, 120),
    secretNote: str(cfgIn.secretNote, 600)
  };

  const memsIn = Array.isArray(body.custom_memories) ? body.custom_memories.slice(0, 20) : [];
  const custom_memories = memsIn.map((m) => ({
    id: str(m?.id, 60),
    title: str(m?.title, 120),
    date: str(m?.date, 60),
    desc: str(m?.desc, 600),
    img: (typeof m?.img === 'string' && m.img.startsWith('data:image/') && m.img.length < 300000) ? m.img : null
  }));

  return {
    session_id: sid,
    her_name: config.herName,
    sender_name: config.senderName,
    mood_key: str(body.mood_key, 30),
    mood_label: str(body.mood_label, 80),
    envelope_opened: Boolean(body.envelope_opened),
    letter_read: Boolean(body.letter_read),
    promise_stamped: Boolean(body.promise_stamped),
    treaty,
    selected_punishments: punishments,
    custom_punishment: str(body.custom_punishment, 400),
    judge_note: str(body.judge_note, 1000),
    verdict_issued: Boolean(body.verdict_issued),
    verdict_date: str(body.verdict_date, 80),
    signature_data: safeSig,
    forgiven: Boolean(body.forgiven),
    forgive_date: str(body.forgive_date, 80),
    still_mad_count: Math.max(0, Math.min(999, Number(body.still_mad_count) || 0)),
    redeemed_coupons: redeemed,
    opened_envelopes: openedEnv,
    drawn_jar_notes: drawnJar,
    fav_jar_notes: favJar,
    bouquet_revealed: Boolean(body.bouquet_revealed),
    collected_roses: roses,
    config,
    custom_memories,
    device_info: parseDeviceInfo(req.headers['user-agent']),
    happiness_score: Math.max(0, Math.min(100, Math.round(Number(body.happiness_score) || 0))),
    last_event: str(body.event?.label, 200),
    updated_at: new Date().toISOString()
  };
}

async function handleApi(req, res, pathname) {
  // Public sync endpoint called by Jihane's site
  if (pathname === '/api/sync' && req.method === 'POST') {
    const ip = clientIp(req);
    if (!checkRateLimit(syncHits, ip, 120, 60000)) {
      return sendJson(res, 429, { ok: false, error: 'rate_limited' });
    }
    if (!SUPABASE_CONFIGURED) {
      return sendJson(res, 200, { ok: false, configured: false });
    }
    let body;
    try {
      body = await readJsonBody(req, 1200000);
    } catch (err) {
      return sendJson(res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
    }
    const row = sanitizeSessionPayload(body, req);
    if (!row) {
      return sendJson(res, 400, { ok: false, error: 'invalid_session_id' });
    }

    try {
      const up = await supabaseFetch('jihane_sessions?on_conflict=session_id', {
        method: 'POST',
        headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: row
      });
      if (!up.ok) {
        console.error('Supabase session upsert failed:', up.status);
        return sendJson(res, 502, { ok: false, error: 'db_error' });
      }

      if (body.event && typeof body.event === 'object' && body.event.type) {
        const evRow = {
          session_id: row.session_id,
          event_type: str(body.event.type, 50),
          event_label: str(body.event.label, 200) || str(body.event.type, 50),
          payload: body.event.detail ? { detail: str(body.event.detail, 500) } : {}
        };
        const evRes = await supabaseFetch('jihane_events', {
          method: 'POST',
          headers: { Prefer: 'return=minimal' },
          body: evRow
        });
        if (!evRes.ok) {
          console.error('Supabase event insert failed:', evRes.status);
        }
      }

      return sendJson(res, 200, { ok: true });
    } catch (err) {
      console.error('Sync error:', err.message);
      return sendJson(res, 502, { ok: false, error: 'upstream_error' });
    }
  }

  // Karim status check (used by /karim login gate)
  if (pathname === '/api/karim/status' && req.method === 'GET') {
    return sendJson(res, 200, {
      ok: true,
      authenticated: isKarimAuthed(req),
      configured: {
        supabase: SUPABASE_CONFIGURED,
        password: KARIM_AUTH_CONFIGURED
      }
    });
  }

  // Karim login
  if (pathname === '/api/karim/login' && req.method === 'POST') {
    const ip = clientIp(req);
    if (!checkRateLimit(loginHits, ip, 10, 15 * 60000)) {
      return sendJson(res, 429, { ok: false, error: 'rate_limited' });
    }
    if (!KARIM_AUTH_CONFIGURED) {
      return sendJson(res, 503, { ok: false, error: 'missing_password_env' });
    }
    let body;
    try {
      body = await readJsonBody(req, 8192);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'invalid_json' });
    }
    if (!constantTimePasswordMatch(body.password, KARIM_PASSWORD)) {
      return sendJson(res, 401, { ok: false, error: 'invalid_password' });
    }
    const token = signToken({ role: 'karim', exp: Date.now() + SESSION_TTL_MS });
    const secureFlag = isHttps(req) ? '; Secure' : '';
    const cookie = `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secureFlag}`;
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookie });
  }

  // Karim logout
  if (pathname === '/api/karim/logout' && req.method === 'POST') {
    const secureFlag = isHttps(req) ? '; Secure' : '';
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`
    });
  }

  // Karim dashboard data (protected!)
  if (pathname === '/api/karim/data' && req.method === 'GET') {
    if (!isKarimAuthed(req)) {
      return sendJson(res, 401, { ok: false, error: 'unauthorized' });
    }
    if (!SUPABASE_CONFIGURED) {
      return sendJson(res, 200, { ok: false, error: 'supabase_not_configured', sessions: [], events: [] });
    }
    try {
      const [sRes, eRes] = await Promise.all([
        supabaseFetch('jihane_sessions?select=*&order=updated_at.desc&limit=50'),
        supabaseFetch('jihane_events?select=*&order=created_at.desc&limit=150')
      ]);
      if (!sRes.ok || !eRes.ok) {
        console.error('Supabase read error:', sRes.status, eRes.status);
        return sendJson(res, 502, { ok: false, error: 'db_read_error' });
      }
      const sessions = await sRes.json();
      const events = await eRes.json();
      return sendJson(res, 200, { ok: true, sessions, events });
    } catch (err) {
      console.error('Karim data error:', err.message);
      return sendJson(res, 502, { ok: false, error: 'upstream_error' });
    }
  }

  // Delete a test session (protected!)
  if (pathname.startsWith('/api/karim/session/') && req.method === 'DELETE') {
    if (!isKarimAuthed(req)) {
      return sendJson(res, 401, { ok: false, error: 'unauthorized' });
    }
    if (!SUPABASE_CONFIGURED) {
      return sendJson(res, 503, { ok: false, error: 'supabase_not_configured' });
    }
    const sid = pathname.slice('/api/karim/session/'.length);
    if (!/^[a-zA-Z0-9_-]{8,80}$/.test(sid)) {
      return sendJson(res, 400, { ok: false, error: 'invalid_session_id' });
    }
    try {
      const del = await supabaseFetch(`jihane_sessions?session_id=eq.${encodeURIComponent(sid)}`, {
        method: 'DELETE',
        headers: { Prefer: 'return=minimal' }
      });
      if (!del.ok) return sendJson(res, 502, { ok: false, error: 'db_delete_error' });
      return sendJson(res, 200, { ok: true });
    } catch (err) {
      console.error('Delete session error:', err.message);
      return sendJson(res, 502, { ok: false, error: 'upstream_error' });
    }
  }

  return sendJson(res, 404, { ok: false, error: 'not_found' });
}

const server = http.createServer((req, res) => {
  let pathname = '/';
  try {
    pathname = decodeURIComponent(new URL(req.url, `http://${req.headers.host || 'localhost'}`).pathname);
  } catch {
    res.writeHead(400);
    return res.end('Bad Request');
  }

  if (pathname.startsWith('/api/')) {
    handleApi(req, res, pathname).catch((err) => {
      console.error('Unhandled API error:', err.message);
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'server_error' });
    });
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Method Not Allowed');
  }

  if (pathname === '/health') {
    return sendJson(res, 200, {
      status: 'ok',
      supabaseConfigured: SUPABASE_CONFIGURED,
      karimAuthConfigured: KARIM_AUTH_CONFIGURED
    });
  }

  if (pathname === '/' || pathname === '/index.html') {
    return serveHtml(req, res, indexRaw, indexGzip, 'public, max-age=300', false);
  }

  if (pathname === '/karim' || pathname === '/karim/') {
    if (!karimRaw.length) {
      res.writeHead(404);
      return res.end('Not Found');
    }
    return serveHtml(req, res, karimRaw, karimGzip, 'no-store', true);
  }

  // Allow safe static files inside /assets or /audio only (never expose server.js, karim.html, uploads/, etc.)
  const allowedPrefixes = ['/assets/', '/audio/'];
  if (allowedPrefixes.some((p) => pathname.startsWith(p))) {
    const resolved = path.resolve(ROOT, '.' + pathname);
    if (resolved.startsWith(ROOT + path.sep)) {
      try {
        const stat = fs.statSync(resolved);
        if (stat.isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          return serveStaticWithRange(req, res, resolved, stat, ext);
        }
      } catch {
        // Fall through to 404
      }
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});

server.listen(PORT, HOST, () => {
  console.log(`Server ready on http://${HOST}:${PORT} (supabase=${SUPABASE_CONFIGURED}, karimAuth=${KARIM_AUTH_CONFIGURED})`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
