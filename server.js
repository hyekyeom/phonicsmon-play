'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const PUBLIC_DIR = path.resolve(process.env.PUBLIC_DIR || path.join(__dirname, 'public'));
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const USERS_DIR = path.join(DATA_DIR, 'users');
const TTS_DIR = path.join(DATA_DIR, 'tts');

fs.mkdirSync(USERS_DIR, { recursive: true });
fs.mkdirSync(TTS_DIR, { recursive: true });

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.css': 'text/css; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8'
};

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB max save payload
const MAX_SESSIONS_PER_USER = 10;

// Simple in-memory rate limit for auth endpoints (40 attempts / 10 min per IP)
const authRateMap = new Map();
function checkAuthRateLimit(ip) {
  const now = Date.now();
  const windowMs = 10 * 60 * 1000;
  let rec = authRateMap.get(ip);
  if (!rec || now - rec.start > windowMs) {
    rec = { start: now, count: 0 };
    authRateMap.set(ip, rec);
  }
  rec.count += 1;
  if (authRateMap.size > 2000) {
    for (const [k, v] of authRateMap.entries()) {
      if (now - v.start > windowMs) authRateMap.delete(k);
    }
  }
  return rec.count <= 40;
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function normalizeUsername(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/\s+/g, ' ');
}

function validateUsername(name) {
  // Allow Korean, English letters, numbers, spaces, underscore, hyphen (2~20 chars)
  if (name.length < 2 || name.length > 20) {
    return '아이디는 2~20글자로 입력해 주세요.';
  }
  if (!/^[\p{L}\p{N}_\- ]+$/u.test(name)) {
    return '아이디는 한글, 영문, 숫자, -, _ 만 사용할 수 있어요.';
  }
  return null;
}

function validatePin(pin) {
  if (typeof pin !== 'string' || pin.length < 4 || pin.length > 24) {
    return '비밀번호(PIN)는 4~24자리로 입력해 주세요.';
  }
  return null;
}

function hashUsername(username) {
  return crypto.createHash('sha256').update(username.toLowerCase()).digest('hex');
}

function userFilePath(userHash) {
  if (!/^[a-f0-9]{64}$/.test(userHash)) return null;
  return path.join(USERS_DIR, `${userHash}.json`);
}

function hashPin(pin, salt) {
  return crypto.scryptSync(pin, salt, 32).toString('hex');
}

function verifyPin(pin, salt, expectedHex) {
  try {
    const actual = Buffer.from(hashPin(pin, salt), 'hex');
    const expected = Buffer.from(expectedHex, 'hex');
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hashToken(secret) {
  return crypto.createHash('sha256').update(secret).digest('hex');
}

function issueSessionToken(userHash) {
  const secret = crypto.randomBytes(32).toString('hex');
  return {
    token: `${userHash}.${secret}`,
    tokenHash: hashToken(secret)
  };
}

function readUser(userHash) {
  const fp = userFilePath(userHash);
  if (!fp || !fs.existsSync(fp)) return null;
  try {
    return JSON.parse(fs.readFileSync(fp, 'utf8'));
  } catch {
    // Fallback to backup copy if primary was somehow interrupted
    const bak = `${fp}.bak`;
    if (fs.existsSync(bak)) {
      try { return JSON.parse(fs.readFileSync(bak, 'utf8')); } catch {}
    }
    return null;
  }
}

function writeUserAtomic(userHash, data) {
  const fp = userFilePath(userHash);
  if (!fp) throw new Error('Invalid user hash');
  const tmp = `${fp}.${process.pid}.${Date.now()}.tmp`;
  const payload = JSON.stringify(data);
  if (fs.existsSync(fp)) {
    try { fs.copyFileSync(fp, `${fp}.bak`); } catch {}
  }
  fs.writeFileSync(tmp, payload, 'utf8');
  fs.renameSync(tmp, fp);
}

function authenticateRequest(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const rawToken = auth.slice(7).trim();
  const parts = rawToken.split('.');
  if (parts.length !== 2) return null;
  const [userHash, secret] = parts;
  if (!/^[a-f0-9]{64}$/.test(userHash) || !/^[a-f0-9]{64}$/.test(secret)) return null;
  const user = readUser(userHash);
  if (!user || !Array.isArray(user.sessions)) return null;
  const tokHash = hashToken(secret);
  const idx = user.sessions.findIndex(s => s && s.hash === tokHash);
  if (idx === -1) return null;
  return { userHash, user, tokenHash: tokHash };
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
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
        reject(Object.assign(new Error('Invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(req, res, pathname) {
  let relPath = pathname === '/' ? '/index.html' : pathname;
  try {
    relPath = decodeURIComponent(relPath);
  } catch {
    res.writeHead(400);
    return res.end('Bad Request');
  }
  const safePath = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }

  let target = fullPath;
  if (fs.existsSync(target) && fs.statSync(target).isDirectory()) {
    target = path.join(target, 'index.html');
  }
  if (!fs.existsSync(target)) {
    // SPA fallback to index.html only for non-file routes
    if (!path.extname(safePath)) {
      target = path.join(PUBLIC_DIR, 'index.html');
    } else {
      res.writeHead(404);
      return res.end('Not Found');
    }
  }

  const ext = path.extname(target).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const noCache = target.endsWith('index.html') || target.endsWith('sw.js') || target.endsWith('manifest.json');

  res.writeHead(200, {
    'Content-Type': mime,
    'Cache-Control': noCache ? 'no-cache, no-store, must-revalidate' : 'public, max-age=300'
  });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(target).pipe(res);
}

const ttsInFlight = new Map();

function sanitizeTtsText(raw) {
  return String(raw || '')
    .replace(/✨/g, '')
    .replace(/[^a-zA-Z0-9\s.,!?'"-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 260);
}

function splitTtsChunks(text, maxLen = 175) {
  if (text.length <= maxLen) return [text];
  const sentences = text.match(/[^.!?]+[.!?]*/g) || [text];
  const chunks = [];
  let cur = '';
  for (const s of sentences) {
    const part = s.trim();
    if (!part) continue;
    if ((cur ? `${cur} ${part}` : part).length <= maxLen) {
      cur = cur ? `${cur} ${part}` : part;
    } else {
      if (cur) chunks.push(cur);
      if (part.length <= maxLen) {
        cur = part;
      } else {
        const words = part.split(/\s+/);
        let wBuf = '';
        for (const w of words) {
          if ((wBuf ? `${wBuf} ${w}` : w).length <= maxLen) {
            wBuf = wBuf ? `${wBuf} ${w}` : w;
          } else {
            if (wBuf) chunks.push(wBuf);
            wBuf = w;
          }
        }
        cur = wBuf;
      }
    }
  }
  if (cur) chunks.push(cur);
  return chunks;
}

async function fetchTtsBuffer(text, slow) {
  const key = crypto.createHash('sha256').update(`${slow ? 'slow2' : 'norm'}:${text.toLowerCase()}`).digest('hex');
  const filePath = path.join(TTS_DIR, `${key}.mp3`);
  if (fs.existsSync(filePath)) {
    const stat = fs.statSync(filePath);
    if (stat.size > 100) return fs.readFileSync(filePath);
  }
  if (ttsInFlight.has(key)) return ttsInFlight.get(key);

  const job = (async () => {
    const speed = slow ? '0.24' : '1';
    const parts = splitTtsChunks(text, 175);
    const buffers = [];
    for (const part of parts) {
      const url = `https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl=en&ttsspeed=${speed}&q=${encodeURIComponent(part)}`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      try {
        const resp = await fetch(url, {
          headers: { 'User-Agent': 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36' },
          signal: controller.signal
        });
        if (!resp.ok) throw new Error(`TTS upstream ${resp.status}`);
        const buf = Buffer.from(await resp.arrayBuffer());
        if (buf.length < 100) throw new Error('TTS empty payload');
        buffers.push(buf);
      } finally {
        clearTimeout(timer);
      }
    }
    const combined = Buffer.concat(buffers);
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, combined);
    fs.renameSync(tmp, filePath);
    return combined;
  })();

  ttsInFlight.set(key, job);
  try {
    return await job;
  } finally {
    ttsInFlight.delete(key);
  }
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  // API Routes
  if (pathname.startsWith('/api/')) {
    try {
      if (req.method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, { ok: true, service: 'phonicsmon-play' });
      }

      if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/tts') {
        const text = sanitizeTtsText(urlObj.searchParams.get('text') || '');
        const slow = urlObj.searchParams.get('slow') === '1';
        if (!text) return sendJson(res, 400, { ok: false, error: 'text required' });
        const mp3 = await fetchTtsBuffer(text, slow);
        res.writeHead(200, {
          'Content-Type': 'audio/mpeg',
          'Content-Length': mp3.length,
          'Accept-Ranges': 'bytes',
          'Cache-Control': 'public, max-age=604800'
        });
        if (req.method === 'HEAD') return res.end();
        return res.end(mp3);
      }

      if (req.method === 'POST' && pathname === '/api/register') {
        if (!checkAuthRateLimit(getClientIp(req))) {
          return sendJson(res, 429, { ok: false, error: '잠시 후 다시 시도해 주세요.' });
        }
        const body = await readJsonBody(req);
        const username = normalizeUsername(body.username);
        const pin = String(body.pin ?? '');
        const uErr = validateUsername(username);
        if (uErr) return sendJson(res, 400, { ok: false, error: uErr });
        const pErr = validatePin(pin);
        if (pErr) return sendJson(res, 400, { ok: false, error: pErr });

        const userHash = hashUsername(username);
        if (readUser(userHash)) {
          return sendJson(res, 409, { ok: false, error: '이미 사용 중인 아이디예요! 기존 아이디라면 [로그인]을 눌러주세요.' });
        }

        const salt = crypto.randomBytes(16).toString('hex');
        const pinHash = hashPin(pin, salt);
        const { token, tokenHash } = issueSessionToken(userHash);
        const now = Date.now();
        const initialState = (body.state && typeof body.state === 'object') ? body.state : null;

        writeUserAtomic(userHash, {
          username,
          salt,
          pinHash,
          createdAt: now,
          updatedAt: now,
          sessions: [{ hash: tokenHash, createdAt: now }],
          state: initialState
        });

        return sendJson(res, 200, { ok: true, token, username, updatedAt: now });
      }

      if (req.method === 'POST' && pathname === '/api/login') {
        if (!checkAuthRateLimit(getClientIp(req))) {
          return sendJson(res, 429, { ok: false, error: '시도 횟수가 너무 많아요. 잠시 후 다시 시도해 주세요.' });
        }
        const body = await readJsonBody(req);
        const username = normalizeUsername(body.username);
        const pin = String(body.pin ?? '');
        if (!username || !pin) {
          return sendJson(res, 400, { ok: false, error: '아이디와 비밀번호를 모두 입력해 주세요.' });
        }

        const userHash = hashUsername(username);
        const user = readUser(userHash);
        if (!user || !verifyPin(pin, user.salt, user.pinHash)) {
          return sendJson(res, 401, { ok: false, error: '아이디 또는 비밀번호가 맞지 않아요.' });
        }

        const { token, tokenHash } = issueSessionToken(userHash);
        const now = Date.now();
        const sessions = Array.isArray(user.sessions) ? user.sessions : [];
        sessions.push({ hash: tokenHash, createdAt: now });
        user.sessions = sessions.slice(-MAX_SESSIONS_PER_USER);
        writeUserAtomic(userHash, user);

        return sendJson(res, 200, {
          ok: true,
          token,
          username: user.username,
          updatedAt: user.updatedAt || now,
          state: user.state || null
        });
      }

      if (req.method === 'GET' && pathname === '/api/load') {
        const auth = authenticateRequest(req);
        if (!auth) return sendJson(res, 401, { ok: false, error: '로그인이 만료되었어요. 다시 로그인해 주세요.' });
        return sendJson(res, 200, {
          ok: true,
          username: auth.user.username,
          updatedAt: auth.user.updatedAt || 0,
          state: auth.user.state || null
        });
      }

      if (req.method === 'POST' && pathname === '/api/save') {
        const auth = authenticateRequest(req);
        if (!auth) return sendJson(res, 401, { ok: false, error: '로그인이 만료되었어요. 다시 로그인해 주세요.' });
        const body = await readJsonBody(req);
        if (!body.state || typeof body.state !== 'object') {
          return sendJson(res, 400, { ok: false, error: '저장할 데이터가 올바르지 않아요.' });
        }
        const now = Math.max(Date.now(), Number(body.updatedAt) || 0);
        auth.user.state = body.state;
        auth.user.updatedAt = now;
        writeUserAtomic(auth.userHash, auth.user);
        return sendJson(res, 200, { ok: true, updatedAt: now });
      }

      if (req.method === 'POST' && pathname === '/api/logout') {
        const auth = authenticateRequest(req);
        if (auth) {
          auth.user.sessions = auth.user.sessions.filter(s => s && s.hash !== auth.tokenHash);
          writeUserAtomic(auth.userHash, auth.user);
        }
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { ok: false, error: 'Not Found' });
    } catch (err) {
      return sendJson(res, err.status || 500, { ok: false, error: err.message || 'Server Error' });
    }
  }

  // Static files
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405);
    return res.end('Method Not Allowed');
  }
  serveStatic(req, res, pathname);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`PhonicsMon Adventure server listening on http://0.0.0.0:${PORT}`);
  console.log(`Static dir: ${PUBLIC_DIR} | Data dir: ${DATA_DIR}`);
});
