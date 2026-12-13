const { createHmac, randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');

const derive = promisify(scrypt);
const PAGES = new Set(['index.html', 'analisis.html', 'anexos.html']);
const TYPES = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', svg: 'image/svg+xml' };
const scalar = v => typeof v === 'string' ? v : '';
const COOKIE = '__Secure-report_session';
const TTL = 8 * 60 * 60;
const attempts = new Map();

function config() {
  let data;
  try { data = JSON.parse(process.env.PRIVATE_REPORT_AUTH); } catch { return null; }
  if (!data || !/^[a-f0-9]{32}$/.test(data.salt) ||
      ![data.verifier, data.signingKey].every(x => /^[a-f0-9]{64}$/.test(x)) ||
      !/^[a-zA-Z0-9_-]+\.png$/.test(data.logo)) return null;
  return data;
}

function signature(data, context, payload) {
  return createHmac('sha256', Buffer.from(data.signingKey, 'hex'))
    .update([context, data.verifier, payload].join('|')).digest();
}

function validSession(cookie, data, context) {
  const part = scalar(cookie).split(/;\s*/).find(x => x.startsWith(COOKIE + '='));
  if (!part) return false;
  const token = part.slice(COOKIE.length + 1);
  if (!/^\d{10}\.[0-9a-f]{32}\.[0-9a-f]{64}$/.test(token)) return false;
  const [expires, id, mac] = token.split('.');
  const remaining = Number(expires) - Math.floor(Date.now() / 1000);
  return remaining > 0 && remaining <= TTL &&
    timingSafeEqual(signature(data, context, expires + '.' + id), Buffer.from(mac, 'hex'));
}

// Best-effort backoff per function instance. No passwords or session IDs are retained.
function countAttempt(ip) {
  const now = Date.now();
  let item = attempts.get(ip);
  if (!item || item.until <= now) {
    if (attempts.size >= 2048) attempts.delete(attempts.keys().next().value);
    item = { count: 0, until: now + 60000 };
    attempts.set(ip, item);
  }
  return ++item.count > 8 ? Math.ceil((item.until - now) / 1000) : 0;
}

async function submittedPassword(req) {
  if (!/^application\/x-www-form-urlencoded(?:;|$)/i.test(scalar(req.headers['content-type'])) ||
      Number(req.headers['content-length']) > 2048) return '';
  const body = req.body;
  if (body && typeof body === 'object' && !Buffer.isBuffer(body)) return scalar(body.password);
  let raw = body ? body.toString() : '';
  if (body == null) {
    for await (const chunk of req) {
      raw += chunk.toString();
      if (raw.length > 2048) return '';
    }
  }
  const fields = new URLSearchParams(raw).getAll('password');
  return fields.length === 1 ? fields[0] : '';
}

function loginView(logo, nonce, message) {
  return `<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>Acceso privado · Auditoría</title><link rel="icon" href="data:,">
<style nonce="${nonce}">
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:24px 16px;background:#f7f6f3;color:#202020;font:16px/1.5 "Segoe UI",system-ui,sans-serif}
main{width:min(100%,440px);padding:clamp(26px,6vw,46px);background:white;border:1px solid #e4e1dd;border-top:3px solid #ed673c;box-shadow:0 12px 40px #32221209}
img{display:block;width:135px;height:auto;max-width:70%;margin:0 0 34px}
h1{font:normal clamp(31px,6vw,39px)/1.1 Georgia,serif;letter-spacing:-.04em;margin:0 0 28px}
label,button{font-weight:600}
label{display:block;font-size:.94rem;margin-bottom:8px}
input,button{width:100%;font:inherit;border-radius:4px;min-height:50px;padding:12px 14px}
input{border:1px solid #817e79;background:white;color:#1c1c1c}
button{margin-top:20px;display:flex;align-items:center;justify-content:center;gap:12px;font-weight:600;color:white;background:#202020;border:0;cursor:pointer}
button:hover{background:#383431}
button svg{width:20px;flex:none;color:#ff916a}
:focus-visible{outline:3px solid #a63819;outline-offset:3px}
p{font-size:.92rem;margin:10px 0 0;color:#9e3016}
</style></head>
<body><main><img src="data:image/png;base64,${logo}" alt="Logotipo del despacho">
<h1>Acceso privado</h1>
<form method="post" autocomplete="on">
<label for="password">Contraseña</label>
<input id="password" type="password" name="password" autocomplete="current-password" maxlength="256" required${message ? ' aria-invalid="true" aria-describedby="error"' : ''}>
${message ? '<p id="error" role="alert">' + message + '</p>' : ''}
<button type="submit">Acceder a la auditoría<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 12h17m-7-7 7 7-7 7"/></svg></button>
</form></main></body></html>`;
}

async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store, max-age=0');
  res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
  res.setHeader('CDN-Cache-Control', 'no-store');
  res.setHeader('Vary', 'Cookie, Accept');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  const reply = (status, message, type = 'text/plain') => {
    res.statusCode = status;
    res.setHeader('Content-Type', type + '; charset=utf-8');
    res.end(req.method === 'HEAD' ? undefined : message);
  };
  const slug = process.env.PRIVATE_REPORT_SLUG || '';
  const origin = process.env.PRIVATE_REPORT_BLOB_ORIGIN || '';
  const token = process.env.BLOB_READ_WRITE_TOKEN || '';
  const data = config();
  const host = scalar(req.headers.host).toLowerCase();
  if (!data || !/^[a-z0-9.-]+(:\d+)?$/.test(host) ||
      !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) ||
      !/^https:\/\/[a-z0-9-]+\.private\.blob\.vercel-storage\.com$/i.test(origin) || !token)
    return reply(503, 'Informe temporalmente no disponible.');
  const q = req.query || {};
  if (scalar(q.report) !== slug) return reply(404, 'No encontrado.');
  const page = scalar(q.page), asset = scalar(q.asset);
  const isPage = !asset && PAGES.has(page);
  const base = '/auditoria/' + slug + '/';
  const context = host + base;
  const allowed = isPage ? ['GET', 'HEAD', 'POST'] : ['GET', 'HEAD'];
  if (!allowed.includes(req.method)) {
    res.setHeader('Allow', allowed.join(', '));
    return reply(405, 'Método no permitido.');
  }
  const fetchFile = file => fetch(origin + '/reports/' + slug + '/' + file, {
    method: 'GET', headers: { Authorization: 'Bearer ' + token },
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(15000)
  });

  async function showLogin(status, message = '') {
    const logo = await fetchFile('recursos/' + data.logo);
    if (!logo.ok) return reply(503, 'Acceso temporalmente no disponible.');
    const bytes = Buffer.from(await logo.arrayBuffer());
    if (bytes.length > 131072 || bytes.readUInt32BE(0) !== 0x89504e47) return reply(503, 'Logotipo no disponible.');
    const nonce = randomBytes(18).toString('base64');
    res.setHeader('Content-Security-Policy', "default-src 'none'; img-src data:; style-src 'nonce-" + nonce + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader('Referrer-Policy', 'same-origin');
    return reply(status, loginView(bytes.toString('base64'), nonce, message), 'text/html');
  }

  try {
    if (req.method === 'POST') {
      if (req.headers.origin !== 'https://' + host) return reply(403, 'Origen no permitido.');
      const ip = req.headers['x-real-ip'] || req.socket?.remoteAddress || 'local';
      const wait = countAttempt(ip);
      if (wait) {
        res.setHeader('Retry-After', String(wait));
        return await showLogin(429, 'Demasiados intentos. Espera un minuto y vuelve a intentarlo.');
      }
      const password = await submittedPassword(req);
      const key = password && password.length <= 256 && await derive(password, Buffer.from(data.salt, 'hex'), 32,
        { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 });
      if (!key || !timingSafeEqual(key, Buffer.from(data.verifier, 'hex')))
        return await showLogin(401, 'Contraseña incorrecta. Vuelve a intentarlo.');
      attempts.delete(ip);
      const payload = (Math.floor(Date.now() / 1000) + TTL) + '.' + randomBytes(16).toString('hex');
      const value = payload + '.' + signature(data, context, payload).toString('hex');
      res.setHeader('Set-Cookie', COOKIE + '=' + value + '; Path=' + base + '; Secure; HttpOnly; SameSite=Lax; Max-Age=' + TTL);
      res.setHeader('Location', base + page);
      return reply(303, '');
    }

    if (!validSession(req.headers.cookie, data, context)) {
      if (isPage && req.method === 'GET' && /\btext\/html\b/i.test(req.headers.accept || ''))
        return await showLogin(200);
      return reply(401, 'Acceso privado.');
    }
    let file;
    if (isPage) file = page;
    else if (!page && /^[a-zA-Z0-9][a-zA-Z0-9_-]*\.(css|js|png|jpg|jpeg|webp|svg)$/.test(asset)) file = 'recursos/' + asset;
    else return reply(404, 'No encontrado.');
    const upstream = await fetchFile(file);
    if (upstream.status === 404) return reply(404, 'No encontrado.');
    if (!upstream.ok || !upstream.body) return reply(502, 'Informe temporalmente no disponible.');
    res.statusCode = 200;
    res.setHeader('Content-Type', TYPES[file.split('.').pop()]);
    if (req.method === 'HEAD') { await upstream.body.cancel(); return res.end(); }
    await pipeline(Readable.fromWeb(upstream.body), res);
  } catch {
    if (!res.headersSent) return reply(502, 'Informe temporalmente no disponible.');
    res.destroy();
  }
}
module.exports = handler;
