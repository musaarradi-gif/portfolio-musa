const { createHash, timingSafeEqual } = require('node:crypto');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');

const PAGES = new Set(['index.html', 'analisis.html', 'anexos.html']);
const TYPES = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', svg: 'image/svg+xml' };
const scalar = v => typeof v === 'string' ? v : '';

function isAuthorized(header, hash) {
  if (!/^Basic [A-Za-z0-9+/]+={0,2}$/i.test(header) || header.length > 1024) return false;
  const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  const colon = decoded.indexOf(':');
  if (colon < 0 || decoded.slice(0, colon) !== 'informe') return false;
  const candidate = createHash('sha256').update(decoded.slice(colon + 1), 'utf8').digest();
  return timingSafeEqual(candidate, Buffer.from(hash, 'hex'));
}

async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store, max-age=0');
  res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
  res.setHeader('CDN-Cache-Control', 'no-store');
  res.setHeader('Vary', 'Authorization');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  const reply = (status, message) => { res.statusCode = status; res.setHeader('Content-Type', 'text/plain; charset=utf-8'); res.end(req.method === 'HEAD' ? undefined : message); };
  if (!['GET', 'HEAD'].includes(req.method)) { res.setHeader('Allow', 'GET, HEAD'); return reply(405, 'Método no permitido.'); }
  const hash = process.env.PRIVATE_REPORT_PASSWORD_SHA256 || '';
  const slug = process.env.PRIVATE_REPORT_SLUG || '';
  const origin = process.env.PRIVATE_REPORT_BLOB_ORIGIN || '';
  const token = process.env.BLOB_READ_WRITE_TOKEN || '';
  if (!/^[a-f0-9]{64}$/.test(hash) || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) || !/^https:\/\/[a-z0-9-]+\.private\.blob\.vercel-storage\.com$/i.test(origin) || !token) return reply(503, 'Informe temporalmente no disponible.');
  const q = req.query || {};
  if (scalar(q.report) !== slug) return reply(404, 'No encontrado.');
  if (!isAuthorized(scalar(req.headers.authorization), hash)) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Informe privado", charset="UTF-8"');
    return reply(401, 'Acceso privado. Introduce tus credenciales.');
  }
  const page = scalar(q.page), asset = scalar(q.asset);
  let file;
  if (page && !asset && PAGES.has(page)) file = page;
  else if (!page && /^[a-zA-Z0-9][a-zA-Z0-9_-]*\.(css|js|png|jpg|jpeg|webp|svg)$/.test(asset)) file = 'recursos/' + asset;
  else return reply(404, 'No encontrado.');
  try {
    const path = ['reports', slug, ...file.split('/')].map(encodeURIComponent).join('/');
    const upstream = await fetch(origin + '/' + path, { method: 'GET', headers: { Authorization: 'Bearer ' + token }, redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(15000) });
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
