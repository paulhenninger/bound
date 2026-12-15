// Tiny HTTP toolkit for the demo servers (Node only). No framework, no deps.

import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { RateLimiter } from './state.js';

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

export class HttpError extends Error {
  constructor(status, code, message, headers = {}) { super(message ?? code); this.status = status; this.code = code; this.headers = headers; }
}

/** Parse a Cookie header. Never throws: malformed values are skipped. */
export function parseCookies(header) {
  const out = {};
  for (const part of String(header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* malformed: ignore */ }
  }
  return out;
}

/** Set-Cookie value. `Secure` whenever the server's public origin is HTTPS. */
export function cookie(origin, name, value, maxAge) {
  const secure = new URL(origin).protocol === 'https:' ? '; Secure' : '';
  return `${name}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
}

/**
 *   nonces: optional NonceIssuer; every response then carries a fresh
 *           `Bound-Nonce` header for clients to put in their next proof.
 *   rate:   per-address limit on all requests, { rate (per second), burst },
 *           or false. Endpoints add stricter limits of their own.
 */
/** The request body, refused past 1 MiB. */
async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 1 << 20) throw new HttpError(413, 'too_large');
    chunks.push(c);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/** The request target as a URL, which must be on this server's own origin. */
function requestUrl(req, origin) {
  let url;
  try { url = new URL(req.url, origin); } catch { throw new HttpError(400, 'invalid_request', 'bad request target'); }
  if (url.origin !== new URL(origin).origin) throw new HttpError(400, 'invalid_request', 'bad request target');
  return url;
}

/** The body parsed as a JSON object (an empty body is `{}`). */
function parseJsonObject(body) {
  let v;
  try { v = JSON.parse(Buffer.from(body).toString('utf8') || '{}'); } catch { throw new HttpError(400, 'invalid_json'); }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'invalid_json', 'expected a JSON object');
  return v;
}

/** The first route for this method whose pattern matches the path, with its params. */
function findRoute(routes, method, pathname) {
  for (const [pattern, handler] of routes) {
    const [m, p] = pattern.split(' ');
    if (m !== method) continue;
    const params = matchPath(p, pathname);
    if (params) return { handler, params };
  }
  return null;
}

/**
 * A file from the first static directory that has it, or null. A path that
 * escapes its directory ends the search rather than trying the next one.
 */
async function readStatic(staticDirs, pathname) {
  for (const [prefix, dir] of Object.entries(staticDirs)) {
    if (!pathname.startsWith(prefix)) continue;
    const rel = pathname.slice(prefix.length) || 'index.html';
    const file = normalize(join(dir, rel));
    if (!file.startsWith(normalize(dir) + sep) && file !== normalize(dir)) return null;
    try {
      return { data: await readFile(file), type: MIME[extname(file)] ?? 'application/octet-stream' };
    } catch { /* fall through */ }
  }
  return null;
}

/** An HttpError (or anything carrying a 4xx/5xx status) as itself; anything else as a 500. */
function sendError(send, e) {
  if (e instanceof HttpError || (Number.isInteger(e?.status) && e.status >= 400 && e.status < 600)) {
    send(e.status, { error: e.code ?? 'error', error_description: e.message }, e.headers ?? {});
  } else {
    console.error(e);
    send(500, { error: 'server_error' });
  }
}

export function createServer({ origin, routes, staticDirs = {}, cors, headers: baseHeaders = {}, nonces, rate = { rate: 50, burst: 500 } }) {
  const limiter = rate ? new RateLimiter(rate) : null;
  const handle = async (req, res) => {
    let ctx = { req, res, headers: req.headers };
    const send = (status, payload, extra = {}) => {
      if (res.headersSent) { res.end(); return; }
      const isJson = typeof payload !== 'string' && !(payload instanceof Uint8Array);
      res.writeHead(status, {
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        ...baseHeaders,
        ...(ctx.url ? cors?.(ctx) ?? {} : {}),
        ...(ctx.nonce ? { 'bound-nonce': ctx.nonce } : {}),
        ...(isJson ? { 'content-type': 'application/json' } : {}),
        ...extra,
      });
      res.end(isJson ? JSON.stringify(payload) : payload);
    };
    try {
      limiter?.take(req.socket.remoteAddress ?? 'unknown');
      const body = await readBody(req);
      const url = requestUrl(req, origin);
      ctx = {
        ...ctx, url, body, method: req.method, send,
        // The public URL this request was addressed to, as the client signed it.
        fullUrl: new URL(url.pathname + url.search, origin).href,
        json: () => parseJsonObject(body),
        cookies: parseCookies(req.headers.cookie),
        nonce: nonces ? await nonces.current() : undefined,
      };
      if (req.method === 'OPTIONS' && cors) return send(204, '', {});
      const route = findRoute(routes, req.method, url.pathname);
      if (route) {
        ctx.params = route.params;
        const out = await route.handler(ctx);
        if (out !== undefined && !res.headersSent) send(200, out);
        return;
      }
      const file = req.method === 'GET' ? await readStatic(staticDirs, url.pathname) : null;
      if (file) return send(200, file.data, { 'content-type': file.type });
      send(404, { error: 'not_found' });
    } catch (e) {
      sendError(send, e);
    }
  };
  // Last line of defence: nothing a client sends may take the process down.
  return http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      console.error(e);
      try {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      } catch { /* socket gone */ }
    });
  });
}

function matchPath(pattern, path) {
  const pp = pattern.split('/'), sp = path.split('/');
  if (pattern.endsWith('*')) {
    if (sp.length < pp.length - 1) return null;
  } else if (pp.length !== sp.length) return null;
  const params = {};
  for (let i = 0; i < pp.length; i++) {
    if (pp[i] === '*') { params.rest = sp.slice(i).join('/'); return params; }
    if (pp[i].startsWith(':')) {
      try { params[pp[i].slice(1)] = decodeURIComponent(sp[i]); } catch { return null; }
    }
    else if (pp[i] !== sp[i]) return null;
  }
  return params;
}

export function listen(server, port) {
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}
