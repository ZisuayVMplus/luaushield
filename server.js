import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { obfuscateLuau, LuauSyntaxError } from './src/obfuscator/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_CODE_BYTES = 512 * 1024;

const API_SECRET =
  process.env.API_SECRET && process.env.API_SECRET.trim().length >= 16
    ? process.env.API_SECRET.trim()
    : crypto.createHash('sha256').update(`${process.cwd()}:janangkan-hmac-v1`).digest('hex');

const FULL_PROTECTION_OPTIONS = Object.freeze({
  useVM: true,
  renameLocals: true,
  encodeStrings: true,
  hideConstants: true,
  encodeNumbers: true,
  controlFlowFlattening: true,
  opaquePredicates: true,
  antiTamper: true,
  errorMasking: true,
  minify: true,
});

function generateApiKey() {
  const id = crypto.randomBytes(9).toString('base64url');
  const ts = Math.floor(Date.now() / 1000).toString(36);
  const payload = `${id}.${ts}`;
  const sig = crypto
    .createHmac('sha256', API_SECRET)
    .update(payload)
    .digest('base64url')
    .slice(0, 22);
  return `jnk_${id}_${ts}_${sig}`;
}

function verifyApiKey(rawKey) {
  if (typeof rawKey !== 'string') return false;
  const match = rawKey.trim().match(/^jnk_([A-Za-z0-9_-]{12})_([0-9a-z]+)_([A-Za-z0-9_-]{22})$/);
  if (!match) return false;

  const [, id, ts, sig] = match;
  const expected = crypto
    .createHmac('sha256', API_SECRET)
    .update(`${id}.${ts}`)
    .digest('base64url')
    .slice(0, 22);

  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function extractApiKey(req) {
  const headerKey = req.get('x-api-key');
  if (headerKey) return headerKey.trim();

  const auth = req.get('authorization');
  if (auth && /^Bearer\s+/i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, '').trim();
  }
  return '';
}

function getClientIp(req) {
  const forwarded = req.get('x-forwarded-for');
  if (forwarded) return forwarded.split(',')[0].trim();
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function createRateLimiter({ windowMs, maxRequests, keyFn }) {
  const buckets = new Map();

  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [k, entry] of buckets) {
      if (now >= entry.resetAt) buckets.delete(k);
    }
  }, Math.max(windowMs, 60_000));
  cleanup.unref();

  return (req, res, next) => {
    const key = keyFn ? keyFn(req) : getClientIp(req);
    const now = Date.now();
    let entry = buckets.get(key);

    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }

    entry.count++;
    const remaining = Math.max(0, maxRequests - entry.count);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(entry.resetAt / 1000)));

    if (entry.count > maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        ok: false,
        error: `Rate limit exceeded. Try again in ${retryAfter}s.`,
      });
    }

    return next();
  };
}

const keyGenLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  maxRequests: 15,
});

const obfLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 30,
  keyFn: (req) => {
    const apiKey = extractApiKey(req);
    return apiKey ? `key:${apiKey.slice(0, 20)}` : `ip:${getClientIp(req)}`;
  },
});

function corsMiddleware(req, res, next) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
  res.setHeader(
    'Access-Control-Expose-Headers',
    'X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-Janangkan-Time-Ms, X-Janangkan-Output-Bytes',
  );
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  return next();
}

function handleObfuscate(req, res) {
  try {
    const code = typeof req.body === 'string' ? req.body : req.body?.code;

    if (typeof code !== 'string' || code.trim().length === 0) {
      return res.status(400).json({
        ok: false,
        error: 'Please upload a .lua/.luau file or provide Luau source code.',
      });
    }

    const byteLen = Buffer.byteLength(code, 'utf8');
    if (byteLen > MAX_CODE_BYTES) {
      return res.status(413).json({
        ok: false,
        error: `Input exceeds maximum allowed size of ${MAX_CODE_BYTES / 1024} KB.`,
      });
    }

    const result = obfuscateLuau(code, FULL_PROTECTION_OPTIONS);

    res.setHeader('X-Janangkan-Time-Ms', String(result.stats.elapsedMs));
    res.setHeader('X-Janangkan-Output-Bytes', String(result.stats.outputBytes));

    const wantsRaw =
      req.query.raw === '1' ||
      req.query.raw === 'true' ||
      (req.get('accept') || '').toLowerCase().includes('text/plain');

    if (wantsRaw) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.send(result.code);
    }

    return res.json({
      ok: true,
      code: result.code,
      stats: result.stats,
    });
  } catch (err) {
    if (err instanceof LuauSyntaxError) {
      return res.status(400).json({
        ok: false,
        error: `Luau Syntax Error: ${err.message}`,
        line: err.line,
        column: err.column,
      });
    }
    console.error('[Janangkan Obfuscation Error]', err);
    return res.status(500).json({
      ok: false,
      error: 'Internal obfuscation error occurred.',
    });
  }
}

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '768kb' }));
app.use(express.text({ type: 'text/plain', limit: '768kb' }));
app.use('/api', corsMiddleware);
app.use('/v1', corsMiddleware);
app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'janangkan' });
});

app.post('/api/keys', keyGenLimiter, (_req, res) => {
  const apiKey = generateApiKey();
  return res.json({
    ok: true,
    apiKey,
    createdAt: new Date().toISOString(),
    endpoint: '/v1/obfuscate',
    rateLimit: '30 req/min',
    maxSizeKB: MAX_CODE_BYTES / 1024,
  });
});

app.post('/api/keys/verify', (req, res) => {
  const key = extractApiKey(req) || req.body?.apiKey || '';
  return res.json({
    ok: true,
    valid: verifyApiKey(key),
  });
});

// Web UI endpoint (no API key required)
app.post('/api/obfuscate', obfLimiter, handleObfuscate);

// External API endpoint (requires valid HMAC API key via X-API-Key or Authorization: Bearer)
app.post('/v1/obfuscate', (req, res, next) => {
  const apiKey = extractApiKey(req);
  if (!apiKey || !verifyApiKey(apiKey)) {
    return res.status(401).json({
      ok: false,
      error: 'Invalid or missing API key. Provide X-API-Key or Authorization: Bearer <key>.',
    });
  }
  return next();
}, obfLimiter, handleObfuscate);

app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({
      ok: false,
      error: 'Uploaded payload is too large (max 512 KB).',
    });
  }
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({
      ok: false,
      error: 'Invalid JSON request body.',
    });
  }
  return next(err);
});

app.listen(PORT, '0.0.0.0', () => {
  if (!process.env.API_SECRET) {
    console.warn('[Janangkan] API_SECRET env var not set; using deterministic fallback secret.');
  }
  console.log(`Janangkan listening on http://0.0.0.0:${PORT}`);
});
