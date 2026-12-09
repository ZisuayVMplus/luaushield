import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { obfuscateLuau, LuauSyntaxError } from './src/obfuscator/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_CODE_BYTES = 512 * 1024;

app.disable('x-powered-by');
app.use(express.json({ limit: '768kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'luaushield' });
});

app.post('/api/obfuscate', (req, res) => {
  try {
    const { code, options } = req.body || {};

    if (typeof code !== 'string' || code.trim().length === 0) {
      return res.status(400).json({
        ok: false,
        error: 'Please upload a .lua/.luau file or paste Luau code first.',
      });
    }

    const byteLen = Buffer.byteLength(code, 'utf8');
    if (byteLen > MAX_CODE_BYTES) {
      return res.status(413).json({
        ok: false,
        error: `Input exceeds maximum allowed size of ${MAX_CODE_BYTES / 1024} KB.`,
      });
    }

    const safeOptions = {
      useVM: options?.useVM !== false,
      renameLocals: options?.renameLocals !== false,
      encodeStrings: options?.encodeStrings !== false,
      hideConstants: options?.hideConstants !== false,
      encodeNumbers: options?.encodeNumbers !== false,
      controlFlowFlattening: options?.controlFlowFlattening !== false,
      opaquePredicates: options?.opaquePredicates !== false,
      antiTamper: options?.antiTamper !== false,
      minify: options?.minify !== false,
    };

    const result = obfuscateLuau(code, safeOptions);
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
    console.error('[Obfuscation Error]', err);
    return res.status(500).json({
      ok: false,
      error: 'Internal obfuscation error occurred.',
    });
  }
});

app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({
      ok: false,
      error: 'Uploaded payload is too large (max 512 KB).',
    });
  }
  return next(err);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`LuauShield listening on http://0.0.0.0:${PORT}`);
});
