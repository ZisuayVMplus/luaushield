import { parseLuau } from './parser.js';
import { transformAst } from './transformer.js';
import { generateLuau } from './codegen.js';

export { LuauSyntaxError } from './lexer.js';
export { parseLuau } from './parser.js';

export const DEFAULT_OPTIONS = Object.freeze({
  renameLocals: true,
  encodeStrings: true,
  encodeNumbers: true,
  controlFlowFlattening: true,
  opaquePredicates: true,
  minify: true,
});

export function obfuscateLuau(source, userOptions = {}) {
  if (typeof source !== 'string') {
    throw new TypeError('Source code must be a string');
  }

  const startTime = performance.now();
  const options = { ...DEFAULT_OPTIONS, ...userOptions };

  // 1. Lex + Parse to real Luau AST
  const ast = parseLuau(source);

  // 2. Transform passes on AST
  const { ast: transformed, runtime, stats, nameGen } = transformAst(ast, options);

  // 3. Emit valid Luau code with runtime wrapper
  const code = generateLuau(transformed, runtime, nameGen, options);

  const elapsedMs = Math.round((performance.now() - startTime) * 100) / 100;

  return {
    code,
    stats: {
      ...stats,
      inputBytes: Buffer.byteLength(source, 'utf8'),
      outputBytes: Buffer.byteLength(code, 'utf8'),
      elapsedMs,
    },
  };
}
