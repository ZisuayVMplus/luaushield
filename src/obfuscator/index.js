import { parseLuau } from './parser.js';
import { transformAst } from './transformer.js';
import { generateLuau } from './codegen.js';
import { createBuildLayout } from './vm/opcodes.js';
import { compileChunkToBytecode } from './vm/compiler.js';
import { serializeAndEncryptBytecode } from './vm/serializer.js';
import { buildLuauVmWrapper } from './vm/runtimeBuilder.js';

export { LuauSyntaxError } from './lexer.js';
export { parseLuau } from './parser.js';

export const DEFAULT_OPTIONS = Object.freeze({
  useVM: true,
  renameLocals: true,
  encodeStrings: true,
  hideConstants: true,
  encodeNumbers: true,
  controlFlowFlattening: true,
  opaquePredicates: true,
  antiTamper: true,
  minify: true,
});

export function obfuscateLuau(source, userOptions = {}) {
  if (typeof source !== 'string') {
    throw new TypeError('Source code must be a string');
  }

  const startTime = performance.now();
  const options = { ...DEFAULT_OPTIONS, ...userOptions };
  const ast = parseLuau(source);

  let code;
  let stats;

  if (options.useVM !== false) {
    const buildLayout = createBuildLayout();
    const { mainProto, stats: vmStats } = compileChunkToBytecode(ast, buildLayout);
    const encryptedB64 = serializeAndEncryptBytecode(mainProto, buildLayout);
    code = buildLuauVmWrapper(encryptedB64, buildLayout, options);
    stats = {
      mode: 'vm',
      ...vmStats,
    };
  } else {
    const { ast: transformed, runtime, stats: astStats, nameGen } = transformAst(ast, options);
    code = generateLuau(transformed, runtime, nameGen, options);
    stats = {
      mode: 'ast',
      ...astStats,
    };
  }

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
