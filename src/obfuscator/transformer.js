import crypto from 'node:crypto';
import { LUAU_KEYWORDS } from './lexer.js';

const RESERVED_NAMES = new Set([
  ...LUAU_KEYWORDS,
  // Core Luau & Roblox Globals
  'game', 'workspace', 'script', 'shared', '_G', '_VERSION', 'self', 'plugin',
  'task', 'math', 'string', 'table', 'bit32', 'utf8', 'os', 'coroutine', 'debug', 'buffer',
  'Instance', 'Vector2', 'Vector3', 'Vector2int16', 'Vector3int16', 'CFrame', 'Color3',
  'UDim', 'UDim2', 'Enum', 'BrickColor', 'Rect', 'Region3', 'Region3int16', 'Ray',
  'RaycastParams', 'OverlapParams', 'TweenInfo', 'NumberSequence', 'NumberSequenceKeypoint',
  'ColorSequence', 'ColorSequenceKeypoint', 'NumberRange', 'Random', 'DateTime', 'Font',
  'PhysicalProperties', 'Axes', 'Faces', 'PathWaypoint', 'DockWidgetPluginGuiInfo',
  'CatalogSearchParams', 'FloatCurveKey', 'RotationCurveKey', 'SharedTable',
  'print', 'warn', 'error', 'assert', 'pcall', 'xpcall', 'require', 'type', 'typeof',
  'pairs', 'ipairs', 'next', 'select', 'tonumber', 'tostring', 'rawget', 'rawset', 'rawequal',
  'rawlen', 'getmetatable', 'setmetatable', 'unpack', 'tick', 'time', 'wait', 'spawn', 'delay',
  'elapsedTime', 'settings', 'UserSettings', 'version', 'gcinfo', 'newproxy',
  // Common Roblox Executor (Delta, Wave, etc.) Globals
  'getgenv', 'getrenv', 'getfenv', 'setfenv', 'hookfunction', 'hookmetamethod', 'getrawmetatable',
  'setrawmetatable', 'setreadonly', 'isreadonly', 'newcclosure', 'islclosure', 'iscclosure',
  'checkcaller', 'identifyexecutor', 'getexecutorname', 'cloneref', 'compareinstances',
  'loadstring', 'request', 'http_request', 'Drawing', 'crypt', 'syn', 'fluxus',
  'readfile', 'writefile', 'appendfile', 'isfile', 'isfolder', 'makefolder', 'delfile', 'delfolder',
  'listfiles', 'setclipboard', 'getconnections', 'firesignal', 'firetouchinterest',
  'fireclickdetector', 'fireproximityprompt', 'getgc', 'getinstances', 'getnilinstances',
  'gethui', 'getcallingscript', 'getnamecallmethod', 'setnamecallmethod',
]);

const BASE64_STANDARD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const utf8Encoder = new TextEncoder();

function toUtf8Bytes(str) {
  return Array.from(utf8Encoder.encode(str));
}

function randomInt(min, max) {
  return crypto.randomInt(min, max + 1);
}

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

class NameGenerator {
  constructor() {
    this.used = new Set(RESERVED_NAMES);
    this.counter = 0;
  }

  next() {
    while (true) {
      this.counter++;
      const hex = (this.counter * 0x1357 + randomInt(0x10, 0xfff)).toString(16);
      const prefix = this.counter % 2 === 0 ? '_0x' : '_l';
      const candidate = `${prefix}${hex}`;
      if (!this.used.has(candidate)) {
        this.used.add(candidate);
        return candidate;
      }
    }
  }
}

// ---------- AST Traversal Helpers ----------
function transformExpr(node, visitor) {
  if (!node) return node;
  let current = node;

  switch (current.type) {
    case 'ParenExpression':
      current.expression = transformExpr(current.expression, visitor);
      break;
    case 'UnaryExpression':
      current.argument = transformExpr(current.argument, visitor);
      break;
    case 'BinaryExpression':
      current.left = transformExpr(current.left, visitor);
      current.right = transformExpr(current.right, visitor);
      break;
    case 'MemberExpression':
      current.base = transformExpr(current.base, visitor);
      break;
    case 'IndexExpression':
      current.base = transformExpr(current.base, visitor);
      current.index = transformExpr(current.index, visitor);
      break;
    case 'CallExpression':
      current.callee = transformExpr(current.callee, visitor);
      current.args = current.args.map((a) => transformExpr(a, visitor));
      break;
    case 'MethodCallExpression':
      current.base = transformExpr(current.base, visitor);
      current.args = current.args.map((a) => transformExpr(a, visitor));
      break;
    case 'TableConstructor':
      for (const field of current.fields) {
        if (field.type === 'TableComputedKey') {
          field.key = transformExpr(field.key, visitor);
          field.value = transformExpr(field.value, visitor);
        } else {
          field.value = transformExpr(field.value, visitor);
        }
      }
      break;
    case 'FunctionExpression':
      current.body = transformBlock(current.body, visitor);
      break;
    case 'IfExpression':
      for (const br of current.branches) {
        br.condition = transformExpr(br.condition, visitor);
        br.value = transformExpr(br.value, visitor);
      }
      current.alternate = transformExpr(current.alternate, visitor);
      break;
    case 'InterpolatedString':
      current.expressions = current.expressions.map((e) => transformExpr(e, visitor));
      break;
  }

  return visitor.expr ? (visitor.expr(current) || current) : current;
}

function transformBlock(stmts, visitor) {
  const result = [];
  for (const stmt of stmts) {
    switch (stmt.type) {
      case 'LocalStatement':
        stmt.init = stmt.init.map((e) => transformExpr(e, visitor));
        break;
      case 'LocalFunctionStatement':
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'FunctionStatement':
        stmt.target = transformExpr(stmt.target, visitor);
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'AssignmentStatement':
        stmt.targets = stmt.targets.map((t) => transformExpr(t, visitor));
        stmt.values = stmt.values.map((v) => transformExpr(v, visitor));
        break;
      case 'CompoundAssignmentStatement':
        stmt.target = transformExpr(stmt.target, visitor);
        stmt.value = transformExpr(stmt.value, visitor);
        break;
      case 'CallStatement':
        stmt.expression = transformExpr(stmt.expression, visitor);
        break;
      case 'IfStatement':
        for (const br of stmt.branches) {
          br.condition = transformExpr(br.condition, visitor);
          br.body = transformBlock(br.body, visitor);
        }
        if (stmt.alternate) stmt.alternate = transformBlock(stmt.alternate, visitor);
        break;
      case 'WhileStatement':
        stmt.condition = transformExpr(stmt.condition, visitor);
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'RepeatStatement':
        stmt.body = transformBlock(stmt.body, visitor);
        stmt.condition = transformExpr(stmt.condition, visitor);
        break;
      case 'ForNumericStatement':
        stmt.init = transformExpr(stmt.init, visitor);
        stmt.limit = transformExpr(stmt.limit, visitor);
        if (stmt.step) stmt.step = transformExpr(stmt.step, visitor);
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'ForGenericStatement':
        stmt.iterators = stmt.iterators.map((e) => transformExpr(e, visitor));
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'DoStatement':
        stmt.body = transformBlock(stmt.body, visitor);
        break;
      case 'ReturnStatement':
        stmt.values = stmt.values.map((v) => transformExpr(v, visitor));
        break;
    }
    const out = visitor.stmt ? visitor.stmt(stmt) : stmt;
    if (Array.isArray(out)) result.push(...out);
    else if (out) result.push(out);
  }
  return visitor.block ? visitor.block(result) : result;
}

// ---------- Pass 1: Desugar Interpolated Strings ----------
function desugarInterpolation(ast, tostringVar) {
  let usedTostring = false;

  ast.body = transformBlock(ast.body, {
    expr(node) {
      if (node.type !== 'InterpolatedString') return node;
      usedTostring = true;

      const chunks = [];
      for (let i = 0; i < node.parts.length; i++) {
        if (node.parts[i].length > 0) {
          chunks.push({ type: 'StringLiteral', bytes: node.parts[i] });
        }
        if (i < node.expressions.length) {
          chunks.push({
            type: 'CallExpression',
            callee: { type: 'Identifier', name: tostringVar },
            args: [{ type: 'ParenExpression', expression: node.expressions[i] }],
          });
        }
      }

      if (chunks.length === 0) {
        return { type: 'StringLiteral', bytes: [] };
      }

      let acc = chunks[0];
      for (let i = 1; i < chunks.length; i++) {
        acc = {
          type: 'BinaryExpression',
          operator: '..',
          left: acc,
          right: chunks[i],
        };
      }
      return { type: 'ParenExpression', expression: acc };
    },
  });

  return usedTostring;
}

// ---------- Pass 2: Hide .Property, :Method(), and Table Keys ----------
function desugarMembersAndMethods(ast, methodHelperVar) {
  let usedMethodHelper = false;
  let hiddenMembers = 0;

  // Step 2A: Rewrite `function A.B(...)` and `function A:B(...)` to assignments
  // so the property name becomes a normal MemberExpression that can be hidden
  ast.body = transformBlock(ast.body, {
    stmt(stmt) {
      if (stmt.type === 'FunctionStatement' && stmt.target.type === 'MemberExpression') {
        const params = stmt.isMethod
          ? [{ type: 'Identifier', name: 'self' }, ...stmt.params]
          : stmt.params;
        const cleanTarget = {
          type: 'MemberExpression',
          base: stmt.target.base,
          property: stmt.target.property,
        };
        return {
          type: 'AssignmentStatement',
          targets: [cleanTarget],
          values: [
            {
              type: 'FunctionExpression',
              params,
              isVararg: stmt.isVararg,
              body: stmt.body,
            },
          ],
          line: stmt.line,
        };
      }
      return stmt;
    },
  });

  // Step 2B: Convert .Property -> ["Property"], { k = v } -> { ["k"] = v }, obj:Method(...) -> _M(obj, "Method", ...)
  ast.body = transformBlock(ast.body, {
    expr(node) {
      if (node.type === 'MemberExpression') {
        hiddenMembers++;
        return {
          type: 'IndexExpression',
          base: node.base,
          index: { type: 'StringLiteral', bytes: toUtf8Bytes(node.property) },
        };
      }
      if (node.type === 'MethodCallExpression') {
        usedMethodHelper = true;
        hiddenMembers++;
        return {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: methodHelperVar },
          args: [
            node.base,
            { type: 'StringLiteral', bytes: toUtf8Bytes(node.method) },
            ...node.args,
          ],
        };
      }
      if (node.type === 'TableConstructor') {
        for (let i = 0; i < node.fields.length; i++) {
          const f = node.fields[i];
          if (f.type === 'TableNamedKey') {
            hiddenMembers++;
            node.fields[i] = {
              type: 'TableComputedKey',
              key: { type: 'StringLiteral', bytes: toUtf8Bytes(f.key) },
              value: f.value,
            };
          }
        }
      }
      return node;
    },
  });

  return { usedMethodHelper, hiddenMembers };
}

// ---------- Pass 3: Lexical Scope Analysis & Safe Local Renaming ----------
function renameLocals(ast, nameGen) {
  let renamedCount = 0;

  class Scope {
    constructor(parent = null) {
      this.parent = parent;
      this.map = new Map();
    }

    declare(originalName, fixedName = null) {
      const nextName = fixedName !== null ? fixedName : nameGen.next();
      if (fixedName === null) renamedCount++;
      this.map.set(originalName, nextName);
      return nextName;
    }

    resolve(name) {
      if (this.map.has(name)) return this.map.get(name);
      if (this.parent) return this.parent.resolve(name);
      return null;
    }
  }

  function visitExpr(node, scope) {
    if (!node) return;
    switch (node.type) {
      case 'Identifier': {
        const mapped = scope.resolve(node.name);
        if (mapped) node.name = mapped;
        break;
      }
      case 'ParenExpression':
        visitExpr(node.expression, scope);
        break;
      case 'UnaryExpression':
        visitExpr(node.argument, scope);
        break;
      case 'BinaryExpression':
        visitExpr(node.left, scope);
        visitExpr(node.right, scope);
        break;
      case 'MemberExpression':
        visitExpr(node.base, scope);
        break;
      case 'IndexExpression':
        visitExpr(node.base, scope);
        visitExpr(node.index, scope);
        break;
      case 'CallExpression':
        visitExpr(node.callee, scope);
        for (const a of node.args) visitExpr(a, scope);
        break;
      case 'MethodCallExpression':
        visitExpr(node.base, scope);
        for (const a of node.args) visitExpr(a, scope);
        break;
      case 'TableConstructor':
        for (const field of node.fields) {
          if (field.type === 'TableComputedKey') {
            visitExpr(field.key, scope);
            visitExpr(field.value, scope);
          } else {
            visitExpr(field.value, scope);
          }
        }
        break;
      case 'FunctionExpression': {
        const fnScope = new Scope(scope);
        for (const p of node.params) {
          p.name = fnScope.declare(p.name);
        }
        visitBlock(node.body, fnScope);
        break;
      }
      case 'IfExpression':
        for (const br of node.branches) {
          visitExpr(br.condition, scope);
          visitExpr(br.value, scope);
        }
        visitExpr(node.alternate, scope);
        break;
    }
  }

  function visitBlock(stmts, scope) {
    for (const stmt of stmts) {
      switch (stmt.type) {
        case 'LocalStatement':
          for (const expr of stmt.init) visitExpr(expr, scope);
          for (const id of stmt.names) {
            id.name = scope.declare(id.name);
          }
          break;
        case 'LocalFunctionStatement': {
          stmt.name.name = scope.declare(stmt.name.name);
          const fnScope = new Scope(scope);
          for (const p of stmt.params) {
            p.name = fnScope.declare(p.name);
          }
          visitBlock(stmt.body, fnScope);
          break;
        }
        case 'FunctionStatement': {
          visitExpr(stmt.target, scope);
          const fnScope = new Scope(scope);
          if (stmt.isMethod) {
            fnScope.declare('self', 'self');
          }
          for (const p of stmt.params) {
            p.name = fnScope.declare(p.name);
          }
          visitBlock(stmt.body, fnScope);
          break;
        }
        case 'AssignmentStatement':
          for (const t of stmt.targets) visitExpr(t, scope);
          for (const v of stmt.values) visitExpr(v, scope);
          break;
        case 'CompoundAssignmentStatement':
          visitExpr(stmt.target, scope);
          visitExpr(stmt.value, scope);
          break;
        case 'CallStatement':
          visitExpr(stmt.expression, scope);
          break;
        case 'IfStatement':
          for (const br of stmt.branches) {
            visitExpr(br.condition, scope);
            visitBlock(br.body, new Scope(scope));
          }
          if (stmt.alternate) {
            visitBlock(stmt.alternate, new Scope(scope));
          }
          break;
        case 'WhileStatement':
          visitExpr(stmt.condition, scope);
          visitBlock(stmt.body, new Scope(scope));
          break;
        case 'RepeatStatement': {
          const repScope = new Scope(scope);
          visitBlock(stmt.body, repScope);
          visitExpr(stmt.condition, repScope);
          break;
        }
        case 'ForNumericStatement': {
          visitExpr(stmt.init, scope);
          visitExpr(stmt.limit, scope);
          if (stmt.step) visitExpr(stmt.step, scope);
          const forScope = new Scope(scope);
          stmt.variable.name = forScope.declare(stmt.variable.name);
          visitBlock(stmt.body, forScope);
          break;
        }
        case 'ForGenericStatement': {
          for (const it of stmt.iterators) visitExpr(it, scope);
          const forScope = new Scope(scope);
          for (const v of stmt.variables) {
            v.name = forScope.declare(v.name);
          }
          visitBlock(stmt.body, forScope);
          break;
        }
        case 'DoStatement':
          visitBlock(stmt.body, new Scope(scope));
          break;
        case 'ReturnStatement':
          for (const v of stmt.values) visitExpr(v, scope);
          break;
      }
    }
  }

  visitBlock(ast.body, new Scope(null));
  return renamedCount;
}

// ---------- Pass 4: Unified Encrypted Constant Pool + Integrity Hash ----------
function writeVarint(bytes, value) {
  let v = value >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
}

export function encodeStreamWithAutokeyCipher(streamBytes, alphabet, key, mult, salt) {
  if (streamBytes.length === 0) return '';
  const encrypted = new Array(streamBytes.length);
  let state = salt & 0xff;

  for (let i = 0; i < streamBytes.length; i++) {
    const k = key[i % key.length];
    const mask = (k + state + ((i * mult) & 0xff)) & 0xff;
    const enc = (streamBytes[i] ^ mask) & 0xff;
    encrypted[i] = enc;
    state = (state * 13 + enc + 7) & 0xff;
  }

  let out = '';
  for (let i = 0; i < encrypted.length; i += 3) {
    const b0 = encrypted[i];
    const hasB1 = i + 1 < encrypted.length;
    const hasB2 = i + 2 < encrypted.length;
    const b1 = hasB1 ? encrypted[i + 1] : 0;
    const b2 = hasB2 ? encrypted[i + 2] : 0;

    out += alphabet[(b0 >> 2) & 63];
    out += alphabet[((b0 & 3) << 4) | ((b1 >> 4) & 15)];
    if (hasB1) {
      out += alphabet[((b1 & 15) << 2) | ((b2 >> 6) & 3)];
      if (hasB2) {
        out += alphabet[b2 & 63];
      }
    }
  }
  return out;
}

// Exact uint32 rolling integrity hash — matches Luau runtime bit-for-bit
export function computeIntegrityHash(alphabet, key, blob) {
  let h = 2166136261; // 0x811c9dc5
  for (let i = 0; i < alphabet.length; i++) {
    h = ((((h ^ alphabet.charCodeAt(i)) >>> 0) * 33) + 17) % 4294967296;
  }
  for (let i = 0; i < key.length; i++) {
    h = ((((h ^ key[i]) >>> 0) * 33) + 17) % 4294967296;
  }
  for (let i = 0; i < blob.length; i++) {
    h = ((((h ^ blob.charCodeAt(i)) >>> 0) * 33) + 17) % 4294967296;
  }
  return h;
}

export function buildPackedConstantStream(entries) {
  const stream = [];
  writeVarint(stream, entries.length);
  for (const entry of entries) {
    stream.push(entry.kind);
    if (entry.kind === 1 || entry.kind === 2) {
      writeVarint(stream, entry.bytes.length);
      for (let i = 0; i < entry.bytes.length; i++) {
        stream.push(entry.bytes[i]);
      }
    } else if (entry.kind === 3) {
      stream.push(entry.value ? 1 : 0);
    }
  }
  return stream;
}

function packConstants(ast, decoderFnName, options) {
  const includeStrings = Boolean(options.encodeStrings || options.hideConstants);
  const includeNumbersAndBools = Boolean(options.hideConstants);

  const rawEntries = [];
  const dedup = new Map();
  const placeholderNodes = []; // { callNode, rawIdx }
  let encodedStrings = 0;
  let hiddenConstants = 0;

  function intern(sig, entry) {
    let idx = dedup.get(sig);
    if (idx === undefined) {
      idx = rawEntries.length;
      rawEntries.push(entry);
      dedup.set(sig, idx);
    }
    return idx;
  }

  ast.body = transformBlock(ast.body, {
    expr(node) {
      if (node.type === 'StringLiteral' && includeStrings) {
        const sig = `S:${node.bytes.join(',')}`;
        const rawIdx = intern(sig, { kind: 1, bytes: node.bytes });
        encodedStrings++;
        hiddenConstants++;
        const callNode = {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: decoderFnName },
          args: [{ type: 'NumberLiteral', value: 0, raw: '0' }],
        };
        placeholderNodes.push({ callNode, rawIdx });
        return callNode;
      }

      if (node.type === 'NumberLiteral' && includeNumbersAndBools && Number.isFinite(node.value)) {
        const numStr = String(node.value);
        const sig = `N:${numStr}`;
        const rawIdx = intern(sig, { kind: 2, bytes: toUtf8Bytes(numStr) });
        hiddenConstants++;
        const callNode = {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: decoderFnName },
          args: [{ type: 'NumberLiteral', value: 0, raw: '0' }],
        };
        placeholderNodes.push({ callNode, rawIdx });
        return callNode;
      }

      if (node.type === 'BooleanLiteral' && includeNumbersAndBools) {
        const sig = `B:${node.value ? 1 : 0}`;
        const rawIdx = intern(sig, { kind: 3, value: node.value });
        hiddenConstants++;
        const callNode = {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: decoderFnName },
          args: [{ type: 'NumberLiteral', value: 0, raw: '0' }],
        };
        placeholderNodes.push({ callNode, rawIdx });
        return callNode;
      }

      return node;
    },
  });

  if (rawEntries.length === 0) {
    return { used: false, encodedStrings: 0, hiddenConstants: 0, uniqueConstants: 0, config: null };
  }

  // Randomly shuffle constant pool order & XOR-mask every lookup index
  const order = shuffleArray(rawEntries.map((_, i) => i));
  const rawToFinal = new Array(rawEntries.length);
  const shuffledEntries = new Array(rawEntries.length);
  for (let finalPos = 0; finalPos < order.length; finalPos++) {
    const rawIdx = order[finalPos];
    shuffledEntries[finalPos] = rawEntries[rawIdx];
    rawToFinal[rawIdx] = finalPos + 1; // 1-based Luau array index
  }

  const idxKey = randomInt(0x1000, 0xefff);
  for (const item of placeholderNodes) {
    const finalIdx = rawToFinal[item.rawIdx];
    const masked = (finalIdx ^ idxKey) >>> 0;
    item.callNode.args[0] = { type: 'NumberLiteral', value: masked, raw: String(masked) };
  }

  const alphabet = shuffleArray(BASE64_STANDARD.split('')).join('');
  const keyLen = randomInt(10, 20);
  const key = Array.from({ length: keyLen }, () => randomInt(1, 254));
  const mult = randomInt(3, 47) | 1;
  const salt = randomInt(19, 239);

  const stream = buildPackedConstantStream(shuffledEntries);
  const blob = encodeStreamWithAutokeyCipher(stream, alphabet, key, mult, salt);
  const integrityHash = computeIntegrityHash(alphabet, key, blob);
  const hashMask = randomInt(0x10000, 0x7fffffff);

  return {
    used: true,
    encodedStrings,
    hiddenConstants,
    uniqueConstants: shuffledEntries.length,
    config: {
      alphabet,
      key,
      mult,
      salt,
      blob,
      idxKey,
      integrityHash,
      hashMask,
    },
  };
}

// ---------- Pass 5: Safe Number Encoding ----------
function encodeNumbers(ast, bxorVar) {
  let encodedNumbers = 0;
  let usedBxor = false;

  ast.body = transformBlock(ast.body, {
    expr(node) {
      if (node.type !== 'NumberLiteral') return node;
      const n = node.value;
      if (!Number.isInteger(n) || n < 0 || n > 1_000_000) return node;

      encodedNumbers++;
      const strategy = randomInt(0, 2);

      if (strategy === 0) {
        usedBxor = true;
        const k = randomInt(0x100, 0xfffff);
        return {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: bxorVar },
          args: [
            { type: 'NumberLiteral', value: (n ^ k) >>> 0, raw: String((n ^ k) >>> 0) },
            { type: 'NumberLiteral', value: k, raw: String(k) },
          ],
        };
      }

      if (strategy === 1) {
        const c = randomInt(25, 997);
        const a = randomInt(1, Math.min(400, n + c - 1));
        const b = n + c - a;
        return {
          type: 'ParenExpression',
          expression: {
            type: 'BinaryExpression',
            operator: '-',
            left: {
              type: 'ParenExpression',
              expression: {
                type: 'BinaryExpression',
                operator: '+',
                left: { type: 'NumberLiteral', value: a, raw: String(a) },
                right: { type: 'NumberLiteral', value: b, raw: String(b) },
              },
            },
            right: { type: 'NumberLiteral', value: c, raw: String(c) },
          },
        };
      }

      const m = randomInt(3, 19);
      const q = Math.floor(n / m);
      const r = n % m;
      return {
        type: 'ParenExpression',
        expression: {
          type: 'BinaryExpression',
          operator: '+',
          left: {
            type: 'ParenExpression',
            expression: {
              type: 'BinaryExpression',
              operator: '*',
              left: { type: 'NumberLiteral', value: q, raw: String(q) },
              right: { type: 'NumberLiteral', value: m, raw: String(m) },
            },
          },
          right: { type: 'NumberLiteral', value: r, raw: String(r) },
        },
      };
    },
  });

  return { encodedNumbers, usedBxor };
}

// ---------- Pass 6: Safe Control Flow Flattening & Opaque Predicates ----------
function makeOpaqueTrue() {
  const a = randomInt(3, 47);
  const b = randomInt(1, 29);
  return {
    type: 'BinaryExpression',
    operator: '>',
    left: {
      type: 'BinaryExpression',
      operator: '+',
      left: {
        type: 'BinaryExpression',
        operator: '*',
        left: { type: 'NumberLiteral', value: a, raw: String(a) },
        right: { type: 'NumberLiteral', value: a, raw: String(a) },
      },
      right: { type: 'NumberLiteral', value: b, raw: String(b) },
    },
    right: { type: 'NumberLiteral', value: 0, raw: '0' },
  };
}

function makeOpaqueFalse() {
  const a = randomInt(4, 90);
  return {
    type: 'BinaryExpression',
    operator: '==',
    left: {
      type: 'BinaryExpression',
      operator: '%',
      left: {
        type: 'BinaryExpression',
        operator: '*',
        left: { type: 'NumberLiteral', value: a, raw: String(a) },
        right: { type: 'NumberLiteral', value: 2, raw: '2' },
      },
      right: { type: 'NumberLiteral', value: 2, raw: '2' },
    },
    right: { type: 'NumberLiteral', value: 1, raw: '1' },
  };
}

function hasDirectBreakOrContinue(stmts) {
  for (const s of stmts) {
    if (s.type === 'BreakStatement' || s.type === 'ContinueStatement') return true;
    if (s.type === 'IfStatement') {
      for (const b of s.branches) {
        if (hasDirectBreakOrContinue(b.body)) return true;
      }
      if (s.alternate && hasDirectBreakOrContinue(s.alternate)) return true;
    }
    if (s.type === 'DoStatement' && hasDirectBreakOrContinue(s.body)) return true;
  }
  return false;
}

function canSafelyHoistLocals(stmts, localsAreUnique) {
  if (localsAreUnique) return true;
  const seen = new Set();
  for (const s of stmts) {
    if (s.type === 'LocalStatement') {
      for (const id of s.names) {
        if (seen.has(id.name)) return false;
        seen.add(id.name);
      }
    } else if (s.type === 'LocalFunctionStatement') {
      if (seen.has(s.name.name)) return false;
      seen.add(s.name.name);
    }
  }
  return seen.size === 0;
}

function flattenStatementList(stmts, nameGen, options, stats) {
  if (stmts.length < 3) return stmts;
  if (hasDirectBreakOrContinue(stmts)) return stmts;
  if (!canSafelyHoistLocals(stmts, options.renameLocals)) return stmts;

  const hoisted = [];
  const normalized = [];

  for (const stmt of stmts) {
    if (stmt.type === 'LocalStatement') {
      for (const id of stmt.names) {
        hoisted.push({ type: 'Identifier', name: id.name });
      }
      if (stmt.init.length > 0) {
        normalized.push({
          type: 'AssignmentStatement',
          targets: stmt.names.map((id) => ({ type: 'Identifier', name: id.name })),
          values: stmt.init,
        });
      }
    } else if (stmt.type === 'LocalFunctionStatement') {
      hoisted.push({ type: 'Identifier', name: stmt.name.name });
      normalized.push({
        type: 'AssignmentStatement',
        targets: [{ type: 'Identifier', name: stmt.name.name }],
        values: [
          {
            type: 'FunctionExpression',
            params: stmt.params,
            isVararg: stmt.isVararg,
            body: stmt.body,
          },
        ],
      });
    } else {
      normalized.push(stmt);
    }
  }

  if (hoisted.length > 80 || normalized.length < 2) return stmts;

  const stateVar = nameGen.next();
  const usedIds = new Set();
  const pickId = () => {
    while (true) {
      const id = randomInt(100, 99999);
      if (!usedIds.has(id)) {
        usedIds.add(id);
        return id;
      }
    }
  };

  const stateIds = normalized.map(() => pickId());
  const exitId = pickId();

  const branches = normalized.map((stmt, i) => {
    const nextId = i + 1 < normalized.length ? stateIds[i + 1] : exitId;
    const branchBody = [];

    if (stmt.type === 'ReturnStatement') {
      branchBody.push(stmt);
    } else {
      branchBody.push({
        type: 'AssignmentStatement',
        targets: [{ type: 'Identifier', name: stateVar }],
        values: [{ type: 'NumberLiteral', value: nextId, raw: String(nextId) }],
      });
      branchBody.push(stmt);
    }

    return {
      condition: {
        type: 'BinaryExpression',
        operator: '==',
        left: { type: 'Identifier', name: stateVar },
        right: { type: 'NumberLiteral', value: stateIds[i], raw: String(stateIds[i]) },
      },
      body: branchBody,
    };
  });

  if (options.opaquePredicates) {
    const decoyId = pickId();
    const dummyVar = nameGen.next();
    branches.push({
      condition: {
        type: 'BinaryExpression',
        operator: 'and',
        left: {
          type: 'BinaryExpression',
          operator: '==',
          left: { type: 'Identifier', name: stateVar },
          right: { type: 'NumberLiteral', value: decoyId, raw: String(decoyId) },
        },
        right: makeOpaqueFalse(),
      },
      body: [
        {
          type: 'LocalStatement',
          names: [{ type: 'Identifier', name: dummyVar }],
          init: [{ type: 'NumberLiteral', value: randomInt(1, 99), raw: '1' }],
        },
        {
          type: 'AssignmentStatement',
          targets: [{ type: 'Identifier', name: stateVar }],
          values: [{ type: 'NumberLiteral', value: exitId, raw: String(exitId) }],
        },
      ],
    });
  }

  const shuffledBranches = shuffleArray(branches);
  const out = [];

  if (hoisted.length > 0) {
    out.push({ type: 'LocalStatement', names: hoisted, init: [] });
  }

  out.push({
    type: 'LocalStatement',
    names: [{ type: 'Identifier', name: stateVar }],
    init: [{ type: 'NumberLiteral', value: stateIds[0], raw: String(stateIds[0]) }],
  });

  out.push({
    type: 'WhileStatement',
    condition: {
      type: 'BinaryExpression',
      operator: '~=',
      left: { type: 'Identifier', name: stateVar },
      right: { type: 'NumberLiteral', value: exitId, raw: String(exitId) },
    },
    body: [
      {
        type: 'IfStatement',
        branches: shuffledBranches,
        alternate: null,
      },
    ],
  });

  stats.flattenedBlocks++;
  return out;
}

function applyControlFlowAndPredicates(ast, nameGen, options, stats) {
  function visitExpr(node) {
    if (!node) return;
    switch (node.type) {
      case 'FunctionExpression':
        node.body = visitBlock(node.body);
        if (options.controlFlowFlattening) {
          node.body = flattenStatementList(node.body, nameGen, options, stats);
        }
        break;
      case 'ParenExpression':
        visitExpr(node.expression);
        break;
      case 'UnaryExpression':
        visitExpr(node.argument);
        break;
      case 'BinaryExpression':
        visitExpr(node.left);
        visitExpr(node.right);
        break;
      case 'MemberExpression':
        visitExpr(node.base);
        break;
      case 'IndexExpression':
        visitExpr(node.base);
        visitExpr(node.index);
        break;
      case 'CallExpression':
        visitExpr(node.callee);
        for (const a of node.args) visitExpr(a);
        break;
      case 'MethodCallExpression':
        visitExpr(node.base);
        for (const a of node.args) visitExpr(a);
        break;
      case 'TableConstructor':
        for (const f of node.fields) {
          if (f.type === 'TableComputedKey') visitExpr(f.key);
          visitExpr(f.value);
        }
        break;
      case 'IfExpression':
        for (const br of node.branches) {
          visitExpr(br.condition);
          visitExpr(br.value);
        }
        visitExpr(node.alternate);
        break;
    }
  }

  function visitBlock(stmts) {
    for (const stmt of stmts) {
      switch (stmt.type) {
        case 'LocalStatement':
          for (const e of stmt.init) visitExpr(e);
          break;
        case 'LocalFunctionStatement':
        case 'FunctionStatement':
          if (stmt.target) visitExpr(stmt.target);
          stmt.body = visitBlock(stmt.body);
          if (options.controlFlowFlattening) {
            stmt.body = flattenStatementList(stmt.body, nameGen, options, stats);
          }
          break;
        case 'AssignmentStatement':
          for (const t of stmt.targets) visitExpr(t);
          for (const v of stmt.values) visitExpr(v);
          break;
        case 'CompoundAssignmentStatement':
          visitExpr(stmt.target);
          visitExpr(stmt.value);
          break;
        case 'CallStatement':
          visitExpr(stmt.expression);
          break;
        case 'IfStatement':
          for (const br of stmt.branches) {
            visitExpr(br.condition);
            br.body = visitBlock(br.body);
          }
          if (stmt.alternate) stmt.alternate = visitBlock(stmt.alternate);
          break;
        case 'WhileStatement':
          visitExpr(stmt.condition);
          stmt.body = visitBlock(stmt.body);
          break;
        case 'RepeatStatement':
          stmt.body = visitBlock(stmt.body);
          visitExpr(stmt.condition);
          break;
        case 'ForNumericStatement':
          visitExpr(stmt.init);
          visitExpr(stmt.limit);
          if (stmt.step) visitExpr(stmt.step);
          stmt.body = visitBlock(stmt.body);
          break;
        case 'ForGenericStatement':
          for (const it of stmt.iterators) visitExpr(it);
          stmt.body = visitBlock(stmt.body);
          break;
        case 'DoStatement':
          stmt.body = visitBlock(stmt.body);
          break;
        case 'ReturnStatement':
          for (const v of stmt.values) visitExpr(v);
          break;
      }
    }

    if (options.opaquePredicates && stmts.length > 0 && !options.controlFlowFlattening) {
      return stmts.map((s) => {
        if (
          s.type === 'CallStatement' ||
          s.type === 'AssignmentStatement' ||
          s.type === 'CompoundAssignmentStatement'
        ) {
          stats.opaquePredicatesInjected++;
          return {
            type: 'IfStatement',
            branches: [{ condition: makeOpaqueTrue(), body: [s] }],
            alternate: null,
          };
        }
        return s;
      });
    }

    return stmts;
  }

  ast.body = visitBlock(ast.body);
  if (options.controlFlowFlattening) {
    ast.body = flattenStatementList(ast.body, nameGen, options, stats);
  }
}

export function transformAst(ast, options) {
  const nameGen = new NameGenerator();
  const runtime = {
    tostringVar: nameGen.next(),
    bxorVar: nameGen.next(),
    methodHelperVar: nameGen.next(),
    decoderFnName: nameGen.next(),
    usedTostring: false,
    usedBxor: false,
    usedMethodHelper: false,
    antiTamper: Boolean(options.antiTamper),
    constantConfig: null,
  };

  const stats = {
    renamedLocals: 0,
    encodedStrings: 0,
    hiddenConstants: 0,
    uniqueConstants: 0,
    hiddenMembers: 0,
    encodedNumbers: 0,
    flattenedBlocks: 0,
    opaquePredicatesInjected: 0,
    antiTamperEnabled: Boolean(options.antiTamper),
  };

  // Pass 1: Interpolated strings -> tostring + concat
  runtime.usedTostring = desugarInterpolation(ast, runtime.tostringVar);

  // Pass 2: Hide .Property, :Method(), and Table Keys before scope rename & pooling
  if (options.hideConstants) {
    const res = desugarMembersAndMethods(ast, runtime.methodHelperVar);
    runtime.usedMethodHelper = res.usedMethodHelper;
    stats.hiddenMembers = res.hiddenMembers;
  }

  // Pass 3: Rename local variables safely
  if (options.renameLocals) {
    stats.renamedLocals = renameLocals(ast, nameGen);
  }

  // Pass 4: Pack strings / numbers / booleans into encrypted binary constant pool
  if (options.encodeStrings || options.hideConstants) {
    const res = packConstants(ast, runtime.decoderFnName, options);
    stats.encodedStrings = res.encodedStrings;
    stats.hiddenConstants = res.hiddenConstants;
    stats.uniqueConstants = res.uniqueConstants;
    if (res.used) runtime.constantConfig = res.config;
  }

  // Pass 5: Control Flow Flattening & Opaque Predicates
  if (options.controlFlowFlattening || options.opaquePredicates) {
    applyControlFlowAndPredicates(ast, nameGen, options, stats);
  }

  // Pass 6: Encode remaining integer literals (CFF state IDs + pool lookup indices)
  if (options.encodeNumbers) {
    const res = encodeNumbers(ast, runtime.bxorVar);
    stats.encodedNumbers = res.encodedNumbers;
    runtime.usedBxor = res.usedBxor;
  }

  return { ast, runtime, stats, nameGen };
}
