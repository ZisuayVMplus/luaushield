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

// Pass 1: Desugar Interpolated Strings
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

// Pass 2: Lexical Scope Analysis & Safe Local Renaming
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

// Pass 3: String Pool Encoding (Shuffled Base64 + Rolling XOR)
export function encodeBytesWithCipher(bytes, alphabet, key, mult, salt) {
  if (bytes.length === 0) return '';
  const encrypted = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const k = key[i % key.length];
    const mask = (k + ((i * mult + salt) % 256)) % 256;
    encrypted[i] = (bytes[i] ^ mask) & 0xff;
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

function encodeStrings(ast, decoderFnName) {
  const alphabet = shuffleArray(BASE64_STANDARD.split('')).join('');
  const keyLen = randomInt(8, 16);
  const key = Array.from({ length: keyLen }, () => randomInt(1, 254));
  const mult = randomInt(3, 29) | 1;
  const salt = randomInt(17, 239);

  const pool = [];
  const dedup = new Map();
  let encodedRefs = 0;

  ast.body = transformBlock(ast.body, {
    expr(node) {
      if (node.type !== 'StringLiteral') return node;
      const sig = node.bytes.join(',');
      let idx = dedup.get(sig);
      if (idx === undefined) {
        pool.push(encodeBytesWithCipher(node.bytes, alphabet, key, mult, salt));
        idx = pool.length;
        dedup.set(sig, idx);
      }
      encodedRefs++;
      return {
        type: 'CallExpression',
        callee: { type: 'Identifier', name: decoderFnName },
        args: [{ type: 'NumberLiteral', value: idx, raw: String(idx) }],
      };
    },
  });

  return {
    used: pool.length > 0,
    encodedRefs,
    uniqueStrings: pool.length,
    config: { alphabet, key, mult, salt, pool },
  };
}

// Pass 4: Safe Number Encoding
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

// Pass 5: Safe Control Flow Flattening & Opaque Predicates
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

  // Respect Luau's 200-local register limit on large scripts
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
    decoderFnName: nameGen.next(),
    usedTostring: false,
    usedBxor: false,
    stringConfig: null,
  };

  const stats = {
    renamedLocals: 0,
    encodedStrings: 0,
    uniqueStrings: 0,
    encodedNumbers: 0,
    flattenedBlocks: 0,
    opaquePredicatesInjected: 0,
  };

  runtime.usedTostring = desugarInterpolation(ast, runtime.tostringVar);

  if (options.renameLocals) {
    stats.renamedLocals = renameLocals(ast, nameGen);
  }

  if (options.encodeStrings) {
    const res = encodeStrings(ast, runtime.decoderFnName);
    stats.encodedStrings = res.encodedRefs;
    stats.uniqueStrings = res.uniqueStrings;
    if (res.used) runtime.stringConfig = res.config;
  }

  if (options.controlFlowFlattening || options.opaquePredicates) {
    applyControlFlowAndPredicates(ast, nameGen, options, stats);
  }

  if (options.encodeNumbers) {
    const res = encodeNumbers(ast, runtime.bxorVar);
    stats.encodedNumbers = res.encodedNumbers;
    runtime.usedBxor = res.usedBxor;
  }

  return { ast, runtime, stats, nameGen };
}
