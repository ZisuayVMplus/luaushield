import crypto from 'node:crypto';
import {
  BUILTIN_GLOBAL_OPS,
  C_PROBE_COUNT,
  finalizeOpcodeLayout,
  initProtoVk,
  invXorRshift29,
  stepVk,
} from './opcodes.js';

const COMPOUND_TO_BIN = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '//=': '//',
  '%=': '%',
  '^=': '^',
  '..=': '..',
};

const BIN_OP_MAP = {
  '+': 'ADD',
  '-': 'SUB',
  '*': 'MUL',
  '/': 'DIV',
  '//': 'IDIV',
  '%': 'MOD',
  '^': 'POW',
  '..': 'CONCAT',
  '==': 'EQ',
  '~=': 'NEQ',
  '<': 'LT',
  '<=': 'LE',
};

const SAFE_DIRECT_ASSIGN_TYPES = new Set([
  'NumberLiteral',
  'StringLiteral',
  'BooleanLiteral',
  'NilLiteral',
  'Identifier',
  'MemberExpression',
  'IndexExpression',
  'UnaryExpression',
  'CallExpression',
  'MethodCallExpression',
  'TableConstructor',
  'FunctionExpression',
]);

const CONST_B_OPS = new Set([
  'LOADK',
  'GETGLOBAL',
  'SETGLOBAL',
  'SETFIELD',
  'RSUBK',
  'RDIVK',
  'GETGFIELD',
  'GETGSELF',
  'SETFIELDK',
  'CALLG1',
]);

const CONST_C_OPS = new Set([
  'GETFIELD',
  'SELF',
  'GETGFIELD',
  'GETGSELF',
  'SETFIELDK',
  'ADDK',
  'SUBK',
  'MULK',
  'DIVK',
  'MODK',
  'LTKJMPF',
  'LEKJMPF',
  'GTKJMPF',
  'GEKJMPF',
  'EQKJMPF',
  'NEQKJMPF',
]);

const JUMP_OPS = new Set([
  'JMP',
  'JMPF',
  'JMPT',
  'LTJMPF',
  'LEJMPF',
  'EQJMPF',
  'NEQJMPF',
  'LTKJMPF',
  'LEKJMPF',
  'GTKJMPF',
  'GEKJMPF',
  'EQKJMPF',
  'NEQKJMPF',
  'FORPREP',
  'FORLOOP',
  'FORGPREP',
  'FORGLOOP',
  'VK_OPAQUE',
]);

const UNCONDITIONAL_END_OPS = new Set([
  'JMP',
  'RETURN',
  'FORPREP',
  'FORGPREP',
  'FLOW_GO',
]);

const FUSION_PAIRS = new Map([
  ['LOADK|LOADK', 'FUSE_LOADK2'],
  ['MOVE|MOVE', 'FUSE_MOVE2'],
  ['GETFIELD|GETFIELD', 'FUSE_GETF2'],
  ['GETGFIELD|GETFIELD', 'FUSE_GETGF_GETF'],
  ['SETFIELDK|SETFIELDK', 'FUSE_SETFK2'],
  ['GETFIELD|SETFIELD', 'FUSE_GETF_SETF'],
  ['GETFIELD|SELF', 'FUSE_GETF_SELF'],
  ['NEWTABLE|SETFIELDK', 'FUSE_NEWT_SETFK'],
  ['LOADN_VK|LOADN_VK', 'FUSE_LOADN2'],
  ['GETFIELD|CALL1', 'FUSE_GETF_CALL1'],
  ['LOADK|SETFIELD', 'FUSE_LOADK_SETF'],
  ['GETFIELD|GETTABLE', 'FUSE_GETF_GETT'],
  ['SELF|CALL1', 'FUSE_SELF_CALL1'],
  ['LOADK|CALL2', 'FUSE_LOADK_CALL2'],
  ['MOVE|CALL2', 'FUSE_MOVE_CALL2'],
  ['SETFIELD|SETFIELD', 'FUSE_SETF2'],
  ['GETTABLE|GETFIELD', 'FUSE_GETT_GETF'],
  ['LOADK|CALL1', 'FUSE_LOADK_CALL1'],
  ['MOVE|CALL1', 'FUSE_MOVE_CALL1'],
  ['LOAD_GAME|SELF', 'FUSE_GAME_SELF'],
]);

const NO_UNPACK_OPS = new Set([
  'NOP',
  'KEY_STEP',
  'DECRYPT_BLK',
  'UNPACK_INST',
  'FLOW_GO',
  'LOADN_VK',
  'FUSE_LOADN2',
]);

const DECOY_STRINGS = [
  'Players', 'ReplicatedStorage', 'RunService', 'Workspace', 'HttpService',
  'TweenService', 'UserInputService', 'Lighting', 'CoreGui', 'StarterGui',
  'GetService', 'FindFirstChild', 'WaitForChild', 'GetDescendants', 'IsA',
  'LocalPlayer', 'Character', 'HumanoidRootPart', 'Humanoid', 'CFrame',
  'Vector3', 'FireServer', 'InvokeServer', 'OnClientEvent', 'Heartbeat',
  'RenderStepped', 'Connect', 'Disconnect', 'Clone', 'Destroy',
  'SetAttribute', 'GetAttribute', 'script', '__index', '__newindex',
  '__call', 'metatable', 'checksum', 'payload', 'CollectionService',
  'MarketplaceService', 'TeleportService', 'Debris', 'Color3', 'UDim2',
];

const DECOY_BUILTIN_OPS = [
  'LOAD_GAME', 'LOAD_WS', 'LOAD_INST', 'LOAD_V3', 'LOAD_CF',
  'LOAD_C3', 'LOAD_U2', 'LOAD_TI', 'LOAD_TASK', 'LOAD_MATH', 'LOAD_STR',
];

function isSafeDirectAssignExpr(expr) {
  if (!expr) return false;
  if (SAFE_DIRECT_ASSIGN_TYPES.has(expr.type)) return true;
  if (expr.type === 'BinaryExpression') {
    return expr.operator !== 'and' && expr.operator !== 'or';
  }
  return false;
}

function pickRandom(arr) {
  return arr[crypto.randomInt(0, arr.length)];
}

function randRange([min, max]) {
  if (min >= max) return min;
  return crypto.randomInt(min, max + 1);
}

function sliceByteArray(bytes) {
  const len = bytes.length;
  if (len >= 12 && crypto.randomInt(0, 2) === 0) {
    const cut1 = crypto.randomInt(2, Math.floor(len / 2));
    const cut2 = crypto.randomInt(cut1 + 2, len - 1);
    return [bytes.slice(0, cut1), bytes.slice(cut1, cut2), bytes.slice(cut2)];
  }
  const cut = crypto.randomInt(2, len - 1);
  return [bytes.slice(0, cut), bytes.slice(cut)];
}

function getConstNumber(expr) {
  if (!expr) return null;
  if (expr.type === 'NumberLiteral') return expr.value;
  if (
    expr.type === 'UnaryExpression' &&
    expr.operator === '-' &&
    expr.argument &&
    expr.argument.type === 'NumberLiteral'
  ) {
    return -expr.argument.value;
  }
  if (expr.type === 'ParenExpression') return getConstNumber(expr.expression);
  return null;
}

function foldBinaryNumbers(op, a, b) {
  let res;
  switch (op) {
    case '+': res = a + b; break;
    case '-': res = a - b; break;
    case '*': res = a * b; break;
    case '/': res = b !== 0 ? a / b : NaN; break;
    case '//': res = b !== 0 ? Math.floor(a / b) : NaN; break;
    case '%': res = b !== 0 ? a - Math.floor(a / b) * b : NaN; break;
    case '^': res = Math.pow(a, b); break;
    default: return null;
  }
  return Number.isFinite(res) ? res : null;
}

/**
 * Performs lexical scope analysis, capture/mutation tracking, AND full AST free-global discovery
 * (both readGlobals and writtenGlobals) for SafeEnv compile-time global binding.
 */
function analyzeCapturesAndGlobals(chunk) {
  let nextSymId = 1;
  const capturedSymbols = new Set();
  const mutatedSymbols = new Set();
  const nodeSymbols = new WeakMap();
  const readGlobals = new Set();
  const writtenGlobals = new Set();

  function createScope(parent, fnDepth) {
    return { parent, fnDepth, locals: new Map() };
  }

  function declare(scope, name, tagNode = null, forceMutable = false) {
    const sym = { id: nextSymId++, name, fnDepth: scope.fnDepth };
    scope.locals.set(name, sym);
    if (tagNode) nodeSymbols.set(tagNode, sym);
    if (forceMutable) mutatedSymbols.add(sym.id);
    return sym;
  }

  function resolve(scope, name, isWrite = false, isCompound = false) {
    let cur = scope;
    while (cur) {
      if (cur.locals.has(name)) {
        const sym = cur.locals.get(name);
        if (sym.fnDepth < scope.fnDepth) {
          capturedSymbols.add(sym.id);
        }
        if (isWrite) {
          mutatedSymbols.add(sym.id);
        }
        return sym;
      }
      cur = cur.parent;
    }
    if (isWrite) {
      writtenGlobals.add(name);
      if (isCompound) readGlobals.add(name);
    } else {
      readGlobals.add(name);
    }
    return null;
  }

  function walkBlock(stmts, scope) {
    for (const stmt of stmts) walkStmt(stmt, scope);
  }

  function walkFunction(fnNode, outerScope, fnNameNode = null) {
    if (fnNameNode) {
      declare(outerScope, fnNameNode.name, fnNameNode, true);
    }
    const fnScope = createScope(outerScope, outerScope.fnDepth + 1);
    if (fnNode.isMethod) {
      declare(fnScope, 'self', fnNode);
    }
    for (const p of fnNode.params) {
      declare(fnScope, p.name, p);
    }
    walkBlock(fnNode.body, fnScope);
  }

  function walkAssignTarget(target, scope, isCompound = false) {
    if (!target) return;
    if (target.type === 'Identifier') {
      resolve(scope, target.name, true, isCompound);
    } else {
      walkExpr(target, scope);
    }
  }

  function walkStmt(stmt, scope) {
    if (!stmt) return;
    switch (stmt.type) {
      case 'LocalStatement':
        for (const expr of stmt.init) walkExpr(expr, scope);
        for (const id of stmt.names) declare(scope, id.name, id);
        break;
      case 'LocalFunctionStatement':
        walkFunction(stmt, scope, stmt.name);
        break;
      case 'FunctionStatement':
        walkAssignTarget(stmt.target, scope, false);
        walkFunction(stmt, scope, null);
        break;
      case 'AssignmentStatement':
        for (const t of stmt.targets) walkAssignTarget(t, scope, false);
        for (const v of stmt.values) walkExpr(v, scope);
        break;
      case 'CompoundAssignmentStatement':
        walkAssignTarget(stmt.target, scope, true);
        walkExpr(stmt.value, scope);
        break;
      case 'CallStatement':
        walkExpr(stmt.expression, scope);
        break;
      case 'IfStatement':
        for (const b of stmt.branches) {
          walkExpr(b.condition, scope);
          walkBlock(b.body, createScope(scope, scope.fnDepth));
        }
        if (stmt.alternate) {
          walkBlock(stmt.alternate, createScope(scope, scope.fnDepth));
        }
        break;
      case 'WhileStatement':
        walkExpr(stmt.condition, scope);
        walkBlock(stmt.body, createScope(scope, scope.fnDepth));
        break;
      case 'RepeatStatement': {
        const repScope = createScope(scope, scope.fnDepth);
        walkBlock(stmt.body, repScope);
        walkExpr(stmt.condition, repScope);
        break;
      }
      case 'ForNumericStatement': {
        walkExpr(stmt.init, scope);
        walkExpr(stmt.limit, scope);
        if (stmt.step) walkExpr(stmt.step, scope);
        const forScope = createScope(scope, scope.fnDepth);
        declare(forScope, stmt.variable.name, stmt.variable);
        walkBlock(stmt.body, forScope);
        break;
      }
      case 'ForGenericStatement': {
        for (const it of stmt.iterators) walkExpr(it, scope);
        const forScope = createScope(scope, scope.fnDepth);
        for (const v of stmt.variables) declare(forScope, v.name, v);
        walkBlock(stmt.body, forScope);
        break;
      }
      case 'DoStatement':
        walkBlock(stmt.body, createScope(scope, scope.fnDepth));
        break;
      case 'ReturnStatement':
        for (const v of stmt.values) walkExpr(v, scope);
        break;
    }
  }

  function walkExpr(expr, scope) {
    if (!expr) return;
    switch (expr.type) {
      case 'Identifier':
        resolve(scope, expr.name, false, false);
        break;
      case 'MemberExpression':
        walkExpr(expr.base, scope);
        break;
      case 'IndexExpression':
        walkExpr(expr.base, scope);
        walkExpr(expr.index, scope);
        break;
      case 'CallExpression':
        walkExpr(expr.callee, scope);
        for (const a of expr.args) walkExpr(a, scope);
        break;
      case 'MethodCallExpression':
        walkExpr(expr.base, scope);
        for (const a of expr.args) walkExpr(a, scope);
        break;
      case 'BinaryExpression':
        walkExpr(expr.left, scope);
        walkExpr(expr.right, scope);
        break;
      case 'UnaryExpression':
        walkExpr(expr.argument, scope);
        break;
      case 'ParenExpression':
        walkExpr(expr.expression, scope);
        break;
      case 'FunctionExpression':
        walkFunction(expr, scope, null);
        break;
      case 'TableConstructor':
        for (const f of expr.fields) {
          if (f.type === 'TableComputedKey') {
            walkExpr(f.key, scope);
            walkExpr(f.value, scope);
          } else {
            walkExpr(f.value, scope);
          }
        }
        break;
      case 'IfExpression':
        for (const b of expr.branches) {
          walkExpr(b.condition, scope);
          walkExpr(b.value, scope);
        }
        walkExpr(expr.alternate, scope);
        break;
      case 'InterpolatedString':
        for (const e of expr.expressions) walkExpr(e, scope);
        break;
    }
  }

  const rootScope = createScope(null, 0);
  walkBlock(chunk.body, rootScope);
  return { capturedSymbols, mutatedSymbols, nodeSymbols, readGlobals, writtenGlobals };
}

function isMultiResultExpr(expr) {
  return (
    expr &&
    (expr.type === 'CallExpression' ||
      expr.type === 'MethodCallExpression' ||
      expr.type === 'VarargLiteral')
  );
}

function fuseBlockSuperinstructions(insts) {
  if (insts.length < 2) return insts;
  const out = [];
  let i = 0;
  while (i < insts.length) {
    if (i + 1 < insts.length && !insts[i].isDecoy && !insts[i + 1].isDecoy) {
      const pairKey = `${insts[i].opName}|${insts[i + 1].opName}`;
      const fusedOp = FUSION_PAIRS.get(pairKey);
      if (fusedOp) {
        const a = insts[i];
        const b = insts[i + 1];
        const head = {
          opName: fusedOp,
          a: a.a,
          b: a.b,
          c: a.c,
          loopDepth: Math.max(a.loopDepth, b.loopDepth),
          isDead: a.isDead && b.isDead,
          isDecoy: false,
          isFusedTail: false,
        };
        if (typeof a.rawNum === 'number') head.rawNum = a.rawNum;

        const tail = {
          opName: 'FUSED_TAIL',
          a: b.a,
          b: b.b,
          c: b.c,
          loopDepth: b.loopDepth,
          isDead: b.isDead,
          isDecoy: false,
          isFusedTail: true,
        };
        if (typeof b.rawNum === 'number') tail.rawNum = b.rawNum;

        out.push(head);
        out.push(tail);
        i += 2;
        continue;
      }
    }
    out.push(insts[i]);
    i++;
  }
  return out;
}

/**
 * Super-Flow Block Transformer (v3.3):
 * - Genuinely independent per-bank vk2 key schedules & JT masks (exact algebraic inverse invXorRshift29)
 * - Differential edge-keyed FLOW_GO: a = targetSalt ^ srcVk2
 * - Full physical-span on-the-fly DECRYPT_BLK (encrypts both Head & Tail of superoperators)
 * - Guaranteed blkRem == 0 at every jump, conditional branch, and LOADBOOL skip
 */
function transformBlocks(
  rawCode,
  buildLayout,
  stats,
  protoKey,
  vkSalt,
  entryVmIdx,
  postPrologueVk,
  prologueLen,
  deadTailStartPc,
) {
  const { vmBanks, profile } = buildLayout;
  const n = rawCode.length;

  const leaderSet = new Set([1]);
  if (prologueLen > 0 && prologueLen < n) {
    leaderSet.add(prologueLen + 1);
  }
  if (deadTailStartPc !== null && deadTailStartPc >= 1 && deadTailStartPc <= n) {
    leaderSet.add(deadTailStartPc);
  }

  for (let i = 0; i < n; i++) {
    const pc = i + 1;
    const inst = rawCode[i];
    if (JUMP_OPS.has(inst.opName)) {
      if (inst.b >= 1 && inst.b <= n) {
        leaderSet.add(inst.b);
      }
      if (pc + 1 <= n) {
        leaderSet.add(pc + 1);
      }
    } else if (inst.opName === 'LOADBOOL' && inst.c !== 0) {
      if (pc + 1 <= n) leaderSet.add(pc + 1);
      if (pc + 2 <= n) leaderSet.add(pc + 2);
    } else if (inst.opName === 'RETURN') {
      if (pc + 1 <= n) {
        leaderSet.add(pc + 1);
      }
    }
  }

  const leaders = Array.from(leaderSet).sort((a, b) => a - b);
  const blockCount = leaders.length;
  const origStartPcToBlockIdx = new Map();
  const blocks = [];

  for (let b = 0; b < blockCount; b++) {
    const startPc = leaders[b];
    const endPc = b + 1 < blockCount ? leaders[b + 1] - 1 : n;
    let insts = rawCode.slice(startPc - 1, endPc);
    const lastInst = insts[insts.length - 1];
    const lastOp = lastInst.opName;
    const endsWithCondJump =
      (JUMP_OPS.has(lastOp) && !UNCONDITIONAL_END_OPS.has(lastOp)) ||
      (lastOp === 'LOADBOOL' && lastInst.c !== 0);
    const fallsThrough = b + 1 < blockCount && !UNCONDITIONAL_END_OPS.has(lastOp);
    const isPrologue = prologueLen > 0 && startPc === 1;
    const isDeadTail = deadTailStartPc !== null && startPc >= deadTailStartPc;

    if (isPrologue) {
      for (const inst of insts) inst.noUnpack = true;
    }

    if (profile.enableSuperinst && !isPrologue) {
      insts = fuseBlockSuperinstructions(insts);
    }

    let maxLoopDepth = 0;
    let allDead = true;
    for (const inst of insts) {
      if (inst.loopDepth > maxLoopDepth) maxLoopDepth = inst.loopDepth;
      if (!inst.isDead) allDead = false;
    }

    origStartPcToBlockIdx.set(startPc, b);
    blocks.push({
      index: b,
      origStartPc: startPc,
      insts,
      endsWithCondJump,
      fallsThrough,
      nextBlock: b + 1,
      isPrologue,
      isDeadTail,
      maxLoopDepth,
      isDead: allDead,
      vmIdx: 0,
      blockVk2: 0,
    });
  }

  const initVk2 = (initProtoVk(buildLayout.vKey2, protoKey, buildLayout.vk2InitMul) ^ vkSalt) >>> 0;
  let activeLoopBank = -1;
  let activeLoopVk2 = 0;

  for (const blk of blocks) {
    if (blk.isPrologue) {
      blk.vmIdx = entryVmIdx;
      blk.blockVk2 = initVk2;
      activeLoopBank = -1;
      continue;
    }

    if (blk.maxLoopDepth > 0) {
      if (activeLoopBank < 0) {
        activeLoopBank = vmBanks.length > 1 ? crypto.randomInt(0, vmBanks.length) : 0;
        activeLoopVk2 = crypto.randomInt(0x1000, 0x1fffffff);
      }
      blk.vmIdx = activeLoopBank;
      blk.blockVk2 = activeLoopVk2;
    } else {
      activeLoopBank = -1;
      blk.vmIdx = vmBanks.length > 1 ? crypto.randomInt(0, vmBanks.length) : 0;
      blk.blockVk2 = crypto.randomInt(0x1000, 0x1fffffff);
    }
  }

  for (const blk of blocks) {
    const combinedVk = (postPrologueVk ^ blk.blockVk2) >>> 0;
    for (const inst of blk.insts) {
      if (typeof inst.rawNum === 'number') {
        const bias = crypto.randomInt(100000000, 200000000);
        inst.b = ((inst.rawNum + bias) ^ combinedVk) >>> 0;
        inst.c = bias;
      } else if (inst.isVkOpaque) {
        inst.c = (combinedVk & inst.a) >>> 0;
      }
      inst.blockVk2 = blk.blockVk2;
    }
  }

  const order = blocks.map((_, idx) => idx);
  if (profile.shuffleBlocks && blockCount >= 4 && blockCount <= 450) {
    for (let i = order.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      [order[i], order[j]] = [order[j], order[i]];
    }
  }

  const canFastHotJump = (srcBlk, tIdx) => {
    if (!profile.fastHotLoops || tIdx < 0) return false;
    const tBlk = blocks[tIdx];
    return (
      srcBlk.maxLoopDepth > 0 &&
      tBlk.maxLoopDepth > 0 &&
      srcBlk.vmIdx === tBlk.vmIdx &&
      srcBlk.blockVk2 === tBlk.blockVk2
    );
  };

  for (let pos = 0; pos < order.length; pos++) {
    const bIdx = order[pos];
    const blk = blocks[bIdx];

    if (!blk.isDeadTail) {
      for (const inst of blk.insts) {
        if (inst.opName === 'JMP') {
          const tIdx = origStartPcToBlockIdx.has(inst.b)
            ? origStartPcToBlockIdx.get(inst.b)
            : -1;
          if (canFastHotJump(blk, tIdx)) {
            inst.fastHotTargetBlock = tIdx;
            inst.blockVk2 = blk.blockVk2;
          } else {
            inst.opName = 'FLOW_GO';
            inst.a = 0;
            inst.b = 0;
            inst.c = 0;
            inst.flowTargetBlock = tIdx;
            inst.blockVk2 = blk.blockVk2;
          }
        }
      }
    }

    const preFallthroughLen = blk.insts.length;

    if (blk.fallsThrough) {
      if (canFastHotJump(blk, blk.nextBlock)) {
        const isPhysicallyNext = pos + 1 < order.length && order[pos + 1] === blk.nextBlock;
        if (!isPhysicallyNext) {
          blk.insts.push({
            opName: 'JMP',
            a: 0,
            b: 0,
            c: 0,
            fastHotTargetBlock: blk.nextBlock,
            blockVk2: blk.blockVk2,
            loopDepth: blk.maxLoopDepth,
            isDead: blk.isDead,
            isDecoy: false,
            isFusedTail: false,
          });
          stats.instructions++;
        }
      } else {
        blk.insts.push({
          opName: 'FLOW_GO',
          a: 0,
          b: 0,
          c: 0,
          flowTargetBlock: blk.nextBlock,
          blockVk2: blk.blockVk2,
          loopDepth: blk.maxLoopDepth,
          isDead: blk.isDead,
          isDecoy: false,
          isFusedTail: false,
        });
        stats.instructions++;
      }
    }

    if (profile.enableBlockEncrypt && !blk.isPrologue && !blk.isDeadTail) {
      const encryptPhysSpan = blk.endsWithCondJump ? preFallthroughLen : blk.insts.length;
      if (encryptPhysSpan >= profile.minBlockEncryptLen) {
        const rawSeed = crypto.randomInt(0x1000, 0x1fffffff);
        const maskedSeed = (rawSeed ^ postPrologueVk ^ blk.blockVk2) >>> 0;
        blk.insts.unshift({
          opName: 'DECRYPT_BLK',
          a: maskedSeed,
          b: encryptPhysSpan,
          c: 0,
          encryptSeed: rawSeed,
          encryptPhysSpan,
          blockVk2: blk.blockVk2,
          loopDepth: blk.maxLoopDepth,
          isDead: blk.isDead,
          isDecoy: false,
          isFusedTail: false,
        });
        stats.instructions++;
      }
    }
  }

  const newCode = [];
  let entryJmp = null;
  if (order[0] !== 0) {
    entryJmp = {
      opName: 'JMP',
      a: 0,
      b: 0,
      c: 0,
      vmIdx: entryVmIdx,
      blockVk2: initVk2,
      isSyntheticEntry: true,
      noUnpack: true,
      loopDepth: 0,
      isDead: false,
      isDecoy: false,
      isFusedTail: false,
    };
    newCode.push(entryJmp);
    stats.instructions++;
  }

  const blockNewStartPc = new Array(blockCount);
  for (let pos = 0; pos < order.length; pos++) {
    const bIdx = order[pos];
    const blk = blocks[bIdx];
    blockNewStartPc[bIdx] = newCode.length + 1;
    for (const inst of blk.insts) {
      inst.vmIdx = blk.vmIdx;
      newCode.push(inst);
    }
  }

  if (entryJmp) {
    entryJmp.b = blockNewStartPc[0];
  }

  const baseLen = newCode.length;
  const trampolineMap = new Map();
  const allFlowInsts = [];

  for (let i = 0; i < baseLen; i++) {
    const inst = newCode[i];
    if (inst.isSyntheticEntry) continue;

    if (inst.opName === 'FLOW_GO') {
      allFlowInsts.push(inst);
      continue;
    }

    if (inst.opName === 'JMP' && typeof inst.fastHotTargetBlock === 'number') {
      inst.b = blockNewStartPc[inst.fastHotTargetBlock];
      continue;
    }

    if (JUMP_OPS.has(inst.opName)) {
      const tIdx = origStartPcToBlockIdx.has(inst.b)
        ? origStartPcToBlockIdx.get(inst.b)
        : -1;

      if (tIdx >= 0) {
        const tBlk = blocks[tIdx];
        const isFastSameLoop =
          (inst.opName === 'FORLOOP' ||
            inst.opName === 'FORGLOOP' ||
            (profile.fastHotLoops && inst.loopDepth > 0 && tBlk.maxLoopDepth > 0)) &&
          inst.vmIdx === tBlk.vmIdx &&
          inst.blockVk2 === tBlk.blockVk2;

        if (isFastSameLoop) {
          inst.b = blockNewStartPc[tIdx];
        } else {
          const tKey = `${inst.vmIdx}:${inst.blockVk2}:${tIdx}`;
          if (!trampolineMap.has(tKey)) {
            const tramp = {
              opName: 'FLOW_GO',
              a: 0,
              b: 0,
              c: 0,
              flowTargetBlock: tIdx,
              vmIdx: inst.vmIdx,
              blockVk2: inst.blockVk2,
              loopDepth: inst.loopDepth,
              isDead: inst.isDead,
              isDecoy: false,
              isFusedTail: false,
            };
            newCode.push(tramp);
            allFlowInsts.push(tramp);
            stats.instructions++;
            trampolineMap.set(tKey, newCode.length);
          }
          inst.b = trampolineMap.get(tKey);
        }
      } else {
        const tKey = `${inst.vmIdx}:${inst.blockVk2}:END`;
        if (!trampolineMap.has(tKey)) {
          const tramp = {
            opName: 'FLOW_GO',
            a: 0,
            b: 0,
            c: 0,
            flowTargetBlock: -1,
            vmIdx: inst.vmIdx,
            blockVk2: inst.blockVk2,
            loopDepth: inst.loopDepth,
            isDead: inst.isDead,
            isDecoy: false,
            isFusedTail: false,
          };
          newCode.push(tramp);
          allFlowInsts.push(tramp);
          stats.instructions++;
          trampolineMap.set(tKey, newCode.length);
        }
        inst.b = trampolineMap.get(tKey);
      }
    }
  }

  const finalEndPc = newCode.length + 1;
  const endVk2 = crypto.randomInt(0x1000, 0x1fffffff);

  // Key JT entries by (srcBankIdx, targetBlockIdx) so each VM bank uses its own independent jtMask & jtStep
  const jtRawEntries = [];
  const edgeToJtRawIdx = new Map();

  function getOrAddJtEntry(srcVmIdx, tIdx) {
    const key = `${srcVmIdx}:${tIdx}`;
    if (edgeToJtRawIdx.has(key)) return edgeToJtRawIdx.get(key);
    const rawIdx = jtRawEntries.length;
    if (tIdx >= 0) {
      const tBlk = blocks[tIdx];
      jtRawEntries.push({
        srcVmIdx,
        stateId: vmBanks[tBlk.vmIdx].stateId,
        targetPc: blockNewStartPc[tIdx],
        targetVk2: tBlk.blockVk2,
        isDecoy: false,
      });
    } else {
      jtRawEntries.push({
        srcVmIdx,
        stateId: vmBanks[entryVmIdx].stateId,
        targetPc: finalEndPc,
        targetVk2: endVk2,
        isDecoy: false,
      });
    }
    edgeToJtRawIdx.set(key, rawIdx);
    return rawIdx;
  }

  for (const inst of allFlowInsts) {
    inst.jtRawIdx = getOrAddJtEntry(inst.vmIdx, inst.flowTargetBlock);
  }

  const decoyJtCount = profile.jtDecoyCount ?? 14;
  for (let d = 0; d < decoyJtCount; d++) {
    const randSrcIdx = crypto.randomInt(0, vmBanks.length);
    const randDstBank = vmBanks[crypto.randomInt(0, vmBanks.length)];
    jtRawEntries.push({
      srcVmIdx: randSrcIdx,
      stateId: randDstBank.stateId,
      targetPc: crypto.randomInt(1, Math.max(2, finalEndPc)),
      targetVk2: crypto.randomInt(0x1000, 0x1fffffff),
      isDecoy: true,
    });
  }

  const jtOrder = jtRawEntries.map((_, idx) => idx);
  for (let i = jtOrder.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [jtOrder[i], jtOrder[j]] = [jtOrder[j], jtOrder[i]];
  }
  const jt = new Array(jtRawEntries.length);
  const rawToFinalJtIdx = new Array(jtRawEntries.length);
  for (let newPos = 0; newPos < jtOrder.length; newPos++) {
    const oldPos = jtOrder[newPos];
    jt[newPos] = jtRawEntries[oldPos];
    rawToFinalJtIdx[oldPos] = newPos + 1;
  }

  // Solve per-bank differential edge salt via invXorRshift29 so each bank's independent vk2 schedule lands on entry.targetVk2
  for (const inst of allFlowInsts) {
    const entry = jtRawEntries[inst.jtRawIdx];
    const finalJtIdx = rawToFinalJtIdx[inst.jtRawIdx];
    const srcBank = vmBanks[inst.vmIdx];
    const preShift = invXorRshift29(entry.targetVk2, srcBank.vk2StepShift);
    const base = (postPrologueVk * srcBank.vk2StepMul + srcBank.vk2StepAdd) % 536870912;
    const edgeSalt = (preShift - base + 536870912) % 536870912;

    const bias = crypto.randomInt(100, 4000);
    inst.a = (edgeSalt ^ (inst.blockVk2 & 0x1fffffff)) >>> 0;
    inst.b = ((finalJtIdx + bias) ^ (entry.targetVk2 & 0xfffff)) >>> 0;
    inst.c = bias;
  }

  for (let i = 0; i < newCode.length; i++) {
    const inst = newCode[i];
    const bank = vmBanks[inst.vmIdx];
    inst.canUnpack = false;

    if (inst.isFusedTail) {
      inst.slot = newCode[i - 1].slot;
      inst.op = 0;
    } else if (inst.isDecoy) {
      inst.slot = pickRandom(bank.decoySlots);
      inst.op = 0;
    } else {
      const inHotLoop = !inst.isDead && inst.loopDepth > 0;
      inst.slot = bank.pickSlot(inst.opName, inHotLoop);
      inst.op = 0;
      if (!inst.isDead) {
        bank.allSlots[inst.slot].weight += Math.pow(16, Math.min(inst.loopDepth, 3));
      }

      if (
        profile.enableInstUnpack &&
        !inst.isSyntheticEntry &&
        !inst.noUnpack &&
        !inst.isDead &&
        !NO_UNPACK_OPS.has(inst.opName) &&
        crypto.randomInt(0, 100) < profile.instUnpackChance
      ) {
        inst.canUnpack = true;
      }
    }
  }

  return { finalCode: newCode, entryVmIdx, jt };
}

export function compileChunkToBytecode(chunk, buildLayout) {
  const { vmBanks, profile } = buildLayout;
  const {
    capturedSymbols,
    mutatedSymbols,
    nodeSymbols,
    readGlobals,
    writtenGlobals,
  } = analyzeCapturesAndGlobals(chunk);

  for (const g of readGlobals) buildLayout.readGlobals.add(g);
  for (const g of writtenGlobals) buildLayout.writtenGlobals.add(g);

  const stats = { functions: 0, instructions: 0, constants: 0 };

  function canUseBuiltinOp(name) {
    const canUse =
      Object.prototype.hasOwnProperty.call(BUILTIN_GLOBAL_OPS, name) &&
      !writtenGlobals.has(name);
    if (canUse) {
      if (!buildLayout.usedBuiltinGlobals) buildLayout.usedBuiltinGlobals = new Set();
      buildLayout.usedBuiltinGlobals.add(name);
    }
    return canUse;
  }

  function buildFakeProto(nestedDepth = 0) {
    stats.functions++;
    const vmIdx = crypto.randomInt(0, vmBanks.length);
    const bank = vmBanks[vmIdx];
    const protoKey = crypto.randomInt(1, 255);
    const vkSalt = crypto.randomInt(1, 0x1fffffff);
    const postPrologueVk = (initProtoVk(buildLayout.vKey, protoKey, buildLayout.vkInitMul) ^ vkSalt) >>> 0;
    const fakeVk2 = (initProtoVk(buildLayout.vKey2, protoKey, buildLayout.vk2InitMul) ^ vkSalt) >>> 0;
    const combinedVk = (postPrologueVk ^ fakeVk2) >>> 0;
    const regBase = crypto.randomInt(7, 96);
    const numParams = crypto.randomInt(1, 4);
    const maxReg = regBase + numParams + crypto.randomInt(5, 11);
    const consts = [];
    const code = [];
    const protos = [];

    const constTarget = randRange(profile.fakeProtoConstRange);
    for (let i = 0; i < constTarget; i++) {
      if (i % 3 === 0) {
        consts.push({ type: 'num', value: crypto.randomInt(1, 99999) + (i % 2 === 0 ? 0.5 : 0) });
      } else {
        const s = pickRandom(DECOY_STRINGS);
        consts.push({ type: 'str', bytes: Array.from(Buffer.from(s, 'utf8')), oneShot: false });
      }
      stats.constants++;
    }

    if (nestedDepth < profile.fakeProtoMaxDepth && crypto.randomInt(0, 10) < 6) {
      protos.push(buildFakeProto(nestedDepth + 1));
    }

    const pushInst = (opName, a, b, c) => {
      stats.instructions++;
      code.push({
        vmIdx,
        blockVk2: fakeVk2,
        slot: bank.pickSlot(opName, false),
        op: 0,
        opName,
        a,
        b,
        c,
        isFusedTail: false,
        canUnpack: false,
      });
      return code.length;
    };

    const instCount = randRange(profile.fakeProtoInstRange);
    for (let i = 0; i < instCount; i++) {
      const rA = crypto.randomInt(regBase, maxReg);
      const rB = crypto.randomInt(regBase, maxReg);
      const rC = crypto.randomInt(regBase, maxReg);
      const kIdx = crypto.randomInt(1, consts.length + 1);
      const kIdx2 = crypto.randomInt(1, consts.length + 1);
      const roll = crypto.randomInt(0, 14);

      if (roll === 0) pushInst('GETGLOBAL', rA, kIdx, 0);
      else if (roll === 1) pushInst('LOADK', rA, kIdx, 0);
      else if (roll === 2) pushInst('GETFIELD', rA, rB, kIdx);
      else if (roll === 3) pushInst('GETGFIELD', rA, kIdx, kIdx2);
      else if (roll === 4) pushInst('GETGSELF', rA, kIdx, kIdx2);
      else if (roll === 5) pushInst('SETFIELDK', rA, kIdx, kIdx2);
      else if (roll === 6) pushInst(pickRandom(['ADD', 'SUB', 'MUL', 'MOD']), rA, rB, rC);
      else if (roll === 7) pushInst(pickRandom(['EQ', 'NEQ', 'LT', 'LE']), rA, rB, rC);
      else if (roll === 8) pushInst('NEWTABLE', rA, 0, 0);
      else if (roll === 9) pushInst('CALLG1', rA, kIdx, rC);
      else if (roll === 10 && protos.length > 0) pushInst('CLOSURE', rA, 1, 0);
      else if (roll === 11) pushInst(pickRandom(DECOY_BUILTIN_OPS), rA, 0, 0);
      else if (roll === 12) {
        const bias = crypto.randomInt(100000000, 200000000);
        pushInst('LOADN_VK', rA, ((crypto.randomInt(1, 50000) + bias) ^ combinedVk) >>> 0, bias);
      } else {
        stats.instructions++;
        code.push({
          vmIdx,
          blockVk2: fakeVk2,
          slot: pickRandom(bank.decoySlots),
          op: 0,
          opName: 'DECOY',
          a: rA,
          b: rB,
          c: rC,
          isFusedTail: false,
          canUnpack: false,
        });
      }
    }

    pushInst('RETURN', regBase, crypto.randomInt(0, 2), 0);

    const fakeJt = Array.from({ length: crypto.randomInt(3, 9) }, () => ({
      srcVmIdx: vmIdx,
      stateId: vmBanks[crypto.randomInt(0, vmBanks.length)].stateId,
      targetPc: crypto.randomInt(1, code.length + 1),
      targetVk2: fakeVk2,
      isDecoy: true,
    }));

    return {
      numParams,
      isVararg: crypto.randomInt(0, 2) === 1,
      maxReg,
      regBase,
      protoKey,
      vkSalt,
      postPrologueVk,
      entryVmIdx: vmIdx,
      consts,
      code,
      upvalues: [],
      protos,
      jt: fakeJt,
    };
  }

  function compileProto(fnInfo, parentCtx) {
    stats.functions++;
    const isRoot = parentCtx === null;
    const protoKey = crypto.randomInt(1, 255);
    const vkSalt = crypto.randomInt(1, 0x1fffffff);
    const entryVmIdx = vmBanks.length > 1 ? crypto.randomInt(0, vmBanks.length) : 0;
    const entryBank = vmBanks[entryVmIdx];
    const regBase = crypto.randomInt(7, 96);
    const code = [];
    const consts = [];
    const constMeta = [null];
    const constCache = new Map();
    const protos = [];
    const upvalues = [];
    const upvalueMap = new Map();

    let regTop = regBase;
    let maxReg = regBase;
    let activeScope = null;
    let loopDepth = 0;
    let inDeadCode = false;
    let slicedStringsCount = 0;
    const loopStack = [];

    function reserveMaxReg(r) {
      if (r > maxReg) maxReg = r;
    }

    function allocReg() {
      const r = regTop++;
      if (r > maxReg) maxReg = r;
      return r;
    }

    function freeTo(targetTop) {
      regTop = targetTop;
    }

    function emit(opName, a = 0, b = 0, c = 0) {
      stats.instructions++;
      const pc = code.length + 1;
      if (!inDeadCode) {
        if (CONST_B_OPS.has(opName) && constMeta[b]) {
          constMeta[b].refCount++;
          constMeta[b].refPcs.push(pc);
          if (loopDepth > 0) constMeta[b].inLoop = true;
        }
        if (CONST_C_OPS.has(opName) && constMeta[c]) {
          constMeta[c].refCount++;
          constMeta[c].refPcs.push(pc);
          if (loopDepth > 0) constMeta[c].inLoop = true;
        }
      }
      code.push({
        opName,
        a,
        b,
        c,
        loopDepth,
        isDead: inDeadCode,
        isDecoy: false,
        isFusedTail: false,
      });
      return pc;
    }

    function emitDecoyRaw(a, b, c) {
      stats.instructions++;
      code.push({
        opName: 'DECOY',
        a,
        b,
        c,
        loopDepth,
        isDead: true,
        isDecoy: true,
        isFusedTail: false,
      });
      return code.length;
    }

    function currentPc() {
      return code.length + 1;
    }

    function patchJump(pc1Based, targetPc1Based) {
      code[pc1Based - 1].b = targetPc1Based;
    }

    function addNumConst(val) {
      const key = `num:${Object.is(val, -0) ? '-0' : val}`;
      if (constCache.has(key)) return constCache.get(key);
      consts.push({ type: 'num', value: Number(val) });
      const idx = consts.length;
      constMeta[idx] = { refCount: 0, inLoop: false, refPcs: [] };
      constCache.set(key, idx);
      stats.constants++;
      return idx;
    }

    function addBoolConst(val) {
      const b = Boolean(val);
      const key = `bool:${b}`;
      if (constCache.has(key)) return constCache.get(key);
      consts.push({ type: 'bool', value: b });
      const idx = consts.length;
      constMeta[idx] = { refCount: 0, inLoop: false, refPcs: [] };
      constCache.set(key, idx);
      stats.constants++;
      return idx;
    }

    function addBytesConst(bytes) {
      const arr = Array.from(bytes);
      const key = `str:${arr.join(',')}`;
      if (constCache.has(key)) return constCache.get(key);
      consts.push({ type: 'str', bytes: arr, oneShot: false });
      const idx = consts.length;
      constMeta[idx] = { refCount: 0, inLoop: false, refPcs: [] };
      constCache.set(key, idx);
      stats.constants++;
      return idx;
    }

    function addAsciiConst(str) {
      return addBytesConst(Buffer.from(str, 'utf8'));
    }

    function canSliceStringExpr(expr) {
      return (
        profile.enableStringSlice &&
        loopDepth === 0 &&
        !inDeadCode &&
        slicedStringsCount < profile.maxSlicedStrings &&
        expr &&
        expr.type === 'StringLiteral' &&
        expr.bytes.length >= 6 &&
        expr.bytes.length <= 128
      );
    }

    function addLiteralConst(expr, allowSliceSkip = false) {
      if (!expr) return null;
      if (expr.type === 'ParenExpression') return addLiteralConst(expr.expression, allowSliceSkip);
      if (allowSliceSkip && canSliceStringExpr(expr)) return null;
      const num = getConstNumber(expr);
      if (num !== null) return addNumConst(num);
      if (expr.type === 'StringLiteral') return addBytesConst(expr.bytes);
      if (expr.type === 'BooleanLiteral') return addBoolConst(expr.value);
      return null;
    }

    function addDecoyConst() {
      if (crypto.randomInt(0, 3) === 0) {
        return addNumConst(crypto.randomInt(10, 999999) + (crypto.randomInt(0, 2) === 0 ? 0.25 : 0));
      }
      return addAsciiConst(pickRandom(DECOY_STRINGS));
    }

    // Distributed Silent Anti-Tamper: KEY_STEP uses entryBank's independent vk1 schedule & random probe (1..C_PROBE_COUNT)
    let postPrologueVk = (initProtoVk(buildLayout.vKey, protoKey, buildLayout.vkInitMul) ^ vkSalt) >>> 0;
    const keyStepCount = Math.max(1, profile.keyStepCount ?? 3);
    for (let ks = 0; ks < keyStepCount; ks++) {
      const salt = crypto.randomInt(1000, 0x1fffffff);
      const probeIdx = crypto.randomInt(1, C_PROBE_COUNT + 1);
      const behavMode = ks === keyStepCount - 1 ? 1 : 0;
      emit('KEY_STEP', salt, probeIdx, behavMode);
      postPrologueVk = stepVk(
        postPrologueVk,
        salt,
        entryBank.vk1StepMul,
        entryBank.vk1StepAdd,
        entryBank.vk1StepShift,
      );
    }
    const prologueLen = code.length;

    function emitLoadNum(destReg, val) {
      const n = Number(val);
      if (
        profile.enableVkNum &&
        Number.isInteger(n) &&
        !Object.is(n, -0) &&
        n >= -100000000 &&
        n <= 100000000
      ) {
        const pc = emit('LOADN_VK', destReg, 0, 0);
        code[pc - 1].rawNum = n;
      } else {
        emit('LOADK', destReg, addNumConst(n), 0);
      }
    }

    function emitJunkInstructions(regs, count, fakeProtoIds) {
      const prevDead = inDeadCode;
      inDeadCode = true;
      const [r1, r2, r3, r4] = regs;
      for (let i = 0; i < count; i++) {
        const pick = crypto.randomInt(0, 14);
        if (pick === 0) emit('GETGLOBAL', r1, addAsciiConst(pickRandom(DECOY_STRINGS)), 0);
        else if (pick === 1) emit('LOADK', r2, addDecoyConst(), 0);
        else if (pick === 2) emit('GETGFIELD', r2, addAsciiConst(pickRandom(DECOY_STRINGS)), addAsciiConst(pickRandom(DECOY_STRINGS)));
        else if (pick === 3) emit('GETFIELD', r3, r1, addAsciiConst(pickRandom(DECOY_STRINGS)));
        else if (pick === 4) {
          emit('NEWTABLE', r3, 0, 0);
          emit('SETFIELDK', r3, addAsciiConst(pickRandom(DECOY_STRINGS)), addDecoyConst());
        } else if (pick === 5) emit(pickRandom(['ADD', 'SUB', 'MUL', 'MOD']), r4, r2, r3);
        else if (pick === 6) emit(pickRandom(['EQ', 'NEQ', 'LT', 'LE']), r4, r2, r3);
        else if (pick === 7) emit('CALLG1', r2, addAsciiConst(pickRandom(DECOY_STRINGS)), r1);
        else if (pick === 8 && fakeProtoIds.length > 0) emit('CLOSURE', r3, pickRandom(fakeProtoIds), 0);
        else if (pick === 9) emit('RETURN', r1, 1, 0);
        else if (pick === 10) emit('GETGSELF', r2, addAsciiConst(pickRandom(DECOY_STRINGS)), addAsciiConst(pickRandom(DECOY_STRINGS)));
        else if (pick === 11) emit(pickRandom(DECOY_BUILTIN_OPS), r1, 0, 0);
        else emitDecoyRaw(pickRandom(regs), pickRandom(regs), pickRandom(regs));
      }
      inDeadCode = prevDead;
    }

    function emitOpaqueJunkBlock(fakeProtoIds) {
      const savedTop = regTop;
      const r1 = allocReg();
      const r2 = allocReg();
      const r3 = allocReg();
      const r4 = allocReg();

      const mask = crypto.randomInt(0x111, 0xfff);
      const skipPc = emit('VK_OPAQUE', mask, 0, 0);
      code[skipPc - 1].isVkOpaque = true;

      emitJunkInstructions([r1, r2, r3, r4], randRange(profile.opaqueJunkRange), fakeProtoIds);
      patchJump(skipPc, currentPc());
      freeTo(savedTop);
    }

    function emitDeadTail(fakeProtoIds, count) {
      if (count <= 0) return null;
      const startPc = currentPc();
      const prevDead = inDeadCode;
      inDeadCode = true;
      reserveMaxReg(regBase + 3);
      emitJunkInstructions([regBase, regBase + 1, regBase + 2, regBase + 3], count, fakeProtoIds);
      emit('RETURN', regBase, 0, 0);
      inDeadCode = prevDead;
      return startPc;
    }

    function pushScope() {
      activeScope = {
        parent: activeScope,
        vars: new Map(),
        savedRegTop: regTop,
      };
      return activeScope;
    }

    function popScope() {
      if (activeScope) {
        freeTo(activeScope.savedRegTop);
        activeScope = activeScope.parent;
      }
    }

    function bindLocal(name, tagNode, preAllocatedReg = null, forceBox = false) {
      const sym = tagNode ? nodeSymbols.get(tagNode) : null;
      const boxed =
        forceBox ||
        (sym ? capturedSymbols.has(sym.id) && mutatedSymbols.has(sym.id) : false);
      const reg = preAllocatedReg !== null ? preAllocatedReg : allocReg();
      const entry = { reg, boxed, symId: sym ? sym.id : null };
      activeScope.vars.set(name, entry);
      return entry;
    }

    function resolveUpvalue(symId) {
      if (upvalueMap.has(symId)) return upvalueMap.get(symId);
      if (!parentCtx) return null;

      const parentLocal = parentCtx.findLocalBySymId(symId);
      if (parentLocal) {
        upvalues.push({ inStack: true, index: parentLocal.reg });
        const idx = upvalues.length;
        upvalueMap.set(symId, idx);
        return idx;
      }

      const parentUpval = parentCtx.resolveUpvalue(symId);
      if (parentUpval !== null) {
        upvalues.push({ inStack: false, index: parentUpval });
        const idx = upvalues.length;
        upvalueMap.set(symId, idx);
        return idx;
      }

      return null;
    }

    function findLocalBySymId(symId) {
      let cur = activeScope;
      while (cur) {
        for (const entry of cur.vars.values()) {
          if (entry.symId === symId) return entry;
        }
        cur = cur.parent;
      }
      return null;
    }

    function findLocalByName(name) {
      let cur = activeScope;
      while (cur) {
        if (cur.vars.has(name)) return cur.vars.get(name);
        cur = cur.parent;
      }
      return null;
    }

    function lookupVar(name) {
      let cur = activeScope;
      while (cur) {
        if (cur.vars.has(name)) {
          return { kind: 'local', entry: cur.vars.get(name) };
        }
        cur = cur.parent;
      }
      let p = parentCtx;
      while (p) {
        const found = p.findLocalByName(name);
        if (found && found.symId !== null) {
          const upIdx = resolveUpvalue(found.symId);
          if (upIdx !== null) {
            return { kind: 'upval', index: upIdx, boxed: found.boxed };
          }
        }
        p = p.parentCtx;
      }
      return { kind: 'global', name };
    }

    function getDirectLocalReg(expr) {
      if (expr && expr.type === 'Identifier') {
        const resolved = lookupVar(expr.name);
        if (resolved.kind === 'local' && !resolved.entry.boxed) {
          return resolved.entry.reg;
        }
      }
      return null;
    }

    function compileExprToReg(expr) {
      const direct = getDirectLocalReg(expr);
      if (direct !== null) return direct;
      const reg = allocReg();
      compileExpr(expr, reg, 1);
      return reg;
    }

    function compileConditionJumpFalse(expr, falseJumps) {
      const baseTemp = regTop;
      if (expr.type === 'ParenExpression') {
        compileConditionJumpFalse(expr.expression, falseJumps);
        return;
      }

      if (expr.type === 'BinaryExpression') {
        if (expr.operator === 'and') {
          compileConditionJumpFalse(expr.left, falseJumps);
          compileConditionJumpFalse(expr.right, falseJumps);
          return;
        }

        const op = expr.operator;
        if (op === '==' || op === '~=') {
          const rLit = addLiteralConst(expr.right, false);
          if (rLit !== null) {
            const lReg = compileExprToReg(expr.left);
            falseJumps.push(emit(op === '==' ? 'EQKJMPF' : 'NEQKJMPF', lReg, 0, rLit));
            freeTo(baseTemp);
            return;
          }
          const lLit = addLiteralConst(expr.left, false);
          if (lLit !== null) {
            const rReg = compileExprToReg(expr.right);
            falseJumps.push(emit(op === '==' ? 'EQKJMPF' : 'NEQKJMPF', rReg, 0, lLit));
            freeTo(baseTemp);
            return;
          }
        }

        if (op === '<' || op === '<=' || op === '>' || op === '>=' || op === '==' || op === '~=') {
          const rightNum = getConstNumber(expr.right);
          if (rightNum !== null && (op === '<' || op === '<=' || op === '>' || op === '>=')) {
            const lReg = compileExprToReg(expr.left);
            const kIdx = addNumConst(rightNum);
            const jmpOp =
              op === '<' ? 'LTKJMPF' :
              op === '<=' ? 'LEKJMPF' :
              op === '>' ? 'GTKJMPF' : 'GEKJMPF';
            falseJumps.push(emit(jmpOp, lReg, 0, kIdx));
            freeTo(baseTemp);
            return;
          }

          const leftNum = getConstNumber(expr.left);
          if (leftNum !== null && (op === '<' || op === '<=' || op === '>' || op === '>=')) {
            const rReg = compileExprToReg(expr.right);
            const kIdx = addNumConst(leftNum);
            const jmpOp =
              op === '<' ? 'GTKJMPF' :
              op === '<=' ? 'GEKJMPF' :
              op === '>' ? 'LTKJMPF' : 'LEKJMPF';
            falseJumps.push(emit(jmpOp, rReg, 0, kIdx));
            freeTo(baseTemp);
            return;
          }

          const lReg = compileExprToReg(expr.left);
          const rReg = compileExprToReg(expr.right);
          if (op === '<') falseJumps.push(emit('LTJMPF', lReg, 0, rReg));
          else if (op === '<=') falseJumps.push(emit('LEJMPF', lReg, 0, rReg));
          else if (op === '==') falseJumps.push(emit('EQJMPF', lReg, 0, rReg));
          else if (op === '~=') falseJumps.push(emit('NEQJMPF', lReg, 0, rReg));
          else if (op === '>') falseJumps.push(emit('LTJMPF', rReg, 0, lReg));
          else falseJumps.push(emit('LEJMPF', rReg, 0, lReg));
          freeTo(baseTemp);
          return;
        }
      }

      if (expr.type === 'UnaryExpression' && expr.operator === 'not') {
        const argReg = compileExprToReg(expr.argument);
        falseJumps.push(emit('JMPT', argReg, 0, 0));
        freeTo(baseTemp);
        return;
      }

      const condReg = compileExprToReg(expr);
      falseJumps.push(emit('JMPF', condReg, 0, 0));
      freeTo(baseTemp);
    }

    const ctx = {
      parentCtx,
      findLocalBySymId,
      findLocalByName,
      resolveUpvalue,
    };

    const fakeProtoIds = [];
    if (isRoot) {
      const preFakeCount = randRange(profile.preFakeProtos);
      for (let i = 0; i < preFakeCount; i++) {
        protos.push(buildFakeProto(0));
        fakeProtoIds.push(protos.length);
      }
    } else if (
      profile.childFakeProtoChance > 0 &&
      crypto.randomInt(0, 100) < profile.childFakeProtoChance
    ) {
      protos.push(buildFakeProto(1));
      fakeProtoIds.push(protos.length);
    }

    pushScope();
    let paramIndex = 0;
    if (fnInfo.isMethod) {
      const r = allocReg();
      const entry = bindLocal('self', fnInfo, r);
      if (entry.boxed) emit('NEWBOX', r, r, 0);
      paramIndex++;
    }
    for (const p of fnInfo.params) {
      const r = allocReg();
      const entry = bindLocal(p.name, p, r);
      if (entry.boxed) emit('NEWBOX', r, r, 0);
      paramIndex++;
    }
    const numParams = paramIndex;

    function compileExpr(expr, destReg, retCount = 1) {
      const baseTemp = regTop;
      switch (expr.type) {
        case 'NilLiteral':
          emit('LOADNIL', destReg, 1, 0);
          break;

        case 'BooleanLiteral':
          emit('LOADBOOL', destReg, expr.value ? 1 : 0, 0);
          break;

        case 'NumberLiteral':
          emitLoadNum(destReg, expr.value);
          break;

        case 'StringLiteral': {
          if (canSliceStringExpr(expr)) {
            slicedStringsCount++;
            const parts = sliceByteArray(expr.bytes);
            const accReg = allocReg();
            emit('LOADK', accReg, addBytesConst(parts[0]), 0);
            for (let pi = 1; pi < parts.length; pi++) {
              const pReg = allocReg();
              emit('LOADK', pReg, addBytesConst(parts[pi]), 0);
              emit('CONCAT', accReg, accReg, pReg);
              freeTo(accReg + 1);
            }
            if (destReg !== accReg) emit('MOVE', destReg, accReg, 0);
            freeTo(baseTemp);
          } else {
            const k = addBytesConst(expr.bytes);
            emit('LOADK', destReg, k, 0);
          }
          break;
        }

        case 'VarargLiteral':
          emit('VARARG', destReg, retCount, 0);
          break;

        case 'ParenExpression':
          compileExpr(expr.expression, destReg, 1);
          break;

        case 'Identifier': {
          const resolved = lookupVar(expr.name);
          if (resolved.kind === 'local') {
            if (resolved.entry.boxed) {
              emit('GETBOX', destReg, resolved.entry.reg, 0);
            } else if (resolved.entry.reg !== destReg) {
              emit('MOVE', destReg, resolved.entry.reg, 0);
            }
          } else if (resolved.kind === 'upval') {
            emit(resolved.boxed ? 'GETUPVALB' : 'GETUPVAL', destReg, resolved.index, 0);
          } else if (canUseBuiltinOp(resolved.name)) {
            emit(BUILTIN_GLOBAL_OPS[resolved.name], destReg, 0, 0);
          } else {
            const k = addAsciiConst(resolved.name);
            emit('GETGLOBAL', destReg, k, 0);
          }
          break;
        }

        case 'MemberExpression': {
          if (expr.base.type === 'Identifier') {
            const resolved = lookupVar(expr.base.name);
            if (resolved.kind === 'global') {
              if (canUseBuiltinOp(resolved.name)) {
                const tmp = allocReg();
                emit(BUILTIN_GLOBAL_OPS[resolved.name], tmp, 0, 0);
                emit('GETFIELD', destReg, tmp, addAsciiConst(expr.property));
                freeTo(baseTemp);
                break;
              }
              emit('GETGFIELD', destReg, addAsciiConst(resolved.name), addAsciiConst(expr.property));
              break;
            }
          }
          const objReg = compileExprToReg(expr.base);
          const k = addAsciiConst(expr.property);
          emit('GETFIELD', destReg, objReg, k);
          freeTo(baseTemp);
          break;
        }

        case 'IndexExpression': {
          const objReg = compileExprToReg(expr.base);
          const idxReg = compileExprToReg(expr.index);
          emit('GETTABLE', destReg, objReg, idxReg);
          freeTo(baseTemp);
          break;
        }

        case 'UnaryExpression': {
          if (expr.operator === '-') {
            const folded = getConstNumber(expr);
            if (folded !== null) {
              emitLoadNum(destReg, folded);
              break;
            }
          }
          const argReg = compileExprToReg(expr.argument);
          const op = expr.operator === '-' ? 'UNM' : expr.operator === 'not' ? 'NOT' : 'LEN';
          emit(op, destReg, argReg, 0);
          freeTo(baseTemp);
          break;
        }

        case 'BinaryExpression': {
          const op = expr.operator;
          if (op === 'and') {
            compileExpr(expr.left, destReg, 1);
            const jmp = emit('JMPF', destReg, 0, 0);
            compileExpr(expr.right, destReg, 1);
            patchJump(jmp, currentPc());
            break;
          }
          if (op === 'or') {
            compileExpr(expr.left, destReg, 1);
            const jmp = emit('JMPT', destReg, 0, 0);
            compileExpr(expr.right, destReg, 1);
            patchJump(jmp, currentPc());
            break;
          }

          const lNum = getConstNumber(expr.left);
          const rNum = getConstNumber(expr.right);
          if (lNum !== null && rNum !== null) {
            const folded = foldBinaryNumbers(op, lNum, rNum);
            if (folded !== null) {
              emitLoadNum(destReg, folded);
              break;
            }
          }

          if (rNum !== null) {
            const kOp =
              op === '+' ? 'ADDK' :
              op === '-' ? 'SUBK' :
              op === '*' ? 'MULK' :
              op === '/' ? 'DIVK' :
              op === '%' ? 'MODK' : null;
            if (kOp) {
              const lReg = compileExprToReg(expr.left);
              emit(kOp, destReg, lReg, addNumConst(rNum));
              freeTo(baseTemp);
              break;
            }
          }

          if (lNum !== null) {
            if (op === '+' || op === '*') {
              const rReg = compileExprToReg(expr.right);
              emit(op === '+' ? 'ADDK' : 'MULK', destReg, rReg, addNumConst(lNum));
              freeTo(baseTemp);
              break;
            }
            if (op === '-' || op === '/') {
              const rReg = compileExprToReg(expr.right);
              emit(op === '-' ? 'RSUBK' : 'RDIVK', destReg, addNumConst(lNum), rReg);
              freeTo(baseTemp);
              break;
            }
          }

          const lReg = compileExprToReg(expr.left);
          const rReg = compileExprToReg(expr.right);
          const opName = BIN_OP_MAP[op];
          if (opName) {
            emit(opName, destReg, lReg, rReg);
          } else {
            emit(op === '>' ? 'LT' : 'LE', destReg, rReg, lReg);
          }
          freeTo(baseTemp);
          break;
        }

        case 'CallExpression': {
          if ((retCount === 0 || retCount === 1) && expr.args.length === 0) {
            const fnReg = compileExprToReg(expr.callee);
            if (retCount === 1) reserveMaxReg(destReg);
            emit('CALL0', destReg, fnReg, retCount);
            freeTo(baseTemp);
            break;
          }

          if (
            (retCount === 0 || retCount === 1) &&
            expr.args.length === 1 &&
            !isMultiResultExpr(expr.args[0])
          ) {
            const outReg = retCount === 0 ? allocReg() : destReg;
            reserveMaxReg(outReg);
            if (expr.callee.type === 'Identifier') {
              const resolved = lookupVar(expr.callee.name);
              if (resolved.kind === 'upval') {
                const argReg = compileExprToReg(expr.args[0]);
                emit(resolved.boxed ? 'CALLUV1B' : 'CALLUV1', outReg, resolved.index, argReg);
                freeTo(baseTemp);
                break;
              }
              if (resolved.kind === 'global' && !canUseBuiltinOp(resolved.name)) {
                const argReg = compileExprToReg(expr.args[0]);
                emit('CALLG1', outReg, addAsciiConst(resolved.name), argReg);
                freeTo(baseTemp);
                break;
              }
            }
            const fnReg = compileExprToReg(expr.callee);
            const argReg = compileExprToReg(expr.args[0]);
            emit('CALL1', outReg, fnReg, argReg);
            freeTo(baseTemp);
            break;
          }

          if (
            (retCount === 0 || retCount === 1) &&
            expr.args.length === 2 &&
            !isMultiResultExpr(expr.args[1])
          ) {
            const callBase = regTop;
            const fnReg = allocReg();
            const arg1Reg = allocReg();
            const arg2Reg = allocReg();
            compileExpr(expr.callee, fnReg, 1);
            freeTo(arg2Reg + 1);
            compileExpr(expr.args[0], arg1Reg, 1);
            freeTo(arg2Reg + 1);
            compileExpr(expr.args[1], arg2Reg, 1);
            freeTo(arg2Reg + 1);
            if (retCount === 1) reserveMaxReg(destReg);
            emit('CALL2', destReg, fnReg, retCount);
            freeTo(callBase);
            break;
          }

          if (
            (retCount === 0 || retCount === 1) &&
            expr.args.length === 3 &&
            !isMultiResultExpr(expr.args[2])
          ) {
            const callBase = regTop;
            const fnReg = allocReg();
            const arg1Reg = allocReg();
            const arg2Reg = allocReg();
            const arg3Reg = allocReg();
            compileExpr(expr.callee, fnReg, 1);
            freeTo(arg3Reg + 1);
            compileExpr(expr.args[0], arg1Reg, 1);
            freeTo(arg3Reg + 1);
            compileExpr(expr.args[1], arg2Reg, 1);
            freeTo(arg3Reg + 1);
            compileExpr(expr.args[2], arg3Reg, 1);
            freeTo(arg3Reg + 1);
            if (retCount === 1) reserveMaxReg(destReg);
            emit('CALL3', destReg, fnReg, retCount);
            freeTo(callBase);
            break;
          }

          const callBase = regTop;
          let funcReg;
          if (retCount === -1) {
            funcReg = destReg;
            freeTo(funcReg + 1);
          } else {
            funcReg = allocReg();
          }

          compileExpr(expr.callee, funcReg, 1);
          freeTo(funcReg + 1);

          let hasVarargTail = false;
          for (let i = 0; i < expr.args.length; i++) {
            const argReg = allocReg();
            const isLast = i === expr.args.length - 1;
            if (isLast && isMultiResultExpr(expr.args[i])) {
              compileExpr(expr.args[i], argReg, -1);
              hasVarargTail = true;
            } else {
              compileExpr(expr.args[i], argReg, 1);
              freeTo(argReg + 1);
            }
          }

          const argCount = hasVarargTail ? -1 : expr.args.length;
          if (retCount > 1) reserveMaxReg(funcReg + retCount - 1);
          emit('CALL', funcReg, argCount, retCount);

          if (retCount === 1) {
            if (destReg !== funcReg) emit('MOVE', destReg, funcReg, 0);
          } else if (retCount > 1) {
            for (let k = 0; k < retCount; k++) {
              if (destReg + k !== funcReg + k) {
                emit('MOVE', destReg + k, funcReg + k, 0);
              }
            }
          }
          freeTo(callBase);
          break;
        }

        case 'MethodCallExpression': {
          if ((retCount === 0 || retCount === 1) && expr.args.length === 0) {
            const callBase = regTop;
            const funcReg = allocReg();
            const selfReg = allocReg();
            const k = addAsciiConst(expr.method);
            if (
              expr.base.type === 'Identifier' &&
              lookupVar(expr.base.name).kind === 'global' &&
              !canUseBuiltinOp(expr.base.name)
            ) {
              emit('GETGSELF', funcReg, addAsciiConst(expr.base.name), k);
            } else {
              const objReg = compileExprToReg(expr.base);
              emit('SELF', funcReg, objReg, k);
            }
            freeTo(selfReg + 1);
            const outReg = retCount === 0 ? funcReg : destReg;
            reserveMaxReg(outReg);
            emit('CALL1', outReg, funcReg, selfReg);
            freeTo(callBase);
            break;
          }

          if (
            (retCount === 0 || retCount === 1) &&
            expr.args.length === 1 &&
            !isMultiResultExpr(expr.args[0])
          ) {
            const callBase = regTop;
            const funcReg = allocReg();
            const selfReg = allocReg();
            const arg1Reg = allocReg();
            const k = addAsciiConst(expr.method);
            if (
              expr.base.type === 'Identifier' &&
              lookupVar(expr.base.name).kind === 'global' &&
              !canUseBuiltinOp(expr.base.name)
            ) {
              emit('GETGSELF', funcReg, addAsciiConst(expr.base.name), k);
            } else {
              const objReg = compileExprToReg(expr.base);
              emit('SELF', funcReg, objReg, k);
            }
            freeTo(arg1Reg + 1);
            compileExpr(expr.args[0], arg1Reg, 1);
            freeTo(arg1Reg + 1);
            if (retCount === 1) reserveMaxReg(destReg);
            emit('CALL2', destReg, funcReg, retCount);
            freeTo(callBase);
            break;
          }

          if (
            (retCount === 0 || retCount === 1) &&
            expr.args.length === 2 &&
            !isMultiResultExpr(expr.args[1])
          ) {
            const callBase = regTop;
            const funcReg = allocReg();
            const selfReg = allocReg();
            const arg1Reg = allocReg();
            const arg2Reg = allocReg();
            const k = addAsciiConst(expr.method);
            if (
              expr.base.type === 'Identifier' &&
              lookupVar(expr.base.name).kind === 'global' &&
              !canUseBuiltinOp(expr.base.name)
            ) {
              emit('GETGSELF', funcReg, addAsciiConst(expr.base.name), k);
            } else {
              const objReg = compileExprToReg(expr.base);
              emit('SELF', funcReg, objReg, k);
            }
            freeTo(arg2Reg + 1);
            compileExpr(expr.args[0], arg1Reg, 1);
            freeTo(arg2Reg + 1);
            compileExpr(expr.args[1], arg2Reg, 1);
            freeTo(arg2Reg + 1);
            if (retCount === 1) reserveMaxReg(destReg);
            emit('CALL3', destReg, funcReg, retCount);
            freeTo(callBase);
            break;
          }

          const callBase = regTop;
          let funcReg;
          if (retCount === -1) {
            funcReg = destReg;
            freeTo(funcReg + 1);
          } else {
            funcReg = allocReg();
          }

          const selfReg = allocReg();
          const k = addAsciiConst(expr.method);
          if (
            expr.base.type === 'Identifier' &&
            lookupVar(expr.base.name).kind === 'global' &&
            !canUseBuiltinOp(expr.base.name)
          ) {
            emit('GETGSELF', funcReg, addAsciiConst(expr.base.name), k);
          } else {
            const objReg = compileExprToReg(expr.base);
            emit('SELF', funcReg, objReg, k);
          }
          freeTo(selfReg + 1);

          let hasVarargTail = false;
          for (let i = 0; i < expr.args.length; i++) {
            const argReg = allocReg();
            const isLast = i === expr.args.length - 1;
            if (isLast && isMultiResultExpr(expr.args[i])) {
              compileExpr(expr.args[i], argReg, -1);
              hasVarargTail = true;
            } else {
              compileExpr(expr.args[i], argReg, 1);
              freeTo(argReg + 1);
            }
          }

          const argCount = hasVarargTail ? -1 : expr.args.length + 1;
          if (retCount > 1) reserveMaxReg(funcReg + retCount - 1);
          emit('CALL', funcReg, argCount, retCount);

          if (retCount === 1) {
            if (destReg !== funcReg) emit('MOVE', destReg, funcReg, 0);
          } else if (retCount > 1) {
            for (let k = 0; k < retCount; k++) {
              if (destReg + k !== funcReg + k) {
                emit('MOVE', destReg + k, funcReg + k, 0);
              }
            }
          }
          freeTo(callBase);
          break;
        }

        case 'FunctionExpression': {
          const childProto = compileProto(
            {
              params: expr.params,
              isVararg: expr.isVararg,
              isMethod: false,
              body: expr.body,
            },
            ctx,
          );
          protos.push(childProto);
          emit('CLOSURE', destReg, protos.length, 0);
          break;
        }

        case 'TableConstructor': {
          const tblBase = regTop;
          const tblReg = allocReg();
          emit('NEWTABLE', tblReg, 0, 0);

          let arrayIdx = 1;
          let batchRegs = [];

          const flushArrayBatch = (isOpenEnd = false) => {
            if (batchRegs.length === 0) return;
            const count = isOpenEnd ? -1 : batchRegs.length;
            emit('SETLIST', tblReg, count, arrayIdx);
            if (!isOpenEnd) arrayIdx += batchRegs.length;
            batchRegs = [];
            freeTo(tblReg + 1);
          };

          for (let i = 0; i < expr.fields.length; i++) {
            const f = expr.fields[i];
            if (f.type === 'TableValue') {
              const slotReg = allocReg();
              batchRegs.push(slotReg);
              const isLastField = i === expr.fields.length - 1;
              if (isLastField && isMultiResultExpr(f.value)) {
                compileExpr(f.value, slotReg, -1);
                flushArrayBatch(true);
              } else {
                compileExpr(f.value, slotReg, 1);
                freeTo(slotReg + 1);
                if (batchRegs.length >= 32) {
                  flushArrayBatch(false);
                }
              }
            } else {
              flushArrayBatch(false);
              if (f.type === 'TableNamedKey') {
                const k = addAsciiConst(f.key);
                const litK = addLiteralConst(f.value, true);
                if (litK !== null) {
                  emit('SETFIELDK', tblReg, k, litK);
                } else {
                  const valReg = compileExprToReg(f.value);
                  emit('SETFIELD', tblReg, k, valReg);
                }
                freeTo(tblReg + 1);
              } else if (f.type === 'TableComputedKey') {
                const keyReg = compileExprToReg(f.key);
                const valReg = compileExprToReg(f.value);
                emit('SETTABLE', tblReg, keyReg, valReg);
                freeTo(tblReg + 1);
              }
            }
          }
          flushArrayBatch(false);

          if (destReg !== tblReg) {
            emit('MOVE', destReg, tblReg, 0);
          }
          freeTo(tblBase);
          break;
        }

        case 'IfExpression': {
          const endJumps = [];
          for (const branch of expr.branches) {
            const falseJumps = [];
            compileConditionJumpFalse(branch.condition, falseJumps);
            freeTo(baseTemp);
            compileExpr(branch.value, destReg, 1);
            endJumps.push(emit('JMP', 0, 0, 0));
            const nextPc = currentPc();
            for (const fj of falseJumps) patchJump(fj, nextPc);
          }
          compileExpr(expr.alternate, destReg, 1);
          const endPc = currentPc();
          for (const j of endJumps) patchJump(j, endPc);
          break;
        }

        case 'InterpolatedString': {
          const accReg = allocReg();
          emit('LOADK', accReg, addBytesConst(expr.parts[0]), 0);
          for (let i = 0; i < expr.expressions.length; i++) {
            const valReg = allocReg();
            compileExpr(expr.expressions[i], valReg, 1);
            emit('TOSTR', valReg, valReg, 0);
            emit('CONCAT', accReg, accReg, valReg);
            freeTo(accReg + 1);

            if (expr.parts[i + 1].length > 0) {
              const partReg = allocReg();
              emit('LOADK', partReg, addBytesConst(expr.parts[i + 1]), 0);
              emit('CONCAT', accReg, accReg, partReg);
              freeTo(accReg + 1);
            }
          }
          if (destReg !== accReg) emit('MOVE', destReg, accReg, 0);
          freeTo(baseTemp);
          break;
        }

        default:
          throw new Error(`Unsupported AST expression type: ${expr.type}`);
      }
    }

    function compileExprListInto(exprs, startReg, expectedCount) {
      if (expectedCount === 0) return;
      if (exprs.length === 0) {
        emit('LOADNIL', startReg, expectedCount, 0);
        return;
      }

      const n = exprs.length;
      for (let i = 0; i < n; i++) {
        const targetReg = startReg + i;
        if (i === n - 1) {
          const needed = expectedCount - i;
          if (needed <= 0) {
            const tmp = allocReg();
            compileExpr(exprs[i], tmp, 0);
            freeTo(tmp);
          } else if (needed === 1) {
            compileExpr(exprs[i], targetReg, 1);
          } else if (isMultiResultExpr(exprs[i])) {
            compileExpr(exprs[i], targetReg, needed);
          } else {
            compileExpr(exprs[i], targetReg, 1);
            emit('LOADNIL', targetReg + 1, needed - 1, 0);
          }
        } else if (i < expectedCount) {
          compileExpr(exprs[i], targetReg, 1);
        } else {
          const tmp = allocReg();
          compileExpr(exprs[i], tmp, 0);
          freeTo(tmp);
        }
      }
    }

    function compileBlock(stmts, injectOpaque = false, maxInjectionsOverride = null) {
      let injected = 0;
      const maxInjections = maxInjectionsOverride ?? profile.maxOpaqueBlocks;
      if (injectOpaque && loopDepth === 0 && maxInjections > 0) {
        emitOpaqueJunkBlock(fakeProtoIds);
        injected++;
      }
      for (const stmt of stmts) {
        compileStmt(stmt);
        if (
          injectOpaque &&
          loopDepth === 0 &&
          injected < maxInjections &&
          stmt.type !== 'ReturnStatement'
        ) {
          emitOpaqueJunkBlock(fakeProtoIds);
          injected++;
        }
      }
    }

    function compileStmt(stmt) {
      if (!stmt) return;
      const stmtBase = regTop;

      switch (stmt.type) {
        case 'LocalStatement': {
          const count = stmt.names.length;
          const startReg = regTop;
          for (let i = 0; i < count; i++) allocReg();

          compileExprListInto(stmt.init, startReg, count);

          for (let i = 0; i < count; i++) {
            const r = startReg + i;
            const entry = bindLocal(stmt.names[i].name, stmt.names[i], r);
            if (entry.boxed) {
              emit('NEWBOX', r, r, 0);
            }
          }
          break;
        }

        case 'LocalFunctionStatement': {
          const r = allocReg();
          const entry = bindLocal(stmt.name.name, stmt.name, r);
          if (entry.boxed) {
            emit('NEWBOX', r, r, 0);
          }
          const childProto = compileProto(
            {
              params: stmt.params,
              isVararg: stmt.isVararg,
              isMethod: false,
              body: stmt.body,
            },
            ctx,
          );
          protos.push(childProto);
          if (entry.boxed) {
            const fnReg = allocReg();
            emit('CLOSURE', fnReg, protos.length, 0);
            emit('SETBOX', fnReg, r, 0);
            freeTo(r + 1);
          } else {
            emit('CLOSURE', r, protos.length, 0);
          }
          break;
        }

        case 'FunctionStatement': {
          const childProto = compileProto(
            {
              params: stmt.params,
              isVararg: stmt.isVararg,
              isMethod: stmt.isMethod,
              body: stmt.body,
            },
            ctx,
          );
          protos.push(childProto);
          const fnReg = allocReg();
          emit('CLOSURE', fnReg, protos.length, 0);

          if (stmt.target.type === 'Identifier') {
            const resolved = lookupVar(stmt.target.name);
            if (resolved.kind === 'local') {
              if (resolved.entry.boxed) emit('SETBOX', fnReg, resolved.entry.reg, 0);
              else emit('MOVE', resolved.entry.reg, fnReg, 0);
            } else if (resolved.kind === 'upval') {
              emit('SETUPVAL', fnReg, resolved.index, 0);
            } else {
              emit('SETGLOBAL', fnReg, addAsciiConst(resolved.name), 0);
            }
          } else if (stmt.target.type === 'MemberExpression') {
            const objReg = compileExprToReg(stmt.target.base);
            emit('SETFIELD', objReg, addAsciiConst(stmt.target.property), fnReg);
          }
          freeTo(stmtBase);
          break;
        }

        case 'AssignmentStatement': {
          if (stmt.targets.length === 1 && stmt.values.length === 1) {
            const t = stmt.targets[0];
            const val = stmt.values[0];

            if (t.type === 'Identifier') {
              const r = lookupVar(t.name);
              if (r.kind === 'local' && !r.entry.boxed && isSafeDirectAssignExpr(val)) {
                compileExpr(val, r.entry.reg, 1);
                freeTo(stmtBase);
                break;
              }
              const valReg = compileExprToReg(val);
              if (r.kind === 'local') {
                if (r.entry.boxed) emit('SETBOX', valReg, r.entry.reg, 0);
                else if (r.entry.reg !== valReg) emit('MOVE', r.entry.reg, valReg, 0);
              } else if (r.kind === 'upval') {
                emit('SETUPVAL', valReg, r.index, 0);
              } else {
                emit('SETGLOBAL', valReg, addAsciiConst(r.name), 0);
              }
              freeTo(stmtBase);
              break;
            }

            if (t.type === 'MemberExpression') {
              const objReg = compileExprToReg(t.base);
              const k = addAsciiConst(t.property);
              const litK = addLiteralConst(val, true);
              if (litK !== null) {
                emit('SETFIELDK', objReg, k, litK);
              } else {
                const valReg = compileExprToReg(val);
                emit('SETFIELD', objReg, k, valReg);
              }
              freeTo(stmtBase);
              break;
            }

            if (t.type === 'IndexExpression') {
              const objReg = compileExprToReg(t.base);
              const idxReg = compileExprToReg(t.index);
              const valReg = compileExprToReg(val);
              emit('SETTABLE', objReg, idxReg, valReg);
              freeTo(stmtBase);
              break;
            }
          }

          const preparedTargets = stmt.targets.map((t) => {
            if (t.type === 'Identifier') {
              return { kind: 'var', resolved: lookupVar(t.name) };
            }
            if (t.type === 'MemberExpression') {
              const objReg = allocReg();
              compileExpr(t.base, objReg, 1);
              return { kind: 'field', objReg, keyConst: addAsciiConst(t.property) };
            }
            if (t.type === 'IndexExpression') {
              const objReg = allocReg();
              compileExpr(t.base, objReg, 1);
              const idxReg = allocReg();
              compileExpr(t.index, idxReg, 1);
              return { kind: 'index', objReg, idxReg };
            }
            throw new Error(`Invalid assignment target: ${t.type}`);
          });

          const count = preparedTargets.length;
          const rhsStart = regTop;
          for (let i = 0; i < count; i++) allocReg();
          compileExprListInto(stmt.values, rhsStart, count);

          for (let i = 0; i < count; i++) {
            const valReg = rhsStart + i;
            const pt = preparedTargets[i];
            if (pt.kind === 'var') {
              const r = pt.resolved;
              if (r.kind === 'local') {
                if (r.entry.boxed) emit('SETBOX', valReg, r.entry.reg, 0);
                else if (r.entry.reg !== valReg) emit('MOVE', r.entry.reg, valReg, 0);
              } else if (r.kind === 'upval') {
                emit('SETUPVAL', valReg, r.index, 0);
              } else {
                emit('SETGLOBAL', valReg, addAsciiConst(r.name), 0);
              }
            } else if (pt.kind === 'field') {
              emit('SETFIELD', pt.objReg, pt.keyConst, valReg);
            } else if (pt.kind === 'index') {
              emit('SETTABLE', pt.objReg, pt.idxReg, valReg);
            }
          }
          freeTo(stmtBase);
          break;
        }

        case 'CompoundAssignmentStatement': {
          const baseOp = COMPOUND_TO_BIN[stmt.operator];
          const binOp = BIN_OP_MAP[baseOp];
          const t = stmt.target;
          const rhsConst = getConstNumber(stmt.value);
          const kBinOp =
            rhsConst !== null
              ? baseOp === '+' ? 'ADDK'
              : baseOp === '-' ? 'SUBK'
              : baseOp === '*' ? 'MULK'
              : baseOp === '/' ? 'DIVK'
              : baseOp === '%' ? 'MODK' : null
              : null;

          if (t.type === 'Identifier') {
            const r = lookupVar(t.name);
            if (r.kind === 'local' && !r.entry.boxed) {
              if (kBinOp) {
                emit(kBinOp, r.entry.reg, r.entry.reg, addNumConst(rhsConst));
              } else {
                const rhsReg = compileExprToReg(stmt.value);
                emit(binOp, r.entry.reg, r.entry.reg, rhsReg);
              }
              freeTo(stmtBase);
              break;
            }
            const curValReg = allocReg();
            if (r.kind === 'local') emit('GETBOX', curValReg, r.entry.reg, 0);
            else if (r.kind === 'upval') emit(r.boxed ? 'GETUPVALB' : 'GETUPVAL', curValReg, r.index, 0);
            else emit('GETGLOBAL', curValReg, addAsciiConst(r.name), 0);

            if (kBinOp) {
              emit(kBinOp, curValReg, curValReg, addNumConst(rhsConst));
            } else {
              const rhsReg = compileExprToReg(stmt.value);
              emit(binOp, curValReg, curValReg, rhsReg);
            }

            if (r.kind === 'local') emit('SETBOX', curValReg, r.entry.reg, 0);
            else if (r.kind === 'upval') emit('SETUPVAL', curValReg, r.index, 0);
            else emit('SETGLOBAL', curValReg, addAsciiConst(r.name), 0);
          } else if (t.type === 'MemberExpression') {
            const objReg = compileExprToReg(t.base);
            const curValReg = allocReg();
            const k = addAsciiConst(t.property);
            emit('GETFIELD', curValReg, objReg, k);
            if (kBinOp) emit(kBinOp, curValReg, curValReg, addNumConst(rhsConst));
            else emit(binOp, curValReg, curValReg, compileExprToReg(stmt.value));
            emit('SETFIELD', objReg, k, curValReg);
          } else if (t.type === 'IndexExpression') {
            const objReg = compileExprToReg(t.base);
            const idxReg = compileExprToReg(t.index);
            const curValReg = allocReg();
            emit('GETTABLE', curValReg, objReg, idxReg);
            if (kBinOp) emit(kBinOp, curValReg, curValReg, addNumConst(rhsConst));
            else emit(binOp, curValReg, curValReg, compileExprToReg(stmt.value));
            emit('SETTABLE', objReg, idxReg, curValReg);
          }
          freeTo(stmtBase);
          break;
        }

        case 'CallStatement':
          compileExpr(stmt.expression, stmtBase, 0);
          freeTo(stmtBase);
          break;

        case 'DoStatement':
          pushScope();
          compileBlock(stmt.body);
          popScope();
          break;

        case 'IfStatement': {
          const endJumps = [];
          for (const branch of stmt.branches) {
            const falseJumps = [];
            compileConditionJumpFalse(branch.condition, falseJumps);
            freeTo(stmtBase);

            pushScope();
            compileBlock(branch.body);
            popScope();

            endJumps.push(emit('JMP', 0, 0, 0));
            const nextPc = currentPc();
            for (const fj of falseJumps) patchJump(fj, nextPc);
          }
          if (stmt.alternate) {
            pushScope();
            compileBlock(stmt.alternate);
            popScope();
          }
          const endPc = currentPc();
          for (const j of endJumps) patchJump(j, endPc);
          break;
        }

        case 'WhileStatement': {
          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          loopDepth++;

          const condPc = currentPc();
          const exitJumps = [];
          compileConditionJumpFalse(stmt.condition, exitJumps);
          freeTo(stmtBase);

          pushScope();
          compileBlock(stmt.body);
          popScope();

          emit('JMP', 0, condPc, 0);
          const endPc = currentPc();

          for (const ej of exitJumps) patchJump(ej, endPc);
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, condPc);
          loopDepth--;
          loopStack.pop();
          break;
        }

        case 'RepeatStatement': {
          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          loopDepth++;

          const startPc = currentPc();
          pushScope();
          compileBlock(stmt.body);

          const condPc = currentPc();
          const backJumps = [];
          compileConditionJumpFalse(stmt.condition, backJumps);
          for (const bj of backJumps) patchJump(bj, startPc);
          popScope();

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, condPc);
          loopDepth--;
          loopStack.pop();
          break;
        }

        case 'ForNumericStatement': {
          pushScope();
          const idxReg = allocReg();
          const limitReg = allocReg();
          const stepReg = allocReg();
          const userReg = allocReg();

          compileExpr(stmt.init, idxReg, 1);
          compileExpr(stmt.limit, limitReg, 1);
          if (stmt.step) {
            compileExpr(stmt.step, stepReg, 1);
          } else {
            emitLoadNum(stepReg, 1);
          }

          const prepPc = emit('FORPREP', idxReg, 0, 0);
          const bodyPc = currentPc();

          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          loopDepth++;

          const entry = bindLocal(stmt.variable.name, stmt.variable, userReg);
          if (entry.boxed) {
            emit('NEWBOX', userReg, idxReg, 0);
          }

          compileBlock(stmt.body);

          const stepPc = currentPc();
          patchJump(prepPc, stepPc);
          emit('FORLOOP', idxReg, bodyPc, 0);

          loopDepth--;
          loopStack.pop();

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, stepPc);
          popScope();
          break;
        }

        case 'ForGenericStatement': {
          pushScope();
          const iterReg = allocReg();
          const stateReg = allocReg();
          const ctrlReg = allocReg();

          compileExprListInto(stmt.iterators, iterReg, 3);
          freeTo(ctrlReg + 1);
          const prepPc = emit('FORGPREP', iterReg, 0, 0);
          const bodyPc = currentPc();

          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          loopDepth++;

          const varCount = stmt.variables.length;
          for (let i = 0; i < varCount; i++) {
            const r = allocReg();
            const entry = bindLocal(stmt.variables[i].name, stmt.variables[i], r);
            if (entry.boxed) {
              emit('NEWBOX', r, r, 0);
            }
          }

          compileBlock(stmt.body);

          const loopPc = currentPc();
          patchJump(prepPc, loopPc);
          emit('FORGLOOP', iterReg, bodyPc, varCount);

          loopDepth--;
          loopStack.pop();

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, loopPc);
          popScope();
          break;
        }

        case 'BreakStatement': {
          const curLoop = loopStack[loopStack.length - 1];
          if (!curLoop) throw new Error('break statement outside loop');
          curLoop.breakJumps.push(emit('JMP', 0, 0, 0));
          break;
        }

        case 'ContinueStatement': {
          const curLoop = loopStack[loopStack.length - 1];
          if (!curLoop) throw new Error('continue statement outside loop');
          curLoop.continueJumps.push(emit('JMP', 0, 0, 0));
          break;
        }

        case 'ReturnStatement': {
          const n = stmt.values.length;
          if (n === 0) {
            emit('RETURN', regBase, 0, 0);
          } else if (n === 1 && !isMultiResultExpr(stmt.values[0])) {
            const retReg = compileExprToReg(stmt.values[0]);
            emit('RETURN', retReg, 1, 0);
            freeTo(stmtBase);
          } else {
            const retStart = regTop;
            for (let i = 0; i < n; i++) allocReg();
            let hasOpenTail = false;
            for (let i = 0; i < n; i++) {
              if (i === n - 1 && isMultiResultExpr(stmt.values[i])) {
                compileExpr(stmt.values[i], retStart + i, -1);
                hasOpenTail = true;
              } else {
                compileExpr(stmt.values[i], retStart + i, 1);
              }
            }
            emit('RETURN', retStart, hasOpenTail ? -1 : n, 0);
            freeTo(stmtBase);
          }
          break;
        }

        default:
          throw new Error(`Unsupported AST statement type: ${stmt.type}`);
      }
    }

    const injectChildOpaque =
      !isRoot &&
      fnInfo.body.length > 0 &&
      (profile.childOpaqueChance ?? 0) > 0 &&
      crypto.randomInt(0, 100) < profile.childOpaqueChance;

    compileBlock(
      fnInfo.body,
      isRoot || injectChildOpaque,
      isRoot ? profile.maxOpaqueBlocks : crypto.randomInt(1, 3),
    );
    emit('RETURN', regBase, 0, 0);

    // Strict One-Shot String Analysis (Requirement 2.2):
    // ONLY allow oneShot on root-level strings referenced exactly once, outside every loop
    // AND outside every backward-jump cycle in the IR. Never allow in child closures.
    if (isRoot) {
      const backJumpRanges = [];
      for (let i = 0; i < code.length; i++) {
        const pc = i + 1;
        const inst = code[i];
        if (!inst.isDead && JUMP_OPS.has(inst.opName) && inst.b >= 1 && inst.b <= pc) {
          backJumpRanges.push([inst.b, pc]);
        }
      }

      for (let ci = 1; ci <= consts.length; ci++) {
        const c = consts[ci - 1];
        const meta = constMeta[ci];
        if (!c || c.type !== 'str' || !meta) continue;
        if (meta.refCount !== 1 || meta.inLoop || meta.refPcs.length !== 1) continue;
        const refPc = meta.refPcs[0];
        let inCycle = false;
        for (let r = 0; r < backJumpRanges.length; r++) {
          if (refPc >= backJumpRanges[r][0] && refPc <= backJumpRanges[r][1]) {
            inCycle = true;
            break;
          }
        }
        if (!inCycle) {
          c.oneShot = true;
        }
      }
    }

    let deadTailStartPc = null;
    if (isRoot) {
      const postFakeCount = randRange(profile.postFakeProtos);
      for (let i = 0; i < postFakeCount; i++) {
        protos.push(buildFakeProto(0));
        fakeProtoIds.push(protos.length);
      }
      deadTailStartPc = emitDeadTail(fakeProtoIds, randRange(profile.rootDeadTailRange));
    } else {
      deadTailStartPc = emitDeadTail(fakeProtoIds, randRange(profile.childDeadTailRange));
    }

    popScope();

    const extraDecoys = isRoot
      ? Math.max(0, profile.rootMinConsts - consts.length) + randRange(profile.rootExtraConsts)
      : consts.length < 32
        ? randRange(profile.childExtraConsts)
        : 0;
    for (let i = 0; i < extraDecoys; i++) {
      addDecoyConst();
    }

    const order = consts.map((_, i) => i);
    for (let i = order.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      [order[i], order[j]] = [order[j], order[i]];
    }

    const shuffledConsts = new Array(consts.length);
    const oldToNew = new Array(consts.length + 1);
    for (let newIdx = 0; newIdx < order.length; newIdx++) {
      const oldIdx = order[newIdx];
      shuffledConsts[newIdx] = consts[oldIdx];
      oldToNew[oldIdx + 1] = newIdx + 1;
    }

    for (const inst of code) {
      if (CONST_B_OPS.has(inst.opName)) {
        inst.b = oldToNew[inst.b];
      }
      if (CONST_C_OPS.has(inst.opName)) {
        inst.c = oldToNew[inst.c];
      }
    }

    const { finalCode, jt } = transformBlocks(
      code,
      buildLayout,
      stats,
      protoKey,
      vkSalt,
      entryVmIdx,
      postPrologueVk,
      prologueLen,
      deadTailStartPc,
    );

    return {
      numParams,
      isVararg: Boolean(fnInfo.isVararg),
      maxReg,
      regBase,
      protoKey,
      vkSalt,
      postPrologueVk,
      entryVmIdx,
      consts: shuffledConsts,
      code: finalCode,
      upvalues,
      protos,
      jt,
    };
  }

  const mainProto = compileProto(
    {
      params: [],
      isVararg: true,
      isMethod: false,
      body: chunk.body,
    },
    null,
  );

  finalizeOpcodeLayout(buildLayout, mainProto);

  return { mainProto, stats };
}
