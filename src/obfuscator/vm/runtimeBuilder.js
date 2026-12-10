import crypto from 'node:crypto';

function createIdentGenerator() {
  const used = new Set();
  const prefixes = ['l', 'I', 'O'];
  const chars = ['l', 'I', '1', '0', 'O', '_'];
  return function nextIdent() {
    while (true) {
      let s = prefixes[crypto.randomInt(0, prefixes.length)];
      const len = crypto.randomInt(10, 15);
      for (let i = 0; i < len; i++) {
        s += chars[crypto.randomInt(0, chars.length)];
      }
      if (!used.has(s)) {
        used.add(s);
        return s;
      }
    }
  };
}

function createNumObfuscator(compound) {
  return function obfNum(n) {
    if (compound) {
      const k1 = crypto.randomInt(800, 42000);
      const k2 = crypto.randomInt(800, 42000);
      if (n >= 0) {
        return `((${n + k1 + k2}-${k1})-${k2})`;
      }
      return `((${k1}+${k2})-${k1 + k2 - n})`;
    }
    const k = crypto.randomInt(1000, 95000);
    if (n >= 0) {
      return `(${n + k}-${k})`;
    }
    return `(${k}-${k - n})`;
  };
}

function splitAndShufflePayload(str, targetChunks, decoyCount, alphabet) {
  const chunkSize = Math.max(16, Math.min(256, Math.ceil(str.length / targetChunks)));
  const realChunks = [];
  for (let i = 0; i < str.length; i += chunkSize) {
    realChunks.push(str.slice(i, i + chunkSize));
  }

  const combined = realChunks.map((c, idx) => ({ text: c, origIdx: idx }));
  for (let d = 0; d < decoyCount; d++) {
    const dLen = crypto.randomInt(Math.max(12, Math.floor(chunkSize * 0.6)), chunkSize + 8);
    let fake = '';
    for (let k = 0; k < dLen; k++) {
      fake += alphabet[crypto.randomInt(0, alphabet.length)];
    }
    combined.push({ text: fake, origIdx: -1 });
  }

  for (let i = combined.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [combined[i], combined[j]] = [combined[j], combined[i]];
  }

  const order = new Array(realChunks.length);
  for (let pos = 0; pos < combined.length; pos++) {
    if (combined[pos].origIdx >= 0) {
      order[combined[pos].origIdx] = pos + 1;
    }
  }

  const chunksLua = `{${combined.map((item) => `"${item.text}"`).join(',')}}`;
  const orderLua = `{${order.join(',')}}`;
  return { chunksLua, orderLua };
}

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

export function buildLuauVmWrapper(encryptedB85, buildLayout, options = {}) {
  const id = createIdentGenerator();
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const obfNum = createNumObfuscator(profile.compoundNumbers);

  // Core stdlib + loader container (39 locals total in outer scope, well under Luau's 200-local limit)
  const v = {
    schar: id(), sbyte: id(), env: id(), decBoot: id(),
    bxor: id(), band: id(), rshift: id(), lshift: id(), lrotate: id(),
    tunpack: id(), tpack: id(), tcreate: id(), tclear: id(), tconcat: id(),
    mfloor: id(), mldexp: id(),
    tonum: id(), tostr: id(), type: id(), getmt: id(), next: id(), dbgInfo: id(),
    M: id(), st: id(), li: id(), lj: id(),
    lt1: id(), lt2: id(), lt3: id(), lt4: id(), lt5: id(),
    decodeB85: id(), readByte: id(), readVarUint: id(),
    readVarInt: id(), readF64: id(), decStr: id(),
    readProto: id(), wrapProto: id(),
  };

  function encBootStr(str) {
    const k = crypto.randomInt(17, 140);
    const nums = [];
    for (let i = 0; i < str.length; i++) {
      nums.push(obfNum(str.charCodeAt(i) + k + (i + 1)));
    }
    return `${v.decBoot}({${nums.join(',')}}, ${obfNum(k)})`;
  }

  // Numeric slots inside loader state table v.M (0 extra locals)
  const M_PAYLOAD = 1;
  const M_B85MAP = 2;
  const M_BYTES = 3;
  const M_RAWLEN = 4;
  const M_INVSBOX = 5;
  const M_DISPMASK = 6;
  const M_ARGKEY = 7;
  const M_POS = 8;
  const M_MAIN = 9;
  const M_SBOX = 10;
  const M_RC4 = 11;
  const M_STRKEY = 12;

  // VM runner locals (reused across ALL dispatch handlers -> ZERO locals inside dispatch tree)
  const L = {
    proto: id(), upvals: id(), K: id(), KS: id(), pKey: id(),
    cOp: id(), cA: id(), cB: id(), cC: id(),
    protos: id(), numParams: id(), isVararg: id(), maxReg: id(),
    R: id(), varargs: id(), varargCount: id(), args: id(),
    pc: id(), top: id(), op: id(), A: id(), B: id(), C: id(),
    i: id(), t1: id(), t2: id(), t3: id(), t4: id(),
  };

  // O(1) cached access with lazy string decryption (only decrypts strings when actually executed)
  const getK = (idxExpr) => `(${L.K}[${idxExpr}] or ${v.decStr}(${L.K}, ${L.KS}, ${L.pKey}, ${idxExpr}))`;

  function getHandlerBody(slot) {
    // Map logical A/B/C through this slot's unique operand lane permutation
    const lanes = [L.A, L.B, L.C];
    const perm = slot.perm || [0, 1, 2];
    const sA = lanes[perm[0]];
    const sB = lanes[perm[1]];
    const sC = lanes[perm[2]];

    if (slot.kind === 'decoy') {
      const decoys = [
        `${L.R}[${sA}] = ${v.bxor}(${L.R}[${sB}] or 0, ${L.R}[${sC}] or 0)`,
        `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}`,
        `if ${sA} < 0 then ${L.pc} = ${L.pc} + 1 end`,
        `${L.R}[${sA}] = (${L.R}[${sB}] == ${L.R}[${sC}])`,
        `${L.R}[${sA}] = (${L.R}[${sB}] or 0) + (${L.R}[${sC}] or 0)`,
        `${L.R}[${sA}] = (${L.R}[${sB}] or 0) - (${L.R}[${sC}] or 0)`,
        `${L.R}[${sA}] = not ${L.R}[${sB}]`,
        `${L.t1} = ${L.K}[${sB}]; ${L.R}[${sA}] = ${L.t1}`,
        `${L.R}[${sA}] = {}`,
        `${L.t1} = ${L.R}[${sB}]; if ${L.t1} == nil then ${L.R}[${sA}] = nil end`,
        `${L.R}[${sA}] = ${v.band}(${L.R}[${sB}] or 0, ${L.R}[${sC}] or 0)`,
        `if ${L.R}[${sA}] ~= ${L.R}[${sA}] then ${L.pc} = ${sB} end`,
        `${L.R}[${sA}] = ${L.R}[${sB}]`,
        `${L.top} = ${L.top}`,
        `${L.t1} = ${v.lshift}(${sB}, 1); ${L.R}[${sA}] = ${L.t1}`,
        `${L.t1} = ${v.rshift}(${sC}, 1); ${L.R}[${sA}] = ${L.t1}`,
        `if ${sB} < -99999 then ${L.pc} = ${sC} end`,
        `${L.R}[${sA}] = (${L.R}[${sB}] ~= ${L.R}[${sC}])`,
      ];
      return decoys[slot.variant % decoys.length];
    }

    const ver = slot.variant;
    switch (slot.name) {
      case 'LOADK':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${sB}; ${L.R}[${sA}] = ${getK(L.t1)}`;
        return `${L.R}[${sA}] = ${getK(sB)}`;
      case 'LOADNIL':
        return `for ${L.i} = ${sA}, ${sA} + ${sB} - 1 do ${L.R}[${L.i}] = nil end`;
      case 'LOADBOOL':
        return `${L.R}[${sA}] = (${sB} ~= 0); if ${sC} ~= 0 then ${L.pc} = ${L.pc} + 1 end`;
      case 'MOVE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${sB}; ${L.R}[${sA}] = ${L.R}[${L.t1}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}]`;
      case 'NEWBOX':
        return `${L.R}[${sA}] = { ${L.R}[${sB}] }`;
      case 'GETBOX':
        return `${L.R}[${sA}] = ${L.R}[${sB}][1]`;
      case 'SETBOX':
        return `${L.R}[${sB}][1] = ${L.R}[${sA}]`;
      case 'GETUPVAL':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${sB}]; ${L.R}[${sA}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${sB}; ${L.R}[${sA}] = ${L.upvals}[${L.t1}]`;
        return `${L.R}[${sA}] = ${L.upvals}[${sB}]`;
      case 'GETUPVALB':
        return `${L.R}[${sA}] = ${L.upvals}[${sB}][1]`;
      case 'SETUPVAL':
        return `${L.upvals}[${sB}][1] = ${L.R}[${sA}]`;
      case 'GETGLOBAL':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}] = ${v.env}[${L.t1}]`;
        if (ver === 2) return `${L.t1} = ${sB}; ${L.R}[${sA}] = ${v.env}[${getK(L.t1)}]`;
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}]`;
      case 'SETGLOBAL':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${v.env}[${L.t1}] = ${L.R}[${sA}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sA}]; ${v.env}[${getK(sB)}] = ${L.t1}`;
        return `${v.env}[${getK(sB)}] = ${L.R}[${sA}]`;
      case 'NEWTABLE':
        if (ver === 1) return `${L.t1} = {}; ${L.R}[${sA}] = ${L.t1}`;
        if (ver === 2) return `${L.R}[${sA}] = ${v.tcreate}(0)`;
        return `${L.R}[${sA}] = {}`;
      case 'GETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${L.R}[${sC}]]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}][${L.t1}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}][${L.R}[${sC}]]`;
      case 'SETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${L.R}[${sB}]] = ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}][${L.t1}] = ${L.R}[${sC}]`;
        return `${L.R}[${sA}][${L.R}[${sB}]] = ${L.R}[${sC}]`;
      case 'GETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
        if (ver === 2) return `${L.t1} = ${getK(sC)}; ${L.R}[${sA}] = ${L.R}[${sB}][${L.t1}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}][${getK(sC)}]`;
      case 'SETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${getK(sB)}] = ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}][${L.t1}] = ${L.R}[${sC}]`;
        return `${L.R}[${sA}][${getK(sB)}] = ${L.R}[${sC}]`;
      case 'SETLIST':
        return `${L.t1} = ${L.R}[${sA}]; ${L.t2} = (${sB} == -1) and (${L.top} - ${sA}) or ${sB}; for ${L.i} = 1, ${L.t2} do ${L.t1}[${sC} + ${L.i} - 1] = ${L.R}[${sA} + ${L.i}] end`;
      case 'SELF':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]; ${L.R}[${sA} + 1] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sB}]; ${L.t2} = ${getK(sC)}; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${L.t2}]`;
        return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
      case 'GETGFIELD':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
        if (ver === 2) return `${L.t1} = ${getK(sC)}; ${L.R}[${sA}] = ${v.env}[${getK(sB)}][${L.t1}]`;
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}][${getK(sC)}]`;
      case 'GETGSELF':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]; ${L.R}[${sA} + 1] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.t2} = ${getK(sC)}; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${L.t2}]`;
        return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
      case 'SETFIELDK':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${getK(sB)}] = ${getK(sC)}`;
        if (ver === 2) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}][${L.t1}] = ${getK(sC)}`;
        return `${L.R}[${sA}][${getK(sB)}] = ${getK(sC)}`;
      case 'ADD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} + ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] + ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] + ${L.R}[${sC}]`;
      case 'SUB':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} - ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] - ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] - ${L.R}[${sC}]`;
      case 'MUL':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} * ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] * ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] * ${L.R}[${sC}]`;
      case 'DIV':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} / ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] / ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] / ${L.R}[${sC}]`;
      case 'IDIV':
        return `${L.R}[${sA}] = ${v.mfloor}(${L.R}[${sB}] / ${L.R}[${sC}])`;
      case 'MOD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} % ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] % ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] % ${L.R}[${sC}]`;
      case 'POW':
        return `${L.R}[${sA}] = ${L.R}[${sB}] ^ ${L.R}[${sC}]`;
      case 'CONCAT':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} .. ${L.R}[${sC}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] .. ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] .. ${L.R}[${sC}]`;
      case 'ADDK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] + ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} + ${L.K}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] + ${L.K}[${sC}]`;
      case 'SUBK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] - ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} - ${L.K}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] - ${L.K}[${sC}]`;
      case 'RSUBK':
        return `${L.R}[${sA}] = ${L.K}[${sB}] - ${L.R}[${sC}]`;
      case 'MULK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] * ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} * ${L.K}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] * ${L.K}[${sC}]`;
      case 'DIVK':
        return `${L.R}[${sA}] = ${L.R}[${sB}] / ${L.K}[${sC}]`;
      case 'RDIVK':
        return `${L.R}[${sA}] = ${L.K}[${sB}] / ${L.R}[${sC}]`;
      case 'MODK':
        return `${L.R}[${sA}] = ${L.R}[${sB}] % ${L.K}[${sC}]`;
      case 'UNM':
        return `${L.R}[${sA}] = -${L.R}[${sB}]`;
      case 'NOT':
        return `${L.R}[${sA}] = not ${L.R}[${sB}]`;
      case 'LEN':
        return `${L.R}[${sA}] = #${L.R}[${sB}]`;
      case 'TOSTR':
        return `${L.R}[${sA}] = ${v.tostr}(${L.R}[${sB}])`;
      case 'EQ':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} == ${L.R}[${sC}])`;
        if (ver === 2) return `${L.R}[${sA}] = (${L.R}[${sC}] == ${L.R}[${sB}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] == ${L.R}[${sC}])`;
      case 'NEQ':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} ~= ${L.R}[${sC}])`;
        if (ver === 2) return `${L.R}[${sA}] = (${L.R}[${sC}] ~= ${L.R}[${sB}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] ~= ${L.R}[${sC}])`;
      case 'LT':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} < ${L.R}[${sC}])`;
        if (ver === 2) return `${L.R}[${sA}] = (${L.R}[${sC}] > ${L.R}[${sB}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] < ${L.R}[${sC}])`;
      case 'LE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} <= ${L.R}[${sC}])`;
        if (ver === 2) return `${L.R}[${sA}] = (${L.R}[${sC}] >= ${L.R}[${sB}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] <= ${L.R}[${sC}])`;
      case 'JMP':
        if (ver === 1) return `${L.t1} = ${sB}; ${L.pc} = ${L.t1}`;
        if (ver === 2) return `${L.pc} = ${sB} + 0`;
        return `${L.pc} = ${sB}`;
      case 'JMPF':
        if (ver === 1) return `if ${L.R}[${sA}] then else ${L.pc} = ${sB} end`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sA}]; if ${L.t1} == nil or ${L.t1} == false then ${L.pc} = ${sB} end`;
        return `if not ${L.R}[${sA}] then ${L.pc} = ${sB} end`;
      case 'JMPT':
        if (ver === 1) return `if not ${L.R}[${sA}] then else ${L.pc} = ${sB} end`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sA}]; if ${L.t1} ~= nil and ${L.t1} ~= false then ${L.pc} = ${sB} end`;
        return `if ${L.R}[${sA}] then ${L.pc} = ${sB} end`;
      case 'LTJMPF':
        return `if not (${L.R}[${sA}] < ${L.R}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'LEJMPF':
        return `if not (${L.R}[${sA}] <= ${L.R}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'EQJMPF':
        return `if ${L.R}[${sA}] ~= ${L.R}[${sC}] then ${L.pc} = ${sB} end`;
      case 'NEQJMPF':
        return `if ${L.R}[${sA}] == ${L.R}[${sC}] then ${L.pc} = ${sB} end`;
      case 'LTKJMPF':
        return `if not (${L.R}[${sA}] < ${L.K}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'LEKJMPF':
        return `if not (${L.R}[${sA}] <= ${L.K}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'GTKJMPF':
        return `if not (${L.R}[${sA}] > ${L.K}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'GEKJMPF':
        return `if not (${L.R}[${sA}] >= ${L.K}[${sC}]) then ${L.pc} = ${sB} end`;
      case 'EQKJMPF':
        if (ver === 1) return `if ${L.R}[${sA}] == ${getK(sC)} then else ${L.pc} = ${sB} end`;
        if (ver === 2) return `${L.t1} = ${getK(sC)}; if ${L.R}[${sA}] ~= ${L.t1} then ${L.pc} = ${sB} end`;
        return `if ${L.R}[${sA}] ~= ${getK(sC)} then ${L.pc} = ${sB} end`;
      case 'NEQKJMPF':
        if (ver === 1) return `if ${L.R}[${sA}] ~= ${getK(sC)} then else ${L.pc} = ${sB} end`;
        if (ver === 2) return `${L.t1} = ${getK(sC)}; if ${L.R}[${sA}] == ${L.t1} then ${L.pc} = ${sB} end`;
        return `if ${L.R}[${sA}] == ${getK(sC)} then ${L.pc} = ${sB} end`;
      case 'CALL1':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}](${L.t1})`;
        return `${L.R}[${sA}] = ${L.R}[${sB}](${L.R}[${sC}])`;
      case 'CALLUV1':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${sB}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${L.upvals}[${sB}](${L.t1})`;
        return `${L.R}[${sA}] = ${L.upvals}[${sB}](${L.R}[${sC}])`;
      case 'CALLUV1B':
        return `${L.R}[${sA}] = ${L.upvals}[${sB}][1](${L.R}[${sC}])`;
      case 'CALLG1':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
        if (ver === 2) return `${L.t1} = ${L.R}[${sC}]; ${L.R}[${sA}] = ${v.env}[${getK(sB)}](${L.t1})`;
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}](${L.R}[${sC}])`;
      case 'CALL':
        if (ver === 1) {
          return `${L.t2} = (${sB} == -1) and (${L.top} - ${sA}) or ${sB}; ${L.t4} = ${L.R}[${sA}]; if ${sC} == 0 then if ${L.t2} > 0 then ${L.t4}(${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2})) else ${L.t4}() end elseif ${sC} == 1 then if ${L.t2} > 0 then ${L.R}[${sA}] = ${L.t4}(${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2})) else ${L.R}[${sA}] = ${L.t4}() end else if ${L.t2} > 0 then ${L.t1} = ${v.tpack}(${L.t4}(${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2}))) else ${L.t1} = ${v.tpack}(${L.t4}()) end; if ${sC} == -1 then ${L.t3} = ${L.t1}.n; for ${L.i} = 1, ${L.t3} do ${L.R}[${sA} + ${L.i} - 1] = ${L.t1}[${L.i}] end; ${L.top} = ${sA} + ${L.t3} - 1 else for ${L.i} = 1, ${sC} do ${L.R}[${sA} + ${L.i} - 1] = ${L.t1}[${L.i}] end end end`;
        }
        return `${L.t2} = (${sB} == -1) and (${L.top} - ${sA}) or ${sB}; if ${sC} == 0 then if ${L.t2} > 0 then ${L.R}[${sA}](${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2})) else ${L.R}[${sA}]() end elseif ${sC} == 1 then if ${L.t2} > 0 then ${L.R}[${sA}] = ${L.R}[${sA}](${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2})) else ${L.R}[${sA}] = ${L.R}[${sA}]() end else if ${L.t2} > 0 then ${L.t1} = ${v.tpack}(${L.R}[${sA}](${v.tunpack}(${L.R}, ${sA} + 1, ${sA} + ${L.t2}))) else ${L.t1} = ${v.tpack}(${L.R}[${sA}]()) end; if ${sC} == -1 then ${L.t3} = ${L.t1}.n; for ${L.i} = 1, ${L.t3} do ${L.R}[${sA} + ${L.i} - 1] = ${L.t1}[${L.i}] end; ${L.top} = ${sA} + ${L.t3} - 1 else for ${L.i} = 1, ${sC} do ${L.R}[${sA} + ${L.i} - 1] = ${L.t1}[${L.i}] end end end`;
      case 'RETURN':
        if (ver === 1) {
          return `if ${sB} == 0 then return elseif ${sB} == -1 then if ${L.top} >= ${sA} then return ${v.tunpack}(${L.R}, ${sA}, ${L.top}) else return end elseif ${sB} == 1 then return ${L.R}[${sA}] else return ${v.tunpack}(${L.R}, ${sA}, ${sA} + ${sB} - 1) end`;
        }
        return `if ${sB} == 0 then return elseif ${sB} == 1 then return ${L.R}[${sA}] elseif ${sB} == -1 then if ${L.top} >= ${sA} then return ${v.tunpack}(${L.R}, ${sA}, ${L.top}) else return end else return ${v.tunpack}(${L.R}, ${sA}, ${sA} + ${sB} - 1) end`;
      case 'CLOSURE':
        return `${L.t1} = ${L.protos}[${sB}]; ${L.t2} = ${L.t1}[${obfNum(S.uv)}]; ${L.t3} = ${v.tcreate}(#${L.t2}); for ${L.i} = 1, #${L.t2} do ${L.t4} = ${L.t2}[${L.i}]; if ${L.t4}[1] == 1 then ${L.t3}[${L.i}] = ${L.R}[${L.t4}[2]] else ${L.t3}[${L.i}] = ${L.upvals}[${L.t4}[2]] end end; ${L.R}[${sA}] = ${v.wrapProto}(${L.t1}, ${L.t3})`;
      case 'VARARG':
        return `if ${sB} == -1 then for ${L.i} = 1, ${L.varargCount} do ${L.R}[${sA} + ${L.i} - 1] = ${L.varargs}[${L.i}] end; ${L.top} = ${sA} + ${L.varargCount} - 1 else for ${L.i} = 1, ${sB} do ${L.R}[${sA} + ${L.i} - 1] = ${L.varargs}[${L.i}] end end`;
      case 'FORPREP':
        return `${L.R}[${sA} + 1] = ${v.tonum}(${L.R}[${sA} + 1]); ${L.R}[${sA} + 2] = ${v.tonum}(${L.R}[${sA} + 2]); ${L.R}[${sA}] = ${v.tonum}(${L.R}[${sA}]) - ${L.R}[${sA} + 2]; ${L.pc} = ${sB}`;
      case 'FORLOOP':
        return `${L.t1} = ${L.R}[${sA} + 2]; ${L.t2} = ${L.R}[${sA}] + ${L.t1}; ${L.R}[${sA}] = ${L.t2}; if (${L.t1} >= 0 and ${L.t2} <= ${L.R}[${sA} + 1]) or (${L.t1} < 0 and ${L.t2} >= ${L.R}[${sA} + 1]) then ${L.R}[${sA} + 3] = ${L.t2}; ${L.pc} = ${sB} end`;
      case 'FORGPREP':
        return `if ${v.type}(${L.R}[${sA}]) == "table" then ${L.t1} = ${v.getmt}(${L.R}[${sA}]); if ${v.type}(${L.t1}) == "table" and ${L.t1}.__iter then ${L.R}[${sA}], ${L.R}[${sA} + 1], ${L.R}[${sA} + 2] = ${L.t1}.__iter(${L.R}[${sA}]) elseif not (${v.type}(${L.t1}) == "table" and ${L.t1}.__call) then ${L.R}[${sA} + 1] = ${L.R}[${sA}]; ${L.R}[${sA}] = ${v.next}; ${L.R}[${sA} + 2] = nil end end; ${L.pc} = ${sB}`;
      case 'FORGLOOP':
        return `${L.t1} = ${v.tpack}(${L.R}[${sA}](${L.R}[${sA} + 1], ${L.R}[${sA} + 2])); if ${L.t1}[1] ~= nil then ${L.R}[${sA} + 2] = ${L.t1}[1]; for ${L.i} = 1, ${sC} do ${L.R}[${sA} + 2 + ${L.i}] = ${L.t1}[${L.i}] end; ${L.pc} = ${sB} end`;
      default:
        throw new Error(`Unknown VM opcode handler: ${slot.name}`);
    }
  }

  // Frequency-weighted binary dispatch tree honoring buildLayout.hotSplit
  const sortedSlots = [...buildLayout.allSlots].sort((a, b) => a.id - b.id);

  function buildSubtree(lo, hi) {
    if (lo > hi) return '';
    if (lo === hi) return getHandlerBody(sortedSlots[lo]);
    const mid = Math.floor((lo + hi) / 2);
    const pivot = sortedSlots[mid].id;
    const left = buildSubtree(lo, mid);
    const right = buildSubtree(mid + 1, hi);
    if (crypto.randomInt(0, 2) === 0) {
      return `if ${L.op} <= ${obfNum(pivot)} then ${left} else ${right} end`;
    }
    return `if ${L.op} > ${obfNum(pivot)} then ${right} else ${left} end`;
  }

  let dispatchTreeLua;
  if (
    buildLayout.hotSplit &&
    buildLayout.hotSplit.pivot > 0 &&
    buildLayout.hotSplit.pivot < sortedSlots.length
  ) {
    const { hotAtLow, pivot } = buildLayout.hotSplit;
    const lowTree = buildSubtree(0, pivot - 1);
    const highTree = buildSubtree(pivot, sortedSlots.length - 1);
    dispatchTreeLua = hotAtLow
      ? `if ${L.op} < ${obfNum(pivot)} then ${lowTree} else ${highTree} end`
      : `if ${L.op} >= ${obfNum(pivot)} then ${highTree} else ${lowTree} end`;
  } else {
    dispatchTreeLua = buildSubtree(0, sortedSlots.length - 1);
  }

  // Payload chunking + decoy injection using Base85 alphabet
  const { chunksLua, orderLua } = splitAndShufflePayload(
    encryptedB85,
    profile.payloadTargetChunks,
    profile.decoyPayloadChunks,
    buildLayout.b85Alphabet,
  );

  const alphaEncLua = `{${buildLayout.b85Alphabet
    .split('')
    .map((ch) => obfNum(ch.charCodeAt(0) ^ buildLayout.alphaXorKey))
    .join(',')}}`;
  const rc4KeyEncLua = `{${buildLayout.rc4Key
    .map((b) => obfNum((b & 0xff) ^ buildLayout.rc4KeyXor))
    .join(',')}}`;
  const { tags } = buildLayout;

  // Randomized CFF state IDs (10 real + decoyCffStates)
  const decoyCffCount = profile.decoyCffStates ?? 2;
  const totalStates = 10 + decoyCffCount;
  const uniqueStates = [];
  while (uniqueStates.length < totalStates) {
    const candidate = crypto.randomInt(1000, 99999);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_REASSEMBLE,
    ST_B85MAP,
    ST_DECODE_B85,
    ST_BUILD_SBOX,
    ST_RC4_KSA,
    ST_DECRYPT,
    ST_CHECKSUM,
    ST_DESERIALIZE,
    ST_CLEANUP,
    ST_DONE,
    ...DECOY_STATES
  ] = uniqueStates;

  const charProbe = crypto.randomInt(65, 120);
  const antiTamperLua =
    options.antiTamper !== false
      ? [
          `${v.lt3} = 0`,
          `if ${v.bxor}(${v.bxor}(${obfNum(buildLayout.hookA)}, ${obfNum(buildLayout.hookB)}), ${obfNum(buildLayout.hookExp)}) ~= 0 or ${v.sbyte}(${v.schar}(${obfNum(charProbe)})) ~= ${obfNum(charProbe)} then ${v.lt3} = ${obfNum(buildLayout.hookBadDelta)} end`,
          `if ${v.dbgInfo} then ${v.lt4} = ${encBootStr('s')}; ${v.lt5} = ${encBootStr('[C]')}; if ${v.dbgInfo}(${v.bxor}, ${v.lt4}) ~= ${v.lt5} or ${v.dbgInfo}(${v.schar}, ${v.lt4}) ~= ${v.lt5} or ${v.dbgInfo}(${v.sbyte}, ${v.lt4}) ~= ${v.lt5} or ${v.dbgInfo}(${v.tconcat}, ${v.lt4}) ~= ${v.lt5} then ${v.lt3} = ${v.bxor}(${v.lt3}, ${obfNum(buildLayout.hookBadDelta)}) end end`,
        ].join('; ')
      : `${v.lt3} = 0`;

  const realCffCases = [
    {
      id: ST_REASSEMBLE,
      body: [
        `${v.lt1} = ${chunksLua}`,
        `${v.lt2} = ${orderLua}`,
        `${v.lt3} = ${v.tcreate}(#${v.lt2})`,
        `for ${v.li} = 1, #${v.lt2} do ${v.lt3}[${v.li}] = ${v.lt1}[${v.lt2}[${v.li}]] end`,
        `${v.M}[${obfNum(M_PAYLOAD)}] = ${v.tconcat}(${v.lt3})`,
        `${v.tclear}(${v.lt1}); ${v.tclear}(${v.lt2}); ${v.tclear}(${v.lt3})`,
        `${v.st} = ${obfNum(ST_B85MAP)}`,
      ].join('; '),
    },
    {
      id: ST_B85MAP,
      body: [
        `${v.lt1} = ${alphaEncLua}`,
        `${v.lt2} = ${v.tcreate}(256)`,
        `for ${v.li} = 1, 85 do ${v.lt2}[${v.bxor}(${v.lt1}[${v.li}], ${obfNum(buildLayout.alphaXorKey)})] = ${v.li} - 1 end`,
        `${v.tclear}(${v.lt1})`,
        `${v.M}[${obfNum(M_B85MAP)}] = ${v.lt2}`,
        `${v.st} = ${obfNum(ST_DECODE_B85)}`,
      ].join('; '),
    },
    {
      id: ST_DECODE_B85,
      body: [
        `${v.lt1}, ${v.lt2} = ${v.decodeB85}(${v.M}[${obfNum(M_PAYLOAD)}], ${v.M}[${obfNum(M_B85MAP)}])`,
        `${v.M}[${obfNum(M_BYTES)}] = ${v.lt1}`,
        `${v.M}[${obfNum(M_RAWLEN)}] = ${v.lt2}`,
        `${v.M}[${obfNum(M_PAYLOAD)}] = nil`,
        `${v.tclear}(${v.M}[${obfNum(M_B85MAP)}])`,
        `${v.st} = ${obfNum(ST_BUILD_SBOX)}`,
      ].join('; '),
    },
    {
      id: ST_BUILD_SBOX,
      body: [
        `${v.lt1} = ${v.tcreate}(256)`,
        `for ${v.li} = 0, 255 do ${v.lt1}[${v.li}] = ${v.li} end`,
        `${v.lt2} = ${obfNum(buildLayout.sboxSeed)}`,
        `for ${v.li} = 255, 1, -1 do ${v.lt2} = (${v.lt2} * ${obfNum(buildLayout.sboxMul)} + ${obfNum(buildLayout.sboxInc)}) % 4294967296; ${v.lj} = ${v.lt2} % (${v.li} + 1); ${v.lt1}[${v.li}], ${v.lt1}[${v.lj}] = ${v.lt1}[${v.lj}], ${v.lt1}[${v.li}] end`,
        `${v.lt3} = ${v.tcreate}(256)`,
        `for ${v.li} = 0, 255 do ${v.lt3}[${v.lt1}[${v.li}]] = ${v.li} end`,
        `${v.M}[${obfNum(M_SBOX)}] = ${v.lt1}`,
        `${v.M}[${obfNum(M_INVSBOX)}] = ${v.lt3}`,
        `${v.st} = ${obfNum(ST_RC4_KSA)}`,
      ].join('; '),
    },
    {
      id: ST_RC4_KSA,
      body: [
        `${v.lt1} = ${rc4KeyEncLua}`,
        `${v.lt2} = ${v.tcreate}(256)`,
        `for ${v.li} = 0, 255 do ${v.lt2}[${v.li}] = ${v.li} end`,
        `${v.lj} = 0`,
        `for ${v.li} = 0, 255 do ${v.lj} = (${v.lj} + ${v.lt2}[${v.li}] + ${v.bxor}(${v.lt1}[(${v.li} % #${v.lt1}) + 1], ${obfNum(buildLayout.rc4KeyXor)})) % 256; ${v.lt2}[${v.li}], ${v.lt2}[${v.lj}] = ${v.lt2}[${v.lj}], ${v.lt2}[${v.li}] end`,
        `${v.M}[${obfNum(M_RC4)}] = ${v.lt2}`,
        `${v.tclear}(${v.lt1})`,
        `${v.st} = ${obfNum(ST_DECRYPT)}`,
      ].join('; '),
    },
    {
      id: ST_DECRYPT,
      body: [
        `${v.lt1} = ${v.M}[${obfNum(M_BYTES)}]`,
        `${v.lt2} = ${v.M}[${obfNum(M_RC4)}]`,
        `${v.lt3} = ${v.M}[${obfNum(M_INVSBOX)}]`,
        `${v.li} = 0; ${v.lj} = 0; ${v.lt4} = ${obfNum(buildLayout.iv)}`,
        `for ${v.lt5} = 1, ${v.M}[${obfNum(M_RAWLEN)}] do ${v.li} = (${v.li} + 1) % 256; ${v.lj} = (${v.lj} + ${v.lt2}[${v.li}]) % 256; ${v.lt2}[${v.li}], ${v.lt2}[${v.lj}] = ${v.lt2}[${v.lj}], ${v.lt2}[${v.li}]; ${v.lt1}[${v.lt5}], ${v.lt4} = ${v.lt3}[${v.bxor}(${v.lt1}[${v.lt5}], ${v.lt2}[(${v.lt2}[${v.li}] + ${v.lt2}[${v.lj}]) % 256], ${obfNum(buildLayout.xorKey)}, ${v.lt4}, ((${v.lt5} - 1) * ${obfNum(buildLayout.stepMul)}) % 256)], ${v.lt1}[${v.lt5}] end`,
        `${v.st} = ${obfNum(ST_CHECKSUM)}`,
      ].join('; '),
    },
    {
      id: ST_CHECKSUM,
      body: [
        `${v.lt1} = ${v.M}[${obfNum(M_BYTES)}]`,
        `${v.lt2} = ${obfNum(buildLayout.arxSeed)}`,
        `for ${v.li} = 1, ${v.M}[${obfNum(M_RAWLEN)}] do ${v.lj} = (${v.lt1}[${v.li}] + (((${v.li} - 1) * 13) % 256)) % 256; ${v.lt2} = ${v.bxor}(${v.lt2}, ${v.lj}); ${v.lt2} = (${v.lt2} * ${obfNum(buildLayout.arxMul)}) % 4294967296; ${v.lt2} = (${v.lt2} + ${obfNum(buildLayout.arxAdd)}) % 4294967296; ${v.lt2} = ${v.lrotate}(${v.lt2}, ${obfNum(buildLayout.arxRot1)}) end`,
        `${v.lt2} = ${v.bxor}(${v.lt2}, ${v.rshift}(${v.lt2}, ${obfNum(buildLayout.arxShift2)}))`,
        `${v.lt2} = (${v.lt2} * ${obfNum(buildLayout.arxMul)}) % 4294967296`,
        `${v.lt2} = ${v.bxor}(${v.lt2}, ${obfNum(buildLayout.arxFinalWord)})`,
        `if ${v.lt2} == 0 then ${v.lt2} = ${obfNum(buildLayout.arxFallback)} end`,
        antiTamperLua,
        `${v.lt2} = ${v.bxor}(${v.lt2}, ${obfNum(buildLayout.hookToken)}, ${v.lt3})`,
        `${v.M}[${obfNum(M_DISPMASK)}] = ${v.bxor}(${obfNum(buildLayout.storedDispMask)}, ${v.band}(${v.lt2}, 255))`,
        `${v.M}[${obfNum(M_ARGKEY)}] = ${v.bxor}(${obfNum(buildLayout.storedArgKey)}, ${v.band}(${v.rshift}(${v.lt2}, 8), 255))`,
        `${v.M}[${obfNum(M_STRKEY)}] = ${v.bxor}(${obfNum(buildLayout.storedStrKey)}, ${v.band}(${v.rshift}(${v.lt2}, 16), 255))`,
        `${v.M}[${obfNum(M_POS)}] = 1`,
        `${v.st} = ${obfNum(ST_DESERIALIZE)}`,
      ].join('; '),
    },
    {
      id: ST_DESERIALIZE,
      body: `${v.M}[${obfNum(M_MAIN)}] = ${v.readProto}(); ${v.st} = ${obfNum(ST_CLEANUP)}`,
    },
    {
      id: ST_CLEANUP,
      body: [
        `${v.tclear}(${v.M}[${obfNum(M_BYTES)}])`,
        `${v.tclear}(${v.M}[${obfNum(M_SBOX)}])`,
        `${v.tclear}(${v.M}[${obfNum(M_INVSBOX)}])`,
        `${v.tclear}(${v.M}[${obfNum(M_RC4)}])`,
        `${v.decBoot} = nil`,
        `${v.st} = ${obfNum(ST_DONE)}`,
      ].join('; '),
    },
  ];

  const decoyCffTemplates = [
    (nextSt) => `${v.lt1} = ${v.M}[${obfNum(M_BYTES)}]; ${v.lt2} = ${obfNum(crypto.randomInt(17, 241))}; for ${v.li} = 1, 16 do ${v.lt2} = ${v.bxor}(${v.lt2}, ${v.li}) end; ${v.st} = ${obfNum(nextSt)}`,
    (nextSt) => `${v.lt3} = ${v.tcreate}(16); for ${v.li} = 1, 16 do ${v.lt3}[${v.li}] = (${v.li} * ${obfNum(crypto.randomInt(3, 97))}) % 256 end; ${v.tclear}(${v.lt3}); ${v.st} = ${obfNum(nextSt)}`,
    (nextSt) => `${v.lt4} = ${v.bxor}(${v.M}[${obfNum(M_DISPMASK)}] or 0, ${obfNum(crypto.randomInt(11, 250))}); ${v.M}[${obfNum(M_POS)}] = ${v.lt4} % 32 + 1; ${v.st} = ${obfNum(nextSt)}`,
  ];

  const decoyCffCases = DECOY_STATES.map((stId, idx) => ({
    id: stId,
    body: decoyCffTemplates[idx % decoyCffTemplates.length](ST_DONE),
  }));

  const cffCases = shuffleArray([...realCffCases, ...decoyCffCases]);
  const cffJoin = options.minify ? ' ' : '\n  ';
  const cffDispatchLua =
    cffCases
      .map((c, idx) => `${idx === 0 ? 'if' : 'elseif'} ${v.st} == ${obfNum(c.id)} then ${c.body}`)
      .join(cffJoin) + (options.minify ? ' else break end' : '\n  else break\n  end');

  // Helper locals inside standalone functions (each strictly < 20 locals)
  const dbArr = id(), dbKey = id(), dbOut = id(), dbI = id();
  const b85Str = id(), b85Map = id(), b85Len = id(), b85Out = id(), b85Idx = id(), b85I = id();
  const b85Rem = id(), b85Val = id(), b85D0 = id(), b85D1 = id(), b85D2 = id(), b85D3 = id();

  const rbPos = id();
  const vuRes = id(), vuShift = id(), vuByte = id();
  const viNum = id();
  const f1 = id(), f2 = id(), f3 = id(), f4 = id(), f5 = id(), f6 = id(), f7 = id(), f8 = id();
  const fSign = id(), fExpo = id(), fMant = id();

  const dsK = id(), dsKS = id(), dsPK = id(), dsIdx = id();
  const dsRaw = id(), dsN = id(), dsBuf = id(), dsBase = id(), dsJ = id(), dsRes = id();

  const rpOut = id(), rpPKey = id(), rpDispMask = id(), rpArgKey = id();
  const rpK = id(), rpKS = id(), rpOp = id(), rpA = id(), rpB = id(), rpC = id();
  const rpUp = id(), rpPr = id(), rpN = id(), rpI = id(), rpTag = id();
  const rpLen = id(), rpBuf = id(), rpJ = id(), rpROff = id();

  const headerLines = buildLayout.headerOrder.map((field) => {
    if (field === 'numParams') return `  ${rpOut}[${obfNum(S.numParams)}] = ${v.readVarUint}()`;
    if (field === 'isVararg') return `  ${rpOut}[${obfNum(S.isVararg)}] = ${v.readByte}()`;
    if (field === 'maxReg') return `  ${rpOut}[${obfNum(S.maxReg)}] = ${v.readVarUint}()`;
    if (field === 'protoKey') return `  ${rpPKey} = ${v.bxor}(${v.readByte}(), ${rpDispMask}); ${rpOut}[${obfNum(S.pKey)}] = ${rpPKey}`;
    throw new Error(`Unknown headerOrder field: ${field}`);
  });

  const sectionLines = [];
  for (const section of buildLayout.sectionOrder) {
    if (section === 'consts') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpK} = ${v.tcreate}(${rpN})`,
        `  ${rpKS} = {}`,
        `  for ${rpI} = 1, ${rpN} do`,
        `    ${rpTag} = ${v.readByte}()`,
        `    if ${rpTag} == ${obfNum(tags.nil)} then`,
        `      ${rpK}[${rpI}] = nil`,
        `    elseif ${rpTag} == ${obfNum(tags.true)} then`,
        `      ${rpK}[${rpI}] = true`,
        `    elseif ${rpTag} == ${obfNum(tags.false)} then`,
        `      ${rpK}[${rpI}] = false`,
        `    elseif ${rpTag} == ${obfNum(tags.num)} then`,
        `      ${rpK}[${rpI}] = ${v.readF64}()`,
        `    elseif ${rpTag} == ${obfNum(tags.str)} then`,
        `      ${rpLen} = ${v.readVarUint}()`,
        `      ${rpBuf} = ${v.tcreate}(${rpLen})`,
        `      for ${rpJ} = 1, ${rpLen} do ${rpBuf}[${rpJ}] = ${v.readByte}() end`,
        `      ${rpKS}[${rpI}] = ${rpBuf}`,
        `    end`,
        `  end`,
        `  ${rpOut}[${obfNum(S.K)}] = ${rpK}`,
        `  ${rpOut}[${obfNum(S.KS)}] = ${rpKS}`,
      );
    } else if (section === 'code') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpOp}, ${rpA}, ${rpB}, ${rpC} = ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN})`,
        `  for ${rpI} = 1, ${rpN} do`,
        `    ${rpOp}[${rpI}] = ${v.bxor}(${v.readByte}(), (${rpDispMask} + ${rpPKey} + ((${rpI} * ${obfNum(buildLayout.opStep)}) % 256)) % 256)`,
        `    ${rpROff} = (${rpI} * ${obfNum(buildLayout.argStep)} + ${rpPKey}) % 127`,
        `    ${rpA}[${rpI}] = ${v.readVarInt}() - ${obfNum(buildLayout.aOff)} - ${rpArgKey} - ${rpROff}`,
        `    ${rpB}[${rpI}] = ${v.readVarInt}() - ${obfNum(buildLayout.bOff)} + ${rpArgKey} + ${rpROff}`,
        `    ${rpC}[${rpI}] = ${v.readVarInt}() - ${obfNum(buildLayout.cOff)} - ${rpArgKey} - ((${rpROff} * 3) % 97)`,
        `  end`,
        `  ${rpOut}[${obfNum(S.cOp)}] = ${rpOp}`,
        `  ${rpOut}[${obfNum(S.cA)}] = ${rpA}`,
        `  ${rpOut}[${obfNum(S.cB)}] = ${rpB}`,
        `  ${rpOut}[${obfNum(S.cC)}] = ${rpC}`,
      );
    } else if (section === 'upvalues') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpUp} = ${v.tcreate}(${rpN})`,
        `  for ${rpI} = 1, ${rpN} do ${rpUp}[${rpI}] = { ${v.readByte}(), ${v.readVarUint}() } end`,
        `  ${rpOut}[${obfNum(S.uv)}] = ${rpUp}`,
      );
    } else if (section === 'protos') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpPr} = ${v.tcreate}(${rpN})`,
        `  for ${rpI} = 1, ${rpN} do ${rpPr}[${rpI}] = ${v.readProto}() end`,
        `  ${rpOut}[${obfNum(S.protos)}] = ${rpPr}`,
      );
    } else {
      throw new Error(`Unknown sectionOrder section: ${section}`);
    }
  }

  const lines = [
    `return (function(...)`,
    `local ${v.schar}, ${v.sbyte} = ("").char, ("").byte`,
    `local ${v.env} = (getfenv and getfenv()) or _G`,
    `local ${v.decBoot} = function(${dbArr}, ${dbKey}) local ${dbOut} = "" for ${dbI} = 1, #${dbArr} do ${dbOut} = ${dbOut} .. ${v.schar}(${dbArr}[${dbI}] - ${dbKey} - ${dbI}) end return ${dbOut} end`,
    `local ${v.st}, ${v.li}, ${v.lj}, ${v.lt1}, ${v.lt2}, ${v.lt3}, ${v.lt4}, ${v.lt5}`,
    `${v.lt1} = ${v.env}[${encBootStr('bit32')}]`,
    `local ${v.bxor}, ${v.band}, ${v.rshift}, ${v.lshift}, ${v.lrotate} = ${v.lt1}[${encBootStr('bxor')}], ${v.lt1}[${encBootStr('band')}], ${v.lt1}[${encBootStr('rshift')}], ${v.lt1}[${encBootStr('lshift')}], ${v.lt1}[${encBootStr('lrotate')}]`,
    `${v.lt1} = ${v.env}[${encBootStr('table')}]`,
    `local ${v.tunpack}, ${v.tpack}, ${v.tcreate}, ${v.tclear}, ${v.tconcat} = ${v.lt1}[${encBootStr('unpack')}], ${v.lt1}[${encBootStr('pack')}], ${v.lt1}[${encBootStr('create')}], ${v.lt1}[${encBootStr('clear')}], ${v.lt1}[${encBootStr('concat')}]`,
    `${v.lt1} = ${v.env}[${encBootStr('math')}]`,
    `local ${v.mfloor}, ${v.mldexp} = ${v.lt1}[${encBootStr('floor')}], ${v.lt1}[${encBootStr('ldexp')}]`,
    `local ${v.tonum}, ${v.tostr}, ${v.type}, ${v.getmt}, ${v.next} = ${v.env}[${encBootStr('tonumber')}], ${v.env}[${encBootStr('tostring')}], ${v.env}[${encBootStr('type')}], ${v.env}[${encBootStr('getmetatable')}], ${v.env}[${encBootStr('next')}]`,
    `${v.lt1} = ${v.env}[${encBootStr('debug')}]`,
    `local ${v.dbgInfo} = (${v.type}(${v.lt1}) == ${encBootStr('table')}) and ${v.lt1}[${encBootStr('info')}] or nil`,
    `local ${v.M} = ${v.tcreate}(${obfNum(12)})`,
    `local ${v.decodeB85}, ${v.readByte}, ${v.readVarUint}, ${v.readVarInt}, ${v.readF64}, ${v.decStr}, ${v.readProto}, ${v.wrapProto}`,

    `${v.decodeB85} = function(${b85Str}, ${b85Map})`,
    `  local ${b85Len} = #${b85Str}`,
    `  local ${b85Out} = ${v.tcreate}(${v.mfloor}(${b85Len} * 4 / 5) + 4)`,
    `  local ${b85Idx}, ${b85I} = 0, 1`,
    `  while ${b85I} <= ${b85Len} do`,
    `    local ${b85Rem} = ${b85Len} - ${b85I} + 1`,
    `    if ${b85Rem} >= 5 then`,
    `      local ${b85Val} = (((${b85Map}[${v.sbyte}(${b85Str}, ${b85I})] * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 1)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 2)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 3)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 4)]`,
    `      ${b85Out}[${b85Idx} + 1] = ${v.band}(${v.rshift}(${b85Val}, 24), 255)`,
    `      ${b85Out}[${b85Idx} + 2] = ${v.band}(${v.rshift}(${b85Val}, 16), 255)`,
    `      ${b85Out}[${b85Idx} + 3] = ${v.band}(${v.rshift}(${b85Val}, 8), 255)`,
    `      ${b85Out}[${b85Idx} + 4] = ${v.band}(${b85Val}, 255)`,
    `      ${b85Idx} = ${b85Idx} + 4`,
    `      ${b85I} = ${b85I} + 5`,
    `    elseif ${b85Rem} >= 2 then`,
    `      local ${b85D0} = ${b85Map}[${v.sbyte}(${b85Str}, ${b85I})]`,
    `      local ${b85D1} = ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 1)]`,
    `      local ${b85D2} = (${b85Rem} >= 3) and ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 2)] or 84`,
    `      local ${b85D3} = (${b85Rem} >= 4) and ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 3)] or 84`,
    `      local ${b85Val} = (((${b85D0} * 85 + ${b85D1}) * 85 + ${b85D2}) * 85 + ${b85D3}) * 85 + 84`,
    `      ${b85Idx} = ${b85Idx} + 1; ${b85Out}[${b85Idx}] = ${v.band}(${v.rshift}(${b85Val}, 24), 255)`,
    `      if ${b85Rem} >= 3 then`,
    `        ${b85Idx} = ${b85Idx} + 1; ${b85Out}[${b85Idx}] = ${v.band}(${v.rshift}(${b85Val}, 16), 255)`,
    `        if ${b85Rem} >= 4 then`,
    `          ${b85Idx} = ${b85Idx} + 1; ${b85Out}[${b85Idx}] = ${v.band}(${v.rshift}(${b85Val}, 8), 255)`,
    `        end`,
    `      end`,
    `      break`,
    `    else`,
    `      break`,
    `    end`,
    `  end`,
    `  return ${b85Out}, ${b85Idx}`,
    `end`,

    `${v.readByte} = function()`,
    `  local ${rbPos} = ${v.M}[${obfNum(M_POS)}]`,
    `  ${v.M}[${obfNum(M_POS)}] = ${rbPos} + 1`,
    `  return ${v.M}[${obfNum(M_BYTES)}][${rbPos}]`,
    `end`,

    `${v.readVarUint} = function()`,
    `  local ${vuRes}, ${vuShift}, ${vuByte} = 0, 0, 0`,
    `  repeat`,
    `    ${vuByte} = ${v.readByte}()`,
    `    ${vuRes} = ${vuRes} + ${v.band}(${vuByte}, 127) * (2 ^ ${vuShift})`,
    `    ${vuShift} = ${vuShift} + 7`,
    `  until ${vuByte} < 128`,
    `  return ${vuRes}`,
    `end`,

    `${v.readVarInt} = function()`,
    `  local ${viNum} = ${v.readVarUint}()`,
    `  if ${viNum} % 2 == 0 then return ${viNum} / 2 end`,
    `  return -(${viNum} + 1) / 2`,
    `end`,

    `${v.readF64} = function()`,
    `  local ${f1}, ${f2}, ${f3}, ${f4}, ${f5}, ${f6}, ${f7}, ${f8} = ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}()`,
    `  local ${fSign} = (${f8} >= 128) and -1 or 1`,
    `  local ${fExpo} = (${f8} % 128) * 16 + ${v.mfloor}(${f7} / 16)`,
    `  local ${fMant} = ((((((${f7} % 16) * 256 + ${f6}) * 256 + ${f5}) * 256 + ${f4}) * 256 + ${f3}) * 256 + ${f2}) * 256 + ${f1}`,
    `  if ${fExpo} == 0 then`,
    `    if ${fMant} == 0 then return ${fSign} * 0 end`,
    `    return ${fSign} * ${v.mldexp}(${fMant}, -1074)`,
    `  elseif ${fExpo} == 2047 then`,
    `    if ${fMant} == 0 then return ${fSign} * (1 / 0) end`,
    `    return 0 / 0`,
    `  end`,
    `  return ${fSign} * ${v.mldexp}(${fMant} + 4503599627370496, ${fExpo} - 1075)`,
    `end`,

    `${v.decStr} = function(${dsK}, ${dsKS}, ${dsPK}, ${dsIdx})`,
    `  local ${dsRaw} = ${dsKS}[${dsIdx}]`,
    `  if ${dsRaw} then`,
    `    local ${dsN} = #${dsRaw}`,
    `    local ${dsBuf} = ${v.tcreate}(${dsN})`,
    `    local ${dsBase} = ${v.M}[${obfNum(M_STRKEY)}] + ${dsPK} + ${dsIdx} * ${obfNum(buildLayout.strIdxStep)}`,
    `    for ${dsJ} = 1, ${dsN} do`,
    `      ${dsBuf}[${dsJ}] = ${v.schar}(${v.bxor}(${dsRaw}[${dsJ}], (${dsBase} + (${dsJ} - 1) * ${obfNum(buildLayout.strPosStep)}) % 256))`,
    `    end`,
    `    local ${dsRes} = ${v.tconcat}(${dsBuf})`,
    `    ${dsK}[${dsIdx}] = ${dsRes}`,
    `    ${dsKS}[${dsIdx}] = nil`,
    `    ${v.tclear}(${dsRaw})`,
    `    return ${dsRes}`,
    `  end`,
    `  return ${dsK}[${dsIdx}]`,
    `end`,

    `${v.readProto} = function()`,
    `  local ${rpOut} = ${v.tcreate}(${obfNum(12)})`,
    `  local ${rpDispMask} = ${v.M}[${obfNum(M_DISPMASK)}]`,
    `  local ${rpArgKey} = ${v.M}[${obfNum(M_ARGKEY)}]`,
    `  local ${rpPKey} = 0`,
    `  local ${rpK}, ${rpKS}, ${rpOp}, ${rpA}, ${rpB}, ${rpC}, ${rpUp}, ${rpPr}`,
    `  local ${rpN}, ${rpI}, ${rpTag}, ${rpLen}, ${rpBuf}, ${rpJ}, ${rpROff}`,
    ...headerLines,
    ...sectionLines,
    `  return ${rpOut}`,
    `end`,

    `${v.wrapProto} = function(${L.proto}, ${L.upvals})`,
    `  local ${L.K} = ${L.proto}[${obfNum(S.K)}]`,
    `  local ${L.KS} = ${L.proto}[${obfNum(S.KS)}]`,
    `  local ${L.pKey} = ${L.proto}[${obfNum(S.pKey)}]`,
    `  local ${L.cOp} = ${L.proto}[${obfNum(S.cOp)}]`,
    `  local ${L.cA} = ${L.proto}[${obfNum(S.cA)}]`,
    `  local ${L.cB} = ${L.proto}[${obfNum(S.cB)}]`,
    `  local ${L.cC} = ${L.proto}[${obfNum(S.cC)}]`,
    `  local ${L.protos} = ${L.proto}[${obfNum(S.protos)}]`,
    `  local ${L.numParams} = ${L.proto}[${obfNum(S.numParams)}]`,
    `  local ${L.isVararg} = ${L.proto}[${obfNum(S.isVararg)}]`,
    `  local ${L.maxReg} = ${L.proto}[${obfNum(S.maxReg)}]`,
    `  return function(...)`,
    `    local ${L.R} = ${v.tcreate}(${L.maxReg} + ${obfNum(4)})`,
    `    local ${L.args}, ${L.varargs}`,
    `    local ${L.varargCount}, ${L.pc}, ${L.top} = 0, 1, 0`,
    `    local ${L.op}, ${L.A}, ${L.B}, ${L.C}`,
    `    local ${L.i}, ${L.t1}, ${L.t2}, ${L.t3}, ${L.t4}`,
    `    if ${L.numParams} > 0 or ${L.isVararg} ~= 0 then`,
    `      ${L.args} = ${v.tpack}(...)`,
    `      for ${L.i} = 1, ${L.numParams} do ${L.R}[${L.i}] = ${L.args}[${L.i}] end`,
    `      if ${L.isVararg} ~= 0 then`,
    `        ${L.varargCount} = ${L.args}.n - ${L.numParams}`,
    `        if ${L.varargCount} < 0 then ${L.varargCount} = 0 end`,
    `        ${L.varargs} = ${v.tcreate}(${L.varargCount})`,
    `        for ${L.i} = 1, ${L.varargCount} do ${L.varargs}[${L.i}] = ${L.args}[${L.numParams} + ${L.i}] end`,
    `      end`,
    `    end`,
    `    while true do`,
    `      ${L.op} = ${L.cOp}[${L.pc}]`,
    `      if ${L.op} == nil then return end`,
    `      ${L.A} = ${L.cA}[${L.pc}]`,
    `      ${L.B} = ${L.cB}[${L.pc}]`,
    `      ${L.C} = ${L.cC}[${L.pc}]`,
    `      ${L.pc} = ${L.pc} + 1`,
    `      ${dispatchTreeLua}`,
    `    end`,
    `  end`,
    `end`,

    `${v.st} = ${obfNum(ST_REASSEMBLE)}`,
    `while ${v.st} ~= ${obfNum(ST_DONE)} do`,
    `  ${cffDispatchLua}`,
    `end`,
    `return ${v.wrapProto}(${v.M}[${obfNum(M_MAIN)}], {})(...)`,
    `end)(...)`,
  ];

  const output = options.minify
    ? lines.map((line) => line.trim()).filter(Boolean).join(' ')
    : lines.join('\n');

  return options.banner ? `${options.banner}\n${output}` : output;
}
