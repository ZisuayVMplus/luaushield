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

export function buildLuauVmWrapper(encryptedB64, buildLayout, options = {}) {
  const id = createIdentGenerator();
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const obfNum = createNumObfuscator(profile.compoundNumbers);

  const v = {
    bxor: id(), band: id(), rshift: id(), lshift: id(),
    schar: id(), sbyte: id(), tunpack: id(), tpack: id(),
    tcreate: id(), tclear: id(), tconcat: id(), mfloor: id(),
    mldexp: id(), tonum: id(), tostr: id(), type: id(),
    getmt: id(), next: id(), env: id(),
    M: id(), st: id(), li: id(), lj: id(),
    lt1: id(), lt2: id(), lt3: id(), lt4: id(), lt5: id(),
    decodeB64: id(), readByte: id(), readVarUint: id(),
    readVarInt: id(), readF64: id(), readProto: id(), wrapProto: id(),
  };

  const M_PAYLOAD = 1;
  const M_B64MAP = 2;
  const M_BYTES = 3;
  const M_RAWLEN = 4;
  const M_INVSBOX = 5;
  const M_DISPMASK = 6;
  const M_ARGKEY = 7;
  const M_POS = 8;
  const M_MAIN = 9;
  const M_SBOX = 10;
  const M_RC4 = 11;

  const L = {
    proto: id(), upvals: id(), K: id(), cOp: id(), cA: id(), cB: id(), cC: id(),
    protos: id(), numParams: id(), isVararg: id(), maxReg: id(), pool: id(),
    R: id(), varargs: id(), varargCount: id(), args: id(),
    pc: id(), top: id(), op: id(), A: id(), B: id(), C: id(),
    i: id(), t1: id(), t2: id(), t3: id(), t4: id(),
  };

  const recycleFrameLua = `${v.tclear}(${L.R}); if #${L.pool} < 8 then ${L.pool}[#${L.pool} + 1] = ${L.R} end`;

  function getHandlerBody(slot) {
    if (slot.kind === 'decoy') {
      const decoys = [
        `${L.R}[${L.A}] = ${v.bxor}(${L.R}[${L.B}] or 0, ${L.R}[${L.C}] or 0)`,
        `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`,
        `if ${L.A} < 0 then ${L.pc} = ${L.pc} + 1 end`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] == ${L.R}[${L.C}])`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] or 0) + (${L.R}[${L.C}] or 0)`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] or 0) - (${L.R}[${L.C}] or 0)`,
        `${L.R}[${L.A}] = not ${L.R}[${L.B}]`,
        `${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`,
        `${L.R}[${L.A}] = {}`,
        `${L.t1} = ${L.R}[${L.B}]; if ${L.t1} == nil then ${L.R}[${L.A}] = nil end`,
        `${L.R}[${L.A}] = ${v.band}(${L.R}[${L.B}] or 0, ${L.R}[${L.C}] or 0)`,
        `if ${L.R}[${L.A}] ~= ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`,
        `${L.R}[${L.A}] = ${L.R}[${L.B}]`,
        `${L.top} = ${L.top}`,
        `${L.t1} = ${v.lshift}(${L.B}, 1); ${L.R}[${L.A}] = ${L.t1}`,
        `${L.t1} = ${v.rshift}(${L.C}, 1); ${L.R}[${L.A}] = ${L.t1}`,
        `if ${L.B} < -99999 then ${L.pc} = ${L.C} end`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] ~= ${L.R}[${L.C}])`,
      ];
      return decoys[slot.variant % decoys.length];
    }

    const ver = slot.variant;
    switch (slot.name) {
      case 'LOADK':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.B}; ${L.R}[${L.A}] = ${L.K}[${L.t1}]`;
        return `${L.R}[${L.A}] = ${L.K}[${L.B}]`;
      case 'LOADNIL':
        return `for ${L.i} = ${L.A}, ${L.A} + ${L.B} - 1 do ${L.R}[${L.i}] = nil end`;
      case 'LOADBOOL':
        return `${L.R}[${L.A}] = (${L.B} ~= 0); if ${L.C} ~= 0 then ${L.pc} = ${L.pc} + 1 end`;
      case 'MOVE':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.B}; ${L.R}[${L.A}] = ${L.R}[${L.t1}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}]`;
      case 'NEWBOX':
        return `${L.R}[${L.A}] = { ${L.R}[${L.B}] }`;
      case 'GETBOX':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}][1]`;
      case 'SETBOX':
        return `${L.R}[${L.B}][1] = ${L.R}[${L.A}]`;
      case 'GETUPVAL':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.B}; ${L.R}[${L.A}] = ${L.upvals}[${L.t1}]`;
        return `${L.R}[${L.A}] = ${L.upvals}[${L.B}]`;
      case 'GETUPVALB':
        return `${L.R}[${L.A}] = ${L.upvals}[${L.B}][1]`;
      case 'SETUPVAL':
        return `${L.upvals}[${L.B}][1] = ${L.R}[${L.A}]`;
      case 'GETGLOBAL':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${v.env}[${L.t1}]`;
        if (ver === 2) return `${L.t1} = ${L.B}; ${L.R}[${L.A}] = ${v.env}[${L.K}[${L.t1}]]`;
        return `${L.R}[${L.A}] = ${v.env}[${L.K}[${L.B}]]`;
      case 'SETGLOBAL':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.B}]; ${v.env}[${L.t1}] = ${L.R}[${L.A}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.A}]; ${v.env}[${L.K}[${L.B}]] = ${L.t1}`;
        return `${v.env}[${L.K}[${L.B}]] = ${L.R}[${L.A}]`;
      case 'NEWTABLE':
        if (ver === 1) return `${L.t1} = {}; ${L.R}[${L.A}] = ${L.t1}`;
        if (ver === 2) return `${L.R}[${L.A}] = ${v.tcreate}(0)`;
        return `${L.R}[${L.A}] = {}`;
      case 'GETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}[${L.R}[${L.C}]]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}][${L.t1}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}][${L.R}[${L.C}]]`;
      case 'SETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.A}]; ${L.t1}[${L.R}[${L.B}]] = ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}][${L.t1}] = ${L.R}[${L.C}]`;
        return `${L.R}[${L.A}][${L.R}[${L.B}]] = ${L.R}[${L.C}]`;
      case 'GETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]`;
        if (ver === 2) return `${L.t1} = ${L.K}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}][${L.t1}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}][${L.K}[${L.C}]]`;
      case 'SETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.A}]; ${L.t1}[${L.K}[${L.B}]] = ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}][${L.t1}] = ${L.R}[${L.C}]`;
        return `${L.R}[${L.A}][${L.K}[${L.B}]] = ${L.R}[${L.C}]`;
      case 'SETLIST':
        return `${L.t1} = ${L.R}[${L.A}]; ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}; for ${L.i} = 1, ${L.t2} do ${L.t1}[${L.C} + ${L.i} - 1] = ${L.R}[${L.A} + ${L.i}] end`;
      case 'SELF':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]; ${L.R}[${L.A} + 1] = ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.B}]; ${L.t2} = ${L.K}[${L.C}]; ${L.R}[${L.A} + 1] = ${L.t1}; ${L.R}[${L.A}] = ${L.t1}[${L.t2}]`;
        return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A} + 1] = ${L.t1}; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]`;
      case 'ADD':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} + ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] + ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] + ${L.R}[${L.C}]`;
      case 'SUB':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} - ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] - ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] - ${L.R}[${L.C}]`;
      case 'MUL':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} * ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] * ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] * ${L.R}[${L.C}]`;
      case 'DIV':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} / ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] / ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] / ${L.R}[${L.C}]`;
      case 'IDIV':
        return `${L.R}[${L.A}] = ${v.mfloor}(${L.R}[${L.B}] / ${L.R}[${L.C}])`;
      case 'MOD':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} % ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] % ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] % ${L.R}[${L.C}]`;
      case 'POW':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] ^ ${L.R}[${L.C}]`;
      case 'CONCAT':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} .. ${L.R}[${L.C}]`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] .. ${L.t1}`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] .. ${L.R}[${L.C}]`;
      case 'ADDK':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] + ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} + ${L.K}[${L.C}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] + ${L.K}[${L.C}]`;
      case 'SUBK':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] - ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} - ${L.K}[${L.C}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] - ${L.K}[${L.C}]`;
      case 'RSUBK':
        return `${L.R}[${L.A}] = ${L.K}[${L.B}] - ${L.R}[${L.C}]`;
      case 'MULK':
        if (ver === 1) return `${L.t1} = ${L.K}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}] * ${L.t1}`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} * ${L.K}[${L.C}]`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] * ${L.K}[${L.C}]`;
      case 'DIVK':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] / ${L.K}[${L.C}]`;
      case 'RDIVK':
        return `${L.R}[${L.A}] = ${L.K}[${L.B}] / ${L.R}[${L.C}]`;
      case 'MODK':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] % ${L.K}[${L.C}]`;
      case 'UNM':
        return `${L.R}[${L.A}] = -${L.R}[${L.B}]`;
      case 'NOT':
        return `${L.R}[${L.A}] = not ${L.R}[${L.B}]`;
      case 'LEN':
        return `${L.R}[${L.A}] = #${L.R}[${L.B}]`;
      case 'TOSTR':
        return `${L.R}[${L.A}] = ${v.tostr}(${L.R}[${L.B}])`;
      case 'EQ':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = (${L.t1} == ${L.R}[${L.C}])`;
        if (ver === 2) return `${L.R}[${L.A}] = (${L.R}[${L.C}] == ${L.R}[${L.B}])`;
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] == ${L.R}[${L.C}])`;
      case 'NEQ':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = (${L.t1} ~= ${L.R}[${L.C}])`;
        if (ver === 2) return `${L.R}[${L.A}] = (${L.R}[${L.C}] ~= ${L.R}[${L.B}])`;
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] ~= ${L.R}[${L.C}])`;
      case 'LT':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = (${L.t1} < ${L.R}[${L.C}])`;
        if (ver === 2) return `${L.R}[${L.A}] = (${L.R}[${L.C}] > ${L.R}[${L.B}])`;
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] < ${L.R}[${L.C}])`;
      case 'LE':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = (${L.t1} <= ${L.R}[${L.C}])`;
        if (ver === 2) return `${L.R}[${L.A}] = (${L.R}[${L.C}] >= ${L.R}[${L.B}])`;
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] <= ${L.R}[${L.C}])`;
      case 'JMP':
        if (ver === 1) return `${L.t1} = ${L.B}; ${L.pc} = ${L.t1}`;
        if (ver === 2) return `${L.pc} = ${L.B} + 0`;
        return `${L.pc} = ${L.B}`;
      case 'JMPF':
        if (ver === 1) return `if ${L.R}[${L.A}] then else ${L.pc} = ${L.B} end`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.A}]; if ${L.t1} == nil or ${L.t1} == false then ${L.pc} = ${L.B} end`;
        return `if not ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`;
      case 'JMPT':
        if (ver === 1) return `if not ${L.R}[${L.A}] then else ${L.pc} = ${L.B} end`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.A}]; if ${L.t1} ~= nil and ${L.t1} ~= false then ${L.pc} = ${L.B} end`;
        return `if ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`;
      case 'LTJMPF':
        return `if not (${L.R}[${L.A}] < ${L.R}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'LEJMPF':
        return `if not (${L.R}[${L.A}] <= ${L.R}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'EQJMPF':
        return `if ${L.R}[${L.A}] ~= ${L.R}[${L.C}] then ${L.pc} = ${L.B} end`;
      case 'NEQJMPF':
        return `if ${L.R}[${L.A}] == ${L.R}[${L.C}] then ${L.pc} = ${L.B} end`;
      case 'LTKJMPF':
        return `if not (${L.R}[${L.A}] < ${L.K}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'LEKJMPF':
        return `if not (${L.R}[${L.A}] <= ${L.K}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'GTKJMPF':
        return `if not (${L.R}[${L.A}] > ${L.K}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'GEKJMPF':
        return `if not (${L.R}[${L.A}] >= ${L.K}[${L.C}]) then ${L.pc} = ${L.B} end`;
      case 'CALL1':
        if (ver === 1) return `${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.C}])`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.R}[${L.B}](${L.t1})`;
        return `${L.R}[${L.A}] = ${L.R}[${L.B}](${L.R}[${L.C}])`;
      case 'CALLUV1':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.C}])`;
        if (ver === 2) return `${L.t1} = ${L.R}[${L.C}]; ${L.R}[${L.A}] = ${L.upvals}[${L.B}](${L.t1})`;
        return `${L.R}[${L.A}] = ${L.upvals}[${L.B}](${L.R}[${L.C}])`;
      case 'CALLUV1B':
        return `${L.R}[${L.A}] = ${L.upvals}[${L.B}][1](${L.R}[${L.C}])`;
      case 'CALL':
        if (ver === 1) {
          return `${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}; ${L.t4} = ${L.R}[${L.A}]; if ${L.C} == 0 then if ${L.t2} > 0 then ${L.t4}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2})) else ${L.t4}() end elseif ${L.C} == 1 then if ${L.t2} > 0 then ${L.R}[${L.A}] = ${L.t4}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2})) else ${L.R}[${L.A}] = ${L.t4}() end else if ${L.t2} > 0 then ${L.t1} = ${v.tpack}(${L.t4}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2}))) else ${L.t1} = ${v.tpack}(${L.t4}()) end; if ${L.C} == -1 then ${L.t3} = ${L.t1}.n; for ${L.i} = 1, ${L.t3} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t1}[${L.i}] end; ${L.top} = ${L.A} + ${L.t3} - 1 else for ${L.i} = 1, ${L.C} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t1}[${L.i}] end end end`;
        }
        return `${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}; if ${L.C} == 0 then if ${L.t2} > 0 then ${L.R}[${L.A}](${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2})) else ${L.R}[${L.A}]() end elseif ${L.C} == 1 then if ${L.t2} > 0 then ${L.R}[${L.A}] = ${L.R}[${L.A}](${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2})) else ${L.R}[${L.A}] = ${L.R}[${L.A}]() end else if ${L.t2} > 0 then ${L.t1} = ${v.tpack}(${L.R}[${L.A}](${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2}))) else ${L.t1} = ${v.tpack}(${L.R}[${L.A}]()) end; if ${L.C} == -1 then ${L.t3} = ${L.t1}.n; for ${L.i} = 1, ${L.t3} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t1}[${L.i}] end; ${L.top} = ${L.A} + ${L.t3} - 1 else for ${L.i} = 1, ${L.C} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t1}[${L.i}] end end end`;
      case 'RETURN':
        if (ver === 1) {
          return `if ${L.B} == 0 then ${recycleFrameLua}; return elseif ${L.B} == -1 then if ${L.top} >= ${L.A} then return ${v.tunpack}(${L.R}, ${L.A}, ${L.top}) else ${recycleFrameLua}; return end elseif ${L.B} == 1 then ${L.t1} = ${L.R}[${L.A}]; ${recycleFrameLua}; return ${L.t1} else return ${v.tunpack}(${L.R}, ${L.A}, ${L.A} + ${L.B} - 1) end`;
        }
        return `if ${L.B} == 0 then ${recycleFrameLua}; return elseif ${L.B} == 1 then ${L.t1} = ${L.R}[${L.A}]; ${recycleFrameLua}; return ${L.t1} elseif ${L.B} == -1 then if ${L.top} >= ${L.A} then return ${v.tunpack}(${L.R}, ${L.A}, ${L.top}) else ${recycleFrameLua}; return end else return ${v.tunpack}(${L.R}, ${L.A}, ${L.A} + ${L.B} - 1) end`;
      case 'CLOSURE':
        return `${L.t1} = ${L.protos}[${L.B}]; ${L.t2} = ${L.t1}[${obfNum(S.uv)}]; ${L.t3} = ${v.tcreate}(#${L.t2}); for ${L.i} = 1, #${L.t2} do ${L.t4} = ${L.t2}[${L.i}]; if ${L.t4}[1] == 1 then ${L.t3}[${L.i}] = ${L.R}[${L.t4}[2]] else ${L.t3}[${L.i}] = ${L.upvals}[${L.t4}[2]] end end; ${L.R}[${L.A}] = ${v.wrapProto}(${L.t1}, ${L.t3})`;
      case 'VARARG':
        return `if ${L.B} == -1 then for ${L.i} = 1, ${L.varargCount} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.varargs}[${L.i}] end; ${L.top} = ${L.A} + ${L.varargCount} - 1 else for ${L.i} = 1, ${L.B} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.varargs}[${L.i}] end end`;
      case 'FORPREP':
        return `${L.R}[${L.A} + 1] = ${v.tonum}(${L.R}[${L.A} + 1]); ${L.R}[${L.A} + 2] = ${v.tonum}(${L.R}[${L.A} + 2]); ${L.R}[${L.A}] = ${v.tonum}(${L.R}[${L.A}]) - ${L.R}[${L.A} + 2]; ${L.pc} = ${L.B}`;
      case 'FORLOOP':
        return `${L.t1} = ${L.R}[${L.A} + 2]; ${L.t2} = ${L.R}[${L.A}] + ${L.t1}; ${L.R}[${L.A}] = ${L.t2}; if (${L.t1} >= 0 and ${L.t2} <= ${L.R}[${L.A} + 1]) or (${L.t1} < 0 and ${L.t2} >= ${L.R}[${L.A} + 1]) then ${L.R}[${L.A} + 3] = ${L.t2}; ${L.pc} = ${L.B} end`;
      case 'FORGPREP':
        return `if ${v.type}(${L.R}[${L.A}]) == "table" then ${L.t1} = ${v.getmt}(${L.R}[${L.A}]); if ${v.type}(${L.t1}) == "table" and ${L.t1}.__iter then ${L.R}[${L.A}], ${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2] = ${L.t1}.__iter(${L.R}[${L.A}]) elseif not (${v.type}(${L.t1}) == "table" and ${L.t1}.__call) then ${L.R}[${L.A} + 1] = ${L.R}[${L.A}]; ${L.R}[${L.A}] = ${v.next}; ${L.R}[${L.A} + 2] = nil end end; ${L.pc} = ${L.B}`;
      case 'FORGLOOP':
        return `${L.t1} = ${v.tpack}(${L.R}[${L.A}](${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2])); if ${L.t1}[1] ~= nil then ${L.R}[${L.A} + 2] = ${L.t1}[1]; for ${L.i} = 1, ${L.C} do ${L.R}[${L.A} + 2 + ${L.i}] = ${L.t1}[${L.i}] end; ${L.pc} = ${L.B} end`;
      default:
        throw new Error(`Unknown VM opcode handler: ${slot.name}`);
    }
  }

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

  const { chunksLua, orderLua } = splitAndShufflePayload(
    encryptedB64,
    profile.payloadTargetChunks,
    profile.decoyPayloadChunks,
    buildLayout.b64Alphabet,
  );

  const alphaEncLua = `{${buildLayout.b64Alphabet
    .split('')
    .map((ch) => obfNum(ch.charCodeAt(0) ^ buildLayout.alphaXorKey))
    .join(',')}}`;
  const rc4KeyEncLua = `{${buildLayout.rc4Key
    .map((b) => obfNum((b & 0xff) ^ buildLayout.rc4KeyXor))
    .join(',')}}`;
  const { tags } = buildLayout;

  const uniqueStates = [];
  while (uniqueStates.length < 10) {
    const candidate = crypto.randomInt(1000, 99999);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_REASSEMBLE,
    ST_B64MAP,
    ST_DECODE_B64,
    ST_BUILD_SBOX,
    ST_RC4_KSA,
    ST_DECRYPT,
    ST_CHECKSUM,
    ST_DESERIALIZE,
    ST_CLEANUP,
    ST_DONE,
  ] = uniqueStates;

  const hookCheckExpr =
    options.antiTamper !== false
      ? `, ${v.bxor}(${v.bxor}(${obfNum(buildLayout.hookA)}, ${obfNum(buildLayout.hookB)}), ${obfNum(buildLayout.hookExp)})`
      : '';

  const cffCases = shuffleArray([
    {
      id: ST_REASSEMBLE,
      body: [
        `${v.lt1} = ${chunksLua}`,
        `${v.lt2} = ${orderLua}`,
        `${v.lt3} = ${v.tcreate}(#${v.lt2})`,
        `for ${v.li} = 1, #${v.lt2} do ${v.lt3}[${v.li}] = ${v.lt1}[${v.lt2}[${v.li}]] end`,
        `${v.M}[${obfNum(M_PAYLOAD)}] = ${v.tconcat}(${v.lt3})`,
        `${v.tclear}(${v.lt1}); ${v.tclear}(${v.lt2}); ${v.tclear}(${v.lt3})`,
        `${v.st} = ${obfNum(ST_B64MAP)}`,
      ].join('; '),
    },
    {
      id: ST_B64MAP,
      body: [
        `${v.lt1} = ${alphaEncLua}`,
        `${v.lt2} = ${v.tcreate}(256)`,
        `for ${v.li} = 1, 64 do ${v.lt2}[${v.bxor}(${v.lt1}[${v.li}], ${obfNum(buildLayout.alphaXorKey)})] = ${v.li} - 1 end`,
        `${v.tclear}(${v.lt1})`,
        `${v.M}[${obfNum(M_B64MAP)}] = ${v.lt2}`,
        `${v.st} = ${obfNum(ST_DECODE_B64)}`,
      ].join('; '),
    },
    {
      id: ST_DECODE_B64,
      body: [
        `${v.lt1}, ${v.lt2} = ${v.decodeB64}(${v.M}[${obfNum(M_PAYLOAD)}], ${v.M}[${obfNum(M_B64MAP)}])`,
        `${v.M}[${obfNum(M_BYTES)}] = ${v.lt1}`,
        `${v.M}[${obfNum(M_RAWLEN)}] = ${v.lt2}`,
        `${v.M}[${obfNum(M_PAYLOAD)}] = nil`,
        `${v.tclear}(${v.M}[${obfNum(M_B64MAP)}])`,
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
        `${v.lt2} = 0; ${v.lt3} = 0`,
        `for ${v.li} = 1, ${v.M}[${obfNum(M_RAWLEN)}] do ${v.lj} = ${v.lt1}[${v.li}]; ${v.lt4} = ${v.li} - 1; ${v.lt2} = (${v.lt2} + ${v.lj} * ((${v.lt4} % 17) + 1)) % 256; ${v.lt3} = (${v.lt3} + ${v.bxor}(${v.lj}, (${v.lt4} * 7) % 256)) % 256 end`,
        `${v.M}[${obfNum(M_DISPMASK)}] = ${v.bxor}(${obfNum(buildLayout.storedDispMask)}, ${v.lt2}${hookCheckExpr})`,
        `${v.M}[${obfNum(M_ARGKEY)}] = ${v.bxor}(${obfNum(buildLayout.storedArgKey)}, ${v.lt3})`,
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
        `${v.st} = ${obfNum(ST_DONE)}`,
      ].join('; '),
    },
  ]);

  const cffJoin = options.minify ? ' ' : '\n  ';
  const cffDispatchLua =
    cffCases
      .map((c, idx) => `${idx === 0 ? 'if' : 'elseif'} ${v.st} == ${obfNum(c.id)} then ${c.body}`)
      .join(cffJoin) + (options.minify ? ' end' : '\n  end');

  const b64Str = id(), b64Map = id(), b64Len = id(), b64Out = id(), b64Idx = id(), b64I = id();
  const b64A = id(), b64B = id(), b64C = id(), b64D = id();

  const rbPos = id();
  const vuRes = id(), vuShift = id(), vuByte = id();
  const viNum = id();
  const f1 = id(), f2 = id(), f3 = id(), f4 = id(), f5 = id(), f6 = id(), f7 = id(), f8 = id();
  const fSign = id(), fExpo = id(), fMant = id();

  const rpOut = id(), rpPKey = id(), rpDispMask = id(), rpArgKey = id();
  const rpK = id(), rpOp = id(), rpA = id(), rpB = id(), rpC = id();
  const rpUp = id(), rpPr = id(), rpN = id(), rpI = id(), rpTag = id();
  const rpLen = id(), rpBuf = id(), rpJ = id(), rpROff = id();

  const headerLines = buildLayout.headerOrder.map((field) => {
    if (field === 'numParams') return `  ${rpOut}[${obfNum(S.numParams)}] = ${v.readVarUint}()`;
    if (field === 'isVararg') return `  ${rpOut}[${obfNum(S.isVararg)}] = ${v.readByte}()`;
    if (field === 'maxReg') return `  ${rpOut}[${obfNum(S.maxReg)}] = ${v.readVarUint}()`;
    if (field === 'protoKey') return `  ${rpPKey} = ${v.bxor}(${v.readByte}(), ${rpDispMask})`;
    throw new Error(`Unknown headerOrder field: ${field}`);
  });

  const sectionLines = [];
  for (const section of buildLayout.sectionOrder) {
    if (section === 'consts') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpK} = ${v.tcreate}(${rpN})`,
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
        `      for ${rpJ} = 1, ${rpLen} do`,
        `        ${rpBuf}[${rpJ}] = ${v.schar}(${v.bxor}(${v.readByte}(), (${obfNum(buildLayout.strKey)} + ${rpPKey} + ${rpI} * ${obfNum(buildLayout.strIdxStep)} + (${rpJ} - 1) * ${obfNum(buildLayout.strPosStep)}) % 256))`,
        `      end`,
        `      ${rpK}[${rpI}] = ${v.tconcat}(${rpBuf})`,
        `    end`,
        `  end`,
        `  ${rpOut}[${obfNum(S.K)}] = ${rpK}`,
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
    `local ${v.bxor}, ${v.band}, ${v.rshift}, ${v.lshift} = bit32.bxor, bit32.band, bit32.rshift, bit32.lshift`,
    `local ${v.schar}, ${v.sbyte} = string.char, string.byte`,
    `local ${v.tunpack}, ${v.tpack}, ${v.tcreate}, ${v.tclear}, ${v.tconcat} = table.unpack, table.pack, table.create, table.clear, table.concat`,
    `local ${v.mfloor}, ${v.mldexp} = math.floor, math.ldexp`,
    `local ${v.tonum}, ${v.tostr}, ${v.type}, ${v.getmt}, ${v.next} = tonumber, tostring, type, getmetatable, next`,
    `local ${v.env} = (getfenv and getfenv()) or _G`,
    `local ${v.M} = ${v.tcreate}(${obfNum(12)})`,
    `local ${v.st}, ${v.li}, ${v.lj}, ${v.lt1}, ${v.lt2}, ${v.lt3}, ${v.lt4}, ${v.lt5}`,
    `local ${v.decodeB64}, ${v.readByte}, ${v.readVarUint}, ${v.readVarInt}, ${v.readF64}, ${v.readProto}, ${v.wrapProto}`,

    `${v.decodeB64} = function(${b64Str}, ${b64Map})`,
    `  local ${b64Len} = #${b64Str}`,
    `  local ${b64Out} = ${v.tcreate}(${v.mfloor}(${b64Len} * 3 / 4) + 2)`,
    `  local ${b64Idx}, ${b64I} = 0, 1`,
    `  while ${b64I} <= ${b64Len} do`,
    `    local ${b64A} = ${b64Map}[${v.sbyte}(${b64Str}, ${b64I})]`,
    `    local ${b64B} = (${b64I} + 1 <= ${b64Len}) and ${b64Map}[${v.sbyte}(${b64Str}, ${b64I} + 1)] or nil`,
    `    local ${b64C} = (${b64I} + 2 <= ${b64Len}) and ${b64Map}[${v.sbyte}(${b64Str}, ${b64I} + 2)] or nil`,
    `    local ${b64D} = (${b64I} + 3 <= ${b64Len}) and ${b64Map}[${v.sbyte}(${b64Str}, ${b64I} + 3)] or nil`,
    `    if ${b64A} and ${b64B} then`,
    `      ${b64Idx} = ${b64Idx} + 1; ${b64Out}[${b64Idx}] = ${v.lshift}(${b64A}, 2) + ${v.rshift}(${b64B}, 4)`,
    `      if ${b64C} then`,
    `        ${b64Idx} = ${b64Idx} + 1; ${b64Out}[${b64Idx}] = ${v.band}(${v.lshift}(${b64B}, 4) + ${v.rshift}(${b64C}, 2), 255)`,
    `        if ${b64D} then`,
    `          ${b64Idx} = ${b64Idx} + 1; ${b64Out}[${b64Idx}] = ${v.band}(${v.lshift}(${b64C}, 6) + ${b64D}, 255)`,
    `        end`,
    `      end`,
    `    end`,
    `    ${b64I} = ${b64I} + 4`,
    `  end`,
    `  return ${b64Out}, ${b64Idx}`,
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

    `${v.readProto} = function()`,
    `  local ${rpOut} = ${v.tcreate}(${obfNum(12)})`,
    `  local ${rpDispMask} = ${v.M}[${obfNum(M_DISPMASK)}]`,
    `  local ${rpArgKey} = ${v.M}[${obfNum(M_ARGKEY)}]`,
    `  local ${rpPKey} = 0`,
    `  local ${rpK}, ${rpOp}, ${rpA}, ${rpB}, ${rpC}, ${rpUp}, ${rpPr}`,
    `  local ${rpN}, ${rpI}, ${rpTag}, ${rpLen}, ${rpBuf}, ${rpJ}, ${rpROff}`,
    ...headerLines,
    ...sectionLines,
    `  ${rpOut}[${obfNum(S.pool)}] = {}`,
    `  return ${rpOut}`,
    `end`,

    `${v.wrapProto} = function(${L.proto}, ${L.upvals})`,
    `  local ${L.K} = ${L.proto}[${obfNum(S.K)}]`,
    `  local ${L.cOp} = ${L.proto}[${obfNum(S.cOp)}]`,
    `  local ${L.cA} = ${L.proto}[${obfNum(S.cA)}]`,
    `  local ${L.cB} = ${L.proto}[${obfNum(S.cB)}]`,
    `  local ${L.cC} = ${L.proto}[${obfNum(S.cC)}]`,
    `  local ${L.protos} = ${L.proto}[${obfNum(S.protos)}]`,
    `  local ${L.numParams} = ${L.proto}[${obfNum(S.numParams)}]`,
    `  local ${L.isVararg} = ${L.proto}[${obfNum(S.isVararg)}]`,
    `  local ${L.maxReg} = ${L.proto}[${obfNum(S.maxReg)}]`,
    `  local ${L.pool} = ${L.proto}[${obfNum(S.pool)}]`,
    `  return function(...)`,
    `    local ${L.R}, ${L.args}, ${L.varargs}`,
    `    local ${L.varargCount}, ${L.pc}, ${L.top} = 0, 1, 0`,
    `    local ${L.op}, ${L.A}, ${L.B}, ${L.C}`,
    `    local ${L.i}, ${L.t1}, ${L.t2}, ${L.t3}, ${L.t4}`,
    `    ${L.t1} = #${L.pool}`,
    `    if ${L.t1} > 0 then ${L.R} = ${L.pool}[${L.t1}]; ${L.pool}[${L.t1}] = nil else ${L.R} = ${v.tcreate}(${L.maxReg} + ${obfNum(4)}) end`,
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
    `      if ${L.op} == nil then ${recycleFrameLua}; return end`,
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
