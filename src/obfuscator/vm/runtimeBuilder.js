import crypto from 'node:crypto';

const DEFAULT_WATERMARK = '-- This file was protected using LuauShield Obfuscator v0.5';
const DEFAULT_ERROR_TAG = 'SVM';

const BUILTIN_GLOBAL_NAMES = [
  'game',
  'workspace',
  'Instance',
  'Vector3',
  'CFrame',
  'Enum',
  'task',
  'math',
  'bit32',
  'table',
];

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

  // Outer scope locals (43 total — strictly under Luau's 200-local limit)
  const v = {
    schar: id(), sbyte: id(), sgsub: id(), env: id(), decBoot: id(),
    bxor: id(), band: id(), rshift: id(), lshift: id(), lrotate: id(),
    bcreate: id(), breadu8: id(), bwriteu8: id(), breadf64: id(), bfill: id(),
    tunpack: id(), tpack: id(), tcreate: id(), tclear: id(), tconcat: id(),
    mfloor: id(), tonum: id(), tostr: id(), type: id(),
    getmt: id(), setmt: id(), next: id(), pcallFn: id(), errFn: id(), dbgInfo: id(),
    M: id(), B: id(), T: id(), st: id(), tmp: id(),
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

  // Loader state table v.M slots (13 slots)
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
  const M_VKEY = 13;

  // Shuffled slots inside runtime builtins/strings table v.B (14 slots)
  const bSlotKeys = [
    ...BUILTIN_GLOBAL_NAMES,
    '__tblType',
    '__strType',
    '__errPat',
    '__errRep',
  ];
  const bSlotOrder = shuffleArray(bSlotKeys.map((_, idx) => idx + 1));
  const BSlot = {};
  bSlotKeys.forEach((k, idx) => {
    BSlot[k] = bSlotOrder[idx];
  });

  // VM runner locals (reused across ALL banks & handlers -> ZERO locals inside dispatch trees)
  const L = {
    proto: id(), upvals: id(), K: id(), pKey: id(),
    c0: id(), c1: id(), c2: id(), c3: id(),
    protos: id(), numParams: id(), isVararg: id(), maxReg: id(), entryVm: id(),
    R: id(), varargs: id(), varargCount: id(), args: id(),
    pc: id(), top: id(), vm: id(), vk: id(),
    op: id(), A: id(), B: id(), C: id(),
    i: id(), t1: id(), t2: id(), t3: id(), t4: id(),
  };

  const cCols = [L.c0, L.c1, L.c2, L.c3];
  const getK = (idxExpr) => `${L.K}[${idxExpr}]`;

  function getHandlerBody(slot, bank) {
    const lanes = [L.A, L.B, L.C];
    const perm = slot.perm || [0, 1, 2];
    const sA = lanes[perm[0]];
    const sB = lanes[perm[1]];
    const sC = lanes[perm[2]];

    // Helper for fused superinstructions (2nd instruction sits at L.pc)
    const getTailOperands = () => {
      const p2 = slot.perm2 || [0, 1, 2];
      const tailPhys = [
        `${cCols[bank.colPerm[1]]}[${L.pc}]`,
        `${cCols[bank.colPerm[2]]}[${L.pc}]`,
        `${cCols[bank.colPerm[3]]}[${L.pc}]`,
      ];
      return [tailPhys[p2[0]], tailPhys[p2[1]], tailPhys[p2[2]]];
    };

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
      case 'NOP':
        return `${L.top} = ${L.top}`;
      case 'KEY_STEP':
        return `${L.t1} = (${L.vk} * ${obfNum(buildLayout.vkStepMul)} + ${obfNum(buildLayout.vkStepAdd)} + ${sA}) % 536870912; ${L.vk} = ${v.bxor}(${L.t1}, ${v.rshift}(${L.t1}, ${obfNum(buildLayout.vkStepShift)}))`;
      case 'DECRYPT_BLK': {
        const opColArr = cCols[bank.colPerm[0]];
        if (ver === 1) {
          return `${L.t1} = ${v.bxor}(${L.vk}, ${sA}); ${L.t2} = ${L.pc}; for ${L.i} = 1, ${sB} do ${L.t1} = ${v.band}(${v.bxor}(${L.t1}, ${v.lshift}(${L.t1}, 13)), 536870911); ${L.t1} = ${v.bxor}(${L.t1}, ${v.rshift}(${L.t1}, 13)); ${L.t1} = ${v.band}(${v.bxor}(${L.t1}, ${v.lshift}(${L.t1}, 14)), 536870911); ${L.c3}[${L.t2}] = ${L.c3}[${L.t2}] + ${v.band}(${v.rshift}(${L.t1}, 21), 255); ${L.c2}[${L.t2}] = ${L.c2}[${L.t2}] - ${v.band}(${v.rshift}(${L.t1}, 14), 255); ${L.c1}[${L.t2}] = ${L.c1}[${L.t2}] + ${v.band}(${v.rshift}(${L.t1}, 7), 255); ${L.c0}[${L.t2}] = ${L.c0}[${L.t2}] - ${v.band}(${L.t1}, 255); ${L.t2} = ${L.t2} + 1 end; ${opColArr}[${L.pc} - 1] = ${obfNum(bank.nopOpId)}`;
        }
        return `${L.t1} = ${v.bxor}(${sA}, ${L.vk}); ${L.t2} = ${L.pc}; for ${L.i} = 1, ${sB} do ${L.t1} = ${v.band}(${v.bxor}(${L.t1}, ${v.lshift}(${L.t1}, 13)), 536870911); ${L.t1} = ${v.bxor}(${L.t1}, ${v.rshift}(${L.t1}, 13)); ${L.t1} = ${v.band}(${v.bxor}(${L.t1}, ${v.lshift}(${L.t1}, 14)), 536870911); ${L.c0}[${L.t2}] = ${L.c0}[${L.t2}] - ${v.band}(${L.t1}, 255); ${L.c1}[${L.t2}] = ${L.c1}[${L.t2}] + ${v.band}(${v.rshift}(${L.t1}, 7), 255); ${L.c2}[${L.t2}] = ${L.c2}[${L.t2}] - ${v.band}(${v.rshift}(${L.t1}, 14), 255); ${L.c3}[${L.t2}] = ${L.c3}[${L.t2}] + ${v.band}(${v.rshift}(${L.t1}, 21), 255); ${L.t2} = ${L.t2} + 1 end; ${opColArr}[${L.pc} - 1] = ${obfNum(bank.nopOpId)}`;
      }
      case 'VM_SWITCH':
        if (ver === 1) return `${L.pc} = ${sB}; ${L.vm} = ${sA}; break`;
        return `${L.vm} = ${sA}; ${L.pc} = ${sB}; break`;

      // Direct Builtin Global Loaders
      case 'LOAD_GAME': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.game)}]`;
      case 'LOAD_WS': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.workspace)}]`;
      case 'LOAD_INST': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.Instance)}]`;
      case 'LOAD_V3': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.Vector3)}]`;
      case 'LOAD_CF': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.CFrame)}]`;
      case 'LOAD_ENUM': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.Enum)}]`;
      case 'LOAD_TASK': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.task)}]`;
      case 'LOAD_MATH': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.math)}]`;
      case 'LOAD_BIT32': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.bit32)}]`;
      case 'LOAD_TBL': return `${L.R}[${sA}] = ${v.B}[${obfNum(BSlot.table)}]`;

      // Fused Superinstructions
      case 'FUSE_LOADK2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}] = ${getK(sB)}; ${L.R}[${sA2}] = ${getK(sB2)}; ${L.pc} = ${L.pc} + 1`;
      }
      case 'FUSE_MOVE2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}] = ${L.R}[${sB}]; ${L.R}[${sA2}] = ${L.R}[${sB2}]; ${L.pc} = ${L.pc} + 1`;
      }
      case 'FUSE_GETF2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}] = ${L.R}[${sB}][${getK(sC)}]; ${L.R}[${sA2}] = ${L.R}[${sB2}][${getK(sC2)}]; ${L.pc} = ${L.pc} + 1`;
      }
      case 'FUSE_GETGF_GETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}][${getK(sC)}]; ${L.R}[${sA2}] = ${L.R}[${sB2}][${getK(sC2)}]; ${L.pc} = ${L.pc} + 1`;
      }
      case 'FUSE_SETFK2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}][${getK(sB)}] = ${getK(sC)}; ${L.R}[${sA2}][${getK(sB2)}] = ${getK(sC2)}; ${L.pc} = ${L.pc} + 1`;
      }
      case 'FUSE_GETF_SETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}] = ${L.R}[${sB}][${getK(sC)}]; ${L.R}[${sA2}][${getK(sB2)}] = ${L.R}[${sC2}]; ${L.pc} = ${L.pc} + 1`;
      }

      // Standard Register-VM Opcodes
      case 'LOADK':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}] = ${L.t1}`;
        return `${L.R}[${sA}] = ${getK(sB)}`;
      case 'LOADNIL':
        return `for ${L.i} = ${sA}, ${sA} + ${sB} - 1 do ${L.R}[${L.i}] = nil end`;
      case 'LOADBOOL':
        return `${L.R}[${sA}] = (${sB} ~= 0); if ${sC} ~= 0 then ${L.pc} = ${L.pc} + 1 end`;
      case 'MOVE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}]`;
      case 'NEWBOX':
        return `${L.R}[${sA}] = { ${L.R}[${sB}] }`;
      case 'GETBOX':
        return `${L.R}[${sA}] = ${L.R}[${sB}][1]`;
      case 'SETBOX':
        return `${L.R}[${sB}][1] = ${L.R}[${sA}]`;
      case 'GETUPVAL':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${sB}]; ${L.R}[${sA}] = ${L.t1}`;
        return `${L.R}[${sA}] = ${L.upvals}[${sB}]`;
      case 'GETUPVALB':
        return `${L.R}[${sA}] = ${L.upvals}[${sB}][1]`;
      case 'SETUPVAL':
        return `${L.upvals}[${sB}][1] = ${L.R}[${sA}]`;
      case 'GETGLOBAL':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${L.R}[${sA}] = ${v.env}[${L.t1}]`;
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}]`;
      case 'SETGLOBAL':
        if (ver === 1) return `${L.t1} = ${getK(sB)}; ${v.env}[${L.t1}] = ${L.R}[${sA}]`;
        return `${v.env}[${getK(sB)}] = ${L.R}[${sA}]`;
      case 'NEWTABLE':
        if (ver === 1) return `${L.t1} = {}; ${L.R}[${sA}] = ${L.t1}`;
        return `${L.R}[${sA}] = {}`;
      case 'GETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${L.R}[${sC}]]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}][${L.R}[${sC}]]`;
      case 'SETTABLE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${L.R}[${sB}]] = ${L.R}[${sC}]`;
        return `${L.R}[${sA}][${L.R}[${sB}]] = ${L.R}[${sC}]`;
      case 'GETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}][${getK(sC)}]`;
      case 'SETFIELD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${getK(sB)}] = ${L.R}[${sC}]`;
        return `${L.R}[${sA}][${getK(sB)}] = ${L.R}[${sC}]`;
      case 'SETLIST':
        return `${L.t1} = ${L.R}[${sA}]; ${L.t2} = (${sB} == -1) and (${L.top} - ${sA}) or ${sB}; for ${L.i} = 1, ${L.t2} do ${L.t1}[${sC} + ${L.i} - 1] = ${L.R}[${sA} + ${L.i}] end`;
      case 'SELF':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]; ${L.R}[${sA} + 1] = ${L.t1}`;
        return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
      case 'GETGFIELD':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
        return `${L.R}[${sA}] = ${v.env}[${getK(sB)}][${getK(sC)}]`;
      case 'GETGSELF':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]; ${L.R}[${sA} + 1] = ${L.t1}`;
        return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA} + 1] = ${L.t1}; ${L.R}[${sA}] = ${L.t1}[${getK(sC)}]`;
      case 'SETFIELDK':
        if (ver === 1) return `${L.t1} = ${L.R}[${sA}]; ${L.t1}[${getK(sB)}] = ${getK(sC)}`;
        return `${L.R}[${sA}][${getK(sB)}] = ${getK(sC)}`;
      case 'ADD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} + ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] + ${L.R}[${sC}]`;
      case 'SUB':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} - ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] - ${L.R}[${sC}]`;
      case 'MUL':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} * ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] * ${L.R}[${sC}]`;
      case 'DIV':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} / ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] / ${L.R}[${sC}]`;
      case 'IDIV':
        return `${L.R}[${sA}] = ${v.mfloor}(${L.R}[${sB}] / ${L.R}[${sC}])`;
      case 'MOD':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} % ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] % ${L.R}[${sC}]`;
      case 'POW':
        return `${L.R}[${sA}] = ${L.R}[${sB}] ^ ${L.R}[${sC}]`;
      case 'CONCAT':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1} .. ${L.R}[${sC}]`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] .. ${L.R}[${sC}]`;
      case 'ADDK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] + ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] + ${L.K}[${sC}]`;
      case 'SUBK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] - ${L.t1}`;
        return `${L.R}[${sA}] = ${L.R}[${sB}] - ${L.K}[${sC}]`;
      case 'RSUBK':
        return `${L.R}[${sA}] = ${L.K}[${sB}] - ${L.R}[${sC}]`;
      case 'MULK':
        if (ver === 1) return `${L.t1} = ${L.K}[${sC}]; ${L.R}[${sA}] = ${L.R}[${sB}] * ${L.t1}`;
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
        return `${L.R}[${sA}] = (${L.R}[${sB}] == ${L.R}[${sC}])`;
      case 'NEQ':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} ~= ${L.R}[${sC}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] ~= ${L.R}[${sC}])`;
      case 'LT':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} < ${L.R}[${sC}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] < ${L.R}[${sC}])`;
      case 'LE':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = (${L.t1} <= ${L.R}[${sC}])`;
        return `${L.R}[${sA}] = (${L.R}[${sB}] <= ${L.R}[${sC}])`;
      case 'JMP':
        if (ver === 1) return `${L.t1} = ${sB}; ${L.pc} = ${L.t1}`;
        return `${L.pc} = ${sB}`;
      case 'JMPF':
        if (ver === 1) return `if ${L.R}[${sA}] then else ${L.pc} = ${sB} end`;
        return `if not ${L.R}[${sA}] then ${L.pc} = ${sB} end`;
      case 'JMPT':
        if (ver === 1) return `if not ${L.R}[${sA}] then else ${L.pc} = ${sB} end`;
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
        return `if ${L.R}[${sA}] ~= ${getK(sC)} then ${L.pc} = ${sB} end`;
      case 'NEQKJMPF':
        if (ver === 1) return `if ${L.R}[${sA}] ~= ${getK(sC)} then else ${L.pc} = ${sB} end`;
        return `if ${L.R}[${sA}] == ${getK(sC)} then ${L.pc} = ${sB} end`;
      case 'CALL0':
        return `if ${sC} == 0 then ${L.R}[${sB}]() else ${L.R}[${sA}] = ${L.R}[${sB}]() end`;
      case 'CALL1':
        if (ver === 1) return `${L.t1} = ${L.R}[${sB}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
        return `${L.R}[${sA}] = ${L.R}[${sB}](${L.R}[${sC}])`;
      case 'CALL2':
        return `if ${sC} == 0 then ${L.R}[${sB}](${L.R}[${sB} + 1], ${L.R}[${sB} + 2]) else ${L.R}[${sA}] = ${L.R}[${sB}](${L.R}[${sB} + 1], ${L.R}[${sB} + 2]) end`;
      case 'CALLUV1':
        if (ver === 1) return `${L.t1} = ${L.upvals}[${sB}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
        return `${L.R}[${sA}] = ${L.upvals}[${sB}](${L.R}[${sC}])`;
      case 'CALLUV1B':
        return `${L.R}[${sA}] = ${L.upvals}[${sB}][1](${L.R}[${sC}])`;
      case 'CALLG1':
        if (ver === 1) return `${L.t1} = ${v.env}[${getK(sB)}]; ${L.R}[${sA}] = ${L.t1}(${L.R}[${sC}])`;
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
        return `if ${v.type}(${L.R}[${sA}]) == ${v.B}[${obfNum(BSlot.__tblType)}] then ${L.t1} = ${v.getmt}(${L.R}[${sA}]); if ${v.type}(${L.t1}) == ${v.B}[${obfNum(BSlot.__tblType)}] and ${L.t1}.__iter then ${L.R}[${sA}], ${L.R}[${sA} + 1], ${L.R}[${sA} + 2] = ${L.t1}.__iter(${L.R}[${sA}]) elseif not (${v.type}(${L.t1}) == ${v.B}[${obfNum(BSlot.__tblType)}] and ${L.t1}.__call) then ${L.R}[${sA} + 1] = ${L.R}[${sA}]; ${L.R}[${sA}] = ${v.next}; ${L.R}[${sA} + 2] = nil end end; ${L.pc} = ${sB}`;
      case 'FORGLOOP':
        return `${L.t1} = ${v.tpack}(${L.R}[${sA}](${L.R}[${sA} + 1], ${L.R}[${sA} + 2])); if ${L.t1}[1] ~= nil then ${L.R}[${sA} + 2] = ${L.t1}[1]; for ${L.i} = 1, ${sC} do ${L.R}[${sA} + 2 + ${L.i}] = ${L.t1}[${L.i}] end; ${L.pc} = ${sB} end`;
      default:
        throw new Error(`Unknown VM opcode handler: ${slot.name}`);
    }
  }

  function buildBankDispatchTree(bank) {
    const sortedSlots = [...bank.allSlots].sort((a, b) => a.id - b.id);

    function buildSubtree(lo, hi) {
      if (lo > hi) return '';
      if (lo === hi) return getHandlerBody(sortedSlots[lo], bank);
      const mid = Math.floor((lo + hi) / 2);
      const pivot = sortedSlots[mid].id;
      const left = buildSubtree(lo, mid);
      const right = buildSubtree(mid + 1, hi);
      if (crypto.randomInt(0, 2) === 0) {
        return `if ${L.op} <= ${obfNum(pivot)} then ${left} else ${right} end`;
      }
      return `if ${L.op} > ${obfNum(pivot)} then ${right} else ${left} end`;
    }

    if (
      bank.hotSplit &&
      bank.hotSplit.pivot > 0 &&
      bank.hotSplit.pivot < sortedSlots.length
    ) {
      const { hotAtLow, pivot } = bank.hotSplit;
      const lowTree = buildSubtree(0, pivot - 1);
      const highTree = buildSubtree(pivot, sortedSlots.length - 1);
      return hotAtLow
        ? `if ${L.op} < ${obfNum(pivot)} then ${lowTree} else ${highTree} end`
        : `if ${L.op} >= ${obfNum(pivot)} then ${highTree} else ${lowTree} end`;
    }
    return buildSubtree(0, sortedSlots.length - 1);
  }

  // Build Multi-VM Bank Loops (each bank reads opcode & operands from its own column permutation)
  const bankLoopBlocks = shuffleArray(buildLayout.vmBanks).map((bank, idx) => {
    const opCol = cCols[bank.colPerm[0]];
    const p0Col = cCols[bank.colPerm[1]];
    const p1Col = cCols[bank.colPerm[2]];
    const p2Col = cCols[bank.colPerm[3]];
    const tree = buildBankDispatchTree(bank);
    const kw = idx === 0 ? 'if' : 'elseif';
    return [
      `      ${kw} ${L.vm} == ${obfNum(bank.stateId)} then`,
      `        while true do`,
      `          ${L.op} = ${opCol}[${L.pc}]`,
      `          if ${L.op} == nil then return end`,
      `          ${L.A} = ${p0Col}[${L.pc}]`,
      `          ${L.B} = ${p1Col}[${L.pc}]`,
      `          ${L.C} = ${p2Col}[${L.pc}]`,
      `          ${L.pc} = ${L.pc} + 1`,
      `          ${tree}`,
      `        end`,
    ].join('\n');
  });

  // Payload chunking + decoy injection + optional macro dictionary
  const { chunksLua, orderLua } = splitAndShufflePayload(
    encryptedB85,
    profile.payloadTargetChunks,
    profile.decoyPayloadChunks,
    buildLayout.b85Alphabet,
  );

  const macroEntries = Object.entries(buildLayout.macroDict || {});
  const hasMacro = macroEntries.length > 0;
  const macroDictLua = hasMacro
    ? `{${macroEntries.map(([tok, sub]) => `["${tok}"]="${sub}"`).join(',')}}`
    : '{}';
  const macroPatternStr = `[${macroEntries.map(([tok]) => tok).join('')}]`;

  const alphaEncLua = `{${buildLayout.b85Alphabet
    .split('')
    .map((ch) => obfNum(ch.charCodeAt(0) ^ buildLayout.alphaXorKey))
    .join(',')}}`;
  const rc4KeyEncLua = `{${buildLayout.rc4Key
    .map((b) => obfNum((b & 0xff) ^ buildLayout.rc4KeyXor))
    .join(',')}}`;
  const { tags } = buildLayout;

  // Randomized CFF state IDs (10 real + decoyCffStates)
  const decoyCffCount = profile.decoyCffStates ?? 3;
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

  // Scoped local names reused inside each outlined CFF method in table T
  const cSt = id(), c1 = id(), c2 = id(), c3 = id(), c4 = id(), c5 = id(), cI = id(), cJ = id();

  const antiTamperLua =
    options.antiTamper !== false
      ? [
          `${c3} = 0`,
          `if ${v.bxor}(${v.bxor}(${obfNum(buildLayout.hookA)}, ${obfNum(buildLayout.hookB)}), ${obfNum(buildLayout.hookExp)}) ~= 0 or ${v.sbyte}(${v.schar}(${obfNum(charProbe)})) ~= ${obfNum(charProbe)} then ${c3} = ${obfNum(buildLayout.hookBadDelta)} end`,
          `if ${v.dbgInfo} then ${c4} = ${encBootStr('s')}; ${c5} = ${encBootStr('[C]')}; if ${v.dbgInfo}(${v.bxor}, ${c4}) ~= ${c5} or ${v.dbgInfo}(${v.schar}, ${c4}) ~= ${c5} or ${v.dbgInfo}(${v.sbyte}, ${c4}) ~= ${c5} or ${v.dbgInfo}(${v.tconcat}, ${c4}) ~= ${c5} or ${v.dbgInfo}(${v.breadu8}, ${c4}) ~= ${c5} then ${c3} = ${v.bxor}(${c3}, ${obfNum(buildLayout.hookBadDelta)}) end end`,
        ].join('; ')
      : `${c3} = 0`;

  const reassembleMacroLine = hasMacro
    ? `${c4} = ${v.sgsub}(${v.tconcat}(${c3}), ${encBootStr(macroPatternStr)}, ${macroDictLua}); ${v.M}[${obfNum(M_PAYLOAD)}] = ${c4}`
    : `${v.M}[${obfNum(M_PAYLOAD)}] = ${v.tconcat}(${c3})`;

  const realCffCases = [
    {
      id: ST_REASSEMBLE,
      body: [
        `${c1} = ${chunksLua}`,
        `${c2} = ${orderLua}`,
        `${c3} = ${v.tcreate}(#${c2})`,
        `for ${cI} = 1, #${c2} do ${c3}[${cI}] = ${c1}[${c2}[${cI}]] end`,
        reassembleMacroLine,
        `${v.tclear}(${c1}); ${v.tclear}(${c2}); ${v.tclear}(${c3})`,
        `return ${obfNum(ST_B85MAP)}`,
      ].join('; '),
    },
    {
      id: ST_B85MAP,
      body: [
        `${c1} = ${alphaEncLua}`,
        `${c2} = ${v.tcreate}(256)`,
        `for ${cI} = 1, 85 do ${c2}[${v.bxor}(${c1}[${cI}], ${obfNum(buildLayout.alphaXorKey)})] = ${cI} - 1 end`,
        `${v.tclear}(${c1})`,
        `${v.M}[${obfNum(M_B85MAP)}] = ${c2}`,
        `return ${obfNum(ST_DECODE_B85)}`,
      ].join('; '),
    },
    {
      id: ST_DECODE_B85,
      body: [
        `${c1}, ${c2} = ${v.decodeB85}(${v.M}[${obfNum(M_PAYLOAD)}], ${v.M}[${obfNum(M_B85MAP)}])`,
        `${v.M}[${obfNum(M_BYTES)}] = ${c1}`,
        `${v.M}[${obfNum(M_RAWLEN)}] = ${c2}`,
        `${v.M}[${obfNum(M_PAYLOAD)}] = nil`,
        `${v.tclear}(${v.M}[${obfNum(M_B85MAP)}])`,
        `return ${obfNum(ST_BUILD_SBOX)}`,
      ].join('; '),
    },
    {
      id: ST_BUILD_SBOX,
      body: [
        `${c1} = ${v.tcreate}(256)`,
        `for ${cI} = 0, 255 do ${c1}[${cI}] = ${cI} end`,
        `${c2} = ${obfNum(buildLayout.sboxSeed)}`,
        `for ${cI} = 255, 1, -1 do ${c2} = (${c2} * ${obfNum(buildLayout.sboxMul)} + ${obfNum(buildLayout.sboxInc)}) % 4294967296; ${cJ} = ${c2} % (${cI} + 1); ${c1}[${cI}], ${c1}[${cJ}] = ${c1}[${cJ}], ${c1}[${cI}] end`,
        `${c3} = ${v.tcreate}(256)`,
        `for ${cI} = 0, 255 do ${c3}[${c1}[${cI}]] = ${cI} end`,
        `${v.M}[${obfNum(M_SBOX)}] = ${c1}`,
        `${v.M}[${obfNum(M_INVSBOX)}] = ${c3}`,
        `return ${obfNum(ST_RC4_KSA)}`,
      ].join('; '),
    },
    {
      id: ST_RC4_KSA,
      body: [
        `${c1} = ${rc4KeyEncLua}`,
        `${c2} = ${v.tcreate}(256)`,
        `for ${cI} = 0, 255 do ${c2}[${cI}] = ${cI} end`,
        `${cJ} = 0`,
        `for ${cI} = 0, 255 do ${cJ} = (${cJ} + ${c2}[${cI}] + ${v.bxor}(${c1}[(${cI} % #${c1}) + 1], ${obfNum(buildLayout.rc4KeyXor)})) % 256; ${c2}[${cI}], ${c2}[${cJ}] = ${c2}[${cJ}], ${c2}[${cI}] end`,
        `${v.M}[${obfNum(M_RC4)}] = ${c2}`,
        `${v.tclear}(${c1})`,
        `return ${obfNum(ST_DECRYPT)}`,
      ].join('; '),
    },
    {
      id: ST_DECRYPT,
      body: [
        `${c1} = ${v.M}[${obfNum(M_BYTES)}]`,
        `${c2} = ${v.M}[${obfNum(M_RC4)}]`,
        `${c3} = ${v.M}[${obfNum(M_INVSBOX)}]`,
        `${cI} = 0; ${cJ} = 0; ${c4} = ${obfNum(buildLayout.iv)}`,
        `for ${c5} = 0, ${v.M}[${obfNum(M_RAWLEN)}] - 1 do ${cI} = (${cI} + 1) % 256; ${cJ} = (${cJ} + ${c2}[${cI}]) % 256; ${c2}[${cI}], ${c2}[${cJ}] = ${c2}[${cJ}], ${c2}[${cI}]; local _cb = ${v.breadu8}(${c1}, ${c5}); ${v.bwriteu8}(${c1}, ${c5}, ${c3}[${v.bxor}(_cb, ${c2}[(${c2}[${cI}] + ${c2}[${cJ}]) % 256], ${obfNum(buildLayout.xorKey)}, ${c4}, (${c5} * ${obfNum(buildLayout.stepMul)}) % 256)]); ${c4} = _cb end`,
        `return ${obfNum(ST_CHECKSUM)}`,
      ].join('; '),
    },
    {
      id: ST_CHECKSUM,
      body: [
        `${c1} = ${v.M}[${obfNum(M_BYTES)}]`,
        `${c2} = ${obfNum(buildLayout.arxSeed)}`,
        `for ${cI} = 0, ${v.M}[${obfNum(M_RAWLEN)}] - 1 do ${cJ} = (${v.breadu8}(${c1}, ${cI}) + ((${cI} * 13) % 256)) % 256; ${c2} = ${v.bxor}(${c2}, ${cJ}); ${c2} = (${c2} * ${obfNum(buildLayout.arxMul)}) % 4294967296; ${c2} = (${c2} + ${obfNum(buildLayout.arxAdd)}) % 4294967296; ${c2} = ${v.lrotate}(${c2}, ${obfNum(buildLayout.arxRot1)}) end`,
        `${c2} = ${v.bxor}(${c2}, ${v.rshift}(${c2}, ${obfNum(buildLayout.arxShift2)}))`,
        `${c2} = (${c2} * ${obfNum(buildLayout.arxMul)}) % 4294967296`,
        `${c2} = ${v.bxor}(${c2}, ${obfNum(buildLayout.arxFinalWord)})`,
        `if ${c2} == 0 then ${c2} = ${obfNum(buildLayout.arxFallback)} end`,
        antiTamperLua,
        `${c2} = ${v.bxor}(${c2}, ${obfNum(buildLayout.hookToken)}, ${c3})`,
        `${v.M}[${obfNum(M_DISPMASK)}] = ${v.bxor}(${obfNum(buildLayout.storedDispMask)}, ${v.band}(${c2}, 255))`,
        `${v.M}[${obfNum(M_ARGKEY)}] = ${v.bxor}(${obfNum(buildLayout.storedArgKey)}, ${v.band}(${v.rshift}(${c2}, 8), 255))`,
        `${v.M}[${obfNum(M_STRKEY)}] = ${v.bxor}(${obfNum(buildLayout.storedStrKey)}, ${v.band}(${v.rshift}(${c2}, 16), 255))`,
        `${v.M}[${obfNum(M_VKEY)}] = ${v.band}(${v.bxor}(${obfNum(buildLayout.storedVKey)}, ${c2}), 536870911)`,
        `${v.M}[${obfNum(M_POS)}] = 0`,
        `return ${obfNum(ST_DESERIALIZE)}`,
      ].join('; '),
    },
    {
      id: ST_DESERIALIZE,
      body: `${v.M}[${obfNum(M_MAIN)}] = ${v.readProto}(); return ${obfNum(ST_CLEANUP)}`,
    },
    {
      id: ST_CLEANUP,
      body: [
        `${v.bfill}(${v.M}[${obfNum(M_BYTES)}], 0, 0)`,
        `${v.M}[${obfNum(M_BYTES)}] = nil`,
        `${v.tclear}(${v.M}[${obfNum(M_SBOX)}])`,
        `${v.tclear}(${v.M}[${obfNum(M_INVSBOX)}])`,
        `${v.tclear}(${v.M}[${obfNum(M_RC4)}])`,
        `${v.decBoot} = nil`,
        `return ${obfNum(ST_DONE)}`,
      ].join('; '),
    },
  ];

  const decoyCffTemplates = [
    (nextSt) => `${c2} = ${obfNum(crypto.randomInt(17, 241))}; for ${cI} = 1, 16 do ${c2} = ${v.bxor}(${c2}, ${cI}) end; return ${obfNum(nextSt)}`,
    (nextSt) => `${c3} = ${v.tcreate}(16); for ${cI} = 1, 16 do ${c3}[${cI}] = (${cI} * ${obfNum(crypto.randomInt(3, 97))}) % 256 end; ${v.tclear}(${c3}); return ${obfNum(nextSt)}`,
    (nextSt) => `${c4} = ${v.bxor}(${v.M}[${obfNum(M_DISPMASK)}] or 0, ${obfNum(crypto.randomInt(11, 250))}); ${v.M}[${obfNum(M_POS)}] = ${c4} % 32; return ${obfNum(nextSt)}`,
  ];

  const decoyCffCases = DECOY_STATES.map((stId, idx) => ({
    id: stId,
    body: decoyCffTemplates[idx % decoyCffTemplates.length](ST_DONE),
  }));

  // Outline CFF states into grouped methods inside table v.T dispatched by a binary tree
  const allCffSorted = [...realCffCases, ...decoyCffCases].sort((a, b) => a.id - b.id);
  const cffGroups = [];
  const groupSize = 3;
  for (let i = 0; i < allCffSorted.length; i += groupSize) {
    const slice = allCffSorted.slice(i, i + groupSize);
    cffGroups.push({
      fnKey: id(),
      maxId: slice[slice.length - 1].id,
      cases: shuffleArray(slice),
    });
  }

  const outlinedMethodLines = shuffleArray(cffGroups).map((grp) => {
    const innerBranches = grp.cases
      .map((c, idx) => `${idx === 0 ? 'if' : 'elseif'} ${cSt} == ${obfNum(c.id)} then ${c.body}`)
      .join(' ') + ` else return ${obfNum(ST_DONE)} end`;
    return `${v.T}.${grp.fnKey} = function(${cSt}) local ${c1}, ${c2}, ${c3}, ${c4}, ${c5}, ${cI}, ${cJ} ${innerBranches} end`;
  });

  function buildCffGroupTree(lo, hi) {
    if (lo === hi) {
      return `${v.st} = ${v.T}.${cffGroups[lo].fnKey}(${v.st})`;
    }
    const mid = Math.floor((lo + hi) / 2);
    const pivot = cffGroups[mid].maxId;
    const left = buildCffGroupTree(lo, mid);
    const right = buildCffGroupTree(mid + 1, hi);
    return `if ${v.st} <= ${obfNum(pivot)} then ${left} else ${right} end`;
  }
  const cffDispatchLua = buildCffGroupTree(0, cffGroups.length - 1);

  // Helper locals inside standalone functions
  const dbArr = id(), dbKey = id(), dbOut = id(), dbI = id();
  const b85Str = id(), b85Map = id(), b85Len = id(), b85Out = id(), b85Idx = id(), b85I = id();
  const b85Rem = id(), b85Val = id(), b85D0 = id(), b85D1 = id(), b85D2 = id(), b85D3 = id();

  const rbPos = id();
  const vuRes = id(), vuMul = id(), vuByte = id();
  const viNum = id();
  const fPos = id();

  const dsK = id(), dsKS = id(), dsPK = id(), dsIdx = id();
  const dsRaw = id(), dsN = id(), dsBuf = id(), dsBase = id(), dsJ = id(), dsRes = id();

  const rpOut = id(), rpPKey = id(), rpDispMask = id(), rpArgKey = id();
  const rpK = id(), rpKS = id(), rpC0 = id(), rpC1 = id(), rpC2 = id(), rpC3 = id();
  const rpUp = id(), rpPr = id(), rpN = id(), rpI = id(), rpTag = id();
  const rpLen = id(), rpBuf = id(), rpJ = id(), rpROff = id();
  const mtTbl = id(), mtKey = id();

  const headerLines = buildLayout.headerOrder.map((field) => {
    if (field === 'numParams') return `  ${rpOut}[${obfNum(S.numParams)}] = ${v.readVarUint}()`;
    if (field === 'isVararg') return `  ${rpOut}[${obfNum(S.isVararg)}] = ${v.readByte}()`;
    if (field === 'maxReg') return `  ${rpOut}[${obfNum(S.maxReg)}] = ${v.readVarUint}()`;
    if (field === 'protoKey') return `  ${rpPKey} = ${v.bxor}(${v.readByte}(), ${rpDispMask}); ${rpOut}[${obfNum(S.pKey)}] = ${rpPKey}`;
    if (field === 'entryVm') return `  ${rpOut}[${obfNum(S.entryVm)}] = ${v.bxor}(${v.readVarUint}(), ${rpDispMask})`;
    throw new Error(`Unknown headerOrder field: ${field}`);
  });

  const { colOff } = buildLayout;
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
        `  ${v.setmt}(${rpK}, { __index = function(${mtTbl}, ${mtKey}) return ${v.decStr}(${mtTbl}, ${rpKS}, ${rpPKey}, ${mtKey}) end })`,
        `  ${rpOut}[${obfNum(S.K)}] = ${rpK}`,
        `  ${rpOut}[${obfNum(S.KS)}] = ${rpKS}`,
      );
    } else if (section === 'code') {
      sectionLines.push(
        `  ${rpN} = ${v.readVarUint}()`,
        `  ${rpC0}, ${rpC1}, ${rpC2}, ${rpC3} = ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN}), ${v.tcreate}(${rpN})`,
        `  for ${rpI} = 1, ${rpN} do`,
        `    ${rpROff} = (${rpI} * ${obfNum(buildLayout.argStep)} + ${rpPKey}) % 127`,
        `    ${rpC0}[${rpI}] = ${v.readVarInt}() - ${obfNum(colOff[0])} - ${rpArgKey} - ${rpROff}`,
        `    ${rpC1}[${rpI}] = ${v.readVarInt}() - ${obfNum(colOff[1])} + ${rpArgKey} + ${rpROff}`,
        `    ${rpC2}[${rpI}] = ${v.readVarInt}() - ${obfNum(colOff[2])} - ${rpArgKey} - ((${rpROff} * 3) % 97)`,
        `    ${rpC3}[${rpI}] = ${v.readVarInt}() - ${obfNum(colOff[3])} + ${rpArgKey} + ((${rpROff} * 5) % 89)`,
        `  end`,
        `  ${rpOut}[${obfNum(S.c0)}] = ${rpC0}`,
        `  ${rpOut}[${obfNum(S.c1)}] = ${rpC1}`,
        `  ${rpOut}[${obfNum(S.c2)}] = ${rpC2}`,
        `  ${rpOut}[${obfNum(S.c3)}] = ${rpC3}`,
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

  const errorTag = typeof options.errorTag === 'string' && options.errorTag.trim()
    ? options.errorTag.trim()
    : DEFAULT_ERROR_TAG;

  const builtinInitLines = BUILTIN_GLOBAL_NAMES.map(
    (name) => `${v.B}[${obfNum(BSlot[name])}] = ${v.env}[${encBootStr(name)}]`,
  );

  const runRes = id();
  const runMsg = id();
  const execLines =
    options.errorMasking !== false
      ? [
          `local ${runRes} = ${v.tpack}(${v.pcallFn}(${v.wrapProto}(${v.M}[${obfNum(M_MAIN)}], {}), ...))`,
          `if ${runRes}[1] then return ${v.tunpack}(${runRes}, 2, ${runRes}.n) end`,
          `local ${runMsg} = ${runRes}[2]`,
          `if ${v.type}(${runMsg}) == ${v.B}[${obfNum(BSlot.__strType)}] then ${runMsg} = ${v.sgsub}(${runMsg}, ${v.B}[${obfNum(BSlot.__errPat)}], ${v.B}[${obfNum(BSlot.__errRep)}]) end`,
          `${v.errFn}(${runMsg}, 0)`,
        ]
      : [`return ${v.wrapProto}(${v.M}[${obfNum(M_MAIN)}], {})(...)`];

  const lines = [
    `return (function(...)`,
    `local ${v.schar}, ${v.sbyte}, ${v.sgsub} = ("").char, ("").byte, ("").gsub`,
    `local ${v.env} = (getfenv and getfenv()) or _G`,
    `local ${v.decBoot} = function(${dbArr}, ${dbKey}) local ${dbOut} = "" for ${dbI} = 1, #${dbArr} do ${dbOut} = ${dbOut} .. ${v.schar}(${dbArr}[${dbI}] - ${dbKey} - ${dbI}) end return ${dbOut} end`,
    `local ${v.tmp} = ${v.env}[${encBootStr('bit32')}]`,
    `local ${v.bxor}, ${v.band}, ${v.rshift}, ${v.lshift}, ${v.lrotate} = ${v.tmp}[${encBootStr('bxor')}], ${v.tmp}[${encBootStr('band')}], ${v.tmp}[${encBootStr('rshift')}], ${v.tmp}[${encBootStr('lshift')}], ${v.tmp}[${encBootStr('lrotate')}]`,
    `${v.tmp} = ${v.env}[${encBootStr('buffer')}]`,
    `local ${v.bcreate}, ${v.breadu8}, ${v.bwriteu8}, ${v.breadf64}, ${v.bfill} = ${v.tmp}[${encBootStr('create')}], ${v.tmp}[${encBootStr('readu8')}], ${v.tmp}[${encBootStr('writeu8')}], ${v.tmp}[${encBootStr('readf64')}], ${v.tmp}[${encBootStr('fill')}]`,
    `${v.tmp} = ${v.env}[${encBootStr('table')}]`,
    `local ${v.tunpack}, ${v.tpack}, ${v.tcreate}, ${v.tclear}, ${v.tconcat} = ${v.tmp}[${encBootStr('unpack')}], ${v.tmp}[${encBootStr('pack')}], ${v.tmp}[${encBootStr('create')}], ${v.tmp}[${encBootStr('clear')}], ${v.tmp}[${encBootStr('concat')}]`,
    `${v.tmp} = ${v.env}[${encBootStr('math')}]`,
    `local ${v.mfloor} = ${v.tmp}[${encBootStr('floor')}]`,
    `local ${v.tonum}, ${v.tostr}, ${v.type}, ${v.getmt}, ${v.setmt}, ${v.next}, ${v.pcallFn}, ${v.errFn} = ${v.env}[${encBootStr('tonumber')}], ${v.env}[${encBootStr('tostring')}], ${v.env}[${encBootStr('type')}], ${v.env}[${encBootStr('getmetatable')}], ${v.env}[${encBootStr('setmetatable')}], ${v.env}[${encBootStr('next')}], ${v.env}[${encBootStr('pcall')}], ${v.env}[${encBootStr('error')}]`,
    `${v.tmp} = ${v.env}[${encBootStr('debug')}]`,
    `local ${v.dbgInfo} = (${v.type}(${v.tmp}) == ${encBootStr('table')}) and ${v.tmp}[${encBootStr('info')}] or nil`,
    `local ${v.M} = ${v.tcreate}(${obfNum(13)})`,
    `local ${v.B} = ${v.tcreate}(${obfNum(14)})`,
    `local ${v.T} = {}`,
    `local ${v.st}`,
    ...builtinInitLines,
    `${v.B}[${obfNum(BSlot.__tblType)}] = ${encBootStr('table')}`,
    `${v.B}[${obfNum(BSlot.__strType)}] = ${encBootStr('string')}`,
    `${v.B}[${obfNum(BSlot.__errPat)}] = ${encBootStr('^.-:%d+:%s*')}`,
    `${v.B}[${obfNum(BSlot.__errRep)}] = ${encBootStr(`[${errorTag}]: `)}`,
    `local ${v.decodeB85}, ${v.readByte}, ${v.readVarUint}, ${v.readVarInt}, ${v.readF64}, ${v.decStr}, ${v.readProto}, ${v.wrapProto}`,

    `${v.decodeB85} = function(${b85Str}, ${b85Map})`,
    `  local ${b85Len} = #${b85Str}`,
    `  local ${b85Out} = ${v.bcreate}(${v.mfloor}(${b85Len} * 4 / 5) + 4)`,
    `  local ${b85Idx}, ${b85I} = 0, 1`,
    `  while ${b85I} <= ${b85Len} do`,
    `    local ${b85Rem} = ${b85Len} - ${b85I} + 1`,
    `    if ${b85Rem} >= 5 then`,
    `      local ${b85Val} = (((${b85Map}[${v.sbyte}(${b85Str}, ${b85I})] * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 1)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 2)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 3)]) * 85 + ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 4)]`,
    `      ${v.bwriteu8}(${b85Out}, ${b85Idx}, ${v.band}(${v.rshift}(${b85Val}, 24), 255))`,
    `      ${v.bwriteu8}(${b85Out}, ${b85Idx} + 1, ${v.band}(${v.rshift}(${b85Val}, 16), 255))`,
    `      ${v.bwriteu8}(${b85Out}, ${b85Idx} + 2, ${v.band}(${v.rshift}(${b85Val}, 8), 255))`,
    `      ${v.bwriteu8}(${b85Out}, ${b85Idx} + 3, ${v.band}(${b85Val}, 255))`,
    `      ${b85Idx} = ${b85Idx} + 4`,
    `      ${b85I} = ${b85I} + 5`,
    `    elseif ${b85Rem} >= 2 then`,
    `      local ${b85D0} = ${b85Map}[${v.sbyte}(${b85Str}, ${b85I})]`,
    `      local ${b85D1} = ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 1)]`,
    `      local ${b85D2} = (${b85Rem} >= 3) and ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 2)] or 84`,
    `      local ${b85D3} = (${b85Rem} >= 4) and ${b85Map}[${v.sbyte}(${b85Str}, ${b85I} + 3)] or 84`,
    `      local ${b85Val} = (((${b85D0} * 85 + ${b85D1}) * 85 + ${b85D2}) * 85 + ${b85D3}) * 85 + 84`,
    `      ${v.bwriteu8}(${b85Out}, ${b85Idx}, ${v.band}(${v.rshift}(${b85Val}, 24), 255)); ${b85Idx} = ${b85Idx} + 1`,
    `      if ${b85Rem} >= 3 then`,
    `        ${v.bwriteu8}(${b85Out}, ${b85Idx}, ${v.band}(${v.rshift}(${b85Val}, 16), 255)); ${b85Idx} = ${b85Idx} + 1`,
    `        if ${b85Rem} >= 4 then`,
    `          ${v.bwriteu8}(${b85Out}, ${b85Idx}, ${v.band}(${v.rshift}(${b85Val}, 8), 255)); ${b85Idx} = ${b85Idx} + 1`,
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
    `  return ${v.breadu8}(${v.M}[${obfNum(M_BYTES)}], ${rbPos})`,
    `end`,

    `${v.readVarUint} = function()`,
    `  local ${vuRes}, ${vuMul}, ${vuByte} = 0, 1, 0`,
    `  repeat`,
    `    ${vuByte} = ${v.readByte}()`,
    `    ${vuRes} = ${vuRes} + (${vuByte} % 128) * ${vuMul}`,
    `    ${vuMul} = ${vuMul} * 128`,
    `  until ${vuByte} < 128`,
    `  return ${vuRes}`,
    `end`,

    `${v.readVarInt} = function()`,
    `  local ${viNum} = ${v.readVarUint}()`,
    `  if ${viNum} % 2 == 0 then return ${viNum} / 2 end`,
    `  return -(${viNum} + 1) / 2`,
    `end`,

    `${v.readF64} = function()`,
    `  local ${fPos} = ${v.M}[${obfNum(M_POS)}]`,
    `  ${v.M}[${obfNum(M_POS)}] = ${fPos} + 8`,
    `  return ${v.breadf64}(${v.M}[${obfNum(M_BYTES)}], ${fPos})`,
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
    `  return nil`,
    `end`,

    `${v.readProto} = function()`,
    `  local ${rpOut} = ${v.tcreate}(${obfNum(13)})`,
    `  local ${rpDispMask} = ${v.M}[${obfNum(M_DISPMASK)}]`,
    `  local ${rpArgKey} = ${v.M}[${obfNum(M_ARGKEY)}]`,
    `  local ${rpPKey} = 0`,
    `  local ${rpK}, ${rpKS}, ${rpC0}, ${rpC1}, ${rpC2}, ${rpC3}, ${rpUp}, ${rpPr}`,
    `  local ${rpN}, ${rpI}, ${rpTag}, ${rpLen}, ${rpBuf}, ${rpJ}, ${rpROff}`,
    ...headerLines,
    ...sectionLines,
    `  return ${rpOut}`,
    `end`,

    `${v.wrapProto} = function(${L.proto}, ${L.upvals})`,
    `  local ${L.K} = ${L.proto}[${obfNum(S.K)}]`,
    `  local ${L.pKey} = ${L.proto}[${obfNum(S.pKey)}]`,
    `  local ${L.c0} = ${L.proto}[${obfNum(S.c0)}]`,
    `  local ${L.c1} = ${L.proto}[${obfNum(S.c1)}]`,
    `  local ${L.c2} = ${L.proto}[${obfNum(S.c2)}]`,
    `  local ${L.c3} = ${L.proto}[${obfNum(S.c3)}]`,
    `  local ${L.protos} = ${L.proto}[${obfNum(S.protos)}]`,
    `  local ${L.numParams} = ${L.proto}[${obfNum(S.numParams)}]`,
    `  local ${L.isVararg} = ${L.proto}[${obfNum(S.isVararg)}]`,
    `  local ${L.maxReg} = ${L.proto}[${obfNum(S.maxReg)}]`,
    `  local ${L.entryVm} = ${L.proto}[${obfNum(S.entryVm)}]`,
    `  return function(...)`,
    `    local ${L.R} = ${v.tcreate}(${L.maxReg} + ${obfNum(4)})`,
    `    local ${L.args}, ${L.varargs}`,
    `    local ${L.varargCount}, ${L.pc}, ${L.top} = 0, 1, 0`,
    `    local ${L.vm} = ${L.entryVm}`,
    `    local ${L.vk} = ${v.bxor}(${v.M}[${obfNum(M_VKEY)}], (${L.pKey} * ${obfNum(buildLayout.vkInitMul)}) % 536870912)`,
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
    ...bankLoopBlocks,
    `      else return end`,
    `    end`,
    `  end`,
    `end`,

    ...outlinedMethodLines,
    `${v.st} = ${obfNum(ST_REASSEMBLE)}`,
    `while ${v.st} ~= ${obfNum(ST_DONE)} do`,
    `  ${cffDispatchLua}`,
    `end`,
    ...execLines,
    `end)(...)`,
  ];

  const output = options.minify
    ? lines.map((line) => line.trim()).filter(Boolean).join(' ')
    : lines.join('\n');

  const watermark =
    options.watermark !== undefined
      ? options.watermark
      : options.banner !== undefined
        ? options.banner
        : DEFAULT_WATERMARK;

  return watermark ? `${watermark}\n${output}` : output;
}
