import crypto from 'node:crypto';

const DEFAULT_WATERMARK = '-- This file was protected using Janangkan Obfuscator v2.1';
const DEFAULT_ERROR_TAG = 'LSH';

// Expected Luau debug.info(cFn, "s") signature for "[C]" (bytes 91, 67, 93 + length 3 << 24)
const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for',
  'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat',
  'return', 'then', 'true', 'until', 'while', 'continue',
]);

const SINGLE_CHARS = [
  'T', 'I', 'U', 'l', 'z', 'w', '_', 'h', 'j', 'p', 'E', 'W', 'Y', 'q', 'L', 'x',
  't', 'Q', 'V', 'k', 'v', 'G', 'd', 'J', 'f', 'C', 'i', 'b', 'Z', 'r', 'X', 'A',
  'e', 'a', 'P', 'n', 'm', 'c', 'g', 'F', 's', 'H', 'D', 'R', 'o', 'N', 'B', 'y',
  'M', 'u', 'K', 'O',
];

const PAIR_SUFFIXES = ['P', 's', 'F', 'x', 'k', 'n', 'm', 'v', 'r', 'd', 't', 'c'];

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function createShortIdentPool(preferPairs = false) {
  const singles = shuffleArray(SINGLE_CHARS);
  const pairs = [];
  for (const a of SINGLE_CHARS) {
    if (a === '_') continue;
    for (const b of PAIR_SUFFIXES) {
      const cand = a + b;
      if (!LUA_KEYWORDS.has(cand)) pairs.push(cand);
    }
  }
  const shuffledPairs = shuffleArray(pairs);
  const pool = preferPairs ? [...shuffledPairs, ...singles] : [...singles, ...shuffledPairs];
  let cursor = 0;
  return function nextId() {
    if (cursor < pool.length) return pool[cursor++];
    return `_${cursor++}`;
  };
}

function signedSub(n) {
  return n >= 0 ? `-${n}` : `+${-n}`;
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

export function buildLuauVmWrapper(encryptedB85, buildLayout, options = {}) {
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const keyName = createShortIdentPool(true);

  // Shuffled numeric slots (0..127) inside the central table T
  const numPool = shuffleArray(Array.from({ length: 128 }, (_, i) => i));
  let numCursor = 0;
  const nextNumKey = () => numPool[numCursor++];

  const K = {
    bxor: nextNumKey(),
    band: nextNumKey(),
    rshift: nextNumKey(),
    lshift: nextNumKey(),
    lrotate: nextNumKey(),
    bcreate: nextNumKey(),
    breadu8: nextNumKey(),
    bwriteu8: nextNumKey(),
    breadf64: nextNumKey(),
    bfill: nextNumKey(),
    tunpack: nextNumKey(),
    tpack: nextNumKey(),
    tcreate: nextNumKey(),
    tclear: nextNumKey(),
    tconcat: nextNumKey(),
    mfloor: nextNumKey(),
    schar: nextNumKey(),
    sbyte: nextNumKey(),
    sgsub: nextNumKey(),
    tonum: nextNumKey(),
    tostr: nextNumKey(),
    type: nextNumKey(),
    getmt: nextNumKey(),
    setmt: nextNumKey(),
    next: nextNumKey(),
    pcall: nextNumKey(),
    error: nextNumKey(),
    dbgInfo: nextNumKey(),
    env: nextNumKey(),
    // Internal VM, loader, & data-flow integrity helpers at shuffled numeric slots
    wrapProto: nextNumKey(),
    decodeB85: nextNumKey(),
    readByte: nextNumKey(),
    readVarUint: nextNumKey(),
    readVarInt: nextNumKey(),
    readF64: nextNumKey(),
    decStr: nextNumKey(),
    readProto: nextNumKey(),
    errHandler: nextNumKey(),
    mixWord: nextNumKey(),
    probeSig: nextNumKey(),
  };

  // Short string keys on central table T
  const F = {
    entry: keyName(),
    M: keyName(),
    chunks: keyName(),
    order: keyName(),
    alpha: keyName(),
    rc4k: keyName(),
    macroDict: keyName(),
    macroPat: keyName(),
    decoy1: keyName(),
    decoy2: keyName(),
    decoy3: keyName(),
  };

  // Shuffled loader state slots inside T[F.M] per build
  const mSlotNames = [
    'payload', 'b85map', 'bytes', 'rawlen', 'invSbox',
    'dispMask', 'argKey', 'pos', 'main', 'sbox',
    'rc4', 'strKey', 'vKey', 'hash', 'pmix', 'schar',
  ];
  const mSlotNums = shuffleArray(mSlotNames.map((_, idx) => idx + 1));
  const MS = {};
  mSlotNames.forEach((name, idx) => {
    MS[name] = mSlotNums[idx];
  });

  // Masked fallback signature for environments without debug.info or antiTamper: false
  const sigMask = crypto.randomInt(0x100000, 0x7fffffff);
  const sigEnc = (C_CLOSURE_SIG ^ sigMask) >>> 0;

  // VM closure factory T[K.wrapProto] with strictly 1-char locals (reused across all handlers)
  const vmId = createShortIdentPool(false);
  const L = {
    T: vmId(), proto: vmId(), upvals: vmId(),
    bxor: vmId(), band: vmId(), rshift: vmId(), lshift: vmId(),
    tunpack: vmId(), tpack: vmId(), tcreate: vmId(), mfloor: vmId(),
    tonum: vmId(), tostr: vmId(), type: vmId(), getmt: vmId(),
    next: vmId(), env: vmId(), wrapFn: vmId(), decStrFn: vmId(), M: vmId(),
    K: vmId(), KS: vmId(), pKey: vmId(),
    c0: vmId(), c1: vmId(), c2: vmId(), c3: vmId(),
    protos: vmId(), numParams: vmId(), isVararg: vmId(), maxReg: vmId(), entryVm: vmId(),
    R: vmId(), varargs: vmId(), varargCount: vmId(), args: vmId(),
    pc: vmId(), top: vmId(), vm: vmId(), vk: vmId(),
    op: vmId(), A: vmId(), B: vmId(), C: vmId(),
    i: vmId(), t1: vmId(), t2: vmId(), t3: vmId(), t4: vmId(),
  };

  const cCols = [L.c0, L.c1, L.c2, L.c3];

  // vk-bound lazy string accessor (requires live execution key vk; K has no __index metatable)
  const getK = (idxExpr) =>
    `(${L.K}[${idxExpr}] or ${L.decStrFn}(${L.T},${L.K},${L.KS},${L.pKey},${L.vk},${idxExpr}))`;

  function getHandlerBody(slot, bank) {
    const lanes = [L.A, L.B, L.C];
    const perm = slot.perm || [0, 1, 2];
    const sA = lanes[perm[0]];
    const sB = lanes[perm[1]];
    const sC = lanes[perm[2]];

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
        `${L.R}[${sA}]=${L.bxor}(${L.R}[${sB}] or 0,${L.R}[${sC}] or 0);`,
        `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`,
        `if ${sA}<0 then ${L.pc}=${L.pc}+1;end;`,
        `${L.R}[${sA}]=(${L.R}[${sB}]==${L.R}[${sC}]);`,
        `${L.R}[${sA}]=(${L.R}[${sB}] or 0)+(${L.R}[${sC}] or 0);`,
        `${L.R}[${sA}]=(${L.R}[${sB}] or 0)-(${L.R}[${sC}] or 0);`,
        `${L.R}[${sA}]=not ${L.R}[${sB}];`,
        `${L.t1}=${L.K}[${sB}];${L.R}[${sA}]=${L.t1};`,
        `${L.R}[${sA}]={};`,
        `${L.t1}=${L.R}[${sB}];if ${L.t1}==nil then ${L.R}[${sA}]=nil;end;`,
        `${L.R}[${sA}]=${L.band}(${L.R}[${sB}] or 0,${L.R}[${sC}] or 0);`,
        `if ${L.R}[${sA}]~=${L.R}[${sA}] then ${L.pc}=${sB};end;`,
        `${L.R}[${sA}]=${L.R}[${sB}];`,
        `${L.top}=${L.top};`,
        `${L.t1}=${L.lshift}(${sB},1);${L.R}[${sA}]=${L.t1};`,
        `${L.t1}=${L.rshift}(${sC},1);${L.R}[${sA}]=${L.t1};`,
        `if ${sB}<-99999 then ${L.pc}=${sC};end;`,
        `${L.R}[${sA}]=(${L.R}[${sB}]~=${L.R}[${sC}]);`,
      ];
      return decoys[slot.variant % decoys.length];
    }

    const ver = slot.variant;
    switch (slot.name) {
      case 'NOP':
        return `${L.top}=${L.top};`;
      case 'KEY_STEP':
        return `${L.t1}=(${L.vk}*${buildLayout.vkStepMul}+${buildLayout.vkStepAdd}+${sA})%536870912;${L.vk}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},${buildLayout.vkStepShift}));`;
      case 'DECRYPT_BLK': {
        const opColArr = cCols[bank.colPerm[0]];
        if (ver === 1) {
          return `${L.t1}=${L.bxor}(${L.vk},${sA});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},13)),536870911);${L.t1}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},13));${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},14)),536870911);${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},21),255);${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${L.band}(${L.rshift}(${L.t1},14),255);${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},7),255);${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${L.band}(${L.t1},255);${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${bank.nopOpId};`;
        }
        return `${L.t1}=${L.bxor}(${sA},${L.vk});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},13)),536870911);${L.t1}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},13));${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},14)),536870911);${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${L.band}(${L.t1},255);${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},7),255);${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${L.band}(${L.rshift}(${L.t1},14),255);${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},21),255);${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${bank.nopOpId};`;
      }
      case 'UNPACK_INST': {
        const colOp = cCols[bank.colPerm[0]];
        const colP0 = cCols[bank.colPerm[1]];
        const colP1 = cCols[bank.colPerm[2]];
        const colP2 = cCols[bank.colPerm[3]];
        if (ver === 1) {
          return `${L.t2}=${L.pc}-1;${L.t1}=${L.bxor}(${sA},${L.band}(${L.vk},268435455),${buildLayout.unpackMaskA});${colP2}[${L.t2}]=${L.bxor}(${sC},${L.band}(${L.rshift}(${L.vk},9),1048575),${buildLayout.unpackMaskC})-128;${colP1}[${L.t2}]=${L.bxor}(${sB},${L.band}(${L.rshift}(${L.vk},4),1048575),${buildLayout.unpackMaskB})-128;${colP0}[${L.t2}]=${L.band}(${L.t1},1048575)-128;${colOp}[${L.t2}]=${L.rshift}(${L.t1},20);${L.pc}=${L.t2};`;
        }
        return `${L.t2}=${L.pc}-1;${L.t1}=${L.bxor}(${sA},${L.band}(${L.vk},268435455),${buildLayout.unpackMaskA});${colOp}[${L.t2}]=${L.rshift}(${L.t1},20);${colP0}[${L.t2}]=${L.band}(${L.t1},1048575)-128;${colP1}[${L.t2}]=${L.bxor}(${sB},${L.band}(${L.rshift}(${L.vk},4),1048575),${buildLayout.unpackMaskB})-128;${colP2}[${L.t2}]=${L.bxor}(${sC},${L.band}(${L.rshift}(${L.vk},9),1048575),${buildLayout.unpackMaskC})-128;${L.pc}=${L.t2};`;
      }
      case 'VM_SWITCH':
        if (ver === 1) {
          return `${L.t1}=${L.bxor}(${sB},${L.band}(${L.vk},16777215))-${sC};${L.vm}=${L.bxor}(${sA},${L.band}(${L.vk},1023));${L.pc}=${L.t1};break;`;
        }
        return `${L.vm}=${L.bxor}(${sA},${L.band}(${L.vk},1023));${L.pc}=${L.bxor}(${sB},${L.band}(${L.vk},16777215))-${sC};break;`;
      case 'LOAD_PC_VK':
        if (ver === 1) {
          return `${L.t1}=${L.band}(${L.vk},16777215);${L.R}[${sA}]=${L.bxor}(${sB},${L.t1})-${sC};`;
        }
        return `${L.R}[${sA}]=${L.bxor}(${sB},${L.band}(${L.vk},16777215))-${sC};`;
      case 'JMP_REG':
        if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.pc}=${L.t1};`;
        return `${L.pc}=${L.R}[${sA}];`;
      case 'VK_OPAQUE':
        return `if ${L.band}(${L.vk},${sA})==${sC} then ${L.pc}=${sB};end;`;
      case 'LOADN_VK':
        if (ver === 1) return `${L.t1}=${L.bxor}(${L.vk},${sB});${L.R}[${sA}]=${L.t1}-${sC};`;
        return `${L.R}[${sA}]=${L.bxor}(${sB},${L.vk})-${sC};`;

      // Direct Builtin Global Loaders
      case 'LOAD_GAME': return `${L.R}[${sA}]=game;`;
      case 'LOAD_WS': return `${L.R}[${sA}]=workspace;`;
      case 'LOAD_INST': return `${L.R}[${sA}]=Instance;`;
      case 'LOAD_V3': return `${L.R}[${sA}]=Vector3;`;
      case 'LOAD_CF': return `${L.R}[${sA}]=CFrame;`;
      case 'LOAD_ENUM': return `${L.R}[${sA}]=Enum;`;
      case 'LOAD_TASK': return `${L.R}[${sA}]=task;`;
      case 'LOAD_MATH': return `${L.R}[${sA}]=math;`;
      case 'LOAD_BIT32': return `${L.R}[${sA}]=bit32;`;
      case 'LOAD_TBL': return `${L.R}[${sA}]=table;`;

      // Fused Superinstructions (10 pairs)
      case 'FUSE_LOADK2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}]=${getK(sB2)};${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_MOVE2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}];${L.R}[${sA2}]=${L.R}[${sB2}];${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_GETF2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_GETGF_GETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_SETFK2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}][${getK(sB)}]=${getK(sC)};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_GETF_SETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_GETF_SELF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${L.R}[${sB2}];${L.R}[${sA2}+1]=${L.t1};${L.R}[${sA2}]=${L.t1}[${getK(sC2)}];${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_NEWT_SETFK': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]={};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_LOADN2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.bxor}(${sB},${L.vk})-${sC};${L.R}[${sA2}]=${L.bxor}(${sB2},${L.vk})-${sC2};${L.pc}=${L.pc}+1;`;
      }
      case 'FUSE_GETF_CALL1': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}](${L.R}[${sC2}]);${L.pc}=${L.pc}+1;`;
      }

      // Standard Register-VM Opcodes
      case 'LOADK':
        if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${getK(sB)};`;
      case 'LOADNIL':
        return `for ${L.i}=${sA},${sA}+${sB}-1 do ${L.R}[${L.i}]=nil;end;`;
      case 'LOADBOOL':
        return `${L.R}[${sA}]=(${sB}~=0);if ${sC}~=0 then ${L.pc}=${L.pc}+1;end;`;
      case 'MOVE':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${L.R}[${sB}];`;
      case 'NEWBOX':
        return `${L.R}[${sA}]={${L.R}[${sB}]};`;
      case 'GETBOX':
        return `${L.R}[${sA}]=${L.R}[${sB}][1];`;
      case 'SETBOX':
        return `${L.R}[${sB}][1]=${L.R}[${sA}];`;
      case 'GETUPVAL':
        if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${L.upvals}[${sB}];`;
      case 'GETUPVALB':
        return `${L.R}[${sA}]=${L.upvals}[${sB}][1];`;
      case 'SETUPVAL':
        return `${L.upvals}[${sB}][1]=${L.R}[${sA}];`;
      case 'GETGLOBAL':
        if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${L.env}[${L.t1}];`;
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}];`;
      case 'SETGLOBAL':
        if (ver === 1) return `${L.t1}=${getK(sB)};${L.env}[${L.t1}]=${L.R}[${sA}];`;
        return `${L.env}[${getK(sB)}]=${L.R}[${sA}];`;
      case 'NEWTABLE':
        if (ver === 1) return `${L.t1}={};${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]={};`;
      case 'GETTABLE':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${L.R}[${sC}]];`;
        return `${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];`;
      case 'SETTABLE':
        if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${L.R}[${sB}]]=${L.R}[${sC}];`;
        return `${L.R}[${sA}][${L.R}[${sB}]]=${L.R}[${sC}];`;
      case 'GETFIELD':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];`;
      case 'SETFIELD':
        if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${L.R}[${sC}];`;
        return `${L.R}[${sA}][${getK(sB)}]=${L.R}[${sC}];`;
      case 'SETLIST':
        return `${L.t1}=${L.R}[${sA}];${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};for ${L.i}=1,${L.t2} do ${L.t1}[${sC}+${L.i}-1]=${L.R}[${sA}+${L.i}];end;`;
      case 'SELF':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+1]=${L.t1};`;
        return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
      case 'GETGFIELD':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}][${getK(sC)}];`;
      case 'GETGSELF':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+1]=${L.t1};`;
        return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
      case 'SETFIELDK':
        if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${getK(sC)};`;
        return `${L.R}[${sA}][${getK(sB)}]=${getK(sC)};`;
      case 'ADD':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}+${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]+${L.R}[${sC}];`;
      case 'SUB':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}-${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]-${L.R}[${sC}];`;
      case 'MUL':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}*${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]*${L.R}[${sC}];`;
      case 'DIV':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}/${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]/${L.R}[${sC}];`;
      case 'IDIV':
        return `${L.R}[${sA}]=${L.mfloor}(${L.R}[${sB}]/${L.R}[${sC}]);`;
      case 'MOD':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}%${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]%${L.R}[${sC}];`;
      case 'POW':
        return `${L.R}[${sA}]=${L.R}[${sB}]^${L.R}[${sC}];`;
      case 'CONCAT':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}..${L.R}[${sC}];`;
        return `${L.R}[${sA}]=${L.R}[${sB}]..${L.R}[${sC}];`;
      case 'ADDK':
        if (ver === 1) return `${L.t1}=${L.K}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]+${L.t1};`;
        return `${L.R}[${sA}]=${L.R}[${sB}]+${L.K}[${sC}];`;
      case 'SUBK':
        if (ver === 1) return `${L.t1}=${L.K}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]-${L.t1};`;
        return `${L.R}[${sA}]=${L.R}[${sB}]-${L.K}[${sC}];`;
      case 'RSUBK':
        return `${L.R}[${sA}]=${L.K}[${sB}]-${L.R}[${sC}];`;
      case 'MULK':
        if (ver === 1) return `${L.t1}=${L.K}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]*${L.t1};`;
        return `${L.R}[${sA}]=${L.R}[${sB}]*${L.K}[${sC}];`;
      case 'DIVK':
        return `${L.R}[${sA}]=${L.R}[${sB}]/${L.K}[${sC}];`;
      case 'RDIVK':
        return `${L.R}[${sA}]=${L.K}[${sB}]/${L.R}[${sC}];`;
      case 'MODK':
        return `${L.R}[${sA}]=${L.R}[${sB}]%${L.K}[${sC}];`;
      case 'UNM':
        return `${L.R}[${sA}]=-${L.R}[${sB}];`;
      case 'NOT':
        return `${L.R}[${sA}]=not ${L.R}[${sB}];`;
      case 'LEN':
        return `${L.R}[${sA}]=#${L.R}[${sB}];`;
      case 'TOSTR':
        return `${L.R}[${sA}]=${L.tostr}(${L.R}[${sB}]);`;
      case 'EQ':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}==${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=(${L.R}[${sB}]==${L.R}[${sC}]);`;
      case 'NEQ':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}~=${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=(${L.R}[${sB}]~=${L.R}[${sC}]);`;
      case 'LT':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}<${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=(${L.R}[${sB}]<${L.R}[${sC}]);`;
      case 'LE':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}<=${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=(${L.R}[${sB}]<=${L.R}[${sC}]);`;
      case 'JMP':
        if (ver === 1) return `${L.t1}=${sB};${L.pc}=${L.t1};`;
        return `${L.pc}=${sB};`;
      case 'JMPF':
        if (ver === 1) return `if ${L.R}[${sA}] then else ${L.pc}=${sB};end;`;
        return `if not ${L.R}[${sA}] then ${L.pc}=${sB};end;`;
      case 'JMPT':
        if (ver === 1) return `if not ${L.R}[${sA}] then else ${L.pc}=${sB};end;`;
        return `if ${L.R}[${sA}] then ${L.pc}=${sB};end;`;
      case 'LTJMPF':
        return `if not(${L.R}[${sA}]<${L.R}[${sC}])then ${L.pc}=${sB};end;`;
      case 'LEJMPF':
        return `if not(${L.R}[${sA}]<=${L.R}[${sC}])then ${L.pc}=${sB};end;`;
      case 'EQJMPF':
        return `if ${L.R}[${sA}]~=${L.R}[${sC}] then ${L.pc}=${sB};end;`;
      case 'NEQJMPF':
        return `if ${L.R}[${sA}]==${L.R}[${sC}] then ${L.pc}=${sB};end;`;
      case 'LTKJMPF':
        return `if not(${L.R}[${sA}]<${L.K}[${sC}])then ${L.pc}=${sB};end;`;
      case 'LEKJMPF':
        return `if not(${L.R}[${sA}]<=${L.K}[${sC}])then ${L.pc}=${sB};end;`;
      case 'GTKJMPF':
        return `if not(${L.R}[${sA}]>${L.K}[${sC}])then ${L.pc}=${sB};end;`;
      case 'GEKJMPF':
        return `if not(${L.R}[${sA}]>=${L.K}[${sC}])then ${L.pc}=${sB};end;`;
      case 'EQKJMPF':
        if (ver === 1) return `if ${L.R}[${sA}]==${getK(sC)} then else ${L.pc}=${sB};end;`;
        return `if ${L.R}[${sA}]~=${getK(sC)} then ${L.pc}=${sB};end;`;
      case 'NEQKJMPF':
        if (ver === 1) return `if ${L.R}[${sA}]~=${getK(sC)} then else ${L.pc}=${sB};end;`;
        return `if ${L.R}[${sA}]==${getK(sC)} then ${L.pc}=${sB};end;`;
      case 'CALL0':
        return `if ${sC}==0 then ${L.R}[${sB}]();else ${L.R}[${sA}]=${L.R}[${sB}]();end;`;
      case 'CALL1':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sC}]);`;
      case 'CALL2':
        return `if ${sC}==0 then ${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2]);else ${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2]);end;`;
      case 'CALLUV1':
        if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.upvals}[${sB}](${L.R}[${sC}]);`;
      case 'CALLUV1B':
        return `${L.R}[${sA}]=${L.upvals}[${sB}][1](${L.R}[${sC}]);`;
      case 'CALLG1':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}](${L.R}[${sC}]);`;
      case 'CALL':
        if (ver === 1) {
          return `${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};${L.t4}=${L.R}[${sA}];if ${sC}==0 then if ${L.t2}>0 then ${L.t4}(${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.t4}();end;elseif ${sC}==1 then if ${L.t2}>0 then ${L.R}[${sA}]=${L.t4}(${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]=${L.t4}();end;else if ${L.t2}>0 then ${L.t1}=${L.tpack}(${L.t4}(${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2})));else ${L.t1}=${L.tpack}(${L.t4}());end;if ${sC}==-1 then ${L.t3}=${L.t1}.n;for ${L.i}=1,${L.t3} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-1;else for ${L.i}=1,${sC} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;end;end;`;
        }
        return `${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};if ${sC}==0 then if ${L.t2}>0 then ${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]();end;elseif ${sC}==1 then if ${L.t2}>0 then ${L.R}[${sA}]=${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]=${L.R}[${sA}]();end;else if ${L.t2}>0 then ${L.t1}=${L.tpack}(${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+1,${sA}+${L.t2})));else ${L.t1}=${L.tpack}(${L.R}[${sA}]());end;if ${sC}==-1 then ${L.t3}=${L.t1}.n;for ${L.i}=1,${L.t3} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-1;else for ${L.i}=1,${sC} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;end;end;`;
      case 'RETURN':
        if (ver === 1) {
          return `if ${sB}==0 then return;elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${L.tunpack}(${L.R},${sA},${L.top});else return;end;elseif ${sB}==1 then return ${L.R}[${sA}];else return ${L.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
        }
        return `if ${sB}==0 then return;elseif ${sB}==1 then return ${L.R}[${sA}];elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${L.tunpack}(${L.R},${sA},${L.top});else return;end;else return ${L.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
      case 'CLOSURE':
        return `${L.t1}=${L.protos}[${sB}];${L.t2}=${L.t1}[${S.uv}];${L.t3}=${L.tcreate}(#${L.t2});for ${L.i}=1,#${L.t2} do ${L.t4}=${L.t2}[${L.i}];if ${L.t4}[1]==1 then ${L.t3}[${L.i}]=${L.R}[${L.t4}[2]];else ${L.t3}[${L.i}]=${L.upvals}[${L.t4}[2]];end;end;${L.R}[${sA}]=${L.wrapFn}(${L.T},${L.t1},${L.t3});`;
      case 'VARARG':
        return `if ${sB}==-1 then for ${L.i}=1,${L.varargCount} do ${L.R}[${sA}+${L.i}-1]=${L.varargs}[${L.i}];end;${L.top}=${sA}+${L.varargCount}-1;else for ${L.i}=1,${sB} do ${L.R}[${sA}+${L.i}-1]=${L.varargs}[${L.i}];end;end;`;
      case 'FORPREP':
        return `${L.R}[${sA}+1]=${L.tonum}(${L.R}[${sA}+1]);${L.R}[${sA}+2]=${L.tonum}(${L.R}[${sA}+2]);${L.R}[${sA}]=${L.tonum}(${L.R}[${sA}])-${L.R}[${sA}+2];${L.pc}=${sB};`;
      case 'FORLOOP':
        return `${L.t1}=${L.R}[${sA}+2];${L.t2}=${L.R}[${sA}]+${L.t1};${L.R}[${sA}]=${L.t2};if(${L.t1}>=0 and ${L.t2}<=${L.R}[${sA}+1])or(${L.t1}<0 and ${L.t2}>=${L.R}[${sA}+1])then ${L.R}[${sA}+3]=${L.t2};${L.pc}=${sB};end;`;
      case 'FORGPREP':
        return `if ${L.type}(${L.R}[${sA}])==${L.type}(${L.R})then ${L.t1}=${L.getmt}(${L.R}[${sA}]);if ${L.type}(${L.t1})==${L.type}(${L.R})and ${L.t1}.__iter then ${L.R}[${sA}],${L.R}[${sA}+1],${L.R}[${sA}+2]=${L.t1}.__iter(${L.R}[${sA}]);elseif not(${L.type}(${L.t1})==${L.type}(${L.R})and ${L.t1}.__call)then ${L.R}[${sA}+1]=${L.R}[${sA}];${L.R}[${sA}]=${L.next};${L.R}[${sA}+2]=nil;end;end;${L.pc}=${sB};`;
      case 'FORGLOOP':
        return `${L.t1}=${L.tpack}(${L.R}[${sA}](${L.R}[${sA}+1],${L.R}[${sA}+2]));if ${L.t1}[1]~=nil then ${L.R}[${sA}+2]=${L.t1}[1];for ${L.i}=1,${sC} do ${L.R}[${sA}+2+${L.i}]=${L.t1}[${L.i}];end;${L.pc}=${sB};end;`;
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
        return `if ${L.op}<=${pivot} then ${left}else ${right}end;`;
      }
      return `if ${L.op}>${pivot} then ${right}else ${left}end;`;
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
        ? `if ${L.op}<${pivot} then ${lowTree}else ${highTree}end;`
        : `if ${L.op}>=${pivot} then ${highTree}else ${lowTree}end;`;
    }
    return buildSubtree(0, sortedSlots.length - 1);
  }

  const bankLoopLua =
    shuffleArray(buildLayout.vmBanks)
      .map((bank, idx) => {
        const opCol = cCols[bank.colPerm[0]];
        const p0Col = cCols[bank.colPerm[1]];
        const p1Col = cCols[bank.colPerm[2]];
        const p2Col = cCols[bank.colPerm[3]];
        const tree = buildBankDispatchTree(bank);
        const kw = idx === 0 ? 'if' : 'elseif';
        return `${kw} ${L.vm}==${bank.stateId} then while true do ${L.op}=${opCol}[${L.pc}];if ${L.op}==nil then return;end;${L.A}=${p0Col}[${L.pc}];${L.B}=${p1Col}[${L.pc}];${L.C}=${p2Col}[${L.pc}];${L.pc}=${L.pc}+1;${tree}end;`;
      })
      .join('') + 'else return;end;';

  const wrapProtoFnLua = [
    `function(${L.T},${L.proto},${L.upvals})`,
    `local ${L.bxor},${L.band},${L.rshift},${L.lshift},${L.tunpack},${L.tpack},${L.tcreate},${L.mfloor},${L.tonum},${L.tostr},${L.type},${L.getmt},${L.next},${L.env},${L.wrapFn},${L.decStrFn},${L.M}=${L.T}[${K.bxor}],${L.T}[${K.band}],${L.T}[${K.rshift}],${L.T}[${K.lshift}],${L.T}[${K.tunpack}],${L.T}[${K.tpack}],${L.T}[${K.tcreate}],${L.T}[${K.mfloor}],${L.T}[${K.tonum}],${L.T}[${K.tostr}],${L.T}[${K.type}],${L.T}[${K.getmt}],${L.T}[${K.next}],${L.T}[${K.env}],${L.T}[${K.wrapProto}],${L.T}[${K.decStr}],${L.T}.${F.M};`,
    `local ${L.K},${L.KS},${L.pKey},${L.c0},${L.c1},${L.c2},${L.c3},${L.protos},${L.numParams},${L.isVararg},${L.maxReg},${L.entryVm}=${L.proto}[${S.K}],${L.proto}[${S.KS}],${L.proto}[${S.pKey}],${L.proto}[${S.c0}],${L.proto}[${S.c1}],${L.proto}[${S.c2}],${L.proto}[${S.c3}],${L.proto}[${S.protos}],${L.proto}[${S.numParams}],${L.proto}[${S.isVararg}],${L.proto}[${S.maxReg}],${L.proto}[${S.entryVm}];`,
    `return function(...)`,
    `local ${L.R}=${L.tcreate}(${L.maxReg}+4);`,
    `local ${L.args},${L.varargs};`,
    `local ${L.varargCount},${L.pc},${L.top},${L.vm}=0,1,0,${L.entryVm};`,
    `local ${L.vk}=${L.bxor}(${L.M}[${MS.vKey}],(${L.pKey}*${buildLayout.vkInitMul})%536870912);`,
    `local ${L.op},${L.A},${L.B},${L.C},${L.i},${L.t1},${L.t2},${L.t3},${L.t4};`,
    `if ${L.numParams}>0 or ${L.isVararg}~=0 then `,
    `${L.args}=${L.tpack}(...);`,
    `for ${L.i}=1,${L.numParams} do ${L.R}[${L.i}]=${L.args}[${L.i}];end;`,
    `if ${L.isVararg}~=0 then `,
    `${L.varargCount}=${L.args}.n-${L.numParams};`,
    `if ${L.varargCount}<0 then ${L.varargCount}=0;end;`,
    `${L.varargs}=${L.tcreate}(${L.varargCount});`,
    `for ${L.i}=1,${L.varargCount} do ${L.varargs}[${L.i}]=${L.args}[${L.numParams}+${L.i}];end;`,
    `end;end;`,
    `while true do ${bankLoopLua}end;`,
    `end;end`,
  ].join('');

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
    .map((ch) => ch.charCodeAt(0) ^ buildLayout.alphaXorKey)
    .join(',')}}`;
  const rc4KeyEncLua = `{${buildLayout.rc4Key
    .map((b) => (b & 0xff) ^ buildLayout.rc4KeyXor)
    .join(',')}}`;
  const { tags } = buildLayout;

  // 13 real CFF states + decoy states
  const decoyCffCount = profile.decoyCffStates ?? 3;
  const totalStates = 13 + decoyCffCount;
  const uniqueStates = [];
  while (uniqueStates.length < totalStates) {
    const candidate = crypto.randomInt(11, 189);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_REASSEMBLE,
    ST_B85MAP,
    ST_DECODE_B85,
    ST_BUILD_SBOX,
    ST_RC4_KSA,
    ST_DECRYPT,
    ST_ARX_LOOP,
    ST_ARX_FIN,
    ST_PROBE_C,
    ST_DESERIALIZE,
    ST_FINAL_KEYS,
    ST_CLEANUP,
    ST_DONE,
    ...DECOY_STATES
  ] = uniqueStates;

  function makeCffCases() {
    const lp = createShortIdentPool(false);
    const T = lp(), st = lp(), M = lp();
    const c1 = lp(), c2 = lp(), c3 = lp(), c4 = lp(), c5 = lp(), c6 = lp(), cI = lp(), cJ = lp();

    const reassembleMacroLine = hasMacro
      ? `${M}[${MS.payload}]=${T}[${K.sgsub}](${T}[${K.tconcat}](${c3}),${T}.${F.macroPat},${T}.${F.macroDict});`
      : `${M}[${MS.payload}]=${T}[${K.tconcat}](${c3});`;

    const cClosureProbeLua =
      options.antiTamper !== false
        ? [
            `${c3}=${M}[${MS.schar}];${M}[${MS.schar}]=nil;`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${T}[${K.probeSig}](${T},${T}[${K.bxor}],${c3}));`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${T}[${K.probeSig}](${T},${T}[${K.breadu8}],${c3}));`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${T}[${K.probeSig}](${T},${T}[${K.sbyte}],${c3}));`,
          ].join('')
        : [
            `${M}[${MS.schar}]=nil;`,
            `${c3}=${T}[${K.bxor}](${sigEnc},${sigMask});`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${c3});`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${c3});`,
            `${c2}=${T}[${K.mixWord}](${T},${c2},${c3});`,
          ].join('');

    const realCases = [
      {
        id: ST_REASSEMBLE,
        body: `${c1}=${T}.${F.chunks};${c2}=${T}.${F.order};${c3}=${T}[${K.tcreate}](#${c2});for ${cI}=1,#${c2} do ${c3}[${cI}]=${c1}[${c2}[${cI}]];end;${reassembleMacroLine}${T}[${K.tclear}](${c1});${T}[${K.tclear}](${c2});${T}[${K.tclear}](${c3});${T}.${F.chunks}=nil;${T}.${F.order}=nil;return ${ST_B85MAP};`,
      },
      {
        id: ST_B85MAP,
        body: `${c1}=${T}.${F.alpha};${c2}=${T}[${K.tcreate}](256);for ${cI}=1,85 do ${c2}[${T}[${K.bxor}](${c1}[${cI}],${buildLayout.alphaXorKey})]=${cI}-1;end;${T}[${K.tclear}](${c1});${T}.${F.alpha}=nil;${M}[${MS.b85map}]=${c2};return ${ST_DECODE_B85};`,
      },
      {
        id: ST_DECODE_B85,
        body: `${c1},${c2}=${T}[${K.decodeB85}](${T},${M}[${MS.payload}],${M}[${MS.b85map}]);${M}[${MS.bytes}]=${c1};${M}[${MS.rawlen}]=${c2};${M}[${MS.payload}]=nil;${T}[${K.tclear}](${M}[${MS.b85map}]);return ${ST_BUILD_SBOX};`,
      },
      {
        id: ST_BUILD_SBOX,
        body: `${c1}=${T}[${K.tcreate}](256);for ${cI}=0,255 do ${c1}[${cI}]=${cI};end;${c2}=${buildLayout.sboxSeed};for ${cI}=255,1,-1 do ${c2}=(${c2}*${buildLayout.sboxMul}+${buildLayout.sboxInc})%4294967296;${cJ}=${c2}%(${cI}+1);${c1}[${cI}],${c1}[${cJ}]=${c1}[${cJ}],${c1}[${cI}];end;${c3}=${T}[${K.tcreate}](256);for ${cI}=0,255 do ${c3}[${c1}[${cI}]]=${cI};end;${M}[${MS.sbox}]=${c1};${M}[${MS.invSbox}]=${c3};return ${ST_RC4_KSA};`,
      },
      {
        id: ST_RC4_KSA,
        body: `${c1}=${T}.${F.rc4k};${c2}=${T}[${K.tcreate}](256);for ${cI}=0,255 do ${c2}[${cI}]=${cI};end;${cJ}=0;for ${cI}=0,255 do ${cJ}=(${cJ}+${c2}[${cI}]+${T}[${K.bxor}](${c1}[(${cI}%#${c1})+1],${buildLayout.rc4KeyXor}))%256;${c2}[${cI}],${c2}[${cJ}]=${c2}[${cJ}],${c2}[${cI}];end;${M}[${MS.rc4}]=${c2};${T}[${K.tclear}](${c1});${T}.${F.rc4k}=nil;return ${ST_DECRYPT};`,
      },
      {
        id: ST_DECRYPT,
        body: `${c1}=${M}[${MS.bytes}];${c2}=${M}[${MS.rc4}];${c3}=${M}[${MS.invSbox}];${cI}=0;${cJ}=0;${c4}=${buildLayout.iv};for ${c5}=0,${M}[${MS.rawlen}]-1 do ${cI}=(${cI}+1)%256;${cJ}=(${cJ}+${c2}[${cI}])%256;${c2}[${cI}],${c2}[${cJ}]=${c2}[${cJ}],${c2}[${cI}];${c6}=${T}[${K.breadu8}](${c1},${c5});${T}[${K.bwriteu8}](${c1},${c5},${c3}[${T}[${K.bxor}](${c6},${c2}[(${c2}[${cI}]+${c2}[${cJ}])%256],${buildLayout.xorKey},${c4},(${c5}*${buildLayout.stepMul})%256)]);${c4}=${c6};end;return ${ST_ARX_LOOP};`,
      },
      {
        id: ST_ARX_LOOP,
        body: `${c1}=${M}[${MS.bytes}];${c2}=${buildLayout.arxSeed};for ${cI}=0,${M}[${MS.rawlen}]-1 do ${cJ}=(${T}[${K.breadu8}](${c1},${cI})+((${cI}*13)%256))%256;${c2}=${T}[${K.bxor}](${c2},${cJ});${c2}=(${c2}*${buildLayout.arxMul})%4294967296;${c2}=(${c2}+${buildLayout.arxAdd})%4294967296;${c2}=${T}[${K.lrotate}](${c2},${buildLayout.arxRot1});end;${M}[${MS.hash}]=${c2};return ${ST_ARX_FIN};`,
      },
      {
        id: ST_ARX_FIN,
        body: `${c2}=${M}[${MS.hash}];${c2}=${T}[${K.bxor}](${c2},${T}[${K.rshift}](${c2},${buildLayout.arxShift2}));${c2}=(${c2}*${buildLayout.arxMul})%4294967296;${c2}=${T}[${K.bxor}](${c2},${buildLayout.arxFinalWord});if ${c2}==0 then ${c2}=${buildLayout.arxFallback};end;${M}[${MS.schar}]=${T}[${K.schar}](${T}[${K.bxor}](${T}[${K.band}](${c2},255),${buildLayout.arxSMask}));${c2}=${T}[${K.mixWord}](${T},${c2},${T}[${K.bxor}](${buildLayout.hookA},${buildLayout.hookB}));${c2}=${T}[${K.mixWord}](${T},${c2},${T}[${K.sbyte}](${T}[${K.schar}](${buildLayout.charProbe})));${M}[${MS.hash}]=${c2};return ${ST_PROBE_C};`,
      },
      {
        id: ST_PROBE_C,
        body: `${c2}=${M}[${MS.hash}];${cClosureProbeLua}${c2}=${T}[${K.bxor}](${c2},${buildLayout.hookToken});${M}[${MS.hash}]=${c2};${M}[${MS.dispMask}]=${T}[${K.bxor}](${buildLayout.storedDispMask},${T}[${K.band}](${c2},255));${M}[${MS.argKey}]=${T}[${K.bxor}](${buildLayout.storedArgKey},${T}[${K.band}](${T}[${K.rshift}](${c2},8),255));${M}[${MS.pos}]=0;${M}[${MS.pmix}]=${buildLayout.protoMixSeed};return ${ST_DESERIALIZE};`,
      },
      {
        id: ST_DESERIALIZE,
        body: `${M}[${MS.main}]=${T}[${K.readProto}](${T});return ${ST_FINAL_KEYS};`,
      },
      {
        id: ST_FINAL_KEYS,
        body: `${c2}=${T}[${K.bxor}](${M}[${MS.hash}],${M}[${MS.pmix}]);${M}[${MS.strKey}]=${T}[${K.bxor}](${buildLayout.storedStrKey},${T}[${K.band}](${T}[${K.rshift}](${c2},16),255));${M}[${MS.vKey}]=${T}[${K.band}](${T}[${K.bxor}](${buildLayout.storedVKey},${c2}),536870911);${M}[${MS.hash}]=nil;${M}[${MS.pmix}]=nil;return ${ST_CLEANUP};`,
      },
      {
        id: ST_CLEANUP,
        body: `${T}[${K.bfill}](${M}[${MS.bytes}],0,0);${M}[${MS.bytes}]=nil;${T}[${K.tclear}](${M}[${MS.sbox}]);${T}[${K.tclear}](${M}[${MS.invSbox}]);${T}[${K.tclear}](${M}[${MS.rc4}]);${hasMacro ? `${T}.${F.macroDict}=nil;` : ''}return ${ST_DONE};`,
      },
    ];

    const decoyTemplates = [
      (nextSt) => `${c2}=${crypto.randomInt(17, 241)};for ${cI}=1,16 do ${c2}=${T}[${K.bxor}](${c2},${cI});end;return ${nextSt};`,
      (nextSt) => `${c3}=${T}[${K.tcreate}](16);for ${cI}=1,16 do ${c3}[${cI}]=(${cI}*${crypto.randomInt(3, 97)})%256;end;${T}[${K.tclear}](${c3});return ${nextSt};`,
      (nextSt) => `${c4}=${T}[${K.bxor}](${M}[${MS.dispMask}] or 0,${crypto.randomInt(11, 250)});${M}[${MS.pos}]=${c4}%32;return ${nextSt};`,
    ];

    const decoyCases = DECOY_STATES.map((stId, idx) => ({
      id: stId,
      body: decoyTemplates[idx % decoyTemplates.length](ST_DONE),
    }));

    return {
      vars: { T, st, M, c1, c2, c3, c4, c5, c6, cI, cJ },
      allSorted: [...realCases, ...decoyCases].sort((a, b) => a.id - b.id),
    };
  }

  const cffData = makeCffCases();
  const cffGroups = [];
  const groupSize = 2;
  for (let i = 0; i < cffData.allSorted.length; i += groupSize) {
    const slice = cffData.allSorted.slice(i, i + groupSize);
    cffGroups.push({
      fnKey: keyName(),
      maxId: slice[slice.length - 1].id,
      cases: shuffleArray(slice),
    });
  }

  const { T: cT, st: cSt, M: cM, c1, c2, c3, c4, c5, c6, cI, cJ } = cffData.vars;
  const outlinedEntries = cffGroups.map((grp) => {
    const inner =
      grp.cases
        .map((c, idx) => `${idx === 0 ? 'if' : 'elseif'} ${cSt}==${c.id} then ${c.body}`)
        .join('') + `else return ${ST_DONE};end;`;
    return `${grp.fnKey}=function(${cT},${cSt})local ${cM}=${cT}.${F.M};local ${c1},${c2},${c3},${c4},${c5},${c6},${cI},${cJ};${inner}end`;
  });

  function buildCffGroupTree(lo, hi, tVar, stVar) {
    if (lo === hi) {
      return `${stVar}=${tVar}:${cffGroups[lo].fnKey}(${stVar});`;
    }
    const mid = Math.floor((lo + hi) / 2);
    const pivot = cffGroups[mid].maxId;
    const left = buildCffGroupTree(lo, mid, tVar, stVar);
    const right = buildCffGroupTree(mid + 1, hi, tVar, stVar);
    return `if ${stVar}<=${pivot} then ${left}else ${right}end;`;
  }

  // Standalone internal helpers with fresh 1-char local pools
  const mixWordLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), h = p(), w = p();
    return `function(${T},${h},${w})${h}=${T}[${K.bxor}](${h},${w});${h}=(${h}*${buildLayout.arxMul})%4294967296;return ${T}[${K.lrotate}](${h},${buildLayout.arxRot1});end`;
  })();

  const probeSigLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), fn = p(), sc = p(), d = p(), s = p(), b1 = p(), b2 = p(), b3 = p();
    return `function(${T},${fn},${sc})local ${d}=${T}[${K.dbgInfo}];if not ${d} then return ${T}[${K.bxor}](${sigEnc},${sigMask});end;local ${s}=${d}(${fn},${sc});if ${T}[${K.type}](${s})~=${T}[${K.type}](${sc})then return 0;end;local ${b1},${b2},${b3}=${T}[${K.sbyte}](${s},1,3);return ${T}[${K.bxor}]((${b1} or 0)*65536+(${b2} or 0)*256+(${b3} or 0),${T}[${K.lshift}](#${s},24));end`;
  })();

  const decodeB85Lua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), s = p(), mp = p(), ln = p(), out = p(), ix = p(), i = p();
    const rm = p(), v = p(), d0 = p(), d1 = p(), d2 = p(), d3 = p();
    return `function(${T},${s},${mp})local ${ln}=#${s};local ${out}=${T}[${K.bcreate}](${T}[${K.mfloor}](${ln}*4/5)+4);local ${ix},${i}=0,1;while ${i}<=${ln} do local ${rm}=${ln}-${i}+1;if ${rm}>=5 then local ${v}=(((${mp}[${T}[${K.sbyte}](${s},${i})]*85+${mp}[${T}[${K.sbyte}](${s},${i}+1)])*85+${mp}[${T}[${K.sbyte}](${s},${i}+2)])*85+${mp}[${T}[${K.sbyte}](${s},${i}+3)])*85+${mp}[${T}[${K.sbyte}](${s},${i}+4)];${T}[${K.bwriteu8}](${out},${ix},${T}[${K.band}](${T}[${K.rshift}](${v},24),255));${T}[${K.bwriteu8}](${out},${ix}+1,${T}[${K.band}](${T}[${K.rshift}](${v},16),255));${T}[${K.bwriteu8}](${out},${ix}+2,${T}[${K.band}](${T}[${K.rshift}](${v},8),255));${T}[${K.bwriteu8}](${out},${ix}+3,${T}[${K.band}](${v},255));${ix}=${ix}+4;${i}=${i}+5;elseif ${rm}>=2 then local ${d0}=${mp}[${T}[${K.sbyte}](${s},${i})];local ${d1}=${mp}[${T}[${K.sbyte}](${s},${i}+1)];local ${d2}=(${rm}>=3) and ${mp}[${T}[${K.sbyte}](${s},${i}+2)] or 84;local ${d3}=(${rm}>=4) and ${mp}[${T}[${K.sbyte}](${s},${i}+3)] or 84;local ${v}=(((${d0}*85+${d1})*85+${d2})*85+${d3})*85+84;${T}[${K.bwriteu8}](${out},${ix},${T}[${K.band}](${T}[${K.rshift}](${v},24),255));${ix}=${ix}+1;if ${rm}>=3 then ${T}[${K.bwriteu8}](${out},${ix},${T}[${K.band}](${T}[${K.rshift}](${v},16),255));${ix}=${ix}+1;if ${rm}>=4 then ${T}[${K.bwriteu8}](${out},${ix},${T}[${K.band}](${T}[${K.rshift}](${v},8),255));${ix}=${ix}+1;end;end;break;else break;end;end;return ${out},${ix};end`;
  })();

  const readByteLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), m = p(), pos = p();
    return `function(${T})local ${m}=${T}.${F.M};local ${pos}=${m}[${MS.pos}];${m}[${MS.pos}]=${pos}+1;return ${T}[${K.breadu8}](${m}[${MS.bytes}],${pos});end`;
  })();

  const readVarUintLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), res = p(), mul = p(), b = p();
    return `function(${T})local ${res},${mul},${b}=0,1,0;repeat ${b}=${T}[${K.readByte}](${T});${res}=${res}+(${b}%128)*${mul};${mul}=${mul}*128;until ${b}<128;return ${res};end`;
  })();

  const readVarIntLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), n = p();
    return `function(${T})local ${n}=${T}[${K.readVarUint}](${T});if ${n}%2==0 then return ${n}/2;end;return -(${n}+1)/2;end`;
  })();

  const readF64Lua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), m = p(), pos = p();
    return `function(${T})local ${m}=${T}.${F.M};local ${pos}=${m}[${MS.pos}];${m}[${MS.pos}]=${pos}+8;return ${T}[${K.breadf64}](${m}[${MS.bytes}],${pos});end`;
  })();

  // vk-bound lazy string decryptor (requires live post-prologue vk)
  const decStrLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), kTbl = p(), ksTbl = p(), pk = p(), vk = p(), idx = p();
    const raw = p(), n = p(), buf = p(), v0 = p(), v1 = p(), v2 = p();
    const base = p(), step = p(), j = p(), res = p();
    return `function(${T},${kTbl},${ksTbl},${pk},${vk},${idx})local ${raw}=${ksTbl}[${idx}];if ${raw} then local ${n}=#${raw};local ${buf}=${T}[${K.tcreate}](${n});local ${v0}=${T}[${K.band}](${vk},255);local ${v1}=${T}[${K.band}](${T}[${K.rshift}](${vk},8),255);local ${v2}=${T}[${K.band}](${T}[${K.rshift}](${vk},16),255);local ${base}=${T}.${F.M}[${MS.strKey}]+${pk}+${v0}+${idx}*${buildLayout.strIdxStep};local ${step}=${buildLayout.strPosStep}+${v1};for ${j}=1,${n} do ${buf}[${j}]=${T}[${K.schar}](${T}[${K.bxor}](${raw}[${j}],${T}[${K.bxor}]((${base}+(${j}-1)*${step})%256,${v2})));end;local ${res}=${T}[${K.tconcat}](${buf});${kTbl}[${idx}]=${res};${ksTbl}[${idx}]=nil;${T}[${K.tclear}](${raw});return ${res};end;return ${kTbl}[${idx}];end`;
  })();

  const readProtoLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), out = p(), dm = p(), ak = p(), pk = p();
    const kT = p(), ksT = p(), c0 = p(), c1 = p(), c2 = p(), c3 = p(), uv = p(), pr = p();
    const n = p(), i = p(), tg = p(), ln = p(), bf = p(), j = p(), ro = p();
    const { colOff } = buildLayout;

    const headerPart = buildLayout.headerOrder
      .map((field) => {
        if (field === 'numParams') return `${out}[${S.numParams}]=${T}[${K.readVarUint}](${T});`;
        if (field === 'isVararg') return `${out}[${S.isVararg}]=${T}[${K.readByte}](${T});`;
        if (field === 'maxReg') return `${out}[${S.maxReg}]=${T}[${K.readVarUint}](${T});`;
        if (field === 'protoKey') return `${pk}=${T}[${K.bxor}](${T}[${K.readByte}](${T}),${dm});${out}[${S.pKey}]=${pk};`;
        if (field === 'entryVm') return `${out}[${S.entryVm}]=${T}[${K.bxor}](${T}[${K.readVarUint}](${T}),${dm});`;
        throw new Error(`Unknown headerOrder field: ${field}`);
      })
      .join('');

    const sectionPart = buildLayout.sectionOrder
      .map((sec) => {
        if (sec === 'consts') {
          return `${n}=${T}[${K.readVarUint}](${T});${kT}=${T}[${K.tcreate}](${n});${ksT}={};for ${i}=1,${n} do ${tg}=${T}[${K.readByte}](${T});if ${tg}==${tags.nil} then ${kT}[${i}]=nil;elseif ${tg}==${tags.true} then ${kT}[${i}]=true;elseif ${tg}==${tags.false} then ${kT}[${i}]=false;elseif ${tg}==${tags.num} then ${kT}[${i}]=${T}[${K.readF64}](${T});elseif ${tg}==${tags.str} then ${ln}=${T}[${K.readVarUint}](${T});${bf}=${T}[${K.tcreate}](${ln});for ${j}=1,${ln} do ${bf}[${j}]=${T}[${K.readByte}](${T});end;${ksT}[${i}]=${bf};end;end;${out}[${S.K}]=${kT};${out}[${S.KS}]=${ksT};`;
        }
        if (sec === 'code') {
          return `${n}=${T}[${K.readVarUint}](${T});${c0},${c1},${c2},${c3}=${T}[${K.tcreate}](${n}),${T}[${K.tcreate}](${n}),${T}[${K.tcreate}](${n}),${T}[${K.tcreate}](${n});for ${i}=1,${n} do ${ro}=(${i}*${buildLayout.argStep}+${pk})%127;${c0}[${i}]=${T}[${K.readVarInt}](${T})${signedSub(colOff[0])}-${ak}-${ro};${c1}[${i}]=${T}[${K.readVarInt}](${T})${signedSub(colOff[1])}+${ak}+${ro};${c2}[${i}]=${T}[${K.readVarInt}](${T})${signedSub(colOff[2])}-${ak}-((${ro}*3)%97);${c3}[${i}]=${T}[${K.readVarInt}](${T})${signedSub(colOff[3])}+${ak}+((${ro}*5)%89);end;${out}[${S.c0}]=${c0};${out}[${S.c1}]=${c1};${out}[${S.c2}]=${c2};${out}[${S.c3}]=${c3};`;
        }
        if (sec === 'upvalues') {
          return `${n}=${T}[${K.readVarUint}](${T});${uv}=${T}[${K.tcreate}](${n});for ${i}=1,${n} do ${uv}[${i}]={${T}[${K.readByte}](${T}),${T}[${K.readVarUint}](${T})};end;${out}[${S.uv}]=${uv};`;
        }
        if (sec === 'protos') {
          return `${n}=${T}[${K.readVarUint}](${T});${pr}=${T}[${K.tcreate}](${n});for ${i}=1,${n} do ${pr}[${i}]=${T}[${K.readProto}](${T});end;${out}[${S.protos}]=${pr};`;
        }
        throw new Error(`Unknown sectionOrder section: ${sec}`);
      })
      .join('');

    const foldPart = `${n}=(${pk}*65537+#${out}[${S.c0}]*257+${out}[${S.maxReg}]*17+${out}[${S.numParams}])%4294967296;${i}=${T}[${K.bxor}](${T}.${F.M}[${MS.pmix}],${n});${T}.${F.M}[${MS.pmix}]=(${i}*${buildLayout.protoMixMul})%4294967296;`;

    return `function(${T})local ${out}=${T}[${K.tcreate}](13);local ${dm},${ak},${pk}=${T}.${F.M}[${MS.dispMask}],${T}.${F.M}[${MS.argKey}],0;local ${kT},${ksT},${c0},${c1},${c2},${c3},${uv},${pr},${n},${i},${tg},${ln},${bf},${j},${ro};${headerPart}${sectionPart}${foldPart}return ${out};end`;
  })();

  const errorTag =
    typeof options.errorTag === 'string' && options.errorTag.trim()
      ? options.errorTag.trim()
      : DEFAULT_ERROR_TAG;

  const errHandlerLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), msg = p();
    return `function(${T},${msg})if ${T}[${K.type}](${msg})==${T}[${K.type}]("")then ${msg}=${T}[${K.sgsub}](${msg},"^.-:%d+:%s*","[${errorTag}]: ");end;${T}[${K.error}](${msg},0);end`;
  })();

  const entryMethodLua = (() => {
    const p = createShortIdentPool(false);
    const T = p(), st = p(), fn = p(), res = p();
    const dispatch = buildCffGroupTree(0, cffGroups.length - 1, T, st);
    const runner =
      options.errorMasking !== false
        ? `local ${fn}=${T}[${K.wrapProto}](${T},${T}.${F.M}[${MS.main}],{});return function(...)local ${res}=${T}[${K.tpack}](${T}[${K.pcall}](${fn},...));if ${res}[1] then return ${T}[${K.tunpack}](${res},2,${res}.n);end;${T}[${K.errHandler}](${T},${res}[2]);end;`
        : `return ${T}[${K.wrapProto}](${T},${T}.${F.M}[${MS.main}],{});`;
    return `${F.entry}=function(${T})local ${st}=${ST_REASSEMBLE};while ${st}~=${ST_DONE} do ${dispatch}end;${runner}end`;
  })();

  // Decoy Luau standard library APIs
  const decoyApiPool = [
    'bit32.bor', 'bit32.bnot', 'bit32.rrotate', 'bit32.countlz', 'bit32.countrz',
    'buffer.fromstring', 'buffer.tostring', 'buffer.len', 'buffer.copy',
    'buffer.readu16', 'buffer.writeu16', 'buffer.readi16', 'buffer.writei16',
    'buffer.readu32', 'buffer.writeu32', 'buffer.readi32', 'buffer.writei32',
    'buffer.readf32', 'buffer.writef32', 'buffer.readstring', 'buffer.writestring',
    'table.move', 'table.insert', 'string.sub', 'string.match', 'string.find',
    'string.format', 'string.rep', 'coroutine.create', 'coroutine.resume',
    'coroutine.yield', 'coroutine.status', 'coroutine.wrap', 'coroutine.isyieldable',
    'coroutine.running', 'coroutine.close', 'pairs', 'ipairs', 'xpcall',
    'assert', 'select', 'rawget', 'rawset',
  ];
  const decoyApiEntries = shuffleArray(decoyApiPool)
    .slice(0, 32)
    .map((expr) => `[${nextNumKey()}]=${expr}`);

  const tableEntries = [
    `[${K.bxor}]=bit32.bxor`,
    `[${K.band}]=bit32.band`,
    `[${K.rshift}]=bit32.rshift`,
    `[${K.lshift}]=bit32.lshift`,
    `[${K.lrotate}]=bit32.lrotate`,
    `[${K.bcreate}]=buffer.create`,
    `[${K.breadu8}]=buffer.readu8`,
    `[${K.bwriteu8}]=buffer.writeu8`,
    `[${K.breadf64}]=buffer.readf64`,
    `[${K.bfill}]=buffer.fill`,
    `[${K.tunpack}]=table.unpack`,
    `[${K.tpack}]=table.pack`,
    `[${K.tcreate}]=table.create`,
    `[${K.tclear}]=table.clear`,
    `[${K.tconcat}]=table.concat`,
    `[${K.mfloor}]=math.floor`,
    `[${K.schar}]=string.char`,
    `[${K.sbyte}]=string.byte`,
    `[${K.sgsub}]=string.gsub`,
    `[${K.tonum}]=tonumber`,
    `[${K.tostr}]=tostring`,
    `[${K.type}]=type`,
    `[${K.getmt}]=getmetatable`,
    `[${K.setmt}]=setmetatable`,
    `[${K.next}]=next`,
    `[${K.pcall}]=pcall`,
    `[${K.error}]=error`,
    `[${K.dbgInfo}]=(debug and debug.info)`,
    `[${K.env}]=((getfenv and getfenv()) or _G)`,
    `[${K.wrapProto}]=${wrapProtoFnLua}`,
    `[${K.decodeB85}]=${decodeB85Lua}`,
    `[${K.readByte}]=${readByteLua}`,
    `[${K.readVarUint}]=${readVarUintLua}`,
    `[${K.readVarInt}]=${readVarIntLua}`,
    `[${K.readF64}]=${readF64Lua}`,
    `[${K.decStr}]=${decStrLua}`,
    `[${K.readProto}]=${readProtoLua}`,
    `[${K.errHandler}]=${errHandlerLua}`,
    `[${K.mixWord}]=${mixWordLua}`,
    `[${K.probeSig}]=${probeSigLua}`,
    ...decoyApiEntries,
    ...outlinedEntries,
    entryMethodLua,
    `${F.M}={}`,
    `${F.chunks}=${chunksLua}`,
    `${F.order}=${orderLua}`,
    `${F.alpha}=${alphaEncLua}`,
    `${F.rc4k}=${rc4KeyEncLua}`,
    `${F.decoy1}={}`,
    `${F.decoy2}={}`,
    `${F.decoy3}={${crypto.randomInt(1000, 99999)},${crypto.randomInt(100000, 0x7fffffff)},${crypto.randomInt(100000, 0x7fffffff)}}`,
  ];

  if (hasMacro) {
    tableEntries.push(`${F.macroDict}=${macroDictLua}`);
    tableEntries.push(`${F.macroPat}="${macroPatternStr}"`);
  }

  const shuffledEntries = shuffleArray(tableEntries);
  const body = options.minify
    ? `return setmetatable({${shuffledEntries.join(',')}},{}):${F.entry}()(...);`
    : `return setmetatable({\n  ${shuffledEntries.join(',\n  ')}\n}, {}):${F.entry}()(...);`;

  const watermark =
    options.watermark !== undefined
      ? options.watermark
      : options.banner !== undefined
        ? options.banner
        : DEFAULT_WATERMARK;

  return watermark ? `${watermark}\n\n${body}` : body;
}
