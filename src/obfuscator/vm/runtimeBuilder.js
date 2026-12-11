import crypto from 'node:crypto';

const DEFAULT_WATERMARK = '-- This file was protected using LuauShield Obfuscator v3.2';
const DEFAULT_ERROR_TAG = 'LSH';

// Expected Luau debug.info(cFn, "s") signature for "[C]" (bytes 91, 67, 93 + length 3 << 24)
const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;

// Short visually-confusable homoglyph identifiers intentionally shadowed across every scope
const HOMOGLYPH_LOCALS = Object.freeze([
  'lI', 'Il', 'l1', 'I1', 'll', 'II', '_l', '_I', 'l_', 'I_',
  'O0', 'OO', '_O', 'O_', 'lO', 'Ol', 'IO', 'OI', 'l0', 'I0', 'O1',
  'lI1', 'Il1', 'l1I', 'I1l', 'll1', 'II1', 'lIl', 'IlI', 'l_I', 'I_l',
  'l1l', 'I1I', 'llI', 'IIl', '_lI', '_Il', 'lI_', 'Il_', 'l1_', 'I1_',
  'll_', 'II_', 'O0O', 'OO0', 'O00', 'O_0', 'O_O', '_O0', 'O0_', 'OO_',
  'lO0', 'IO0', 'Ol1', 'OI1', 'O1l', 'O1I', 'l0O', 'I0O', 'l0l', 'I0I',
  'O0l', 'O0I', 'lOI', 'IOl', 'OlI', 'OIl', 'l1O', 'I1O', 'l_1', 'I_1',
]);

// Precomputed lookup tables for fast Luau binary string escaping
const ASCII_CHARS = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i));
const HEX_ESC_LO = Array.from({ length: 256 }, (_, i) => `\\x${i.toString(16).padStart(2, '0')}`);
const HEX_ESC_HI = Array.from({ length: 256 }, (_, i) => `\\x${i.toString(16).toUpperCase().padStart(2, '0')}`);
const DEC_ESC = Array.from({ length: 256 }, (_, i) => `\\${String(i).padStart(3, '0')}`);

function createFastRng() {
  const seed = crypto.randomBytes(16);
  let a = seed.readUInt32LE(0);
  let b = seed.readUInt32LE(4);
  let c = seed.readUInt32LE(8);
  let d = seed.readUInt32LE(12);

  function nextU32() {
    a |= 0;
    b |= 0;
    c |= 0;
    d |= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return t >>> 0;
  }

  for (let i = 0; i < 12; i++) nextU32();

  return {
    next: nextU32,
    int(min, max) {
      if (max <= min) return min;
      return min + (nextU32() % (max - min));
    },
  };
}

function shuffleArray(arr, rng) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = rng.int(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function createHomoglyphPool(rng) {
  const pool = shuffleArray(HOMOGLYPH_LOCALS, rng);
  let cursor = 0;
  return function nextId() {
    if (cursor < pool.length) return pool[cursor++];
    return `lI${cursor++}O`;
  };
}

/**
 * Formats integer constants into Luau mixed-radix literals (0x/0X hex, 0b/0B binary,
 * underscored decimal) with underscores strictly between digits.
 */
function fmtNum(n, rng) {
  if (!Number.isInteger(n)) return String(n);
  if (n < 0) return `-${fmtNum(-n, rng)}`;
  if (n === 0) {
    const pick = rng.int(0, 4);
    if (pick === 0) return '0x0';
    if (pick === 1) return '0b0';
    if (pick === 2) return '0X0_0';
    return '0';
  }
  const mode = n <= 4095 ? rng.int(0, 4) : rng.int(0, 3);
  if (mode === 0) {
    const prefix = rng.int(0, 2) === 0 ? '0x' : '0X';
    let hex = n.toString(16);
    if (rng.int(0, 2) === 0) hex = hex.toUpperCase();
    if (hex.length >= 2 && rng.int(0, 3) !== 0) {
      const cut = rng.int(1, hex.length);
      hex = `${hex.slice(0, cut)}_${hex.slice(cut)}`;
    }
    return prefix + hex;
  }
  if (mode === 1) {
    const dec = String(n);
    if (dec.length >= 2) {
      const cut = rng.int(1, dec.length);
      return `${dec.slice(0, cut)}_${dec.slice(cut)}`;
    }
    return `0x${n.toString(16)}`;
  }
  if (mode === 2) {
    const prefix = rng.int(0, 2) === 0 ? '0X' : '0x';
    let hex = n.toString(16).toUpperCase();
    if (hex.length >= 4) {
      const c1 = rng.int(1, Math.floor(hex.length / 2) + 1);
      const c2 = rng.int(c1 + 1, hex.length);
      hex = `${hex.slice(0, c1)}_${hex.slice(c1, c2)}_${hex.slice(c2)}`;
    }
    return prefix + hex;
  }
  const prefix = rng.int(0, 2) === 0 ? '0b' : '0B';
  let bin = n.toString(2);
  if (bin.length >= 3) {
    const cut = rng.int(1, bin.length);
    bin = `${bin.slice(0, cut)}_${bin.slice(cut)}`;
  }
  return prefix + bin;
}

/**
 * Encodes raw bytes (0..255) into a 100% pure-ASCII, parse-safe Luau double-quoted string.
 * Fixed-width \xHH (2 hex digits) and \DDD (3 dec digits) prevent digit-merging bugs.
 */
function encodeLuauBinaryString(buf, start, end, rng) {
  const len = end - start;
  const parts = new Array(len);
  for (let i = start, p = 0; i < end; i++, p++) {
    const b = buf[i];
    if (b === 9) parts[p] = '\\t';
    else if (b === 10) parts[p] = '\\n';
    else if (b === 13) parts[p] = '\\r';
    else if (b === 34) parts[p] = '\\"';
    else if (b === 92) parts[p] = '\\\\';
    else if (b >= 32 && b <= 126 && (rng.next() & 7) !== 0) {
      parts[p] = ASCII_CHARS[b];
    } else {
      const r = rng.next() & 3;
      if (r === 0) parts[p] = HEX_ESC_LO[b];
      else if (r === 1) parts[p] = HEX_ESC_HI[b];
      else parts[p] = DEC_ESC[b];
    }
  }
  return `"${parts.join('')}"`;
}

/**
 * Lexer-aware semicolon stripper: removes unnecessary ';' outside string literals
 * while preserving ';' before '(' and inserting minimal spaces between adjacent word tokens.
 */
function stripSemicolons(code) {
  const out = [];
  const len = code.length;
  let inStr = false;
  let escaped = false;

  const isWord = (ch) => {
    const c = ch.charCodeAt(0);
    return (
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 95
    );
  };

  for (let i = 0; i < len; i++) {
    const ch = code[i];
    if (inStr) {
      out.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }

    if (ch === '"') {
      inStr = true;
      out.push(ch);
      continue;
    }

    if (ch === ';') {
      let j = i + 1;
      while (j < len && code[j] === ' ') j++;
      const next = j < len ? code[j] : '';
      const prev = out.length > 0 ? out[out.length - 1] : '';

      if (next === '(') {
        out.push(';');
      } else if (j === i + 1 && prev && next && isWord(prev) && isWord(next)) {
        out.push(' ');
      }
      continue;
    }

    out.push(ch);
  }

  return out.join('');
}

/**
 * Builds an encrypted binary manifest of all Luau/Roblox APIs, builtins, hidden strings,
 * and decoy APIs so ZERO global/library names appear in plaintext anywhere in the output.
 */
function buildEncryptedApiManifest(entries, rng) {
  const apiSeed = rng.int(100000, 0x7fffffff);
  const apiMul = 4 * rng.int(25000, 240000) + 1;
  const apiInc = 2 * rng.int(5000, 490000) + 1;
  const apiIv = rng.int(11, 245);

  const tagPool = shuffleArray(Array.from({ length: 240 }, (_, i) => i + 5), rng);
  const tpGlobal = tagPool[0];
  const tpLib = tagPool[1];
  const tpStr = tagPool[2];

  const plain = [];
  const pushStr = (s) => {
    const b = Buffer.from(s, 'utf8');
    plain.push(b.length & 0xff);
    for (let i = 0; i < b.length; i++) plain.push(b[i]);
  };

  for (const item of shuffleArray(entries, rng)) {
    if (item.kind === 'global') {
      plain.push(tpGlobal, item.slot & 0xff);
      pushStr(item.name);
    } else if (item.kind === 'lib') {
      plain.push(tpLib, item.slot & 0xff);
      pushStr(item.lib);
      pushStr(item.fn);
    } else {
      plain.push(tpStr, item.slot & 0xff);
      pushStr(item.value);
    }
  }

  const encBuf = Buffer.allocUnsafe(plain.length);
  let st = apiSeed >>> 0;
  let prev = apiIv & 0xff;
  for (let i = 0; i < plain.length; i++) {
    st = (st * apiMul + apiInc) % 4294967296;
    const kb = (st >>> 16) & 0xff;
    const eb = (plain[i] + kb + prev) & 0xff;
    encBuf[i] = eb;
    prev = eb;
  }

  return {
    manifestLua: encodeLuauBinaryString(encBuf, 0, encBuf.length, rng),
    apiSeed,
    apiMul,
    apiInc,
    apiIv,
    tpGlobal,
    tpLib,
    tpStr,
  };
}

export function buildLuauVmWrapper(encryptedRaw, buildLayout, options = {}) {
  const rng = createFastRng();
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const N = (v) => fmtNum(v, rng);
  const signedSub = (n) => (n >= 0 ? `-${N(n)}` : `+${N(-n)}`);

  // Shuffled 0..255 numeric slots inside the central table T (zero string/dot fields)
  const numPool = shuffleArray(Array.from({ length: 256 }, (_, i) => i), rng);
  let numCursor = 0;
  const nextNumKey = () => numPool[numCursor++];

  const K = {
    // Core Luau stdlib APIs (resolved via encrypted manifest)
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
    bcopy: nextNumKey(),
    blen: nextNumKey(),
    bwritestr: nextNumKey(),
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
    // Builtin Roblox/Luau globals for LOAD_* opcodes (zero plaintext identifiers)
    gGame: nextNumKey(),
    gWs: nextNumKey(),
    gInst: nextNumKey(),
    gV3: nextNumKey(),
    gCf: nextNumKey(),
    gEnum: nextNumKey(),
    gTask: nextNumKey(),
    gMath: nextNumKey(),
    gBit32: nextNumKey(),
    gTbl: nextNumKey(),
    // Hidden runtime strings (zero plaintext __iter / __call / error regex / tag)
    sIter: nextNumKey(),
    sCall: nextNumKey(),
    sErrPat: nextNumKey(),
    sErrTag: nextNumKey(),
    // Internal VM, loader, lazy unpacker & integrity helpers
    entry: nextNumKey(),
    M: nextNumKey(),
    manifest: nextNumKey(),
    wrapProto: nextNumKey(),
    unpackProto: nextNumKey(),
    readByte: nextNumKey(),
    readVarUint: nextNumKey(),
    readVarInt: nextNumKey(),
    readF64: nextNumKey(),
    decStr: nextNumKey(),
    readProto: nextNumKey(),
    errHandler: nextNumKey(),
    mixWord: nextNumKey(),
    probeSig: nextNumKey(),
    decoy1: nextNumKey(),
    decoy2: nextNumKey(),
    decoy3: nextNumKey(),
  };

  // Shuffled loader state slots inside T[K.M] per build (16 slots)
  const mSlotNames = [
    'bytes', 'rawlen', 'invSbox', 'dispMask', 'argKey', 'main',
    'sbox', 'rc4', 'strKey', 'vKey', 'vKey2', 'strSeed',
    'strInvSbox', 'hash', 'pmix', 'schar',
  ];
  const mSlotNums = shuffleArray(mSlotNames.map((_, idx) => idx + 1), rng);
  const MS = {};
  mSlotNames.forEach((name, idx) => {
    MS[name] = mSlotNums[idx];
  });

  const errorTag =
    typeof options.errorTag === 'string' && options.errorTag.trim()
      ? options.errorTag.trim()
      : DEFAULT_ERROR_TAG;

  // Build encrypted API manifest (real APIs + builtins + hidden strings + decoy APIs)
  const manifestSpecs = [
    { kind: 'lib', slot: K.bxor, lib: 'bit32', fn: 'bxor' },
    { kind: 'lib', slot: K.band, lib: 'bit32', fn: 'band' },
    { kind: 'lib', slot: K.rshift, lib: 'bit32', fn: 'rshift' },
    { kind: 'lib', slot: K.lshift, lib: 'bit32', fn: 'lshift' },
    { kind: 'lib', slot: K.lrotate, lib: 'bit32', fn: 'lrotate' },
    { kind: 'lib', slot: K.bcreate, lib: 'buffer', fn: 'create' },
    { kind: 'lib', slot: K.breadu8, lib: 'buffer', fn: 'readu8' },
    { kind: 'lib', slot: K.bwriteu8, lib: 'buffer', fn: 'writeu8' },
    { kind: 'lib', slot: K.breadf64, lib: 'buffer', fn: 'readf64' },
    { kind: 'lib', slot: K.bfill, lib: 'buffer', fn: 'fill' },
    { kind: 'lib', slot: K.bcopy, lib: 'buffer', fn: 'copy' },
    { kind: 'lib', slot: K.blen, lib: 'buffer', fn: 'len' },
    { kind: 'lib', slot: K.bwritestr, lib: 'buffer', fn: 'writestring' },
    { kind: 'lib', slot: K.tunpack, lib: 'table', fn: 'unpack' },
    { kind: 'lib', slot: K.tpack, lib: 'table', fn: 'pack' },
    { kind: 'lib', slot: K.tcreate, lib: 'table', fn: 'create' },
    { kind: 'lib', slot: K.tclear, lib: 'table', fn: 'clear' },
    { kind: 'lib', slot: K.tconcat, lib: 'table', fn: 'concat' },
    { kind: 'lib', slot: K.mfloor, lib: 'math', fn: 'floor' },
    { kind: 'lib', slot: K.schar, lib: 'string', fn: 'char' },
    { kind: 'lib', slot: K.sbyte, lib: 'string', fn: 'byte' },
    { kind: 'lib', slot: K.sgsub, lib: 'string', fn: 'gsub' },
    { kind: 'lib', slot: K.dbgInfo, lib: 'debug', fn: 'info' },
    { kind: 'global', slot: K.tonum, name: 'tonumber' },
    { kind: 'global', slot: K.tostr, name: 'tostring' },
    { kind: 'global', slot: K.type, name: 'type' },
    { kind: 'global', slot: K.getmt, name: 'getmetatable' },
    { kind: 'global', slot: K.setmt, name: 'setmetatable' },
    { kind: 'global', slot: K.next, name: 'next' },
    { kind: 'global', slot: K.pcall, name: 'pcall' },
    { kind: 'global', slot: K.error, name: 'error' },
    { kind: 'global', slot: K.gGame, name: 'game' },
    { kind: 'global', slot: K.gWs, name: 'workspace' },
    { kind: 'global', slot: K.gInst, name: 'Instance' },
    { kind: 'global', slot: K.gV3, name: 'Vector3' },
    { kind: 'global', slot: K.gCf, name: 'CFrame' },
    { kind: 'global', slot: K.gEnum, name: 'Enum' },
    { kind: 'global', slot: K.gTask, name: 'task' },
    { kind: 'global', slot: K.gMath, name: 'math' },
    { kind: 'global', slot: K.gBit32, name: 'bit32' },
    { kind: 'global', slot: K.gTbl, name: 'table' },
    { kind: 'str', slot: K.sIter, value: '__iter' },
    { kind: 'str', slot: K.sCall, value: '__call' },
    { kind: 'str', slot: K.sErrPat, value: '^.-:%d+:%s*' },
    { kind: 'str', slot: K.sErrTag, value: `[${errorTag}]: ` },
  ];

  const decoyApiSpecs = [
    { kind: 'lib', lib: 'bit32', fn: 'bor' },
    { kind: 'lib', lib: 'bit32', fn: 'bnot' },
    { kind: 'lib', lib: 'bit32', fn: 'rrotate' },
    { kind: 'lib', lib: 'bit32', fn: 'countlz' },
    { kind: 'lib', lib: 'bit32', fn: 'countrz' },
    { kind: 'lib', lib: 'buffer', fn: 'fromstring' },
    { kind: 'lib', lib: 'buffer', fn: 'tostring' },
    { kind: 'lib', lib: 'buffer', fn: 'readu16' },
    { kind: 'lib', lib: 'buffer', fn: 'writeu16' },
    { kind: 'lib', lib: 'buffer', fn: 'readu32' },
    { kind: 'lib', lib: 'buffer', fn: 'writeu32' },
    { kind: 'lib', lib: 'buffer', fn: 'readf32' },
    { kind: 'lib', lib: 'buffer', fn: 'writef32' },
    { kind: 'lib', lib: 'buffer', fn: 'readstring' },
    { kind: 'lib', lib: 'table', fn: 'move' },
    { kind: 'lib', lib: 'table', fn: 'insert' },
    { kind: 'lib', lib: 'string', fn: 'match' },
    { kind: 'lib', lib: 'string', fn: 'find' },
    { kind: 'lib', lib: 'string', fn: 'format' },
    { kind: 'lib', lib: 'string', fn: 'rep' },
    { kind: 'lib', lib: 'coroutine', fn: 'create' },
    { kind: 'lib', lib: 'coroutine', fn: 'resume' },
    { kind: 'lib', lib: 'coroutine', fn: 'yield' },
    { kind: 'lib', lib: 'coroutine', fn: 'wrap' },
    { kind: 'global', name: 'pairs' },
    { kind: 'global', name: 'ipairs' },
    { kind: 'global', name: 'xpcall' },
    { kind: 'global', name: 'select' },
    { kind: 'global', name: 'rawget' },
    { kind: 'global', name: 'rawset' },
  ];
  for (const d of shuffleArray(decoyApiSpecs, rng).slice(0, 26)) {
    manifestSpecs.push({ ...d, slot: nextNumKey() });
  }

  const apiMeta = buildEncryptedApiManifest(manifestSpecs, rng);

  // Split raw encrypted binary payload into scattered escaped binary slices (direct buffer load)
  const rawBuf = Buffer.from(encryptedRaw, 'latin1');
  const rawLen = rawBuf.length;
  const sliceCount = rawLen < 16 ? 1 : Math.min(12, Math.max(2, Math.ceil(rawLen / 16384)));
  const sliceSize = Math.ceil(rawLen / sliceCount);
  const payloadSlices = [];
  for (let off = 0; off < rawLen; off += sliceSize) {
    const end = Math.min(rawLen, off + sliceSize);
    payloadSlices.push({
      slot: nextNumKey(),
      off,
      luaStr: encodeLuauBinaryString(rawBuf, off, end, rng),
    });
  }

  // Inject decoy binary strings at shuffled numeric slots inside T
  const decoySliceEntries = [];
  const decoySliceCount = rng.int(2, 5);
  for (let d = 0; d < decoySliceCount; d++) {
    const dLen = rng.int(48, 192);
    const dBuf = crypto.randomBytes(dLen);
    decoySliceEntries.push(`[${N(nextNumKey())}]=${encodeLuauBinaryString(dBuf, 0, dLen, rng)}`);
  }

  // Masked fallback signature for environments without debug.info or antiTamper: false
  const sigMask = rng.int(0x100000, 0x7fffffff);
  const sigEnc = (C_CLOSURE_SIG ^ sigMask) >>> 0;

  // VM closure factory T[K.wrapProto] with homoglyph locals
  const vmId = createHomoglyphPool(rng);
  const L = {
    T: vmId(), proto: vmId(), upvals: vmId(), parentVk: vmId(), lazyRun: vmId(),
    bxor: vmId(), band: vmId(), rshift: vmId(), lshift: vmId(),
    tunpack: vmId(), tpack: vmId(), tcreate: vmId(), mfloor: vmId(),
    tonum: vmId(), tostr: vmId(), type: vmId(), getmt: vmId(),
    next: vmId(), env: vmId(), wrapFn: vmId(), decStrFn: vmId(), M: vmId(),
    K: vmId(), SB: vmId(), sOff: vmId(), sLen: vmId(), sSalt: vmId(), JT: vmId(), pKey: vmId(),
    c0: vmId(), c1: vmId(), c2: vmId(), c3: vmId(),
    protos: vmId(), numParams: vmId(), isVararg: vmId(), maxReg: vmId(), entryVm: vmId(),
    R: vmId(), varargs: vmId(), varargCount: vmId(), args: vmId(),
    pc: vmId(), top: vmId(), vm: vmId(), vk1: vmId(), vk2: vmId(),
    op: vmId(), A: vmId(), B: vmId(), C: vmId(),
    i: vmId(), t1: vmId(), t2: vmId(), t3: vmId(), t4: vmId(),
  };

  const cCols = [L.c0, L.c1, L.c2, L.c3];

  const getK = (idxExpr) =>
    `(${L.K}[${idxExpr}] or ${L.decStrFn}(${L.T},${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.pKey},${L.vk1},${idxExpr}))`;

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
        `${L.R}[${sA}]=${L.bxor}(${L.R}[${sB}] or ${N(0)},${L.R}[${sC}] or ${N(0)});`,
        `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`,
        `if ${sA}<${N(0)} then ${L.pc}=${L.pc}+${N(1)};end;`,
        `${L.R}[${sA}]=(${L.R}[${sB}]==${L.R}[${sC}]);`,
        `${L.R}[${sA}]=(${L.R}[${sB}] or ${N(0)})+(${L.R}[${sC}] or ${N(0)});`,
        `${L.R}[${sA}]=(${L.R}[${sB}] or ${N(0)})-(${L.R}[${sC}] or ${N(0)});`,
        `${L.R}[${sA}]=not ${L.R}[${sB}];`,
        `${L.t1}=${L.K}[${sB}];${L.R}[${sA}]=${L.t1};`,
        `${L.R}[${sA}]={};`,
        `${L.t1}=${L.R}[${sB}];if ${L.t1}==nil then ${L.R}[${sA}]=nil;end;`,
        `${L.R}[${sA}]=${L.band}(${L.R}[${sB}] or ${N(0)},${L.R}[${sC}] or ${N(0)});`,
        `if ${L.R}[${sA}]~=${L.R}[${sA}] then ${L.pc}=${sB};end;`,
        `${L.R}[${sA}]=${L.R}[${sB}];`,
        `${L.top}=${L.top};`,
        `${L.t1}=${L.lshift}(${sB},${N(1)});${L.R}[${sA}]=${L.t1};`,
        `${L.t1}=${L.rshift}(${sC},${N(1)});${L.R}[${sA}]=${L.t1};`,
        `if ${sB}<${N(-99999)} then ${L.pc}=${sC};end;`,
        `${L.R}[${sA}]=(${L.R}[${sB}]~=${L.R}[${sC}]);`,
      ];
      return decoys[slot.variant % decoys.length];
    }

    const ver = slot.variant;
    switch (slot.name) {
      case 'NOP':
        return `${L.top}=${L.top};`;
      case 'KEY_STEP':
        return `${L.t1}=(${L.vk1}*${N(buildLayout.vkStepMul)}+${N(buildLayout.vkStepAdd)}+${sA})%${N(536870912)};${L.vk1}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},${N(buildLayout.vkStepShift)}));`;
      case 'DECRYPT_BLK': {
        const opColArr = cCols[bank.colPerm[0]];
        if (ver === 1) {
          return `${L.t1}=${L.bxor}(${L.vk2},${L.vk1},${sA});${L.t2}=${L.pc};for ${L.i}=${N(1)},${sB} do ${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},${N(13)})),${N(536870911)});${L.t1}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},${N(13)}));${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},${N(14)})),${N(536870911)});${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},${N(21)}),${N(255)});${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${L.band}(${L.rshift}(${L.t1},${N(14)}),${N(255)});${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},${N(7)}),${N(255)});${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${L.band}(${L.t1},${N(255)});${L.t2}=${L.t2}+${N(1)};end;${opColArr}[${L.pc}-${N(1)}]=${N(bank.nopOpId)};`;
        }
        return `${L.t1}=${L.bxor}(${sA},${L.vk1},${L.vk2});${L.t2}=${L.pc};for ${L.i}=${N(1)},${sB} do ${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},${N(13)})),${N(536870911)});${L.t1}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},${N(13)}));${L.t1}=${L.band}(${L.bxor}(${L.t1},${L.lshift}(${L.t1},${N(14)})),${N(536870911)});${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${L.band}(${L.t1},${N(255)});${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},${N(7)}),${N(255)});${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${L.band}(${L.rshift}(${L.t1},${N(14)}),${N(255)});${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${L.band}(${L.rshift}(${L.t1},${N(21)}),${N(255)});${L.t2}=${L.t2}+${N(1)};end;${opColArr}[${L.pc}-${N(1)}]=${N(bank.nopOpId)};`;
      }
      case 'UNPACK_INST': {
        const colOp = cCols[bank.colPerm[0]];
        const colP0 = cCols[bank.colPerm[1]];
        const colP1 = cCols[bank.colPerm[2]];
        const colP2 = cCols[bank.colPerm[3]];
        if (ver === 1) {
          return `${L.t3}=${L.bxor}(${L.vk2},${L.vk1});${L.t2}=${L.pc}-${N(1)};${L.t1}=${L.bxor}(${sA},${L.band}(${L.t3},${N(268435455)}),${N(buildLayout.unpackMaskA)});${colP2}[${L.t2}]=${L.bxor}(${sC},${L.band}(${L.rshift}(${L.t3},${N(9)}),${N(1048575)}),${N(buildLayout.unpackMaskC)})-${N(128)};${colP1}[${L.t2}]=${L.bxor}(${sB},${L.band}(${L.rshift}(${L.t3},${N(4)}),${N(1048575)}),${N(buildLayout.unpackMaskB)})-${N(128)};${colP0}[${L.t2}]=${L.band}(${L.t1},${N(1048575)})-${N(128)};${colOp}[${L.t2}]=${L.rshift}(${L.t1},${N(20)});${L.pc}=${L.t2};`;
        }
        return `${L.t3}=${L.bxor}(${L.vk1},${L.vk2});${L.t2}=${L.pc}-${N(1)};${L.t1}=${L.bxor}(${sA},${L.band}(${L.t3},${N(268435455)}),${N(buildLayout.unpackMaskA)});${colOp}[${L.t2}]=${L.rshift}(${L.t1},${N(20)});${colP0}[${L.t2}]=${L.band}(${L.t1},${N(1048575)})-${N(128)};${colP1}[${L.t2}]=${L.bxor}(${sB},${L.band}(${L.rshift}(${L.t3},${N(4)}),${N(1048575)}),${N(buildLayout.unpackMaskB)})-${N(128)};${colP2}[${L.t2}]=${L.bxor}(${sC},${L.band}(${L.rshift}(${L.t3},${N(9)}),${N(1048575)}),${N(buildLayout.unpackMaskC)})-${N(128)};${L.pc}=${L.t2};`;
      }
      case 'FLOW_GO':
        if (ver === 1) {
          return `${L.t1}=(${sA}+${N(buildLayout.vk2StepAdd)}+${L.vk1}*${N(buildLayout.vk2StepMul)})%${N(536870912)};${L.vk2}=${L.bxor}(${L.rshift}(${L.t1},${N(buildLayout.vk2StepShift)}),${L.t1});${L.t2}=${L.bxor}(${L.band}(${L.vk2},${N(1048575)}),${sB})-${sC};${L.t3}=${L.bxor}(${L.band}(${L.bxor}((${L.t2}*${N(buildLayout.jtStep)})%${N(1073741824)},${N(buildLayout.jtMask)},${L.vk2},${L.vk1}),${N(1073741823)}),${L.JT}[${L.t2}]);${L.t4}=${L.rshift}(${L.t3},${N(20)});${L.pc}=${L.band}(${L.t3},${N(1048575)});if ${L.vm}~=${L.t4} then ${L.vm}=${L.t4};break;end;`;
        }
        return `${L.t1}=(${L.vk1}*${N(buildLayout.vk2StepMul)}+${N(buildLayout.vk2StepAdd)}+${sA})%${N(536870912)};${L.vk2}=${L.bxor}(${L.t1},${L.rshift}(${L.t1},${N(buildLayout.vk2StepShift)}));${L.t2}=${L.bxor}(${sB},${L.band}(${L.vk2},${N(1048575)}))-${sC};${L.t3}=${L.bxor}(${L.JT}[${L.t2}],${L.band}(${L.bxor}(${L.vk1},${L.vk2},${N(buildLayout.jtMask)},(${L.t2}*${N(buildLayout.jtStep)})%${N(1073741824)}),${N(1073741823)}));${L.pc}=${L.band}(${L.t3},${N(1048575)});${L.t4}=${L.rshift}(${L.t3},${N(20)});if ${L.t4}~=${L.vm} then ${L.vm}=${L.t4};break;end;`;
      case 'VK_OPAQUE':
        if (ver === 1) return `if ${sC}==${L.band}(${sA},${L.bxor}(${L.vk2},${L.vk1}))then ${L.pc}=${sB};end;`;
        return `if ${L.band}(${L.bxor}(${L.vk1},${L.vk2}),${sA})==${sC} then ${L.pc}=${sB};end;`;
      case 'LOADN_VK':
        if (ver === 1) return `${L.t1}=${L.bxor}(${L.vk2},${L.vk1},${sB});${L.R}[${sA}]=${L.t1}-${sC};`;
        return `${L.R}[${sA}]=${L.bxor}(${sB},${L.vk1},${L.vk2})-${sC};`;

      // Direct Builtin Global Loaders (resolved dynamically via hidden manifest)
      case 'LOAD_GAME': return `${L.R}[${sA}]=${L.T}[${N(K.gGame)}];`;
      case 'LOAD_WS': return `${L.R}[${sA}]=${L.T}[${N(K.gWs)}];`;
      case 'LOAD_INST': return `${L.R}[${sA}]=${L.T}[${N(K.gInst)}];`;
      case 'LOAD_V3': return `${L.R}[${sA}]=${L.T}[${N(K.gV3)}];`;
      case 'LOAD_CF': return `${L.R}[${sA}]=${L.T}[${N(K.gCf)}];`;
      case 'LOAD_ENUM': return `${L.R}[${sA}]=${L.T}[${N(K.gEnum)}];`;
      case 'LOAD_TASK': return `${L.R}[${sA}]=${L.T}[${N(K.gTask)}];`;
      case 'LOAD_MATH': return `${L.R}[${sA}]=${L.T}[${N(K.gMath)}];`;
      case 'LOAD_BIT32': return `${L.R}[${sA}]=${L.T}[${N(K.gBit32)}];`;
      case 'LOAD_TBL': return `${L.R}[${sA}]=${L.T}[${N(K.gTbl)}];`;

      // Fused Superinstructions (12 pairs)
      case 'FUSE_LOADK2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}]=${getK(sB2)};${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_MOVE2': {
        const [sA2, sB2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}];${L.R}[${sA2}]=${L.R}[${sB2}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETF2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETGF_GETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_SETFK2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}][${getK(sB)}]=${getK(sC)};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETF_SETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETF_SELF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${L.R}[${sB2}];${L.R}[${sA2}+${N(1)}]=${L.t1};${L.R}[${sA2}]=${L.t1}[${getK(sC2)}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_NEWT_SETFK': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]={};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_LOADN2': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.bxor}(${sB},${L.vk1},${L.vk2})-${sC};${L.R}[${sA2}]=${L.bxor}(${sB2},${L.vk1},${L.vk2})-${sC2};${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETF_CALL1': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}](${L.R}[${sC2}]);${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_LOADK_SETF': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];${L.pc}=${L.pc}+${N(1)};`;
      }
      case 'FUSE_GETF_GETT': {
        const [sA2, sB2, sC2] = getTailOperands();
        return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${L.R}[${sC2}]];${L.pc}=${L.pc}+${N(1)};`;
      }

      // Standard Register-VM Opcodes
      case 'LOADK':
        if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${getK(sB)};`;
      case 'LOADNIL':
        return `for ${L.i}=${sA},${sA}+${sB}-${N(1)} do ${L.R}[${L.i}]=nil;end;`;
      case 'LOADBOOL':
        return `${L.R}[${sA}]=(${sB}~=${N(0)});if ${sC}~=${N(0)} then ${L.pc}=${L.pc}+${N(1)};end;`;
      case 'MOVE':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${L.R}[${sB}];`;
      case 'NEWBOX':
        return `${L.R}[${sA}]={${L.R}[${sB}]};`;
      case 'GETBOX':
        return `${L.R}[${sA}]=${L.R}[${sB}][${N(1)}];`;
      case 'SETBOX':
        return `${L.R}[${sB}][${N(1)}]=${L.R}[${sA}];`;
      case 'GETUPVAL':
        if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1};`;
        return `${L.R}[${sA}]=${L.upvals}[${sB}];`;
      case 'GETUPVALB':
        return `${L.R}[${sA}]=${L.upvals}[${sB}][${N(1)}];`;
      case 'SETUPVAL':
        return `${L.upvals}[${sB}][${N(1)}]=${L.R}[${sA}];`;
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
        return `${L.t1}=${L.R}[${sA}];${L.t2}=(${sB}==${N(-1)}) and (${L.top}-${sA}) or ${sB};for ${L.i}=${N(1)},${L.t2} do ${L.t1}[${sC}+${L.i}-${N(1)}]=${L.R}[${sA}+${L.i}];end;`;
      case 'SELF':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+${N(1)}]=${L.t1};`;
        return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+${N(1)}]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
      case 'GETGFIELD':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}][${getK(sC)}];`;
      case 'GETGSELF':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+${N(1)}]=${L.t1};`;
        return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}+${N(1)}]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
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
        return `if ${sC}==${N(0)} then ${L.R}[${sB}]();else ${L.R}[${sA}]=${L.R}[${sB}]();end;`;
      case 'CALL1':
        if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sC}]);`;
      case 'CALL2':
        return `if ${sC}==${N(0)} then ${L.R}[${sB}](${L.R}[${sB}+${N(1)}],${L.R}[${sB}+${N(2)}]);else ${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sB}+${N(1)}],${L.R}[${sB}+${N(2)}]);end;`;
      case 'CALLUV1':
        if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.upvals}[${sB}](${L.R}[${sC}]);`;
      case 'CALLUV1B':
        return `${L.R}[${sA}]=${L.upvals}[${sB}][${N(1)}](${L.R}[${sC}]);`;
      case 'CALLG1':
        if (ver === 1) return `${L.t1}=${L.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        return `${L.R}[${sA}]=${L.env}[${getK(sB)}](${L.R}[${sC}]);`;
      case 'CALL':
        if (ver === 1) {
          return `${L.t2}=(${sB}==${N(-1)}) and (${L.top}-${sA}) or ${sB};${L.t4}=${L.R}[${sA}];if ${sC}==${N(0)} then if ${L.t2}>${N(0)} then ${L.t4}(${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2}));else ${L.t4}();end;elseif ${sC}==${N(1)} then if ${L.t2}>${N(0)} then ${L.R}[${sA}]=${L.t4}(${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2}));else ${L.R}[${sA}]=${L.t4}();end;else if ${L.t2}>${N(0)} then ${L.t1}=${L.tpack}(${L.t4}(${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2})));else ${L.t1}=${L.tpack}(${L.t4}());end;if ${sC}==${N(-1)} then ${L.t3}=${L.t1}.n;for ${L.i}=${N(1)},${L.t3} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-${N(1)};else for ${L.i}=${N(1)},${sC} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.t1}[${L.i}];end;end;end;`;
        }
        return `${L.t2}=(${sB}==${N(-1)}) and (${L.top}-${sA}) or ${sB};if ${sC}==${N(0)} then if ${L.t2}>${N(0)} then ${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2}));else ${L.R}[${sA}]();end;elseif ${sC}==${N(1)} then if ${L.t2}>${N(0)} then ${L.R}[${sA}]=${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2}));else ${L.R}[${sA}]=${L.R}[${sA}]();end;else if ${L.t2}>${N(0)} then ${L.t1}=${L.tpack}(${L.R}[${sA}](${L.tunpack}(${L.R},${sA}+${N(1)},${sA}+${L.t2})));else ${L.t1}=${L.tpack}(${L.R}[${sA}]());end;if ${sC}==${N(-1)} then ${L.t3}=${L.t1}.n;for ${L.i}=${N(1)},${L.t3} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-${N(1)};else for ${L.i}=${N(1)},${sC} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.t1}[${L.i}];end;end;end;`;
      case 'RETURN':
        if (ver === 1) {
          return `if ${sB}==${N(0)} then return;elseif ${sB}==${N(-1)} then if ${L.top}>=${sA} then return ${L.tunpack}(${L.R},${sA},${L.top});else return;end;elseif ${sB}==${N(1)} then return ${L.R}[${sA}];else return ${L.tunpack}(${L.R},${sA},${sA}+${sB}-${N(1)});end;`;
        }
        return `if ${sB}==${N(0)} then return;elseif ${sB}==${N(1)} then return ${L.R}[${sA}];elseif ${sB}==${N(-1)} then if ${L.top}>=${sA} then return ${L.tunpack}(${L.R},${sA},${L.top});else return;end;else return ${L.tunpack}(${L.R},${sA},${sA}+${sB}-${N(1)});end;`;
      case 'CLOSURE':
        return `${L.t1}=${L.protos}[${sB}];${L.t2}=${L.t1}[${N(S.uv)}];${L.t3}=${L.tcreate}(#${L.t2});for ${L.i}=${N(1)},#${L.t2} do ${L.t4}=${L.t2}[${L.i}];if ${L.t4}[${N(1)}]==${N(1)} then ${L.t3}[${L.i}]=${L.R}[${L.t4}[${N(2)}]];else ${L.t3}[${L.i}]=${L.upvals}[${L.t4}[${N(2)}]];end;end;${L.R}[${sA}]=${L.wrapFn}(${L.T},${L.t1},${L.t3},${L.vk1});`;
      case 'VARARG':
        return `if ${sB}==${N(-1)} then for ${L.i}=${N(1)},${L.varargCount} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.varargs}[${L.i}];end;${L.top}=${sA}+${L.varargCount}-${N(1)};else for ${L.i}=${N(1)},${sB} do ${L.R}[${sA}+${L.i}-${N(1)}]=${L.varargs}[${L.i}];end;end;`;
      case 'FORPREP':
        return `${L.R}[${sA}+${N(1)}]=${L.tonum}(${L.R}[${sA}+${N(1)}]);${L.R}[${sA}+${N(2)}]=${L.tonum}(${L.R}[${sA}+${N(2)}]);${L.R}[${sA}]=${L.tonum}(${L.R}[${sA}])-${L.R}[${sA}+${N(2)}];${L.pc}=${sB};`;
      case 'FORLOOP':
        return `${L.t1}=${L.R}[${sA}+${N(2)}];${L.t2}=${L.R}[${sA}]+${L.t1};${L.R}[${sA}]=${L.t2};if(${L.t1}>=${N(0)} and ${L.t2}<=${L.R}[${sA}+${N(1)}])or(${L.t1}<${N(0)} and ${L.t2}>=${L.R}[${sA}+${N(1)}])then ${L.R}[${sA}+${N(3)}]=${L.t2};${L.pc}=${sB};end;`;
      case 'FORGPREP':
        return `if ${L.type}(${L.R}[${sA}])==${L.type}(${L.R})then ${L.t1}=${L.getmt}(${L.R}[${sA}]);if ${L.type}(${L.t1})==${L.type}(${L.R})and ${L.t1}[${L.T}[${N(K.sIter)}]]then ${L.R}[${sA}],${L.R}[${sA}+${N(1)}],${L.R}[${sA}+${N(2)}]=${L.t1}[${L.T}[${N(K.sIter)}]](${L.R}[${sA}]);elseif not(${L.type}(${L.t1})==${L.type}(${L.R})and ${L.t1}[${L.T}[${N(K.sCall)}]])then ${L.R}[${sA}+${N(1)}]=${L.R}[${sA}];${L.R}[${sA}]=${L.next};${L.R}[${sA}+${N(2)}]=nil;end;end;${L.pc}=${sB};`;
      case 'FORGLOOP':
        return `${L.t1}=${L.tpack}(${L.R}[${sA}](${L.R}[${sA}+${N(1)}],${L.R}[${sA}+${N(2)}]));if ${L.t1}[${N(1)}]~=nil then ${L.R}[${sA}+${N(2)}]=${L.t1}[${N(1)}];for ${L.i}=${N(1)},${sC} do ${L.R}[${sA}+${N(2)}+${L.i}]=${L.t1}[${L.i}];end;${L.pc}=${sB};end;`;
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
      if (rng.int(0, 2) === 0) {
        return `if ${L.op}<=${N(pivot)} then ${left}else ${right}end;`;
      }
      return `if ${L.op}>${N(pivot)} then ${right}else ${left}end;`;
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
        ? `if ${L.op}<${N(pivot)} then ${lowTree}else ${highTree}end;`
        : `if ${L.op}>=${N(pivot)} then ${highTree}else ${lowTree}end;`;
    }
    return buildSubtree(0, sortedSlots.length - 1);
  }

  const bankLoopLua =
    shuffleArray(buildLayout.vmBanks, rng)
      .map((bank, idx) => {
        const opCol = cCols[bank.colPerm[0]];
        const p0Col = cCols[bank.colPerm[1]];
        const p1Col = cCols[bank.colPerm[2]];
        const p2Col = cCols[bank.colPerm[3]];
        const tree = buildBankDispatchTree(bank);
        const kw = idx === 0 ? 'if' : 'elseif';
        return `${kw} ${L.vm}==${N(bank.stateId)} then while true do ${L.op}=${opCol}[${L.pc}];if ${L.op}==nil then return;end;${L.A}=${p0Col}[${L.pc}];${L.B}=${p1Col}[${L.pc}];${L.C}=${p2Col}[${L.pc}];${L.pc}=${L.pc}+${N(1)};${tree}end;`;
      })
      .join('') + 'else return;end;';

  const wrapProtoFnLua = [
    `function(${L.T},${L.proto},${L.upvals},${L.parentVk})`,
    `if ${L.proto}[${N(S.blob)}] then local ${L.lazyRun};return function(...)if not ${L.lazyRun} then if ${L.proto}[${N(S.blob)}] then ${L.T}[${N(K.unpackProto)}](${L.T},${L.proto},${L.parentVk});end;${L.lazyRun}=${L.T}[${N(K.wrapProto)}](${L.T},${L.proto},${L.upvals});end;return ${L.lazyRun}(...);end;end;`,
    `local ${L.bxor},${L.band},${L.rshift},${L.lshift},${L.tunpack},${L.tpack},${L.tcreate},${L.mfloor},${L.tonum},${L.tostr},${L.type},${L.getmt},${L.next},${L.env},${L.wrapFn},${L.decStrFn},${L.M}=${L.T}[${N(K.bxor)}],${L.T}[${N(K.band)}],${L.T}[${N(K.rshift)}],${L.T}[${N(K.lshift)}],${L.T}[${N(K.tunpack)}],${L.T}[${N(K.tpack)}],${L.T}[${N(K.tcreate)}],${L.T}[${N(K.mfloor)}],${L.T}[${N(K.tonum)}],${L.T}[${N(K.tostr)}],${L.T}[${N(K.type)}],${L.T}[${N(K.getmt)}],${L.T}[${N(K.next)}],${L.T}[${N(K.env)}],${L.T}[${N(K.wrapProto)}],${L.T}[${N(K.decStr)}],${L.T}[${N(K.M)}];`,
    `local ${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.JT},${L.pKey},${L.c0},${L.c1},${L.c2},${L.c3},${L.protos},${L.numParams},${L.isVararg},${L.maxReg},${L.entryVm}=${L.proto}[${N(S.K)}],${L.proto}[${N(S.SB)}],${L.proto}[${N(S.sOff)}],${L.proto}[${N(S.sLen)}],${L.proto}[${N(S.sSalt)}],${L.proto}[${N(S.JT)}],${L.proto}[${N(S.pKey)}],${L.proto}[${N(S.c0)}],${L.proto}[${N(S.c1)}],${L.proto}[${N(S.c2)}],${L.proto}[${N(S.c3)}],${L.proto}[${N(S.protos)}],${L.proto}[${N(S.numParams)}],${L.proto}[${N(S.isVararg)}],${L.proto}[${N(S.maxReg)}],${L.proto}[${N(S.entryVm)}];`,
    `return function(...)`,
    `local ${L.R}=${L.tcreate}(${L.maxReg}+${N(4)});`,
    `local ${L.args},${L.varargs};`,
    `local ${L.varargCount},${L.pc},${L.top},${L.vm}=${N(0)},${N(1)},${N(0)},${L.entryVm};`,
    `local ${L.vk1}=${L.bxor}(${L.M}[${N(MS.vKey)}],(${L.pKey}*${N(buildLayout.vkInitMul)})%${N(536870912)});`,
    `local ${L.vk2}=${L.bxor}(${L.M}[${N(MS.vKey2)}],(${L.pKey}*${N(buildLayout.vk2InitMul)})%${N(536870912)});`,
    `local ${L.op},${L.A},${L.B},${L.C},${L.i},${L.t1},${L.t2},${L.t3},${L.t4};`,
    `if ${L.numParams}>${N(0)} or ${L.isVararg}~=${N(0)} then `,
    `${L.args}=${L.tpack}(...);`,
    `for ${L.i}=${N(1)},${L.numParams} do ${L.R}[${L.i}]=${L.args}[${L.i}];end;`,
    `if ${L.isVararg}~=${N(0)} then `,
    `${L.varargCount}=${L.args}.n-${L.numParams};`,
    `if ${L.varargCount}<${N(0)} then ${L.varargCount}=${N(0)};end;`,
    `${L.varargs}=${L.tcreate}(${L.varargCount});`,
    `for ${L.i}=${N(1)},${L.varargCount} do ${L.varargs}[${L.i}]=${L.args}[${L.numParams}+${L.i}];end;`,
    `end;end;`,
    `while true do ${bankLoopLua}end;`,
    `end;end`,
  ].join('');

  const { tags } = buildLayout;

  // 13 real CFF states (direct buffer loading, zero Base85) + decoy states
  const decoyCffCount = profile.decoyCffStates ?? 4;
  const totalStates = 13 + decoyCffCount;
  const uniqueStates = [];
  while (uniqueStates.length < totalStates) {
    const candidate = rng.int(11, 239);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_ALLOC_BUF,
    ST_LOAD_REST,
    ST_BUILD_SBOX,
    ST_RC4_KSA,
    ST_DECRYPT,
    ST_ARX_LOOP,
    ST_ARX_FIN,
    ST_PROBE_C,
    ST_DESERIALIZE,
    ST_FINAL_KEYS,
    ST_STR_SBOX,
    ST_CLEANUP,
    ST_DONE,
    ...DECOY_STATES
  ] = uniqueStates;

  function makeCffCases() {
    const lp = createHomoglyphPool(rng);
    const T = lp(), st = lp(), M = lp();
    const c1 = lp(), c2 = lp(), c3 = lp(), c4 = lp(), c5 = lp(), c6 = lp(), cI = lp(), cJ = lp();

    const midSlice = Math.ceil(payloadSlices.length / 2);
    const firstHalfWrites = payloadSlices
      .slice(0, midSlice)
      .map(
        (sl) =>
          `${T}[${N(K.bwritestr)}](${c1},${N(sl.off)},${T}[${N(sl.slot)}]);${T}[${N(sl.slot)}]=nil;`,
      )
      .join('');
    const secondHalfWrites = payloadSlices
      .slice(midSlice)
      .map(
        (sl) =>
          `${T}[${N(K.bwritestr)}](${c1},${N(sl.off)},${T}[${N(sl.slot)}]);${T}[${N(sl.slot)}]=nil;`,
      )
      .join('');

    const cClosureProbeLua =
      options.antiTamper !== false
        ? [
            `${c3}=${M}[${N(MS.schar)}];${M}[${N(MS.schar)}]=nil;`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${T}[${N(K.probeSig)}](${T},${T}[${N(K.bxor)}],${c3}));`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${T}[${N(K.probeSig)}](${T},${T}[${N(K.breadu8)}],${c3}));`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${T}[${N(K.probeSig)}](${T},${T}[${N(K.sbyte)}],${c3}));`,
          ].join('')
        : [
            `${M}[${N(MS.schar)}]=nil;`,
            `${c3}=${T}[${N(K.bxor)}](${N(sigEnc)},${N(sigMask)});`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${c3});`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${c3});`,
            `${c2}=${T}[${N(K.mixWord)}](${T},${c2},${c3});`,
          ].join('');

    const realCases = [
      {
        id: ST_ALLOC_BUF,
        body: `${c1}=${T}[${N(K.bcreate)}](${N(rawLen)});${firstHalfWrites}${M}[${N(MS.bytes)}]=${c1};${M}[${N(MS.rawlen)}]=${N(rawLen)};return ${N(ST_LOAD_REST)};`,
      },
      {
        id: ST_LOAD_REST,
        body: `${c1}=${M}[${N(MS.bytes)}];${secondHalfWrites}return ${N(ST_BUILD_SBOX)};`,
      },
      {
        id: ST_BUILD_SBOX,
        body: `${c1}=${T}[${N(K.tcreate)}](${N(256)});for ${cI}=${N(0)},${N(255)} do ${c1}[${cI}]=${cI};end;${c2}=${N(buildLayout.sboxSeed)};for ${cI}=${N(255)},${N(1)},${N(-1)} do ${c2}=(${c2}*${N(buildLayout.sboxMul)}+${N(buildLayout.sboxInc)})%${N(4294967296)};${cJ}=${c2}%(${cI}+${N(1)});${c1}[${cI}],${c1}[${cJ}]=${c1}[${cJ}],${c1}[${cI}];end;${c3}=${T}[${N(K.tcreate)}](${N(256)});for ${cI}=${N(0)},${N(255)} do ${c3}[${c1}[${cI}]]=${cI};end;${M}[${N(MS.sbox)}]=${c1};${M}[${N(MS.invSbox)}]=${c3};return ${N(ST_RC4_KSA)};`,
      },
      {
        id: ST_RC4_KSA,
        body: `${c1}=${T}[${N(K.tcreate)}](${N(16)});${c3}=${N(buildLayout.rc4Seed)};for ${cI}=${N(0)},${N(15)} do ${c3}=(${c3}*${N(buildLayout.rc4Mul)}+${N(buildLayout.rc4Inc)})%${N(4294967296)};${c1}[${cI}]=${T}[${N(K.band)}](${T}[${N(K.rshift)}](${c3},${N(16)}),${N(255)});end;${c2}=${T}[${N(K.tcreate)}](${N(256)});for ${cI}=${N(0)},${N(255)} do ${c2}[${cI}]=${cI};end;${cJ}=${N(0)};for ${cI}=${N(0)},${N(255)} do ${cJ}=(${cJ}+${c2}[${cI}]+${c1}[${cI}%${N(16)}])%${N(256)};${c2}[${cI}],${c2}[${cJ}]=${c2}[${cJ}],${c2}[${cI}];end;${T}[${N(K.tclear)}](${c1});${M}[${N(MS.rc4)}]=${c2};return ${N(ST_DECRYPT)};`,
      },
      {
        id: ST_DECRYPT,
        body: `${c1}=${M}[${N(MS.bytes)}];${c2}=${M}[${N(MS.rc4)}];${c3}=${M}[${N(MS.invSbox)}];${cI}=${N(0)};${cJ}=${N(0)};${c4}=${N(buildLayout.iv)};for ${c5}=${N(0)},${M}[${N(MS.rawlen)}]-${N(1)} do ${cI}=(${cI}+${N(1)})%${N(256)};${cJ}=(${cJ}+${c2}[${cI}])%${N(256)};${c2}[${cI}],${c2}[${cJ}]=${c2}[${cJ}],${c2}[${cI}];${c6}=${T}[${N(K.breadu8)}](${c1},${c5});${T}[${N(K.bwriteu8)}](${c1},${c5},${c3}[${T}[${N(K.bxor)}](${c6},${c2}[(${c2}[${cI}]+${c2}[${cJ}])%${N(256)}],${N(buildLayout.xorKey)},${c4},(${c5}*${N(buildLayout.stepMul)})%${N(256)})]);${c4}=${c6};end;return ${N(ST_ARX_LOOP)};`,
      },
      {
        id: ST_ARX_LOOP,
        body: `${c1}=${M}[${N(MS.bytes)}];${c2}=${N(buildLayout.arxSeed)};for ${cI}=${N(0)},${M}[${N(MS.rawlen)}]-${N(1)} do ${cJ}=(${T}[${N(K.breadu8)}](${c1},${cI})+((${cI}*${N(13)})%${N(256)}))%${N(256)};${c2}=${T}[${N(K.bxor)}](${c2},${cJ});${c2}=(${c2}*${N(buildLayout.arxMul)})%${N(4294967296)};${c2}=(${c2}+${N(buildLayout.arxAdd)})%${N(4294967296)};${c2}=${T}[${N(K.lrotate)}](${c2},${N(buildLayout.arxRot1)});end;${M}[${N(MS.hash)}]=${c2};return ${N(ST_ARX_FIN)};`,
      },
      {
        id: ST_ARX_FIN,
        body: `${c2}=${M}[${N(MS.hash)}];${c2}=${T}[${N(K.bxor)}](${c2},${T}[${N(K.rshift)}](${c2},${N(buildLayout.arxShift2)}));${c2}=(${c2}*${N(buildLayout.arxMul)})%${N(4294967296)};${c2}=${T}[${N(K.bxor)}](${c2},${N(buildLayout.arxFinalWord)});if ${c2}==${N(0)} then ${c2}=${N(buildLayout.arxFallback)};end;${M}[${N(MS.schar)}]=${T}[${N(K.schar)}](${T}[${N(K.bxor)}](${T}[${N(K.band)}](${c2},${N(255)}),${N(buildLayout.arxSMask)}));${c2}=${T}[${N(K.mixWord)}](${T},${c2},${T}[${N(K.bxor)}](${N(buildLayout.hookA)},${N(buildLayout.hookB)}));${c2}=${T}[${N(K.mixWord)}](${T},${c2},${T}[${N(K.sbyte)}](${T}[${N(K.schar)}](${N(buildLayout.charProbe)})));${M}[${N(MS.hash)}]=${c2};return ${N(ST_PROBE_C)};`,
      },
      {
        id: ST_PROBE_C,
        body: `${c2}=${M}[${N(MS.hash)}];${cClosureProbeLua}${c2}=${T}[${N(K.bxor)}](${c2},${N(buildLayout.hookToken)});${M}[${N(MS.hash)}]=${c2};${M}[${N(MS.dispMask)}]=${T}[${N(K.bxor)}](${N(buildLayout.storedDispMask)},${T}[${N(K.band)}](${c2},${N(255)}));${M}[${N(MS.argKey)}]=${T}[${N(K.bxor)}](${N(buildLayout.storedArgKey)},${T}[${N(K.band)}](${T}[${N(K.rshift)}](${c2},${N(8)}),${N(255)}));${M}[${N(MS.pmix)}]=${N(buildLayout.protoMixSeed)};return ${N(ST_DESERIALIZE)};`,
      },
      {
        id: ST_DESERIALIZE,
        body: `${M}[${N(MS.main)}]=${T}[${N(K.readProto)}](${T},{${M}[${N(MS.bytes)}],${N(0)}},true);return ${N(ST_FINAL_KEYS)};`,
      },
      {
        id: ST_FINAL_KEYS,
        body: `${c2}=${T}[${N(K.bxor)}](${M}[${N(MS.hash)}],${M}[${N(MS.pmix)}]);${c3}=((${c2}*${N(buildLayout.arxMul)})%${N(4294967296)}+${N(buildLayout.arxAdd)})%${N(4294967296)};${M}[${N(MS.strKey)}]=${T}[${N(K.bxor)}](${N(buildLayout.storedStrKey)},${T}[${N(K.band)}](${T}[${N(K.rshift)}](${c2},${N(16)}),${N(255)}));${M}[${N(MS.vKey)}]=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${N(buildLayout.storedVKey)},${c2}),${N(536870911)});${M}[${N(MS.vKey2)}]=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${N(buildLayout.storedVKey2)},${c3}),${N(536870911)});${M}[${N(MS.strSeed)}]=${T}[${N(K.bxor)}](${N(buildLayout.storedStrSboxSeed)},${c3});${M}[${N(MS.hash)}]=nil;${M}[${N(MS.pmix)}]=nil;return ${N(ST_STR_SBOX)};`,
      },
      {
        id: ST_STR_SBOX,
        body: `${c1}=${T}[${N(K.tcreate)}](${N(256)});for ${cI}=${N(0)},${N(255)} do ${c1}[${cI}]=${cI};end;${c2}=${M}[${N(MS.strSeed)}];for ${cI}=${N(255)},${N(1)},${N(-1)} do ${c2}=(${c2}*${N(buildLayout.strSboxMul)}+${N(buildLayout.strSboxInc)})%${N(4294967296)};${cJ}=${c2}%(${cI}+${N(1)});${c1}[${cI}],${c1}[${cJ}]=${c1}[${cJ}],${c1}[${cI}];end;${c3}=${T}[${N(K.tcreate)}](${N(256)});for ${cI}=${N(0)},${N(255)} do ${c3}[${c1}[${cI}]]=${cI};end;${T}[${N(K.tclear)}](${c1});${M}[${N(MS.strInvSbox)}]=${c3};${M}[${N(MS.strSeed)}]=nil;return ${N(ST_CLEANUP)};`,
      },
      {
        id: ST_CLEANUP,
        body: `${T}[${N(K.bfill)}](${M}[${N(MS.bytes)}],${N(0)},${N(0)});${M}[${N(MS.bytes)}]=nil;${T}[${N(K.tclear)}](${M}[${N(MS.sbox)}]);${T}[${N(K.tclear)}](${M}[${N(MS.invSbox)}]);${T}[${N(K.tclear)}](${M}[${N(MS.rc4)}]);return ${N(ST_DONE)};`,
      },
    ];

    const decoyTemplates = [
      (nextSt) => `${c2}=${N(rng.int(17, 241))};for ${cI}=${N(1)},${N(16)} do ${c2}=${T}[${N(K.bxor)}](${c2},${cI});end;return ${N(nextSt)};`,
      (nextSt) => `${c3}=${T}[${N(K.tcreate)}](${N(16)});for ${cI}=${N(1)},${N(16)} do ${c3}[${cI}]=(${cI}*${N(rng.int(3, 97))})%${N(256)};end;${T}[${N(K.tclear)}](${c3});return ${N(nextSt)};`,
      (nextSt) => `${c4}=${T}[${N(K.bxor)}](${M}[${N(MS.dispMask)}] or ${N(0)},${N(rng.int(11, 250))});return ${N(nextSt)};`,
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
      slot: nextNumKey(),
      maxId: slice[slice.length - 1].id,
      cases: shuffleArray(slice, rng),
    });
  }

  const { T: cT, st: cSt, M: cM, c1, c2, c3, c4, c5, c6, cI, cJ } = cffData.vars;
  const outlinedEntries = cffGroups.map((grp) => {
    const inner =
      grp.cases
        .map((c, idx) => `${idx === 0 ? 'if' : 'elseif'} ${cSt}==${N(c.id)} then ${c.body}`)
        .join('') + `else return ${N(ST_DONE)};end;`;
    return `[${N(grp.slot)}]=function(${cT},${cSt})local ${cM}=${cT}[${N(K.M)}];local ${c1},${c2},${c3},${c4},${c5},${c6},${cI},${cJ};${inner}end`;
  });

  function buildCffGroupTree(lo, hi, tVar, stVar) {
    if (lo === hi) {
      return `${stVar}=${tVar}[${N(cffGroups[lo].slot)}](${tVar},${stVar});`;
    }
    const mid = Math.floor((lo + hi) / 2);
    const pivot = cffGroups[mid].maxId;
    const left = buildCffGroupTree(lo, mid, tVar, stVar);
    const right = buildCffGroupTree(mid + 1, hi, tVar, stVar);
    return `if ${stVar}<=${N(pivot)} then ${left}else ${right}end;`;
  }

  // Standalone internal helpers (each uses a freshly shuffled homoglyph pool)
  const mixWordLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), h = p(), w = p();
    return `function(${T},${h},${w})${h}=${T}[${N(K.bxor)}](${h},${w});${h}=(${h}*${N(buildLayout.arxMul)})%${N(4294967296)};return ${T}[${N(K.lrotate)}](${h},${N(buildLayout.arxRot1)});end`;
  })();

  const probeSigLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), fn = p(), sc = p(), d = p(), s = p(), b1 = p(), b2 = p(), b3 = p();
    return `function(${T},${fn},${sc})local ${d}=${T}[${N(K.dbgInfo)}];if not ${d} then return ${T}[${N(K.bxor)}](${N(sigEnc)},${N(sigMask)});end;local ${s}=${d}(${fn},${sc});if ${T}[${N(K.type)}](${s})~=${T}[${N(K.type)}](${sc})then return ${N(0)};end;local ${b1},${b2},${b3}=${T}[${N(K.sbyte)}](${s},${N(1)},${N(3)});return ${T}[${N(K.bxor)}]((${b1} or ${N(0)})*${N(65536)}+(${b2} or ${N(0)})*${N(256)}+(${b3} or ${N(0)}),${T}[${N(K.lshift)}](#${s},${N(24)}));end`;
  })();

  const readByteLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), pos = p();
    return `function(${T},${st})local ${pos}=${st}[${N(2)}];${st}[${N(2)}]=${pos}+${N(1)};return ${T}[${N(K.breadu8)}](${st}[${N(1)}],${pos});end`;
  })();

  const readVarUintLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), res = p(), mul = p(), b = p();
    return `function(${T},${st})local ${res},${mul},${b}=${N(0)},${N(1)},${N(0)};repeat ${b}=${T}[${N(K.readByte)}](${T},${st});${res}=${res}+(${b}%${N(128)})*${mul};${mul}=${mul}*${N(128)};until ${b}<${N(128)};return ${res};end`;
  })();

  const readVarIntLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), n = p();
    return `function(${T},${st})local ${n}=${T}[${N(K.readVarUint)}](${T},${st});if ${n}%${N(2)}==${N(0)} then return ${n}/${N(2)};end;return -(${n}+${N(1)})/${N(2)};end`;
  })();

  const readF64Lua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), pos = p();
    return `function(${T},${st})local ${pos}=${st}[${N(2)}];${st}[${N(2)}]=${pos}+${N(8)};return ${T}[${N(K.breadf64)}](${st}[${N(1)}],${pos});end`;
  })();

  // 3-layer String Vault decoder (Dedicated S-Box + xorshift29(vk1, salt) + CBC + buffer.fill wipe)
  const decStrLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), kTbl = p(), sb = p(), sOff = p(), sLen = p(), sSalt = p(), pk = p(), vk1 = p(), idx = p();
    const off = p(), ln = p(), slt = p(), isb = p(), k = p(), prv = p(), buf = p(), j = p(), enc = p(), ks = p(), res = p();
    return `function(${T},${kTbl},${sb},${sOff},${sLen},${sSalt},${pk},${vk1},${idx})local ${off}=${sOff}[${idx}];if ${off}~=nil then local ${ln}=${sLen}[${idx}];local ${slt}=${sSalt}[${idx}];local ${isb}=${T}[${N(K.M)}][${N(MS.strInvSbox)}];local ${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}]((${T}[${N(K.M)}][${N(MS.strKey)}]+${pk}*${N(257)}+${idx}*${N(buildLayout.strIdxStep)})%${N(536870912)},${vk1},${slt}),${N(536870911)});if ${k}==${N(0)} then ${k}=${N(135792468)};end;local ${prv}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${slt},${pk},${T}[${N(K.band)}](${vk1},${N(255)})),${N(255)});local ${buf}=${T}[${N(K.tcreate)}](${ln});for ${j}=${N(0)},${ln}-${N(1)} do ${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${k},${T}[${N(K.lshift)}](${k},${N(13)})),${N(536870911)});${k}=${T}[${N(K.bxor)}](${k},${T}[${N(K.rshift)}](${k},${N(13)}));${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${k},${T}[${N(K.lshift)}](${k},${N(14)})),${N(536870911)});local ${enc}=${T}[${N(K.breadu8)}](${sb},${off}+${j});local ${ks}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${T}[${N(K.band)}](${k},${N(255)}),${T}[${N(K.band)}](${T}[${N(K.rshift)}](${k},${N(8)}),${N(255)}),${prv}),${N(255)});${buf}[${j}+${N(1)}]=${T}[${N(K.schar)}](${isb}[${T}[${N(K.bxor)}](${enc},${ks})]);${prv}=${enc};end;local ${res}=${T}[${N(K.tconcat)}](${buf});${kTbl}[${idx}]=${res};${sOff}[${idx}]=nil;${sLen}[${idx}]=nil;${sSalt}[${idx}]=nil;if ${ln}>${N(0)} then ${T}[${N(K.bfill)}](${sb},${off},${N(0)},${ln});end;return ${res};end;return ${kTbl}[${idx}];end`;
  })();

  // Lazy Child-Proto Blob unpacker (decrypts on first invocation, wipes buffer immediately)
  const unpackProtoLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), pr = p(), pvk = p(), bl = p(), sl = p(), m = p(), isb = p();
    const vk1m = p(), k = p(), prv = p(), ln = p(), j = p(), enc = p(), ks = p(), parsed = p();
    return `function(${T},${pr},${pvk})local ${bl}=${pr}[${N(S.blob)}];local ${sl}=${pr}[${N(S.blobSalt)}];local ${m}=${T}[${N(K.M)}];local ${isb}=${m}[${N(MS.strInvSbox)}];local ${vk1m}=${m}[${N(MS.vKey)}];local ${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${vk1m},${m}[${N(MS.vKey2)}],${pvk},${sl}),${N(536870911)});if ${k}==${N(0)} then ${k}=${N(246813579)};end;local ${prv}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${sl},${T}[${N(K.band)}](${pvk},${N(255)}),${T}[${N(K.band)}](${vk1m},${N(255)})),${N(255)});local ${ln}=${T}[${N(K.blen)}](${bl});for ${j}=${N(0)},${ln}-${N(1)} do ${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${k},${T}[${N(K.lshift)}](${k},${N(13)})),${N(536870911)});${k}=${T}[${N(K.bxor)}](${k},${T}[${N(K.rshift)}](${k},${N(13)}));${k}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${k},${T}[${N(K.lshift)}](${k},${N(14)})),${N(536870911)});local ${enc}=${T}[${N(K.breadu8)}](${bl},${j});local ${ks}=${T}[${N(K.band)}](${T}[${N(K.bxor)}](${T}[${N(K.band)}](${k},${N(255)}),${T}[${N(K.band)}](${T}[${N(K.rshift)}](${k},${N(8)}),${N(255)}),${prv}),${N(255)});${T}[${N(K.bwriteu8)}](${bl},${j},${isb}[${T}[${N(K.bxor)}](${enc},${ks})]);${prv}=${enc};end;local ${parsed}=${T}[${N(K.readProto)}](${T},{${bl},${N(0)}},false);${T}[${N(K.bfill)}](${bl},${N(0)},${N(0)});for ${j}=${N(1)},${N(19)} do ${pr}[${j}]=${parsed}[${j}];end;${pr}[${N(S.blob)}]=nil;${pr}[${N(S.blobSalt)}]=nil;end`;
  })();

  const readProtoLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), isRoot = p();
    const out = p(), dm = p(), ak = p(), pk = p();
    const kT = p(), sb = p(), sO = p(), sL = p(), sS = p(), jt = p();
    const c0 = p(), c1 = p(), c2 = p(), c3 = p(), uv = p(), pr = p();
    const n = p(), i = p(), tg = p(), ro = p(), ch = p(), uN = p(), j = p(), bLn = p(), bl = p();
    const { colOff } = buildLayout;

    const headerPart = buildLayout.headerOrder
      .map((field) => {
        if (field === 'numParams') return `${out}[${N(S.numParams)}]=${T}[${N(K.readVarUint)}](${T},${st});`;
        if (field === 'isVararg') return `${out}[${N(S.isVararg)}]=${T}[${N(K.readByte)}](${T},${st});`;
        if (field === 'maxReg') return `${out}[${N(S.maxReg)}]=${T}[${N(K.readVarUint)}](${T},${st});`;
        if (field === 'protoKey') return `${pk}=${T}[${N(K.bxor)}](${T}[${N(K.readByte)}](${T},${st}),${dm});${out}[${N(S.pKey)}]=${pk};`;
        if (field === 'entryVm') return `${out}[${N(S.entryVm)}]=${T}[${N(K.bxor)}](${T}[${N(K.readVarUint)}](${T},${st}),${dm});`;
        throw new Error(`Unknown headerOrder field: ${field}`);
      })
      .join('');

    const sectionPart = buildLayout.sectionOrder
      .map((sec) => {
        if (sec === 'consts') {
          return `${n}=${T}[${N(K.readVarUint)}](${T},${st});${kT}=${T}[${N(K.tcreate)}](${n});${sO}={};${sL}={};${sS}={};for ${i}=${N(1)},${n} do ${tg}=${T}[${N(K.readByte)}](${T},${st});if ${tg}==${N(tags.nil)} then ${kT}[${i}]=nil;elseif ${tg}==${N(tags.true)} then ${kT}[${i}]=true;elseif ${tg}==${N(tags.false)} then ${kT}[${i}]=false;elseif ${tg}==${N(tags.num)} then ${kT}[${i}]=${T}[${N(K.readF64)}](${T},${st});elseif ${tg}==${N(tags.str)} then ${sO}[${i}]=${T}[${N(K.readVarUint)}](${T},${st});${sL}[${i}]=${T}[${N(K.readVarUint)}](${T},${st});${sS}[${i}]=${T}[${N(K.readVarUint)}](${T},${st});end;end;${n}=${T}[${N(K.readVarUint)}](${T},${st});${sb}=${T}[${N(K.bcreate)}](${n});if ${n}>${N(0)} then ${T}[${N(K.bcopy)}](${sb},${N(0)},${st}[${N(1)}],${st}[${N(2)}],${n});${st}[${N(2)}]=${st}[${N(2)}]+${n};end;${out}[${N(S.K)}]=${kT};${out}[${N(S.SB)}]=${sb};${out}[${N(S.sOff)}]=${sO};${out}[${N(S.sLen)}]=${sL};${out}[${N(S.sSalt)}]=${sS};`;
        }
        if (sec === 'jt') {
          return `${n}=${T}[${N(K.readVarUint)}](${T},${st});${jt}=${T}[${N(K.tcreate)}](${n});for ${i}=${N(1)},${n} do ${jt}[${i}]=${T}[${N(K.readVarUint)}](${T},${st});end;${out}[${N(S.JT)}]=${jt};`;
        }
        if (sec === 'code') {
          return `${n}=${T}[${N(K.readVarUint)}](${T},${st});${c0},${c1},${c2},${c3}=${T}[${N(K.tcreate)}](${n}),${T}[${N(K.tcreate)}](${n}),${T}[${N(K.tcreate)}](${n}),${T}[${N(K.tcreate)}](${n});for ${i}=${N(1)},${n} do ${ro}=(${i}*${N(buildLayout.argStep)}+${pk})%${N(127)};${c0}[${i}]=${T}[${N(K.readVarInt)}](${T},${st})${signedSub(colOff[0])}-${ak}-${ro};${c1}[${i}]=${T}[${N(K.readVarInt)}](${T},${st})${signedSub(colOff[1])}+${ak}+${ro};${c2}[${i}]=${T}[${N(K.readVarInt)}](${T},${st})${signedSub(colOff[2])}-${ak}-((${ro}*${N(3)})%${N(97)});${c3}[${i}]=${T}[${N(K.readVarInt)}](${T},${st})${signedSub(colOff[3])}+${ak}+((${ro}*${N(5)})%${N(89)});end;${out}[${N(S.c0)}]=${c0};${out}[${N(S.c1)}]=${c1};${out}[${N(S.c2)}]=${c2};${out}[${N(S.c3)}]=${c3};`;
        }
        if (sec === 'upvalues') {
          return `${n}=${T}[${N(K.readVarUint)}](${T},${st});${uv}=${T}[${N(K.tcreate)}](${n});for ${i}=${N(1)},${n} do ${uv}[${i}]={${T}[${N(K.readByte)}](${T},${st}),${T}[${N(K.readVarUint)}](${T},${st})};end;${out}[${N(S.uv)}]=${uv};`;
        }
        if (sec === 'protos') {
          return `${n}=${T}[${N(K.readVarUint)}](${T},${st});${pr}=${T}[${N(K.tcreate)}](${n});for ${i}=${N(1)},${n} do ${ch}=${T}[${N(K.tcreate)}](${N(19)});${uN}=${T}[${N(K.readVarUint)}](${T},${st});${uv}=${T}[${N(K.tcreate)}](${uN});for ${j}=${N(1)},${uN} do ${uv}[${j}]={${T}[${N(K.readByte)}](${T},${st}),${T}[${N(K.readVarUint)}](${T},${st})};end;${ch}[${N(S.uv)}]=${uv};${ch}[${N(S.blobSalt)}]=${T}[${N(K.readVarUint)}](${T},${st});${bLn}=${T}[${N(K.readVarUint)}](${T},${st});${bl}=${T}[${N(K.bcreate)}](${bLn});if ${bLn}>${N(0)} then ${T}[${N(K.bcopy)}](${bl},${N(0)},${st}[${N(1)}],${st}[${N(2)}],${bLn});${st}[${N(2)}]=${st}[${N(2)}]+${bLn};end;${ch}[${N(S.blob)}]=${bl};${pr}[${i}]=${ch};end;${out}[${N(S.protos)}]=${pr};`;
        }
        throw new Error(`Unknown sectionOrder section: ${sec}`);
      })
      .join('');

    const foldPart = `if ${isRoot} then ${n}=(${pk}*${N(65537)}+#${out}[${N(S.c0)}]*${N(257)}+${out}[${N(S.maxReg)}]*${N(17)}+${out}[${N(S.numParams)}]+#${out}[${N(S.JT)}]*${N(31)})%${N(4294967296)};${i}=${T}[${N(K.bxor)}](${T}[${N(K.M)}][${N(MS.pmix)}],${n});${T}[${N(K.M)}][${N(MS.pmix)}]=(${i}*${N(buildLayout.protoMixMul)})%${N(4294967296)};end;`;

    return `function(${T},${st},${isRoot})local ${out}=${T}[${N(K.tcreate)}](${N(19)});local ${dm},${ak},${pk}=${T}[${N(K.M)}][${N(MS.dispMask)}],${T}[${N(K.M)}][${N(MS.argKey)}],${N(0)};local ${kT},${sb},${sO},${sL},${sS},${jt},${c0},${c1},${c2},${c3},${uv},${pr},${n},${i},${tg},${ro},${ch},${uN},${j},${bLn},${bl};${headerPart}${sectionPart}${foldPart}return ${out};end`;
  })();

  const errHandlerLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), msg = p();
    return `function(${T},${msg})if ${T}[${N(K.type)}](${msg})==${T}[${N(K.type)}]("")then ${msg}=${T}[${N(K.sgsub)}](${msg},${T}[${N(K.sErrPat)}],${T}[${N(K.sErrTag)}]);end;${T}[${N(K.error)}](${msg},${N(0)});end`;
  })();

  const entryMethodLua = (() => {
    const p = createHomoglyphPool(rng);
    const T = p(), st = p(), fn = p(), res = p();
    const dispatch = buildCffGroupTree(0, cffGroups.length - 1, T, st);
    const runner =
      options.errorMasking !== false
        ? `local ${fn}=${T}[${N(K.wrapProto)}](${T},${T}[${N(K.M)}][${N(MS.main)}],{});return function(...)local ${res}=${T}[${N(K.tpack)}](${T}[${N(K.pcall)}](${fn},...));if ${res}[${N(1)}] then return ${T}[${N(K.tunpack)}](${res},${N(2)},${res}.n);end;${T}[${N(K.errHandler)}](${T},${res}[${N(2)}]);end;`
        : `return ${T}[${N(K.wrapProto)}](${T},${T}[${N(K.M)}][${N(MS.main)}],{});`;
    return `[${N(K.entry)}]=function(${T})local ${st}=${N(ST_ALLOC_BUF)};while ${st}~=${N(ST_DONE)} do ${dispatch}end;${runner}end`;
  })();

  // Central table T: strictly shuffled numeric keys, ZERO plaintext API names
  const tableEntries = [
    `[${N(K.wrapProto)}]=${wrapProtoFnLua}`,
    `[${N(K.unpackProto)}]=${unpackProtoLua}`,
    `[${N(K.readByte)}]=${readByteLua}`,
    `[${N(K.readVarUint)}]=${readVarUintLua}`,
    `[${N(K.readVarInt)}]=${readVarIntLua}`,
    `[${N(K.readF64)}]=${readF64Lua}`,
    `[${N(K.decStr)}]=${decStrLua}`,
    `[${N(K.readProto)}]=${readProtoLua}`,
    `[${N(K.errHandler)}]=${errHandlerLua}`,
    `[${N(K.mixWord)}]=${mixWordLua}`,
    `[${N(K.probeSig)}]=${probeSigLua}`,
    ...outlinedEntries,
    entryMethodLua,
    `[${N(K.M)}]={}`,
    `[${N(K.manifest)}]=${apiMeta.manifestLua}`,
    ...payloadSlices.map((sl) => `[${N(sl.slot)}]=${sl.luaStr}`),
    ...decoySliceEntries,
    `[${N(K.decoy1)}]={}`,
    `[${N(K.decoy2)}]={}`,
    `[${N(K.decoy3)}]={${N(rng.int(1000, 99999))},${N(rng.int(100000, 0x7fffffff))},${N(rng.int(100000, 0x7fffffff))}}`,
  ];

  const shuffledEntries = shuffleArray(tableEntries, rng);

  // Outer bootstrapper resolves all APIs dynamically via (""):byte/char + getfenv()
  const bp = createHomoglyphPool(rng);
  const bE = bp(), bT = bp(), bS = bp(), bSb = bp(), bSc = bp(), bM = bp();
  const bSt = bp(), bPv = bp(), bIx = bp(), bMl = bp(), bRd = bp(), bRs = bp();
  const bEb = bp(), bKb = bp(), bPb = bp(), bLn = bp(), bOut = bp(), bI = bp();
  const bTp = bp(), bSl = bp(), bLb = bp(), bFn = bp();

  const tableLiteral = options.minify
    ? `{${shuffledEntries.join(',')}}`
    : `{\n  ${shuffledEntries.join(',\n  ')}\n}`;

  const rawBody = [
    `return(function(${bE},...)`,
    `local ${bT}=${tableLiteral};`,
    `local ${bS}="";`,
    `local ${bSb},${bSc}=${bS}.byte,${bS}.char;`,
    `local ${bM}=${bT}[${N(K.manifest)}];`,
    `${bT}[${N(K.manifest)}]=nil;`,
    `local ${bSt},${bPv},${bIx},${bMl}=${N(apiMeta.apiSeed)},${N(apiMeta.apiIv)},${N(1)},#${bM};`,
    `local function ${bRd}()`,
    `${bSt}=(${bSt}*${N(apiMeta.apiMul)}+${N(apiMeta.apiInc)})%${N(4294967296)};`,
    `local ${bEb}=${bSb}(${bM},${bIx});`,
    `${bIx}=${bIx}+${N(1)};`,
    `local ${bKb}=((${bSt}-(${bSt}%${N(65536)}))/${N(65536)})%${N(256)};`,
    `local ${bPb}=(${bEb}-${bKb}-${bPv})%${N(256)};`,
    `${bPv}=${bEb};`,
    `return ${bPb};`,
    `end;`,
    `local function ${bRs}()`,
    `local ${bLn}=${bRd}();`,
    `local ${bOut}="";`,
    `for ${bI}=${N(1)},${bLn} do ${bOut}=${bOut}..${bSc}(${bRd}());end;`,
    `return ${bOut};`,
    `end;`,
    `while ${bIx}<=${bMl} do `,
    `local ${bTp},${bSl}=${bRd}(),${bRd}();`,
    `if ${bTp}==${N(apiMeta.tpGlobal)} then ${bT}[${bSl}]=${bE}[${bRs}()];`,
    `elseif ${bTp}==${N(apiMeta.tpLib)} then local ${bLb}=${bE}[${bRs}()];local ${bFn}=${bRs}();if ${bLb} then ${bT}[${bSl}]=${bLb}[${bFn}];end;`,
    `else ${bT}[${bSl}]=${bRs}();end;`,
    `end;`,
    `${bT}[${N(K.env)}]=${bE};`,
    `return ${bT}[${N(K.entry)}](${bT})(...);`,
    `end)(getfenv(),...)`,
  ].join('');

  const body = options.minify ? stripSemicolons(rawBody) : rawBody;

  const watermark =
    options.watermark !== undefined
      ? options.watermark
      : options.banner !== undefined
        ? options.banner
        : DEFAULT_WATERMARK;

  return watermark ? `${watermark}\n\n${body}` : body;
}
