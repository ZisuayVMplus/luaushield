import crypto from 'node:crypto';
import { encodeBase85 } from './serializer.js';

const DEFAULT_WATERMARK = '-- This file was protected using Janangkan Obfuscator v2.7';
const DEFAULT_ERROR_TAG = 'LSH';

const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;
const B85_EXCLUDED_CODES = Object.freeze([34, 39, 44, 59, 91, 92, 93, 96, 124]);

const ALPHA_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LUAU_SHORT_KEYWORDS = new Set(['do', 'if', 'in', 'or']);

const ALPHA_ONE = Object.freeze(ALPHA_CHARS.split(''));
const ALPHA_TWO = Object.freeze(
  (() => {
    const out = [];
    for (let i = 0; i < ALPHA_CHARS.length; i++) {
      for (let j = 0; j < ALPHA_CHARS.length; j++) {
        const name = ALPHA_CHARS[i] + ALPHA_CHARS[j];
        if (!LUAU_SHORT_KEYWORDS.has(name)) out.push(name);
      }
    }
    return out;
  })(),
);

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

/**
 * Pure A-Z / a-z identifier generator (1-letter first for compactness, then 2-letter),
 * skipping any outer upvalue names in forbiddenSet.
 */
function createAlphaPool(rng, forbiddenSet = null) {
  const ones = shuffleArray(
    forbiddenSet ? ALPHA_ONE.filter((n) => !forbiddenSet.has(n)) : ALPHA_ONE,
    rng,
  );
  let oneIdx = 0;
  let twos = null;
  let twoIdx = 0;
  let extra = 0;

  return function nextId() {
    if (oneIdx < ones.length) return ones[oneIdx++];
    if (!twos) {
      twos = shuffleArray(
        forbiddenSet ? ALPHA_TWO.filter((n) => !forbiddenSet.has(n)) : ALPHA_TWO,
        rng,
      );
    }
    if (twoIdx < twos.length) return twos[twoIdx++];
    while (true) {
      let n = extra++;
      const c1 = ALPHA_CHARS[n % 52];
      n = Math.floor(n / 52);
      const c2 = ALPHA_CHARS[n % 52];
      n = Math.floor(n / 52);
      const c3 = ALPHA_CHARS[n % 52];
      const cand = c1 + c2 + c3;
      if (!forbiddenSet || !forbiddenSet.has(cand)) return cand;
    }
  };
}

/**
 * Emits Luau statements matching opcodes.js stepStreamCipher(k, cfg) bit-for-bit,
 * using runtime-derived modulus/mask locals so zero magic powers-of-two appear.
 */
function emitStreamStepLua(kVar, cfg, bxor, band, lshift, rshift, cM29, cMask29) {
  if (cfg.mode === 0) {
    return `${kVar}=(${kVar}*${cfg.mul}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh1}));${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh2})),${cMask29});`;
  }
  if (cfg.mode === 1) {
    return `${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh1})),${cMask29});${kVar}=(${kVar}*${cfg.mul}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh2}));`;
  }
  return `${kVar}=(${kVar}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh1}));${kVar}=(${kVar}*${cfg.mul})%${cM29};${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh2})),${cMask29});`;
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
 * Encrypts the API/global/string manifest using 256-byte RC4 KSA + PRGA + additive CBC
 * keyed by (apiSeed + payloadFingerprintHash) % 2^32, then Base85-encodes & splits it into 2 chunks.
 */
function buildPayloadCoupledManifest(entries, b85Alpha, mHash, rng) {
  const apiSeed = rng.int(100000, 0x7fffffff);
  const apiMul = 4 * rng.int(25000, 240000) + 1;
  const apiInc = 2 * rng.int(5000, 490000) + 1;
  const apiIv = rng.int(11, 245);
  const apiStep = 2 * rng.int(5, 117) + 1;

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

  // Derive 16-byte KSA key coupled with the scattered payload fingerprint
  let st = ((apiSeed + mHash) % 4294967296) >>> 0;
  const mKey = new Array(16);
  for (let i = 0; i < 16; i++) {
    st = (st * apiMul + apiInc) % 4294967296;
    mKey[i] = Math.floor(st / 65536) % 256;
  }

  const rcS = new Uint8Array(256);
  for (let i = 0; i < 256; i++) rcS[i] = i;
  let rj = 0;
  for (let i = 0; i < 256; i++) {
    rj = (rj + rcS[i] + mKey[i % 16]) % 256;
    const tmp = rcS[i];
    rcS[i] = rcS[rj];
    rcS[rj] = tmp;
  }

  const encBuf = Buffer.allocUnsafe(plain.length);
  let ri = 0;
  rj = 0;
  let prev = apiIv & 255;
  for (let i = 0; i < plain.length; i++) {
    ri = (ri + 1) % 256;
    rj = (rj + rcS[ri]) % 256;
    const tmp = rcS[ri];
    rcS[ri] = rcS[rj];
    rcS[rj] = tmp;
    const rk = rcS[(rcS[ri] + rcS[rj]) % 256];
    const eb = (plain[i] + rk + prev + ((i * apiStep) % 256)) % 256;
    encBuf[i] = eb;
    prev = eb;
  }

  const fullB85 = encodeBase85(encBuf, b85Alpha);
  const splitAt = Math.floor(fullB85.length / 2);

  return {
    part1: `"${fullB85.slice(0, splitAt)}"`,
    part2: `"${fullB85.slice(splitAt)}"`,
    apiSeed,
    apiMul,
    apiInc,
    apiIv,
    apiStep,
    tpGlobal,
    tpLib,
    tpStr,
  };
}

export function buildLuauVmWrapper(encryptedRaw, buildLayout, options = {}) {
  const rng = createFastRng();
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const b85Alpha = buildLayout.b85Alpha;
  const signedSub = (n) => (n >= 0 ? `-${n}` : `+${-n}`);

  // Slice encrypted bytecode into Base85 chunks (scattered across CFF states, zero top-level table)
  const rawBuf = Buffer.from(encryptedRaw, 'latin1');
  const rawLen = rawBuf.length;
  const sliceCount = rawLen < 16 ? 1 : Math.min(12, Math.max(2, Math.ceil(rawLen / 16384)));
  const sliceSize = Math.max(4, Math.ceil(rawLen / sliceCount / 4) * 4);
  const payloadSlices = [];
  for (let off = 0; off < rawLen; off += sliceSize) {
    const end = Math.min(rawLen, off + sliceSize);
    payloadSlices.push({
      off,
      b85: encodeBase85(rawBuf, b85Alpha, off, end),
    });
  }

  // Exact 53-bit fingerprint of all payload Base85 chunks (couples manifest key to payload integrity)
  const mHashSeed = rng.int(100000, 0x7fffffff);
  const mHashMul = 2 * rng.int(32768, 262140) + 1;
  let mHash = mHashSeed >>> 0;
  for (const sl of payloadSlices) {
    const str = sl.b85;
    for (let i = 0; i < str.length; i++) {
      mHash = (mHash * mHashMul + str.charCodeAt(i) + (i + 1)) % 4294967296;
    }
  }

  const slotPool = shuffleArray(Array.from({ length: 240 }, (_, i) => i + 1), rng);
  let slotCursor = 0;
  const nextSlot = () => slotPool[slotCursor++];

  const AK = {
    bxor: nextSlot(),
    band: nextSlot(),
    rshift: nextSlot(),
    lshift: nextSlot(),
    lrotate: nextSlot(),
    bcreate: nextSlot(),
    breadu8: nextSlot(),
    bwriteu8: nextSlot(),
    bwriteu32: nextSlot(),
    breadf64: nextSlot(),
    bfill: nextSlot(),
    bcopy: nextSlot(),
    blen: nextSlot(),
    breadstr: nextSlot(),
    tunpack: nextSlot(),
    tpack: nextSlot(),
    tcreate: nextSlot(),
    tclear: nextSlot(),
    mfloor: nextSlot(),
    schar: nextSlot(),
    sbyte: nextSlot(),
    sgsub: nextSlot(),
    tonum: nextSlot(),
    tostr: nextSlot(),
    type: nextSlot(),
    getmt: nextSlot(),
    next: nextSlot(),
    pcall: nextSlot(),
    error: nextSlot(),
    dbgInfo: nextSlot(),
    gGame: nextSlot(),
    gWs: nextSlot(),
    gInst: nextSlot(),
    gV3: nextSlot(),
    gCf: nextSlot(),
    gC3: nextSlot(),
    gU2: nextSlot(),
    gTi: nextSlot(),
    gEnum: nextSlot(),
    gTask: nextSlot(),
    gMath: nextSlot(),
    gStr: nextSlot(),
    gBit32: nextSlot(),
    gTbl: nextSlot(),
    sIter: nextSlot(),
    sCall: nextSlot(),
    sErrPat: nextSlot(),
    sErrTag: nextSlot(),
    dBor: nextSlot(),
    dBnot: nextSlot(),
    dRrot: nextSlot(),
  };

  const errorTag =
    typeof options.errorTag === 'string' && options.errorTag.trim()
      ? options.errorTag.trim()
      : DEFAULT_ERROR_TAG;

  const manifestSpecs = [
    { kind: 'lib', slot: AK.bxor, lib: 'bit32', fn: 'bxor' },
    { kind: 'lib', slot: AK.band, lib: 'bit32', fn: 'band' },
    { kind: 'lib', slot: AK.rshift, lib: 'bit32', fn: 'rshift' },
    { kind: 'lib', slot: AK.lshift, lib: 'bit32', fn: 'lshift' },
    { kind: 'lib', slot: AK.lrotate, lib: 'bit32', fn: 'lrotate' },
    { kind: 'lib', slot: AK.bcreate, lib: 'buffer', fn: 'create' },
    { kind: 'lib', slot: AK.breadu8, lib: 'buffer', fn: 'readu8' },
    { kind: 'lib', slot: AK.bwriteu8, lib: 'buffer', fn: 'writeu8' },
    { kind: 'lib', slot: AK.bwriteu32, lib: 'buffer', fn: 'writeu32' },
    { kind: 'lib', slot: AK.breadf64, lib: 'buffer', fn: 'readf64' },
    { kind: 'lib', slot: AK.bfill, lib: 'buffer', fn: 'fill' },
    { kind: 'lib', slot: AK.bcopy, lib: 'buffer', fn: 'copy' },
    { kind: 'lib', slot: AK.blen, lib: 'buffer', fn: 'len' },
    { kind: 'lib', slot: AK.breadstr, lib: 'buffer', fn: 'readstring' },
    { kind: 'lib', slot: AK.tunpack, lib: 'table', fn: 'unpack' },
    { kind: 'lib', slot: AK.tpack, lib: 'table', fn: 'pack' },
    { kind: 'lib', slot: AK.tcreate, lib: 'table', fn: 'create' },
    { kind: 'lib', slot: AK.tclear, lib: 'table', fn: 'clear' },
    { kind: 'lib', slot: AK.mfloor, lib: 'math', fn: 'floor' },
    { kind: 'lib', slot: AK.schar, lib: 'string', fn: 'char' },
    { kind: 'lib', slot: AK.sbyte, lib: 'string', fn: 'byte' },
    { kind: 'lib', slot: AK.sgsub, lib: 'string', fn: 'gsub' },
    { kind: 'lib', slot: AK.dbgInfo, lib: 'debug', fn: 'info' },
    { kind: 'global', slot: AK.tonum, name: 'tonumber' },
    { kind: 'global', slot: AK.tostr, name: 'tostring' },
    { kind: 'global', slot: AK.type, name: 'type' },
    { kind: 'global', slot: AK.getmt, name: 'getmetatable' },
    { kind: 'global', slot: AK.next, name: 'next' },
    { kind: 'global', slot: AK.pcall, name: 'pcall' },
    { kind: 'global', slot: AK.error, name: 'error' },
    { kind: 'global', slot: AK.gGame, name: 'game' },
    { kind: 'global', slot: AK.gWs, name: 'workspace' },
    { kind: 'global', slot: AK.gInst, name: 'Instance' },
    { kind: 'global', slot: AK.gV3, name: 'Vector3' },
    { kind: 'global', slot: AK.gCf, name: 'CFrame' },
    { kind: 'global', slot: AK.gC3, name: 'Color3' },
    { kind: 'global', slot: AK.gU2, name: 'UDim2' },
    { kind: 'global', slot: AK.gTi, name: 'TweenInfo' },
    { kind: 'global', slot: AK.gEnum, name: 'Enum' },
    { kind: 'global', slot: AK.gTask, name: 'task' },
    { kind: 'global', slot: AK.gMath, name: 'math' },
    { kind: 'global', slot: AK.gStr, name: 'string' },
    { kind: 'global', slot: AK.gBit32, name: 'bit32' },
    { kind: 'global', slot: AK.gTbl, name: 'table' },
    { kind: 'str', slot: AK.sIter, value: '__iter' },
    { kind: 'str', slot: AK.sCall, value: '__call' },
    { kind: 'str', slot: AK.sErrPat, value: '^.-:%d+:%s*' },
    { kind: 'str', slot: AK.sErrTag, value: `[${errorTag}]: ` },
    { kind: 'lib', slot: AK.dBor, lib: 'bit32', fn: 'bor' },
    { kind: 'lib', slot: AK.dBnot, lib: 'bit32', fn: 'bnot' },
    { kind: 'lib', slot: AK.dRrot, lib: 'bit32', fn: 'rrotate' },
  ];

  const extraDecoySpecs = [
    { kind: 'lib', lib: 'bit32', fn: 'countlz' },
    { kind: 'lib', lib: 'bit32', fn: 'countrz' },
    { kind: 'lib', lib: 'buffer', fn: 'fromstring' },
    { kind: 'lib', lib: 'buffer', fn: 'tostring' },
    { kind: 'lib', lib: 'buffer', fn: 'readu16' },
    { kind: 'lib', lib: 'buffer', fn: 'writeu16' },
    { kind: 'lib', lib: 'buffer', fn: 'readu32' },
    { kind: 'lib', lib: 'buffer', fn: 'writestring' },
    { kind: 'lib', lib: 'buffer', fn: 'readf32' },
    { kind: 'lib', lib: 'buffer', fn: 'writef32' },
    { kind: 'lib', lib: 'table', fn: 'move' },
    { kind: 'lib', lib: 'table', fn: 'insert' },
    { kind: 'lib', lib: 'table', fn: 'concat' },
    { kind: 'lib', lib: 'string', fn: 'match' },
    { kind: 'lib', lib: 'string', fn: 'find' },
    { kind: 'lib', lib: 'string', fn: 'format' },
    { kind: 'lib', lib: 'coroutine', fn: 'create' },
    { kind: 'lib', lib: 'coroutine', fn: 'resume' },
    { kind: 'lib', lib: 'coroutine', fn: 'yield' },
    { kind: 'global', name: 'pairs' },
    { kind: 'global', name: 'ipairs' },
    { kind: 'global', name: 'xpcall' },
    { kind: 'global', name: 'select' },
    { kind: 'global', name: 'rawget' },
    { kind: 'global', name: 'rawset' },
  ];
  for (const d of shuffleArray(extraDecoySpecs, rng).slice(0, 22)) {
    manifestSpecs.push({ ...d, slot: nextSlot() });
  }

  const apiMeta = buildPayloadCoupledManifest(manifestSpecs, b85Alpha, mHash, rng);

  // Runtime-derived magic constants (hides 85, 7225, 614125, 52200625, 256, 65536, 536870912, 4294967296)
  const seedA = rng.int(120000, 890000);
  const seedB = rng.int(120000, 890000);
  const delta85 = seedA - 85;
  const delta256 = seedB - 256;

  // Pure A-Z a-z outer IIFE locals (total ~103 locals, well under Luau's 200-local cap)
  const op = createAlphaPool(rng);
  const P = { kA: op(), kB: op() };
  const M = {
    c85: op(), c85_2: op(), c85_3: op(), c85_4: op(),
    c256: op(), c255: op(), c65k: op(), cM29: op(), cMask29: op(), cM32: op(),
  };
  const U = {
    env: op(),
    bxor: op(), band: op(), rshift: op(), lshift: op(), lrotate: op(),
    bcreate: op(), breadu8: op(), bwriteu8: op(), bwriteu32: op(), breadf64: op(),
    bfill: op(), bcopy: op(), blen: op(), breadstr: op(),
    tunpack: op(), tpack: op(), tcreate: op(), tclear: op(),
    mfloor: op(), schar: op(), sbyte: op(), sgsub: op(),
    tonum: op(), tostr: op(), type: op(), getmt: op(),
    next: op(), pcall: op(), error: op(), dbgInfo: op(),
    gGame: op(), gWs: op(), gInst: op(), gV3: op(), gCf: op(),
    gC3: op(), gU2: op(), gTi: op(), gEnum: op(), gTask: op(),
    gMath: op(), gStr: op(), gBit32: op(), gTbl: op(),
    sIter: op(), sCall: op(), sErrPat: op(), sErrTag: op(),
    dBor: op(), dBnot: op(), dRrot: op(),
    kDispMask: op(), kArgKey: op(), kStrKey: op(),
    kVKey: op(), kVKey2: op(), kStrInvSbox: op(),
    kPmix: op(), kMain: op(), kProtoCache: op(),
    fnCore: op(), fnVm: op(),
  };
  const B = {
    bSb: op(), bSc: op(), bMap: op(), bSlices: op(), bMHash: op(), bM1: op(), bM2: op(),
    bBytes: op(), bRawLen: op(), bSbox: op(), bInvSbox: op(),
    bRc4: op(), bHash: op(), bSchar: op(), bStrSeed: op(), bDecoyAcc: op(),
    cSt: op(), c1: op(), c2: op(), c3: op(), c4: op(), c5: op(), c6: op(), cI: op(), cJ: op(),
    p1: op(), p2: op(), p3: op(),
  };

  // Mode IDs for unified Core Dispatcher (merges readProto + decStr + errHandler + 2 decoys)
  const modeIds = [];
  while (modeIds.length < 5) {
    const cand = rng.int(13, 241);
    if (!modeIds.includes(cand)) modeIds.push(cand);
  }
  const [M_READ, M_STR, M_ERR, M_DEC1, M_DEC2] = modeIds;

  const sigMask = rng.int(0x100000, 0x7fffffff);
  const sigEnc = (C_CLOSURE_SIG ^ sigMask) >>> 0;

  // 1) Unified Core Dispatcher (merges Bytecode Deserializer + Lazy String Vault + Error Masking + Decoys)
  const coreDispatcherLua = (() => {
    const used = new Set([
      M.c255, M.cM29, M.cMask29, M.cM32,
      U.kDispMask, U.kArgKey, U.kPmix, U.kStrKey, U.kStrInvSbox,
      U.bxor, U.band, U.lshift, U.rshift, U.dBor, U.dRrot,
      U.tcreate, U.bcreate, U.bcopy, U.breadu8, U.bwriteu8, U.breadf64, U.breadstr, U.bfill,
      U.type, U.sgsub, U.sErrPat, U.sErrTag, U.error,
    ]);
    const p = createAlphaPool(rng, used);
    const md = p(), x1 = p(), x2 = p(), x3 = p(), x4 = p(), x5 = p(), x6 = p(), x7 = p(), x8 = p();

    // Branch A: Bytecode Deserializer (M_READ)
    const readBranch = (() => {
      const rp = createAlphaPool(rng, new Set([...used, md, x1, x2]));
      const pos = rp(), rV = rp(), sg = rp(), vr = rp(), vm = rp(), vb = rp();
      const out = rp(), pk = rp(), kT = rp(), sb = rp(), sO = rp(), sL = rp(), sS = rp(), jt = rp();
      const c0 = rp(), c1 = rp(), c2 = rp(), c3 = rp(), uv = rp(), pr = rp();
      const n = rp(), i = rp(), tg = rp(), ro = rp(), ch = rp(), uN = rp(), j = rp(), bLn = rp(), bl = rp(), u0 = rp();
      const { colOff, tags } = buildLayout;

      const rVFn = `local function ${rV}(${sg})local ${vr},${vm},${vb}=0,1,0;repeat ${vb}=${U.breadu8}(${x1},${pos});${pos}=${pos}+1;${vr}=${vr}+(${vb}%128)*${vm};${vm}=${vm}*128;until ${vb}<128;if ${sg} then if ${vr}%2==0 then return ${vr}/2;end;return -(${vr}+1)/2;end;return ${vr};end;`;

      const headerPart = buildLayout.headerOrder
        .map((field) => {
          if (field === 'numParams') return `${out}[${S.numParams}]=${rV}();`;
          if (field === 'isVararg') return `${out}[${S.isVararg}]=${U.breadu8}(${x1},${pos});${pos}=${pos}+1;`;
          if (field === 'maxReg') return `${out}[${S.maxReg}]=${rV}();`;
          if (field === 'protoKey') return `${pk}=${U.bxor}(${U.breadu8}(${x1},${pos}),${U.kDispMask});${pos}=${pos}+1;${out}[${S.pKey}]=${pk};`;
          if (field === 'entryVm') return `${out}[${S.entryVm}]=${U.bxor}(${rV}(),${U.kDispMask});`;
          throw new Error(`Unknown headerOrder field: ${field}`);
        })
        .join('');

      const sectionPart = buildLayout.sectionOrder
        .map((sec) => {
          if (sec === 'consts') {
            return `${n}=${rV}();${kT}=${U.tcreate}(${n});${sO}={};${sL}={};${sS}={};for ${i}=1,${n} do ${tg}=${U.breadu8}(${x1},${pos});${pos}=${pos}+1;if ${tg}==${tags.nil} then ${kT}[${i}]=nil;elseif ${tg}==${tags.true} then ${kT}[${i}]=true;elseif ${tg}==${tags.false} then ${kT}[${i}]=false;elseif ${tg}==${tags.num} then ${kT}[${i}]=${U.breadf64}(${x1},${pos});${pos}=${pos}+8;elseif ${tg}==${tags.str} then ${sO}[${i}]=${rV}();${sL}[${i}]=${rV}();${sS}[${i}]=${rV}();end;end;${n}=${rV}();${sb}=${U.bcreate}(${n});if ${n}>0 then ${U.bcopy}(${sb},0,${x1},${pos},${n});${pos}=${pos}+${n};end;${out}[${S.K}]=${kT};${out}[${S.SB}]=${sb};${out}[${S.sOff}]=${sO};${out}[${S.sLen}]=${sL};${out}[${S.sSalt}]=${sS};`;
          }
          if (sec === 'jt') {
            return `${n}=${rV}();${jt}=${U.tcreate}(${n});for ${i}=1,${n} do ${jt}[${i}]=${rV}();end;${out}[${S.JT}]=${jt};`;
          }
          if (sec === 'code') {
            return `${n}=${rV}();${c0},${c1},${c2},${c3}=${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n});for ${i}=1,${n} do ${ro}=(${i}*${buildLayout.argStep}+${pk})%${buildLayout.rMod1};${c0}[${i}]=${rV}(true)${signedSub(colOff[0])}-${U.kArgKey}-${ro};${c1}[${i}]=${rV}(true)${signedSub(colOff[1])}+${U.kArgKey}+${ro};${c2}[${i}]=${rV}(true)${signedSub(colOff[2])}-${U.kArgKey}-((${ro}*${buildLayout.rMul2})%${buildLayout.rMod2});${c3}[${i}]=${rV}(true)${signedSub(colOff[3])}+${U.kArgKey}+((${ro}*${buildLayout.rMul3})%${buildLayout.rMod3});end;${out}[${S.c0}]=${c0};${out}[${S.c1}]=${c1};${out}[${S.c2}]=${c2};${out}[${S.c3}]=${c3};`;
          }
          if (sec === 'upvalues') {
            return `${n}=${rV}();${uv}=${U.tcreate}(${n});for ${i}=1,${n} do ${u0}=${U.breadu8}(${x1},${pos});${pos}=${pos}+1;${uv}[${i}]={${u0},${rV}()};end;${out}[${S.uv}]=${uv};`;
          }
          if (sec === 'protos') {
            return `${n}=${rV}();${pr}=${U.tcreate}(${n});for ${i}=1,${n} do ${ch}=${U.tcreate}(${buildLayout.protoSlotCap});${uN}=${rV}();${uv}=${U.tcreate}(${uN});for ${j}=1,${uN} do ${u0}=${U.breadu8}(${x1},${pos});${pos}=${pos}+1;${uv}[${j}]={${u0},${rV}()};end;${ch}[${S.uv}]=${uv};${ch}[${S.blobSalt}]=${rV}();${bLn}=${rV}();${bl}=${U.bcreate}(${bLn});if ${bLn}>0 then ${U.bcopy}(${bl},0,${x1},${pos},${bLn});${pos}=${pos}+${bLn};end;${ch}[${S.blob}]=${bl};${pr}[${i}]=${ch};end;${out}[${S.protos}]=${pr};`;
          }
          throw new Error(`Unknown sectionOrder section: ${sec}`);
        })
        .join('');

      const foldPart = `if ${x2} then ${n}=(${pk}*${buildLayout.pTagM1}+#${out}[${S.c0}]*${buildLayout.pTagM2}+${out}[${S.maxReg}]*${buildLayout.pTagM3}+${out}[${S.numParams}]+#${out}[${S.JT}]*${buildLayout.pTagM4})%${M.cM32};${U.kPmix}=(${U.bxor}(${U.kPmix},${n})*${buildLayout.protoMixMul})%${M.cM32};end;`;

      return `local ${pos}=0;${rVFn}local ${out}=${U.tcreate}(${buildLayout.protoSlotCap});local ${pk}=0;local ${kT},${sb},${sO},${sL},${sS},${jt},${c0},${c1},${c2},${c3},${uv},${pr},${n},${i},${tg},${ro},${ch},${uN},${j},${bLn},${bl},${u0};${headerPart}${sectionPart}${foldPart}return ${out};`;
    })();

    // Branch B: Lazy String Vault Decoder (M_STR)
    const strBranch = (() => {
      const sp = createAlphaPool(rng, new Set([...used, md, x1, x2, x3, x4, x5, x6, x7, x8]));
      const off = sp(), ln = sp(), slt = sp(), k = sp(), prv = sp(), res = sp(), tmp = sp(), j = sp(), enc = sp(), ks = sp();
      const sc = buildLayout.strCipher;
      const stepLua = emitStreamStepLua(k, sc, U.bxor, U.band, U.lshift, U.rshift, M.cM29, M.cMask29);

      return [
        `local ${off}=${x3}[${x8}];`,
        `if ${off}~=nil then `,
        `local ${ln}=${x4}[${x8}];`,
        `local ${slt}=${x5}[${x8}];`,
        `local ${k}=${U.band}(${U.bxor}((${U.kStrKey}+${x6}*${sc.pkMul}+${x8}*${buildLayout.strIdxStep})%${M.cM29},${x7},${slt}),${M.cMask29});`,
        `if ${k}==0 then ${k}=${sc.fallback};end;`,
        `local ${prv}=${U.band}(${U.bxor}(${slt},${x6},${U.band}(${x7},${M.c255})),${M.c255});`,
        `local ${res}="";`,
        `if ${ln}>0 then `,
        `local ${tmp}=${U.bcreate}(${ln});`,
        `for ${j}=0,${ln}-1 do `,
        stepLua,
        `local ${enc}=${U.breadu8}(${x2},${off}+${j});`,
        `local ${ks}=${U.band}(${U.bxor}(${U.band}(${k},${M.c255}),${U.band}(${U.rshift}(${k},${sc.keyShift}),${M.c255}),${prv}),${M.c255});`,
        `${U.bwriteu8}(${tmp},${j},${U.kStrInvSbox}[${U.bxor}(${enc},${ks})]);`,
        `${prv}=${enc};`,
        `end;`,
        `${res}=${U.breadstr}(${tmp},0,${ln});`,
        `${U.bfill}(${tmp},0,0);`,
        `${U.bfill}(${x2},${off},0,${ln});`,
        `end;`,
        `${x1}[${x8}]=${res};`,
        `${x3}[${x8}]=nil;${x4}[${x8}]=nil;${x5}[${x8}]=nil;`,
        `return ${res};`,
        `end;`,
        `return ${x1}[${x8}];`,
      ].join('');
    })();

    // Branch C: Error Masking (M_ERR)
    const errBranch = `if ${U.type}(${x1})==${U.type}("")then ${x1}=${U.sgsub}(${x1},${U.sErrPat},${U.sErrTag});end;${U.error}(${x1},0);`;

    // Decoy Branches D & E (realistic buffer/key operations inside same dispatcher)
    const dp = createAlphaPool(rng, new Set([...used, md, x1, x2, x3]));
    const d1 = dp(), d2 = dp(), d3 = dp();
    const dec1Branch = `local ${d1}=${U.bxor}(${x1} or ${rng.int(1000, 65000)},${x2} or ${rng.int(1000, 65000)});for ${d2}=1,8 do ${d1}=${U.dRrot}(${U.dBor}(${U.bxor}(${d1},${d2}*${rng.int(17, 251)}),${U.band}(${d1},${M.c255})),${rng.int(3, 19)});end;return ${d1};`;
    const dec2Branch = `local ${d3}=${U.tcreate}(8);local ${d1}=${x1} or ${rng.int(1000, 65000)};for ${d2}=1,8 do ${d1}=(${d1}*${buildLayout.arxMul}+${rng.int(100, 9999)})%${M.cM32};${d3}[${d2}]=${U.band}(${d1},${M.c255});end;return ${d3};`;

    const modeCases = [
      { id: M_READ, body: readBranch },
      { id: M_STR, body: strBranch },
      { id: M_ERR, body: errBranch },
      { id: M_DEC1, body: dec1Branch },
      { id: M_DEC2, body: dec2Branch },
    ].sort((a, b) => a.id - b.id);

    function buildModeTree(lo, hi) {
      if (lo === hi) return modeCases[lo].body;
      const mid = Math.floor((lo + hi) / 2);
      const pv = modeCases[mid].id;
      const left = buildModeTree(lo, mid);
      const right = buildModeTree(mid + 1, hi);
      return rng.int(0, 2) === 0
        ? `if ${md}<=${pv} then ${left}else ${right}end;`
        : `if ${md}>${pv} then ${right}else ${left}end;`;
    }

    return `function(${md},${x1},${x2},${x3},${x4},${x5},${x6},${x7},${x8})${buildModeTree(0, modeCases.length - 1)}end`;
  })();

  // 2) Private VM Closure Factory (sparse per-bank wire opcodes + realistic decoys + 20 superops)
  const wrapProtoFnLua = (() => {
    const used = new Set([
      M.c255, M.cM29, M.cMask29,
      U.kProtoCache, U.kVKey, U.kVKey2, U.kStrInvSbox,
      U.fnCore, U.fnVm,
      U.bxor, U.band, U.rshift, U.lshift,
      U.blen, U.breadu8, U.bwriteu8, U.bfill,
      U.tunpack, U.tpack, U.tcreate, U.mfloor,
      U.tonum, U.tostr, U.type, U.getmt, U.next, U.env,
      U.gGame, U.gWs, U.gInst, U.gV3, U.gCf,
      U.gC3, U.gU2, U.gTi, U.gEnum, U.gTask,
      U.gMath, U.gStr, U.gBit32, U.gTbl,
      U.sIter, U.sCall,
    ]);
    const p = createAlphaPool(rng, used);
    const L = {
      proto: p(), upvals: p(), parentVk: p(), cached: p(), lazyRun: p(),
      dec: p(), bl: p(), sl: p(), dk: p(), prv: p(), dln: p(), dj: p(), enc: p(), dks: p(),
      K: p(), SB: p(), sOff: p(), sLen: p(), sSalt: p(), JT: p(), pKey: p(),
      c0: p(), c1: p(), c2: p(), c3: p(),
      protos: p(), numParams: p(), isVararg: p(), maxReg: p(), entryVm: p(),
      R: p(), varargs: p(), varargCount: p(), args: p(),
      pc: p(), top: p(), vm: p(), vk1: p(), vk2: p(),
      op: p(), A: p(), B: p(), C: p(),
      i: p(), t1: p(), t2: p(), t3: p(), t4: p(),
    };

    const cCols = [L.c0, L.c1, L.c2, L.c3];
    const getK = (idxExpr) =>
      `(${L.K}[${idxExpr}] or ${U.fnCore}(${M_STR},${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.pKey},${L.vk1},${idxExpr}))`;

    const blkStepLua = emitStreamStepLua(L.t1, buildLayout.blkCipher, U.bxor, U.band, U.lshift, U.rshift, M.cM29, M.cMask29);
    const bc = buildLayout.blobCipher;
    const blobStepLua = emitStreamStepLua(L.dk, bc, U.bxor, U.band, U.lshift, U.rshift, M.cM29, M.cMask29);

    const { blkShifts, blkSigns, unpackBias, unpackShiftB, unpackShiftC } = buildLayout;
    const blkColDelta = (colIdx) => {
      const sh = blkShifts[colIdx];
      const expr =
        sh === 0
          ? `${U.band}(${L.t1},${M.c255})`
          : `${U.band}(${U.rshift}(${L.t1},${sh}),${M.c255})`;
      const invSign = blkSigns[colIdx] === 1 ? '-' : '+';
      return `${cCols[colIdx]}[${L.t2}]=${cCols[colIdx]}[${L.t2}]${invSign}${expr};`;
    };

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

      // Realistic decoy VM handlers indistinguishable from live instructions
      if (slot.kind === 'decoy') {
        const decoys = [
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.t1}=${U.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${L.R}[${sC}];`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sC}]);`,
          `${L.R}[${sA}]=${U.env}[${getK(sB)}](${L.R}[${sC}]);`,
          `if ${L.R}[${sA}]~=${getK(sC)} then ${L.pc}=${sB};end;`,
          `if not(${L.R}[${sA}]<${L.R}[${sC}])then ${L.pc}=${sB};end;`,
          `${L.R}[${sA}]=${L.R}[${sB}]+${L.K}[${sC}];`,
          `${L.R}[${sA}]=${L.R}[${sB}]*${L.K}[${sC}];`,
          `${L.R}[${sA}]=${L.R}[${sB}]..${L.R}[${sC}];`,
          `${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};`,
          `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`,
          `${L.t1}=${L.R}[${sA}];${L.t1}[${L.R}[${sB}]]=${L.R}[${sC}];`,
          `${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];`,
          `${L.t1}=${L.R}[${sB}];if ${L.t1} then ${L.R}[${sA}]=${L.t1}[${getK(sC)}];end;`,
          `${L.R}[${sA}]=${U.tostr}(${L.R}[${sB}]);${L.R}[${sA}+1]=#${L.R}[${sA}];`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}==${L.R}[${sC}]);`,
          `if ${L.R}[${sA}] then ${L.pc}=${sB};end;`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}-${L.R}[${sC}];`,
        ];
        return decoys[slot.variant % decoys.length];
      }

      const ver = slot.variant;
      switch (slot.name) {
        case 'NOP':
          return `${L.top}=${L.top};`;
        case 'KEY_STEP':
          return `${L.t1}=(${L.vk1}*${buildLayout.vkStepMul}+${buildLayout.vkStepAdd}+${sA})%${M.cM29};${L.vk1}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${buildLayout.vkStepShift}));`;
        case 'DECRYPT_BLK': {
          const opColArr = cCols[bank.colPerm[0]];
          const d0 = blkColDelta(0), d1 = blkColDelta(1), d2 = blkColDelta(2), d3 = blkColDelta(3);
          if (ver === 1) {
            return `${L.t1}=${U.bxor}(${L.vk2},${L.vk1},${sA});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${blkStepLua}${d3}${d2}${d1}${d0}${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${bank.nopWireId};`;
          }
          return `${L.t1}=${U.bxor}(${sA},${L.vk1},${L.vk2});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${blkStepLua}${d0}${d1}${d2}${d3}${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${bank.nopWireId};`;
        }
        case 'UNPACK_INST': {
          const colOp = cCols[bank.colPerm[0]];
          const colP0 = cCols[bank.colPerm[1]];
          const colP1 = cCols[bank.colPerm[2]];
          const colP2 = cCols[bank.colPerm[3]];
          const wireExpr = `${U.rshift}(${L.t1},20)*${bank.opMul}+${bank.opOff}`;
          if (ver === 1) {
            return `${L.t3}=${U.bxor}(${L.vk2},${L.vk1});${L.t2}=${L.pc}-1;${L.t1}=${U.bxor}(${sA},${U.band}(${L.t3},268435455),${buildLayout.unpackMaskA});${colP2}[${L.t2}]=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},${unpackShiftC}),1048575),${buildLayout.unpackMaskC})-${unpackBias};${colP1}[${L.t2}]=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},${unpackShiftB}),1048575),${buildLayout.unpackMaskB})-${unpackBias};${colP0}[${L.t2}]=${U.band}(${L.t1},1048575)-${unpackBias};${colOp}[${L.t2}]=${wireExpr};${L.pc}=${L.t2};`;
          }
          return `${L.t3}=${U.bxor}(${L.vk1},${L.vk2});${L.t2}=${L.pc}-1;${L.t1}=${U.bxor}(${sA},${U.band}(${L.t3},268435455),${buildLayout.unpackMaskA});${colOp}[${L.t2}]=${wireExpr};${colP0}[${L.t2}]=${U.band}(${L.t1},1048575)-${unpackBias};${colP1}[${L.t2}]=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},${unpackShiftB}),1048575),${buildLayout.unpackMaskB})-${unpackBias};${colP2}[${L.t2}]=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},${unpackShiftC}),1048575),${buildLayout.unpackMaskC})-${unpackBias};${L.pc}=${L.t2};`;
        }
        case 'FLOW_GO':
          if (ver === 1) {
            return `${L.t1}=(${sA}+${buildLayout.vk2StepAdd}+${L.vk1}*${buildLayout.vk2StepMul})%${M.cM29};${L.vk2}=${U.bxor}(${U.rshift}(${L.t1},${buildLayout.vk2StepShift}),${L.t1});${L.t2}=${U.bxor}(${U.band}(${L.vk2},1048575),${sB})-${sC};${L.t3}=${U.bxor}(${U.band}(${U.bxor}((${L.t2}*${buildLayout.jtStep})%1073741824,${buildLayout.jtMask},${L.vk2},${L.vk1}),1073741823),${L.JT}[${L.t2}]);${L.t4}=${U.rshift}(${L.t3},20);${L.pc}=${U.band}(${L.t3},1048575);if ${L.vm}~=${L.t4} then ${L.vm}=${L.t4};break;end;`;
          }
          return `${L.t1}=(${L.vk1}*${buildLayout.vk2StepMul}+${buildLayout.vk2StepAdd}+${sA})%${M.cM29};${L.vk2}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${buildLayout.vk2StepShift}));${L.t2}=${U.bxor}(${sB},${U.band}(${L.vk2},1048575))-${sC};${L.t3}=${U.bxor}(${L.JT}[${L.t2}],${U.band}(${U.bxor}(${L.vk1},${L.vk2},${buildLayout.jtMask},(${L.t2}*${buildLayout.jtStep})%1073741824),1073741823));${L.pc}=${U.band}(${L.t3},1048575);${L.t4}=${U.rshift}(${L.t3},20);if ${L.t4}~=${L.vm} then ${L.vm}=${L.t4};break;end;`;
        case 'VK_OPAQUE':
          if (ver === 1) return `if ${sC}==${U.band}(${sA},${U.bxor}(${L.vk2},${L.vk1}))then ${L.pc}=${sB};end;`;
          return `if ${U.band}(${U.bxor}(${L.vk1},${L.vk2}),${sA})==${sC} then ${L.pc}=${sB};end;`;
        case 'LOADN_VK':
          if (ver === 1) return `${L.t1}=${U.bxor}(${L.vk2},${L.vk1},${sB});${L.R}[${sA}]=${L.t1}-${sC};`;
          return `${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};`;

        case 'LOAD_GAME': return `${L.R}[${sA}]=${U.gGame};`;
        case 'LOAD_WS': return `${L.R}[${sA}]=${U.gWs};`;
        case 'LOAD_INST': return `${L.R}[${sA}]=${U.gInst};`;
        case 'LOAD_V3': return `${L.R}[${sA}]=${U.gV3};`;
        case 'LOAD_CF': return `${L.R}[${sA}]=${U.gCf};`;
        case 'LOAD_C3': return `${L.R}[${sA}]=${U.gC3};`;
        case 'LOAD_U2': return `${L.R}[${sA}]=${U.gU2};`;
        case 'LOAD_TI': return `${L.R}[${sA}]=${U.gTi};`;
        case 'LOAD_ENUM': return `${L.R}[${sA}]=${U.gEnum};`;
        case 'LOAD_TASK': return `${L.R}[${sA}]=${U.gTask};`;
        case 'LOAD_MATH': return `${L.R}[${sA}]=${U.gMath};`;
        case 'LOAD_STR': return `${L.R}[${sA}]=${U.gStr};`;
        case 'LOAD_BIT32': return `${L.R}[${sA}]=${U.gBit32};`;
        case 'LOAD_TBL': return `${L.R}[${sA}]=${U.gTbl};`;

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
          return `${L.R}[${sA}]=${U.env}[${getK(sB)}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+1;`;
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
          return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${L.R}[${sB2}];${L.t2}=${sA2};${L.R}[${L.t2}+1]=${L.t1};${L.R}[${L.t2}]=${L.t1}[${getK(sC2)}];${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_NEWT_SETFK': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]={};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_LOADN2': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};${L.R}[${sA2}]=${U.bxor}(${sB2},${L.vk1},${L.vk2})-${sC2};${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_GETF_CALL1': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${sA2};${L.t2}=${sB2};${L.t3}=${sC2};${L.pc}=${L.pc}+1;${L.R}[${L.t1}]=${L.R}[${L.t2}](${L.R}[${L.t3}]);`;
        }
        case 'FUSE_LOADK_SETF': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_GETF_GETT': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${L.R}[${sC2}]];${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_SELF_CALL1': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.t2}=${sA2};${L.t3}=${sB2};${L.t4}=${sC2};${L.pc}=${L.pc}+1;${L.R}[${L.t2}]=${L.R}[${L.t3}](${L.R}[${L.t4}]);`;
        }
        case 'FUSE_LOADK_CALL2': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${getK(sB)};${L.t1}=${sA2};${L.t2}=${sB2};${L.t3}=${sC2};${L.pc}=${L.pc}+1;if ${L.t3}==0 then ${L.R}[${L.t2}](${L.R}[${L.t2}+1],${L.R}[${L.t2}+2]);else ${L.R}[${L.t1}]=${L.R}[${L.t2}](${L.R}[${L.t2}+1],${L.R}[${L.t2}+2]);end;`;
        }
        case 'FUSE_MOVE_CALL2': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${L.R}[${sB}];${L.t1}=${sA2};${L.t2}=${sB2};${L.t3}=${sC2};${L.pc}=${L.pc}+1;if ${L.t3}==0 then ${L.R}[${L.t2}](${L.R}[${L.t2}+1],${L.R}[${L.t2}+2]);else ${L.R}[${L.t1}]=${L.R}[${L.t2}](${L.R}[${L.t2}+1],${L.R}[${L.t2}+2]);end;`;
        }
        case 'FUSE_SETF2': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}][${getK(sB)}]=${L.R}[${sC}];${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_GETT_GETF': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];${L.pc}=${L.pc}+1;`;
        }
        case 'FUSE_LOADK_CALL1': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${getK(sB)};${L.t1}=${sA2};${L.t2}=${sB2};${L.t3}=${sC2};${L.pc}=${L.pc}+1;${L.R}[${L.t1}]=${L.R}[${L.t2}](${L.R}[${L.t3}]);`;
        }
        case 'FUSE_MOVE_CALL1': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${L.R}[${sB}];${L.t1}=${sA2};${L.t2}=${sB2};${L.t3}=${sC2};${L.pc}=${L.pc}+1;${L.R}[${L.t1}]=${L.R}[${L.t2}](${L.R}[${L.t3}]);`;
        }
        case 'FUSE_GAME_SELF': {
          const [sA2, sB2, sC2] = getTailOperands();
          return `${L.R}[${sA}]=${U.gGame};${L.t1}=${L.R}[${sB2}];${L.t2}=${sA2};${L.R}[${L.t2}+1]=${L.t1};${L.R}[${L.t2}]=${L.t1}[${getK(sC2)}];${L.pc}=${L.pc}+1;`;
        }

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
          if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${U.env}[${L.t1}];`;
          return `${L.R}[${sA}]=${U.env}[${getK(sB)}];`;
        case 'SETGLOBAL':
          if (ver === 1) return `${L.t1}=${getK(sB)};${U.env}[${L.t1}]=${L.R}[${sA}];`;
          return `${U.env}[${getK(sB)}]=${L.R}[${sA}];`;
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
          if (ver === 1) return `${L.t1}=${U.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
          return `${L.R}[${sA}]=${U.env}[${getK(sB)}][${getK(sC)}];`;
        case 'GETGSELF':
          if (ver === 1) return `${L.t1}=${U.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+1]=${L.t1};`;
          return `${L.t1}=${U.env}[${getK(sB)}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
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
          return `${L.R}[${sA}]=${U.mfloor}(${L.R}[${sB}]/${L.R}[${sC}]);`;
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
          return `${L.R}[${sA}]=${U.tostr}(${L.R}[${sB}]);`;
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
          if (ver === 1) {
            return `${L.t1}=${L.R}[${sB}];if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);end;`;
          }
          return `if ${sC}==0 then ${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2]);else ${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2]);end;`;
        case 'CALL3':
          if (ver === 1) {
            return `${L.t1}=${L.R}[${sB}];if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);end;`;
          }
          return `if ${sC}==0 then ${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);else ${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);end;`;
        case 'CALLUV1':
          if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
          return `${L.R}[${sA}]=${L.upvals}[${sB}](${L.R}[${sC}]);`;
        case 'CALLUV1B':
          return `${L.R}[${sA}]=${L.upvals}[${sB}][1](${L.R}[${sC}]);`;
        case 'CALLG1':
          if (ver === 1) return `${L.t1}=${U.env}[${getK(sB)}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
          return `${L.R}[${sA}]=${U.env}[${getK(sB)}](${L.R}[${sC}]);`;
        case 'CALL':
          if (ver === 1) {
            return `${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};${L.t4}=${L.R}[${sA}];if ${sC}==0 then if ${L.t2}>0 then ${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.t4}();end;elseif ${sC}==1 then if ${L.t2}>0 then ${L.R}[${sA}]=${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]=${L.t4}();end;else if ${L.t2}>0 then ${L.t1}=${U.tpack}(${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2})));else ${L.t1}=${U.tpack}(${L.t4}());end;if ${sC}==-1 then ${L.t3}=${L.t1}.n;for ${L.i}=1,${L.t3} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-1;else for ${L.i}=1,${sC} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;end;end;`;
          }
          return `${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};if ${sC}==0 then if ${L.t2}>0 then ${L.R}[${sA}](${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]();end;elseif ${sC}==1 then if ${L.t2}>0 then ${L.R}[${sA}]=${L.R}[${sA}](${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]=${L.R}[${sA}]();end;else if ${L.t2}>0 then ${L.t1}=${U.tpack}(${L.R}[${sA}](${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2})));else ${L.t1}=${U.tpack}(${L.R}[${sA}]());end;if ${sC}==-1 then ${L.t3}=${L.t1}.n;for ${L.i}=1,${L.t3} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-1;else for ${L.i}=1,${sC} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;end;end;`;
        case 'RETURN':
          if (ver === 1) {
            return `if ${sB}==0 then return;elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${U.tunpack}(${L.R},${sA},${L.top});else return;end;elseif ${sB}==1 then return ${L.R}[${sA}];else return ${U.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
          }
          return `if ${sB}==0 then return;elseif ${sB}==1 then return ${L.R}[${sA}];elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${U.tunpack}(${L.R},${sA},${L.top});else return;end;else return ${U.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
        case 'CLOSURE':
          return `${L.t1}=${L.protos}[${sB}];${L.t2}=${L.t1}[${S.uv}];${L.t3}=${U.tcreate}(#${L.t2});for ${L.i}=1,#${L.t2} do ${L.t4}=${L.t2}[${L.i}];if ${L.t4}[1]==1 then ${L.t3}[${L.i}]=${L.R}[${L.t4}[2]];else ${L.t3}[${L.i}]=${L.upvals}[${L.t4}[2]];end;end;${L.R}[${sA}]=${U.fnVm}(${L.t1},${L.t3},${L.vk1});`;
        case 'VARARG':
          return `if ${sB}==-1 then for ${L.i}=1,${L.varargCount} do ${L.R}[${sA}+${L.i}-1]=${L.varargs}[${L.i}];end;${L.top}=${sA}+${L.varargCount}-1;else for ${L.i}=1,${sB} do ${L.R}[${sA}+${L.i}-1]=${L.i}<=${L.varargCount} and ${L.varargs}[${L.i}] or nil;end;end;`;
        case 'FORPREP':
          return `${L.R}[${sA}+1]=${U.tonum}(${L.R}[${sA}+1]);${L.R}[${sA}+2]=${U.tonum}(${L.R}[${sA}+2]);${L.R}[${sA}]=${U.tonum}(${L.R}[${sA}])-${L.R}[${sA}+2];${L.pc}=${sB};`;
        case 'FORLOOP':
          return `${L.t1}=${L.R}[${sA}+2];${L.t2}=${L.R}[${sA}]+${L.t1};${L.R}[${sA}]=${L.t2};if(${L.t1}>=0 and ${L.t2}<=${L.R}[${sA}+1])or(${L.t1}<0 and ${L.t2}>=${L.R}[${sA}+1])then ${L.R}[${sA}+3]=${L.t2};${L.pc}=${sB};end;`;
        case 'FORGPREP':
          return `if ${U.type}(${L.R}[${sA}])==${U.type}(${L.R})then ${L.t1}=${U.getmt}(${L.R}[${sA}]);if ${U.type}(${L.t1})==${U.type}(${L.R})and ${L.t1}[${U.sIter}]then ${L.R}[${sA}],${L.R}[${sA}+1],${L.R}[${sA}+2]=${L.t1}[${U.sIter}](${L.R}[${sA}]);elseif not(${U.type}(${L.t1})==${U.type}(${L.R})and ${L.t1}[${U.sCall}])then ${L.R}[${sA}+1]=${L.R}[${sA}];${L.R}[${sA}]=${U.next};${L.R}[${sA}+2]=nil;end;end;${L.pc}=${sB};`;
        case 'FORGLOOP':
          return `${L.t1}=${U.tpack}(${L.R}[${sA}](${L.R}[${sA}+1],${L.R}[${sA}+2]));if ${L.t1}[1]~=nil then ${L.R}[${sA}+2]=${L.t1}[1];for ${L.i}=1,${sC} do ${L.R}[${sA}+2+${L.i}]=${L.t1}[${L.i}];end;${L.pc}=${sB};end;`;
        default:
          throw new Error(`Unknown VM opcode handler: ${slot.name}`);
      }
    }

    // Frequency-weighted Binary Dispatch Tree using sparse wire IDs
    function buildBankDispatchTree(bank) {
      const sortedSlots = [...bank.allSlots].sort((a, b) => a.id - b.id);
      const prefix = new Float64Array(sortedSlots.length + 1);
      for (let i = 0; i < sortedSlots.length; i++) {
        prefix[i + 1] = prefix[i] + (sortedSlots[i].weight || 0) + 1;
      }

      function buildSubtree(lo, hi) {
        if (lo > hi) return '';
        if (lo === hi) return getHandlerBody(sortedSlots[lo], bank);

        const totalW = prefix[hi + 1] - prefix[lo];
        const target = prefix[lo] + totalW * 0.5;
        let mid = lo;
        let bestDiff = Infinity;
        for (let k = lo; k < hi; k++) {
          const diff = Math.abs(prefix[k + 1] - target);
          if (diff < bestDiff) {
            bestDiff = diff;
            mid = k;
          }
        }

        const pivotWire = sortedSlots[mid].wireId;
        const left = buildSubtree(lo, mid);
        const right = buildSubtree(mid + 1, hi);
        if (rng.int(0, 2) === 0) {
          return `if ${L.op}<=${pivotWire} then ${left}else ${right}end;`;
        }
        return `if ${L.op}>${pivotWire} then ${right}else ${left}end;`;
      }

      if (
        bank.hotSplit &&
        bank.hotSplit.pivot > 0 &&
        bank.hotSplit.pivot < sortedSlots.length
      ) {
        const { hotAtLow, pivot, pivotWire } = bank.hotSplit;
        const lowTree = buildSubtree(0, pivot - 1);
        const highTree = buildSubtree(pivot, sortedSlots.length - 1);
        return hotAtLow
          ? `if ${L.op}<${pivotWire} then ${lowTree}else ${highTree}end;`
          : `if ${L.op}>=${pivotWire} then ${highTree}else ${lowTree}end;`;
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
          return `${kw} ${L.vm}==${bank.stateId} then while true do ${L.op}=${opCol}[${L.pc}];if ${L.op}==nil then return;end;${L.A}=${p0Col}[${L.pc}];${L.B}=${p1Col}[${L.pc}];${L.C}=${p2Col}[${L.pc}];${L.pc}=${L.pc}+1;${tree}end;`;
        })
        .join('') + 'else return;end;';

    const lazyUnpackBlock = [
      `local ${L.cached}=${U.kProtoCache}[${L.proto}];`,
      `if ${L.cached} then ${L.proto}=${L.cached};`,
      `elseif ${L.proto}[${S.blob}] then `,
      `local ${L.lazyRun};`,
      `return function(...)`,
      `if not ${L.lazyRun} then `,
      `local ${L.dec}=${U.kProtoCache}[${L.proto}];`,
      `if not ${L.dec} then `,
      `local ${L.bl}=${L.proto}[${S.blob}];`,
      `local ${L.sl}=${L.proto}[${S.blobSalt}];`,
      `local ${L.dk}=${U.band}(${U.bxor}(${U.kVKey},${U.kVKey2},${L.parentVk},${L.sl}),${M.cMask29});`,
      `if ${L.dk}==0 then ${L.dk}=${bc.fallback};end;`,
      `local ${L.prv}=${U.band}(${U.bxor}(${L.sl},${U.band}(${L.parentVk},${M.c255}),${U.band}(${U.kVKey},${M.c255})),${M.c255});`,
      `local ${L.dln}=${U.blen}(${L.bl});`,
      `for ${L.dj}=0,${L.dln}-1 do `,
      blobStepLua,
      `local ${L.enc}=${U.breadu8}(${L.bl},${L.dj});`,
      `local ${L.dks}=${U.band}(${U.bxor}(${U.band}(${L.dk},${M.c255}),${U.band}(${U.rshift}(${L.dk},${bc.keyShift}),${M.c255}),${L.prv}),${M.c255});`,
      `${U.bwriteu8}(${L.bl},${L.dj},${U.kStrInvSbox}[${U.bxor}(${L.enc},${L.dks})]);`,
      `${L.prv}=${L.enc};`,
      `end;`,
      `${L.dec}=${U.fnCore}(${M_READ},${L.bl},false);`,
      `${U.bfill}(${L.bl},0,0);`,
      `${L.proto}[${S.blob}]=nil;${L.proto}[${S.blobSalt}]=nil;`,
      `${U.kProtoCache}[${L.proto}]=${L.dec};`,
      `end;`,
      `${L.lazyRun}=${U.fnVm}(${L.dec},${L.upvals});`,
      `end;`,
      `return ${L.lazyRun}(...);`,
      `end;end;`,
    ].join('');

    const paramBindBlock = [
      `if ${L.isVararg}~=0 then `,
      `${L.args}=${U.tpack}(...);`,
      `for ${L.i}=1,${L.numParams} do ${L.R}[${L.i}]=${L.args}[${L.i}];end;`,
      `${L.varargCount}=${L.args}.n-${L.numParams};`,
      `if ${L.varargCount}<0 then ${L.varargCount}=0;end;`,
      `if ${L.varargCount}>0 then `,
      `${L.varargs}=${U.tcreate}(${L.varargCount});`,
      `for ${L.i}=1,${L.varargCount} do ${L.varargs}[${L.i}]=${L.args}[${L.numParams}+${L.i}];end;`,
      `end;`,
      `elseif ${L.numParams}>0 then `,
      `if ${L.numParams}==1 then ${L.R}[1]=...;`,
      `elseif ${L.numParams}==2 then ${L.R}[1],${L.R}[2]=...;`,
      `elseif ${L.numParams}==3 then ${L.R}[1],${L.R}[2],${L.R}[3]=...;`,
      `elseif ${L.numParams}==4 then ${L.R}[1],${L.R}[2],${L.R}[3],${L.R}[4]=...;`,
      `elseif ${L.numParams}==5 then ${L.R}[1],${L.R}[2],${L.R}[3],${L.R}[4],${L.R}[5]=...;`,
      `elseif ${L.numParams}==6 then ${L.R}[1],${L.R}[2],${L.R}[3],${L.R}[4],${L.R}[5],${L.R}[6]=...;`,
      `else ${L.args}=${U.tpack}(...);for ${L.i}=1,${L.numParams} do ${L.R}[${L.i}]=${L.args}[${L.i}];end;end;`,
      `end;`,
    ].join('');

    return [
      `function(${L.proto},${L.upvals},${L.parentVk})`,
      lazyUnpackBlock,
      `local ${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.JT},${L.pKey},${L.c0},${L.c1},${L.c2},${L.c3},${L.protos},${L.numParams},${L.isVararg},${L.maxReg},${L.entryVm}=${L.proto}[${S.K}],${L.proto}[${S.SB}],${L.proto}[${S.sOff}],${L.proto}[${S.sLen}],${L.proto}[${S.sSalt}],${L.proto}[${S.JT}],${L.proto}[${S.pKey}],${L.proto}[${S.c0}],${L.proto}[${S.c1}],${L.proto}[${S.c2}],${L.proto}[${S.c3}],${L.proto}[${S.protos}],${L.proto}[${S.numParams}],${L.proto}[${S.isVararg}],${L.proto}[${S.maxReg}],${L.proto}[${S.entryVm}];`,
      `return function(...)`,
      `local ${L.R}=${U.tcreate}(${L.maxReg}+4);`,
      `local ${L.args},${L.varargs};`,
      `local ${L.varargCount},${L.pc},${L.top},${L.vm}=0,1,0,${L.entryVm};`,
      `local ${L.vk1}=${U.bxor}(${U.kVKey},(${L.pKey}*${buildLayout.vkInitMul})%${M.cM29});`,
      `local ${L.vk2}=${U.bxor}(${U.kVKey2},(${L.pKey}*${buildLayout.vk2InitMul})%${M.cM29});`,
      `local ${L.op},${L.A},${L.B},${L.C},${L.i},${L.t1},${L.t2},${L.t3},${L.t4};`,
      paramBindBlock,
      `while true do ${bankLoopLua}end;`,
      `end;end`,
    ].join('');
  })();

  // 3) Full Boot CFF (17 real states + graph-coupled decoy states; zero top-level loader/runner)
  const decoyCffCount = Math.max(6, profile.decoyCffStates ?? 6);
  const totalStates = 18 + decoyCffCount;
  const uniqueStates = [];
  while (uniqueStates.length < totalStates) {
    const candidate = rng.int(11, 245);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_BUILD_B85,
    ST_STAGE_A,
    ST_STAGE_B,
    ST_MANIFEST_DEC,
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
    ST_RUN,
    ST_DONE,
    ...DECOY_STATES
  ] = uniqueStates;

  const midSlice = Math.ceil(payloadSlices.length / 2);
  const firstSlicesLit = payloadSlices
    .slice(0, midSlice)
    .map((sl) => `{${sl.off},"${sl.b85}"}`)
    .join(',');
  const secondSlicesLit = payloadSlices
    .slice(midSlice)
    .map((sl) => `{${sl.off},"${sl.b85}"}`)
    .join(',');

  // Sub-scope pure A-Z a-z pool for inline CFF state blocks
  const outerUsed = new Set([
    ...Object.values(P),
    ...Object.values(M),
    ...Object.values(U),
    ...Object.values(B),
  ]);
  const lp = () => createAlphaPool(rng, outerUsed);

  // ST_BUILD_B85: procedural Base85 map (zero 85-char literal, shifted exclusion bounds)
  const buildB85Body = (() => {
    const p = lp();
    const ex = p(), cd = p(), n = p(), c = p(), st = p(), j = p();
    const exOff = rng.int(17, 113);
    const exList = B85_EXCLUDED_CODES.map((v) => `[${v + exOff}]=1`).join(',');
    return [
      `local ${ex}={${exList}};`,
      `local ${cd},{${n}}={},0;`,
      `for ${c}=${33 + exOff},${126 + exOff} do if not ${ex}[${c}] then ${cd}[${n}]=${c}-${exOff};${n}=${n}+1;end;end;`,
      `local ${st}=${buildLayout.b85Seed};`,
      `for ${c}=${M.c85}-1,1,-1 do `,
      `${st}=(${st}*${buildLayout.b85Mul}+${buildLayout.b85Inc})%${M.cM32};`,
      `local ${j}=${st}%(${c}+1);`,
      `${cd}[${c}],${cd}[${j}]=${cd}[${j}],${cd}[${c}];`,
      `end;`,
      `${B.bMap}={};for ${c}=0,${M.c85}-1 do ${B.bMap}[${cd}[${c}]]=${c};end;`,
      `${B.bSlices}={};${B.bMHash}=${mHashSeed};`,
      `${B.cSt}=${ST_STAGE_A};`,
    ].join('');
  })();

  // Helper to emit payload staging + fingerprint fold inside ST_STAGE_A & ST_STAGE_B
  function buildStageBody(slicesLit, mPartTarget, mPartLit, nextSt) {
    const p = lp();
    const t = p(), i = p(), s = p(), j = p();
    return [
      `local ${t}={${slicesLit}};`,
      `for ${i}=1,#${t} do `,
      `local ${s}=${t}[${i}][2];`,
      `${B.bSlices}[#${B.bSlices}+1]=${t}[${i}];`,
      `for ${j}=1,#${s} do ${B.bMHash}=(${B.bMHash}*${mHashMul}+${B.bSb}(${s},${j})+${j})%${M.cM32};end;`,
      `end;`,
      `${mPartTarget}=${mPartLit};`,
      `${B.cSt}=${nextSt};`,
    ].join('');
  }

  // ST_MANIFEST_DEC: Base85 decode + payload-coupled 256-byte RC4+CBC decrypt + unpack into private U.*
  const manifestDecBody = (() => {
    const p = lp();
    const bm = p(), mb = p(), ml = p(), sp = p(), ln = p();
    const x1 = p(), x2 = p(), x3 = p(), x4 = p(), x5 = p(), v = p(), r = p(), mu = p(), k = p();
    const st = p(), mk = p(), rc = p(), ri = p(), rj = p(), pv = p(), rk = p(), eb = p();
    const ba = p(), ix = p(), tp = p(), sl = p(), l1 = p(), s1 = p(), l2 = p(), s2 = p(), lb = p();

    return [
      `local ${bm}=${B.bM1}..${B.bM2};${B.bM1}=nil;${B.bM2}=nil;`,
      `local ${mb},${ml}={},0;`,
      `local ${sp},${ln}=1,#${bm};`,
      `while ${sp}+4<=${ln} do `,
      `local ${x1},${x2},${x3},${x4},${x5}=${B.bSb}(${bm},${sp},${sp}+4);`,
      `local ${v}=${B.bMap}[${x1}]+${B.bMap}[${x2}]*${M.c85}+${B.bMap}[${x3}]*${M.c85_2}+${B.bMap}[${x4}]*${M.c85_3}+${B.bMap}[${x5}]*${M.c85_4};`,
      `local ${r}=${v}%${M.c256};${mb}[${ml}+1]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${r}=${v}%${M.c256};${mb}[${ml}+2]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${r}=${v}%${M.c256};${mb}[${ml}+3]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${mb}[${ml}+4]=${v};${ml}=${ml}+4;${sp}=${sp}+5;`,
      `end;`,
      `if ${sp}<=${ln} then `,
      `local ${v},${mu}=0,1;`,
      `for ${k}=${sp},${ln} do ${v}=${v}+${B.bMap}[${B.bSb}(${bm},${k})]*${mu};${mu}=${mu}*${M.c85};end;`,
      `for ${k}=1,${ln}-${sp} do local ${r}=${v}%${M.c256};${ml}=${ml}+1;${mb}[${ml}]=${r};${v}=(${v}-${r})/${M.c256};end;`,
      `end;`,
      `local ${st}=(${apiMeta.apiSeed}+${B.bMHash})%${M.cM32};`,
      `local ${mk}={};for ${k}=0,15 do ${st}=(${st}*${apiMeta.apiMul}+${apiMeta.apiInc})%${M.cM32};${mk}[${k}]=((${st}-(${st}%${M.c65k}))/${M.c65k})%${M.c256};end;`,
      `local ${rc}={};for ${k}=0,${M.c255} do ${rc}[${k}]=${k};end;`,
      `local ${rj}=0;for ${k}=0,${M.c255} do ${rj}=(${rj}+${rc}[${k}]+${mk}[${k}%16])%${M.c256};${rc}[${k}],${rc}[${rj}]=${rc}[${rj}],${rc}[${k}];end;`,
      `local ${ri},${pv}=0,${apiMeta.apiIv};${rj}=0;`,
      `for ${k}=1,${ml} do `,
      `${ri}=(${ri}+1)%${M.c256};${rj}=(${rj}+${rc}[${ri}])%${M.c256};`,
      `${rc}[${ri}],${rc}[${rj}]=${rc}[${rj}],${rc}[${ri}];`,
      `local ${rk}=${rc}[(${rc}[${ri}]+${rc}[${rj}])%${M.c256}];`,
      `local ${eb}=${mb}[${k}];`,
      `${mb}[${k}]=(${eb}-${rk}-${pv}-(((${k}-1)*${apiMeta.apiStep})%${M.c256}))%${M.c256};`,
      `${pv}=${eb};`,
      `end;`,
      `local ${ba},{${ix}}={},1;`,
      `while ${ix}<=${ml} do `,
      `local ${tp},${sl}=${mb}[${ix}],${mb}[${ix}+1];${ix}=${ix}+2;`,
      `local ${l1}=${mb}[${ix}];${ix}=${ix}+1;`,
      `local ${s1}="";for ${k}=0,${l1}-1 do ${s1}=${s1}..${B.bSc}(${mb}[${ix}+${k}]);end;${ix}=${ix}+${l1};`,
      `if ${tp}==${apiMeta.tpGlobal} then ${ba}[${sl}]=${U.env}[${s1}];`,
      `elseif ${tp}==${apiMeta.tpLib} then `,
      `local ${l2}=${mb}[${ix}];${ix}=${ix}+1;`,
      `local ${s2}="";for ${k}=0,${l2}-1 do ${s2}=${s2}..${B.bSc}(${mb}[${ix}+${k}]);end;${ix}=${ix}+${l2};`,
      `local ${lb}=${U.env}[${s1}];if ${lb} then ${ba}[${sl}]=${lb}[${s2}];end;`,
      `else ${ba}[${sl}]=${s1};end;`,
      `end;`,
      `${U.bxor},${U.band},${U.rshift},${U.lshift},${U.lrotate},${U.bcreate},${U.breadu8},${U.bwriteu8},${U.bwriteu32},${U.breadf64},${U.bfill},${U.bcopy},${U.blen},${U.breadstr}=${ba}[${AK.bxor}],${ba}[${AK.band}],${ba}[${AK.rshift}],${ba}[${AK.lshift}],${ba}[${AK.lrotate}],${ba}[${AK.bcreate}],${ba}[${AK.breadu8}],${ba}[${AK.bwriteu8}],${ba}[${AK.bwriteu32}],${ba}[${AK.breadf64}],${ba}[${AK.bfill}],${ba}[${AK.bcopy}],${ba}[${AK.blen}],${ba}[${AK.breadstr}];`,
      `${U.tunpack},${U.tpack},${U.tcreate},${U.tclear},${U.mfloor},${U.schar},${U.sbyte},${U.sgsub},${U.tonum},${U.tostr},${U.type},${U.getmt},${U.next},${U.pcall},${U.error},${U.dbgInfo}=${ba}[${AK.tunpack}],${ba}[${AK.tpack}],${ba}[${AK.tcreate}],${ba}[${AK.tclear}],${ba}[${AK.mfloor}],${ba}[${AK.schar}],${ba}[${AK.sbyte}],${ba}[${AK.sgsub}],${ba}[${AK.tonum}],${ba}[${AK.tostr}],${ba}[${AK.type}],${ba}[${AK.getmt}],${ba}[${AK.next}],${ba}[${AK.pcall}],${ba}[${AK.error}],${ba}[${AK.dbgInfo}];`,
      `${U.gGame},${U.gWs},${U.gInst},${U.gV3},${U.gCf},${U.gC3},${U.gU2},${U.gTi},${U.gEnum},${U.gTask},${U.gMath},${U.gStr},${U.gBit32},${U.gTbl}=${ba}[${AK.gGame}],${ba}[${AK.gWs}],${ba}[${AK.gInst}],${ba}[${AK.gV3}],${ba}[${AK.gCf}],${ba}[${AK.gC3}],${ba}[${AK.gU2}],${ba}[${AK.gTi}],${ba}[${AK.gEnum}],${ba}[${AK.gTask}],${ba}[${AK.gMath}],${ba}[${AK.gStr}],${ba}[${AK.gBit32}],${ba}[${AK.gTbl}];`,
      `${U.sIter},${U.sCall},${U.sErrPat},${U.sErrTag},${U.dBor},${U.dBnot},${U.dRrot}=${ba}[${AK.sIter}],${ba}[${AK.sCall}],${ba}[${AK.sErrPat}],${ba}[${AK.sErrTag}],${ba}[${AK.dBor}],${ba}[${AK.dBnot}],${ba}[${AK.dRrot}];`,
      `${U.tclear}(${ba});${U.tclear}(${mb});${U.tclear}(${rc});${U.tclear}(${mk});`,
      `${B.cSt}=${ST_ALLOC_BUF};`,
    ].join('');
  })();

  // Inline Base85 -> buffer decoder loop (zero standalone helper function!)
  function buildInlineDecodeSlices(startIdx, endIdx) {
    const p = lp();
    const k = p(), it = p(), dOff = p(), dStr = p(), sp = p(), ln = p();
    const x1 = p(), x2 = p(), x3 = p(), x4 = p(), x5 = p(), v = p(), mu = p(), j = p(), r = p();
    return [
      `for ${k}=${startIdx},${endIdx} do `,
      `local ${it}=${B.bSlices}[${k}];${B.bSlices}[${k}]=nil;`,
      `local ${dOff},${dStr}=${it}[1],${it}[2];`,
      `local ${sp},${ln}=1,#${dStr};`,
      `while ${sp}+4<=${ln} do `,
      `local ${x1},${x2},${x3},${x4},${x5}=${U.sbyte}(${dStr},${sp},${sp}+4);`,
      `${U.bwriteu32}(${B.c1},${dOff},${B.bMap}[${x1}]+${B.bMap}[${x2}]*${M.c85}+${B.bMap}[${x3}]*${M.c85_2}+${B.bMap}[${x4}]*${M.c85_3}+${B.bMap}[${x5}]*${M.c85_4});`,
      `${dOff}=${dOff}+4;${sp}=${sp}+5;`,
      `end;`,
      `if ${sp}<=${ln} then `,
      `local ${v},${mu}=0,1;`,
      `for ${j}=${sp},${ln} do ${v}=${v}+${B.bMap}[${U.sbyte}(${dStr},${j})]*${mu};${mu}=${mu}*${M.c85};end;`,
      `for ${j}=0,${ln}-${sp}-1 do local ${r}=${v}%${M.c256};${U.bwriteu8}(${B.c1},${dOff}+${j},${r});${v}=(${v}-${r})/${M.c256};end;`,
      `end;end;`,
    ].join('');
  }

  const cClosureProbeLua =
    options.antiTamper !== false
      ? [
          `${B.c3}=${B.bSchar};${B.bSchar}=nil;`,
          `${B.c4}={${U.bxor},${U.breadu8},${U.sbyte}};`,
          `for ${B.cI}=1,3 do `,
          `if not ${U.dbgInfo} then ${B.c5}=${U.bxor}(${sigEnc},${sigMask});`,
          `else ${B.c6}=${U.dbgInfo}(${B.c4}[${B.cI}],${B.c3});`,
          `if ${U.type}(${B.c6})~=${U.type}(${B.c3})then ${B.c5}=0;`,
          `else ${B.p1},${B.p2},${B.p3}=${U.sbyte}(${B.c6},1,3);`,
          `${B.c5}=${U.bxor}((${B.p1} or 0)*${M.c65k}+(${B.p2} or 0)*${M.c256}+(${B.p3} or 0),${U.lshift}(#${B.c6},24));`,
          `end;end;`,
          `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
          `end;${U.tclear}(${B.c4});`,
        ].join('')
      : [
          `${B.bSchar}=nil;${B.c5}=${U.bxor}(${sigEnc},${sigMask});`,
          `for ${B.cI}=1,3 do `,
          `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
          `end;`,
        ].join('');

  const divert = (condExpr, decoySt, realNextSt) =>
    `if ${condExpr} then ${B.cSt}=${decoySt};else ${B.cSt}=${realNextSt};end;`;

  const runStateBody = (() => {
    const p = lp();
    const fnRun = p(), resRun = p();
    if (options.errorMasking !== false) {
      return `local ${fnRun}=${U.fnVm}(${U.kMain},{});${U.kMain}=nil;local ${resRun}=${U.tpack}(${U.pcall}(${fnRun},...));if ${resRun}[1] then return ${U.tunpack}(${resRun},2,${resRun}.n);end;${U.fnCore}(${M_ERR},${resRun}[2]);${B.cSt}=${ST_DONE};`;
    }
    return `local ${fnRun}=${U.fnVm}(${U.kMain},{});${U.kMain}=nil;return ${fnRun}(...);`;
  })();

  const realCffCases = [
    { id: ST_BUILD_B85, body: buildB85Body },
    { id: ST_STAGE_A, body: buildStageBody(firstSlicesLit, B.bM1, apiMeta.part1, ST_STAGE_B) },
    { id: ST_STAGE_B, body: buildStageBody(secondSlicesLit, B.bM2, apiMeta.part2, ST_MANIFEST_DEC) },
    { id: ST_MANIFEST_DEC, body: manifestDecBody },
    {
      id: ST_ALLOC_BUF,
      body: `${B.c1}=${U.bcreate}(${rawLen});${buildInlineDecodeSlices(1, midSlice)}${B.bBytes}=${B.c1};${B.bRawLen}=${rawLen};${B.cSt}=${ST_LOAD_REST};`,
    },
    {
      id: ST_LOAD_REST,
      body: `${B.c1}=${B.bBytes};${buildInlineDecodeSlices(midSlice + 1, payloadSlices.length)}${U.tclear}(${B.bSlices});${U.tclear}(${B.bMap});${B.bSlices}=nil;${B.bMap}=nil;${divert(`${B.bRawLen}<0`, DECOY_STATES[0], ST_BUILD_SBOX)}`,
    },
    {
      id: ST_BUILD_SBOX,
      body: `${B.c1}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${buildLayout.sboxSeed};for ${B.cI}=${M.c255},1,-1 do ${B.c2}=(${B.c2}*${buildLayout.sboxMul}+${buildLayout.sboxInc})%${M.cM32};${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;${B.bSbox}=${B.c1};${B.bInvSbox}=${B.c3};${divert(`${U.bxor}(${buildLayout.hookA},${buildLayout.hookB})~=${buildLayout.hookExp}`, DECOY_STATES[1 % DECOY_STATES.length], ST_RC4_KSA)}`,
    },
    {
      id: ST_RC4_KSA,
      body: `${B.c1}=${U.tcreate}(16);${B.c3}=${buildLayout.rc4Seed};for ${B.cI}=0,15 do ${B.c3}=(${B.c3}*${buildLayout.rc4Mul}+${buildLayout.rc4Inc})%${M.cM32};${B.c1}[${B.cI}]=${U.band}(${U.rshift}(${B.c3},16),${M.c255});end;${B.c2}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c2}[${B.cI}]=${B.cI};end;${B.cJ}=0;for ${B.cI}=0,${M.c255} do ${B.cJ}=(${B.cJ}+${B.c2}[${B.cI}]+${B.c1}[${B.cI}%16])%${M.c256};${B.c2}[${B.cI}],${B.c2}[${B.cJ}]=${B.c2}[${B.cJ}],${B.c2}[${B.cI}];end;${U.tclear}(${B.c1});${B.bRc4}=${B.c2};${B.cSt}=${ST_DECRYPT};`,
    },
    {
      id: ST_DECRYPT,
      body: `${B.c1}=${B.bBytes};${B.c2}=${B.bRc4};${B.c3}=${B.bInvSbox};${B.cI}=0;${B.cJ}=0;${B.c4}=${buildLayout.iv};for ${B.c5}=0,${B.bRawLen}-1 do ${B.cI}=(${B.cI}+1)%${M.c256};${B.cJ}=(${B.cJ}+${B.c2}[${B.cI}])%${M.c256};${B.c2}[${B.cI}],${B.c2}[${B.cJ}]=${B.c2}[${B.cJ}],${B.c2}[${B.cI}];${B.c6}=${U.breadu8}(${B.c1},${B.c5});${U.bwriteu8}(${B.c1},${B.c5},${B.c3}[${U.bxor}(${B.c6},${B.c2}[(${B.c2}[${B.cI}]+${B.c2}[${B.cJ}])%${M.c256}],${buildLayout.xorKey},${B.c4},(${B.c5}*${buildLayout.stepMul})%${M.c256})]);${B.c4}=${B.c6};end;${divert(`${U.type}(${B.bBytes})==${U.type}(0)`, DECOY_STATES[2 % DECOY_STATES.length], ST_ARX_LOOP)}`,
    },
    {
      id: ST_ARX_LOOP,
      body: `${B.c1}=${B.bBytes};${B.c2}=${buildLayout.arxSeed};for ${B.cI}=0,${B.bRawLen}-1 do ${B.cJ}=(${U.breadu8}(${B.c1},${B.cI})+((${B.cI}*${buildLayout.arxByteStep})%${M.c256}))%${M.c256};${B.c2}=${U.bxor}(${B.c2},${B.cJ});${B.c2}=(${B.c2}*${buildLayout.arxMul})%${M.cM32};${B.c2}=(${B.c2}+${buildLayout.arxAdd})%${M.cM32};${B.c2}=${U.lrotate}(${B.c2},${buildLayout.arxRot1});end;${B.bHash}=${B.c2};${B.cSt}=${ST_ARX_FIN};`,
    },
    {
      id: ST_ARX_FIN,
      body: `${B.c2}=${B.bHash};${B.c2}=${U.bxor}(${B.c2},${U.rshift}(${B.c2},${buildLayout.arxShift2}));${B.c2}=(${B.c2}*${buildLayout.arxMul})%${M.cM32};${B.c2}=${U.bxor}(${B.c2},${buildLayout.arxFinalWord});if ${B.c2}==0 then ${B.c2}=${buildLayout.arxFallback};end;${B.bSchar}=${U.schar}(${U.bxor}(${U.band}(${B.c2},${M.c255}),${buildLayout.arxSMask}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${U.bxor}(${buildLayout.hookA},${buildLayout.hookB}))*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});${B.c3}=${U.sbyte}(${U.schar}(${buildLayout.charProbe}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c3})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});${B.bHash}=${B.c2};${divert(`${B.c3}~=${buildLayout.charProbe}`, DECOY_STATES[3 % DECOY_STATES.length], ST_PROBE_C)}`,
    },
    {
      id: ST_PROBE_C,
      body: `${B.c2}=${B.bHash};${cClosureProbeLua}${B.c2}=${U.bxor}(${B.c2},${buildLayout.hookToken});${B.bHash}=${B.c2};${U.kDispMask}=${U.bxor}(${buildLayout.storedDispMask},${U.band}(${B.c2},${M.c255}));${U.kArgKey}=${U.bxor}(${buildLayout.storedArgKey},${U.band}(${U.rshift}(${B.c2},8),${M.c255}));${U.kPmix}=${buildLayout.protoMixSeed};${U.fnCore}=${coreDispatcherLua};${B.cSt}=${ST_DESERIALIZE};`,
    },
    {
      id: ST_DESERIALIZE,
      body: `${U.kMain}=${U.fnCore}(${M_READ},${B.bBytes},true);${B.cSt}=${ST_FINAL_KEYS};`,
    },
    {
      id: ST_FINAL_KEYS,
      body: `${B.c2}=${U.bxor}(${B.bHash},${U.kPmix});${B.c3}=((${B.c2}*${buildLayout.arxMul})%${M.cM32}+${buildLayout.arxAdd})%${M.cM32};${U.kStrKey}=${U.bxor}(${buildLayout.storedStrKey},${U.band}(${U.rshift}(${B.c2},16),${M.c255}));${U.kVKey}=${U.band}(${U.bxor}(${buildLayout.storedVKey},${B.c2}),${M.cMask29});${U.kVKey2}=${U.band}(${U.bxor}(${buildLayout.storedVKey2},${B.c3}),${M.cMask29});${B.bStrSeed}=${U.bxor}(${buildLayout.storedStrSboxSeed},${B.c3});${B.bHash}=nil;${U.kPmix}=nil;${B.cSt}=${ST_STR_SBOX};`,
    },
    {
      id: ST_STR_SBOX,
      body: `${B.c1}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${B.bStrSeed};for ${B.cI}=${M.c255},1,-1 do ${B.c2}=(${B.c2}*${buildLayout.strSboxMul}+${buildLayout.strSboxInc})%${M.cM32};${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;${U.tclear}(${B.c1});${U.kStrInvSbox}=${B.c3};${B.bStrSeed}=nil;${U.fnVm}=${wrapProtoFnLua};${B.cSt}=${ST_CLEANUP};`,
    },
    {
      id: ST_CLEANUP,
      body: `${U.bfill}(${B.bBytes},0,0);${B.bBytes}=nil;${U.tclear}(${B.bSbox});${U.tclear}(${B.bInvSbox});${U.tclear}(${B.bRc4});${B.bSbox}=nil;${B.bInvSbox}=nil;${B.bRc4}=nil;${B.bDecoyAcc}=nil;${B.cSt}=${ST_RUN};`,
    },
    { id: ST_RUN, body: runStateBody },
  ];

  // Graph-coupled decoy states (including fake Base85 staging states indistinguishable from real ones)
  const realTargets = [ST_DESERIALIZE, ST_FINAL_KEYS, ST_STR_SBOX, ST_ARX_FIN, ST_CLEANUP, ST_STAGE_B];
  const decoyCffCases = DECOY_STATES.map((stId, idx) => {
    const altA = DECOY_STATES[(idx + 1) % DECOY_STATES.length];
    const altB = realTargets[idx % realTargets.length];
    const m = rng.int(1, 31);
    const k1 = rng.int(0x1000, 0x7fffff);
    const k2 = rng.int(17, 251);
    const mode = idx % 4;

    if (mode === 0) {
      const dBuf = crypto.randomBytes(rng.int(64, 180));
      const dB85 = encodeBase85(dBuf, b85Alpha);
      const p = lp();
      const s = p(), j = p();
      return {
        id: stId,
        body: `local ${s}="${dB85}";for ${j}=1,#${s} do ${B.bDecoyAcc}=(${B.bDecoyAcc}*${mHashMul}+${B.bSb}(${s},${j})+${j})%${M.cM32};end;if ${B.bDecoyAcc}%2==0 then ${B.cSt}=${altB};else ${B.cSt}=${altA};end;`,
      };
    }
    if (mode === 1) {
      return {
        id: stId,
        body: `${B.c2}=${U.dRrot}(${U.bxor}(${B.bHash} or ${k1},${B.bDecoyAcc} or ${k2}),${m});for ${B.cI}=1,12 do ${B.c2}=${U.dBor}(${U.bxor}(${B.c2},${B.cI}*${k2}),${U.band}(${B.c2},${M.c255}));end;${B.bHash}=${B.c2};${B.bDecoyAcc}=${U.dBnot}(${B.c2});if ${U.band}(${B.c2},1)==0 then ${B.cSt}=${altB};else ${B.cSt}=${altA};end;`,
      };
    }
    if (mode === 2) {
      return {
        id: stId,
        body: `${B.c3}=${U.tcreate}(16);${B.c2}=${B.bDecoyAcc} or ${k1};for ${B.cI}=0,15 do ${B.c2}=(${B.c2}*${buildLayout.arxMul}+${k2})%${M.cM32};${B.c3}[${B.cI}]=${U.band}(${B.c2},${M.c255});end;${B.bDecoyAcc}=${U.bxor}(${B.c2},${B.c3}[${idx % 16}]);${U.tclear}(${B.c3});${B.cSt}=${altB};`,
      };
    }
    return {
      id: stId,
      body: `${B.c4}=${U.bxor}(${U.kDispMask} or ${k2},${B.bDecoyAcc} or ${k1});${U.kPmix}=${U.dRrot}(${B.c4},${m});${B.bDecoyAcc}=${U.bxor}(${B.c4},${k1});if ${U.band}(${B.c4},3)==0 then ${B.cSt}=${altA};else ${B.cSt}=${altB};end;`,
    };
  });

  const allCffSorted = [...realCffCases, ...decoyCffCases].sort((a, b) => a.id - b.id);

  function buildCffTree(lo, hi) {
    if (lo === hi) return allCffSorted[lo].body;
    const mid = Math.floor((lo + hi) / 2);
    const pivot = allCffSorted[mid].id;
    const left = buildCffTree(lo, mid);
    const right = buildCffTree(mid + 1, hi);
    if (rng.int(0, 2) === 0) {
      return `if ${B.cSt}<=${pivot} then ${left}else ${right}end;`;
    }
    return `if ${B.cSt}>${pivot} then ${right}else ${left}end;`;
  }

  const cffDispatchTree = buildCffTree(0, allCffSorted.length - 1);

  const rawBody = [
    `return(function(${U.env},${P.kA},${P.kB},...)`,
    `local ${M.c85}=${P.kA}-${delta85};`,
    `local ${M.c85_2}=${M.c85}*${M.c85};`,
    `local ${M.c85_3}=${M.c85_2}*${M.c85};`,
    `local ${M.c85_4}=${M.c85_3}*${M.c85};`,
    `local ${M.c256}=${P.kB}-${delta256};`,
    `local ${M.c255}=${M.c256}-1;`,
    `local ${M.c65k}=${M.c256}*${M.c256};`,
    `local ${M.cM32}=${M.c65k}*${M.c65k};`,
    `local ${M.cM29}=${M.cM32}/8;`,
    `local ${M.cMask29}=${M.cM29}-1;`,
    `local ${B.bSb},${B.bSc}=("").byte,("").char;`,
    `local ${U.bxor},${U.band},${U.rshift},${U.lshift},${U.lrotate},${U.bcreate},${U.breadu8},${U.bwriteu8},${U.bwriteu32},${U.breadf64},${U.bfill},${U.bcopy},${U.blen},${U.breadstr};`,
    `local ${U.tunpack},${U.tpack},${U.tcreate},${U.tclear},${U.mfloor},${U.schar},${U.sbyte},${U.sgsub},${U.tonum},${U.tostr},${U.type},${U.getmt},${U.next},${U.pcall},${U.error},${U.dbgInfo};`,
    `local ${U.gGame},${U.gWs},${U.gInst},${U.gV3},${U.gCf},${U.gC3},${U.gU2},${U.gTi},${U.gEnum},${U.gTask},${U.gMath},${U.gStr},${U.gBit32},${U.gTbl};`,
    `local ${U.sIter},${U.sCall},${U.sErrPat},${U.sErrTag},${U.dBor},${U.dBnot},${U.dRrot};`,
    `local ${U.kDispMask},${U.kArgKey},${U.kStrKey},${U.kVKey},${U.kVKey2},${U.kStrInvSbox},${U.kPmix},${U.kMain};`,
    `local ${U.kProtoCache}={};`,
    `local ${U.fnCore},${U.fnVm};`,
    `local ${B.bMap},${B.bSlices},${B.bMHash},${B.bM1},${B.bM2},${B.bBytes},${B.bRawLen},${B.bSbox},${B.bInvSbox},${B.bRc4},${B.bHash},${B.bSchar},${B.bStrSeed};`,
    `local ${B.bDecoyAcc}=${buildLayout.arxFallback};`,
    `local ${B.cSt},${B.c1},${B.c2},${B.c3},${B.c4},${B.c5},${B.c6},${B.cI},${B.cJ},${B.p1},${B.p2},${B.p3}=${ST_BUILD_B85};`,
    `while ${B.cSt}~=${ST_DONE} do ${cffDispatchTree}end;`,
    `end)(getfenv(),${seedA},${seedB},...)`,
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
