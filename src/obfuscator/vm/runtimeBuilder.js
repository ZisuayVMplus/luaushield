import crypto from 'node:crypto';
import { encodeBase85 } from './serializer.js';

const DEFAULT_WATERMARK = '-- This file was protected using Janangkan Obfuscator v2.6';
const DEFAULT_ERROR_TAG = 'LSH';

const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;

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
 * Generates pure A-Z / a-z identifiers (1-letter first for compactness, then 2-letter),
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
 * Emits Luau statements matching opcodes.js stepStreamCipher(k, cfg) bit-for-bit.
 */
function emitStreamStepLua(kVar, cfg, bxor, band, lshift, rshift, N) {
  if (cfg.mode === 0) {
    return `${kVar}=(${kVar}*${N(cfg.mul)}+${N(cfg.add)})%${N(536870912)};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${N(cfg.sh1)}));${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${N(cfg.sh2)})),${N(536870911)});`;
  }
  if (cfg.mode === 1) {
    return `${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${N(cfg.sh1)})),${N(536870911)});${kVar}=(${kVar}*${N(cfg.mul)}+${N(cfg.add)})%${N(536870912)};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${N(cfg.sh2)}));`;
  }
  return `${kVar}=(${kVar}+${N(cfg.add)})%${N(536870912)};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${N(cfg.sh1)}));${kVar}=(${kVar}*${N(cfg.mul)})%${N(536870912)};${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${N(cfg.sh2)})),${N(536870911)});`;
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
 * Builds an encrypted Base85 manifest of all Luau/Roblox APIs, builtins, hidden strings,
 * and decoy APIs so zero global/library names or escape sequences appear in the output.
 */
function buildEncryptedApiManifest(entries, b85Alpha, rng) {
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
    manifestLua: `"${encodeBase85(encBuf, b85Alpha)}"`,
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
  const b85Alpha = buildLayout.b85Alpha;
  const N = (v) => String(v);
  const signedSub = (n) => (n >= 0 ? `-${n}` : `+${-n}`);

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
    // Builtin Roblox/Luau globals for LOAD_* opcodes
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
    // Hidden runtime strings
    sIter: nextSlot(),
    sCall: nextSlot(),
    sErrPat: nextSlot(),
    sErrTag: nextSlot(),
    // Live decoy APIs referenced inside graph-coupled CFF decoy states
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

  const apiMeta = buildEncryptedApiManifest(manifestSpecs, b85Alpha, rng);

  const bootKeys = shuffleArray(Array.from({ length: 240 }, (_, i) => i + 1), rng);
  let bootKeyCursor = 0;
  const nextBootKey = () => bootKeys[bootKeyCursor++];
  const manifestBootKey = nextBootKey();

  const rawBuf = Buffer.from(encryptedRaw, 'latin1');
  const rawLen = rawBuf.length;
  const sliceCount = rawLen < 16 ? 1 : Math.min(12, Math.max(2, Math.ceil(rawLen / 16384)));
  const sliceSize = Math.max(4, Math.ceil(rawLen / sliceCount / 4) * 4);
  const payloadSlices = [];
  for (let off = 0; off < rawLen; off += sliceSize) {
    const end = Math.min(rawLen, off + sliceSize);
    payloadSlices.push({
      slot: nextBootKey(),
      off,
      luaStr: `"${encodeBase85(rawBuf, b85Alpha, off, end)}"`,
    });
  }

  const bootEntries = [
    `[${N(manifestBootKey)}]=${apiMeta.manifestLua}`,
    ...payloadSlices.map((sl) => `[${N(sl.slot)}]=${sl.luaStr}`),
  ];
  const decoySliceCount = rng.int(3, 6);
  for (let d = 0; d < decoySliceCount; d++) {
    const dLen = rng.int(48, 192);
    const dBuf = crypto.randomBytes(dLen);
    bootEntries.push(`[${N(nextBootKey())}]="${encodeBase85(dBuf, b85Alpha)}"`);
  }
  const shuffledBootEntries = shuffleArray(bootEntries, rng);

  // Pure A-Z a-z outer IIFE locals (zero homoglyphs, zero digits/underscores)
  const op = createAlphaPool(rng);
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
    fnReadProto: op(), fnDecStr: op(), fnWrapProto: op(), fnErrHandler: op(),
  };

  const B = {
    bT: op(), bS: op(), bSb: op(), bSc: op(), bMap: op(), bM: op(),
    bMb: op(), bMl: op(), bA: op(), bSt: op(), bPv: op(), bIx: op(),
    bRd: op(), bRs: op(), bDec: op(),
    bBytes: op(), bRawLen: op(), bSbox: op(), bInvSbox: op(),
    bRc4: op(), bHash: op(), bSchar: op(), bStrSeed: op(), bDecoyAcc: op(),
    cSt: op(), c1: op(), c2: op(), c3: op(), c4: op(), c5: op(), c6: op(), cI: op(), cJ: op(),
    p1: op(), p2: op(), p3: op(),
    fnRun: op(), resRun: op(),
  };

  const sigMask = rng.int(0x100000, 0x7fffffff);
  const sigEnc = (C_CLOSURE_SIG ^ sigMask) >>> 0;

  // 1) Private String Vault decoder (buffer.readstring + polymorphic strCipher)
  const decStrLua = (() => {
    const used = new Set([
      U.kStrKey, U.kStrInvSbox, U.band, U.bxor, U.lshift, U.rshift,
      U.bcreate, U.breadu8, U.bwriteu8, U.breadstr, U.bfill,
    ]);
    const p = createAlphaPool(rng, used);
    const kTbl = p(), sb = p(), sOff = p(), sLen = p(), sSalt = p(), pk = p(), vk1 = p(), idx = p();
    const off = p(), ln = p(), slt = p(), k = p(), prv = p(), res = p(), tmp = p(), j = p(), enc = p(), ks = p();
    const sc = buildLayout.strCipher;
    const stepLua = emitStreamStepLua(k, sc, U.bxor, U.band, U.lshift, U.rshift, N);

    return [
      `function(${kTbl},${sb},${sOff},${sLen},${sSalt},${pk},${vk1},${idx})`,
      `local ${off}=${sOff}[${idx}];`,
      `if ${off}~=nil then `,
      `local ${ln}=${sLen}[${idx}];`,
      `local ${slt}=${sSalt}[${idx}];`,
      `local ${k}=${U.band}(${U.bxor}((${U.kStrKey}+${pk}*${N(sc.pkMul)}+${idx}*${N(buildLayout.strIdxStep)})%${N(536870912)},${vk1},${slt}),${N(536870911)});`,
      `if ${k}==0 then ${k}=${N(sc.fallback)};end;`,
      `local ${prv}=${U.band}(${U.bxor}(${slt},${pk},${U.band}(${vk1},255)),255);`,
      `local ${res}="";`,
      `if ${ln}>0 then `,
      `local ${tmp}=${U.bcreate}(${ln});`,
      `for ${j}=0,${ln}-1 do `,
      stepLua,
      `local ${enc}=${U.breadu8}(${sb},${off}+${j});`,
      `local ${ks}=${U.band}(${U.bxor}(${U.band}(${k},255),${U.band}(${U.rshift}(${k},${N(sc.keyShift)}),255),${prv}),255);`,
      `${U.bwriteu8}(${tmp},${j},${U.kStrInvSbox}[${U.bxor}(${enc},${ks})]);`,
      `${prv}=${enc};`,
      `end;`,
      `${res}=${U.breadstr}(${tmp},0,${ln});`,
      `${U.bfill}(${tmp},0,0);`,
      `${U.bfill}(${sb},${off},0,${ln});`,
      `end;`,
      `${kTbl}[${idx}]=${res};`,
      `${sOff}[${idx}]=nil;${sLen}[${idx}]=nil;${sSalt}[${idx}]=nil;`,
      `return ${res};`,
      `end;`,
      `return ${kTbl}[${idx}];`,
      `end`,
    ].join('');
  })();

  // 2) Private Bytecode Deserializer
  const readProtoLua = (() => {
    const used = new Set([
      U.kDispMask, U.kArgKey, U.kPmix, U.bxor, U.tcreate,
      U.bcreate, U.bcopy, U.breadu8, U.breadf64,
    ]);
    const p = createAlphaPool(rng, used);
    const buf = p(), isRoot = p(), pos = p(), rV = p();
    const sg = p(), vr = p(), vm = p(), vb = p();
    const out = p(), pk = p(), kT = p(), sb = p(), sO = p(), sL = p(), sS = p(), jt = p();
    const c0 = p(), c1 = p(), c2 = p(), c3 = p(), uv = p(), pr = p();
    const n = p(), i = p(), tg = p(), ro = p(), ch = p(), uN = p(), j = p(), bLn = p(), bl = p(), u0 = p();
    const { colOff, tags } = buildLayout;

    const rVFn = `local function ${rV}(${sg})local ${vr},${vm},${vb}=0,1,0;repeat ${vb}=${U.breadu8}(${buf},${pos});${pos}=${pos}+1;${vr}=${vr}+(${vb}%128)*${vm};${vm}=${vm}*128;until ${vb}<128;if ${sg} then if ${vr}%2==0 then return ${vr}/2;end;return -(${vr}+1)/2;end;return ${vr};end;`;

    const headerPart = buildLayout.headerOrder
      .map((field) => {
        if (field === 'numParams') return `${out}[${N(S.numParams)}]=${rV}();`;
        if (field === 'isVararg') return `${out}[${N(S.isVararg)}]=${U.breadu8}(${buf},${pos});${pos}=${pos}+1;`;
        if (field === 'maxReg') return `${out}[${N(S.maxReg)}]=${rV}();`;
        if (field === 'protoKey') return `${pk}=${U.bxor}(${U.breadu8}(${buf},${pos}),${U.kDispMask});${pos}=${pos}+1;${out}[${N(S.pKey)}]=${pk};`;
        if (field === 'entryVm') return `${out}[${N(S.entryVm)}]=${U.bxor}(${rV}(),${U.kDispMask});`;
        throw new Error(`Unknown headerOrder field: ${field}`);
      })
      .join('');

    const sectionPart = buildLayout.sectionOrder
      .map((sec) => {
        if (sec === 'consts') {
          return `${n}=${rV}();${kT}=${U.tcreate}(${n});${sO}={};${sL}={};${sS}={};for ${i}=1,${n} do ${tg}=${U.breadu8}(${buf},${pos});${pos}=${pos}+1;if ${tg}==${N(tags.nil)} then ${kT}[${i}]=nil;elseif ${tg}==${N(tags.true)} then ${kT}[${i}]=true;elseif ${tg}==${N(tags.false)} then ${kT}[${i}]=false;elseif ${tg}==${N(tags.num)} then ${kT}[${i}]=${U.breadf64}(${buf},${pos});${pos}=${pos}+8;elseif ${tg}==${N(tags.str)} then ${sO}[${i}]=${rV}();${sL}[${i}]=${rV}();${sS}[${i}]=${rV}();end;end;${n}=${rV}();${sb}=${U.bcreate}(${n});if ${n}>0 then ${U.bcopy}(${sb},0,${buf},${pos},${n});${pos}=${pos}+${n};end;${out}[${N(S.K)}]=${kT};${out}[${N(S.SB)}]=${sb};${out}[${N(S.sOff)}]=${sO};${out}[${N(S.sLen)}]=${sL};${out}[${N(S.sSalt)}]=${sS};`;
        }
        if (sec === 'jt') {
          return `${n}=${rV}();${jt}=${U.tcreate}(${n});for ${i}=1,${n} do ${jt}[${i}]=${rV}();end;${out}[${N(S.JT)}]=${jt};`;
        }
        if (sec === 'code') {
          return `${n}=${rV}();${c0},${c1},${c2},${c3}=${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n});for ${i}=1,${n} do ${ro}=(${i}*${N(buildLayout.argStep)}+${pk})%${N(buildLayout.rMod1)};${c0}[${i}]=${rV}(true)${signedSub(colOff[0])}-${U.kArgKey}-${ro};${c1}[${i}]=${rV}(true)${signedSub(colOff[1])}+${U.kArgKey}+${ro};${c2}[${i}]=${rV}(true)${signedSub(colOff[2])}-${U.kArgKey}-((${ro}*${N(buildLayout.rMul2)})%${N(buildLayout.rMod2)});${c3}[${i}]=${rV}(true)${signedSub(colOff[3])}+${U.kArgKey}+((${ro}*${N(buildLayout.rMul3)})%${N(buildLayout.rMod3)});end;${out}[${N(S.c0)}]=${c0};${out}[${N(S.c1)}]=${c1};${out}[${N(S.c2)}]=${c2};${out}[${N(S.c3)}]=${c3};`;
        }
        if (sec === 'upvalues') {
          return `${n}=${rV}();${uv}=${U.tcreate}(${n});for ${i}=1,${n} do ${u0}=${U.breadu8}(${buf},${pos});${pos}=${pos}+1;${uv}[${i}]={${u0},${rV}()};end;${out}[${N(S.uv)}]=${uv};`;
        }
        if (sec === 'protos') {
          return `${n}=${rV}();${pr}=${U.tcreate}(${n});for ${i}=1,${n} do ${ch}=${U.tcreate}(${N(buildLayout.protoSlotCap)});${uN}=${rV}();${uv}=${U.tcreate}(${uN});for ${j}=1,${uN} do ${u0}=${U.breadu8}(${buf},${pos});${pos}=${pos}+1;${uv}[${j}]={${u0},${rV}()};end;${ch}[${N(S.uv)}]=${uv};${ch}[${N(S.blobSalt)}]=${rV}();${bLn}=${rV}();${bl}=${U.bcreate}(${bLn});if ${bLn}>0 then ${U.bcopy}(${bl},0,${buf},${pos},${bLn});${pos}=${pos}+${bLn};end;${ch}[${N(S.blob)}]=${bl};${pr}[${i}]=${ch};end;${out}[${N(S.protos)}]=${pr};`;
        }
        throw new Error(`Unknown sectionOrder section: ${sec}`);
      })
      .join('');

    const foldPart = `if ${isRoot} then ${n}=(${pk}*${N(buildLayout.pTagM1)}+#${out}[${N(S.c0)}]*${N(buildLayout.pTagM2)}+${out}[${N(S.maxReg)}]*${N(buildLayout.pTagM3)}+${out}[${N(S.numParams)}]+#${out}[${N(S.JT)}]*${N(buildLayout.pTagM4)})%4294967296;${U.kPmix}=(${U.bxor}(${U.kPmix},${n})*${N(buildLayout.protoMixMul)})%4294967296;end;`;

    return `function(${buf},${isRoot})local ${pos}=0;${rVFn}local ${out}=${U.tcreate}(${N(buildLayout.protoSlotCap)});local ${pk}=0;local ${kT},${sb},${sO},${sL},${sS},${jt},${c0},${c1},${c2},${c3},${uv},${pr},${n},${i},${tg},${ro},${ch},${uN},${j},${bLn},${bl},${u0};${headerPart}${sectionPart}${foldPart}return ${out};end`;
  })();

  // 3) Private VM Closure Factory (zero-alloc param fast path + weighted dispatch tree + 20 superops)
  const wrapProtoFnLua = (() => {
    const used = new Set([
      U.kProtoCache, U.kVKey, U.kVKey2, U.kStrInvSbox,
      U.fnReadProto, U.fnWrapProto, U.fnDecStr,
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
      `(${L.K}[${idxExpr}] or ${U.fnDecStr}(${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.pKey},${L.vk1},${idxExpr}))`;

    const blkStepLua = emitStreamStepLua(L.t1, buildLayout.blkCipher, U.bxor, U.band, U.lshift, U.rshift, N);
    const bc = buildLayout.blobCipher;
    const blobStepLua = emitStreamStepLua(L.dk, bc, U.bxor, U.band, U.lshift, U.rshift, N);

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
          `${L.R}[${sA}]=${U.bxor}(${L.R}[${sB}] or 0,${L.R}[${sC}] or 0);`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`,
          `if ${sA}<0 then ${L.pc}=${L.pc}+1;end;`,
          `${L.R}[${sA}]=(${L.R}[${sB}]==${L.R}[${sC}]);`,
          `${L.R}[${sA}]=(${L.R}[${sB}] or 0)+(${L.R}[${sC}] or 0);`,
          `${L.R}[${sA}]=(${L.R}[${sB}] or 0)-(${L.R}[${sC}] or 0);`,
          `${L.R}[${sA}]=not ${L.R}[${sB}];`,
          `${L.t1}=${L.K}[${sB}];${L.R}[${sA}]=${L.t1};`,
          `${L.R}[${sA}]={};`,
          `${L.t1}=${L.R}[${sB}];if ${L.t1}==nil then ${L.R}[${sA}]=nil;end;`,
          `${L.R}[${sA}]=${U.band}(${L.R}[${sB}] or 0,${L.R}[${sC}] or 0);`,
          `if ${L.R}[${sA}]~=${L.R}[${sA}] then ${L.pc}=${sB};end;`,
          `${L.R}[${sA}]=${L.R}[${sB}];`,
          `${L.top}=${L.top};`,
          `${L.t1}=${U.lshift}(${sB},1);${L.R}[${sA}]=${L.t1};`,
          `${L.t1}=${U.rshift}(${sC},1);${L.R}[${sA}]=${L.t1};`,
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
          return `${L.t1}=(${L.vk1}*${N(buildLayout.vkStepMul)}+${N(buildLayout.vkStepAdd)}+${sA})%536870912;${L.vk1}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${N(buildLayout.vkStepShift)}));`;
        case 'DECRYPT_BLK': {
          const opColArr = cCols[bank.colPerm[0]];
          if (ver === 1) {
            return `${L.t1}=${U.bxor}(${L.vk2},${L.vk1},${sA});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${blkStepLua}${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${U.band}(${U.rshift}(${L.t1},21),255);${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${U.band}(${U.rshift}(${L.t1},14),255);${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${U.band}(${U.rshift}(${L.t1},7),255);${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${U.band}(${L.t1},255);${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${N(bank.nopOpId)};`;
          }
          return `${L.t1}=${U.bxor}(${sA},${L.vk1},${L.vk2});${L.t2}=${L.pc};for ${L.i}=1,${sB} do ${blkStepLua}${L.c0}[${L.t2}]=${L.c0}[${L.t2}]-${U.band}(${L.t1},255);${L.c1}[${L.t2}]=${L.c1}[${L.t2}]+${U.band}(${U.rshift}(${L.t1},7),255);${L.c2}[${L.t2}]=${L.c2}[${L.t2}]-${U.band}(${U.rshift}(${L.t1},14),255);${L.c3}[${L.t2}]=${L.c3}[${L.t2}]+${U.band}(${U.rshift}(${L.t1},21),255);${L.t2}=${L.t2}+1;end;${opColArr}[${L.pc}-1]=${N(bank.nopOpId)};`;
        }
        case 'UNPACK_INST': {
          const colOp = cCols[bank.colPerm[0]];
          const colP0 = cCols[bank.colPerm[1]];
          const colP1 = cCols[bank.colPerm[2]];
          const colP2 = cCols[bank.colPerm[3]];
          if (ver === 1) {
            return `${L.t3}=${U.bxor}(${L.vk2},${L.vk1});${L.t2}=${L.pc}-1;${L.t1}=${U.bxor}(${sA},${U.band}(${L.t3},268435455),${N(buildLayout.unpackMaskA)});${colP2}[${L.t2}]=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},9),1048575),${N(buildLayout.unpackMaskC)})-128;${colP1}[${L.t2}]=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},4),1048575),${N(buildLayout.unpackMaskB)})-128;${colP0}[${L.t2}]=${U.band}(${L.t1},1048575)-128;${colOp}[${L.t2}]=${U.rshift}(${L.t1},20);${L.pc}=${L.t2};`;
          }
          return `${L.t3}=${U.bxor}(${L.vk1},${L.vk2});${L.t2}=${L.pc}-1;${L.t1}=${U.bxor}(${sA},${U.band}(${L.t3},268435455),${N(buildLayout.unpackMaskA)});${colOp}[${L.t2}]=${U.rshift}(${L.t1},20);${colP0}[${L.t2}]=${U.band}(${L.t1},1048575)-128;${colP1}[${L.t2}]=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},4),1048575),${N(buildLayout.unpackMaskB)})-128;${colP2}[${L.t2}]=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},9),1048575),${N(buildLayout.unpackMaskC)})-128;${L.pc}=${L.t2};`;
        }
        case 'FLOW_GO':
          if (ver === 1) {
            return `${L.t1}=(${sA}+${N(buildLayout.vk2StepAdd)}+${L.vk1}*${N(buildLayout.vk2StepMul)})%536870912;${L.vk2}=${U.bxor}(${U.rshift}(${L.t1},${N(buildLayout.vk2StepShift)}),${L.t1});${L.t2}=${U.bxor}(${U.band}(${L.vk2},1048575),${sB})-${sC};${L.t3}=${U.bxor}(${U.band}(${U.bxor}((${L.t2}*${N(buildLayout.jtStep)})%1073741824,${N(buildLayout.jtMask)},${L.vk2},${L.vk1}),1073741823),${L.JT}[${L.t2}]);${L.t4}=${U.rshift}(${L.t3},20);${L.pc}=${U.band}(${L.t3},1048575);if ${L.vm}~=${L.t4} then ${L.vm}=${L.t4};break;end;`;
          }
          return `${L.t1}=(${L.vk1}*${N(buildLayout.vk2StepMul)}+${N(buildLayout.vk2StepAdd)}+${sA})%536870912;${L.vk2}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${N(buildLayout.vk2StepShift)}));${L.t2}=${U.bxor}(${sB},${U.band}(${L.vk2},1048575))-${sC};${L.t3}=${U.bxor}(${L.JT}[${L.t2}],${U.band}(${U.bxor}(${L.vk1},${L.vk2},${N(buildLayout.jtMask)},(${L.t2}*${N(buildLayout.jtStep)})%1073741824),1073741823));${L.pc}=${U.band}(${L.t3},1048575);${L.t4}=${U.rshift}(${L.t3},20);if ${L.t4}~=${L.vm} then ${L.vm}=${L.t4};break;end;`;
        case 'VK_OPAQUE':
          if (ver === 1) return `if ${sC}==${U.band}(${sA},${U.bxor}(${L.vk2},${L.vk1}))then ${L.pc}=${sB};end;`;
          return `if ${U.band}(${U.bxor}(${L.vk1},${L.vk2}),${sA})==${sC} then ${L.pc}=${sB};end;`;
        case 'LOADN_VK':
          if (ver === 1) return `${L.t1}=${U.bxor}(${L.vk2},${L.vk1},${sB});${L.R}[${sA}]=${L.t1}-${sC};`;
          return `${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};`;

        // Direct Builtin Global Loaders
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

        // Fused Superinstructions (20 pairs)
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
          return `${L.t1}=${L.protos}[${sB}];${L.t2}=${L.t1}[${N(S.uv)}];${L.t3}=${U.tcreate}(#${L.t2});for ${L.i}=1,#${L.t2} do ${L.t4}=${L.t2}[${L.i}];if ${L.t4}[1]==1 then ${L.t3}[${L.i}]=${L.R}[${L.t4}[2]];else ${L.t3}[${L.i}]=${L.upvals}[${L.t4}[2]];end;end;${L.R}[${sA}]=${U.fnWrapProto}(${L.t1},${L.t3},${L.vk1});`;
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

    // Frequency-weighted Binary Dispatch Tree (hot opcodes land at minimal branch depth)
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
          return `${kw} ${L.vm}==${N(bank.stateId)} then while true do ${L.op}=${opCol}[${L.pc}];if ${L.op}==nil then return;end;${L.A}=${p0Col}[${L.pc}];${L.B}=${p1Col}[${L.pc}];${L.C}=${p2Col}[${L.pc}];${L.pc}=${L.pc}+1;${tree}end;`;
        })
        .join('') + 'else return;end;';

    const lazyUnpackBlock = [
      `local ${L.cached}=${U.kProtoCache}[${L.proto}];`,
      `if ${L.cached} then ${L.proto}=${L.cached};`,
      `elseif ${L.proto}[${N(S.blob)}] then `,
      `local ${L.lazyRun};`,
      `return function(...)`,
      `if not ${L.lazyRun} then `,
      `local ${L.dec}=${U.kProtoCache}[${L.proto}];`,
      `if not ${L.dec} then `,
      `local ${L.bl}=${L.proto}[${N(S.blob)}];`,
      `local ${L.sl}=${L.proto}[${N(S.blobSalt)}];`,
      `local ${L.dk}=${U.band}(${U.bxor}(${U.kVKey},${U.kVKey2},${L.parentVk},${L.sl}),536870911);`,
      `if ${L.dk}==0 then ${L.dk}=${N(bc.fallback)};end;`,
      `local ${L.prv}=${U.band}(${U.bxor}(${L.sl},${U.band}(${L.parentVk},255),${U.band}(${U.kVKey},255)),255);`,
      `local ${L.dln}=${U.blen}(${L.bl});`,
      `for ${L.dj}=0,${L.dln}-1 do `,
      blobStepLua,
      `local ${L.enc}=${U.breadu8}(${L.bl},${L.dj});`,
      `local ${L.dks}=${U.band}(${U.bxor}(${U.band}(${L.dk},255),${U.band}(${U.rshift}(${L.dk},${N(bc.keyShift)}),255),${L.prv}),255);`,
      `${U.bwriteu8}(${L.bl},${L.dj},${U.kStrInvSbox}[${U.bxor}(${L.enc},${L.dks})]);`,
      `${L.prv}=${L.enc};`,
      `end;`,
      `${L.dec}=${U.fnReadProto}(${L.bl},false);`,
      `${U.bfill}(${L.bl},0,0);`,
      `${L.proto}[${N(S.blob)}]=nil;${L.proto}[${N(S.blobSalt)}]=nil;`,
      `${U.kProtoCache}[${L.proto}]=${L.dec};`,
      `end;`,
      `${L.lazyRun}=${U.fnWrapProto}(${L.dec},${L.upvals});`,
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
      `local ${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.JT},${L.pKey},${L.c0},${L.c1},${L.c2},${L.c3},${L.protos},${L.numParams},${L.isVararg},${L.maxReg},${L.entryVm}=${L.proto}[${N(S.K)}],${L.proto}[${N(S.SB)}],${L.proto}[${N(S.sOff)}],${L.proto}[${N(S.sLen)}],${L.proto}[${N(S.sSalt)}],${L.proto}[${N(S.JT)}],${L.proto}[${N(S.pKey)}],${L.proto}[${N(S.c0)}],${L.proto}[${N(S.c1)}],${L.proto}[${N(S.c2)}],${L.proto}[${N(S.c3)}],${L.proto}[${N(S.protos)}],${L.proto}[${N(S.numParams)}],${L.proto}[${N(S.isVararg)}],${L.proto}[${N(S.maxReg)}],${L.proto}[${N(S.entryVm)}];`,
      `return function(...)`,
      `local ${L.R}=${U.tcreate}(${L.maxReg}+4);`,
      `local ${L.args},${L.varargs};`,
      `local ${L.varargCount},${L.pc},${L.top},${L.vm}=0,1,0,${L.entryVm};`,
      `local ${L.vk1}=${U.bxor}(${U.kVKey},(${L.pKey}*${N(buildLayout.vkInitMul)})%536870912);`,
      `local ${L.vk2}=${U.bxor}(${U.kVKey2},(${L.pKey}*${N(buildLayout.vk2InitMul)})%536870912);`,
      `local ${L.op},${L.A},${L.B},${L.C},${L.i},${L.t1},${L.t2},${L.t3},${L.t4};`,
      paramBindBlock,
      `while true do ${bankLoopLua}end;`,
      `end;end`,
    ].join('');
  })();

  // 4) Private Error Masking Handler
  const errHandlerLua = (() => {
    const used = new Set([U.type, U.sgsub, U.sErrPat, U.sErrTag, U.error]);
    const p = createAlphaPool(rng, used);
    const msg = p();
    return `function(${msg})if ${U.type}(${msg})==${U.type}("")then ${msg}=${U.sgsub}(${msg},${U.sErrPat},${U.sErrTag});end;${U.error}(${msg},0);end`;
  })();

  // 5) Graph-Coupled Inline Boot CFF
  const decoyCffCount = Math.max(4, profile.decoyCffStates ?? 4);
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

  const midSlice = Math.ceil(payloadSlices.length / 2);
  const firstHalfWrites = payloadSlices
    .slice(0, midSlice)
    .map(
      (sl) =>
        `${B.bDec}(${B.c1},${N(sl.off)},${B.bT}[${N(sl.slot)}]);${B.bT}[${N(sl.slot)}]=nil;`,
    )
    .join('');
  const secondHalfWrites = payloadSlices
    .slice(midSlice)
    .map(
      (sl) =>
        `${B.bDec}(${B.c1},${N(sl.off)},${B.bT}[${N(sl.slot)}]);${B.bT}[${N(sl.slot)}]=nil;`,
    )
    .join('');

  const cClosureProbeLua =
    options.antiTamper !== false
      ? [
          `${B.c3}=${B.bSchar};${B.bSchar}=nil;`,
          `${B.c4}={${U.bxor},${U.breadu8},${U.sbyte}};`,
          `for ${B.cI}=1,3 do `,
          `if not ${U.dbgInfo} then ${B.c5}=${U.bxor}(${N(sigEnc)},${N(sigMask)});`,
          `else ${B.c6}=${U.dbgInfo}(${B.c4}[${B.cI}],${B.c3});`,
          `if ${U.type}(${B.c6})~=${U.type}(${B.c3})then ${B.c5}=0;`,
          `else ${B.p1},${B.p2},${B.p3}=${U.sbyte}(${B.c6},1,3);`,
          `${B.c5}=${U.bxor}((${B.p1} or 0)*65536+(${B.p2} or 0)*256+(${B.p3} or 0),${U.lshift}(#${B.c6},24));`,
          `end;end;`,
          `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${N(buildLayout.arxMul)})%4294967296,${N(buildLayout.arxRot1)});`,
          `end;${U.tclear}(${B.c4});`,
        ].join('')
      : [
          `${B.bSchar}=nil;${B.c5}=${U.bxor}(${N(sigEnc)},${N(sigMask)});`,
          `for ${B.cI}=1,3 do `,
          `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${N(buildLayout.arxMul)})%4294967296,${N(buildLayout.arxRot1)});`,
          `end;`,
        ].join('');

  const divert = (condExpr, decoySt, realNextSt) =>
    `if ${condExpr} then ${B.cSt}=${N(decoySt)};else ${B.cSt}=${N(realNextSt)};end;`;

  const realCffCases = [
    {
      id: ST_ALLOC_BUF,
      body: `${B.c1}=${U.bcreate}(${N(rawLen)});${firstHalfWrites}${B.bBytes}=${B.c1};${B.bRawLen}=${N(rawLen)};${B.cSt}=${N(ST_LOAD_REST)};`,
    },
    {
      id: ST_LOAD_REST,
      body: `${B.c1}=${B.bBytes};${secondHalfWrites}${divert(`${B.bRawLen}<0`, DECOY_STATES[0], ST_BUILD_SBOX)}`,
    },
    {
      id: ST_BUILD_SBOX,
      body: `${B.c1}=${U.tcreate}(256);for ${B.cI}=0,255 do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${N(buildLayout.sboxSeed)};for ${B.cI}=255,1,-1 do ${B.c2}=(${B.c2}*${N(buildLayout.sboxMul)}+${N(buildLayout.sboxInc)})%4294967296;${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(256);for ${B.cI}=0,255 do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;${B.bSbox}=${B.c1};${B.bInvSbox}=${B.c3};${divert(`${U.bxor}(${N(buildLayout.hookA)},${N(buildLayout.hookB)})~=${N(buildLayout.hookExp)}`, DECOY_STATES[1 % DECOY_STATES.length], ST_RC4_KSA)}`,
    },
    {
      id: ST_RC4_KSA,
      body: `${B.c1}=${U.tcreate}(16);${B.c3}=${N(buildLayout.rc4Seed)};for ${B.cI}=0,15 do ${B.c3}=(${B.c3}*${N(buildLayout.rc4Mul)}+${N(buildLayout.rc4Inc)})%4294967296;${B.c1}[${B.cI}]=${U.band}(${U.rshift}(${B.c3},16),255);end;${B.c2}=${U.tcreate}(256);for ${B.cI}=0,255 do ${B.c2}[${B.cI}]=${B.cI};end;${B.cJ}=0;for ${B.cI}=0,255 do ${B.cJ}=(${B.cJ}+${B.c2}[${B.cI}]+${B.c1}[${B.cI}%16])%256;${B.c2}[${B.cI}],${B.c2}[${B.cJ}]=${B.c2}[${B.cJ}],${B.c2}[${B.cI}];end;${U.tclear}(${B.c1});${B.bRc4}=${B.c2};${B.cSt}=${N(ST_DECRYPT)};`,
    },
    {
      id: ST_DECRYPT,
      body: `${B.c1}=${B.bBytes};${B.c2}=${B.bRc4};${B.c3}=${B.bInvSbox};${B.cI}=0;${B.cJ}=0;${B.c4}=${N(buildLayout.iv)};for ${B.c5}=0,${B.bRawLen}-1 do ${B.cI}=(${B.cI}+1)%256;${B.cJ}=(${B.cJ}+${B.c2}[${B.cI}])%256;${B.c2}[${B.cI}],${B.c2}[${B.cJ}]=${B.c2}[${B.cJ}],${B.c2}[${B.cI}];${B.c6}=${U.breadu8}(${B.c1},${B.c5});${U.bwriteu8}(${B.c1},${B.c5},${B.c3}[${U.bxor}(${B.c6},${B.c2}[(${B.c2}[${B.cI}]+${B.c2}[${B.cJ}])%256],${N(buildLayout.xorKey)},${B.c4},(${B.c5}*${N(buildLayout.stepMul)})%256)]);${B.c4}=${B.c6};end;${divert(`${U.type}(${B.bBytes})==${U.type}(0)`, DECOY_STATES[2 % DECOY_STATES.length], ST_ARX_LOOP)}`,
    },
    {
      id: ST_ARX_LOOP,
      body: `${B.c1}=${B.bBytes};${B.c2}=${N(buildLayout.arxSeed)};for ${B.cI}=0,${B.bRawLen}-1 do ${B.cJ}=(${U.breadu8}(${B.c1},${B.cI})+((${B.cI}*${N(buildLayout.arxByteStep)})%256))%256;${B.c2}=${U.bxor}(${B.c2},${B.cJ});${B.c2}=(${B.c2}*${N(buildLayout.arxMul)})%4294967296;${B.c2}=(${B.c2}+${N(buildLayout.arxAdd)})%4294967296;${B.c2}=${U.lrotate}(${B.c2},${N(buildLayout.arxRot1)});end;${B.bHash}=${B.c2};${B.cSt}=${N(ST_ARX_FIN)};`,
    },
    {
      id: ST_ARX_FIN,
      body: `${B.c2}=${B.bHash};${B.c2}=${U.bxor}(${B.c2},${U.rshift}(${B.c2},${N(buildLayout.arxShift2)}));${B.c2}=(${B.c2}*${N(buildLayout.arxMul)})%4294967296;${B.c2}=${U.bxor}(${B.c2},${N(buildLayout.arxFinalWord)});if ${B.c2}==0 then ${B.c2}=${N(buildLayout.arxFallback)};end;${B.bSchar}=${U.schar}(${U.bxor}(${U.band}(${B.c2},255),${N(buildLayout.arxSMask)}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${U.bxor}(${N(buildLayout.hookA)},${N(buildLayout.hookB)}))*${N(buildLayout.arxMul)})%4294967296,${N(buildLayout.arxRot1)});${B.c3}=${U.sbyte}(${U.schar}(${N(buildLayout.charProbe)}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c3})*${N(buildLayout.arxMul)})%4294967296,${N(buildLayout.arxRot1)});${B.bHash}=${B.c2};${divert(`${B.c3}~=${N(buildLayout.charProbe)}`, DECOY_STATES[3 % DECOY_STATES.length], ST_PROBE_C)}`,
    },
    {
      id: ST_PROBE_C,
      body: `${B.c2}=${B.bHash};${cClosureProbeLua}${B.c2}=${U.bxor}(${B.c2},${N(buildLayout.hookToken)});${B.bHash}=${B.c2};${U.kDispMask}=${U.bxor}(${N(buildLayout.storedDispMask)},${U.band}(${B.c2},255));${U.kArgKey}=${U.bxor}(${N(buildLayout.storedArgKey)},${U.band}(${U.rshift}(${B.c2},8),255));${U.kPmix}=${N(buildLayout.protoMixSeed)};${B.cSt}=${N(ST_DESERIALIZE)};`,
    },
    {
      id: ST_DESERIALIZE,
      body: `${U.kMain}=${U.fnReadProto}(${B.bBytes},true);${B.cSt}=${N(ST_FINAL_KEYS)};`,
    },
    {
      id: ST_FINAL_KEYS,
      body: `${B.c2}=${U.bxor}(${B.bHash},${U.kPmix});${B.c3}=((${B.c2}*${N(buildLayout.arxMul)})%4294967296+${N(buildLayout.arxAdd)})%4294967296;${U.kStrKey}=${U.bxor}(${N(buildLayout.storedStrKey)},${U.band}(${U.rshift}(${B.c2},16),255));${U.kVKey}=${U.band}(${U.bxor}(${N(buildLayout.storedVKey)},${B.c2}),536870911);${U.kVKey2}=${U.band}(${U.bxor}(${N(buildLayout.storedVKey2)},${B.c3}),536870911);${B.bStrSeed}=${U.bxor}(${N(buildLayout.storedStrSboxSeed)},${B.c3});${B.bHash}=nil;${U.kPmix}=nil;${B.cSt}=${N(ST_STR_SBOX)};`,
    },
    {
      id: ST_STR_SBOX,
      body: `${B.c1}=${U.tcreate}(256);for ${B.cI}=0,255 do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${B.bStrSeed};for ${B.cI}=255,1,-1 do ${B.c2}=(${B.c2}*${N(buildLayout.strSboxMul)}+${N(buildLayout.strSboxInc)})%4294967296;${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(256);for ${B.cI}=0,255 do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;${U.tclear}(${B.c1});${U.kStrInvSbox}=${B.c3};${B.bStrSeed}=nil;${B.cSt}=${N(ST_CLEANUP)};`,
    },
    {
      id: ST_CLEANUP,
      body: `${U.bfill}(${B.bBytes},0,0);${B.bBytes}=nil;${U.tclear}(${B.bSbox});${U.tclear}(${B.bInvSbox});${U.tclear}(${B.bRc4});${U.tclear}(${B.bT});${U.tclear}(${B.bMap});${B.bSbox}=nil;${B.bInvSbox}=nil;${B.bRc4}=nil;${B.bT}=nil;${B.bMap}=nil;${B.bDec}=nil;${B.bDecoyAcc}=nil;${B.cSt}=${N(ST_DONE)};`,
    },
  ];

  const realTargets = [ST_DESERIALIZE, ST_FINAL_KEYS, ST_STR_SBOX, ST_ARX_FIN, ST_CLEANUP];
  const decoyCffCases = DECOY_STATES.map((stId, idx) => {
    const altA = DECOY_STATES[(idx + 1) % DECOY_STATES.length];
    const altB = realTargets[idx % realTargets.length];
    const m = rng.int(1, 31);
    const k1 = rng.int(0x1000, 0x7fffff);
    const k2 = rng.int(17, 251);
    const mode = idx % 3;
    if (mode === 0) {
      return {
        id: stId,
        body: `${B.c2}=${U.dRrot}(${U.bxor}(${B.bHash} or ${N(k1)},${B.bDecoyAcc} or ${N(k2)}),${N(m)});for ${B.cI}=1,12 do ${B.c2}=${U.dBor}(${U.bxor}(${B.c2},${B.cI}*${N(k2)}),${U.band}(${B.c2},255));end;${B.bHash}=${B.c2};${B.bDecoyAcc}=${U.dBnot}(${B.c2});if ${U.band}(${B.c2},1)==0 then ${B.cSt}=${N(altB)};else ${B.cSt}=${N(altA)};end;`,
      };
    }
    if (mode === 1) {
      return {
        id: stId,
        body: `${B.c3}=${U.tcreate}(16);${B.c2}=${B.bDecoyAcc} or ${N(k1)};for ${B.cI}=0,15 do ${B.c2}=(${B.c2}*${N(buildLayout.arxMul)}+${N(k2)})%4294967296;${B.c3}[${B.cI}]=${U.band}(${B.c2},255);end;${B.bDecoyAcc}=${U.bxor}(${B.c2},${B.c3}[${N(idx % 16)}]);${U.tclear}(${B.c3});${B.cSt}=${N(altB)};`,
      };
    }
    return {
      id: stId,
      body: `${B.c4}=${U.bxor}(${U.kDispMask} or ${N(k2)},${B.bDecoyAcc} or ${N(k1)});${U.kPmix}=${U.dRrot}(${B.c4},${N(m)});${B.bDecoyAcc}=${U.bxor}(${B.c4},${N(k1)});if ${U.band}(${B.c4},3)==0 then ${B.cSt}=${N(altA)};else ${B.cSt}=${N(altB)};end;`,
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
      return `if ${B.cSt}<=${N(pivot)} then ${left}else ${right}end;`;
    }
    return `if ${B.cSt}>${N(pivot)} then ${right}else ${left}end;`;
  }

  const cffDispatchTree = buildCffTree(0, allCffSorted.length - 1);

  // Sub-scope pure A-Z a-z identifiers for bootstrapper & Base85 decoder
  const sbUsed = new Set([
    B.bSt, B.bSb, B.bSc, B.bMap, B.bM, B.bMb, B.bMl, B.bIx, B.bPv,
    B.bRd, B.bRs, B.bA, U.env, U.sbyte, U.bwriteu32, U.bwriteu8,
  ]);
  const sbp = createAlphaPool(rng, sbUsed);
  const sAlp = sbp(), sI = sbp(), sP = sbp(), sLn = sbp();
  const sX1 = sbp(), sX2 = sbp(), sX3 = sbp(), sX4 = sbp(), sX5 = sbp();
  const sV = sbp(), sR = sbp(), sMu = sbp(), sK = sbp();
  const sEb = sbp(), sKb = sbp(), sPb = sbp(), sOut = sbp();
  const sTp = sbp(), sSl = sbp(), sLb = sbp(), sFn = sbp();
  const dBuf = sbp(), dOff = sbp(), dStr = sbp();

  const tableLiteral = options.minify
    ? `{${shuffledBootEntries.join(',')}}`
    : `{\n  ${shuffledBootEntries.join(',\n  ')}\n}`;

  const runnerLua =
    options.errorMasking !== false
      ? `local ${B.fnRun}=${U.fnWrapProto}(${U.kMain},{});${U.kMain}=nil;local ${B.resRun}=${U.tpack}(${U.pcall}(${B.fnRun},...));if ${B.resRun}[1] then return ${U.tunpack}(${B.resRun},2,${B.resRun}.n);end;${U.fnErrHandler}(${B.resRun}[2]);`
      : `local ${B.fnRun}=${U.fnWrapProto}(${U.kMain},{});${U.kMain}=nil;return ${B.fnRun}(...);`;

  const rawBody = [
    `return(function(${U.env},...)`,
    `local ${B.bT}=${tableLiteral};`,
    `local ${B.bS}="";`,
    `local ${B.bSb},${B.bSc}=${B.bS}.byte,${B.bS}.char;`,
    // Build Base85 reverse lookup table from per-build shuffled alphabet
    `local ${B.bMap}={};`,
    `do local ${sAlp}="${b85Alpha}";for ${sI}=1,85 do ${B.bMap}[${B.bSb}(${sAlp},${sI})]=${sI}-1;end;end;`,
    // Decode Base85 encrypted API manifest into byte array
    `local ${B.bM}=${B.bT}[${N(manifestBootKey)}];`,
    `${B.bT}[${N(manifestBootKey)}]=nil;`,
    `local ${B.bMb},${B.bMl}={},0;`,
    `do local ${sP},${sLn}=1,#${B.bM};`,
    `while ${sP}+4<=${sLn} do `,
    `local ${sX1},${sX2},${sX3},${sX4},${sX5}=${B.bSb}(${B.bM},${sP},${sP}+4);`,
    `local ${sV}=${B.bMap}[${sX1}]+${B.bMap}[${sX2}]*85+${B.bMap}[${sX3}]*7225+${B.bMap}[${sX4}]*614125+${B.bMap}[${sX5}]*52200625;`,
    `local ${sR}=${sV}%256;${B.bMb}[${B.bMl}+1]=${sR};${sV}=(${sV}-${sR})/256;`,
    `${sR}=${sV}%256;${B.bMb}[${B.bMl}+2]=${sR};${sV}=(${sV}-${sR})/256;`,
    `${sR}=${sV}%256;${B.bMb}[${B.bMl}+3]=${sR};${sV}=(${sV}-${sR})/256;`,
    `${B.bMb}[${B.bMl}+4]=${sV};${B.bMl}=${B.bMl}+4;${sP}=${sP}+5;`,
    `end;`,
    `if ${sP}<=${sLn} then `,
    `local ${sV},${sMu}=0,1;`,
    `for ${sK}=${sP},${sLn} do ${sV}=${sV}+${B.bMap}[${B.bSb}(${B.bM},${sK})]*${sMu};${sMu}=${sMu}*85;end;`,
    `for ${sK}=1,${sLn}-${sP} do local ${sR}=${sV}%256;${B.bMl}=${B.bMl}+1;${B.bMb}[${B.bMl}]=${sR};${sV}=(${sV}-${sR})/256;end;`,
    `end;end;`,
    `${B.bM}=nil;`,
    // Decrypt manifest entries into temporary table bA
    `local ${B.bA}={};`,
    `local ${B.bSt},${B.bPv},${B.bIx}=${N(apiMeta.apiSeed)},${N(apiMeta.apiIv)},1;`,
    `local function ${B.bRd}()`,
    `${B.bSt}=(${B.bSt}*${N(apiMeta.apiMul)}+${N(apiMeta.apiInc)})%4294967296;`,
    `local ${sEb}=${B.bMb}[${B.bIx}];`,
    `${B.bIx}=${B.bIx}+1;`,
    `local ${sKb}=((${B.bSt}-(${B.bSt}%65536))/65536)%256;`,
    `local ${sPb}=(${sEb}-${sKb}-${B.bPv})%256;`,
    `${B.bPv}=${sEb};`,
    `return ${sPb};`,
    `end;`,
    `local function ${B.bRs}()`,
    `local ${sLn}=${B.bRd}();`,
    `local ${sOut}="";`,
    `for ${sI}=1,${sLn} do ${sOut}=${sOut}..${B.bSc}(${B.bRd}());end;`,
    `return ${sOut};`,
    `end;`,
    `while ${B.bIx}<=${B.bMl} do `,
    `local ${sTp},${sSl}=${B.bRd}(),${B.bRd}();`,
    `if ${sTp}==${N(apiMeta.tpGlobal)} then ${B.bA}[${sSl}]=${U.env}[${B.bRs}()];`,
    `elseif ${sTp}==${N(apiMeta.tpLib)} then local ${sLb}=${U.env}[${B.bRs}()];local ${sFn}=${B.bRs}();if ${sLb} then ${B.bA}[${sSl}]=${sLb}[${sFn}];end;`,
    `else ${B.bA}[${sSl}]=${B.bRs}();end;`,
    `end;`,
    // Unpack ALL APIs, globals, hidden strings & decoy APIs into isolated closure upvalues
    `local ${U.bxor},${U.band},${U.rshift},${U.lshift},${U.lrotate},${U.bcreate},${U.breadu8},${U.bwriteu8},${U.bwriteu32},${U.breadf64},${U.bfill},${U.bcopy},${U.blen},${U.breadstr}=${B.bA}[${N(AK.bxor)}],${B.bA}[${N(AK.band)}],${B.bA}[${N(AK.rshift)}],${B.bA}[${N(AK.lshift)}],${B.bA}[${N(AK.lrotate)}],${B.bA}[${N(AK.bcreate)}],${B.bA}[${N(AK.breadu8)}],${B.bA}[${N(AK.bwriteu8)}],${B.bA}[${N(AK.bwriteu32)}],${B.bA}[${N(AK.breadf64)}],${B.bA}[${N(AK.bfill)}],${B.bA}[${N(AK.bcopy)}],${B.bA}[${N(AK.blen)}],${B.bA}[${N(AK.breadstr)}];`,
    `local ${U.tunpack},${U.tpack},${U.tcreate},${U.tclear},${U.mfloor},${U.schar},${U.sbyte},${U.sgsub},${U.tonum},${U.tostr},${U.type},${U.getmt},${U.next},${U.pcall},${U.error},${U.dbgInfo}=${B.bA}[${N(AK.tunpack)}],${B.bA}[${N(AK.tpack)}],${B.bA}[${N(AK.tcreate)}],${B.bA}[${N(AK.tclear)}],${B.bA}[${N(AK.mfloor)}],${B.bA}[${N(AK.schar)}],${B.bA}[${N(AK.sbyte)}],${B.bA}[${N(AK.sgsub)}],${B.bA}[${N(AK.tonum)}],${B.bA}[${N(AK.tostr)}],${B.bA}[${N(AK.type)}],${B.bA}[${N(AK.getmt)}],${B.bA}[${N(AK.next)}],${B.bA}[${N(AK.pcall)}],${B.bA}[${N(AK.error)}],${B.bA}[${N(AK.dbgInfo)}];`,
    `local ${U.gGame},${U.gWs},${U.gInst},${U.gV3},${U.gCf},${U.gC3},${U.gU2},${U.gTi},${U.gEnum},${U.gTask},${U.gMath},${U.gStr},${U.gBit32},${U.gTbl}=${B.bA}[${N(AK.gGame)}],${B.bA}[${N(AK.gWs)}],${B.bA}[${N(AK.gInst)}],${B.bA}[${N(AK.gV3)}],${B.bA}[${N(AK.gCf)}],${B.bA}[${N(AK.gC3)}],${B.bA}[${N(AK.gU2)}],${B.bA}[${N(AK.gTi)}],${B.bA}[${N(AK.gEnum)}],${B.bA}[${N(AK.gTask)}],${B.bA}[${N(AK.gMath)}],${B.bA}[${N(AK.gStr)}],${B.bA}[${N(AK.gBit32)}],${B.bA}[${N(AK.gTbl)}];`,
    `local ${U.sIter},${U.sCall},${U.sErrPat},${U.sErrTag},${U.dBor},${U.dBnot},${U.dRrot}=${B.bA}[${N(AK.sIter)}],${B.bA}[${N(AK.sCall)}],${B.bA}[${N(AK.sErrPat)}],${B.bA}[${N(AK.sErrTag)}],${B.bA}[${N(AK.dBor)}],${B.bA}[${N(AK.dBnot)}],${B.bA}[${N(AK.dRrot)}];`,
    `${U.tclear}(${B.bA});${U.tclear}(${B.bMb});${B.bA}=nil;${B.bMb}=nil;`,
    // Fast Base85 -> Luau buffer decoder (4 bytes per buffer.writeu32)
    `local function ${B.bDec}(${dBuf},${dOff},${dStr})`,
    `local ${sP},${sLn}=1,#${dStr};`,
    `while ${sP}+4<=${sLn} do `,
    `local ${sX1},${sX2},${sX3},${sX4},${sX5}=${U.sbyte}(${dStr},${sP},${sP}+4);`,
    `${U.bwriteu32}(${dBuf},${dOff},${B.bMap}[${sX1}]+${B.bMap}[${sX2}]*85+${B.bMap}[${sX3}]*7225+${B.bMap}[${sX4}]*614125+${B.bMap}[${sX5}]*52200625);`,
    `${dOff}=${dOff}+4;${sP}=${sP}+5;`,
    `end;`,
    `if ${sP}<=${sLn} then `,
    `local ${sV},${sMu}=0,1;`,
    `for ${sK}=${sP},${sLn} do ${sV}=${sV}+${B.bMap}[${U.sbyte}(${dStr},${sK})]*${sMu};${sMu}=${sMu}*85;end;`,
    `for ${sK}=0,${sLn}-${sP}-1 do local ${sR}=${sV}%256;${U.bwriteu8}(${dBuf},${dOff}+${sK},${sR});${sV}=(${sV}-${sR})/256;end;`,
    `end;end;`,
    // Private runtime key & cache upvalues
    `local ${U.kDispMask},${U.kArgKey},${U.kStrKey},${U.kVKey},${U.kVKey2},${U.kStrInvSbox},${U.kPmix},${U.kMain};`,
    `local ${U.kProtoCache}={};`,
    `local ${U.fnReadProto},${U.fnDecStr},${U.fnWrapProto},${U.fnErrHandler};`,
    `${U.fnDecStr}=${decStrLua};`,
    `${U.fnReadProto}=${readProtoLua};`,
    `${U.fnWrapProto}=${wrapProtoFnLua};`,
    `${U.fnErrHandler}=${errHandlerLua};`,
    // Boot CFF state variables & inline binary-tree state machine
    `local ${B.bBytes},${B.bRawLen},${B.bSbox},${B.bInvSbox},${B.bRc4},${B.bHash},${B.bSchar},${B.bStrSeed};`,
    `local ${B.bDecoyAcc}=${N(buildLayout.arxFallback)};`,
    `local ${B.cSt},${B.c1},${B.c2},${B.c3},${B.c4},${B.c5},${B.c6},${B.cI},${B.cJ},${B.p1},${B.p2},${B.p3}=${N(ST_ALLOC_BUF)};`,
    `while ${B.cSt}~=${N(ST_DONE)} do ${cffDispatchTree}end;`,
    runnerLua,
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
