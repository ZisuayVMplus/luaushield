import crypto from 'node:crypto';
import { C_PROBE_COUNT, IMMUTABLE_STD_SET } from './opcodes.js';
import { encodeBase85 } from './serializer.js';

const DEFAULT_WATERMARK = '-- This file was protected using Janangkan Obfuscator v3.5';
const DEFAULT_ERROR_TAG = 'LSH';


const ALPHA_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LUAU_RESERVED = new Set(['do', 'if', 'in', 'or', 'and', 'end', 'for', 'nil', 'not']);

const ALPHA_ONE = Object.freeze(ALPHA_CHARS.split(''));
const ALPHA_TWO = Object.freeze(
  (() => {
    const out = [];
    for (let i = 0; i < ALPHA_CHARS.length; i++) {
      for (let j = 0; j < ALPHA_CHARS.length; j++) {
        const name = ALPHA_CHARS[i] + ALPHA_CHARS[j];
        if (!LUAU_RESERVED.has(name)) out.push(name);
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
      if (!LUAU_RESERVED.has(cand) && (!forbiddenSet || !forbiddenSet.has(cand))) {
        return cand;
      }
    }
  };
}

function emitStreamStepLua(kVar, cfg, bxor, band, lshift, rshift, cM29, cMask29) {
  if (cfg.mode === 0) {
    return `${kVar}=(${kVar}*${cfg.mul}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh1}));${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh2})),${cMask29});`;
  }
  if (cfg.mode === 1) {
    return `${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh1})),${cMask29});${kVar}=(${kVar}*${cfg.mul}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh2}));`;
  }
  return `${kVar}=(${kVar}+${cfg.add})%${cM29};${kVar}=${bxor}(${kVar},${rshift}(${kVar},${cfg.sh1}));${kVar}=(${kVar}*${cfg.mul})%${cM29};${kVar}=${band}(${bxor}(${kVar},${lshift}(${kVar},${cfg.sh2})),${cMask29});`;
}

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

function buildPayloadCoupledManifest(entries, b85Alpha, mHash, rng) {
  const apiSeed = rng.int(100000, 0x7fffffff);
  const apiMul1 = 2 * rng.int(32768, 262140) + 1;
  const apiMul2 = 2 * rng.int(32768, 262140) + 1;
  const apiInc1 = 2 * rng.int(5000, 490000) + 1;
  const apiInc2 = 2 * rng.int(5000, 490000) + 1;
  const apiIv = rng.int(11, 245);
  const apiStep = 2 * rng.int(5, 117) + 1;
  for (const [label, multiplier] of [['API manifest LCG 1', apiMul1], ['API manifest LCG 2', apiMul2], ['payload hash LCG', apiMul1]]) {
    if (!Number.isSafeInteger(0xffffffff * multiplier)) {
      throw new RangeError(`${label} exceeds IEEE-754 safe integer precision`);
    }
  }

  const tagPool = shuffleArray(Array.from({ length: 240 }, (_, i) => i + 5), rng);
  const tpStd = tagPool[0];
  const tpStr = tagPool[1];

  const plain = [];
  const pushStr = (s) => {
    const b = Buffer.from(s, 'utf8');
    plain.push(b.length & 0xff);
    for (let i = 0; i < b.length; i++) plain.push(b[i]);
  };

  for (const item of shuffleArray(entries, rng)) {
    if (item.kind === 'std') {
      plain.push(tpStd, item.slot & 0xff);
      pushStr(item.name);
    } else {
      plain.push(tpStr, item.slot & 0xff);
      pushStr(item.value);
    }
  }

  let a = (apiSeed + mHash) % 4294967296;
  let b = (a * apiMul1 + apiInc1) % 4294967296;
  let c = (b * apiMul2 + apiInc2) % 4294967296;
  let d = (c * apiMul1 + apiInc1) % 4294967296;

  const encBuf = Buffer.allocUnsafe(plain.length);
  let prev = apiIv & 255;
  for (let i = 0; i < plain.length; i++) {
    a = (a + b + apiInc1) % 4294967296;
    b = (b * apiMul1 + c) % 4294967296;
    const ch = Math.floor(c / 16777216);
    c = ((c - ch * 16777216) * 256 + ch + d) % 4294967296;
    d = (d * apiMul2 + a + i) % 4294967296;

    const rk =
      (Math.floor(a / 65536) +
        Math.floor(b / 16777216) +
        Math.floor(c / 256) +
        (d % 256)) %
      256;
    const eb = (plain[i] + rk + prev + ((i * apiStep) % 256)) % 256;
    encBuf[i] = eb;
    prev = eb;
  }

  const fullB85 = encodeBase85(encBuf, b85Alpha);
  const cut1 = Math.floor(fullB85.length / 3);
  const cut2 = Math.floor((fullB85.length * 2) / 3);

  return {
    part1: `"${fullB85.slice(0, cut1)}"`,
    part2: `"${fullB85.slice(cut1, cut2)}"`,
    part3: `"${fullB85.slice(cut2)}"`,
    apiSeed,
    apiMul1,
    apiMul2,
    apiInc1,
    apiInc2,
    apiIv,
    apiStep,
    tpStd,
    tpStr,
  };
}

function isValidLuaIdent(name) {
  return typeof name === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}

export function buildLuauVmWrapper(encryptedRaw, buildLayout, options = {}) {
  const rng = createFastRng();
  const S = buildLayout.protoSlots;
  const profile = buildLayout.profile;
  const b85Alpha = buildLayout.b85Alpha;
  const oc = buildLayout.outerCipher;
  const signedSub = (n) => (n >= 0 ? `-${n}` : `+${-n}`);
  const invOp = (s) => (s === 1 ? '-' : '+');

  // Partition compile-time AST globals:
  // 1) cachedStdGlobals: read-only immutable Roblox/Luau globals captured directly into U.env
  // 2) dynamicReadGlobals: Executor/custom/mutable globals read via SafeEnv compile-time getter fnGetG
  // 3) dynamicWriteGlobals: all SETGLOBAL targets written via SafeEnv compile-time setter fnSetG
  const readSet = buildLayout.readGlobals || new Set();
  const writeSet = buildLayout.writtenGlobals || new Set();

  const usedBuiltinGlobals = buildLayout.usedBuiltinGlobals || new Set();
  const cachedStdGlobals = [];
  const dynamicReadGlobals = [];
  const dynamicWriteGlobals = [];

  for (const name of readSet) {
    if (!isValidLuaIdent(name)) continue;
    if (name === 'pcall' || name === 'xpcall') continue;
    if (usedBuiltinGlobals.has(name)) continue;
    if (IMMUTABLE_STD_SET.has(name) && !writeSet.has(name)) {
      cachedStdGlobals.push(name);
    } else {
      dynamicReadGlobals.push(name);
    }
  }
  for (const name of writeSet) {
    if (!isValidLuaIdent(name)) continue;
    dynamicWriteGlobals.push(name);
  }
  cachedStdGlobals.sort();
  dynamicReadGlobals.sort();
  dynamicWriteGlobals.sort();
  const emittedCachedStdGlobals = shuffleArray(cachedStdGlobals, rng);

  const rawBuf = Buffer.from(encryptedRaw, 'latin1');
  const rawLen = rawBuf.length;
  const sliceCount = rawLen < 16 ? 1 : Math.min(16, Math.max(4, Math.ceil(rawLen / buildLayout.chunkSize)));
  const sliceSize = Math.max(4, Math.ceil(rawLen / sliceCount / 4) * 4);
  const payloadSlices = [];
  for (let off = 0; off < rawLen; off += sliceSize) {
    const end = Math.min(rawLen, off + sliceSize);
    payloadSlices.push({
      off,
      b85: encodeBase85(rawBuf, b85Alpha, off, end),
    });
  }

  const mHashSeed = rng.int(100000, 0x7fffffff);
  const mHashMul = 2 * rng.int(32768, 262140) + 1;
  let mHash = mHashSeed >>> 0;
  for (const sl of payloadSlices) {
    const str = sl.b85;
    for (let i = 0; i < str.length; i++) {
      mHash = (mHash * mHashMul + str.charCodeAt(i) + (i + 1)) % 4294967296;
    }
  }

  const slotPool = shuffleArray(Array.from({ length: 160 }, (_, i) => i + 80), rng);
  let slotCursor = 0;
  const nextSlot = () => slotPool[slotCursor++];

  const AK = {
    sIter: nextSlot(),
    sCall: nextSlot(),
    sErrPat: nextSlot(),
    sErrTag: nextSlot(),
    sUdata: nextSlot(),
    sPcall: nextSlot(),
    sXpcall: nextSlot(),
    sDead: nextSlot(),
  };

  const errorTag =
    typeof options.errorTag === 'string' && options.errorTag.trim()
      ? options.errorTag.trim()
      : DEFAULT_ERROR_TAG;

  const manifestSpecs = [
    ...emittedCachedStdGlobals.map((name, idx) => ({ kind: 'std', slot: idx + 1, name })),
    { kind: 'str', slot: AK.sIter, value: '__iter' },
    { kind: 'str', slot: AK.sCall, value: '__call' },
    { kind: 'str', slot: AK.sErrPat, value: '^.-:%d+:%s*' },
    { kind: 'str', slot: AK.sErrTag, value: `[${errorTag}]: ` },
    { kind: 'str', slot: AK.sUdata, value: 'userdata' },
    { kind: 'str', slot: AK.sPcall, value: 'pcall' },
    { kind: 'str', slot: AK.sXpcall, value: 'xpcall' },
    { kind: 'str', slot: AK.sDead, value: 'dead' },
  ];

  const apiMeta = buildPayloadCoupledManifest(manifestSpecs, b85Alpha, mHash, rng);

  const seedA = rng.int(120000, 890000);
  const seedB = rng.int(120000, 890000);
  const delta85 = seedA - 85;
  const delta256 = seedB - 256;

  // Pure A-Z a-z outer IIFE locals (strictly < 130 locals; Luau limit is 200)
  const op = createAlphaPool(rng);
  const P = { kA: op(), kB: op() };
  const M = {
    c85: op(), c85_2: op(), c85_3: op(), c85_4: op(),
    c256: op(), c255: op(), c65k: op(), c16m: op(),
    cM29: op(), cMask29: op(), cM32: op(),
  };
  const U = {
    env: op(),
    bxor: op(), band: op(), rshift: op(), lshift: op(), lrotate: op(),
    dBor: op(), dBnot: op(), dRrot: op(),
    bcreate: op(), breadu8: op(), breadu32: op(), bwriteu8: op(), bwriteu32: op(), breadf64: op(),
    bfill: op(), bcopy: op(), blen: op(), breadstr: op(),
    tunpack: op(), tpack: op(), tcreate: op(), tclear: op(),
    schar: op(), sbyte: op(), sgsub: op(),
    tonum: op(), tostr: op(), type: op(), getmt: op(), setmt: op(),
    next: op(), pcall: op(), xpcall: op(), error: op(), raweq: op(), dbgInfo: op(),
    coRun: op(), coCreate: op(), coResume: op(), coYield: op(), coStatus: op(),
    gGame: op(), gWs: op(), gInst: op(), gV3: op(), gCf: op(),
    gC3: op(), gU2: op(), gTi: op(), gEnum: op(), gTask: op(),
    gMath: op(), gStr: op(), gBit32: op(), gTbl: op(),
    sIter: op(), sCall: op(), sErrPat: op(), sErrTag: op(), sUdata: op(), sDead: op(), sSlaf: op(),
    kDispMask: op(), kArgKey: op(), kStrKey: op(),
    kVKey: op(), kVKey2: op(), kStrInvSbox: op(),
    kPmix: op(), kMain: op(),
    kProtoCache: op(), kProtoRing: op(), kProtoPtr: op(),
    vmHand: op(), cProbes: op(), atSnt: op(),
    fnCore: op(), fnVm: op(), fnGetG: op(), fnSetG: op(),
  };
  const B = {
    bG: op(), bMap: op(), bSlices: op(), bMHash: op(),
    bM1: op(), bM2: op(), bM3: op(),
    bBytes: op(), bRawLen: op(), bSbox: op(), bInvSbox: op(),
    bOuter: op(), bHash: op(), bStrSeed: op(), bDecoyAcc: op(),
    cSt: op(), c1: op(), c2: op(), c3: op(), c4: op(), c5: op(), c6: op(), cI: op(), cJ: op(),
    p1: op(), p2: op(), p3: op(),
  };

  // Only 4 live modes in fnCore (zero unreachable dead branches), dynamically masked with band(kVKey, 255)
  const modeIds = [];
  while (modeIds.length < 4) {
    const cand = rng.int(13, 241);
    if (!modeIds.includes(cand)) modeIds.push(cand);
  }
  const [M_READ, M_STR, M_ERR, M_SAN] = modeIds;
  const dynModeExpr = (rawMode) => `${U.bxor}(${rawMode},${U.band}(${U.kVKey},${M.c255}))`;

  // Compile-time SafeEnv Global Getter & Setter (Requirement 2.1 — zero getfenv()!)
  const globalDispatchersLua = (() => {
    const gp = createAlphaPool(rng, new Set([U.env, U.fnGetG, U.fnSetG]));
    const kn = gp(), kv = gp();

    function buildReadTree(list, lo, hi) {
      if (lo > hi) return 'return nil;';
      if (lo === hi) return `if ${kn}=="${list[lo]}" then return ${list[lo]};end;return nil;`;
      const mid = Math.floor((lo + hi) / 2);
      const pivot = list[mid];
      return `if ${kn}<="${pivot}" then ${buildReadTree(list, lo, mid)}else ${buildReadTree(list, mid + 1, hi)}end;`;
    }

    function buildWriteTree(list, lo, hi) {
      if (lo > hi) return '';
      if (lo === hi) return `if ${kn}=="${list[lo]}" then ${list[lo]}=${kv};return;end;`;
      const mid = Math.floor((lo + hi) / 2);
      const pivot = list[mid];
      return `if ${kn}<="${pivot}" then ${buildWriteTree(list, lo, mid)}else ${buildWriteTree(list, mid + 1, hi)}end;`;
    }

    const readBody =
      dynamicReadGlobals.length > 0
        ? `local ${kv}=${U.env}[${kn}];if ${kv}~=nil then return ${kv};end;${buildReadTree(dynamicReadGlobals, 0, dynamicReadGlobals.length - 1)}`
        : `return ${U.env}[${kn}];`;

    const writeBody =
      dynamicWriteGlobals.length > 0
        ? `${buildWriteTree(dynamicWriteGlobals, 0, dynamicWriteGlobals.length - 1)}${U.env}[${kn}]=${kv};`
        : `${U.env}[${kn}]=${kv};`;

    return `${U.fnGetG}=function(${kn})${readBody}end;${U.fnSetG}=function(${kn},${kv})${writeBody}end;`;
  })();

  // Shared proto deserializer with 100% Full-Coverage Rolling Content Checksum (zero strided sampling)
  function buildDeserializeBody(bufVar, isRoot, pAlloc) {
    const pos = pAlloc(), rV = pAlloc(), sg = pAlloc(), vr = pAlloc(), vm = pAlloc(), vb = pAlloc();
    const out = pAlloc(), pk = pAlloc(), kT = pAlloc(), sb = pAlloc(), sO = pAlloc(), sL = pAlloc(), sS = pAlloc(), sTg = pAlloc(), jt = pAlloc();
    const c0 = pAlloc(), c1 = pAlloc(), c2 = pAlloc(), c3 = pAlloc(), uv = pAlloc(), pr = pAlloc();
    const n = pAlloc(), i = pAlloc(), tg = pAlloc(), ro = pAlloc(), ch = pAlloc(), uN = pAlloc(), j = pAlloc(), bLn = pAlloc(), bl = pAlloc(), u0 = pAlloc();
    const w4 = pAlloc(), cm = pAlloc(), vL = pAlloc();
    const { colOff, tags } = buildLayout;

    const rVFn = `local function ${rV}(${sg})local ${vr},${vm},${vb}=0,1,0;repeat ${vb}=${U.breadu8}(${bufVar},${pos});${pos}=${pos}+1;${vr}=${vr}+(${vb}%128)*${vm};${vm}=${vm}*128;until ${vb}<128;if ${sg} then if ${vr}%2==0 then return ${vr}/2;end;return -(${vr}+1)/2;end;return ${vr};end;`;

    const headerPart = buildLayout.headerOrder
      .map((field) => {
        if (field === 'numParams') return `${out}[${S.numParams}]=${rV}();`;
        if (field === 'isVararg') return `${out}[${S.isVararg}]=${U.breadu8}(${bufVar},${pos});${pos}=${pos}+1;`;
        if (field === 'maxReg') return `${out}[${S.maxReg}]=${rV}();`;
        if (field === 'regBase') return `${out}[${S.regBase}]=${U.bxor}(${rV}(),${U.kDispMask});`;
        if (field === 'protoKey') return `${pk}=${U.bxor}(${U.breadu8}(${bufVar},${pos}),${U.kDispMask});${pos}=${pos}+1;${out}[${S.pKey}]=${pk};`;
        if (field === 'entryVm') return `${out}[${S.entryVm}]=${U.bxor}(${rV}(),${U.kDispMask});`;
        if (field === 'vkBind') return `${out}[${S.vkBind}]=${rV}();`;
        throw new Error(`Unknown headerOrder field: ${field}`);
      })
      .join('');

    const sectionPart = buildLayout.sectionOrder
      .map((sec) => {
        if (sec === 'consts') {
          return `${n}=${rV}();${kT}=${U.tcreate}(${n});${sO}={};${sL}={};${sS}={};${sTg}=${U.tcreate}(${n});for ${i}=1,${n} do ${tg}=${U.breadu8}(${bufVar},${pos});${pos}=${pos}+1;${sTg}[${i}]=${tg};if ${tg}==${tags.nil} then ${kT}[${i}]=nil;elseif ${tg}==${tags.true} then ${kT}[${i}]=true;elseif ${tg}==${tags.false} then ${kT}[${i}]=false;elseif ${tg}==${tags.str} or ${tg}==${tags.num} then ${sO}[${i}]=${rV}();${sL}[${i}]=${rV}();${sS}[${i}]=${rV}();end;end;${n}=${rV}();${sb}=${U.bcreate}(${n});if ${n}>0 then ${U.bcopy}(${sb},0,${bufVar},${pos},${n});${pos}=${pos}+${n};end;${out}[${S.K}]=${kT};${out}[${S.SB}]=${sb};${out}[${S.sOff}]=${sO};${out}[${S.sLen}]=${sL};${out}[${S.sSalt}]=${sS};`;
        }
        if (sec === 'jt') {
          return `${n}=${rV}();${jt}=${U.tcreate}(${n});for ${i}=1,${n} do ${jt}[${i}]=${rV}();end;${out}[${S.JT}]=${jt};`;
        }
        if (sec === 'code') {
          return `${n}=${rV}();${c0},${c1},${c2},${c3}=${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n}),${U.tcreate}(${n});for ${i}=1,${n} do ${ro}=(${i}*${buildLayout.argStep}+${pk})%${buildLayout.rMod1};${c0}[${i}]=${rV}(true)${signedSub(colOff[0])}-${U.kArgKey}-${ro};${c1}[${i}]=${rV}(true)${signedSub(colOff[1])}+${U.kArgKey}+${ro};${c2}[${i}]=${rV}(true)${signedSub(colOff[2])}-${U.kArgKey}-((${ro}*${buildLayout.rMul2})%${buildLayout.rMod2});${c3}[${i}]=${rV}(true)${signedSub(colOff[3])}+${U.kArgKey}+((${ro}*${buildLayout.rMul3})%${buildLayout.rMod3});end;${out}[${S.c0}]=${c0};${out}[${S.c1}]=${c1};${out}[${S.c2}]=${c2};${out}[${S.c3}]=${c3};`;
        }
        if (sec === 'upvalues') {
          return `${n}=${rV}();${uv}=${U.tcreate}(${n});for ${i}=1,${n} do ${u0}=${U.breadu8}(${bufVar},${pos});${pos}=${pos}+1;${uv}[${i}]={${u0},${rV}()};end;${out}[${S.uv}]=${uv};`;
        }
        if (sec === 'protos') {
          return `${n}=${rV}();${pr}=${U.tcreate}(${n});for ${i}=1,${n} do ${ch}=${U.tcreate}(${buildLayout.protoSlotCap});${uN}=${rV}();${uv}=${U.tcreate}(${uN});for ${j}=1,${uN} do ${u0}=${U.breadu8}(${bufVar},${pos});${pos}=${pos}+1;${uv}[${j}]={${u0},${rV}()};end;${ch}[${S.uv}]=${uv};${ch}[${S.blobSalt}]=${rV}();${bLn}=${rV}();${bl}=${U.bcreate}(${bLn});if ${bLn}>0 then ${U.bcopy}(${bl},0,${bufVar},${pos},${bLn});${pos}=${pos}+${bLn};end;${ch}[${S.blob}]=${bl};${pr}[${i}]=${ch};end;${out}[${S.protos}]=${pr};`;
        }
        throw new Error(`Unknown sectionOrder section: ${sec}`);
      })
      .join('');

    const fullHashPart = [
      `${n}=(${pk}*${buildLayout.pTagM1}+#${c0}*${buildLayout.pTagM2}+${out}[${S.maxReg}]*${buildLayout.pTagM3}+${out}[${S.numParams}]+#${jt}*${buildLayout.pTagM4})%${M.cM32};`,
      `for ${i}=1,#${c0} do local ${w4}=(${c0}[${i}]%${M.c65k})+(${c1}[${i}]%${M.c65k})*3+(${c2}[${i}]%${M.c65k})*5+(${c3}[${i}]%${M.c65k})*7;${n}=(${n}*${buildLayout.pTagStepMul}+${w4})%${M.cM32};end;`,
      `for ${i}=1,#${jt} do ${n}=(${n}*${buildLayout.pTagStepMul}+(${jt}[${i}]%${M.c65k}))%${M.cM32};end;`,
      `for ${i}=1,#${sTg} do ${tg}=${sTg}[${i}];if ${tg}==${tags.str} or ${tg}==${tags.num} then local ${cm}=(${sO}[${i}]%${M.c65k})+(${sL}[${i}]%${M.c65k})*3+(${sS}[${i}]%${M.c65k})*5+${tg};${n}=(${n}*${buildLayout.pTagStepMul}+${cm})%${M.cM32};else ${n}=(${n}*${buildLayout.pTagStepMul}+${tg})%${M.cM32};end;end;`,
      `local ${vL}=${U.blen}(${sb});for ${i}=0,${vL}-1 do ${n}=(${n}*${buildLayout.pTagStepMul}+${U.breadu8}(${sb},${i}))%${M.cM32};end;`,
      `for ${i}=1,#${pr} do ${ch}=${pr}[${i}];${bl}=${ch}[${S.blob}];${bLn}=${U.blen}(${bl});${n}=(${n}*${buildLayout.pTagStepMul}+(${ch}[${S.blobSalt}]%${M.c65k})+(${bLn}%${M.c65k})*3+#${ch}[${S.uv}]*7)%${M.cM32};for ${j}=0,${bLn}-1 do ${n}=(${n}*${buildLayout.pTagStepMul}+${U.breadu8}(${bl},${j}))%${M.cM32};end;end;`,
      `${out}[${S.vkBind}]=${U.bxor}(${out}[${S.vkBind}],${U.band}(${n},${M.cMask29}));`,
    ].join('');

    const postPart = isRoot
      ? `${fullHashPart}${U.kPmix}=(${U.bxor}(${U.kPmix},${n})*${buildLayout.protoMixMul})%${M.cM32};${U.kMain}=${out};`
      : `${fullHashPart}${out}[${S.regBase}]=${U.bxor}(${out}[${S.regBase}],${U.band}(${n},${M.c255}));${out}[${S.entryVm}]=${U.bxor}(${out}[${S.entryVm}],${U.band}(${U.rshift}(${n},8),1023));return ${out};`;

    return `local ${pos}=0;${rVFn}local ${out}=${U.tcreate}(${buildLayout.protoSlotCap});local ${pk}=0;local ${kT},${sb},${sO},${sL},${sS},${sTg},${jt},${c0},${c1},${c2},${c3},${uv},${pr},${n},${i},${tg},${ro},${ch},${uN},${j},${bLn},${bl},${u0};${headerPart}${sectionPart}${postPart}`;
  }

  // 1) Unified Core Dispatcher (4 live modes only — zero dead branches, dynamically key-masked mode IDs)
  const coreDispatcherLua = (() => {
    const used = new Set([
      M.c255, M.c65k, M.cM29, M.cMask29, M.cM32,
      U.kDispMask, U.kArgKey, U.kPmix, U.kStrKey, U.kVKey, U.kStrInvSbox,
      U.bxor, U.band, U.lshift, U.rshift,
      U.tcreate, U.bcreate, U.bcopy, U.blen, U.breadu8, U.bwriteu8, U.breadf64, U.breadstr,
      U.type, U.sgsub, U.sErrPat, U.sErrTag, U.error,
    ]);
    const p = createAlphaPool(rng, used);
    const md = p(), x1 = p(), x2 = p(), x3 = p(), x4 = p(), x5 = p(), x6 = p(), x7 = p(), x8 = p(), x9 = p(), x10 = p();

    const readBranch = buildDeserializeBody(
      x1,
      false,
      createAlphaPool(rng, new Set([...used, md, x1, x2])),
    );

    // 2-Way Set-Associative (16 sets x 2 ways = 32 slots) + Strict Root-Only One-Shot Wipe + Zero buffer.fill
    const strBranch = (() => {
      const sp = createAlphaPool(rng, new Set([...used, md, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10]));
      const off = sp(), pkLn = sp(), isN = sp(), oneS = sp(), md4 = sp(), ln = sp(), mid = sp();
      const slt = sp(), k = sp(), prv = sp(), res = sp(), tmp = sp(), j = sp(), enc = sp(), ks = sp(), dst = sp(), sB = sp();
      const sc = buildLayout.strCipher;
      const stepLua = emitStreamStepLua(k, sc, U.bxor, U.band, U.lshift, U.rshift, M.cM29, M.cMask29);
      const modeExpr = [
        `${j}`,
        `${ln}-1-${j}`,
        `(${j}+${mid})%${ln}`,
        `(${ln}-1-${j}+${mid})%${ln}`,
      ];
      const modeDecode = buildLayout.constModeOrder
        .map((encodedMode, logicalMode) => `${logicalMode === 0 ? 'if' : 'elseif'} ${md4}==${encodedMode} then ${dst}=${modeExpr[logicalMode]};`)
        .join('');

      return [
        `local ${sB}=${U.band}(${x8},15)*2+1;`,
        `if ${x9} then `,
        `if ${x9}[${sB}]==${x8} then return ${x10}[${sB}];end;`,
        `if ${x9}[${sB}+1]==${x8} then ${x9}[${sB}],${x9}[${sB}+1]=${x9}[${sB}+1],${x9}[${sB}];${x10}[${sB}],${x10}[${sB}+1]=${x10}[${sB}+1],${x10}[${sB}];return ${x10}[${sB}];end;`,
        `end;`,
        `local ${off}=${x3}[${x8}];`,
        `if ${off}~=nil then `,
        `local ${pkLn}=${x4}[${x8}];`,
        `local ${slt}=${x5}[${x8}];`,
        `local ${isN}=${U.band}(${pkLn},1);`,
        `local ${oneS}=${U.band}(${U.rshift}(${pkLn},1),1);`,
        `local ${md4}=${U.band}(${U.rshift}(${pkLn},2),3);`,
        `local ${ln}=${U.rshift}(${pkLn},4);`,
        `local ${mid}=${U.rshift}(${ln},1);`,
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
        `local ${dst};${modeDecode}else ${dst}=${j};end;`,
        `${U.bwriteu8}(${tmp},${dst},${U.kStrInvSbox}[${U.bxor}(${enc},${ks})]);`,
        `${prv}=${enc};`,
        `end;`,
        `if ${isN}==1 then ${res}=${U.breadf64}(${tmp},0);else ${res}=${U.breadstr}(${tmp},0,${ln});end;`,
        `for ${j}=0,${ln}-1 do ${U.bwriteu8}(${tmp},${j},0);end;`,
        `end;`,
        `if ${isN}==1 then ${x1}[${x8}]=${res};${x3}[${x8}]=nil;${x4}[${x8}]=nil;${x5}[${x8}]=nil;for ${j}=0,${ln}-1 do ${U.bwriteu8}(${x2},${off}+${j},0);end;`,
        `elseif ${oneS}==1 then ${x3}[${x8}]=nil;${x4}[${x8}]=nil;${x5}[${x8}]=nil;for ${j}=0,${ln}-1 do ${U.bwriteu8}(${x2},${off}+${j},0);end;`,
        `elseif ${x9} then ${x9}[${sB}+1]=${x9}[${sB}];${x10}[${sB}+1]=${x10}[${sB}];${x9}[${sB}]=${x8};${x10}[${sB}]=${res};end;`,
        `return ${res};`,
        `end;`,
        `return ${x1}[${x8}];`,
      ].join('');
    })();

    const errBranch = `if ${U.type}(${x1})==${U.type}("")then ${x1}=${U.sgsub}(${x1},${U.sErrPat},${U.sErrTag});end;${U.error}(${x1},0);`;
    const sanBranch = `if ${U.type}(${x1})==${U.type}("")then return ${U.sgsub}(${x1},${U.sErrPat},${U.sErrTag});end;return ${x1};`;

    const modeCases = [
      { id: M_READ, body: readBranch },
      { id: M_STR, body: strBranch },
      { id: M_ERR, body: errBranch },
      { id: M_SAN, body: sanBranch },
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

    return `function(${md},${x1},${x2},${x3},${x4},${x5},${x6},${x7},${x8},${x9},${x10})${md}=${U.bxor}(${md},${U.band}(${U.kVKey},${M.c255}));${buildModeTree(0, modeCases.length - 1)}end`;
  })();

  // 2) Private VM Closure Factory (Independent per-bank key schedules, consolidated tail decoder fT,
  //    per-call VM handshake vmHand, locked-metatable FORGPREP shim, distributed behavioral KEY_STEP)
  const wrapProtoFnLua = (() => {
    const used = new Set([
      M.c256, M.c255, M.c65k, M.cM29, M.cMask29,
      U.kProtoCache, U.kProtoRing, U.kProtoPtr, U.vmHand,
      U.kVKey, U.kVKey2, U.kStrInvSbox,
      U.cProbes, U.atSnt, U.sSlaf,
      U.fnCore, U.fnVm, U.fnGetG, U.fnSetG,
      U.bxor, U.band, U.rshift, U.lshift, U.lrotate,
      U.bcreate, U.blen, U.breadu8, U.bwriteu8,
      U.tunpack, U.tpack, U.tcreate,
      U.sbyte, U.tonum, U.tostr, U.type, U.getmt, U.setmt, U.next, U.pcall, U.error, U.raweq, U.dbgInfo,
      U.coCreate, U.coResume, U.coYield, U.coStatus,
      U.gGame, U.gWs, U.gInst, U.gV3, U.gCf,
      U.gC3, U.gU2, U.gTi, U.gEnum, U.gTask,
      U.gMath, U.gStr, U.gBit32, U.gTbl,
      U.sIter, U.sCall, U.sUdata, U.sDead,
    ]);
    const p = createAlphaPool(rng, used);
    const L = {
      proto: p(), upvals: p(), parentVk: p(), cached: p(), lazyRun: p(), lazyWrap: p(), isVm: p(),
      dec: p(), bl: p(), sl: p(), dk: p(), prv: p(), dln: p(), dj: p(), enc: p(), dks: p(), oldP: p(),
      K: p(), SB: p(), sOff: p(), sLen: p(), sSalt: p(), JT: p(), pKey: p(), vkBind: p(),
      c0: p(), c1: p(), c2: p(), c3: p(),
      protos: p(), numParams: p(), isVararg: p(), maxReg: p(), regBase: p(), entryVm: p(),
      execFn: p(), wrapFn: p(), rP: p(),
      R: p(), scK: p(), scV: p(), varargs: p(), varargCount: p(), args: p(),
      pc: p(), top: p(), vm: p(), vk1: p(), vk2: p(),
      dOp: p(), d0: p(), d1: p(), d2: p(),
      blkK: p(), blkRem: p(), uOp: p(),
      op: p(), A: p(), B: p(), C: p(),
      qA: p(), qB: p(), qC: p(), fT: p(), bId: p(),
      i: p(), t1: p(), t2: p(), t3: p(), t4: p(),
    };

    const cCols = [L.c0, L.c1, L.c2, L.c3];
    const dVars = [L.dOp, L.d0, L.d1, L.d2];
    const qLanes = [L.qA, L.qB, L.qC];

    const getK = (idxExpr) =>
      `(${L.sOff}[${idxExpr}]~=nil and ${U.fnCore}(${dynModeExpr(M_STR)},${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.pKey},${L.vk1},${idxExpr},${L.scK},${L.scV}) or ${L.K}[${idxExpr}])`;

    function emitBankFetchDeltas(bank) {
      const bfc = bank.fetchCfg;
      return [
        `${L.dOp}=${U.band}(${U.bxor}(${L.vk2},${U.rshift}(${L.vk2},${bfc.shOp})),511);`,
        `${L.d0}=${U.band}(${U.rshift}(${L.vk2},${bfc.sh0}),127);`,
        `${L.d1}=${U.band}(${U.rshift}(${L.vk2},${bfc.sh1}),127);`,
        `${L.d2}=${U.band}(${U.rshift}(${L.vk2},${bfc.sh2}),127);`,
      ].join('');
    }

    const bc = buildLayout.blobCipher;
    const blobStepLua = emitStreamStepLua(L.dk, bc, U.bxor, U.band, U.lshift, U.rshift, M.cM29, M.cMask29);

    function mbaInc(v, bank) {
      if (bank.mbaMode === 0) return `${v}=${v}+1;`;
      if (bank.mbaMode === 1) return `${v}=${U.bxor}(${v},1)+2*${U.band}(${v},1);`;
      return `${v}=${v}-(-1);`;
    }

    // Consolidated per-bank 2nd-instruction stream decoder (Requirement 2.5 — eliminates ~60x code bloat)
    const consolidatedTailFnLua = (() => {
      const branches = buildLayout.vmBanks.map((bank, idx) => {
        const kw = idx === 0 ? 'if' : 'elseif';
        const p0Col = cCols[bank.colPerm[1]];
        const p1Col = cCols[bank.colPerm[2]];
        const p2Col = cCols[bank.colPerm[3]];
        const u0 = `${invOp(bank.fetchSign[1])}${dVars[bank.fetchDeltaPerm[0]]}`;
        const u1 = `${invOp(bank.fetchSign[2])}${dVars[bank.fetchDeltaPerm[1]]}`;
        const u2 = `${invOp(bank.fetchSign[3])}${dVars[bank.fetchDeltaPerm[2]]}`;

        const bankBlkStep = emitStreamStepLua(
          L.blkK,
          bank.blkCipher,
          U.bxor,
          U.band,
          U.lshift,
          U.rshift,
          M.cM29,
          M.cMask29,
        );
        const blkUnmaskLane = (varName, physCol) => {
          const sh = bank.blkShifts[physCol];
          const expr =
            sh === 0
              ? `${U.band}(${L.blkK},${M.c255})`
              : `${U.band}(${U.rshift}(${L.blkK},${sh}),${M.c255})`;
          return `${varName}=${varName}${invOp(bank.blkSigns[physCol])}${expr};`;
        };

        return [
          `${kw} ${L.bId}==${bank.bankIndex} then `,
          `${L.qA}=${p0Col}[${L.pc}];${L.qB}=${p1Col}[${L.pc}];${L.qC}=${p2Col}[${L.pc}];`,
          `if ${L.blkRem}>0 then ${L.blkRem}=${L.blkRem}-1;${bankBlkStep}${blkUnmaskLane(L.qA, bank.colPerm[1])}${blkUnmaskLane(L.qB, bank.colPerm[2])}${blkUnmaskLane(L.qC, bank.colPerm[3])}end;`,
          `${L.qA}=${L.qA}${u0};${L.qB}=${L.qB}${u1};${L.qC}=${L.qC}${u2};`,
          mbaInc(L.pc, bank),
        ].join('');
      });
      return `local function ${L.fT}(${L.bId})${branches.join('')}end;end;`;
    })();

    function getHandlerBody(slot, bank) {
      const lanes = [L.A, L.B, L.C];
      const perm = slot.perm || [0, 1, 2];
      const sA = lanes[perm[0]];
      const sB = lanes[perm[1]];
      const sC = lanes[perm[2]];

      const getTailVars = () => {
        const p2 = slot.perm2 || [0, 1, 2];
        return [qLanes[p2[0]], qLanes[p2[1]], qLanes[p2[2]]];
      };

      if (slot.kind === 'decoy') {
        const decoys = [
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.t1}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${L.R}[${sC}];`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`,
          `${L.R}[${sA}]=${L.R}[${sB}](${L.R}[${sC}]);`,
          `${L.R}[${sA}]=${U.fnGetG}(${getK(sB)})(${L.R}[${sC}]);`,
          `if ${L.R}[${sA}]~=${getK(sC)} then ${L.pc}=${sB};${L.blkRem}=0;end;`,
          `if not(${L.R}[${sA}]<${L.R}[${sC}])then ${L.pc}=${sB};${L.blkRem}=0;end;`,
          `${L.R}[${sA}]=${L.R}[${sB}]+${getK(sC)};`,
          `${L.R}[${sA}]=${L.R}[${sB}]*${getK(sC)};`,
          `${L.R}[${sA}]=${L.R}[${sB}]..${L.R}[${sC}];`,
          `${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};`,
          `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`,
          `${L.t1}=${L.R}[${sA}];${L.t1}[${L.R}[${sB}]]=${L.R}[${sC}];`,
          `${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];`,
          `${L.t1}=${L.R}[${sB}];if ${L.t1} then ${L.R}[${sA}]=${L.t1}[${getK(sC)}];end;`,
          `${L.R}[${sA}]=${U.tostr}(${L.R}[${sB}]);${L.R}[${sA}+1]=#${L.R}[${sA}];`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}==${L.R}[${sC}]);`,
          `if ${L.R}[${sA}] then ${L.pc}=${sB};${L.blkRem}=0;end;`,
          `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}-${L.R}[${sC}];`,
          `${L.t2}=${getK(sC)};${L.R}[${sA}]=${L.R}[${sB}]//${L.t2};`,
          `if ${L.R}[${sA}]==${getK(sC)} then ${L.pc}=${sB};${L.blkRem}=0;end;`,
        ];
        return decoys[slot.variant % decoys.length];
      }

      const ver = slot.variant;
      switch (slot.name) {
        case 'NOP':
          return `${L.top}=${L.top};`;
        case 'KEY_STEP': {
          // Independent per-bank vk1 schedule + multi-flag ("slaf") check + distributed behavioral invariant check
          if (options.antiTamper !== false) {
            const qp = createAlphaPool(rng, used);
            const qS = qp(), qL = qp(), qN = qp(), qV = qp(), qF = qp(), okB = qp(), erB = qp();
            return [
              `${L.t2}=1;`,
              `if ${U.dbgInfo} then `,
              `local ${qS},${qL},${qN},${qV},${qF}=${U.dbgInfo}(${U.cProbes}[${sB}],${U.sSlaf});`,
              `if ${qL}==-1 and ${qN}==0 and ${qV}==true and ${qF}==${U.cProbes}[${sB}] and ${U.type}(${qS})==${U.type}(${U.sSlaf})then `,
              `${L.t4},${L.i},${L.t1}=${U.sbyte}(${qS},1,3);`,
              `${L.t2}=${U.bxor}(${U.bxor}((${L.t4} or 0)*${M.c65k}+(${L.i} or 0)*${M.c256}+(${L.t1} or 0),${U.lshift}(#${qS},24)),${U.bxor}(${bank.sigEnc},${bank.sigMask}));`,
              `end;end;`,
              `if ${sC}==1 and ${L.t2}==0 then local ${okB},${erB}=${U.pcall}(${U.error},${U.atSnt},0);if ${okB} or not ${U.raweq}(${erB},${U.atSnt})then ${L.t2}=1;end;end;`,
              `${L.t1}=(${L.vk1}*${bank.vk1StepMul}+${bank.vk1StepAdd}+${U.bxor}(${sA},${L.t2}))%${M.cM29};`,
              `${L.vk1}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${bank.vk1StepShift}));`,
            ].join('');
          }
          return `${L.t1}=(${L.vk1}*${bank.vk1StepMul}+${bank.vk1StepAdd}+${sA})%${M.cM29};${L.vk1}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${bank.vk1StepShift}));`;
        }
        case 'DECRYPT_BLK': {
          if (ver === 1) return `${L.blkK}=${U.bxor}(${L.vk2},${L.vk1},${sA});${L.blkRem}=${sB};`;
          if (ver === 2) return `${L.blkRem}=${sB};${L.blkK}=${U.bxor}(${L.vk1},${sA},${L.vk2});`;
          return `${L.blkK}=${U.bxor}(${sA},${L.vk1},${L.vk2});${L.blkRem}=${sB};`;
        }
        case 'UNPACK_INST': {
          // Full 32-bit dynamic key via lrotate(vk2, bank.unpackRot) — zero top-3-bit opcode leak!
          const uBias = bank.unpackBias;
          const dynKeyExpr = `${U.bxor}(${L.vk1},${L.vk2},${U.lrotate}(${L.vk2},${bank.unpackRot}))`;
          if (ver === 1) {
            return `${L.t3}=${dynKeyExpr};${L.t1}=${U.bxor}(${sA},${L.t3},${bank.unpackMaskA});${L.t2}=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},${bank.unpackShiftB}),1048575),${bank.unpackMaskB})-${uBias};${L.t4}=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},${bank.unpackShiftC}),1048575),${bank.unpackMaskC})-${uBias};${L.A}=${U.band}(${L.t1},65535)-${uBias};${L.B}=${L.t2};${L.C}=${L.t4};${L.uOp}=${U.rshift}(${L.t1},16);`;
          }
          return `${L.t3}=${dynKeyExpr};${L.t1}=${U.bxor}(${sA},${L.t3},${bank.unpackMaskA});${L.t2}=${U.bxor}(${sB},${U.band}(${U.rshift}(${L.t3},${bank.unpackShiftB}),1048575),${bank.unpackMaskB})-${uBias};${L.t4}=${U.bxor}(${sC},${U.band}(${U.rshift}(${L.t3},${bank.unpackShiftC}),1048575),${bank.unpackMaskC})-${uBias};${L.uOp}=${U.rshift}(${L.t1},16);${L.A}=${U.band}(${L.t1},65535)-${uBias};${L.B}=${L.t2};${L.C}=${L.t4};`;
        }
        case 'FLOW_GO': {
          // Genuinely independent per-bank vk2StepMul/Add/Shift & jtStep/jtMask
          const bankFetchLua = emitBankFetchDeltas(bank);
          if (ver === 1) {
            return `${L.blkRem}=0;${L.t1}=(${U.bxor}(${sA},${L.vk2})+${bank.vk2StepAdd}+${L.vk1}*${bank.vk2StepMul})%${M.cM29};${L.vk2}=${U.bxor}(${U.rshift}(${L.t1},${bank.vk2StepShift}),${L.t1});${L.t2}=${U.bxor}(${U.band}(${L.vk2},1048575),${sB})-${sC};${L.t3}=${U.bxor}(${U.band}(${U.bxor}((${L.t2}*${bank.jtStep})%1073741824,${bank.jtMask},${L.vk2},${L.vk1}),1073741823),${L.JT}[${L.t2}]);${L.t4}=${U.rshift}(${L.t3},20);${L.pc}=${U.band}(${L.t3},1048575);if ${L.vm}~=${L.t4} then ${L.vm}=${L.t4};break;end;${bankFetchLua}`;
          }
          if (ver === 2) {
            return `${L.blkRem}=0;${L.t4}=${U.bxor}(${L.vk2},${sA});${L.t1}=(${L.vk1}*${bank.vk2StepMul}+${L.t4}+${bank.vk2StepAdd})%${M.cM29};${L.vk2}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${bank.vk2StepShift}));${L.t2}=${U.bxor}(${sB},${U.band}(${L.vk2},1048575))-${sC};${L.t3}=${U.bxor}(${L.JT}[${L.t2}],${U.band}(${U.bxor}(${L.vk2},${L.vk1},(${L.t2}*${bank.jtStep})%1073741824,${bank.jtMask}),1073741823));${L.pc}=${U.band}(${L.t3},1048575);${L.t4}=${U.rshift}(${L.t3},20);if ${L.vm}~=${L.t4} then ${L.vm}=${L.t4};break;end;${bankFetchLua}`;
          }
          return `${L.blkRem}=0;${L.t1}=(${L.vk1}*${bank.vk2StepMul}+${bank.vk2StepAdd}+${U.bxor}(${sA},${L.vk2}))%${M.cM29};${L.vk2}=${U.bxor}(${L.t1},${U.rshift}(${L.t1},${bank.vk2StepShift}));${L.t2}=${U.bxor}(${sB},${U.band}(${L.vk2},1048575))-${sC};${L.t3}=${U.bxor}(${L.JT}[${L.t2}],${U.band}(${U.bxor}(${L.vk1},${L.vk2},${bank.jtMask},(${L.t2}*${bank.jtStep})%1073741824),1073741823));${L.pc}=${U.band}(${L.t3},1048575);${L.t4}=${U.rshift}(${L.t3},20);if ${L.t4}~=${L.vm} then ${L.vm}=${L.t4};break;end;${bankFetchLua}`;
        }
        case 'VK_OPAQUE':
          if (ver === 1) return `if ${sC}==${U.band}(${sA},${U.bxor}(${L.vk2},${L.vk1}))then ${L.pc}=${sB};${L.blkRem}=0;end;`;
          if (ver === 2) return `if ${U.band}(${sA},${U.bxor}(${L.vk1},${L.vk2}))~=${sC} then else ${L.pc}=${sB};${L.blkRem}=0;end;`;
          return `if ${U.band}(${U.bxor}(${L.vk1},${L.vk2}),${sA})==${sC} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'LOADN_VK':
          if (ver === 1) return `${L.t1}=${U.bxor}(${L.vk2},${L.vk1},${sB});${L.R}[${sA}]=${L.t1}-${sC};`;
          if (ver === 2) return `${L.t2}=${U.bxor}(${sB},${L.vk2},${L.vk1});${L.R}[${sA}]=(${L.t2}-${sC});`;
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

        // Fused Superinstructions (20 pairs — compact call to consolidated fT(bankIndex))
        case 'FUSE_LOADK2': {
          const [sA2, sB2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}]=${getK(sB2)};`;
        }
        case 'FUSE_MOVE2': {
          const [sA2, sB2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}];${L.R}[${sA2}]=${L.R}[${sB2}];`;
        }
        case 'FUSE_GETF2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];`;
        }
        case 'FUSE_GETGF_GETF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${U.fnGetG}(${getK(sB)})[${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];`;
        }
        case 'FUSE_SETFK2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}][${getK(sB)}]=${getK(sC)};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};`;
        }
        case 'FUSE_GETF_SETF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];`;
        }
        case 'FUSE_GETF_SELF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${L.R}[${sB2}];${L.R}[${sA2}+1]=${L.t1};${L.R}[${sA2}]=${L.t1}[${getK(sC2)}];`;
        }
        case 'FUSE_NEWT_SETFK': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]={};${L.R}[${sA2}][${getK(sB2)}]=${getK(sC2)};`;
        }
        case 'FUSE_LOADN2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${U.bxor}(${sB},${L.vk1},${L.vk2})-${sC};${L.R}[${sA2}]=${U.bxor}(${sB2},${L.vk1},${L.vk2})-${sC2};`;
        }
        case 'FUSE_GETF_CALL1': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.t1}=${L.R}[${sB2}];${U.vmHand}=${L.t1};${L.R}[${sA2}]=${L.t1}(${L.R}[${sC2}]);`;
        }
        case 'FUSE_LOADK_SETF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${getK(sB)};${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];`;
        }
        case 'FUSE_GETF_GETT': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];${L.R}[${sA2}]=${L.R}[${sB2}][${L.R}[${sC2}]];`;
        }
        case 'FUSE_SELF_CALL1': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.t2}=${L.R}[${sB2}];${U.vmHand}=${L.t2};${L.R}[${sA2}]=${L.t2}(${L.R}[${sC2}]);`;
        }
        case 'FUSE_LOADK_CALL2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${getK(sB)};${L.t1}=${L.R}[${sB2}];${U.vmHand}=${L.t1};if ${sC2}==0 then ${L.t1}(${L.R}[${sB2}+1],${L.R}[${sB2}+2]);else ${L.R}[${sA2}]=${L.t1}(${L.R}[${sB2}+1],${L.R}[${sB2}+2]);end;`;
        }
        case 'FUSE_MOVE_CALL2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}];${L.t1}=${L.R}[${sB2}];${U.vmHand}=${L.t1};if ${sC2}==0 then ${L.t1}(${L.R}[${sB2}+1],${L.R}[${sB2}+2]);else ${L.R}[${sA2}]=${L.t1}(${L.R}[${sB2}+1],${L.R}[${sB2}+2]);end;`;
        }
        case 'FUSE_SETF2': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}][${getK(sB)}]=${L.R}[${sC}];${L.R}[${sA2}][${getK(sB2)}]=${L.R}[${sC2}];`;
        }
        case 'FUSE_GETT_GETF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];${L.R}[${sA2}]=${L.R}[${sB2}][${getK(sC2)}];`;
        }
        case 'FUSE_LOADK_CALL1': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${getK(sB)};${L.t1}=${L.R}[${sB2}];${U.vmHand}=${L.t1};${L.R}[${sA2}]=${L.t1}(${L.R}[${sC2}]);`;
        }
        case 'FUSE_MOVE_CALL1': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${L.R}[${sB}];${L.t1}=${L.R}[${sB2}];${U.vmHand}=${L.t1};${L.R}[${sA2}]=${L.t1}(${L.R}[${sC2}]);`;
        }
        case 'FUSE_GAME_SELF': {
          const [sA2, sB2, sC2] = getTailVars();
          return `${L.fT}(${bank.bankIndex});${L.R}[${sA}]=${U.gGame};${L.t1}=${L.R}[${sB2}];${L.R}[${sA2}+1]=${L.t1};${L.R}[${sA2}]=${L.t1}[${getK(sC2)}];`;
        }

        case 'LOADK':
          if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${sA};${L.R}[${L.t2}]=${getK(sB)};`;
          return `${L.R}[${sA}]=${getK(sB)};`;
        case 'LOADNIL':
          return `for ${L.i}=${sA},${sA}+${sB}-1 do ${L.R}[${L.i}]=nil;end;`;
        case 'LOADBOOL':
          return `${L.R}[${sA}]=(${sB}~=0);if ${sC}~=0 then ${mbaInc(L.pc, bank)}${L.blkRem}=0;end;`;
        case 'MOVE':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${sA};${L.R}[${L.t2}]=${L.R}[${sB}];`;
          return `${L.R}[${sA}]=${L.R}[${sB}];`;
        case 'NEWBOX':
          return `${L.R}[${sA}]={${L.R}[${sB}]};`;
        case 'GETBOX':
          return `${L.R}[${sA}]=${L.R}[${sB}][1];`;
        case 'SETBOX':
          return `${L.R}[${sB}][1]=${L.R}[${sA}];`;
        case 'GETUPVAL':
          if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${L.R}[${sA}]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${sB};${L.R}[${sA}]=${L.upvals}[${L.t2}];`;
          return `${L.R}[${sA}]=${L.upvals}[${sB}];`;
        case 'GETUPVALB':
          return `${L.R}[${sA}]=${L.upvals}[${sB}][1];`;
        case 'SETUPVAL':
          return `${L.upvals}[${sB}][1]=${L.R}[${sA}];`;
        case 'GETGLOBAL':
          if (ver === 1) return `${L.t1}=${getK(sB)};${L.R}[${sA}]=${U.fnGetG}(${L.t1});`;
          if (ver === 2) return `${L.t2}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}]=${L.t2};`;
          return `${L.R}[${sA}]=${U.fnGetG}(${getK(sB)});`;
        case 'SETGLOBAL':
          if (ver === 1) return `${L.t1}=${getK(sB)};${U.fnSetG}(${L.t1},${L.R}[${sA}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sA}];${U.fnSetG}(${getK(sB)},${L.t2});`;
          return `${U.fnSetG}(${getK(sB)},${L.R}[${sA}]);`;
        case 'NEWTABLE':
          if (ver === 1) return `${L.t1}={};${L.R}[${sA}]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${sA};${L.R}[${L.t2}]={};`;
          return `${L.R}[${sA}]={};`;
        case 'GETTABLE':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${L.R}[${sC}]];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}][${L.t2}];`;
          return `${L.R}[${sA}]=${L.R}[${sB}][${L.R}[${sC}]];`;
        case 'SETTABLE':
          if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${L.R}[${sB}]]=${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sB}];${L.R}[${sA}][${L.t2}]=${L.R}[${sC}];`;
          return `${L.R}[${sA}][${L.R}[${sB}]]=${L.R}[${sC}];`;
        case 'GETFIELD':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
          if (ver === 2) return `${L.t2}=${getK(sC)};${L.R}[${sA}]=${L.R}[${sB}][${L.t2}];`;
          return `${L.R}[${sA}]=${L.R}[${sB}][${getK(sC)}];`;
        case 'SETFIELD':
          if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${getK(sB)};${L.R}[${sA}][${L.t2}]=${L.R}[${sC}];`;
          return `${L.R}[${sA}][${getK(sB)}]=${L.R}[${sC}];`;
        case 'SETLIST':
          return `${L.t1}=${L.R}[${sA}];${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};for ${L.i}=1,${L.t2} do ${L.t1}[${sC}+${L.i}-1]=${L.R}[${sA}+${L.i}];end;`;
        case 'SELF':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+1]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${getK(sC)};${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${L.t2}];`;
          return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
        case 'GETGFIELD':
          if (ver === 1) return `${L.t1}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
          if (ver === 2) return `${L.t2}=${getK(sC)};${L.R}[${sA}]=${U.fnGetG}(${getK(sB)})[${L.t2}];`;
          return `${L.R}[${sA}]=${U.fnGetG}(${getK(sB)})[${getK(sC)}];`;
        case 'GETGSELF':
          if (ver === 1) return `${L.t1}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}]=${L.t1}[${getK(sC)}];${L.R}[${sA}+1]=${L.t1};`;
          if (ver === 2) return `${L.t2}=${getK(sC)};${L.t1}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${L.t2}];`;
          return `${L.t1}=${U.fnGetG}(${getK(sB)});${L.R}[${sA}+1]=${L.t1};${L.R}[${sA}]=${L.t1}[${getK(sC)}];`;
        case 'SETFIELDK':
          if (ver === 1) return `${L.t1}=${L.R}[${sA}];${L.t1}[${getK(sB)}]=${getK(sC)};`;
          if (ver === 2) return `${L.t2}=${getK(sC)};${L.R}[${sA}][${getK(sB)}]=${L.t2};`;
          return `${L.R}[${sA}][${getK(sB)}]=${getK(sC)};`;
        case 'ADD':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}+${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]+${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]+${L.R}[${sC}];`;
        case 'SUB':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}-${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]-${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]-${L.R}[${sC}];`;
        case 'MUL':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}*${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]*${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]*${L.R}[${sC}];`;
        case 'DIV':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}/${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]/${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]/${L.R}[${sC}];`;
        case 'IDIV':
          return `${L.R}[${sA}]=${L.R}[${sB}]//${L.R}[${sC}];`;
        case 'MOD':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}%${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]%${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]%${L.R}[${sC}];`;
        case 'POW':
          return `${L.R}[${sA}]=${L.R}[${sB}]^${L.R}[${sC}];`;
        case 'CONCAT':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=${L.t1}..${L.R}[${sC}];`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=${L.R}[${sB}]..${L.t2};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]..${L.R}[${sC}];`;
        case 'ADDK':
          if (ver === 1) return `${L.t1}=${getK(sC)};${L.R}[${sA}]=${L.R}[${sB}]+${L.t1};`;
          if (ver === 2) return `${L.t2}=${L.R}[${sB}];${L.R}[${sA}]=${L.t2}+${getK(sC)};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]+${getK(sC)};`;
        case 'SUBK':
          if (ver === 1) return `${L.t1}=${getK(sC)};${L.R}[${sA}]=${L.R}[${sB}]-${L.t1};`;
          if (ver === 2) return `${L.t2}=${L.R}[${sB}];${L.R}[${sA}]=${L.t2}-${getK(sC)};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]-${getK(sC)};`;
        case 'RSUBK':
          return `${L.R}[${sA}]=${getK(sB)}-${L.R}[${sC}];`;
        case 'MULK':
          if (ver === 1) return `${L.t1}=${getK(sC)};${L.R}[${sA}]=${L.R}[${sB}]*${L.t1};`;
          if (ver === 2) return `${L.t2}=${L.R}[${sB}];${L.R}[${sA}]=${L.t2}*${getK(sC)};`;
          return `${L.R}[${sA}]=${L.R}[${sB}]*${getK(sC)};`;
        case 'DIVK':
          return `${L.R}[${sA}]=${L.R}[${sB}]/${getK(sC)};`;
        case 'RDIVK':
          return `${L.R}[${sA}]=${getK(sB)}/${L.R}[${sC}];`;
        case 'MODK':
          return `${L.R}[${sA}]=${L.R}[${sB}]%${getK(sC)};`;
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
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=(${L.R}[${sB}]==${L.t2});`;
          return `${L.R}[${sA}]=(${L.R}[${sB}]==${L.R}[${sC}]);`;
        case 'NEQ':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}~=${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=(${L.R}[${sB}]~=${L.t2});`;
          return `${L.R}[${sA}]=(${L.R}[${sB}]~=${L.R}[${sC}]);`;
        case 'LT':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}<${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=(${L.R}[${sB}]<${L.t2});`;
          return `${L.R}[${sA}]=(${L.R}[${sB}]<${L.R}[${sC}]);`;
        case 'LE':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${L.R}[${sA}]=(${L.t1}<=${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.R}[${sA}]=(${L.R}[${sB}]<=${L.t2});`;
          return `${L.R}[${sA}]=(${L.R}[${sB}]<=${L.R}[${sC}]);`;
        case 'JMP':
          if (ver === 1) return `${L.t1}=${sB};${L.pc}=${L.t1};${L.blkRem}=0;`;
          return `${L.pc}=${sB};${L.blkRem}=0;`;
        case 'JMPF':
          if (ver === 1) return `if ${L.R}[${sA}] then else ${L.pc}=${sB};${L.blkRem}=0;end;`;
          if (ver === 2) return `${L.t1}=${L.R}[${sA}];if not ${L.t1} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
          return `if not ${L.R}[${sA}] then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'JMPT':
          if (ver === 1) return `if not ${L.R}[${sA}] then else ${L.pc}=${sB};${L.blkRem}=0;end;`;
          if (ver === 2) return `${L.t1}=${L.R}[${sA}];if ${L.t1} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
          return `if ${L.R}[${sA}] then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'LTJMPF':
          return `if not(${L.R}[${sA}]<${L.R}[${sC}])then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'LEJMPF':
          return `if not(${L.R}[${sA}]<=${L.R}[${sC}])then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'EQJMPF':
          return `if ${L.R}[${sA}]~=${L.R}[${sC}] then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'NEQJMPF':
          return `if ${L.R}[${sA}]==${L.R}[${sC}] then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'LTKJMPF':
          return `if not(${L.R}[${sA}]<${getK(sC)})then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'LEKJMPF':
          return `if not(${L.R}[${sA}]<=${getK(sC)})then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'GTKJMPF':
          return `if not(${L.R}[${sA}]>${getK(sC)})then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'GEKJMPF':
          return `if not(${L.R}[${sA}]>=${getK(sC)})then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'EQKJMPF':
          if (ver === 1) return `if ${L.R}[${sA}]==${getK(sC)} then else ${L.pc}=${sB};${L.blkRem}=0;end;`;
          if (ver === 2) return `${L.t1}=${getK(sC)};if ${L.R}[${sA}]~=${L.t1} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
          return `if ${L.R}[${sA}]~=${getK(sC)} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'NEQKJMPF':
          if (ver === 1) return `if ${L.R}[${sA}]~=${getK(sC)} then else ${L.pc}=${sB};${L.blkRem}=0;end;`;
          if (ver === 2) return `${L.t1}=${getK(sC)};if ${L.R}[${sA}]==${L.t1} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
          return `if ${L.R}[${sA}]==${getK(sC)} then ${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'CALL0':
          return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};if ${sC}==0 then ${L.t1}();else ${L.R}[${sA}]=${L.t1}();end;`;
        case 'CALL1':
          if (ver === 1) return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.t2});`;
          return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        case 'CALL2':
          if (ver === 1) {
            return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);end;`;
          }
          if (ver === 2) {
            return `${L.t1}=${L.R}[${sB}+1];${L.t2}=${L.R}[${sB}+2];${L.t3}=${L.R}[${sB}];${U.vmHand}=${L.t3};if ${sC}==0 then ${L.t3}(${L.t1},${L.t2});else ${L.R}[${sA}]=${L.t3}(${L.t1},${L.t2});end;`;
          }
          return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2]);end;`;
        case 'CALL3':
          if (ver === 1) {
            return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);end;`;
          }
          if (ver === 2) {
            return `${L.t1}=${L.R}[${sB}+1];${L.t2}=${L.R}[${sB}+2];${L.t3}=${L.R}[${sB}+3];${L.t4}=${L.R}[${sB}];${U.vmHand}=${L.t4};if ${sC}==0 then ${L.t4}(${L.t1},${L.t2},${L.t3});else ${L.R}[${sA}]=${L.t4}(${L.t1},${L.t2},${L.t3});end;`;
          }
          return `${L.t1}=${L.R}[${sB}];${U.vmHand}=${L.t1};if ${sC}==0 then ${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);else ${L.R}[${sA}]=${L.t1}(${L.R}[${sB}+1],${L.R}[${sB}+2],${L.R}[${sB}+3]);end;`;
        case 'CALLUV1':
          if (ver === 1) return `${L.t1}=${L.upvals}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.t1}=${L.upvals}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.t2});`;
          return `${L.t1}=${L.upvals}[${sB}];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        case 'CALLUV1B':
          return `${L.t1}=${L.upvals}[${sB}][1];${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        case 'CALLG1':
          if (ver === 1) return `${L.t1}=${U.fnGetG}(${getK(sB)});${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
          if (ver === 2) return `${L.t2}=${L.R}[${sC}];${L.t1}=${U.fnGetG}(${getK(sB)});${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.t2});`;
          return `${L.t1}=${U.fnGetG}(${getK(sB)});${U.vmHand}=${L.t1};${L.R}[${sA}]=${L.t1}(${L.R}[${sC}]);`;
        case 'CALL':
          return `${L.t2}=(${sB}==-1) and (${L.top}-${sA}) or ${sB};${L.t4}=${L.R}[${sA}];${U.vmHand}=${L.t4};if ${sC}==0 then if ${L.t2}>0 then ${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.t4}();end;elseif ${sC}==1 then if ${L.t2}>0 then ${L.R}[${sA}]=${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2}));else ${L.R}[${sA}]=${L.t4}();end;else if ${L.t2}>0 then ${L.t1}=${U.tpack}(${L.t4}(${U.tunpack}(${L.R},${sA}+1,${sA}+${L.t2})));else ${L.t1}=${U.tpack}(${L.t4}());end;if ${sC}==-1 then ${L.t3}=${L.t1}.n;for ${L.i}=1,${L.t3} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;${L.top}=${sA}+${L.t3}-1;else for ${L.i}=1,${sC} do ${L.R}[${sA}+${L.i}-1]=${L.t1}[${L.i}];end;end;end;`;
        case 'RETURN':
          if (ver === 1) {
            return `if ${sB}==0 then return;elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${U.tunpack}(${L.R},${sA},${L.top});else return;end;elseif ${sB}==1 then return ${L.R}[${sA}];else return ${U.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
          }
          if (ver === 2) {
            return `if ${sB}==1 then return ${L.R}[${sA}];elseif ${sB}==0 then return;elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${U.tunpack}(${L.R},${sA},${L.top});else return;end;else return ${U.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
          }
          return `if ${sB}==0 then return;elseif ${sB}==1 then return ${L.R}[${sA}];elseif ${sB}==-1 then if ${L.top}>=${sA} then return ${U.tunpack}(${L.R},${sA},${L.top});else return;end;else return ${U.tunpack}(${L.R},${sA},${sA}+${sB}-1);end;`;
        case 'CLOSURE':
          return `${L.t1}=${L.protos}[${sB}];${L.t2}=${L.t1}[${S.uv}];${L.t3}=${U.tcreate}(#${L.t2});for ${L.i}=1,#${L.t2} do ${L.t4}=${L.t2}[${L.i}];if ${L.t4}[1]==1 then ${L.t3}[${L.i}]=${L.R}[${L.t4}[2]];else ${L.t3}[${L.i}]=${L.upvals}[${L.t4}[2]];end;end;${L.R}[${sA}]=${U.fnVm}(${L.t1},${L.t3},${L.vk1});`;
        case 'VARARG':
          return `if ${sB}==-1 then for ${L.i}=1,${L.varargCount} do ${L.R}[${sA}+${L.i}-1]=${L.varargs}[${L.i}];end;${L.top}=${sA}+${L.varargCount}-1;else for ${L.i}=1,${sB} do if ${L.i}<=${L.varargCount} then ${L.R}[${sA}+${L.i}-1]=${L.varargs}[${L.i}];else ${L.R}[${sA}+${L.i}-1]=nil;end;end;end;`;
        case 'FORPREP':
          return `${L.R}[${sA}+1]=${U.tonum}(${L.R}[${sA}+1]);${L.R}[${sA}+2]=${U.tonum}(${L.R}[${sA}+2]);${L.R}[${sA}]=${U.tonum}(${L.R}[${sA}])-${L.R}[${sA}+2];${L.pc}=${sB};${L.blkRem}=0;`;
        case 'FORLOOP':
          return `${L.t1}=${L.R}[${sA}+2];${L.t2}=${L.R}[${sA}]+${L.t1};${L.R}[${sA}]=${L.t2};if(${L.t1}>=0 and ${L.t2}<=${L.R}[${sA}+1])or(${L.t1}<0 and ${L.t2}>=${L.R}[${sA}+1])then ${L.R}[${sA}+3]=${L.t2};${L.pc}=${sB};${L.blkRem}=0;end;`;
        case 'FORGPREP': {
          // Requirement 2.3: handles plain tables, unlocked __iter/__call, AND locked metatables (type(mt) ~= "table") via native Luau coroutine shim
          const fp = createAlphaPool(rng, used);
          const fObj = fp(), fCo = fp(), fA = fp(), fB = fp(), fRes = fp();
          return [
            `${L.t2}=${U.type}(${L.R}[${sA}]);`,
            `if ${L.t2}==${U.type}(${L.R})or ${L.t2}==${U.sUdata} then `,
            `${L.t1}=${U.getmt}(${L.R}[${sA}]);`,
            `if ${L.t1}~=nil and ${U.type}(${L.t1})~=${U.type}(${L.R})then `,
            `local ${fObj}=${L.R}[${sA}];local ${fCo}=${U.coCreate}(function()for ${fA},${fB} in ${fObj} do ${U.coYield}(${fA},${fB});end;end);`,
            `${L.R}[${sA}]=function()if ${U.coStatus}(${fCo})==${U.sDead} then return nil;end;local ${fRes}=${U.tpack}(${U.coResume}(${fCo}));if not ${fRes}[1] then ${U.fnCore}(${dynModeExpr(M_ERR)},${fRes}[2]);end;return ${U.tunpack}(${fRes},2,${fRes}.n);end;${L.R}[${sA}+1]=nil;${L.R}[${sA}+2]=nil;`,
            `elseif ${U.type}(${L.t1})==${U.type}(${L.R})and ${L.t1}[${U.sIter}]then `,
            `${L.R}[${sA}],${L.R}[${sA}+1],${L.R}[${sA}+2]=${L.t1}[${U.sIter}](${L.R}[${sA}]);`,
            `elseif ${L.t2}==${U.type}(${L.R})and not(${U.type}(${L.t1})==${U.type}(${L.R})and ${L.t1}[${U.sCall}])then `,
            `${L.R}[${sA}+1]=${L.R}[${sA}];${L.R}[${sA}]=${U.next};${L.R}[${sA}+2]=nil;`,
            `end;end;${L.pc}=${sB};${L.blkRem}=0;`,
          ].join('');
        }
        case 'FORGLOOP':
          return `${L.t1}=${U.tpack}(${L.R}[${sA}](${L.R}[${sA}+1],${L.R}[${sA}+2]));if ${L.t1}[1]~=nil then ${L.R}[${sA}+2]=${L.t1}[1];for ${L.i}=1,${sC} do ${L.R}[${sA}+2+${L.i}]=${L.t1}[${L.i}];end;${L.pc}=${sB};${L.blkRem}=0;end;`;
        default:
          throw new Error(`Unknown VM opcode handler: ${slot.name}`);
      }
    }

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
          const uOp = `${invOp(bank.fetchSign[0])}${L.dOp}`;
          const u0 = `${invOp(bank.fetchSign[1])}${dVars[bank.fetchDeltaPerm[0]]}`;
          const u1 = `${invOp(bank.fetchSign[2])}${dVars[bank.fetchDeltaPerm[1]]}`;
          const u2 = `${invOp(bank.fetchSign[3])}${dVars[bank.fetchDeltaPerm[2]]}`;

          const bankBlkStep = emitStreamStepLua(
            L.blkK,
            bank.blkCipher,
            U.bxor,
            U.band,
            U.lshift,
            U.rshift,
            M.cM29,
            M.cMask29,
          );
          const blkUnmaskLane = (varName, physCol) => {
            const sh = bank.blkShifts[physCol];
            const expr =
              sh === 0
                ? `${U.band}(${L.blkK},${M.c255})`
                : `${U.band}(${U.rshift}(${L.blkK},${sh}),${M.c255})`;
            return `${varName}=${varName}${invOp(bank.blkSigns[physCol])}${expr};`;
          };
          const onTheFlyBlk = [
            `if ${L.blkRem}>0 then `,
            `${L.blkRem}=${L.blkRem}-1;`,
            bankBlkStep,
            blkUnmaskLane(L.op, bank.colPerm[0]),
            blkUnmaskLane(L.A, bank.colPerm[1]),
            blkUnmaskLane(L.B, bank.colPerm[2]),
            blkUnmaskLane(L.C, bank.colPerm[3]),
            `end;`,
          ].join('');

          return `${kw} ${L.vm}==${bank.stateId} then ${emitBankFetchDeltas(bank)}while true do if ${L.uOp} then ${L.op}=${L.uOp};${L.uOp}=nil;else ${L.op}=${opCol}[${L.pc}];if ${L.op}==nil then return;end;${L.A}=${p0Col}[${L.pc}];${L.B}=${p1Col}[${L.pc}];${L.C}=${p2Col}[${L.pc}];${onTheFlyBlk}${L.op}=${L.op}${uOp};${L.A}=${L.A}${u0};${L.B}=${L.B}${u1};${L.C}=${L.C}${u2};${mbaInc(L.pc, bank)}end;${tree}end;`;
        })
        .join('') + 'else return;end;';

    // Plain bounded ring-eviction prototype cache (Requirement 1.1: ZERO setmetatable on kProtoCache!)
    const lazyUnpackBlock = [
      `local ${L.cached}=${U.kProtoCache}[${L.proto}];`,
      `if ${L.cached} then ${L.proto}=${L.cached};`,
      `elseif ${L.proto}[${S.blob}] then `,
      `local ${L.lazyRun},${L.lazyWrap};`,
      `${L.lazyWrap}=function(...)`,
      `local ${L.isVm}=(${U.vmHand}==${L.lazyWrap});if ${L.isVm} then ${U.vmHand}=nil;end;`,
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
      `${L.dec}=${U.fnCore}(${dynModeExpr(M_READ)},${L.bl});`,
      `for ${L.dj}=0,${L.dln}-1 do ${U.bwriteu8}(${L.bl},${L.dj},0);end;`,
      `${L.proto}[${S.blob}]=nil;${L.proto}[${S.blobSalt}]=nil;`,
      `local ${L.oldP}=${U.kProtoRing}[${U.kProtoPtr}];if ${L.oldP} then ${U.kProtoCache}[${L.oldP}]=nil;end;`,
      `${U.kProtoRing}[${U.kProtoPtr}]=${L.proto};${U.kProtoCache}[${L.proto}]=${L.dec};${U.kProtoPtr}=(${U.kProtoPtr}%128)+1;`,
      `end;`,
      `${L.lazyRun}=${U.fnVm}(${L.dec},${L.upvals});`,
      `end;`,
      `if ${L.isVm} then ${U.vmHand}=${L.lazyRun};end;`,
      `return ${L.lazyRun}(...);`,
      `end;return ${L.lazyWrap};end;`,
    ].join('');

    const rb = L.regBase;
    const paramBindBlock = [
      `if ${L.isVararg}~=0 then `,
      `${L.args}=${U.tpack}(...);`,
      `for ${L.i}=1,${L.numParams} do ${L.R}[${rb}+${L.i}-1]=${L.args}[${L.i}];end;`,
      `${L.varargCount}=${L.args}.n-${L.numParams};`,
      `if ${L.varargCount}<0 then ${L.varargCount}=0;end;`,
      `if ${L.varargCount}>0 then `,
      `${L.varargs}=${U.tcreate}(${L.varargCount});`,
      `for ${L.i}=1,${L.varargCount} do ${L.varargs}[${L.i}]=${L.args}[${L.numParams}+${L.i}];end;`,
      `end;`,
      `elseif ${L.numParams}>0 then `,
      `if ${L.numParams}==1 then ${L.R}[${rb}]=...;`,
      `elseif ${L.numParams}==2 then ${L.R}[${rb}],${L.R}[${rb}+1]=...;`,
      `elseif ${L.numParams}==3 then ${L.R}[${rb}],${L.R}[${rb}+1],${L.R}[${rb}+2]=...;`,
      `elseif ${L.numParams}==4 then ${L.R}[${rb}],${L.R}[${rb}+1],${L.R}[${rb}+2],${L.R}[${rb}+3]=...;`,
      `elseif ${L.numParams}==5 then ${L.R}[${rb}],${L.R}[${rb}+1],${L.R}[${rb}+2],${L.R}[${rb}+3],${L.R}[${rb}+4]=...;`,
      `elseif ${L.numParams}==6 then ${L.R}[${rb}],${L.R}[${rb}+1],${L.R}[${rb}+2],${L.R}[${rb}+3],${L.R}[${rb}+4],${L.R}[${rb}+5]=...;`,
      `else ${L.args}=${U.tpack}(...);for ${L.i}=1,${L.numParams} do ${L.R}[${rb}+${L.i}-1]=${L.args}[${L.i}];end;end;`,
      `end;`,
    ].join('');

    const innerExecBody = [
      `local ${L.R}=${U.tcreate}(${L.maxReg}+4);`,
      `local ${L.scK},${L.scV}=${U.tcreate}(32),${U.tcreate}(32);`,
      `local ${L.args},${L.varargs};`,
      `local ${L.varargCount},${L.pc},${L.top},${L.vm}=0,1,0,${L.entryVm};`,
      `local ${L.vk1}=${U.bxor}(${U.kVKey},(${L.pKey}*${buildLayout.vkInitMul})%${M.cM29},${L.vkBind});`,
      `local ${L.vk2}=${U.bxor}(${U.kVKey2},(${L.pKey}*${buildLayout.vk2InitMul})%${M.cM29},${L.vkBind});`,
      `local ${L.dOp},${L.d0},${L.d1},${L.d2}=0,0,0,0;`,
      `local ${L.blkK},${L.blkRem},${L.uOp}=0,0,nil;`,
      `local ${L.op},${L.A},${L.B},${L.C},${L.qA},${L.qB},${L.qC},${L.i},${L.t1},${L.t2},${L.t3},${L.t4};`,
      consolidatedTailFnLua,
      paramBindBlock,
      `while true do ${bankLoopLua}end;`,
    ].join('');

    // Requirement 2.4: Per-call VM handshake (vmHand) ensures every external/re-entrant pcall/callback error is sanitized
    const returnClosureLua =
      options.errorMasking !== false
        ? [
            `local function ${L.execFn}(...)${innerExecBody}end;`,
            `local ${L.wrapFn};`,
            `${L.wrapFn}=function(...)`,
            `if ${U.vmHand}==${L.wrapFn} then ${U.vmHand}=nil;return ${L.execFn}(...);end;`,
            `${U.vmHand}=nil;`,
            `local ${L.rP}=${U.tpack}(${U.pcall}(${L.execFn},...));`,
            `if ${L.rP}[1] then return ${U.tunpack}(${L.rP},2,${L.rP}.n);end;`,
            `${U.fnCore}(${dynModeExpr(M_ERR)},${L.rP}[2]);`,
            `end;return ${L.wrapFn};`,
          ].join('')
        : `return function(...)${innerExecBody}end;`;

    return [
      `function(${L.proto},${L.upvals},${L.parentVk})`,
      lazyUnpackBlock,
      `local ${L.K},${L.SB},${L.sOff},${L.sLen},${L.sSalt},${L.JT},${L.pKey},${L.vkBind},${L.c0},${L.c1},${L.c2},${L.c3},${L.protos},${L.numParams},${L.isVararg},${L.maxReg},${L.regBase},${L.entryVm}=${L.proto}[${S.K}],${L.proto}[${S.SB}],${L.proto}[${S.sOff}],${L.proto}[${S.sLen}],${L.proto}[${S.sSalt}],${L.proto}[${S.JT}],${L.proto}[${S.pKey}],${L.proto}[${S.vkBind}],${L.proto}[${S.c0}],${L.proto}[${S.c1}],${L.proto}[${S.c2}],${L.proto}[${S.c3}],${L.proto}[${S.protos}],${L.proto}[${S.numParams}],${L.proto}[${S.isVararg}],${L.proto}[${S.maxReg}],${L.proto}[${S.regBase}],${L.proto}[${S.entryVm}];`,
      returnClosureLua,
      `end`,
    ].join('');
  })();

  // 3) Data-Dependent Boot CFF (Zero isolated decoy loops; trap states silently poison keys on integrity mismatch)
  const trapCffCount = Math.max(4, profile.trapCffStates ?? 4);
  const totalStates = 20 + trapCffCount;
  const uniqueStates = [];
  while (uniqueStates.length < totalStates) {
    const candidate = rng.int(11, 245);
    if (!uniqueStates.includes(candidate)) uniqueStates.push(candidate);
  }
  const [
    ST_BUILD_B85,
    ST_STAGE_1,
    ST_STAGE_2,
    ST_STAGE_3,
    ST_STAGE_4,
    ST_MANIFEST_DEC,
    ST_ALLOC_BUF,
    ST_LOAD_REST,
    ST_BUILD_SBOX,
    ST_OUTER_INIT,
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
    ...TRAP_STATES
  ] = uniqueStates;
  buildLayout.cffStateIds = [...uniqueStates];

  const q1End = Math.ceil(payloadSlices.length / 4);
  const q2End = Math.ceil((payloadSlices.length * 2) / 4);
  const q3End = Math.ceil((payloadSlices.length * 3) / 4);
  const fmtSlices = (arr) => arr.map((sl) => `{${sl.off},"${sl.b85}"}`).join(',');
  const q1Lit = fmtSlices(payloadSlices.slice(0, q1End));
  const q2Lit = fmtSlices(payloadSlices.slice(q1End, q2End));
  const q3Lit = fmtSlices(payloadSlices.slice(q2End, q3End));
  const q4Lit = fmtSlices(payloadSlices.slice(q3End));
  const midSlice = Math.ceil(payloadSlices.length / 2);

  const expectedDecoyAcc =
    ((buildLayout.arxFallback ^ (mHash & 255) ^ (buildLayout.cipherTailByte & 255)) >>> 0);

  const outerUsed = new Set([
    ...Object.values(P),
    ...Object.values(M),
    ...Object.values(U),
    ...Object.values(B),
  ]);
  const lp = () => createAlphaPool(rng, outerUsed);

  const dynJump = (valExpr, expectedVal, targetSt) =>
    `${B.cSt}=${U.bxor}(${U.band}(${valExpr},${M.c255}),${(targetSt ^ (expectedVal & 255)) >>> 0});`;

  const buildB85Body = (() => {
    const p = lp();
    const ex = p(), cd = p(), n = p(), c = p(), st = p(), j = p();
    const exOff = rng.int(17, 113);
    const exList = buildLayout.b85ExcludedCodes.map((v) => `[${v + exOff}]=1`).join(',');
    return [
      `local ${ex}={${exList}};`,
      `local ${cd},${n}={},0;`,
      `for ${c}=${33 + exOff},${126 + exOff} do if not ${ex}[${c}] then ${cd}[${n}]=${c}-${exOff};${n}=${n}+1;end;end;`,
      `local ${st}=${buildLayout.b85Seed};`,
      `for ${c}=${M.c85}-1,1,-1 do `,
      `${st}=(${st}*${buildLayout.b85Mul}+${buildLayout.b85Inc})%${M.cM32};`,
      `local ${j}=${st}%(${c}+1);`,
      `${cd}[${c}],${cd}[${j}]=${cd}[${j}],${cd}[${c}];`,
      `end;`,
      `${B.bMap}={};for ${c}=0,${M.c85}-1 do ${B.bMap}[${cd}[${c}]]=${c};end;`,
      `${B.bSlices}={};${B.bMHash}=${mHashSeed};`,
      `${B.cSt}=${ST_STAGE_1};`,
    ].join('');
  })();

  function buildStageBody(slicesLit, mPartTarget, mPartLit, nextSt, foldDecoyAcc = false) {
    const p = lp();
    const t = p(), i = p(), s = p(), j = p();
    const setPart = mPartTarget ? `${mPartTarget}=${mPartLit};` : '';
    const foldAcc = foldDecoyAcc
      ? `${B.bDecoyAcc}=${U.bxor}(${B.bDecoyAcc},${U.band}(${B.bMHash},${M.c255}));`
      : '';
    return [
      `local ${t}={${slicesLit}};`,
      `for ${i}=1,#${t} do `,
      `local ${s}=${t}[${i}][2];`,
      `${B.bSlices}[#${B.bSlices}+1]=${t}[${i}];`,
      `for ${j}=1,#${s} do ${B.bMHash}=(${B.bMHash}*${mHashMul}+${U.sbyte}(${s},${j})+${j})%${M.cM32};end;`,
      `end;`,
      setPart,
      foldAcc,
      `${B.cSt}=${nextSt};`,
    ].join('');
  }

  // ST_MANIFEST_DEC: populates U.env from SafeEnv bG + sanitized pcall/xpcall + plain prototype cache (zero setmetatable!)
  const manifestDecBody = (() => {
    const p = lp();
    const bm = p(), mb = p(), ml = p(), sp = p(), ln = p();
    const x1 = p(), x2 = p(), x3 = p(), x4 = p(), x5 = p(), v = p(), r = p(), mu = p(), k = p();
    const sa = p(), sb = p(), sc = p(), sd = p(), ch = p(), pv = p(), rk = p(), eb = p();
    const ba = p(), ix = p(), tp = p(), sl = p(), l1 = p(), s1 = p();
    const wf = p(), wr = p(), we = p(), wm = p();

    const wrapPcallLua =
      options.errorMasking !== false
        ? `${U.env}[${ba}[${AK.sPcall}]]=function(${wf},...)local ${wr}=${U.tpack}(${U.pcall}(${wf},...));if not ${wr}[1] then ${wr}[2]=${U.fnCore}(${dynModeExpr(M_SAN)},${wr}[2]);end;return ${U.tunpack}(${wr},1,${wr}.n);end;${U.env}[${ba}[${AK.sXpcall}]]=function(${wf},${we},...)return ${U.xpcall}(${wf},function(${wm})return ${we}(${U.fnCore}(${dynModeExpr(M_SAN)},${wm}));end,...);end;`
        : `${U.env}[${ba}[${AK.sPcall}]]=${U.pcall};${U.env}[${ba}[${AK.sXpcall}]]=${U.xpcall};`;

    return [
      `local ${bm}=${B.bM1}..${B.bM2}..${B.bM3};${B.bM1}=nil;${B.bM2}=nil;${B.bM3}=nil;`,
      `local ${mb},${ml}={},0;`,
      `local ${sp},${ln}=1,#${bm};`,
      `while ${sp}+4<=${ln} do `,
      `local ${x1},${x2},${x3},${x4},${x5}=${U.sbyte}(${bm},${sp},${sp}+4);`,
      `local ${v}=${B.bMap}[${x1}]+${B.bMap}[${x2}]*${M.c85}+${B.bMap}[${x3}]*${M.c85_2}+${B.bMap}[${x4}]*${M.c85_3}+${B.bMap}[${x5}]*${M.c85_4};`,
      `local ${r}=${v}%${M.c256};${mb}[${ml}+1]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${r}=${v}%${M.c256};${mb}[${ml}+2]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${r}=${v}%${M.c256};${mb}[${ml}+3]=${r};${v}=(${v}-${r})/${M.c256};`,
      `${mb}[${ml}+4]=${v};${ml}=${ml}+4;${sp}=${sp}+5;`,
      `end;`,
      `if ${sp}<=${ln} then `,
      `local ${v},${mu}=0,1;`,
      `for ${k}=${sp},${ln} do ${v}=${v}+${B.bMap}[${U.sbyte}(${bm},${k})]*${mu};${mu}=${mu}*${M.c85};end;`,
      `for ${k}=1,${ln}-${sp} do local ${r}=${v}%${M.c256};${ml}=${ml}+1;${mb}[${ml}]=${r};${v}=(${v}-${r})/${M.c256};end;`,
      `end;`,
      `local ${sa}=(${apiMeta.apiSeed}+${B.bMHash})%${M.cM32};`,
      `local ${sb}=(${sa}*${apiMeta.apiMul1}+${apiMeta.apiInc1})%${M.cM32};`,
      `local ${sc}=(${sb}*${apiMeta.apiMul2}+${apiMeta.apiInc2})%${M.cM32};`,
      `local ${sd}=(${sc}*${apiMeta.apiMul1}+${apiMeta.apiInc1})%${M.cM32};`,
      `local ${pv}=${apiMeta.apiIv};`,
      `for ${k}=1,${ml} do `,
      `${sa}=(${sa}+${sb}+${apiMeta.apiInc1})%${M.cM32};`,
      `${sb}=(${sb}*${apiMeta.apiMul1}+${sc})%${M.cM32};`,
      `local ${ch}=(${sc}-(${sc}%${M.c16m}))/${M.c16m};`,
      `${sc}=((${sc}-${ch}*${M.c16m})*${M.c256}+${ch}+${sd})%${M.cM32};`,
      `${sd}=(${sd}*${apiMeta.apiMul2}+${sa}+${k}-1)%${M.cM32};`,
      `local ${rk}=((${sa}-(${sa}%${M.c65k}))/${M.c65k}+(${sb}-(${sb}%${M.c16m}))/${M.c16m}+(${sc}-(${sc}%${M.c256}))/${M.c256}+(${sd}%${M.c256}))%${M.c256};`,
      `local ${eb}=${mb}[${k}];`,
      `${mb}[${k}]=(${eb}-${rk}-${pv}-(((${k}-1)*${apiMeta.apiStep})%${M.c256}))%${M.c256};`,
      `${pv}=${eb};`,
      `end;`,
      `local ${ba},${ix}={},1;${U.env}={};`,
      `while ${ix}<=${ml} do `,
      `local ${tp},${sl}=${mb}[${ix}],${mb}[${ix}+1];${ix}=${ix}+2;`,
      `local ${l1}=${mb}[${ix}];${ix}=${ix}+1;`,
      `local ${s1}="";for ${k}=0,${l1}-1 do ${s1}=${s1}..${U.schar}(${mb}[${ix}+${k}]);end;${ix}=${ix}+${l1};`,
      `if ${tp}==${apiMeta.tpStd} then ${U.env}[${s1}]=${B.bG}[${sl}];`,
      `else ${ba}[${sl}]=${s1};end;`,
      `end;`,
      `${U.sIter},${U.sCall},${U.sErrPat},${U.sErrTag},${U.sUdata},${U.sDead}=${ba}[${AK.sIter}],${ba}[${AK.sCall}],${ba}[${AK.sErrPat}],${ba}[${AK.sErrTag}],${ba}[${AK.sUdata}],${ba}[${AK.sDead}];`,
      wrapPcallLua,
      globalDispatchersLua,
      `${U.kProtoCache}={};${U.kProtoRing}=${U.tcreate}(128);${U.kProtoPtr}=1;`,
      `for ${k}=1,${emittedCachedStdGlobals.length} do ${B.bG}[${k}]=nil;end;${B.bG}=nil;`,
      `for ${k}=1,${ml} do ${mb}[${k}]=0;end;`,
      dynJump(B.bMHash, mHash, ST_ALLOC_BUF),
    ].join('');
  })();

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

  const outerDecryptBody = (() => {
    const p = lp();
    const oa = p(), ob = p(), ol = p(), od = p();
    return [
      `${B.c1}=${B.bBytes};${B.c3}=${B.bInvSbox};${B.c4}=${buildLayout.iv};`,
      `local ${oa},${ob},${ol},${od}=${B.bOuter}[1],${B.bOuter}[2],${B.bOuter}[3],${B.bOuter}[4];`,
      `for ${B.c5}=0,${B.bRawLen}-1 do `,
      `${oa}=(${oa}+${ob})%${M.cM32};`,
      `${od}=${U.lrotate}(${U.bxor}(${od},${oa}),${oc.rot1});`,
      `${ol}=(${ol}+${od})%${M.cM32};`,
      `${ob}=${U.lrotate}(${U.bxor}(${ob},${ol}),${oc.rot2});`,
      `${oa}=((${U.bxor}(${oa},${ob})*${oc.mul})%${M.cM32}+${oc.add})%${M.cM32};`,
      `${B.c6}=${U.breadu8}(${B.c1},${B.c5});`,
      `${U.bwriteu8}(${B.c1},${B.c5},${B.c3}[${U.bxor}(${B.c6},${U.band}(${U.bxor}(${oa},${U.rshift}(${ol},${oc.shiftK}),${od}),${M.c255}),${buildLayout.xorKey},${B.c4},(${B.c5}*${buildLayout.stepMul})%${M.c256})]);`,
      `${B.c4}=${B.c6};`,
      `end;`,
      `${B.bDecoyAcc}=${U.bxor}(${B.bDecoyAcc},${B.c4});`,
    ].join('');
  })();

  // 41-Function Complete C-API Probe + Locked C-Boundary Metamethod Frame Check + Zero-Alloc Behavioral Traps
  const cClosureProbeLua = (() => {
    const p = lp();
    const qS = p(), qL = p(), qN = p(), qV = p(), qF = p();
    const ok1 = p(), er1 = p(), ok2 = p(), tb = p(), ok3 = p(), ok4 = p(), ok5 = p(), ok6 = p(), rv = p();
    const mmOk = p(), mmFn = p(), mmObj = p(), f2S = p(), f2L = p(), f2N = p(), f2V = p(), f2F = p(), f3F = p();

    const initProbes = `${U.cProbes}={${U.bxor},${U.band},${U.rshift},${U.lshift},${U.lrotate},${U.dBor},${U.dBnot},${U.dRrot},${U.bcreate},${U.breadu8},${U.breadu32},${U.bwriteu8},${U.bwriteu32},${U.breadf64},${U.bfill},${U.bcopy},${U.blen},${U.breadstr},${U.tunpack},${U.tpack},${U.tcreate},${U.tclear},${U.schar},${U.sbyte},${U.sgsub},${U.tonum},${U.tostr},${U.type},${U.getmt},${U.setmt},${U.next},${U.pcall},${U.xpcall},${U.error},${U.raweq},${U.dbgInfo},${U.coRun},${U.coCreate},${U.coResume},${U.coYield},${U.coStatus}};`;

    if (options.antiTamper !== false) {
      return [
        initProbes,
        `for ${B.cI}=1,${C_PROBE_COUNT} do `,
        `${B.c5}=0;`,
        `if ${U.dbgInfo} then `,
        `local ${qS},${qL},${qN},${qV},${qF}=${U.dbgInfo}(${U.cProbes}[${B.cI}],${U.sSlaf});`,
        `if ${qL}==-1 and ${qN}==0 and ${qV}==true and ${qF}==${U.cProbes}[${B.cI}] and ${U.type}(${qS})==${U.type}(${U.sSlaf})then `,
        `${B.p1},${B.p2},${B.p3}=${U.sbyte}(${qS},1,3);`,
        `${B.c5}=${U.bxor}((${B.p1} or 0)*${M.c65k}+(${B.p2} or 0)*${M.c256}+(${B.p3} or 0),${U.lshift}(#${qS},24));`,
        `end;end;`,
        `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
        `end;`,
        // Locked C-boundary metamethod stack-frame check: frame 2 must be exact C tostring & frame 3 must be exact mmFn (no shim frame)
        `local ${mmOk},${mmFn}=false;`,
        `local ${mmObj}=${U.setmt}({},{__tostring=function()if ${U.dbgInfo} then local ${f2S},${f2L},${f2N},${f2V},${f2F}=${U.dbgInfo}(2,${U.sSlaf});local _,_,_,_,${f3F}=${U.dbgInfo}(3,${U.sSlaf});${mmOk}=(${f2L}==-1 and ${f2F}==${U.tostr} and ${f3F}==${mmFn});end;return "";end,__metatable=${U.sUdata}});`,
        `${mmFn}=function()${U.tostr}(${mmObj});end;`,
        `${mmFn}();`,
        `local ${ok1},${er1}=${U.pcall}(${U.error},${U.atSnt},0);`,
        `local ${ok2}=${U.pcall}(${U.bxor},${U.atSnt},1);`,
        `local ${tb}=${U.bcreate}(4);local ${ok3}=${U.pcall}(${U.breadu8},${tb},10);local ${ok4}=${U.pcall}(${U.bwriteu8},${tb},10,0);`,
        `local ${ok5}=${U.pcall}(${U.bwriteu8},${tb},0,165);local ${ok6},${rv}=${U.pcall}(${U.breadu8},${tb},0);${U.pcall}(${U.bwriteu8},${tb},0,0);`,
        `${B.c5}=(${mmOk} and not ${ok1} and ${U.raweq}(${er1},${U.atSnt}) and not ${ok2} and not ${ok3} and not ${ok4} and ${ok5} and ${ok6} and ${rv}==165) and ${buildLayout.behavToken} or 0;`,
        `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
      ].join('');
    }
    const b0 = buildLayout.vmBanks[0];
    return [
      initProbes,
      `${B.c5}=${U.bxor}(${b0.sigEnc},${b0.sigMask});`,
      `for ${B.cI}=1,${C_PROBE_COUNT} do `,
      `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c5})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
      `end;`,
      `${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${buildLayout.behavToken})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});`,
    ].join('');
  })();

  const rootDeserializeBody = `${buildDeserializeBody(B.bBytes, true, lp())}${dynJump(U.kPmix, buildLayout.protoMix, ST_FINAL_KEYS)}`;

  const runStateBody = (() => {
    const p = lp();
    const fnRun = p();
    return `local ${fnRun}=${U.fnVm}(${U.kMain},{});${U.kMain}=nil;return ${fnRun}(...);`;
  })();

  const outerSeedMask = rng.int(0x100000, 0x7fffffff);
  const s0Enc = (oc.seeds[0] ^ outerSeedMask) >>> 0;
  const s1Enc = (oc.seeds[1] ^ outerSeedMask) >>> 0;
  const s2Enc = (oc.seeds[2] ^ outerSeedMask) >>> 0;
  const s3Enc = (oc.seeds[3] ^ outerSeedMask) >>> 0;
  const fm = buildLayout.arxFlagMasks;

  const cleanupBody = [
    `for ${B.cI}=0,${B.bRawLen}-4,4 do ${U.bwriteu32}(${B.bBytes},${B.cI},0);end;`,
    `for ${B.cI}=${B.bRawLen}-(${B.bRawLen}%4),${B.bRawLen}-1 do ${U.bwriteu8}(${B.bBytes},${B.cI},0);end;`,
    `${B.bBytes}=nil;`,
    `for ${B.cI}=0,${M.c255} do ${B.bSbox}[${B.cI}]=0;${B.bInvSbox}[${B.cI}]=0;end;`,
    `for ${B.cI}=1,4 do ${B.bOuter}[${B.cI}]=0;end;`,
    `${B.bSbox}=nil;${B.bInvSbox}=nil;${B.bOuter}=nil;`,
    dynJump(B.bDecoyAcc, expectedDecoyAcc, ST_RUN),
    `${B.bDecoyAcc}=nil;`,
  ].join('');

  const realCffCases = [
    { id: ST_BUILD_B85, body: buildB85Body },
    { id: ST_STAGE_1, body: buildStageBody(q1Lit, B.bM1, apiMeta.part1, ST_STAGE_2) },
    { id: ST_STAGE_2, body: buildStageBody(q2Lit, B.bM2, apiMeta.part2, ST_STAGE_3) },
    { id: ST_STAGE_3, body: buildStageBody(q3Lit, B.bM3, apiMeta.part3, ST_STAGE_4) },
    { id: ST_STAGE_4, body: buildStageBody(q4Lit, null, null, ST_MANIFEST_DEC, true) },
    { id: ST_MANIFEST_DEC, body: manifestDecBody },
    {
      id: ST_ALLOC_BUF,
      body: `${B.c1}=${U.bcreate}(${rawLen});${buildInlineDecodeSlices(1, midSlice)}${B.bBytes}=${B.c1};${B.bRawLen}=${rawLen};${B.cSt}=${ST_LOAD_REST};`,
    },
    {
      id: ST_LOAD_REST,
      body: `${B.c1}=${B.bBytes};${buildInlineDecodeSlices(midSlice + 1, payloadSlices.length)}${B.bSlices}=nil;${B.bMap}=nil;${dynJump(`${U.breadu8}(${B.bBytes},${Math.max(0, rawLen - 1)})`, buildLayout.cipherTailByte, ST_BUILD_SBOX)}`,
    },
    {
      id: ST_BUILD_SBOX,
      body: `${B.c1}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${buildLayout.sboxSeed};for ${B.cI}=${M.c255},1,-1 do ${B.c2}=(${B.c2}*${buildLayout.sboxMul}+${buildLayout.sboxInc})%${M.cM32};${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;${B.bSbox}=${B.c1};${B.bInvSbox}=${B.c3};${B.cSt}=${ST_OUTER_INIT};`,
    },
    {
      id: ST_OUTER_INIT,
      body: `${B.bOuter}={${U.bxor}(${s0Enc},${outerSeedMask}),${U.bxor}(${s1Enc},${outerSeedMask}),${U.bxor}(${s2Enc},${outerSeedMask}),${U.bxor}(${s3Enc},${outerSeedMask})};${B.cSt}=${ST_DECRYPT};`,
    },
    {
      id: ST_DECRYPT,
      body: `${outerDecryptBody}${dynJump(B.c4, buildLayout.cipherTailByte, ST_ARX_LOOP)}`,
    },
    {
      id: ST_ARX_LOOP,
      body: `${B.c1}=${B.bBytes};${B.c2}=${buildLayout.arxSeed};${B.c3}=${B.bRawLen}-(${B.bRawLen}%4);for ${B.cI}=0,${B.c3}-4,4 do ${B.cJ}=(${U.breadu32}(${B.c1},${B.cI})+((${B.cI}*${buildLayout.arxByteStep})%${M.cM32}))%${M.cM32};${B.c2}=${U.bxor}(${B.c2},${B.cJ});${B.c2}=(${B.c2}*${buildLayout.arxMul})%${M.cM32};${B.c2}=(${B.c2}+${buildLayout.arxAdd})%${M.cM32};${B.c2}=${U.lrotate}(${B.c2},${buildLayout.arxRot1});end;for ${B.cI}=${B.c3},${B.bRawLen}-1 do ${B.cJ}=(${U.breadu8}(${B.c1},${B.cI})+((${B.cI}*${buildLayout.arxByteStep})%${M.c256}))%${M.c256};${B.c2}=${U.bxor}(${B.c2},${B.cJ});${B.c2}=(${B.c2}*${buildLayout.arxMul})%${M.cM32};${B.c2}=(${B.c2}+${buildLayout.arxAdd})%${M.cM32};${B.c2}=${U.lrotate}(${B.c2},${buildLayout.arxRot1});end;${B.bHash}=${B.c2};${dynJump(B.bHash, buildLayout.arxLoopHash, ST_ARX_FIN)}`,
    },
    {
      id: ST_ARX_FIN,
      body: `${B.c2}=${B.bHash};${B.c2}=${U.bxor}(${B.c2},${U.rshift}(${B.c2},${buildLayout.arxShift2}));${B.c2}=(${B.c2}*${buildLayout.arxMul})%${M.cM32};${B.c2}=${U.bxor}(${B.c2},${buildLayout.arxFinalWord});if ${B.c2}==0 then ${B.c2}=${buildLayout.arxFallback};end;${U.sSlaf}=${U.schar}(${U.bxor}(${U.band}(${B.c2},${M.c255}),${fm[0]}),${U.bxor}(${U.band}(${U.rshift}(${B.c2},8),${M.c255}),${fm[1]}),${U.bxor}(${U.band}(${U.rshift}(${B.c2},16),${M.c255}),${fm[2]}),${U.bxor}(${U.band}(${U.rshift}(${B.c2},24),${M.c255}),${fm[3]}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${U.bxor}(${buildLayout.hookA},${buildLayout.hookB}))*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});${B.c3}=${U.sbyte}(${U.schar}(${buildLayout.charProbe}));${B.c2}=${U.lrotate}((${U.bxor}(${B.c2},${B.c3})*${buildLayout.arxMul})%${M.cM32},${buildLayout.arxRot1});${B.bHash}=${B.c2};${dynJump(B.bHash, buildLayout.arxFinHash, ST_PROBE_C)}`,
    },
    {
      id: ST_PROBE_C,
      body: `${B.c2}=${B.bHash};${cClosureProbeLua}${B.c2}=${U.bxor}(${B.c2},${buildLayout.hookToken});${B.bHash}=${B.c2};${U.kDispMask}=${U.bxor}(${buildLayout.storedDispMask},${U.band}(${B.c2},${M.c255}));${U.kArgKey}=${U.bxor}(${buildLayout.storedArgKey},${U.band}(${U.rshift}(${B.c2},8),${M.c255}));${U.kPmix}=${buildLayout.protoMixSeed};${U.fnCore}=${coreDispatcherLua};${dynJump(B.bHash, buildLayout.integrityHash, ST_DESERIALIZE)}`,
    },
    { id: ST_DESERIALIZE, body: rootDeserializeBody },
    {
      id: ST_FINAL_KEYS,
      body: `${B.c2}=${U.bxor}(${B.bHash},${U.kPmix});${B.c3}=((${B.c2}*${buildLayout.arxMul})%${M.cM32}+${buildLayout.arxAdd})%${M.cM32};${U.kStrKey}=${U.bxor}(${buildLayout.storedStrKey},${U.band}(${U.rshift}(${B.c2},16),${M.c255}));${U.kVKey}=${U.band}(${U.bxor}(${buildLayout.storedVKey},${B.c2}),${M.cMask29});${U.kVKey2}=${U.band}(${U.bxor}(${buildLayout.storedVKey2},${B.c3}),${M.cMask29});${B.bStrSeed}=${U.bxor}(${buildLayout.storedStrSboxSeed},${B.c3});${B.bHash}=0;${U.kPmix}=0;${B.cSt}=${ST_STR_SBOX};`,
    },
    {
      id: ST_STR_SBOX,
      body: `${B.c1}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c1}[${B.cI}]=${B.cI};end;${B.c2}=${B.bStrSeed};for ${B.cI}=${M.c255},1,-1 do ${B.c2}=(${B.c2}*${buildLayout.strSboxMul}+${buildLayout.strSboxInc})%${M.cM32};${B.cJ}=${B.c2}%(${B.cI}+1);${B.c1}[${B.cI}],${B.c1}[${B.cJ}]=${B.c1}[${B.cJ}],${B.c1}[${B.cI}];end;${B.c3}=${U.tcreate}(${M.c256});for ${B.cI}=0,${M.c255} do ${B.c3}[${B.c1}[${B.cI}]]=${B.cI};end;for ${B.cI}=0,${M.c255} do ${B.c1}[${B.cI}]=0;end;${U.kStrInvSbox}=${B.c3};${B.bStrSeed}=0;${U.fnVm}=${wrapProtoFnLua};${B.cSt}=${ST_CLEANUP};`,
    },
    { id: ST_CLEANUP, body: cleanupBody },
    { id: ST_RUN, body: runStateBody },
  ];

  // Compact silent key-poisoning trap states (reached if any data-dependent dynJump misfires)
  const trapCffCases = TRAP_STATES.map((stId, idx) => {
    const salt = rng.int(0x1000, 0x1fffffff);
    const nextTrap = idx + 1 < TRAP_STATES.length ? TRAP_STATES[idx + 1] : ST_DONE;
    return {
      id: stId,
      body: `${U.kVKey}=${U.band}(${U.bxor}(${U.kVKey},${salt}),${M.cMask29});${U.kVKey2}=${U.band}(${U.bxor}(${U.kVKey2},${B.bHash}),${M.cMask29});${B.cSt}=${nextTrap};`,
    };
  });

  const allCffSorted = [...realCffCases, ...trapCffCases].sort((a, b) => a.id - b.id);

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

  // 100% SafeEnv: ZERO getfenv() / setfenv() anywhere in the generated script!
  const builtinGlobalSpecs = [
    ['game', U.gGame], ['workspace', U.gWs], ['Instance', U.gInst], ['Vector3', U.gV3],
    ['CFrame', U.gCf], ['Color3', U.gC3], ['UDim2', U.gU2], ['TweenInfo', U.gTi],
    ['Enum', U.gEnum], ['task', U.gTask], ['math', U.gMath], ['string', U.gStr],
    ['bit32', U.gBit32], ['table', U.gTbl],
  ];
  const builtinAssignments = builtinGlobalSpecs.filter(([name]) => usedBuiltinGlobals.has(name));
  const builtinPrelude = [
    `local ${builtinGlobalSpecs.map(([, id]) => id).join(',')};`,
    builtinAssignments.length
      ? `${builtinAssignments.map(([, id]) => id).join(',')}=${builtinAssignments.map(([name]) => name).join(',')};`
      : '',
  ].join('');

  const rawBody = [
    `return(function(${P.kA},${P.kB},...)`,
    `local ${U.bxor},${U.band},${U.rshift},${U.lshift},${U.lrotate},${U.dBor},${U.dBnot},${U.dRrot}=bit32.bxor,bit32.band,bit32.rshift,bit32.lshift,bit32.lrotate,bit32.bor,bit32.bnot,bit32.rrotate;`,
    `local ${U.bcreate},${U.breadu8},${U.breadu32},${U.bwriteu8},${U.bwriteu32},${U.breadf64},${U.bfill},${U.bcopy},${U.blen},${U.breadstr}=buffer.create,buffer.readu8,buffer.readu32,buffer.writeu8,buffer.writeu32,buffer.readf64,buffer.fill,buffer.copy,buffer.len,buffer.readstring;`,
    `local ${U.tunpack},${U.tpack},${U.tcreate},${U.tclear},${U.schar},${U.sbyte},${U.sgsub}=table.unpack,table.pack,table.create,table.clear,string.char,string.byte,string.gsub;`,
    `local ${U.tonum},${U.tostr},${U.type},${U.getmt},${U.setmt},${U.next},${U.pcall},${U.xpcall},${U.error},${U.raweq},${U.dbgInfo}=tonumber,tostring,type,getmetatable,setmetatable,next,pcall,xpcall,error,rawequal,debug and debug.info;`,
    `local ${U.coRun},${U.coCreate},${U.coResume},${U.coYield},${U.coStatus}=coroutine.running,coroutine.create,coroutine.resume,coroutine.yield,coroutine.status;`,
    builtinPrelude,
    `local ${B.bG}={${emittedCachedStdGlobals.join(',')}};`,
    `local ${M.c85}=${P.kA}-${delta85};`,
    `local ${M.c85_2}=${M.c85}*${M.c85};`,
    `local ${M.c85_3}=${M.c85_2}*${M.c85};`,
    `local ${M.c85_4}=${M.c85_3}*${M.c85};`,
    `local ${M.c256}=${P.kB}-${delta256};`,
    `local ${M.c255}=${M.c256}-1;`,
    `local ${M.c65k}=${M.c256}*${M.c256};`,
    `local ${M.c16m}=${M.c65k}*${M.c256};`,
    `local ${M.cM32}=${M.c65k}*${M.c65k};`,
    `local ${M.cM29}=${M.cM32}/8;`,
    `local ${M.cMask29}=${M.cM29}-1;`,
    `local ${U.env},${U.sIter},${U.sCall},${U.sErrPat},${U.sErrTag},${U.sUdata},${U.sDead},${U.sSlaf};`,
    `local ${U.kDispMask},${U.kArgKey},${U.kStrKey},${U.kVKey},${U.kVKey2},${U.kStrInvSbox},${U.kPmix},${U.kMain},${U.kProtoCache},${U.kProtoRing},${U.kProtoPtr},${U.vmHand},${U.cProbes}=${buildLayout.storedDispMask},0,0,0,0,nil,${buildLayout.protoMixSeed};`,
    `local ${U.atSnt}={};`,
    `local ${U.fnCore},${U.fnVm},${U.fnGetG},${U.fnSetG};`,
    `local ${B.bMap},${B.bSlices},${B.bMHash},${B.bM1},${B.bM2},${B.bM3},${B.bBytes},${B.bRawLen},${B.bSbox},${B.bInvSbox},${B.bOuter},${B.bStrSeed};`,
    `local ${B.bHash},${B.bDecoyAcc}=${buildLayout.arxSeed},${buildLayout.arxFallback};`,
    `local ${B.cSt},${B.c1},${B.c2},${B.c3},${B.c4},${B.c5},${B.c6},${B.cI},${B.cJ},${B.p1},${B.p2},${B.p3}=${ST_BUILD_B85};`,
    `while ${B.cSt}~=${ST_DONE} do ${cffDispatchTree}end;`,
    `end)(${seedA},${seedB},...)`,
  ].join('');

  const body = options.minify ? stripSemicolons(rawBody) : rawBody;

  return `${DEFAULT_WATERMARK}\n\n${body}`;
}
