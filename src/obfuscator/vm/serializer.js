import crypto from 'node:crypto';
import {
  B85_BASE_ALPHABET,
  C_CLOSURE_SIG,
  C_PROBE_COUNT,
  computeFetchDeltas,
  rotl32,
  stepStreamCipher,
} from './opcodes.js';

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
    int(min, max) {
      if (max <= min) return min;
      return min + (nextU32() % (max - min));
    },
  };
}

function luaMod65536(n) {
  const m = n % 65536;
  return m < 0 ? m + 65536 : m;
}

function assertSafeProduct(label, a, b) {
  const product = a * b;
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || !Number.isSafeInteger(product)) {
    throw new RangeError(`${label} exceeds IEEE-754 safe integer precision`);
  }
  return product;
}

/**
 * LSB-first Base85 encoder (4 bytes -> 5 chars, tail rem bytes -> rem + 1 chars).
 * Decodes directly via buffer.writeu32 in Luau with zero escape sequences.
 */
export function encodeBase85(buf, alphabet = B85_BASE_ALPHABET, start = 0, end = buf.length) {
  const len = end - start;
  if (len <= 0) return '';
  const full = Math.floor(len / 4);
  const rem = len - full * 4;
  const out = new Array(full * 5 + (rem > 0 ? rem + 1 : 0));
  let o = 0;
  let i = start;
  const fullEnd = start + full * 4;

  while (i < fullEnd) {
    let v =
      (buf[i] |
        (buf[i + 1] << 8) |
        (buf[i + 2] << 16) |
        (buf[i + 3] << 24)) >>>
      0;
    i += 4;
    out[o++] = alphabet[v % 85];
    v = Math.floor(v / 85);
    out[o++] = alphabet[v % 85];
    v = Math.floor(v / 85);
    out[o++] = alphabet[v % 85];
    v = Math.floor(v / 85);
    out[o++] = alphabet[v % 85];
    v = Math.floor(v / 85);
    out[o++] = alphabet[v];
  }

  if (rem > 0) {
    let v = 0;
    let shift = 0;
    for (let k = 0; k < rem; k++) {
      v += buf[i + k] * (1 << shift);
      shift += 8;
    }
    const chars = rem + 1;
    for (let k = 0; k < chars; k++) {
      out[o++] = alphabet[v % 85];
      v = Math.floor(v / 85);
    }
  }

  return out.join('');
}

class ByteWriter {
  constructor(initialCap = 256) {
    this.buf = Buffer.allocUnsafe(initialCap);
    this.len = 0;
  }

  ensure(extra) {
    const need = this.len + extra;
    if (need <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < need) cap *= 2;
    const next = Buffer.allocUnsafe(cap);
    this.buf.copy(next, 0, 0, this.len);
    this.buf = next;
  }

  writeByte(b) {
    this.ensure(1);
    this.buf[this.len++] = b & 0xff;
  }

  writeBuffer(srcBuf, srcLen = srcBuf.length) {
    if (srcLen <= 0) return;
    this.ensure(srcLen);
    srcBuf.copy(this.buf, this.len, 0, srcLen);
    this.len += srcLen;
  }

  writeVarUint(n) {
    this.ensure(8);
    let val = Math.floor(n);
    while (val >= 128) {
      this.buf[this.len++] = (val % 128) | 0x80;
      val = Math.floor(val / 128);
    }
    this.buf[this.len++] = val;
  }

  writeVarInt(n) {
    const zigzag = n >= 0 ? n * 2 : -n * 2 - 1;
    this.writeVarUint(zigzag);
  }

  toBuffer() {
    return this.buf.subarray(0, this.len);
  }
}

/**
 * Computes full ARX integrity hash + intermediate checkpoints for data-dependent CFF transitions.
 * Includes 41-function multi-flag ("slaf") C-closure probe + stride-4 ARX + C-boundary metamethod & behavioral traps.
 */
function computeArxIntegrityHash(bytes, buildLayout, rng) {
  const {
    arxSeed,
    arxMul,
    arxAdd,
    arxRot1,
    arxShift2,
    arxFinalWord,
    arxFallback,
    arxByteStep,
    hookA,
    hookB,
    hookToken,
  } = buildLayout;

  function mixWord(state, word) {
    let x = (state ^ (word >>> 0)) >>> 0;
    x = (x * arxMul) % 4294967296;
    return rotl32(x, arxRot1);
  }

  let h = arxSeed >>> 0;
  const alignedLen = bytes.length - (bytes.length % 4);
  for (let i = 0; i < alignedLen; i += 4) {
    const word = (bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24)) >>> 0;
    const mixedWord = (word + ((i * arxByteStep) % 4294967296)) % 4294967296;
    h = (h ^ mixedWord) >>> 0;
    h = (h * arxMul) % 4294967296;
    h = (h + arxAdd) % 4294967296;
    h = rotl32(h, arxRot1);
  }
  for (let i = alignedLen; i < bytes.length; i++) {
    const mixedByte = (bytes[i] + ((i * arxByteStep) & 0xff)) & 0xff;
    h = (h ^ mixedByte) >>> 0;
    h = (h * arxMul) % 4294967296;
    h = (h + arxAdd) % 4294967296;
    h = rotl32(h, arxRot1);
  }

  buildLayout.arxLoopHash = h;

  h = (h ^ (h >>> arxShift2)) >>> 0;
  h = (h * arxMul) % 4294967296;
  h = (h ^ arxFinalWord) >>> 0;
  if (h === 0) {
    h = arxFallback >>> 0;
  }

  // Dynamically masks "slaf" (115, 108, 97, 102) from 4 bytes of ARX state
  const charProbe = rng.int(65, 120);
  buildLayout.arxFlagMasks = [
    (h & 0xff) ^ 115,
    ((h >>> 8) & 0xff) ^ 108,
    ((h >>> 16) & 0xff) ^ 97,
    ((h >>> 24) & 0xff) ^ 102,
  ];
  buildLayout.charProbe = charProbe;

  h = mixWord(h, (hookA ^ hookB) >>> 0);
  h = mixWord(h, charProbe >>> 0);
  buildLayout.arxFinHash = h;

  // Full C-API probe (synced via C_PROBE_COUNT; includes buffer.readu32 and rawequal)
  for (let i = 0; i < C_PROBE_COUNT; i++) {
    h = mixWord(h, C_CLOSURE_SIG);
  }

  // Behavioral + C-boundary metamethod stack-frame verification token
  const behavToken = rng.int(0x100000, 0x7fffffff);
  buildLayout.behavToken = behavToken;
  h = mixWord(h, behavToken >>> 0);

  const finalH = (h ^ hookToken) >>> 0;
  buildLayout.integrityHash = finalH;
  return finalH;
}

export function serializeAndEncryptBytecode(mainProto, buildLayout) {
  const rng = createFastRng();
  const {
    tags,
    vmBanks,
    colOff,
    colSign,
    strCipher,
    blobCipher,
    outerCipher,
  } = buildLayout;

  const rMod1 = 2 * rng.int(37, 98) + 1;
  const rMod2 = 2 * rng.int(27, 74) + 1;
  const rMod3 = 2 * rng.int(23, 68) + 1;
  const rMul2 = 2 * rng.int(1, 4) + 1;
  const rMul3 = 2 * rng.int(2, 6) + 1;

  const pTagM1 = 2 * rng.int(16384, 65530) + 1;
  const pTagM2 = 2 * rng.int(100, 500) + 1;
  const pTagM3 = 2 * rng.int(7, 61) + 1;
  const pTagM4 = 2 * rng.int(11, 97) + 1;
  const pTagStepMul = 2 * rng.int(16384, 262140) + 1;
  assertSafeProduct('pTag accumulator', 0xffffffff, pTagStepMul);

  buildLayout.rMod1 = rMod1;
  buildLayout.rMod2 = rMod2;
  buildLayout.rMod3 = rMod3;
  buildLayout.rMul2 = rMul2;
  buildLayout.rMul3 = rMul3;
  buildLayout.pTagM1 = pTagM1;
  buildLayout.pTagM2 = pTagM2;
  buildLayout.pTagM3 = pTagM3;
  buildLayout.pTagM4 = pTagM4;
  buildLayout.pTagStepMul = pTagStepMul;

  const strSboxSeed = rng.int(0x100000, 0x7fffffff);
  const strSbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) strSbox[i] = i;
  let ss = strSboxSeed >>> 0;
  for (let i = 255; i >= 1; i--) {
    ss = (ss * buildLayout.strSboxMul + buildLayout.strSboxInc) % 4294967296;
    const j = ss % (i + 1);
    const tmp = strSbox[i];
    strSbox[i] = strSbox[j];
    strSbox[j] = tmp;
  }
  buildLayout.strSboxSeed = strSboxSeed;
  buildLayout.strSboxSha256 = crypto.createHash('sha256').update(strSbox).digest('hex');

  const protoMixSeed = rng.int(0x100000, 0x1fffffff);
  const protoMixMul = 2 * rng.int(32768, 262140) + 1;
  assertSafeProduct('prototype mix accumulator', 0xffffffff, protoMixMul);
  buildLayout.protoMixSeed = protoMixSeed;
  buildLayout.protoMixMul = protoMixMul;
  let protoMix = protoMixSeed >>> 0;

  const f64Scratch = Buffer.allocUnsafe(8);

  function encryptChildBlobInPlace(childBuf, parentVk1, blobSalt) {
    let k = ((buildLayout.vKey ^ buildLayout.vKey2 ^ parentVk1 ^ blobSalt) & 0x1fffffff) >>> 0;
    if (k === 0) k = blobCipher.fallback;
    let prev = (blobSalt ^ (parentVk1 & 0xff) ^ (buildLayout.vKey & 0xff)) & 0xff;
    for (let j = 0; j < childBuf.length; j++) {
      k = stepStreamCipher(k, blobCipher);
      const ks = ((k & 0xff) ^ ((k >>> blobCipher.keyShift) & 0xff) ^ prev) & 0xff;
      const enc = strSbox[childBuf[j]] ^ ks;
      childBuf[j] = enc;
      prev = enc;
    }
  }

  /**
   * Encrypts a string or float64 constant into Vault with 4-mode scrambling & oneShot flag.
   * packedLen = len * 16 + mode * 4 + (oneShot ? 2 : 0) + (isNum ? 1 : 0).
   */
  function encodeVaultEntry(vault, rawBytes, isNum, oneShot, ci, protoKey, protoVk) {
    const padBefore = rng.int(1, 5);
    for (let z = 0; z < padBefore; z++) vault.writeByte(rng.int(0, 256));

    const off = vault.len;
    const len = rawBytes.length;
    const logicalMode = len > 1 ? rng.int(0, 4) : 0;
    const mode = buildLayout.constModeOrder[logicalMode];
    const mid = Math.floor(len / 2);
    const salt = rng.int(1000, 0xfffff);

    assertSafeProduct('constant key schedule', protoKey, strCipher.pkMul);
    const baseSeed =
      (buildLayout.strKey + protoKey * strCipher.pkMul + ci * buildLayout.strIdxStep) %
      536870912;
    let k = ((baseSeed ^ protoVk ^ salt) & 0x1fffffff) >>> 0;
    if (k === 0) k = strCipher.fallback;
    let prev = (salt ^ protoKey ^ (protoVk & 0xff)) & 0xff;

    vault.ensure(len + 4);
    for (let j = 0; j < len; j++) {
      let srcIdx;
      if (mode === 0) srcIdx = j;
      else if (mode === 1) srcIdx = len - 1 - j;
      else if (mode === 2) srcIdx = (j + mid) % len;
      else srcIdx = (len - 1 - j + mid) % len;

      k = stepStreamCipher(k, strCipher);
      const ks = ((k & 0xff) ^ ((k >>> strCipher.keyShift) & 0xff) ^ prev) & 0xff;
      const enc = strSbox[rawBytes[srcIdx]] ^ ks;
      vault.buf[vault.len++] = enc;
      prev = enc;
    }

    const padAfter = rng.int(1, 4);
    for (let z = 0; z < padAfter; z++) vault.writeByte(rng.int(0, 256));

    const packedLen = len * 16 + mode * 4 + (oneShot ? 2 : 0) + (isNum ? 1 : 0);
    return { off, packedLen, salt };
  }

  function serializeProtoToBuffer(proto, isRoot) {
    const w = new ByteWriter(Math.max(256, proto.code.length * 10 + proto.consts.length * 16));
    const protoKey = proto.protoKey;
    const protoVk = (proto.postPrologueVk ?? 0) >>> 0;
    const jtList = proto.jt || [];
    const codeLen = proto.code.length;

    // 1. Precompute encrypted Vault buffer & constant records
    const vault = new ByteWriter(Math.max(64, proto.consts.length * 16));
    const leadNoise = rng.int(2, 6);
    for (let z = 0; z < leadNoise; z++) vault.writeByte(rng.int(0, 256));

    const constRecords = new Array(proto.consts.length);
    for (let ci = 1; ci <= proto.consts.length; ci++) {
      const c = proto.consts[ci - 1];
      if (c.type === 'nil') {
        constRecords[ci - 1] = { tag: tags.nil };
      } else if (c.type === 'bool') {
        constRecords[ci - 1] = { tag: c.value ? tags.true : tags.false };
      } else if (c.type === 'num') {
        f64Scratch.writeDoubleLE(c.value, 0);
        const rec = encodeVaultEntry(vault, f64Scratch, true, true, ci, protoKey, protoVk);
        constRecords[ci - 1] = { tag: tags.num, ...rec };
      } else if (c.type === 'str') {
        const rec = encodeVaultEntry(vault, c.bytes, false, Boolean(c.oneShot), ci, protoKey, protoVk);
        constRecords[ci - 1] = { tag: tags.str, ...rec };
      }
    }
    const vaultBuf = vault.toBuffer();

    // 2. Precompute encrypted JT words using each source VM bank's independent jtMask & jtStep
    const jtWords = new Uint32Array(jtList.length);
    for (let idx = 0; idx < jtList.length; idx++) {
      const entry = jtList[idx];
      const srcBank = vmBanks[entry.srcVmIdx ?? 0];
      const jtIdx = idx + 1;
      const packed = (((entry.stateId & 0x3ff) << 20) | (entry.targetPc & 0xfffff)) >>> 0;
      const stepWord = (jtIdx * srcBank.jtStep) % 1073741824;
      const mask = ((protoVk ^ entry.targetVk2 ^ srcBank.jtMask ^ stepWord) & 0x3fffffff) >>> 0;
      jtWords[idx] = (packed ^ mask) >>> 0;
    }

    // 3. Precompute encrypted child prototype blobs so child headers & blobs fold into parent pTag
    const childRecords = proto.protos.map((child) => {
      const blobSalt = rng.int(1000, 0xfffff);
      const childBuf = serializeProtoToBuffer(child, false);
      encryptChildBlobInPlace(childBuf, protoVk, blobSalt);
      return { upvalues: child.upvalues, blobSalt, childBuf };
    });

    // 4. Precompute 4-column bytecode matrix
    const colsFlat = new Float64Array(codeLen * 4);
    const phys = [0, 0, 0];

    // Pass 1: Non-linear 16-bit wire opcode + permuted operands
    for (let idx = 0; idx < codeLen; idx++) {
      const inst = proto.code[idx];
      const bank = vmBanks[inst.vmIdx ?? 0];
      const slotObj = bank.allSlots[inst.slot];
      const perm = inst.isFusedTail && slotObj.perm2 ? slotObj.perm2 : slotObj.perm;

      phys[perm[0]] = inst.a;
      phys[perm[1]] = inst.b;
      phys[perm[2]] = inst.c;

      const base = idx * 4;
      colsFlat[base + bank.colPerm[0]] = inst.op;
      colsFlat[base + bank.colPerm[1]] = phys[0];
      colsFlat[base + bank.colPerm[2]] = phys[1];
      colsFlat[base + bank.colPerm[3]] = phys[2];
    }

    // Pass 1.5: Wrap eligible instructions with full 32-bit dynamic key UNPACK_INST (zero top-3-bit leak!)
    for (let idx = 0; idx < codeLen; idx++) {
      const inst = proto.code[idx];
      if (!inst.canUnpack) continue;

      const bank = vmBanks[inst.vmIdx ?? 0];
      const base = idx * 4;
      const origWireOp = colsFlat[base + bank.colPerm[0]];
      const origP0 = colsFlat[base + bank.colPerm[1]];
      const origP1 = colsFlat[base + bank.colPerm[2]];
      const origP2 = colsFlat[base + bank.colPerm[3]];

      if (
        origWireOp < 0 || origWireOp > 65535 ||
        origP0 < -128 || origP0 > 64500 ||
        origP1 < -128 || origP1 > 1047000 ||
        origP2 < -128 || origP2 > 1047000
      ) {
        continue;
      }

      const blkVk2 = (inst.blockVk2 ?? 0) >>> 0;
      const dynKey32 = ((protoVk ^ blkVk2 ^ rotl32(blkVk2, bank.unpackRot)) >>> 0);
      const packed0 =
        (((origWireOp & 0xffff) << 16) | ((origP0 + bank.unpackBias) & 0xffff)) >>> 0;
      const uA = (packed0 ^ dynKey32 ^ bank.unpackMaskA) >>> 0;
      const uB =
        (((origP1 + bank.unpackBias) & 0xfffff) ^
          ((dynKey32 >>> bank.unpackShiftB) & 0xfffff) ^
          bank.unpackMaskB) >>>
        0;
      const uC =
        (((origP2 + bank.unpackBias) & 0xfffff) ^
          ((dynKey32 >>> bank.unpackShiftC) & 0xfffff) ^
          bank.unpackMaskC) >>>
        0;

      const uList = bank.opAliases.UNPACK_INST;
      const uSlotIdx = uList.length === 1 ? uList[0] : uList[rng.int(0, uList.length)];
      const uSlot = bank.allSlots[uSlotIdx];
      const uPerm = uSlot.perm;

      phys[uPerm[0]] = uA;
      phys[uPerm[1]] = uB;
      phys[uPerm[2]] = uC;

      colsFlat[base + bank.colPerm[0]] = uSlot.wireId;
      colsFlat[base + bank.colPerm[1]] = phys[0];
      colsFlat[base + bank.colPerm[2]] = phys[1];
      colsFlat[base + bank.colPerm[3]] = phys[2];
    }

    // Pass 1.75: Per-bank, per-block dynamic fetch masking
    for (let idx = 0; idx < codeLen; idx++) {
      const inst = proto.code[idx];
      const bank = vmBanks[inst.vmIdx ?? 0];
      const d = computeFetchDeltas(inst.blockVk2 ?? 0, bank.fetchCfg);
      const base = idx * 4;

      colsFlat[base + bank.colPerm[0]] += bank.fetchSign[0] * d[0];
      colsFlat[base + bank.colPerm[1]] += bank.fetchSign[1] * d[bank.fetchDeltaPerm[0]];
      colsFlat[base + bank.colPerm[2]] += bank.fetchSign[2] * d[bank.fetchDeltaPerm[1]];
      colsFlat[base + bank.colPerm[3]] += bank.fetchSign[3] * d[bank.fetchDeltaPerm[2]];
    }

    // Pass 2: Full physical-span on-the-fly per-bank block encryption (encrypts BOTH Head & FUSED_TAIL)
    for (let idx = 0; idx < codeLen; idx++) {
      const inst = proto.code[idx];
      if (inst.opName === 'DECRYPT_BLK' && typeof inst.encryptSeed === 'number') {
        const bank = vmBanks[inst.vmIdx ?? 0];
        let k = inst.encryptSeed >>> 0;
        const physSpan = inst.encryptPhysSpan ?? inst.b;
        for (let step = 1; step <= physSpan; step++) {
          if (idx + step >= codeLen) break;
          k = stepStreamCipher(k, bank.blkCipher);
          const tBase = (idx + step) * 4;
          colsFlat[tBase] += bank.blkSigns[0] * ((k >>> bank.blkShifts[0]) & 255);
          colsFlat[tBase + 1] += bank.blkSigns[1] * ((k >>> bank.blkShifts[1]) & 255);
          colsFlat[tBase + 2] += bank.blkSigns[2] * ((k >>> bank.blkShifts[2]) & 255);
          colsFlat[tBase + 3] += bank.blkSigns[3] * ((k >>> bank.blkShifts[3]) & 255);
        }
      }
    }

    // 5. 100% Full-Coverage Rolling Content Checksum (zero strided sampling):
    // Hashes 100% of c0..c3, 100% of JT, 100% of constant metadata/primitives, 100% of SB bytes, and 100% of child headers/blobs
    let pTag =
      (protoKey * pTagM1 +
        codeLen * pTagM2 +
        proto.maxReg * pTagM3 +
        proto.numParams +
        jtWords.length * pTagM4) %
      4294967296;

    for (let i = 0; i < codeLen; i++) {
      const b = i * 4;
      const w4 =
        luaMod65536(colsFlat[b]) +
        luaMod65536(colsFlat[b + 1]) * 3 +
        luaMod65536(colsFlat[b + 2]) * 5 +
        luaMod65536(colsFlat[b + 3]) * 7;
      pTag = (pTag * pTagStepMul + w4) % 4294967296;
    }

    for (let i = 0; i < jtWords.length; i++) {
      pTag = (pTag * pTagStepMul + (jtWords[i] % 65536)) % 4294967296;
    }

    for (let i = 0; i < constRecords.length; i++) {
      const rec = constRecords[i];
      if (rec.tag === tags.str || rec.tag === tags.num) {
        const cm =
          (rec.off % 65536) +
          (rec.packedLen % 65536) * 3 +
          (rec.salt % 65536) * 5 +
          rec.tag;
        pTag = (pTag * pTagStepMul + cm) % 4294967296;
      } else {
        pTag = (pTag * pTagStepMul + rec.tag) % 4294967296;
      }
    }

    for (let i = 0; i < vaultBuf.length; i++) {
      pTag = (pTag * pTagStepMul + vaultBuf[i]) % 4294967296;
    }

    for (let i = 0; i < childRecords.length; i++) {
      const cr = childRecords[i];
      pTag =
        (pTag * pTagStepMul +
          (cr.blobSalt % 65536) +
          (cr.childBuf.length % 65536) * 3 +
          cr.upvalues.length * 7) %
        4294967296;
      for (let j = 0; j < cr.childBuf.length; j++) {
        pTag = (pTag * pTagStepMul + cr.childBuf[j]) % 4294967296;
      }
    }

    const childRegMask = isRoot ? 0 : pTag & 0xff;
    const childVmMask = isRoot ? 0 : (pTag >>> 8) & 0x3ff;
    const vkBindStored = ((proto.vkSalt ?? 0) ^ (pTag & 0x1fffffff)) >>> 0;

    // 6. Write header
    for (const field of buildLayout.headerOrder) {
      if (field === 'numParams') w.writeVarUint(proto.numParams);
      else if (field === 'isVararg') w.writeByte(proto.isVararg ? 1 : 0);
      else if (field === 'maxReg') w.writeVarUint(proto.maxReg);
      else if (field === 'regBase') {
        w.writeVarUint((proto.regBase ?? 1) ^ buildLayout.dispMask ^ childRegMask);
      } else if (field === 'protoKey') w.writeByte(protoKey ^ buildLayout.dispMask);
      else if (field === 'entryVm') {
        w.writeVarUint(proto.entryVmState ^ buildLayout.dispMask ^ childVmMask);
      } else if (field === 'vkBind') {
        w.writeVarUint(vkBindStored);
      }
    }

    // 7. Write sections in randomized order
    for (const section of buildLayout.sectionOrder) {
      if (section === 'consts') {
        w.writeVarUint(constRecords.length);
        for (let i = 0; i < constRecords.length; i++) {
          const rec = constRecords[i];
          w.writeByte(rec.tag);
          if (rec.tag === tags.str || rec.tag === tags.num) {
            w.writeVarUint(rec.off);
            w.writeVarUint(rec.packedLen);
            w.writeVarUint(rec.salt);
          }
        }
        w.writeVarUint(vaultBuf.length);
        w.writeBuffer(vaultBuf);
      } else if (section === 'jt') {
        w.writeVarUint(jtWords.length);
        for (let idx = 0; idx < jtWords.length; idx++) {
          w.writeVarUint(jtWords[idx]);
        }
      } else if (section === 'code') {
        w.writeVarUint(codeLen);
        for (let idx = 0; idx < codeLen; idx++) {
          const pc = idx + 1;
          const base = idx * 4;
          const rOff = (pc * buildLayout.argStep + protoKey) % rMod1;
          const rOff2 = (rOff * rMul2) % rMod2;
          const rOff3 = (rOff * rMul3) % rMod3;

          w.writeVarInt(colsFlat[base] + colOff[0] + colSign[0] * (buildLayout.argKey + rOff));
          w.writeVarInt(colsFlat[base + 1] + colOff[1] + colSign[1] * (buildLayout.argKey + rOff));
          w.writeVarInt(colsFlat[base + 2] + colOff[2] + colSign[2] * (buildLayout.argKey + rOff2));
          w.writeVarInt(colsFlat[base + 3] + colOff[3] + colSign[3] * (buildLayout.argKey + rOff3));
        }
      } else if (section === 'upvalues') {
        w.writeVarUint(proto.upvalues.length);
        for (const uv of proto.upvalues) {
          w.writeByte(uv.inStack ? 1 : 0);
          w.writeVarUint(uv.index);
        }
      } else if (section === 'protos') {
        w.writeVarUint(childRecords.length);
        for (let i = 0; i < childRecords.length; i++) {
          const cr = childRecords[i];
          w.writeVarUint(cr.upvalues.length);
          for (const uv of cr.upvalues) {
            w.writeByte(uv.inStack ? 1 : 0);
            w.writeVarUint(uv.index);
          }
          w.writeVarUint(cr.blobSalt);
          w.writeVarUint(cr.childBuf.length);
          w.writeBuffer(cr.childBuf);
        }
      }
    }

    if (isRoot) {
      protoMix = (protoMix ^ pTag) >>> 0;
      protoMix = (protoMix * protoMixMul) % 4294967296;
    }

    return w.toBuffer();
  }

  const bytes = serializeProtoToBuffer(mainProto, true);
  buildLayout.protoMix = protoMix;

  assertSafeProduct('final key schedule', 0xffffffff, buildLayout.arxMul);
  const integrityHash = computeArxIntegrityHash(bytes, buildLayout, rng);
  const finalKeyWord = (integrityHash ^ protoMix) >>> 0;
  const finalKeyWord2 =
    (((finalKeyWord * buildLayout.arxMul) % 4294967296) + buildLayout.arxAdd) % 4294967296;

  buildLayout.storedDispMask = buildLayout.dispMask ^ (integrityHash & 0xff);
  buildLayout.storedArgKey = buildLayout.argKey ^ ((integrityHash >>> 8) & 0xff);
  buildLayout.storedStrKey = buildLayout.strKey ^ ((finalKeyWord >>> 16) & 0xff);
  buildLayout.storedVKey = (buildLayout.vKey ^ (finalKeyWord & 0x1fffffff)) >>> 0;
  buildLayout.storedVKey2 = (buildLayout.vKey2 ^ (finalKeyWord2 & 0x1fffffff)) >>> 0;
  buildLayout.storedStrSboxSeed = (strSboxSeed ^ finalKeyWord2) >>> 0;

  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) sbox[i] = i;
  let s = buildLayout.sboxSeed;
  for (let i = 255; i >= 1; i--) {
    s = (s * buildLayout.sboxMul + buildLayout.sboxInc) % 4294967296;
    const j = s % (i + 1);
    const tmp = sbox[i];
    sbox[i] = sbox[j];
    sbox[j] = tmp;
  }
  buildLayout.outerSboxSha256 = crypto.createHash('sha256').update(sbox).digest('hex');

  let oa = outerCipher.seeds[0] >>> 0;
  let ob = outerCipher.seeds[1] >>> 0;
  let oc = outerCipher.seeds[2] >>> 0;
  let od = outerCipher.seeds[3] >>> 0;
  const { mul: oMul, add: oAdd, rot1: oRot1, rot2: oRot2, shiftK: oShiftK } = outerCipher;

  let prev = buildLayout.iv;
  for (let i = 0; i < bytes.length; i++) {
    oa = (oa + ob) % 4294967296;
    od = rotl32((od ^ oa) >>> 0, oRot1);
    oc = (oc + od) % 4294967296;
    ob = rotl32((ob ^ oc) >>> 0, oRot2);
    oa = (((((oa ^ ob) >>> 0) * oMul) % 4294967296) + oAdd) % 4294967296;
    const rk = (oa ^ (oc >>> oShiftK) ^ od) & 255;

    const k2 = (i * buildLayout.stepMul) & 255;
    const keyByte = rk ^ buildLayout.xorKey ^ prev ^ k2;
    const cipherByte = sbox[bytes[i]] ^ keyByte;
    bytes[i] = cipherByte;
    prev = cipherByte;
  }

  buildLayout.cipherTailByte = bytes.length > 0 ? bytes[bytes.length - 1] : 0;
  buildLayout.macroDict = {};
  return bytes.toString('latin1');
}
