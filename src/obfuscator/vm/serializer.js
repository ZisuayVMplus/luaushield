import crypto from 'node:crypto';
import { xorshift29 } from './opcodes.js';

// Expected Luau debug.info(cFn, "s") signature for "[C]" (bytes 91, 67, 93 + length 3 << 24)
const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;

function encodeCustomBase85(uint8, alphabet) {
  let out = '';
  const len = uint8.length;
  for (let i = 0; i < len; i += 4) {
    const rem = Math.min(4, len - i);
    const b0 = uint8[i];
    const b1 = rem > 1 ? uint8[i + 1] : 0;
    const b2 = rem > 2 ? uint8[i + 2] : 0;
    const b3 = rem > 3 ? uint8[i + 3] : 0;

    let val = (((b0 * 256 + b1) * 256 + b2) * 256 + b3) >>> 0;
    const d4 = val % 85;
    val = Math.floor(val / 85);
    const d3 = val % 85;
    val = Math.floor(val / 85);
    const d2 = val % 85;
    val = Math.floor(val / 85);
    const d1 = val % 85;
    const d0 = Math.floor(val / 85);

    const digits = [d0, d1, d2, d3, d4];
    const emitCount = rem === 4 ? 5 : rem + 1;
    for (let k = 0; k < emitCount; k++) {
      out += alphabet[digits[k]];
    }
  }
  return out;
}

function applyMacroCompression(b85Str, macroTokens) {
  const tokenSet = new Set(macroTokens);
  const dict = {};
  let cur = b85Str;

  for (const tok of macroTokens) {
    const counts = new Map();
    const lastEnd = new Map();

    for (let i = 0; i <= cur.length - 3; i++) {
      const c0 = cur[i];
      const c1 = cur[i + 1];
      const c2 = cur[i + 2];
      if (tokenSet.has(c0) || tokenSet.has(c1) || tokenSet.has(c2)) continue;

      const sub = c0 + c1 + c2;
      const prev = lastEnd.get(sub);
      if (prev !== undefined && i < prev) continue;
      counts.set(sub, (counts.get(sub) || 0) + 1);
      lastEnd.set(sub, i + 3);
    }

    let bestSub = null;
    let bestCount = 3;
    for (const [sub, cnt] of counts.entries()) {
      if (cnt > bestCount) {
        bestCount = cnt;
        bestSub = sub;
      }
    }

    if (!bestSub) break;
    dict[tok] = bestSub;
    cur = cur.split(bestSub).join(tok);
  }

  return { compressed: cur, dict };
}

function computeArxIntegrityHash(bytes, buildLayout) {
  const {
    arxSeed,
    arxMul,
    arxAdd,
    arxRot1,
    arxShift2,
    arxFinalWord,
    arxFallback,
    hookA,
    hookB,
    hookToken,
  } = buildLayout;

  function mixWord(state, word) {
    let x = (state ^ (word >>> 0)) >>> 0;
    x = (x * arxMul) % 4294967296;
    x = ((x << arxRot1) | (x >>> (32 - arxRot1))) >>> 0;
    return x >>> 0;
  }

  // Stage 1: Rolling 32-bit ARX + FNV-1a pass over bytecode buffer
  let h = arxSeed >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    const mixedByte = (bytes[i] + ((i * 13) & 0xff)) & 0xff;
    h = (h ^ mixedByte) >>> 0;
    h = (h * arxMul) % 4294967296;
    h = (h + arxAdd) % 4294967296;
    h = ((h << arxRot1) | (h >>> (32 - arxRot1))) >>> 0;
  }

  // Stage 2: Finalization + Zero-Value Fallback
  h = (h ^ (h >>> arxShift2)) >>> 0;
  h = (h * arxMul) % 4294967296;
  h = (h ^ arxFinalWord) >>> 0;
  if (h === 0) {
    h = arxFallback >>> 0;
  }

  // Derive runtime mask for ASCII "s" (115) from intermediate hash (no string literal in wrapper)
  const charProbe = crypto.randomInt(65, 120);
  buildLayout.arxSMask = (h & 0xff) ^ 115;
  buildLayout.charProbe = charProbe;

  // Stage 3: Branchless Data-Flow Anti-Tamper Probes
  h = mixWord(h, (hookA ^ hookB) >>> 0);
  h = mixWord(h, charProbe >>> 0);
  h = mixWord(h, C_CLOSURE_SIG);
  h = mixWord(h, C_CLOSURE_SIG);
  h = mixWord(h, C_CLOSURE_SIG);

  return (h ^ hookToken) >>> 0;
}

export function serializeAndEncryptBytecode(mainProto, buildLayout) {
  const bytes = [];
  const { tags, vmBanks, colOff, colSign, profile } = buildLayout;

  // Per-build masks for UNPACK_INST single-instruction self-unpacking
  const unpackMaskA = crypto.randomInt(0x100000, 0x0fffffff);
  const unpackMaskB = crypto.randomInt(0x1000, 0xfffff);
  const unpackMaskC = crypto.randomInt(0x1000, 0xfffff);
  buildLayout.unpackMaskA = unpackMaskA;
  buildLayout.unpackMaskB = unpackMaskB;
  buildLayout.unpackMaskC = unpackMaskC;

  // Per-build rolling accumulator bound to every deserialized prototype's metadata
  const protoMixSeed = crypto.randomInt(0x100000, 0x1fffffff);
  const protoMixMul = 2 * crypto.randomInt(32768, 262140) + 1;
  buildLayout.protoMixSeed = protoMixSeed;
  buildLayout.protoMixMul = protoMixMul;
  let protoMix = protoMixSeed >>> 0;

  function writeByte(b) {
    bytes.push(b & 0xff);
  }

  // Exact 53-bit arithmetic LEB128 (matches Luau readVarUint without 32-bit overflow)
  function writeVarUint(n) {
    let val = Math.floor(n);
    while (val >= 128) {
      writeByte((val % 128) | 0x80);
      val = Math.floor(val / 128);
    }
    writeByte(val);
  }

  function writeVarInt(n) {
    const zigzag = n >= 0 ? n * 2 : (-n) * 2 - 1;
    writeVarUint(zigzag);
  }

  function writeFloat64(num) {
    const buf = Buffer.allocUnsafe(8);
    buf.writeDoubleLE(num, 0);
    for (let i = 0; i < 8; i++) writeByte(buf[i]);
  }

  function writeProto(proto) {
    const protoKey = proto.protoKey;
    const protoVk = (proto.postPrologueVk ?? 0) >>> 0;
    const vk0 = protoVk & 0xff;
    const vk1 = (protoVk >>> 8) & 0xff;
    const vk2 = (protoVk >>> 16) & 0xff;

    for (const field of buildLayout.headerOrder) {
      if (field === 'numParams') writeVarUint(proto.numParams);
      else if (field === 'isVararg') writeByte(proto.isVararg ? 1 : 0);
      else if (field === 'maxReg') writeVarUint(proto.maxReg);
      else if (field === 'protoKey') writeByte(protoKey ^ buildLayout.dispMask);
      else if (field === 'entryVm') writeVarUint(proto.entryVmState ^ buildLayout.dispMask);
    }

    for (const section of buildLayout.sectionOrder) {
      if (section === 'consts') {
        writeVarUint(proto.consts.length);
        for (let ci = 1; ci <= proto.consts.length; ci++) {
          const c = proto.consts[ci - 1];
          if (c.type === 'nil') {
            writeByte(tags.nil);
          } else if (c.type === 'bool') {
            writeByte(c.value ? tags.true : tags.false);
          } else if (c.type === 'num') {
            writeByte(tags.num);
            writeFloat64(c.value);
          } else if (c.type === 'str') {
            writeByte(tags.str);
            writeVarUint(c.bytes.length);
            // vk-bound lazy string stream cipher (cannot be dumped outside real execution)
            const sBase = buildLayout.strKey + protoKey + vk0 + ci * buildLayout.strIdxStep;
            const sStep = buildLayout.strPosStep + vk1;
            for (let j = 0; j < c.bytes.length; j++) {
              const sk = ((sBase + j * sStep) & 0xff) ^ vk2;
              writeByte(c.bytes[j] ^ sk);
            }
          }
        }
      } else if (section === 'code') {
        const codeLen = proto.code.length;
        writeVarUint(codeLen);

        // Pass 1: Map each instruction into its VM bank's permuted 4 columns [c0, c1, c2, c3]
        const colsList = new Array(codeLen);
        for (let idx = 0; idx < codeLen; idx++) {
          const inst = proto.code[idx];
          const bank = vmBanks[inst.vmIdx ?? 0];
          const slotObj = bank.allSlots[inst.slot];
          const perm = inst.isFusedTail && slotObj.perm2 ? slotObj.perm2 : slotObj.perm;

          const phys = [0, 0, 0];
          phys[perm[0]] = inst.a;
          phys[perm[1]] = inst.b;
          phys[perm[2]] = inst.c;

          const cols = [0, 0, 0, 0];
          cols[bank.colPerm[0]] = inst.op;
          cols[bank.colPerm[1]] = phys[0];
          cols[bank.colPerm[2]] = phys[1];
          cols[bank.colPerm[3]] = phys[2];
          colsList[idx] = cols;
        }

        // Pass 1.5: Wrap eligible instructions with UNPACK_INST (single-instruction self-unpack)
        for (let idx = 0; idx < codeLen; idx++) {
          const inst = proto.code[idx];
          if (!inst.canUnpack) continue;

          const bank = vmBanks[inst.vmIdx ?? 0];
          const cols = colsList[idx];
          const origOp = cols[bank.colPerm[0]];
          const origP0 = cols[bank.colPerm[1]];
          const origP1 = cols[bank.colPerm[2]];
          const origP2 = cols[bank.colPerm[3]];

          // Verify strict bit-width safety (8-bit op + 20-bit biased signed operands)
          if (
            origOp < 0 || origOp > 255 ||
            origP0 < -128 || origP0 > 1048000 ||
            origP1 < -128 || origP1 > 1048000 ||
            origP2 < -128 || origP2 > 1048000
          ) {
            continue;
          }

          const packed0 = (((origOp & 0xff) << 20) | ((origP0 + 128) & 0xfffff)) >>> 0;
          const uA = (packed0 ^ (protoVk & 0x0fffffff) ^ unpackMaskA) >>> 0;
          const uB = (((origP1 + 128) & 0xfffff) ^ ((protoVk >>> 4) & 0xfffff) ^ unpackMaskB) >>> 0;
          const uC = (((origP2 + 128) & 0xfffff) ^ ((protoVk >>> 9) & 0xfffff) ^ unpackMaskC) >>> 0;

          const uSlotIdx = bank.pickSlot('UNPACK_INST', false);
          const uSlot = bank.allSlots[uSlotIdx];
          const uPerm = uSlot.perm;
          const uPhys = [0, 0, 0];
          uPhys[uPerm[0]] = uA;
          uPhys[uPerm[1]] = uB;
          uPhys[uPerm[2]] = uC;

          const uCols = [0, 0, 0, 0];
          uCols[bank.colPerm[0]] = uSlot.id;
          uCols[bank.colPerm[1]] = uPhys[0];
          uCols[bank.colPerm[2]] = uPhys[1];
          uCols[bank.colPerm[3]] = uPhys[2];
          colsList[idx] = uCols;
        }

        // Pass 2: Apply per-block self-modifying encryption for every DECRYPT_BLK header
        for (let idx = 0; idx < codeLen; idx++) {
          const inst = proto.code[idx];
          if (inst.opName === 'DECRYPT_BLK' && typeof inst.encryptSeed === 'number') {
            let k = inst.encryptSeed >>> 0;
            const encLen = inst.b;
            for (let step = 1; step <= encLen; step++) {
              k = xorshift29(k);
              const target = colsList[idx + step];
              target[0] += k & 255;
              target[1] -= (k >>> 7) & 255;
              target[2] += (k >>> 14) & 255;
              target[3] -= (k >>> 21) & 255;
            }
          }
        }

        // Pass 3: Serialize all 4 columns symmetrically with static rolling offsets
        for (let idx = 0; idx < codeLen; idx++) {
          const pc = idx + 1;
          const cols = colsList[idx];
          const rOff = (pc * buildLayout.argStep + protoKey) % 127;
          const rOff2 = (rOff * 3) % 97;
          const rOff3 = (rOff * 5) % 89;

          writeVarInt(cols[0] + colOff[0] + colSign[0] * (buildLayout.argKey + rOff));
          writeVarInt(cols[1] + colOff[1] + colSign[1] * (buildLayout.argKey + rOff));
          writeVarInt(cols[2] + colOff[2] + colSign[2] * (buildLayout.argKey + rOff2));
          writeVarInt(cols[3] + colOff[3] + colSign[3] * (buildLayout.argKey + rOff3));
        }
      } else if (section === 'upvalues') {
        writeVarUint(proto.upvalues.length);
        for (const uv of proto.upvalues) {
          writeByte(uv.inStack ? 1 : 0);
          writeVarUint(uv.index);
        }
      } else if (section === 'protos') {
        writeVarUint(proto.protos.length);
        for (const child of proto.protos) {
          writeProto(child);
        }
      }
    }

    // Post-order prototype metadata fold (matches Luau readProto)
    const pTag =
      (protoKey * 65537 + proto.code.length * 257 + proto.maxReg * 17 + proto.numParams) %
      4294967296;
    protoMix = (protoMix ^ pTag) >>> 0;
    protoMix = (protoMix * protoMixMul) % 4294967296;
  }

  writeProto(mainProto);

  // Split key derivation: dispMask/argKey before readProto; strKey/vKey after readProto + protoMix
  const integrityHash = computeArxIntegrityHash(bytes, buildLayout);
  const finalKeyWord = (integrityHash ^ protoMix) >>> 0;

  buildLayout.storedDispMask = buildLayout.dispMask ^ (integrityHash & 0xff);
  buildLayout.storedArgKey = buildLayout.argKey ^ ((integrityHash >>> 8) & 0xff);
  buildLayout.storedStrKey = buildLayout.strKey ^ ((finalKeyWord >>> 16) & 0xff);
  buildLayout.storedVKey = (buildLayout.vKey ^ (finalKeyWord & 0x1fffffff)) >>> 0;

  // Layer 1: Dynamic Fisher-Yates S-Box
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

  // Layer 2: RC4 KSA
  const rc4S = new Uint8Array(256);
  for (let i = 0; i < 256; i++) rc4S[i] = i;
  let rj = 0;
  const rc4Key = buildLayout.rc4Key;
  for (let i = 0; i < 256; i++) {
    rj = (rj + rc4S[i] + rc4Key[i % rc4Key.length]) & 0xff;
    const tmp = rc4S[i];
    rc4S[i] = rc4S[rj];
    rc4S[rj] = tmp;
  }

  // Layer 3: S-Box + RC4 PRGA + CBC byte-chaining
  let ri = 0;
  rj = 0;
  let prev = buildLayout.iv;
  const encrypted = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    ri = (ri + 1) & 0xff;
    rj = (rj + rc4S[ri]) & 0xff;
    const tmp = rc4S[ri];
    rc4S[ri] = rc4S[rj];
    rc4S[rj] = tmp;
    const rk = rc4S[(rc4S[ri] + rc4S[rj]) & 0xff];

    const k2 = (i * buildLayout.stepMul) & 0xff;
    const keyByte = rk ^ buildLayout.xorKey ^ prev ^ k2;
    const cipherByte = sbox[bytes[i]] ^ keyByte;
    encrypted[i] = cipherByte;
    prev = cipherByte;
  }

  const b85 = encodeCustomBase85(encrypted, buildLayout.b85Alphabet);
  if (profile.enableMacroCompress) {
    const { compressed, dict } = applyMacroCompression(b85, buildLayout.macroTokens);
    buildLayout.macroDict = dict;
    return compressed;
  }
  buildLayout.macroDict = {};
  return b85;
}
