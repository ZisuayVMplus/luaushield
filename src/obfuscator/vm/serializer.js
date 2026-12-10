import crypto from 'node:crypto';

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

function computeArxIntegrityHash(bytes, buildLayout) {
  const {
    arxSeed,
    arxMul,
    arxAdd,
    arxRot1,
    arxShift2,
    arxFinalWord,
    arxFallback,
    hookToken,
  } = buildLayout;

  let h = arxSeed >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    const mixedByte = (bytes[i] + ((i * 13) & 0xff)) & 0xff;
    h = (h ^ mixedByte) >>> 0;
    h = (h * arxMul) % 4294967296;
    h = (h + arxAdd) % 4294967296;
    h = ((h << arxRot1) | (h >>> (32 - arxRot1))) >>> 0;
  }

  h = (h ^ (h >>> arxShift2)) >>> 0;
  h = (h * arxMul) % 4294967296;
  h = (h ^ arxFinalWord) >>> 0;
  if (h === 0) {
    h = arxFallback >>> 0;
  }

  return (h ^ hookToken) >>> 0;
}

export function serializeAndEncryptBytecode(mainProto, buildLayout) {
  const bytes = [];
  const { tags, allSlots } = buildLayout;

  function writeByte(b) {
    bytes.push(b & 0xff);
  }

  function writeVarUint(n) {
    let val = n >>> 0;
    while (val >= 0x80) {
      writeByte((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    writeByte(val);
  }

  function writeVarInt(n) {
    const zigzag = (n << 1) ^ (n >> 31);
    writeVarUint(zigzag >>> 0);
  }

  function writeFloat64(num) {
    const buf = Buffer.allocUnsafe(8);
    buf.writeDoubleLE(num, 0);
    for (let i = 0; i < 8; i++) writeByte(buf[i]);
  }

  function writeProto(proto) {
    const protoKey = crypto.randomInt(1, 255);

    for (const field of buildLayout.headerOrder) {
      if (field === 'numParams') writeVarUint(proto.numParams);
      else if (field === 'isVararg') writeByte(proto.isVararg ? 1 : 0);
      else if (field === 'maxReg') writeVarUint(proto.maxReg);
      else if (field === 'protoKey') writeByte(protoKey ^ buildLayout.dispMask);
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
            for (let j = 0; j < c.bytes.length; j++) {
              const sk =
                (buildLayout.strKey +
                  protoKey +
                  ci * buildLayout.strIdxStep +
                  j * buildLayout.strPosStep) &
                0xff;
              writeByte(c.bytes[j] ^ sk);
            }
          }
        }
      } else if (section === 'code') {
        writeVarUint(proto.code.length);
        for (let idx = 0; idx < proto.code.length; idx++) {
          const pc = idx + 1;
          const inst = proto.code[idx];
          const opMask =
            (buildLayout.dispMask + protoKey + ((pc * buildLayout.opStep) & 0xff)) & 0xff;
          writeByte(inst.op ^ opMask);

          // Per-slot operand lane permutation (A/B/C scrambled uniquely per opcode slot)
          const perm = allSlots[inst.slot].perm;
          const phys = [0, 0, 0];
          phys[perm[0]] = inst.a;
          phys[perm[1]] = inst.b;
          phys[perm[2]] = inst.c;

          const rOff = (pc * buildLayout.argStep + protoKey) % 127;
          writeVarInt(phys[0] + buildLayout.aOff + buildLayout.argKey + rOff);
          writeVarInt(phys[1] + buildLayout.bOff - buildLayout.argKey - rOff);
          writeVarInt(phys[2] + buildLayout.cOff + buildLayout.argKey + ((rOff * 3) % 97));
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
  }

  writeProto(mainProto);

  // 32-bit ARX + FNV-1a Integrity Mixer binding dispMask, argKey, and lazy string key
  const integrityHash = computeArxIntegrityHash(bytes, buildLayout);
  const h0 = integrityHash & 0xff;
  const h1 = (integrityHash >>> 8) & 0xff;
  const h2 = (integrityHash >>> 16) & 0xff;

  buildLayout.storedDispMask = buildLayout.dispMask ^ h0;
  buildLayout.storedArgKey = buildLayout.argKey ^ h1;
  buildLayout.storedStrKey = buildLayout.strKey ^ h2;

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

  return encodeCustomBase85(encrypted, buildLayout.b85Alphabet);
}
