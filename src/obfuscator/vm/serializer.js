import crypto from 'node:crypto';

function encodeCustomBase64(uint8, alphabet, padChar) {
  let out = '';
  const len = uint8.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = uint8[i];
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? uint8[i + 1] : 0;
    const b2 = has2 ? uint8[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += alphabet[(triple >>> 18) & 63];
    out += alphabet[(triple >>> 12) & 63];
    out += has1 ? alphabet[(triple >>> 6) & 63] : padChar;
    out += has2 ? alphabet[triple & 63] : padChar;
  }
  return out;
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

  // Triple integrity checksum binding dispMask, argKey, and lazy string key
  let csum1 = 0;
  let csum2 = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    csum1 = (csum1 + b * ((i % 17) + 1)) % 256;
    csum2 = (csum2 + (b ^ ((i * 7) & 0xff))) % 256;
  }
  buildLayout.storedDispMask = buildLayout.dispMask ^ csum1;
  buildLayout.storedArgKey = buildLayout.argKey ^ csum2;
  buildLayout.storedStrKey = buildLayout.strKey ^ ((csum1 + csum2) & 0xff);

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

  return encodeCustomBase64(encrypted, buildLayout.b64Alphabet, buildLayout.b64Pad);
}
