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
  const { tags } = buildLayout;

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
    // Shuffled header fields per build
    for (const field of buildLayout.headerOrder) {
      if (field === 'numParams') writeVarUint(proto.numParams);
      else if (field === 'isVararg') writeByte(proto.isVararg ? 1 : 0);
      else if (field === 'maxReg') writeVarUint(proto.maxReg);
    }

    // Shuffled sections per build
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
              const sk = (buildLayout.strKey + ci * buildLayout.strIdxStep + j * buildLayout.strPosStep) & 0xff;
              writeByte(c.bytes[j] ^ sk);
            }
          }
        }
      } else if (section === 'code') {
        writeVarUint(proto.code.length);
        for (let idx = 0; idx < proto.code.length; idx++) {
          const pc = idx + 1;
          const inst = proto.code[idx];
          const opMask = (buildLayout.dispMask + ((pc * buildLayout.opStep) & 0xff)) & 0xff;
          writeByte(inst.op ^ opMask);
          const rOff = (pc * buildLayout.argStep) % 127;
          writeVarInt(inst.a + buildLayout.aOff + rOff);
          writeVarInt(inst.b + buildLayout.bOff - rOff);
          writeVarInt(inst.c + buildLayout.cOff + ((rOff * 3) % 97));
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

  // Compute integrity checksum over plaintext bytecode & couple it to dispMask
  let csum = 0;
  for (let i = 0; i < bytes.length; i++) {
    csum = (csum + bytes[i] * ((i % 17) + 1)) % 256;
  }
  buildLayout.storedDispMask = buildLayout.dispMask ^ csum;

  // Build dynamic Fisher-Yates S-Box (exact 53-bit integer arithmetic)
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

  // Layer 2: S-Box substitution + LCG stream + CBC byte-chaining
  let state = buildLayout.streamSeed;
  let prev = buildLayout.iv;
  const encrypted = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    state = (state * buildLayout.streamMul + buildLayout.streamInc) % 4294967296;
    const k1 = Math.floor(state / 65536) & 0xff;
    const k2 = (i * buildLayout.stepMul) & 0xff;
    const keyByte = k1 ^ buildLayout.xorKey ^ prev ^ k2;
    const cipherByte = sbox[bytes[i]] ^ keyByte;
    encrypted[i] = cipherByte;
    prev = cipherByte;
  }

  return encodeCustomBase64(encrypted, buildLayout.b64Alphabet, buildLayout.b64Pad);
}
