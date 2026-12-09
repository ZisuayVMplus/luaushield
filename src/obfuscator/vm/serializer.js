export function serializeAndEncryptBytecode(mainProto, buildLayout) {
  const bytes = [];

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
    // ZigZag encoding for signed integers (handles -1 for MULTIRES cleanly)
    const zigzag = (n << 1) ^ (n >> 31);
    writeVarUint(zigzag >>> 0);
  }

  function writeFloat64(num) {
    const buf = Buffer.allocUnsafe(8);
    buf.writeDoubleLE(num, 0);
    for (let i = 0; i < 8; i++) writeByte(buf[i]);
  }

  function writeProto(proto) {
    writeVarUint(proto.numParams);
    writeByte(proto.isVararg ? 1 : 0);
    writeVarUint(proto.maxReg);

    // Constants
    writeVarUint(proto.consts.length);
    for (const c of proto.consts) {
      if (c.type === 'nil') {
        writeByte(0);
      } else if (c.type === 'bool') {
        writeByte(c.value ? 1 : 2);
      } else if (c.type === 'num') {
        writeByte(3);
        writeFloat64(c.value);
      } else if (c.type === 'str') {
        writeByte(4);
        writeVarUint(c.bytes.length);
        for (const b of c.bytes) writeByte(b);
      }
    }

    // Instructions
    writeVarUint(proto.code.length);
    for (const inst of proto.code) {
      writeByte(inst.op ^ buildLayout.dispatchMask);
      writeVarInt(inst.a);
      writeVarInt(inst.b);
      writeVarInt(inst.c);
    }

    // Upvalue descriptors
    writeVarUint(proto.upvalues.length);
    for (const uv of proto.upvalues) {
      writeByte(uv.inStack ? 1 : 0);
      writeVarUint(uv.index);
    }

    // Child protos
    writeVarUint(proto.protos.length);
    for (const child of proto.protos) {
      writeProto(child);
    }
  }

  writeProto(mainProto);

  // Rolling LCG + XOR stream encryption
  let state = buildLayout.seed >>> 0;
  const encrypted = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const keyByte = ((state >>> 16) ^ buildLayout.xorKey ^ (i & 0xff)) & 0xff;
    encrypted[i] = bytes[i] ^ keyByte;
  }

  return Buffer.from(encrypted).toString('base64');
}
