import crypto from 'node:crypto';

export const BUILTIN_GLOBAL_OPS = Object.freeze({
  game: 'LOAD_GAME',
  workspace: 'LOAD_WS',
  Instance: 'LOAD_INST',
  Vector3: 'LOAD_V3',
  CFrame: 'LOAD_CF',
  Enum: 'LOAD_ENUM',
  task: 'LOAD_TASK',
  math: 'LOAD_MATH',
  bit32: 'LOAD_BIT32',
  table: 'LOAD_TBL',
});

export const SUPER_OP_NAMES = Object.freeze([
  'FUSE_LOADK2',
  'FUSE_MOVE2',
  'FUSE_GETF2',
  'FUSE_GETGF_GETF',
  'FUSE_SETFK2',
  'FUSE_GETF_SETF',
  'FUSE_GETF_SELF',
  'FUSE_NEWT_SETFK',
  'FUSE_LOADN2',
  'FUSE_GETF_CALL1',
  'FUSE_LOADK_SETF',
  'FUSE_GETF_GETT',
]);

export const OP_NAMES = [
  'LOADK',
  'LOADN_VK',
  'LOADNIL',
  'LOADBOOL',
  'MOVE',
  'NEWBOX',
  'GETBOX',
  'SETBOX',
  'GETUPVAL',
  'GETUPVALB',
  'SETUPVAL',
  'GETGLOBAL',
  'SETGLOBAL',
  'NEWTABLE',
  'GETTABLE',
  'SETTABLE',
  'GETFIELD',
  'SETFIELD',
  'SETLIST',
  'SELF',
  'GETGFIELD',
  'GETGSELF',
  'SETFIELDK',
  'ADD',
  'SUB',
  'MUL',
  'DIV',
  'IDIV',
  'MOD',
  'POW',
  'CONCAT',
  'ADDK',
  'SUBK',
  'RSUBK',
  'MULK',
  'DIVK',
  'RDIVK',
  'MODK',
  'UNM',
  'NOT',
  'LEN',
  'TOSTR',
  'EQ',
  'NEQ',
  'LT',
  'LE',
  'JMP',
  'JMPF',
  'JMPT',
  'LTJMPF',
  'LEJMPF',
  'EQJMPF',
  'NEQJMPF',
  'LTKJMPF',
  'LEKJMPF',
  'GTKJMPF',
  'GEKJMPF',
  'EQKJMPF',
  'NEQKJMPF',
  'CALL',
  'CALL0',
  'CALL1',
  'CALL2',
  'CALLUV1',
  'CALLUV1B',
  'CALLG1',
  'RETURN',
  'CLOSURE',
  'VARARG',
  'FORPREP',
  'FORLOOP',
  'FORGPREP',
  'FORGLOOP',
  // Direct Roblox/Luau builtin loaders (hides global names from String Vault)
  'LOAD_GAME',
  'LOAD_WS',
  'LOAD_INST',
  'LOAD_V3',
  'LOAD_CF',
  'LOAD_ENUM',
  'LOAD_TASK',
  'LOAD_MATH',
  'LOAD_BIT32',
  'LOAD_TBL',
  // Super-Flow state machine, dual-key stepping & self-modifying bytecode
  'NOP',
  'KEY_STEP',
  'DECRYPT_BLK',
  'UNPACK_INST',
  'FLOW_GO',
  'VK_OPAQUE',
  // Fused superinstructions (12 pairs executed in 1 dispatch)
  'FUSE_LOADK2',
  'FUSE_MOVE2',
  'FUSE_GETF2',
  'FUSE_GETGF_GETF',
  'FUSE_SETFK2',
  'FUSE_GETF_SETF',
  'FUSE_GETF_SELF',
  'FUSE_NEWT_SETFK',
  'FUSE_LOADN2',
  'FUSE_GETF_CALL1',
  'FUSE_LOADK_SETF',
  'FUSE_GETF_GETT',
];

const POLY_OPS_NORMAL = [
  'LOADK', 'LOADN_VK', 'MOVE', 'CALL', 'GETGFIELD', 'SETFIELDK', 'UNPACK_INST', 'FLOW_GO',
];

const POLY_OPS_HEAVY = [
  'LOADK', 'LOADN_VK', 'MOVE', 'GETGLOBAL', 'GETFIELD', 'SETFIELD',
  'SELF', 'GETGFIELD', 'GETGSELF', 'SETFIELDK', 'CALLG1',
  'ADD', 'SUB', 'MUL', 'ADDK', 'MULK',
  'JMPF', 'JMPT', 'CALL', 'RETURN',
  'DECRYPT_BLK', 'UNPACK_INST', 'FLOW_GO', 'VK_OPAQUE',
];

const POLY_OPS_MAX = [
  'LOADK', 'LOADN_VK', 'MOVE', 'GETUPVAL', 'GETGLOBAL', 'SETGLOBAL',
  'GETFIELD', 'SETFIELD', 'GETTABLE', 'SETTABLE', 'NEWTABLE',
  'SELF', 'GETGFIELD', 'GETGSELF', 'SETFIELDK', 'CALLG1',
  'ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'ADDK', 'SUBK', 'MULK',
  'CONCAT', 'EQ', 'NEQ', 'LT', 'LE', 'JMPF', 'JMPT',
  'EQKJMPF', 'NEQKJMPF', 'CALL', 'CALL1', 'CALLUV1', 'RETURN',
  'DECRYPT_BLK', 'UNPACK_INST', 'FLOW_GO', 'VK_OPAQUE',
];

export const VM_DENSITY_PROFILES = Object.freeze({
  normal: Object.freeze({
    id: 'normal',
    vmBanks: 2,
    polyOps: POLY_OPS_NORMAL,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 10,
    preFakeProtos: [1, 2],
    postFakeProtos: [1, 1],
    fakeProtoMaxDepth: 0,
    fakeProtoInstRange: [10, 18],
    fakeProtoConstRange: [5, 10],
    childFakeProtoChance: 0,
    maxOpaqueBlocks: 3,
    opaqueJunkRange: [6, 10],
    rootDeadTailRange: [12, 18],
    childDeadTailRange: [4, 8],
    rootMinConsts: 16,
    rootExtraConsts: [3, 6],
    childExtraConsts: [2, 4],
    decoyCffStates: 4,
    jtDecoyCount: 8,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 30,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 35,
    keyStepCount: 2,
    enableSuperinst: true,
    enableMacroCompress: true,
  }),
  heavy: Object.freeze({
    id: 'heavy',
    vmBanks: 3,
    polyOps: POLY_OPS_HEAVY,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 18,
    preFakeProtos: [2, 3],
    postFakeProtos: [1, 2],
    fakeProtoMaxDepth: 1,
    fakeProtoInstRange: [16, 30],
    fakeProtoConstRange: [8, 16],
    childFakeProtoChance: 20,
    maxOpaqueBlocks: 6,
    opaqueJunkRange: [10, 18],
    rootDeadTailRange: [26, 40],
    childDeadTailRange: [8, 16],
    rootMinConsts: 26,
    rootExtraConsts: [6, 12],
    childExtraConsts: [4, 8],
    decoyCffStates: 6,
    jtDecoyCount: 16,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 45,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 65,
    keyStepCount: 2,
    enableSuperinst: true,
    enableMacroCompress: true,
  }),
  max: Object.freeze({
    id: 'max',
    vmBanks: 4,
    polyOps: POLY_OPS_MAX,
    polyVariants: 2,
    hotLoopPolyLimit: 2,
    decoyOpCount: 28,
    preFakeProtos: [4, 6],
    postFakeProtos: [3, 4],
    fakeProtoMaxDepth: 2,
    fakeProtoInstRange: [26, 46],
    fakeProtoConstRange: [14, 24],
    childFakeProtoChance: 35,
    maxOpaqueBlocks: 10,
    opaqueJunkRange: [16, 28],
    rootDeadTailRange: [48, 72],
    childDeadTailRange: [18, 30],
    rootMinConsts: 50,
    rootExtraConsts: [14, 24],
    childExtraConsts: [10, 16],
    decoyCffStates: 8,
    jtDecoyCount: 28,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 60,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 110,
    keyStepCount: 3,
    enableSuperinst: true,
    enableMacroCompress: true,
  }),
});

export function normalizeVmDensity(raw) {
  if (typeof raw === 'string') {
    const key = raw.trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(VM_DENSITY_PROFILES, key)) {
      return key;
    }
  }
  return 'heavy';
}

// 85 Lua-safe printable ASCII codes (33..126 excluding ", ', [, \, ], `, {, |, })
// Guaranteed safe inside both [==[...]==] long strings and "..." strings
const B85_EXCLUDED = new Set([34, 39, 91, 92, 93, 96, 123, 124, 125]);
export const STD_B85_CODES = Object.freeze(
  Array.from({ length: 94 }, (_, i) => i + 33).filter((c) => !B85_EXCLUDED.has(c)),
);

// 6 disjoint printable ASCII tokens for dictionary/macro compression over Base85
export const MACRO_TOKENS = Object.freeze([' ', "'", '`', '{', '|', '}']);

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

/**
 * Deterministically shuffles STD_B85_CODES via safe 53-bit LCG (reconstructed in Luau with zero static table).
 */
function deriveB85Alphabet(seed, mul, inc) {
  const arr = [...STD_B85_CODES];
  let s = seed >>> 0;
  for (let i = 84; i >= 1; i--) {
    s = (s * mul + inc) % 4294967296;
    const j = s % (i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return String.fromCharCode(...arr);
}

/**
 * Deterministically derives 16-byte RC4 key via safe 53-bit LCG (reconstructed in Luau with zero static table).
 */
function deriveRc4Key(seed, mul, inc) {
  const key = new Array(16);
  let s = seed >>> 0;
  for (let i = 0; i < 16; i++) {
    s = (s * mul + inc) % 4294967296;
    key[i] = (s >>> 16) & 0xff;
  }
  return key;
}

/**
 * 29-bit xorshift PRNG (bit-for-bit identical in JS and Luau bit32).
 */
export function xorshift29(k) {
  let x = k & 0x1fffffff;
  x = (x ^ ((x << 13) >>> 0)) & 0x1fffffff;
  x = (x ^ (x >>> 13)) & 0x1fffffff;
  x = (x ^ ((x << 14) >>> 0)) & 0x1fffffff;
  return x >>> 0;
}

/**
 * Deterministic 29-bit initial execution key per prototype (exact 53-bit double math).
 */
export function initProtoVk(vKey, protoKey, vkInitMul) {
  const prod = (protoKey * vkInitMul) % 536870912;
  return ((vKey ^ prod) & 0x1fffffff) >>> 0;
}

/**
 * Deterministic 29-bit key evolution step (executed by KEY_STEP / FLOW_GO opcodes).
 */
export function stepVk(vk, salt, vkStepMul, vkStepAdd, vkStepShift) {
  const next = (vk * vkStepMul + vkStepAdd + salt) % 536870912;
  return ((next ^ (next >>> vkStepShift)) & 0x1fffffff) >>> 0;
}

function buildVmBank(bankIndex, stateId, profile, polySet) {
  const superSet = new Set(SUPER_OP_NAMES);
  const allSlots = [];
  const opAliases = {};
  const decoySlots = [];

  for (const name of OP_NAMES) {
    opAliases[name] = [];
    const baseIdx = allSlots.length;
    allSlots.push({
      slotIndex: baseIdx,
      kind: 'real',
      name,
      variant: 0,
      id: -1,
      weight: 0,
      perm: shuffleArray([0, 1, 2]),
      perm2: superSet.has(name) ? shuffleArray([0, 1, 2]) : null,
    });
    opAliases[name].push(baseIdx);

    if (polySet.has(name)) {
      for (let v = 1; v < profile.polyVariants; v++) {
        const idx = allSlots.length;
        allSlots.push({
          slotIndex: idx,
          kind: 'real',
          name,
          variant: v,
          id: -1,
          weight: 0,
          perm: shuffleArray([0, 1, 2]),
          perm2: superSet.has(name) ? shuffleArray([0, 1, 2]) : null,
        });
        opAliases[name].push(idx);
      }
    }
  }

  for (let i = 0; i < profile.decoyOpCount; i++) {
    const idx = allSlots.length;
    allSlots.push({
      slotIndex: idx,
      kind: 'decoy',
      name: `DECOY_${i}`,
      variant: i,
      id: -1,
      weight: 0,
      perm: shuffleArray([0, 1, 2]),
      perm2: null,
    });
    decoySlots.push(idx);
  }

  function pickSlot(name, inHotLoop = false) {
    const list = opAliases[name];
    if (!list || list.length === 0) {
      throw new Error(`Unknown opcode: ${name}`);
    }
    if (list.length === 1) return list[0];
    const limit = inHotLoop ? Math.min(list.length, profile.hotLoopPolyLimit) : list.length;
    return limit === 1 ? list[0] : list[crypto.randomInt(0, limit)];
  }

  const colPerm = shuffleArray([0, 1, 2, 3]);

  return {
    bankIndex,
    stateId,
    colPerm,
    allSlots,
    opAliases,
    decoySlots,
    pickSlot,
    hotSplit: null,
    nopOpId: 0,
  };
}

export function createBuildLayout(rawDensity = 'heavy') {
  const density = normalizeVmDensity(rawDensity);
  const profile = VM_DENSITY_PROFILES[density];
  const polySet = new Set(profile.polyOps);

  // Bank state IDs strictly < 1024 (10-bit field inside encrypted JT entries)
  const bankStateIds = [];
  while (bankStateIds.length < profile.vmBanks) {
    const cand = crypto.randomInt(107, 983);
    if (!bankStateIds.includes(cand)) bankStateIds.push(cand);
  }

  const vmBanks = bankStateIds.map((stId, idx) => buildVmBank(idx, stId, profile, polySet));

  // Assign each VM bank a distinct opcode column across [c0, c1, c2, c3]
  const opCols = shuffleArray([0, 1, 2, 3]);
  vmBanks.forEach((bank, idx) => {
    const opCol = opCols[idx % 4];
    const rest = shuffleArray([0, 1, 2, 3].filter((c) => c !== opCol));
    bank.colPerm = [opCol, rest[0], rest[1], rest[2]];
  });

  // Procedural Base85 alphabet & RC4 key (zero static alpha/rc4k tables in output)
  const alphaSeed = crypto.randomInt(100000, 0x7fffffff);
  const alphaMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const alphaInc = 2 * crypto.randomInt(5000, 490000) + 1;
  const b85Alphabet = deriveB85Alphabet(alphaSeed, alphaMul, alphaInc);

  const rc4Seed = crypto.randomInt(100000, 0x7fffffff);
  const rc4Mul = 4 * crypto.randomInt(25000, 240000) + 1;
  const rc4Inc = 2 * crypto.randomInt(5000, 490000) + 1;
  const rc4Key = deriveRc4Key(rc4Seed, rc4Mul, rc4Inc);

  // Random 4-char prefix prepended to the [==[...]==] payload stream
  let payloadPrefix = '';
  for (let i = 0; i < 4; i++) {
    payloadPrefix += b85Alphabet[crypto.randomInt(0, b85Alphabet.length)];
  }

  const tagPool = shuffleArray(Array.from({ length: 230 }, (_, i) => i + 15));
  const tags = {
    nil: tagPool[0],
    true: tagPool[1],
    false: tagPool[2],
    num: tagPool[3],
    str: tagPool[4],
  };

  const headerOrder = shuffleArray(['numParams', 'isVararg', 'maxReg', 'protoKey', 'entryVm']);
  const sectionOrder = shuffleArray(['consts', 'code', 'upvalues', 'protos', 'jt']);

  const slotNames = [
    'numParams',
    'isVararg',
    'maxReg',
    'K',
    'SB',
    'sOff',
    'sLen',
    'sSalt',
    'JT',
    'c0',
    'c1',
    'c2',
    'c3',
    'uv',
    'protos',
    'pKey',
    'entryVm',
    'blob',
    'blobSalt',
  ];
  const slotIndices = shuffleArray(slotNames.map((_, i) => i + 1));
  const protoSlots = {};
  slotNames.forEach((n, i) => {
    protoSlots[n] = slotIndices[i];
  });

  // Safe 53-bit integer LCG for Payload S-Box & dedicated String Vault S-Box
  const sboxSeed = crypto.randomInt(100000, 0x7fffffff);
  const sboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const sboxInc = 2 * crypto.randomInt(5000, 490000) + 1;
  const strSboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const strSboxInc = 2 * crypto.randomInt(5000, 490000) + 1;

  // 32-bit ARX + FNV-1a Integrity Mixer (arxMul <= 2^19 guarantees exact 53-bit double multiply)
  const arxSeed = crypto.randomInt(0x1000000, 0x7fffffff);
  const arxMul = 2 * crypto.randomInt(32768, 262140) + 1;
  const arxAdd = crypto.randomInt(0x100000, 0x7fffffff);
  const arxRot1 = crypto.randomInt(5, 20);
  const arxShift2 = crypto.randomInt(7, 18);
  const arxFinalWord = crypto.randomInt(0x100000, 0x7fffffff);
  const arxFallback = crypto.randomInt(0x100000, 0x7fffffff);

  // Dual 29-bit Execution-Path Dynamic Keys (vk1 = proto key, vk2 = per-block rolling key)
  const vKey = crypto.randomInt(0x100000, 0x1fffffff);
  const vkInitMul = 2 * crypto.randomInt(32768, 524280) + 1;
  const vkStepMul = 2 * crypto.randomInt(32768, 524280) + 1;
  const vkStepAdd = crypto.randomInt(0x10000, 0x1fffffff);
  const vkStepShift = crypto.randomInt(7, 17);

  const vKey2 = crypto.randomInt(0x100000, 0x1fffffff);
  const vk2InitMul = 2 * crypto.randomInt(32768, 524280) + 1;
  const vk2StepMul = 2 * crypto.randomInt(32768, 524280) + 1;
  const vk2StepAdd = crypto.randomInt(0x10000, 0x1fffffff);
  const vk2StepShift = crypto.randomInt(7, 17);

  const hookA = crypto.randomInt(1000, 65000);
  const hookB = crypto.randomInt(1000, 65000);
  const hookToken = crypto.randomInt(0x100000, 0x7fffffff);
  const hookBadDelta = crypto.randomInt(0x1000, 0x7fffffff);

  return {
    density,
    profile,
    vmBanks,
    allSlots: vmBanks[0].allSlots,
    opAliases: vmBanks[0].opAliases,
    decoySlots: vmBanks[0].decoySlots,
    pickSlot: vmBanks[0].pickSlot,
    alphaSeed,
    alphaMul,
    alphaInc,
    b85Alphabet,
    rc4Seed,
    rc4Mul,
    rc4Inc,
    rc4Key,
    payloadPrefix,
    macroTokens: MACRO_TOKENS,
    macroDict: {},
    tags,
    headerOrder,
    sectionOrder,
    protoSlots,
    sboxSeed,
    sboxMul,
    sboxInc,
    strSboxMul,
    strSboxInc,
    arxSeed,
    arxMul,
    arxAdd,
    arxRot1,
    arxShift2,
    arxFinalWord,
    arxFallback,
    vKey,
    storedVKey: 0,
    vkInitMul,
    vkStepMul,
    vkStepAdd,
    vkStepShift,
    vKey2,
    storedVKey2: 0,
    vk2InitMul,
    vk2StepMul,
    vk2StepAdd,
    vk2StepShift,
    hookA,
    hookB,
    hookExp: hookA ^ hookB,
    hookToken,
    hookBadDelta,
    xorKey: crypto.randomInt(17, 251),
    iv: crypto.randomInt(11, 245),
    stepMul: 2 * crypto.randomInt(3, 120) + 1,
    dispMask: crypto.randomInt(13, 249),
    storedDispMask: 0,
    argKey: crypto.randomInt(17, 243),
    storedArgKey: 0,
    colOff: [
      crypto.randomInt(-3000, 3000),
      crypto.randomInt(-3000, 3000),
      crypto.randomInt(-3000, 3000),
      crypto.randomInt(-3000, 3000),
    ],
    colSign: [1, -1, 1, -1],
    argStep: crypto.randomInt(5, 113),
    strKey: crypto.randomInt(19, 239),
    storedStrKey: 0,
    strIdxStep: 2 * crypto.randomInt(3, 117) + 1,
    strPosStep: 2 * crypto.randomInt(3, 117) + 1,
  };
}

/**
 * Assigns final opcode IDs independently per VM bank (with frequency-weighted hot/cold split)
 * and patches every instruction's final numeric opcode.
 */
export function finalizeOpcodeLayout(buildLayout, mainProto) {
  const { vmBanks } = buildLayout;

  for (const bank of vmBanks) {
    const shuffled = shuffleArray(bank.allSlots);

    const hotCandidates = shuffled
      .filter((s) => s.kind === 'real' && s.weight >= 16)
      .sort((a, b) => b.weight - a.weight);

    const hotCount = Math.min(hotCandidates.length, 18);
    const hotSet = new Set(hotCandidates.slice(0, hotCount));

    const hotTier = shuffleArray(Array.from(hotSet));
    const coldTier = shuffleArray(shuffled.filter((s) => !hotSet.has(s)));

    const hotAtLow = crypto.randomInt(0, 2) === 0;
    const ordered = hotAtLow ? [...hotTier, ...coldTier] : [...coldTier, ...hotTier];

    ordered.forEach((slot, idx) => {
      slot.id = idx;
    });

    if (hotTier.length > 0 && coldTier.length > 0) {
      bank.hotSplit = {
        hotAtLow,
        pivot: hotAtLow ? hotTier.length : coldTier.length,
      };
    } else {
      bank.hotSplit = null;
    }

    bank.nopOpId = bank.allSlots[bank.opAliases.NOP[0]].id;
  }

  function patchProtoOps(proto) {
    const entryIdx = proto.entryVmIdx ?? 0;
    proto.entryVmState = vmBanks[entryIdx].stateId;

    for (const inst of proto.code) {
      const bank = vmBanks[inst.vmIdx ?? 0];
      if (inst.isFusedTail) {
        const dSlot = bank.decoySlots[crypto.randomInt(0, bank.decoySlots.length)];
        inst.op = bank.allSlots[dSlot].id;
      } else {
        inst.op = bank.allSlots[inst.slot].id;
      }
    }
    for (const child of proto.protos) {
      patchProtoOps(child);
    }
  }
  patchProtoOps(mainProto);
}
