import crypto from 'node:crypto';

const B85_EXCLUDED_CODES = Object.freeze([34, 39, 44, 59, 91, 92, 93, 96, 124]);
const B85_EXCLUDED = new Set(B85_EXCLUDED_CODES);
const B85_ASCII_CODES = Object.freeze(Array.from({ length: 94 }, (_, i) => i + 33));
export const B85_BASE_CODES = Object.freeze(
  B85_ASCII_CODES.filter((c) => !B85_EXCLUDED.has(c)),
);
export const B85_BASE_ALPHABET = B85_BASE_CODES.map((c) => String.fromCharCode(c)).join('');

export const C_CLOSURE_SIG = ((91 * 65536 + 67 * 256 + 93) ^ (3 << 24)) >>> 0;
export const C_PROBE_COUNT = 41;

export const BUILTIN_GLOBAL_OPS = Object.freeze({
  game: 'LOAD_GAME',
  workspace: 'LOAD_WS',
  Instance: 'LOAD_INST',
  Vector3: 'LOAD_V3',
  CFrame: 'LOAD_CF',
  Color3: 'LOAD_C3',
  UDim2: 'LOAD_U2',
  TweenInfo: 'LOAD_TI',
  Enum: 'LOAD_ENUM',
  task: 'LOAD_TASK',
  math: 'LOAD_MATH',
  string: 'LOAD_STR',
  bit32: 'LOAD_BIT32',
  table: 'LOAD_TBL',
});

// Immutable Roblox/Luau standard globals safe to capture directly into U.env when read-only
export const IMMUTABLE_STD_GLOBALS = Object.freeze([
  'game', 'workspace', 'Instance', 'Vector3', 'Vector2', 'CFrame', 'Color3',
  'UDim2', 'UDim', 'TweenInfo', 'Enum', 'DateTime', 'BrickColor', 'Random',
  'NumberRange', 'NumberSequence', 'ColorSequence', 'Rect', 'Ray', 'Font',
  'RaycastParams', 'OverlapParams', 'PhysicalProperties', 'Region3', 'Axes',
  'Faces', 'SharedTable', 'Path2DControlPoint', 'task', 'math', 'string', 'bit32', 'table',
  'buffer', 'coroutine', 'os', 'utf8', 'print', 'warn', 'pairs', 'ipairs',
  'typeof', 'tick', 'time', 'select', 'rawget', 'rawset', 'rawequal',
  'assert', 'tonumber', 'tostring', 'type', 'next', 'error', 'getmetatable',
  'setmetatable', 'unpack', 'newproxy', 'require', 'wait', 'spawn', 'delay',
]);

export const IMMUTABLE_STD_SET = new Set(IMMUTABLE_STD_GLOBALS);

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
  'FUSE_SELF_CALL1',
  'FUSE_LOADK_CALL2',
  'FUSE_MOVE_CALL2',
  'FUSE_SETF2',
  'FUSE_GETT_GETF',
  'FUSE_LOADK_CALL1',
  'FUSE_MOVE_CALL1',
  'FUSE_GAME_SELF',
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
  'CALL3',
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
  'LOAD_GAME',
  'LOAD_WS',
  'LOAD_INST',
  'LOAD_V3',
  'LOAD_CF',
  'LOAD_C3',
  'LOAD_U2',
  'LOAD_TI',
  'LOAD_ENUM',
  'LOAD_TASK',
  'LOAD_MATH',
  'LOAD_STR',
  'LOAD_BIT32',
  'LOAD_TBL',
  'NOP',
  'KEY_STEP',
  'DECRYPT_BLK',
  'UNPACK_INST',
  'FLOW_GO',
  'VK_OPAQUE',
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
  'FUSE_SELF_CALL1',
  'FUSE_LOADK_CALL2',
  'FUSE_MOVE_CALL2',
  'FUSE_SETF2',
  'FUSE_GETT_GETF',
  'FUSE_LOADK_CALL1',
  'FUSE_MOVE_CALL1',
  'FUSE_GAME_SELF',
];

const POLY_OPS_NORMAL = [
  'LOADK', 'LOADN_VK', 'MOVE', 'GETFIELD', 'SETFIELD',
  'CALL', 'CALL1', 'CALL2', 'GETGFIELD', 'SETFIELDK',
  'UNPACK_INST', 'FLOW_GO',
];

const POLY_OPS_HEAVY = [
  'LOADK', 'LOADN_VK', 'MOVE', 'GETGLOBAL', 'GETFIELD', 'SETFIELD',
  'GETTABLE', 'SETTABLE', 'SELF', 'GETGFIELD', 'GETGSELF', 'SETFIELDK',
  'CALL', 'CALL1', 'CALL2', 'CALL3', 'CALLG1',
  'ADD', 'SUB', 'MUL', 'ADDK', 'SUBK', 'MULK',
  'JMPF', 'JMPT', 'EQKJMPF', 'NEQKJMPF', 'RETURN',
  'DECRYPT_BLK', 'UNPACK_INST', 'FLOW_GO', 'VK_OPAQUE',
];

const POLY_OPS_MAX = [
  'LOADK', 'LOADN_VK', 'MOVE', 'GETUPVAL', 'GETGLOBAL', 'SETGLOBAL',
  'GETFIELD', 'SETFIELD', 'GETTABLE', 'SETTABLE', 'NEWTABLE',
  'SELF', 'GETGFIELD', 'GETGSELF', 'SETFIELDK', 'CALLG1',
  'ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'ADDK', 'SUBK', 'MULK',
  'CONCAT', 'EQ', 'NEQ', 'LT', 'LE', 'JMPF', 'JMPT',
  'EQKJMPF', 'NEQKJMPF', 'CALL', 'CALL1', 'CALL2', 'CALL3', 'CALLUV1', 'RETURN',
  'DECRYPT_BLK', 'UNPACK_INST', 'FLOW_GO', 'VK_OPAQUE',
];

export const VM_DENSITY_PROFILES = Object.freeze({
  normal: Object.freeze({
    id: 'normal',
    vmBanks: 2,
    polyOps: POLY_OPS_NORMAL,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 16,
    preFakeProtos: [2, 3],
    postFakeProtos: [1, 2],
    fakeProtoMaxDepth: 1,
    fakeProtoInstRange: [14, 24],
    fakeProtoConstRange: [8, 14],
    childFakeProtoChance: 20,
    maxOpaqueBlocks: 6,
    childOpaqueChance: 30,
    opaqueJunkRange: [8, 14],
    rootDeadTailRange: [18, 28],
    childDeadTailRange: [8, 14],
    rootMinConsts: 24,
    rootExtraConsts: [6, 10],
    childExtraConsts: [3, 6],
    trapCffStates: 4,
    jtDecoyCount: 14,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 55,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 80,
    keyStepCount: 3,
    enableSuperinst: true,
    fastHotLoops: true,
  }),
  heavy: Object.freeze({
    id: 'heavy',
    vmBanks: 3,
    polyOps: POLY_OPS_HEAVY,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 24,
    preFakeProtos: [3, 5],
    postFakeProtos: [2, 4],
    fakeProtoMaxDepth: 1,
    fakeProtoInstRange: [22, 38],
    fakeProtoConstRange: [12, 20],
    childFakeProtoChance: 35,
    maxOpaqueBlocks: 10,
    childOpaqueChance: 45,
    opaqueJunkRange: [14, 24],
    rootDeadTailRange: [36, 54],
    childDeadTailRange: [12, 22],
    rootMinConsts: 38,
    rootExtraConsts: [10, 18],
    childExtraConsts: [6, 12],
    trapCffStates: 5,
    jtDecoyCount: 26,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 68,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 180,
    keyStepCount: 3,
    enableSuperinst: true,
    fastHotLoops: true,
  }),
  max: Object.freeze({
    id: 'max',
    vmBanks: 3,
    polyOps: POLY_OPS_MAX,
    polyVariants: 3,
    hotLoopPolyLimit: 1,
    decoyOpCount: 32,
    preFakeProtos: [5, 8],
    postFakeProtos: [4, 6],
    fakeProtoMaxDepth: 2,
    fakeProtoInstRange: [28, 52],
    fakeProtoConstRange: [16, 28],
    childFakeProtoChance: 45,
    maxOpaqueBlocks: 14,
    childOpaqueChance: 60,
    opaqueJunkRange: [16, 28],
    rootDeadTailRange: [52, 80],
    childDeadTailRange: [18, 30],
    rootMinConsts: 60,
    rootExtraConsts: [18, 28],
    childExtraConsts: [10, 18],
    trapCffStates: 6,
    jtDecoyCount: 36,
    shuffleBlocks: true,
    enableBlockEncrypt: true,
    minBlockEncryptLen: 2,
    enableInstUnpack: true,
    instUnpackChance: 80,
    enableVkNum: true,
    enableStringSlice: true,
    maxSlicedStrings: 400,
    keyStepCount: 4,
    enableSuperinst: true,
    fastHotLoops: true,
  }),
});

export function normalizeVmDensity(raw) {
  if (typeof raw === 'string') {
    const key = raw.trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(VM_DENSITY_PROFILES, key)) {
      return key;
    }
  }
  return 'max';
}

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function assertSafeMultiplier(name, multiplier, maxOperand = 0xffffffff) {
  const product = multiplier * maxOperand;
  if (!Number.isSafeInteger(multiplier) || !Number.isSafeInteger(maxOperand) || !Number.isSafeInteger(product)) {
    throw new RangeError(`${name} may exceed IEEE-754 safe integer precision`);
  }
}

export function rotl32(x, r) {
  const u = x >>> 0;
  return ((u << r) | (u >>> (32 - r))) >>> 0;
}

function deriveProceduralBase85Alphabet(seed, mul, inc, excludedCodes = B85_EXCLUDED_CODES) {
  const excluded = new Set(excludedCodes);
  if (excluded.size !== 9 || !excluded.has(34) || !excluded.has(92)) {
    throw new RangeError('Base85 alphabet must exclude exactly nine codes including quote and backslash');
  }
  const codes = B85_ASCII_CODES.filter((c) => !excluded.has(c));
  if (codes.length !== 85) throw new RangeError('Invalid Base85 alphabet size');
  let st = seed >>> 0;
  for (let i = 84; i >= 1; i--) {
    st = (st * mul + inc) % 4294967296;
    const j = st % (i + 1);
    const tmp = codes[i];
    codes[i] = codes[j];
    codes[j] = tmp;
  }
  return codes.map((c) => String.fromCharCode(c)).join('');
}

function createStreamCipherConfig() {
  return {
    mode: crypto.randomInt(0, 3),
    mul: 2 * crypto.randomInt(32768, 524280) + 1,
    add: 2 * crypto.randomInt(0x10000, 0x0ffffff0) + 1,
    sh1: crypto.randomInt(5, 12),
    sh2: crypto.randomInt(12, 19),
    keyShift: crypto.randomInt(5, 17),
    fallback: crypto.randomInt(0x1000000, 0x1ffffff0),
    pkMul: 2 * crypto.randomInt(64, 1020) + 1,
  };
}

export function stepStreamCipher(k, cfg) {
  let x = k & 0x1fffffff;
  if (cfg.mode === 0) {
    x = (x * cfg.mul + cfg.add) % 536870912;
    x = (x ^ (x >>> cfg.sh1)) & 0x1fffffff;
    x = (x ^ ((x << cfg.sh2) >>> 0)) & 0x1fffffff;
  } else if (cfg.mode === 1) {
    x = (x ^ ((x << cfg.sh1) >>> 0)) & 0x1fffffff;
    x = (x * cfg.mul + cfg.add) % 536870912;
    x = (x ^ (x >>> cfg.sh2)) & 0x1fffffff;
  } else {
    x = (x + cfg.add) % 536870912;
    x = (x ^ (x >>> cfg.sh1)) & 0x1fffffff;
    x = (x * cfg.mul) % 536870912;
    x = (x ^ ((x << cfg.sh2) >>> 0)) & 0x1fffffff;
  }
  return x >>> 0;
}

export function xorshift29(k) {
  let x = k & 0x1fffffff;
  x = (x ^ ((x << 13) >>> 0)) & 0x1fffffff;
  x = (x ^ (x >>> 13)) & 0x1fffffff;
  x = (x ^ ((x << 14) >>> 0)) & 0x1fffffff;
  return x >>> 0;
}

export function initProtoVk(vKey, protoKey, vkInitMul) {
  const prod = (protoKey * vkInitMul) % 536870912;
  return ((vKey ^ prod) & 0x1fffffff) >>> 0;
}

export function stepVk(vk, salt, vkStepMul, vkStepAdd, vkStepShift) {
  const next = (vk * vkStepMul + vkStepAdd + salt) % 536870912;
  return ((next ^ (next >>> vkStepShift)) & 0x1fffffff) >>> 0;
}

/**
 * Exact algebraic inverse of y = (x ^ (x >>> sh)) & 0x1fffffff on 29-bit integers.
 * Enables independent per-bank FLOW_GO key schedules to converge cleanly to any target block's vk2.
 */
export function invXorRshift29(y, sh) {
  let x = y & 0x1fffffff;
  let s = sh;
  while (s < 29) {
    x = (x ^ (x >>> s)) & 0x1fffffff;
    s *= 2;
  }
  return x >>> 0;
}

export function computeFetchDeltas(vk2, fc) {
  const v = vk2 >>> 0;
  return [
    ((v ^ (v >>> fc.shOp)) & 511) >>> 0,
    ((v >>> fc.sh0) & 127) >>> 0,
    ((v >>> fc.sh1) & 127) >>> 0,
    ((v >>> fc.sh2) & 127) >>> 0,
  ];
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
      wireId: -1,
      weight: 0,
      perm: shuffleArray([0, 1, 2]),
      perm2: superSet.has(name) ? shuffleArray([0, 1, 2]) : null,
    });
    opAliases[name].push(baseIdx);

    if (polySet.has(name)) {
      const variants = name === 'UNPACK_INST' ? 2 : profile.polyVariants;
      for (let v = 1; v < variants; v++) {
        const idx = allSlots.length;
        allSlots.push({
          slotIndex: idx,
          kind: 'real',
          name,
          variant: v,
          id: -1,
          wireId: -1,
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
      wireId: -1,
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

  // Genuinely independent per-bank vk1, vk2, JT, and "[C]" signature parameters
  const vk1StepMul = 2 * crypto.randomInt(32768, 262140) + 1;
  const vk1StepAdd = crypto.randomInt(0x10000, 0x1fffffff);
  const vk1StepShift = crypto.randomInt(7, 17);

  const vk2StepMul = 2 * crypto.randomInt(32768, 262140) + 1;
  const vk2StepAdd = crypto.randomInt(0x10000, 0x1fffffff);
  const vk2StepShift = crypto.randomInt(7, 17);

  const jtMask = crypto.randomInt(0x100000, 0x3fffffff);
  const jtStep = 2 * crypto.randomInt(100, 50000) + 1;

  const sigMask = crypto.randomInt(0x100000, 0x7fffffff);
  const sigEnc = (C_CLOSURE_SIG ^ sigMask) >>> 0;

  // Independent per-bank fetch masking shifts, signs & lane permutation
  const fetchCfg = {
    shOp: crypto.randomInt(5, 14),
    sh0: crypto.randomInt(0, 7),
    sh1: crypto.randomInt(7, 15),
    sh2: crypto.randomInt(15, 22),
  };
  const fetchSign = [
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
  ];
  const fetchDeltaPerm = shuffleArray([1, 2, 3]);

  // Independent per-bank stream cipher, bit-shifts & signs
  const blkCipher = createStreamCipherConfig();
  const blkShifts = [
    crypto.randomInt(0, 4),
    crypto.randomInt(6, 10),
    crypto.randomInt(12, 16),
    crypto.randomInt(18, 22),
  ];
  const blkSigns = [
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
    crypto.randomInt(0, 2) === 0 ? 1 : -1,
  ];

  // Independent per-bank UNPACK_INST masks + 32-bit rotation (encrypts all 32 bits including top 3 bits of opcode!)
  const unpackMaskA = crypto.randomInt(0x1000000, 0x7fffffff);
  const unpackMaskB = crypto.randomInt(0x1000, 0xfffff);
  const unpackMaskC = crypto.randomInt(0x1000, 0xfffff);
  const unpackBias = crypto.randomInt(131, 509);
  const unpackShiftB = crypto.randomInt(2, 7);
  const unpackShiftC = crypto.randomInt(7, 10);
  const unpackRot = crypto.randomInt(3, 16);

  return {
    bankIndex,
    stateId,
    colPerm,
    vk1StepMul,
    vk1StepAdd,
    vk1StepShift,
    vk2StepMul,
    vk2StepAdd,
    vk2StepShift,
    jtMask,
    jtStep,
    sigMask,
    sigEnc,
    fetchCfg,
    fetchSign,
    fetchDeltaPerm,
    mbaMode: bankIndex % 3,
    blkCipher,
    blkShifts,
    blkSigns,
    unpackMaskA,
    unpackMaskB,
    unpackMaskC,
    unpackBias,
    unpackShiftB,
    unpackShiftC,
    unpackRot,
    allSlots,
    opAliases,
    decoySlots,
    pickSlot,
    hotSplit: null,
    nopOpId: 0,
    nopWireId: 0,
  };
}

export function createBuildLayout(rawDensity = 'max') {
  const density = normalizeVmDensity(rawDensity);
  const profile = VM_DENSITY_PROFILES[density];
  const polySet = new Set(profile.polyOps);

  const b85Seed = crypto.randomInt(100000, 0x7fffffff);
  const b85Mul = 4 * crypto.randomInt(25000, 240000) + 1;
  const b85Inc = 2 * crypto.randomInt(5000, 490000) + 1;
  const mandatoryExcluded = new Set([34, 92]);
  const optionalExcluded = shuffleArray(B85_ASCII_CODES.filter((c) => !mandatoryExcluded.has(c)))
    .slice(0, 7);
  const b85ExcludedCodes = [34, 92, ...optionalExcluded].sort((a, b) => a - b);
  const b85Alpha = deriveProceduralBase85Alphabet(b85Seed, b85Mul, b85Inc, b85ExcludedCodes);
  const chunkSize = crypto.randomInt(8192, 16385);
  const constModeOrder = shuffleArray([0, 1, 2, 3]);

  const bankStateIds = [];
  while (bankStateIds.length < profile.vmBanks) {
    const cand = crypto.randomInt(107, 983);
    if (!bankStateIds.includes(cand)) bankStateIds.push(cand);
  }

  const vmBanks = bankStateIds.map((stId, idx) => buildVmBank(idx, stId, profile, polySet));

  const opCols = shuffleArray([0, 1, 2, 3]);
  vmBanks.forEach((bank, idx) => {
    const opCol = opCols[idx % 4];
    const rest = shuffleArray([0, 1, 2, 3].filter((c) => c !== opCol));
    bank.colPerm = [opCol, rest[0], rest[1], rest[2]];
  });

  const outerCipher = {
    seeds: [
      crypto.randomInt(0x100000, 0x7fffffff),
      crypto.randomInt(0x100000, 0x7fffffff),
      crypto.randomInt(0x100000, 0x7fffffff),
      crypto.randomInt(0x100000, 0x7fffffff),
    ],
    mul: 2 * crypto.randomInt(32768, 262140) + 1,
    add: crypto.randomInt(0x100000, 0x7fffffff),
    rot1: crypto.randomInt(3, 15),
    rot2: crypto.randomInt(15, 27),
    shiftK: crypto.randomInt(8, 22),
  };

  const tagPool = shuffleArray(Array.from({ length: 230 }, (_, i) => i + 15));
  const tags = {
    nil: tagPool[0],
    true: tagPool[1],
    false: tagPool[2],
    num: tagPool[3],
    str: tagPool[4],
  };

  const headerOrder = shuffleArray([
    'numParams',
    'isVararg',
    'maxReg',
    'regBase',
    'protoKey',
    'entryVm',
    'vkBind',
  ]);
  const sectionOrder = shuffleArray(['consts', 'code', 'upvalues', 'protos', 'jt']);

  const slotNames = [
    'numParams',
    'isVararg',
    'maxReg',
    'regBase',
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
    'vkBind',
    'blob',
    'blobSalt',
  ];
  const protoSlotCap = crypto.randomInt(22, 30);
  const slotIndices = shuffleArray(Array.from({ length: protoSlotCap }, (_, i) => i + 1));
  const protoSlots = {};
  slotNames.forEach((n, i) => {
    protoSlots[n] = slotIndices[i];
  });

  const strCipher = createStreamCipherConfig();
  const blobCipher = createStreamCipherConfig();

  const sboxSeed = crypto.randomInt(100000, 0x7fffffff);
  const sboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const sboxInc = 2 * crypto.randomInt(5000, 490000) + 1;
  const strSboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const strSboxInc = 2 * crypto.randomInt(5000, 490000) + 1;

  const arxSeed = crypto.randomInt(0x1000000, 0x7fffffff);
  const arxMul = 2 * crypto.randomInt(32768, 262140) + 1;
  const arxAdd = crypto.randomInt(0x100000, 0x7fffffff);
  const arxRot1 = crypto.randomInt(5, 20);
  const arxShift2 = crypto.randomInt(7, 18);
  const arxFinalWord = crypto.randomInt(0x100000, 0x7fffffff);
  const arxFallback = crypto.randomInt(0x100000, 0x7fffffff);
  const arxByteStep = 2 * crypto.randomInt(5, 117) + 1;

  const vKey = crypto.randomInt(0x100000, 0x1fffffff);
  const vkInitMul = 2 * crypto.randomInt(32768, 262140) + 1;

  const vKey2 = crypto.randomInt(0x100000, 0x1fffffff);
  const vk2InitMul = 2 * crypto.randomInt(32768, 262140) + 1;

  const hookA = crypto.randomInt(1000, 65000);
  const hookB = crypto.randomInt(1000, 65000);
  const hookToken = crypto.randomInt(0x100000, 0x7fffffff);

  const safeMultipliers = [
    ['Base85 shuffle', b85Mul],
    ['outer cipher', outerCipher.mul],
    ['string cipher', strCipher.mul],
    ['blob cipher', blobCipher.mul],
    ['S-box shuffle', sboxMul],
    ['string S-box shuffle', strSboxMul],
    ['ARX integrity', arxMul],
    ['prototype key', vkInitMul],
    ['prototype key 2', vk2InitMul],
    ...vmBanks.flatMap((bank, idx) => [
      [`VM bank ${idx} vk1`, bank.vk1StepMul],
      [`VM bank ${idx} vk2`, bank.vk2StepMul],
      [`VM bank ${idx} block cipher`, bank.blkCipher.mul],
    ]),
  ];
  for (const [label, multiplier] of safeMultipliers) assertSafeMultiplier(label, multiplier);

  return {
    density,
    profile,
    b85Seed,
    b85Mul,
    b85Inc,
    b85ExcludedCodes,
    b85Alpha,
    chunkSize,
    constModeOrder,
    outerCipher,
    vmBanks,
    readGlobals: new Set(),
    writtenGlobals: new Set(),
    usedBuiltinGlobals: new Set(),
    allSlots: vmBanks[0].allSlots,
    opAliases: vmBanks[0].opAliases,
    decoySlots: vmBanks[0].decoySlots,
    pickSlot: vmBanks[0].pickSlot,
    tags,
    headerOrder,
    sectionOrder,
    protoSlots,
    protoSlotCap,
    strCipher,
    blobCipher,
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
    arxByteStep,
    vKey,
    storedVKey: 0,
    vkInitMul,
    vKey2,
    storedVKey2: 0,
    vk2InitMul,
    hookA,
    hookB,
    hookExp: hookA ^ hookB,
    hookToken,
    xorKey: crypto.randomInt(17, 251),
    iv: crypto.randomInt(11, 245),
    stepMul: 2 * crypto.randomInt(3, 120) + 1,
    dispMask: crypto.randomInt(13, 249),
    storedDispMask: 0,
    argKey: crypto.randomInt(17, 243),
    storedArgKey: 0,
    colOff: [
      crypto.randomInt(-2000, 2000),
      crypto.randomInt(-2000, 2000),
      crypto.randomInt(-2000, 2000),
      crypto.randomInt(-2000, 2000),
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
 * Assigns non-linear, strictly increasing 16-bit wire IDs (zero arithmetic stride/base)
 * with frequency-weighted hot/cold tiering per VM bank.
 */
export function finalizeOpcodeLayout(buildLayout, mainProto) {
  const { vmBanks } = buildLayout;

  for (const bank of vmBanks) {
    const shuffled = shuffleArray(bank.allSlots);

    const hotCandidates = shuffled
      .filter((s) => s.kind === 'real' && s.weight >= 4)
      .sort((a, b) => b.weight - a.weight);

    const hotCount = Math.min(hotCandidates.length, 20);
    const hotSet = new Set(hotCandidates.slice(0, hotCount));

    const hotTier = shuffleArray(Array.from(hotSet));
    const coldTier = shuffleArray(shuffled.filter((s) => !hotSet.has(s)));

    const hotAtLow = crypto.randomInt(0, 2) === 0;
    const ordered = hotAtLow ? [...hotTier, ...coldTier] : [...coldTier, ...hotTier];

    let wireCursor = crypto.randomInt(600, 2400);
    const maxStep = Math.max(24, Math.floor((62000 - wireCursor) / Math.max(1, ordered.length)));
    ordered.forEach((slot, idx) => {
      slot.id = idx;
      slot.wireId = wireCursor;
      wireCursor += crypto.randomInt(13, Math.min(220, maxStep));
    });

    if (hotTier.length > 0 && coldTier.length > 0) {
      const pivot = hotAtLow ? hotTier.length : coldTier.length;
      bank.hotSplit = {
        hotAtLow,
        pivot,
        pivotWire: ordered[pivot].wireId,
      };
    } else {
      bank.hotSplit = null;
    }

    bank.nopOpId = bank.allSlots[bank.opAliases.NOP[0]].id;
    bank.nopWireId = bank.allSlots[bank.opAliases.NOP[0]].wireId;
  }

  function patchProtoOps(proto) {
    const entryIdx = proto.entryVmIdx ?? 0;
    proto.entryVmState = vmBanks[entryIdx].stateId;

    for (const inst of proto.code) {
      const bank = vmBanks[inst.vmIdx ?? 0];
      if (inst.isFusedTail) {
        const dSlot = bank.decoySlots[crypto.randomInt(0, bank.decoySlots.length)];
        inst.rawOpId = bank.allSlots[dSlot].id;
        inst.op = bank.allSlots[dSlot].wireId;
      } else {
        inst.rawOpId = bank.allSlots[inst.slot].id;
        inst.op = bank.allSlots[inst.slot].wireId;
      }
    }
    for (const child of proto.protos) {
      patchProtoOps(child);
    }
  }
  patchProtoOps(mainProto);
}
