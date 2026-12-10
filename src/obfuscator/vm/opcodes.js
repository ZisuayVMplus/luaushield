import crypto from 'node:crypto';

export const OP_NAMES = [
  'LOADK',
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
  'GETGFIELD',
  'NEWTABLE',
  'GETTABLE',
  'SETTABLE',
  'GETFIELD',
  'SETFIELD',
  'SETFIELDK',
  'SETLIST',
  'SELF',
  'SELFCALL0',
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
  'CALL',
  'CALL1',
  'CALLUV1',
  'CALLUV1B',
  'RETURN',
  'CLOSURE',
  'VARARG',
  'FORPREP',
  'FORLOOP',
  'FORGPREP',
  'FORGLOOP',
];

const POLY_OPS_NORMAL = ['LOADK', 'MOVE', 'GETGFIELD', 'CALL', 'JMP'];

const POLY_OPS_HEAVY = [
  'LOADK', 'MOVE', 'GETGLOBAL', 'GETGFIELD', 'GETFIELD', 'SETFIELD', 'SETFIELDK',
  'SELF', 'SELFCALL0', 'ADD', 'SUB', 'MUL', 'ADDK', 'MULK',
  'JMP', 'JMPF', 'CALL', 'RETURN',
];

const POLY_OPS_MAX = [
  'LOADK', 'MOVE', 'GETUPVAL', 'GETGLOBAL', 'SETGLOBAL', 'GETGFIELD',
  'GETFIELD', 'SETFIELD', 'SETFIELDK', 'GETTABLE', 'SETTABLE', 'NEWTABLE',
  'SELF', 'SELFCALL0', 'ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'ADDK', 'SUBK', 'MULK',
  'CONCAT', 'EQ', 'NEQ', 'LT', 'LE', 'JMP', 'JMPF', 'JMPT',
  'CALL', 'CALL1', 'CALLUV1', 'RETURN',
];

export const VM_DENSITY_PROFILES = Object.freeze({
  normal: Object.freeze({
    id: 'normal',
    polyOps: POLY_OPS_NORMAL,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 8,
    preFakeProtos: [1, 2],
    postFakeProtos: [1, 1],
    fakeProtoMaxDepth: 0,
    fakeProtoInstRange: [10, 18],
    fakeProtoConstRange: [5, 10],
    childFakeProtoChance: 0,
    maxOpaqueBlocks: 2,
    opaqueJunkRange: [6, 10],
    rootDeadTailRange: [12, 18],
    childDeadTailRange: [4, 8],
    rootMinConsts: 16,
    rootExtraConsts: [3, 6],
    childExtraConsts: [2, 4],
    payloadTargetChunks: 28,
    decoyPayloadChunks: 4,
    compoundNumbers: false,
  }),
  heavy: Object.freeze({
    id: 'heavy',
    polyOps: POLY_OPS_HEAVY,
    polyVariants: 2,
    hotLoopPolyLimit: 1,
    decoyOpCount: 18,
    preFakeProtos: [2, 3],
    postFakeProtos: [1, 2],
    fakeProtoMaxDepth: 1,
    fakeProtoInstRange: [16, 30],
    fakeProtoConstRange: [8, 16],
    childFakeProtoChance: 0,
    maxOpaqueBlocks: 5,
    opaqueJunkRange: [10, 18],
    rootDeadTailRange: [26, 40],
    childDeadTailRange: [8, 16],
    rootMinConsts: 26,
    rootExtraConsts: [6, 12],
    childExtraConsts: [4, 8],
    payloadTargetChunks: 44,
    decoyPayloadChunks: 8,
    compoundNumbers: false,
  }),
  max: Object.freeze({
    id: 'max',
    polyOps: POLY_OPS_MAX,
    polyVariants: 3,
    hotLoopPolyLimit: 2,
    decoyOpCount: 32,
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
    payloadTargetChunks: 75,
    decoyPayloadChunks: 16,
    compoundNumbers: true,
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

const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const PAD_CANDIDATES = '!#$%&*-.?@^_~';

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

export function createBuildLayout(rawDensity = 'heavy') {
  const density = normalizeVmDensity(rawDensity);
  const profile = VM_DENSITY_PROFILES[density];
  const polySet = new Set(profile.polyOps);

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

  const b64Alphabet = shuffleArray(STD_B64.split('')).join('');
  const b64Pad = PAD_CANDIDATES[crypto.randomInt(0, PAD_CANDIDATES.length)];
  const alphaXorKey = crypto.randomInt(19, 241);

  const rc4Key = Array.from({ length: 16 }, () => crypto.randomInt(1, 255));
  const rc4KeyXor = crypto.randomInt(23, 241);

  const tagPool = shuffleArray(Array.from({ length: 230 }, (_, i) => i + 15));
  const tags = {
    nil: tagPool[0],
    true: tagPool[1],
    false: tagPool[2],
    num: tagPool[3],
    str: tagPool[4],
  };

  const headerOrder = shuffleArray(['numParams', 'isVararg', 'maxReg', 'protoKey']);
  const sectionOrder = shuffleArray(['consts', 'code', 'upvalues', 'protos']);

  const slotNames = [
    'numParams',
    'isVararg',
    'maxReg',
    'K',
    'cOp',
    'cA',
    'cB',
    'cC',
    'uv',
    'protos',
    'pool',
    'pKey',
  ];
  const slotIndices = shuffleArray(slotNames.map((_, i) => i + 1));
  const protoSlots = {};
  slotNames.forEach((n, i) => {
    protoSlots[n] = slotIndices[i];
  });

  // Safe 53-bit integer LCG for Fisher-Yates S-Box
  const sboxSeed = crypto.randomInt(100000, 0x7fffffff);
  const sboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const sboxInc = 2 * crypto.randomInt(5000, 490000) + 1;

  const hookA = crypto.randomInt(1000, 65000);
  const hookB = crypto.randomInt(1000, 65000);

  return {
    density,
    profile,
    allSlots,
    opAliases,
    decoySlots,
    pickSlot,
    hotSplit: null,
    b64Alphabet,
    b64Pad,
    alphaXorKey,
    rc4Key,
    rc4KeyXor,
    tags,
    headerOrder,
    sectionOrder,
    protoSlots,
    sboxSeed,
    sboxMul,
    sboxInc,
    hookA,
    hookB,
    hookExp: hookA ^ hookB,
    tampKeys: [
      crypto.randomInt(17, 120),
      crypto.randomInt(17, 120),
      crypto.randomInt(17, 120),
      crypto.randomInt(17, 120),
    ],
    dynSalt: crypto.randomInt(12000, 58000),
    csum1: 0,
    csum2: 0,
    dynKVal: 0,
    xorKey: crypto.randomInt(17, 251),
    iv: crypto.randomInt(11, 245),
    stepMul: 2 * crypto.randomInt(3, 120) + 1,
    dispMask: crypto.randomInt(13, 249),
    storedDispMask: 0,
    argKey: crypto.randomInt(17, 243),
    storedArgKey: 0,
    opStep: 2 * crypto.randomInt(3, 121) + 1,
    argStep: crypto.randomInt(5, 113),
    aOff: crypto.randomInt(-3000, 3000),
    bOff: crypto.randomInt(-3000, 3000),
    cOff: crypto.randomInt(-3000, 3000),
    strKey: crypto.randomInt(19, 239),
    strIdxStep: 2 * crypto.randomInt(3, 117) + 1,
    strPosStep: 2 * crypto.randomInt(3, 117) + 1,
  };
}

/**
 * Assigns final opcode IDs after compilation so hot loop opcodes sit in a shallow
 * frequency-weighted subtree (2-4 ifs) while decoys/rare ops sit deeper.
 */
export function finalizeOpcodeLayout(buildLayout, mainProto) {
  const { allSlots } = buildLayout;
  const shuffled = shuffleArray(allSlots);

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
    buildLayout.hotSplit = {
      hotAtLow,
      pivot: hotAtLow ? hotTier.length : coldTier.length,
    };
  } else {
    buildLayout.hotSplit = null;
  }

  function patchProtoOps(proto) {
    for (const inst of proto.code) {
      inst.op = allSlots[inst.slot].id;
    }
    for (const child of proto.protos) {
      patchProtoOps(child);
    }
  }
  patchProtoOps(mainProto);
}
